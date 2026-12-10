# Night Watch - Byte City AI Hackathon preliminary
# Real-time fraud rule engine. One process, all state in memory, per session_id.
import asyncio
import json
import os
import re
import unicodedata
from datetime import datetime, date

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()

# ---------------------------------------------------------------------------
# Constants from the problem statement
# ---------------------------------------------------------------------------
EVENT_TYPES = {
    "ANALYST_VERDICT", "BENEFICIARY_ADD", "BILL_PAY", "CARD_TXN", "DEVICE_CHANGE",
    "LOGIN", "MFS_CASHOUT", "PASSWORD_RESET", "REMITTANCE_IN", "RULES_UPDATE",
    "SALARY_CREDIT", "SESSION_END", "SESSION_START", "SIM_SWAP", "TRANSFER",
}
MONEY_IN = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_OUT = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
OUT4 = ["TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"]
DECISIONS = {"APPROVE", "HOLD", "DECLINE"}
REASONS = {"ACCOUNT_TAKEOVER", "MULE_ACTIVITY", "SOCIAL_ENGINEERING_SCAM",
           "CARD_TESTING", "DORMANT_REACTIVATION", "NONE"}
SEVERITY = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}
OPS = {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}
ACK = {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}

TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+06:00$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# ---------------------------------------------------------------------------
# Feature table (Rule Language section 2)
# key: which field must match the current event
# kind: count | sum | max | distinct | last | mins_since
# ---------------------------------------------------------------------------
KEYS = {
    "account": ("account_id",),
    "customer": ("customer", "id"),
    "card": ("card_id",),
    "device": ("device_id",),
    "payee": ("counterparty", "account_id"),
}


def F(kind, types, key, window=None, inc=False, filt=None, field=None, empty=0):
    return dict(kind=kind, types=types, key=key, window=window, inc=inc,
                filt=filt, field=field, empty=empty)


def fail_login(e):
    return e.get("success") is False


def amount_ge_10000(e):
    a = e.get("amount")
    return is_int(a) and a >= 10000


def amount_le_100(e):
    a = e.get("amount")
    return is_int(a) and a <= 100


def first_seen_null(e):
    return (e.get("counterparty") or {}).get("first_seen") is None


def ok_login(e):
    return e.get("success") is True


FEATURES = {
    "f.agents_90m": F("distinct", ["MFS_CASHOUT"], "account", 90, True, field=("agent_id",)),
    "f.bills_20m": F("count", ["BILL_PAY"], "account", 20),
    "f.card_30m": F("count", ["CARD_TXN"], "card", 30),
    "f.card_cnt_5m": F("count", ["CARD_TXN"], "card", 5),
    "f.card_count_10m": F("count", ["CARD_TXN"], "card", 10),
    "f.card_max_120m": F("max", ["CARD_TXN"], "card", 120, True, field=("amount",), empty=None),
    "f.card_max_30m": F("max", ["CARD_TXN"], "card", 30, False, field=("amount",), empty=None),
    "f.card_txn_15m": F("count", ["CARD_TXN"], "card", 15),
    "f.cash_count_60m": F("count", ["MFS_CASHOUT"], "customer", 60),
    "f.cash_max_45m": F("max", ["MFS_CASHOUT"], "account", 45, False, field=("amount",), empty=None),
    "f.cashouts_10m": F("count", ["MFS_CASHOUT"], "account", 10),
    "f.cp_senders_30m": F("distinct", ["TRANSFER"], "payee", 30, True, field=("account_id",)),
    "f.cust_amt_60m": F("sum", ["TRANSFER", "LOGIN"], "customer", 60, field=("amount",)),
    "f.dev_big_60m": F("count", ["TRANSFER", "MFS_CASHOUT"], "device", 60, filt=amount_ge_10000),
    "f.dev_fail_30m": F("count", ["LOGIN"], "device", 30, filt=fail_login),
    "f.dev_people_60m": F("distinct", ["LOGIN", "TRANSFER"], "device", 60, field=("customer", "id")),
    "f.devices_60m": F("distinct", ["LOGIN"], "customer", 60, field=("device_id",)),
    "f.failed_25m": F("count", ["LOGIN"], "customer", 25, filt=fail_login),
    "f.last_memo": F("last", ["TRANSFER"], "account", field=("memo",), empty=None),
    "f.last_out_memo": F("last", ["TRANSFER", "MFS_CASHOUT"], "account", field=("memo",), empty=None),
    "f.last_reset_method": F("last", ["PASSWORD_RESET"], "customer", field=("method",), empty=None),
    "f.mins_since_device_change": F("mins_since", ["DEVICE_CHANGE"], "customer", empty=None),
    "f.mins_since_fail": F("mins_since", ["LOGIN"], "customer", filt=fail_login, empty=None),
    "f.mins_since_login": F("mins_since", ["LOGIN"], "customer", filt=ok_login, empty=None),
    "f.mins_since_out": F("mins_since", OUT4, "account", empty=None),
    "f.mins_since_reset": F("mins_since", ["PASSWORD_RESET"], "customer", empty=None),
    "f.mins_since_sim_swap": F("mins_since", ["SIM_SWAP"], "customer", empty=None),
    "f.new_device": F("last", ["DEVICE_CHANGE"], "customer", field=("new_device_id",), empty=None),
    "f.out_cnt_60m": F("count", OUT4, "account", 60),
    "f.out_new_sum_90m": F("sum", ["TRANSFER"], "account", 90, filt=first_seen_null, field=("amount",)),
    "f.out_sum_30m_inc": F("sum", OUT4, "account", 30, True, field=("amount",)),
    "f.payers_60m": F("distinct", ["TRANSFER"], "payee", 60, False, field=("account_id",)),
    "f.senders_15m": F("distinct", ["TRANSFER"], "payee", 15, True, field=("account_id",)),
    "f.senders_to_cp_60m": F("distinct", ["TRANSFER"], "payee", 60, True, field=("account_id",)),
    "f.small_card_10m": F("count", ["CARD_TXN"], "card", 10, filt=amount_le_100),
    "f.tr_max_60m": F("max", ["TRANSFER"], "account", 60, False, field=("amount",), empty=None),
}
for n in (20, 30, 45, 60):
    FEATURES[f"f.failed_logins_{n}m"] = F("count", ["LOGIN"], "customer", n, filt=fail_login)
for n in (10, 15, 20, 25, 30):
    FEATURES[f"f.out_count_{n}m"] = F("count", OUT4, "account", n)
for n in (15, 30, 60, 90):
    FEATURES[f"f.out_sum_{n}m"] = F("sum", OUT4, "account", n, field=("amount",))

BUILTINS = {
    "account.balance", "txn.hour", "txn.geo_is_home", "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new", "counterparty.first_seen_days", "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def get_path(obj, path):
    cur = obj
    for p in path:
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur


def parse_ts(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S%z")


def err(status, code):
    return status, {"error": code}


def canon(payload):
    p = dict(payload)
    p.pop("received_at", None)  # network metadata, not part of the event
    return json.dumps(p, sort_keys=True, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Validation (Problem Statement 8.4)
# ---------------------------------------------------------------------------
class Invalid(Exception):
    def __init__(self, code):
        self.code = code


def need(obj, key):
    if key not in obj or obj[key] is None:
        raise Invalid("MISSING_FIELD")
    return obj[key]


def need_str(obj, key):
    v = need(obj, key)
    if not isinstance(v, str):
        raise Invalid("INVALID_FIELD")
    return v


def need_int(obj, key, positive=False, nonneg=False):
    v = need(obj, key)
    if not is_int(v):
        raise Invalid("INVALID_FIELD")
    if positive and v <= 0:
        raise Invalid("INVALID_FIELD")
    if nonneg and v < 0:
        raise Invalid("INVALID_FIELD")
    return v


def need_obj(obj, key):
    v = need(obj, key)
    if not isinstance(v, dict):
        raise Invalid("INVALID_FIELD")
    return v


def need_enum(obj, key, allowed):
    v = need(obj, key)
    if not isinstance(v, str) or v not in allowed:
        raise Invalid("INVALID_FIELD")
    return v


def need_ts(obj, key):
    v = need_str(obj, key)
    if not TS_RE.match(v):
        raise Invalid("INVALID_FIELD")
    try:
        parse_ts(v)
    except ValueError:
        raise Invalid("INVALID_FIELD")
    return v


def check_customer(e):
    c = need_obj(e, "customer")
    need_str(c, "id")
    need_enum(c, "segment", {"STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"})
    need_enum(c, "age_band", {"18-25", "26-35", "36-45", "46-59", "60+"})
    need_int(c, "account_age_days", nonneg=True)
    need_int(c, "last_active_days", nonneg=True)
    need_int(c, "avg_monthly_out", nonneg=True)
    need_str(c, "home_geo")


def check_money(e):
    check_customer(e)
    need_str(e, "account_id")
    need_int(e, "amount", positive=True)


def check_memo(e):
    if "memo" in e and e["memo"] is not None and not isinstance(e["memo"], str):
        raise Invalid("INVALID_FIELD")


def validate_fields(e):
    t = e["type"]
    if t == "SESSION_START":
        cfg = need_obj(e, "config")
        need_ts(cfg, "night_start")
        need_ts(cfg, "night_end")
        need_int(cfg, "hold_capacity_per_hour", nonneg=True)
        need_int(cfg, "gap_timeout_ms", nonneg=True)
        accts = need(cfg, "accounts")
        if not isinstance(accts, list):
            raise Invalid("INVALID_FIELD")
        for a in accts:
            if not isinstance(a, dict):
                raise Invalid("INVALID_FIELD")
            need_str(a, "account_id")
            need_str(a, "customer_id")
            need_int(a, "balance")
        need_obj(cfg, "rules")
    elif t == "RULES_UPDATE":
        need_obj(e, "rules")
    elif t == "ANALYST_VERDICT":
        need_int(e, "ref_seq", positive=True)
        need_enum(e, "verdict", {"FRAUD", "LEGIT"})
    elif t == "BENEFICIARY_ADD":
        check_customer(e)
        b = need_obj(e, "beneficiary")
        need_str(b, "account_id")
        need_str(b, "bank")
        need_str(b, "name")
    elif t == "BILL_PAY":
        check_money(e)
        need_str(e, "biller_category")
    elif t == "CARD_TXN":
        check_money(e)
        need_str(e, "card_id")
        m = need_obj(e, "merchant")
        need_str(m, "id")
        need_str(m, "category")
        need_str(m, "country")
        need_enum(e, "entry_mode", {"ONLINE", "POS"})
    elif t == "DEVICE_CHANGE":
        check_customer(e)
        need_str(e, "old_device_id")
        need_str(e, "new_device_id")
    elif t == "LOGIN":
        check_customer(e)
        need_str(e, "device_id")
        need_str(e, "geo")
        v = need(e, "success")
        if not isinstance(v, bool):
            raise Invalid("INVALID_FIELD")
    elif t == "MFS_CASHOUT":
        check_money(e)
        need_str(e, "agent_id")
        need_str(e, "geo")
        check_memo(e)
    elif t == "PASSWORD_RESET":
        check_customer(e)
        need_str(e, "device_id")
        need_str(e, "method")
    elif t in ("REMITTANCE_IN",):
        check_money(e)
        need_str(e, "source_country")
    elif t == "SALARY_CREDIT":
        check_money(e)
        need_str(e, "source")
    elif t == "SIM_SWAP":
        check_customer(e)
    elif t == "TRANSFER":
        check_money(e)
        need_enum(e, "rail", {"NPSB", "BEFTN", "RTGS", "INTERNAL"})
        need_str(e, "device_id")
        need_str(e, "geo")
        cp = need_obj(e, "counterparty")
        need_str(cp, "account_id")
        need_str(cp, "bank")
        need_str(cp, "name")
        if "first_seen" not in cp:
            raise Invalid("MISSING_FIELD")
        fs = cp["first_seen"]
        if fs is not None:
            if not isinstance(fs, str) or not DATE_RE.match(fs):
                raise Invalid("INVALID_FIELD")
            try:
                date.fromisoformat(fs)
            except ValueError:
                raise Invalid("INVALID_FIELD")
        check_memo(e)


# ---------------------------------------------------------------------------
# Rule compiler: English -> exact rules, with an LLM
# ---------------------------------------------------------------------------
def describe_feature(name, d):
    keyname = {"account": "same account (account_id)", "customer": "same customer (customer.id)",
               "card": "same card (card_id)", "device": "same device (device_id)",
               "payee": "same payee account (counterparty.account_id)"}[d["key"]]
    types = "/".join(d["types"])
    win = f" in the {d['window']} minutes before this event" if d["window"] else ""
    cur = "; the current event ALSO counts" if d["inc"] else "; current event does not count"
    filt = ""
    if d["filt"] is fail_login:
        filt = " that FAILED (success=false)"
    elif d["filt"] is ok_login:
        filt = " that SUCCEEDED (success=true)"
    elif d["filt"] is amount_ge_10000:
        filt = " with amount at least 10000"
    elif d["filt"] is amount_le_100:
        filt = " with amount at most 100"
    elif d["filt"] is first_seen_null:
        filt = " to payees never paid before (first_seen null)"
    k = d["kind"]
    fld = ".".join(d["field"]) if d["field"] else ""
    if k == "count":
        what = f"number of earlier {types}{filt} of the {keyname}{win}{cur}"
    elif k == "sum":
        what = f"sum of amount over earlier {types}{filt} of the {keyname}{win}{cur}"
    elif k == "max":
        what = f"largest amount among earlier {types} of the {keyname}{win}{cur}"
    elif k == "distinct":
        what = f"number of different {fld} among earlier {types} of the {keyname}{win}{cur}"
    elif k == "last":
        what = f"the {fld} of the latest earlier {types} of the {keyname}"
    else:
        what = f"whole minutes since the latest earlier {types}{filt} of the {keyname}"
    return f"{name}: {what}"


BUILTIN_DOC = """account.balance: what the customer could still spend from the account just before this event (integer)
txn.hour: hour on a Dhaka clock when the event happened, 0-23 (integer)
txn.geo_is_home: whether the event's geo is exactly the customer's home_geo (boolean)
txn.amount_pct_of_monthly_avg: floor(amount*100/max(1,avg_monthly_out)) (integer)
counterparty.is_new: whether this is a transfer to a payee this customer has never paid before (boolean)
counterparty.first_seen_days: how many days ago the customer first paid this payee (integer)
counterparty.confirmed_fraud: whether the bank's analysts have confirmed this payee as a fraudster (boolean)
counterparty.mins_since_beneficiary_add: full minutes since this customer last added this payee as a beneficiary (integer)"""

EVENT_DOC = """event.type (LOGIN, DEVICE_CHANGE, SIM_SWAP, PASSWORD_RESET, BENEFICIARY_ADD, TRANSFER, MFS_CASHOUT, CARD_TXN (card payment), BILL_PAY, SALARY_CREDIT, REMITTANCE_IN, ANALYST_VERDICT), event.amount, event.account_id,
event.customer.id, event.customer.segment (STUDENT, SALARIED, BUSINESS, ELDERLY, EXPAT_FAMILY, GENERAL), event.customer.age_band (18-25, 26-35, 36-45, 46-59, 60+),
event.customer.account_age_days, event.customer.last_active_days, event.customer.avg_monthly_out, event.customer.home_geo,
event.geo, event.device_id, event.rail (NPSB, BEFTN, RTGS, INTERNAL), event.memo, event.counterparty.account_id, event.counterparty.bank,
event.counterparty.name, event.counterparty.first_seen, event.agent_id, event.card_id, event.merchant.id, event.merchant.category,
event.merchant.country, event.entry_mode (ONLINE, POS), event.biller_category, event.source, event.source_country, event.success,
event.old_device_id, event.new_device_id, event.method, event.beneficiary.account_id, event.beneficiary.bank, event.beneficiary.name,
event.ref_seq, event.verdict (FRAUD, LEGIT)"""

SYSTEM_PROMPT = f"""You compile bank fraud rules spoken in English into an exact JSON rule language. Output JSON only.

Compiled rule: {{"id": str, "when": condition, "then": {{"decision": "APPROVE"|"HOLD"|"DECLINE", "reason": REASON, "freeze": bool}}, "stop": bool}}
condition: {{"fact": keyword, "op": op, "value": v}} | {{"all": [conditions]}} | {{"any": [conditions]}} | {{"not": condition}}
ops: eq, neq ("is not equal to", "is something other than"), gt ("more than X"), gte ("X or more", "at least X"), lt ("less than X"), lte ("X or less", "no more than X"),
in ("is one of"), not_in ("is none of"), contains_any ("contains any of these, ignoring case"; value = list of strings), is_missing ("is missing or null"; value null).
"it is not the case that ..." -> {{"not": ...}} over the whole group it covers.
REASON: ACCOUNT_TAKEOVER ("account takeover"), MULE_ACTIVITY ("mule activity"), SOCIAL_ENGINEERING_SCAM ("social engineering scam"), CARD_TESTING ("card testing"), DORMANT_REACTIVATION ("dormant reactivation"), NONE ("no fraud reason").
freeze true only if the text says "freeze the account". stop true if "don't check any further rules", false if "keep checking the rest".
Numbers exactly as written. Quoted strings exactly as written (case, spaces, Bangla kept). Booleans true/false. If the text names a type ("the number 1", "the string \\"7000\\""), use that JSON type literally.
Plain words for enums map to the exact enum value ("elderly customers" -> event.customer.segment eq "ELDERLY", "aged 60 or more" -> event.customer.age_band eq "60+", "sent by RTGS" -> event.rail eq "RTGS").
Keep every part of the condition and add nothing. Do not add an event.type check unless the text explicitly asks about the event type separately from a keyword whose meaning already implies it.
"Outgoing payments (transfers, MFS cash-outs, card payments or bill payments)" means the four types TRANSFER, MFS_CASHOUT, CARD_TXN, BILL_PAY.
If the text refers to something not defined below (e.g. a risk score, or a window length that does not exist for that feature), use fact "UNDEFINED.<short_name>" (it reads as missing). Never substitute a nearby window.

KEYWORDS (fact names):
Event fields: {EVENT_DOC}
Built-in facts:
{BUILTIN_DOC}
Features (computed from the night's history):
{chr(10).join(describe_feature(n, d) for n, d in sorted(FEATURES.items()))}

EXAMPLE
Text: "If the customer has failed to log in 2 or more times in the 45 minutes before this event, and their SIM was swapped 60 minutes ago or less, hold it for the analysts as an account takeover, and keep checking the rest."
-> {{"id":"R-ATO-03","when":{{"all":[{{"fact":"f.failed_logins_45m","op":"gte","value":2}},{{"fact":"f.mins_since_sim_swap","op":"lte","value":60}}]}},"then":{{"decision":"HOLD","reason":"ACCOUNT_TAKEOVER","freeze":false}},"stop":false}}
Text: "If the customer's SIM was swapped 60 minutes ago or less, and it's a transfer to a payee they have never paid before, and on top of both of those either the amount is 50000 Taka or more or the account has already sent 1 or more outgoing payments (transfers, MFS cash-outs, card payments or bill payments) in the 10 minutes before this one, then decline it as an account takeover, freeze the account, and don't check any further rules."
-> {{"id":"R-ATO-02","when":{{"all":[{{"fact":"f.mins_since_sim_swap","op":"lte","value":60}},{{"fact":"counterparty.is_new","op":"eq","value":true}},{{"any":[{{"fact":"event.amount","op":"gte","value":50000}},{{"fact":"f.out_count_10m","op":"gte","value":1}}]}}]}},"then":{{"decision":"DECLINE","reason":"ACCOUNT_TAKEOVER","freeze":true}},"stop":true}}

Answer format: {{"rules": [compiled rule, ...]}} with one compiled rule per input rule, same ids."""

COMPILE_CACHE = {}  # rule text -> compiled {when, then, stop}


def check_condition(c, depth=0):
    if depth > 8 or not isinstance(c, dict):
        return False
    if "all" in c:
        return isinstance(c["all"], list) and all(check_condition(x, depth + 1) for x in c["all"])
    if "any" in c:
        return isinstance(c["any"], list) and all(check_condition(x, depth + 1) for x in c["any"])
    if "not" in c:
        return check_condition(c["not"], depth + 1)
    return isinstance(c.get("fact"), str) and c.get("op") in OPS


def clean_compiled(r):
    when = r.get("when")
    then = r.get("then") or {}
    if not check_condition(when):
        raise ValueError("bad condition")
    dec = then.get("decision")
    rea = then.get("reason")
    if dec not in DECISIONS or rea not in REASONS:
        raise ValueError("bad outcome")
    freeze = bool(then.get("freeze", False)) and dec == "DECLINE"
    stop = r.get("stop")
    if not isinstance(stop, bool):
        raise ValueError("bad stop")
    return {"when": when, "then": {"decision": dec, "reason": rea, "freeze": freeze}, "stop": stop}


NO_THINKING_LEVEL = set()  # models that rejected thinkingLevel


async def call_llm(user_text, timeout, model=None):
    """model is 'gemini-...' or 'groq:<model>' / 'openai:<model>'."""
    model = model or os.environ.get("LLM_MODEL", "gemini-2.5-flash")
    async with httpx.AsyncClient(timeout=timeout) as client:
        if ":" not in model:
            key = os.environ.get("LLM_API_KEY", "")
            gen = {"temperature": 0, "responseMimeType": "application/json"}
            if "2.5" in model:
                gen["thinkingConfig"] = {"thinkingBudget": 0}
            elif model not in NO_THINKING_LEVEL:
                gen["thinkingConfig"] = {"thinkingLevel": os.environ.get("LLM_THINKING", "minimal")}
            body = {"systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                    "contents": [{"role": "user", "parts": [{"text": user_text}]}],
                    "generationConfig": gen}
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            r = await client.post(url, headers={"x-goog-api-key": key}, json=body)
            if r.status_code == 400 and "thinking" in r.text.lower() and "thinkingConfig" in gen:
                NO_THINKING_LEVEL.add(model)
                gen.pop("thinkingConfig")
                r = await client.post(url, headers={"x-goog-api-key": key}, json=body)
            if r.status_code != 200:
                raise RuntimeError(f"Gemini HTTP {r.status_code} model={model}: {r.text[:400]}")
            parts = r.json()["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts if not p.get("thought"))
        else:
            prov, name = model.split(":", 1)
            if prov == "groq":
                base = "https://api.groq.com/openai/v1"
                key = os.environ.get("GROQ_API_KEY", "")
            else:
                base = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1")
                key = os.environ.get("OPENAI_API_KEY", "")
            req = {"model": name, "temperature": 0,
                   "response_format": {"type": "json_object"},
                   "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                                {"role": "user", "content": user_text}]}
            if "gpt-oss" in name:
                req["reasoning_effort"] = "low"
            r = await client.post(f"{base}/chat/completions",
                                  headers={"Authorization": f"Bearer {key}"}, json=req)
            if r.status_code != 200:
                raise RuntimeError(f"LLM HTTP {r.status_code} model={model}: {r.text[:400]}")
            text = r.json()["choices"][0]["message"]["content"]
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{"):]
    return json.loads(text)


def model_list():
    models = [m.strip() for m in (os.environ.get("LLM_MODEL", "gemini-2.5-flash") + "," +
              os.environ.get("LLM_FALLBACK_MODELS", "")).split(",") if m.strip()]
    if os.environ.get("GROQ_API_KEY") and not any(m.startswith("groq:") for m in models):
        models.append("groq:" + os.environ.get("GROQ_MODEL", "openai/gpt-oss-120b"))
    return models


async def try_model(rule, model, deadline):
    loop = asyncio.get_event_loop()
    user = "Compile these rules:\n" + json.dumps(
        [{"id": rule["id"], "text": rule["text"]}], ensure_ascii=False)
    while loop.time() < deadline - 0.5:
        try:
            t0 = loop.time()
            out = await call_llm(user, deadline - loop.time() - 0.2, model)
            print(f"LLM {model} answered in {loop.time() - t0:.1f}s")
            items = [x for x in out.get("rules", []) if isinstance(x, dict)] if isinstance(out, dict) else []
            if not items and isinstance(out, dict) and "when" in out:
                items = [out]
            if items:
                return clean_compiled(items[0])
            print("LLM gave no rule:", str(out)[:300])
        except Exception as ex:
            msg = repr(ex)
            print(f"LLM compile error ({model}):", msg[:500])
            if "HTTP 404" in msg or "HTTP 429" in msg or "HTTP 401" in msg or "HTTP 403" in msg:
                return None  # retrying this model now cannot help
            await asyncio.sleep(0.5)
    return None


async def compile_one(rule, deadline):
    """Race every configured model; the first valid translation wins."""
    tasks = [asyncio.create_task(try_model(rule, m, deadline)) for m in model_list()]
    result = None
    for fut in asyncio.as_completed(tasks):
        try:
            res = await fut
        except Exception:
            res = None
        if res is not None:
            result = res
            break
    for t in tasks:
        t.cancel()
    return result


async def compile_ruleset(rs):
    """Return list of compiled rules (enabled only, sorted), or raise."""
    rules = rs.get("rules") or []
    todo = [r for r in rules if r.get("enabled") and r.get("text") not in COMPILE_CACHE]
    loop = asyncio.get_event_loop()
    deadline = loop.time() + 7.2
    if todo:
        results = await asyncio.gather(*[compile_one(r, deadline) for r in todo])
        for r, c in zip(todo, results):
            if c is not None:
                COMPILE_CACHE[r["text"]] = c
    missing = [r["id"] for r in todo if r["text"] not in COMPILE_CACHE]
    if missing:
        print("compilation failed for", missing)
        raise RuntimeError("compilation failed")
    compiled = []
    for r in rules:
        if not r.get("enabled"):
            continue
        c = COMPILE_CACHE[r["text"]]
        compiled.append({"id": r["id"], "priority": r["priority"], **c})
    compiled.sort(key=lambda x: (x["priority"], x["id"]))
    return compiled


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------
def same_type(a, b):
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool)
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return True
    return type(a) == type(b)


def is_num(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def norm(s):
    return unicodedata.normalize("NFC", s).lower()


def eval_leaf(op, fact, value):
    if op == "is_missing":
        return fact is None
    if fact is None:
        return False
    if op in ("eq", "neq"):
        if not same_type(fact, value):
            return False
        return (fact == value) if op == "eq" else (fact != value)
    if op in ("gt", "gte", "lt", "lte"):
        if not (is_num(fact) and is_num(value)):
            return False
        return {"gt": fact > value, "gte": fact >= value, "lt": fact < value, "lte": fact <= value}[op]
    if op in ("in", "not_in"):
        if not isinstance(value, list):
            return False
        hit = any(same_type(fact, v) and fact == v for v in value)
        return hit if op == "in" else not hit
    if op == "contains_any":
        if not isinstance(fact, str) or not isinstance(value, list):
            return False
        f = norm(fact)
        return any(isinstance(v, str) and norm(v) in f for v in value)
    return False


def eval_cond(c, get):
    if "all" in c:
        return all(eval_cond(x, get) for x in c["all"])
    if "any" in c:
        return any(eval_cond(x, get) for x in c["any"])
    if "not" in c:
        return not eval_cond(c["not"], get)
    return eval_leaf(c["op"], get(c["fact"]), c.get("value"))


def facts_read(c, out):
    if "all" in c:
        for x in c["all"]:
            facts_read(x, out)
    elif "any" in c:
        for x in c["any"]:
            facts_read(x, out)
    elif "not" in c:
        facts_read(c["not"], out)
    else:
        out.append(c["fact"])


# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
class Session:
    def __init__(self, sid):
        self.sid = sid
        self.lock = asyncio.Lock()
        self.started = False
        self.config = None
        self.balances = {}
        self.frozen = set()
        self.rules = None            # list of compiled rules, or None
        self.default = {"decision": "APPROVE", "reason": "NONE"}
        self.stored = {}             # seq -> (canon, status, body)
        self.events = {}             # seq -> processed event (for verdicts)
        self.pending = {}            # seq -> (canon, event, future)
        self.given_up = set()
        self.next_seq = 1
        self.history = []            # list of (dt, event)
        self.holds = {}              # seq -> {account, amount, open, to}
        self.hold_used = {}          # "YYYY-MM-DDTHH" -> count
        self.fraud_payees = set()
        self.timer_target = None
        self.gap_ms = 1500


SESSIONS = {}


# ---------------------------------------------------------------------------
# Facts and features
# ---------------------------------------------------------------------------
def key_value(e, key):
    v = get_path(e, KEYS[key])
    return v


def compute_feature(sess, name, e, t):
    d = FEATURES[name]
    kv = key_value(e, d["key"])
    if kv is None:
        return None
    cands = []
    for (dt, h) in sess.history:
        if h["type"] not in d["types"]:
            continue
        hv = key_value(h, d["key"])
        if hv is None or not (same_type(hv, kv) and hv == kv):
            continue
        if d["filt"] and not d["filt"](h):
            continue
        if d["window"] is not None:
            secs = (t - dt).total_seconds()
            if secs < 0 or secs > d["window"] * 60:
                continue
        cands.append((dt, h))
    if d["inc"] and e["type"] in d["types"] and (not d["filt"] or d["filt"](e)):
        cands.append((t, e))
    k = d["kind"]
    if k == "count":
        return len(cands)
    if k == "sum":
        return sum(h["amount"] for _, h in cands if is_int(h.get("amount")))
    if k == "max":
        vals = [h["amount"] for _, h in cands if is_int(h.get("amount"))]
        return max(vals) if vals else None
    if k == "distinct":
        return len({(type(v).__name__, json.dumps(v)) for v in
                    (get_path(h, d["field"]) for _, h in cands) if v is not None})
    if not cands:
        return None
    dt, h = cands[-1]
    if k == "last":
        return get_path(h, d["field"])
    if k == "mins_since":
        return int((t - dt).total_seconds() // 60)
    return None


def compute_builtin(sess, name, e, t, avail_before):
    typ = e["type"]
    out = typ in MONEY_OUT
    if name == "account.balance":
        return avail_before if out else None
    if name == "txn.hour":
        return t.hour if out else None
    if name == "txn.geo_is_home":
        if not out or e.get("geo") is None:
            return None
        return e.get("geo") == get_path(e, ("customer", "home_geo"))
    if name == "txn.amount_pct_of_monthly_avg":
        if not out:
            return None
        avg = get_path(e, ("customer", "avg_monthly_out")) or 0
        return (e["amount"] * 100) // max(1, avg)
    if typ != "TRANSFER":
        return None
    cp = e.get("counterparty") or {}
    if name == "counterparty.is_new":
        return cp.get("first_seen") is None
    if name == "counterparty.first_seen_days":
        fs = cp.get("first_seen")
        if fs is None:
            return None
        return (t.date() - date.fromisoformat(fs)).days
    if name == "counterparty.confirmed_fraud":
        return cp.get("account_id") in sess.fraud_payees
    if name == "counterparty.mins_since_beneficiary_add":
        cid = get_path(e, ("customer", "id"))
        last = None
        for dt, h in sess.history:
            if (h["type"] == "BENEFICIARY_ADD" and get_path(h, ("customer", "id")) == cid
                    and get_path(h, ("beneficiary", "account_id")) == cp.get("account_id")):
                last = dt
        if last is None:
            return None
        return int((t - last).total_seconds() // 60)
    return None


def fact_getter(sess, e, t, avail_before):
    cache = {}

    def get(name):
        if name in cache:
            return cache[name]
        if name.startswith("event."):
            v = get_path(e, name[len("event."):].split("."))
            if isinstance(v, (dict, list)):
                v = None if isinstance(v, list) else v
        elif name in FEATURES:
            v = compute_feature(sess, name, e, t)
        elif name in BUILTINS:
            v = compute_builtin(sess, name, e, t, avail_before)
        else:
            v = None
        cache[name] = v
        return v
    return get


# ---------------------------------------------------------------------------
# Processing one event (already in order)
# ---------------------------------------------------------------------------
def money_body(decision, reasons, matched, actions, balance, facts, explanation):
    return {"decision": decision, "reason_codes": reasons, "matched_rules": matched,
            "actions": actions, "balance_after": balance, "facts": facts,
            "explanation": explanation}


async def process(sess, e):
    typ = e["type"]
    t = parse_ts(e["ts"])
    status, body = 200, dict(ACK)

    if typ == "SESSION_START":
        cfg = e["config"]
        sess.config = cfg
        sess.gap_ms = cfg["gap_timeout_ms"]
        sess.balances = {a["account_id"]: a["balance"] for a in cfg["accounts"]}
        sess.default = cfg["rules"].get("default") or sess.default
        try:
            sess.rules = await compile_ruleset(cfg["rules"])
        except Exception:
            sess.rules = None
            status, body = 422, {"error": "COMPILATION_FAILED"}
    elif typ == "RULES_UPDATE":
        try:
            compiled = await compile_ruleset(e["rules"])
            sess.rules = compiled
            sess.default = e["rules"].get("default") or sess.default
        except Exception:
            status, body = 422, {"error": "COMPILATION_FAILED"}
    elif typ == "ANALYST_VERDICT":
        ref = e["ref_seq"]
        h = sess.holds.get(ref)
        if h and h["open"]:
            h["open"] = False
            if e["verdict"] == "FRAUD":
                sess.balances[h["account"]] += h["amount"]
            elif h["to"]:
                sess.balances[h["to"]] += h["amount"]
        ref_ev = sess.events.get(ref)
        if e["verdict"] == "FRAUD" and ref_ev and ref_ev["type"] == "TRANSFER":
            sess.fraud_payees.add(ref_ev["counterparty"]["account_id"])
    elif typ in MONEY_IN:
        acc = e["account_id"]
        sess.balances[acc] += e["amount"]
        body = money_body("APPROVE", ["NONE"], [], [], sess.balances[acc], {},
                          f"APPROVE: incoming {typ} of {e['amount']} credited.")
    elif typ in MONEY_OUT:
        body = decide_out(sess, e, t)

    sess.history.append((t, e))
    sess.events[e["seq"]] = e
    return status, body


def decide_out(sess, e, t):
    acc = e["account_id"]
    amt = e["amount"]
    avail = sess.balances[acc]
    if acc in sess.frozen:
        return money_body("DECLINE", ["ACCOUNT_FROZEN"], [], [], avail, {},
                          "DECLINE: the source account is frozen.")
    if avail < amt:
        return money_body("DECLINE", ["INSUFFICIENT_FUNDS"], [], [], avail, {},
                          f"DECLINE: available balance {avail} is lower than {amt}.")

    get = fact_getter(sess, e, t, avail)
    rules = sess.rules or []
    # facts every enabled rule reads (not event.* fields, not unknown names)
    names = []
    for r in rules:
        facts_read(r["when"], names)
    facts = {}
    for n in names:
        if n in FEATURES or n in BUILTINS:
            facts[n] = get(n)

    matched = []
    for r in rules:
        if eval_cond(r["when"], get):
            matched.append(r)
            if r["stop"]:
                break

    if matched:
        decision = max((r["then"]["decision"] for r in matched), key=lambda d: SEVERITY[d])
        reasons = []
        for r in matched:
            rc = r["then"]["reason"]
            if rc != "NONE" and rc not in reasons:
                reasons.append(rc)
        if not reasons:
            reasons = ["NONE"]
    else:
        decision = sess.default.get("decision", "APPROVE")
        reasons = [sess.default.get("reason", "NONE")]
    matched_ids = [r["id"] for r in matched]

    # step 5: hold capacity
    hour = e["ts"][:13]
    if decision == "HOLD":
        cap = sess.config["hold_capacity_per_hour"]
        if sess.hold_used.get(hour, 0) >= cap:
            decision = "APPROVE"
            reasons = ["HOLD_CAPACITY_EXCEEDED"]
        else:
            sess.hold_used[hour] = sess.hold_used.get(hour, 0) + 1

    # step 6: freeze
    actions = []
    if decision == "DECLINE" and any(r["then"]["decision"] == "DECLINE" and r["then"]["freeze"]
                                     for r in matched):
        actions = [{"type": "FREEZE", "account_id": acc}]
        sess.frozen.add(acc)

    # step 7: money
    to = None
    if e["type"] == "TRANSFER" and e["rail"] == "INTERNAL":
        to = e["counterparty"]["account_id"]
    if decision == "APPROVE":
        sess.balances[acc] -= amt
        if to:
            sess.balances[to] += amt
    elif decision == "HOLD":
        sess.balances[acc] -= amt
        sess.holds[e["seq"]] = {"account": acc, "amount": amt, "open": True, "to": to}

    if matched_ids:
        why = f"{decision} by {', '.join(matched_ids)} ({', '.join(reasons)})"
    else:
        why = f"{decision} by default ({', '.join(reasons)})"
    if facts:
        why += "; facts: " + ", ".join(f"{k}={json.dumps(v)}" for k, v in facts.items())
    return money_body(decision, reasons, matched_ids, actions, sess.balances[acc], facts, why + ".")


# ---------------------------------------------------------------------------
# Ordering: buffer out-of-order events, give up on gaps after gap_timeout_ms
# ---------------------------------------------------------------------------
async def drain(sess):
    while sess.next_seq in sess.pending:
        seq = sess.next_seq
        c, e, fut = sess.pending.pop(seq)
        try:
            status, body = await process(sess, e)
        except Exception as ex:
            print("processing error", repr(ex))
            status, body = 200, dict(ACK)
        sess.stored[seq] = (c, status, body)
        sess.next_seq += 1
        if not fut.done():
            fut.set_result((status, body))


def ensure_timer(sess):
    if sess.pending and sess.next_seq not in sess.pending and sess.timer_target != sess.next_seq:
        sess.timer_target = sess.next_seq
        asyncio.create_task(gap_timer(sess, sess.next_seq))


async def gap_timer(sess, target):
    await asyncio.sleep(sess.gap_ms / 1000)
    async with sess.lock:
        if sess.timer_target == target:
            sess.timer_target = None
        if sess.next_seq == target and target not in sess.pending:
            sess.given_up.add(target)
            sess.next_seq += 1
            await drain(sess)
        ensure_timer(sess)


async def handle(payload):
    if not isinstance(payload, dict):
        return err(400, "MALFORMED_JSON")
    try:
        sid = need_str(payload, "session_id")
        seq = need_int(payload, "seq", positive=True)
        typ = need_str(payload, "type")
        if typ not in EVENT_TYPES:
            raise Invalid("UNKNOWN_TYPE")
        need_ts(payload, "ts")
        need_ts(payload, "received_at")
    except Invalid as ex:
        return err(400, ex.code)

    sess = SESSIONS.get(sid)
    if typ != "SESSION_START" and (sess is None or not sess.started):
        return err(400, "UNKNOWN_SESSION")
    try:
        validate_fields(payload)
    except Invalid as ex:
        return err(400, ex.code)
    if typ in MONEY_IN or typ in MONEY_OUT:
        if payload["account_id"] not in sess.balances:
            return err(400, "UNKNOWN_ACCOUNT")
        if typ == "TRANSFER" and payload["rail"] == "INTERNAL" \
                and payload["counterparty"]["account_id"] not in sess.balances:
            return err(400, "UNKNOWN_ACCOUNT")

    if sess is None:
        sess = Session(sid)
        SESSIONS[sid] = sess

    c = canon(payload)
    async with sess.lock:
        if typ == "SESSION_START":
            sess.started = True
        if seq in sess.stored:
            sc, st, body = sess.stored[seq]
            return (st, body) if sc == c else err(409, "PAYLOAD_MISMATCH")
        if seq in sess.pending:
            pc, _, fut = sess.pending[seq]
            if pc != c:
                return err(409, "PAYLOAD_MISMATCH")
        elif seq < sess.next_seq:
            return err(409, "STALE_SEQ")
        else:
            fut = asyncio.get_event_loop().create_future()
            sess.pending[seq] = (c, payload, fut)
            await drain(sess)
            ensure_timer(sess)
    return await fut


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/decide")
async def decide(request: Request):
    raw = await request.body()
    try:
        payload = json.loads(raw)
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})
    status, body = await handle(payload)
    return JSONResponse(status_code=status, content=body)
