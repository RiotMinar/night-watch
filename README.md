# Night Watch: real-time fraud rule engine

Byte City AI Hackathon (RUET CSE Fest 2K27), Mission 01 preliminary.

## What it does
- `GET /health` returns `{"status":"ok"}`.
- `POST /decide` receives one banking event and returns the decision.
- Keeps separate in-memory state for every `session_id`: balances, holds, freezes and event history.
- Puts out-of-order events back in `seq` order, gives up on a missing event after `gap_timeout_ms`, answers duplicates with the stored response, and returns `409 STALE_SEQ` / `409 PAYLOAD_MISMATCH`.
- Translates the English rule texts into exact JSON rules with an LLM (cached per text), then evaluates them deterministically against the keyword table's facts and features.
- Implements the full decision pipeline: money in, frozen account, funds, rules, hold capacity, freeze, apply.

## Tech stack
Python 3, FastAPI, uvicorn, httpx. Hosted on Render (single instance, single worker, because all state is in memory).

## Setup and run
```
pip install -r requirements.txt
export LLM_API_KEY=your_gemini_key
uvicorn main:app --host 0.0.0.0 --port 8000
```
Environment variables:
- `LLM_API_KEY`: Google AI Studio (Gemini) key
- `LLM_MODEL`: main Gemini model, e.g. `gemini-3.5-flash`
- `LLM_FALLBACK_MODELS`: optional comma-separated extra models raced in parallel
- `GROQ_API_KEY`: optional; adds a Groq model (`GROQ_MODEL`, default `llama-3.3-70b-versatile`) to the race

Every rule text is translated by all configured models at the same time; the first valid answer wins and is cached.

## AI models and tools used
- Rule translation at runtime: Google Gemini API (Gemini Flash) and Groq (Llama 3.3 70B).
- Coding assistant: Claude (Anthropic) helped write and test the code.

## Credits
FastAPI, uvicorn and httpx (open-source libraries).
