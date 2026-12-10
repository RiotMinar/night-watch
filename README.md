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
export LLM_API_KEY=your_key            # Google AI Studio (Gemini) key
uvicorn main:app --host 0.0.0.0 --port 8000
```
Optional environment variables:
- `LLM_PROVIDER`: `gemini` (default) or `openai` for any OpenAI-compatible API
- `LLM_MODEL`: model name (default `gemini-2.5-flash`)
- `LLM_BASE_URL`: base URL for the OpenAI-compatible provider (default Groq)

## AI models and tools used
- Rule translation at runtime: Google Gemini API (`gemini-2.5-flash`).
- Coding assistant: Claude (Anthropic) helped write and test the code.

## Credits
FastAPI, uvicorn and httpx (open-source libraries).
