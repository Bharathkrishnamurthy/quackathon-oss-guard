# Quackathon Submission Checklist

**Deadline:** Jan 1, 2027 · 8:00 PM IST  
**Results:** Jan 4, 2027 (Discord `discord.gg/Xr5tW2kGd7` & Unstop)

## 1. Secret & Repo Hygiene

Run these commands from `quackathon-app/` before pushing to GitHub:

```powershell
git status
git grep -i "produck_api_key"
git grep -i "Bearer "
```

Confirm:
- `.env` and `.agents/mcp_config.json` are NOT tracked by git.
- Only placeholders (`your_key_here`, `YOUR_API_KEY`) appear in tracked files.
- `pytest -v backend\tests\test_workflow.py` passes cleanly.
- `npm run build` succeeds in `frontend/`.
- `README.md` includes setup instructions, architecture diagram, and final APIs used.

## 2. Demo Video Script (Under 3 Minutes)

- **0:00 – 0:25 | The Problem:** What user pain point the app solves and why chaining multiple APIs matters.
- **0:25 – 1:45 | Live Multi-API Workflow:** Click a Sample Prompt in the zero-login UI, show `search` route discovery, 2–3 chained `execute` calls in `TracePanel`, and the aggregated result.
- **1:45 – 2:20 | Reliability & Error Resilience:** Show strict validation / retries / clean degraded fallback state + passing `pytest` output.
- **2:20 – 2:50 | Architecture Recap:** Walk briefly through `schemas.py`, `mcp_client.py`, `workflow.py`, and how Produck MCP stays decoupled and secret-safe.

## 3. Short Written Summary Template

- **Problem:** _[1–2 sentences on what the app solves]_
- **Multi-Service Workflow:** _[Which 2–3+ APIs were discovered via Produck MCP `search` and chained via `execute`]_
- **Reliability & Testing:** _[Timeouts, exponential-backoff retries on 429/5xx, Pydantic validation, secret sanitization, `pytest` coverage]_

## 4. Incognito Verification

- Open your public GitHub repository URL in an Incognito/Private window.
- Open your demo video link in an Incognito/Private window (ensure permissions are public/unlisted, not private).
- Submit before **Jan 1, 2027 · 8:00 PM IST**.
