# Quackathon Submission Write-Up

## Project Name
**OSS Supply-Chain & Security Brief** (`quackathon-oss-guard`)

## Links
- **Public GitHub Repo:** https://github.com/Bharathkrishnamurthy/quackathon-oss-guard
- **Demo Video (< 3 min):** https://youtube.com/shorts/e_i_4cSxpDU?si=MCi4e3RlQQb3UZSs

## The Problem
Evaluating whether an open-source dependency is safe to adopt normally forces developers to bounce across GitHub (health & license), OSV (known CVEs), security blogs/search (recent advisories & workarounds), and Hacker News (community sentiment). That fragmentation wastes time and makes risks easy to miss before upgrading or shipping.

## Solution & Working Product
A **zero-login web application** (FastAPI + React/Vite) with one-click package audits (`fastapi/fastapi`, `lodash/lodash`, `django/django`) or any custom `owner/repo` prompt. It returns a clear **0–100 Supply-Chain Health & Risk Scorecard** alongside a transparent **Live Execution Trace Panel** showing every discovered route, HTTP status, attempt count, latency, fallback trigger, and sanitized payload preview.

## Multi-Service Workflow via Produck MCP
All routes are discovered dynamically at runtime using Produck MCP `search({ code })` (`produck.search(query, { provider })`) and executed **concurrently via `asyncio.gather`** using `execute({ code })` (`produck.call({ route_id, ... })`) — requiring **zero third-party API keys**:

| Service | Verified `routeId` | Auth | Role |
|---------|-------------------|------|------|
| `github` | `github:get:/repos/{owner}/{repo}` | `public` | Repo stars, forks, open issues, license, archived flag |
| `exa` | `exa:post:/search` | `instant` | Live semantic fallback triggered automatically if GitHub returns `HTTP 403` / fails |
| `osv` | `osv:post:/v1/query` | `public` | Open-source CVEs / GHSAs, severity ratings, and fixed versions |
| `tavily` | `tavily:post:/search` | `instant` | Live security advisories, CVE guides, and release articles |
| `hackernews` | `hackernews:get:/topstories.json` + `/item/{id}.json` | `public` | Live developer community discussion pulse |

## Verified Proof: Cold Run vs Produck Replay
Measured live via `POST /api/benchmark` on `fastapi/fastapi (PyPI)` (saved in [docs/verified_replay_benchmark.json](verified_replay_benchmark.json)):
- **Cold Run**: `8.56s` (`8,559 ms`) — `1` MCP `search()` call (`4,908 ms`) + parallel `execute()` calls (`github`, `osv`, `tavily`, `hackernews`, all `HTTP 200`).
- **Produck Replay**: **`3.07s` (`3,071 ms`)** — **`0` MCP `search()` calls** (reused verified `routeId`s in `0.05 ms`) + identical live parallel `execute()` calls (all `HTTP 200`).
- **Measured win**: **`64.1%` faster (`2.79×` speedup, `5,489 ms` saved, `1` fewer discovery round-trip)**.

## Reliability, Security & Testing
- **Concurrency with isolation**: `asyncio.gather` executes `github` (with inline `exa` fallback), `osv`, `tavily`, and `hackernews` in parallel so one failing or rate-limited API never blocks the rest.
- **Strict validation**: Pydantic v2 models (`backend/schemas.py`) reject empty/whitespace queries with `422` and validate every trace step and response object.
- **Timeouts & retries**: Async `httpx` client (`backend/mcp_client.py`) enforces `15s` timeouts and exponential-backoff retries on transient `429`, `5xx`, timeouts, and connection errors; surfaces `structuredContent.error` cleanly.
- **Live fallback state**: When the unauthenticated GitHub route returns `HTTP 403` (or fails), the backend automatically activates `exa:post:/search` and renders a prominent **`Fallback · GitHub → Exa`** badge on the scorecard header and trace timeline.
- **Secret hygiene**: Recursive regex + key-name sanitization redacts Bearer tokens, API keys, and auth headers from all trace logs and error responses. `.env` and `.agents/mcp_config.json` are gitignored.
- **Automated tests**: `12/12` passing `pytest` tests (`backend/tests/test_workflow.py`) covering validation, casual-prompt rejection, sanitization, retries, timeouts, missing-key fallback, full multi-API chaining, `github → exa` live fallback, and Cold vs Replay verification.

## Running Locally
```powershell
# Backend (FastAPI)
.\.venv\Scripts\uvicorn.exe backend.main:app --reload --port 8000

# Frontend (React + Vite)
cd frontend; npm run dev
```
Open `http://127.0.0.1:5173/` (no login required).
