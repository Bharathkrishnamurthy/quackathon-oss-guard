# Quackathon Submission Write-Up

## Project Name
**OSS Supply-Chain & Security Brief** (`quackathon-app`)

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

## Reliability, Security & Testing
- **Concurrency with isolation**: `asyncio.gather` executes `github` (with inline `exa` fallback), `osv`, `tavily`, and `hackernews` in parallel so one failing or rate-limited API never blocks the rest.
- **Strict validation**: Pydantic v2 models (`backend/schemas.py`) reject empty/whitespace queries with `422` and validate every trace step and response object.
- **Timeouts & retries**: Async `httpx` client (`backend/mcp_client.py`) enforces `15s` timeouts and exponential-backoff retries on transient `429`, `5xx`, timeouts, and connection errors; surfaces `structuredContent.error` cleanly.
- **Live fallback state**: When the unauthenticated GitHub route returns `HTTP 403` (or fails), the backend automatically activates `exa:post:/search` and renders a prominent **`Fallback · GitHub → Exa`** badge on the scorecard header and trace timeline.
- **Secret hygiene**: Recursive regex + key-name sanitization redacts Bearer tokens, API keys, and auth headers from all trace logs and error responses. `.env` and `.agents/mcp_config.json` are gitignored.
- **Automated tests**: `9/9` passing `pytest` tests (`backend/tests/test_workflow.py`) covering validation, sanitization, retries, timeouts, missing-key fallback, full multi-API chaining, and `github → exa` live fallback.

## Running Locally
```powershell
# Backend (FastAPI)
.\.venv\Scripts\uvicorn.exe backend.main:app --reload --port 8000

# Frontend (React + Vite)
cd frontend; npm run dev
```
Open `http://127.0.0.1:5173/` (no login required).
