# Quackathon App — OSS Supply-Chain & Security Brief

**Demo Video:** https://youtube.com/shorts/e_i_4cSxpDU?si=MCi4e3RlQQb3UZSs

Zero-login web application powered by a **FastAPI** backend and **React + Vite** frontend that dynamically discovers and chains **4 real public & Instant APIs** through the **Produck Hosted MCP Router** (`search({ code })` → `execute({ code })`), with automatic live fallback when GitHub hits unauthenticated rate limits (`HTTP 403`).

## Architecture

```mermaid
flowchart LR
  UI["Zero-Login Web UI<br/>(React + Vite)"] -->|"POST /api/run-workflow"| API["FastAPI Backend<br/>(backend/main.py)"]
  API --> WF["OSS Audit Orchestrator<br/>(backend/workflow.py)"]
  WF -->|"1. search({ code })"| MCP["Async MCP Client<br/>(httpx + timeouts + retries)"]
  WF -->|"2. execute({ code })"| MCP
  MCP -->|"Bearer PRODUCK_API_KEY"| Router["Produck Hosted MCP Router<br/>https://agentic.tryproduck.com/mcp"]
  Router --> GH["GitHub (public)"]
  GH -.->|"HTTP 403 fallback"| EXA["Exa Search (instant)"]
  Router --> OSV["OSV CVEs (public)"]
  Router --> TAV["Tavily Advisories (instant)"]
  Router --> HN["Hacker News (public)"]
  WF -->|"Scorecard + Sanitized Trace"| Trace["Live Trace Panel<br/>(TracePanel.jsx)"]
  Trace --> UI
```

## Project Structure

```text
quackathon-app/
├── .agents/
│   └── mcp_config.example.json   # Antigravity IDE MCP template (copy to mcp_config.json, gitignored)
├── .env.example                  # Local env template (copy to .env, gitignored)
├── .gitignore                    # Blocks .env, .agents/mcp_config.json, .venv, node_modules
├── backend/
│   ├── __init__.py
│   ├── main.py                   # FastAPI routes: /api/health, /api/sample-prompts, /api/run-workflow
│   ├── schemas.py                # Strict Pydantic v2 request/response/trace models
│   ├── mcp_client.py             # Async httpx MCP client (timeout, exponential backoff, secret redaction)
│   ├── workflow.py               # Dynamic search -> multi-step execute -> aggregate orchestration
│   ├── requirements.txt          # Pinned Python dependencies
│   └── tests/
│       └── test_workflow.py      # Pytest suite (validation, retries, timeouts, multi-API chaining)
├── frontend/
│   ├── index.html
│   ├── package.json
│   ├── vite.config.js
│   └── src/
│       ├── index.css
│       ├── main.jsx
│       ├── App.jsx               # Zero-login workspace + 3 one-click sample prompts
│       └── components/
│           └── TracePanel.jsx    # Transparent search -> execute -> result trace UI
└── docs/
    └── SUBMISSION_CHECKLIST.md   # Deadline tracker, demo script, secret-check commands
```

## Quick Start

### 1. Connect Produck MCP in Google Antigravity IDE

1. Get your instant API key from `https://agentic.tryproduck.com/quickstart`.
2. Open this `quackathon-app/` folder inside **Google Antigravity IDE**.
3. Copy `.agents/mcp_config.example.json` to `.agents/mcp_config.json` (gitignored) — or add it to `~/.gemini/config/mcp_config.json` via `… → MCP Servers → Manage MCP Servers → View raw config` — and replace `YOUR_API_KEY` with your real key.
4. Reload MCP servers and confirm `produck` shows connected with its 2 tools: `search` and `execute`.
5. Copy `.env.example` to `.env` and set `PRODUCK_API_KEY`. **Never commit `.env` or `.agents/mcp_config.json`.**

### 2. Run the Backend

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
uvicorn backend.main:app --reload --port 8000
```

Verify health and run tests:

```powershell
curl http://127.0.0.1:8000/api/health
pytest -v backend\tests\test_workflow.py
```

### 3. Run the Frontend

```powershell
cd frontend
npm install
npm run dev
```

Open http://localhost:5173 (no login required).

## APIs Used via Produck MCP

All routes below are discovered dynamically via `search({ code })` (`produck.search(query, { provider })`) and executed via `execute({ code })` (`produck.call({ route_id, ... })`) — **zero third-party API keys required**.

| Step | Service | Verified `routeId` | Auth Status | Role in Scorecard |
|------|---------|-------------------|-------------|-------------------|
| 1 | `github` | `github:get:/repos/{owner}/{repo}` | `public` | Repo stars, forks, open issues, license, archived flag |
| 1b | `exa` | `exa:post:/search` | `instant` | Automatic live semantic fallback if GitHub returns `HTTP 403` |
| 2 | `osv` | `osv:post:/v1/query` | `public` | Known CVEs/GHSAs, severity ratings, and fixed versions |
| 3 | `tavily` | `tavily:post:/search` | `instant` | Live security advisories, CVE guides, and release articles |
| 4 | `hackernews` | `hackernews:get:/topstories.json` + `/item/{id}.json` | `public` | Live developer community discussion pulse |

## Verified Proof: Cold Run vs Produck Replay

Live back-to-back benchmark via `POST /api/benchmark` (`fastapi/fastapi (PyPI)`, all 4 upstream APIs returning `HTTP 200`):

| Metric | Cold Run (`search` + `execute`) | Produck Replay (pinned `routeId`s) | Improvement |
|---|---:|---:|---:|
| **Total Latency** | `8.56s` (`8,559 ms`) | **`3.07s` (`3,071 ms`)** | **`64.1%` faster (`2.79×`)** |
| **Discovery (`search()`)** | `4.91s` (`1` call) | **`0.05 ms` (`0` calls)** | **`5,489 ms` saved overall** |
| **Live Upstream Calls** | `github`, `osv`, `tavily`, `hackernews` (`200`) | `github`, `osv`, `tavily`, `hackernews` (`200`) | **100% live data** |

- Raw verified trace artifact: [docs/verified_replay_benchmark.json](docs/verified_replay_benchmark.json)
- Reproduce in one click from the UI (**Cold vs Replay** button) or via `POST http://127.0.0.1:8000/api/benchmark`.

## Reliability & Safety

- **Strict Pydantic v2 schemas** validate incoming queries (rejecting blank input with `422`) and every trace/result payload.
- **Async `httpx` MCP client** enforces a configurable timeout (`15s` default) and exponential-backoff retries (`2` retries) on `429`, `5xx`, timeouts, and transient connection errors.
- **Sanitized traces**: Bearer tokens, API keys, and auth headers are redacted before any trace step leaves the backend.
- **Clear fallback states**: If `PRODUCK_API_KEY` is missing or an upstream API fails after retries, the API returns a structured `degraded` / `partial` payload with actionable warnings instead of crashing.
- **Privacy**: The hosted Produck MCP router (`https://agentic.tryproduck.com/mcp`) never reads local sessions.

## Final Submission Checklist

See [docs/SUBMISSION_CHECKLIST.md](docs/SUBMISSION_CHECKLIST.md) for the pre-submission secret scan, <3-minute demo script, and Incognito verification checklist.
