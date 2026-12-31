import React, { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  Gauge,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  WifiOff,
  Zap,
} from "lucide-react";
import TracePanel from "./components/TracePanel.jsx";

const FALLBACK_SAMPLE_PROMPTS = [
  {
    id: "fastapi-audit",
    label: "fastapi/fastapi (PyPI)",
    query: "Audit fastapi/fastapi (PyPI) for vulnerabilities, security news, and community pulse",
    expected_services: ["github", "osv", "tavily", "hackernews"],
    description: "Checks FastAPI repo health (with Exa fallback on 403), live PyPI CVEs, and advisories.",
  },
  {
    id: "lodash-audit",
    label: "lodash/lodash (npm)",
    query: "Audit lodash/lodash (npm) supply-chain vulnerabilities and recent advisories",
    expected_services: ["github", "osv", "tavily", "hackernews"],
    description: "Surfaces real npm CVEs from OSV alongside live security guidance and HN context.",
  },
  {
    id: "django-audit",
    label: "django/django (PyPI)",
    query: "Audit django/django (PyPI) security posture, open CVEs, and release news",
    expected_services: ["github", "osv", "tavily", "hackernews"],
    description: "Combines GitHub/Exa metadata, OSV advisories, Tavily search, and Hacker News.",
  },
];

function Scorecard({ scorecard, usedFallback, status, warnings }) {
  const tier = scorecard.risk_tier || "MODERATE";
  const tierClass = tier === "LOW" ? "ok" : tier === "HIGH" ? "err" : "warn";
  const vulns = scorecard.vulnerabilities?.items || [];
  const totalVulns = scorecard.vulnerabilities?.total ?? vulns.length;
  const repo = scorecard.repository;
  const fallbackRepos = scorecard.repo_fallback_sources || [];
  const hasExaFallback = !repo && fallbackRepos.length > 0;
  const advisories = scorecard.advisories || [];
  const stories = scorecard.community?.stories || [];

  return (
    <section className="panel panel-dark result-box" aria-label="Supply-Chain Scorecard">
      <div className="section-label">
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <ShieldAlert size={14} /> Supply-Chain Health Scorecard
        </span>
        {usedFallback ? (
          <span
            className="fallback-header-badge"
            title="Primary GitHub route was unavailable; live Exa semantic fallback or partial degradation activated."
          >
            <AlertTriangle size={12} />
            {hasExaFallback ? "Fallback · GitHub → Exa" : `Partial · ${(status || "degraded").toUpperCase()}`}
          </span>
        ) : (
          <span className="live-header-badge">
            <CheckCircle2 size={12} /> Live Multi-API Chain
          </span>
        )}
      </div>

      <div className="score-hero">
        <div className={`score-badge ${tierClass}`}>
          <span className="score-num">{scorecard.score}</span>
          <span className="score-den">/100</span>
        </div>
        <div>
          <div className="score-target">
            {scorecard.target?.owner}/{scorecard.target?.repo}{" "}
            <span className="eco-chip">{scorecard.target?.ecosystem}</span>
            <span className={`pill ${tierClass}`} style={{ marginLeft: 8, padding: "2px 8px" }}>
              {tier} RISK
            </span>
          </div>
          <p className="score-reasons">
            {(scorecard.reasons || []).slice(0, 2).join(" ")}
          </p>
        </div>
      </div>

      {warnings.length > 0 ? (
        <div className="banner warn" style={{ marginTop: 12, marginBottom: 12, fontSize: 12 }}>
          <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
          <div>
            {warnings.map((w, i) => (
              <div key={i}>{w}</div>
            ))}
          </div>
        </div>
      ) : null}

      <div className="card-block">
        <h4>
          OSV Vulnerabilities <span>({totalVulns})</span>
        </h4>
        {vulns.length === 0 ? (
          <p className="muted-dark">No known CVEs returned by OSV for this package.</p>
        ) : (
          <div className="vuln-list">
            {vulns.slice(0, 5).map((v) => (
              <div className="vuln-item" key={v.id}>
                <div className="vuln-head">
                  <code>{v.id}</code>
                  <span className="sev-tag">{v.severity}</span>
                  {v.fixed_in?.length ? (
                    <span className="fix-tag">Fix: {v.fixed_in[0]}</span>
                  ) : null}
                </div>
                {v.summary ? <p>{v.summary}</p> : null}
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card-block">
        <h4>{repo ? "GitHub Repository" : "Repository Context (Exa Fallback)"}</h4>
        {repo ? (
          <div className="repo-stats">
            <span>Stars: {(repo.stars ?? 0).toLocaleString()}</span>
            <span>Forks: {(repo.forks ?? 0).toLocaleString()}</span>
            <span>Issues: {(repo.open_issues ?? 0).toLocaleString()}</span>
            <span>License: {repo.license || "None"}</span>
            <span>Lang: {repo.language || "—"}</span>
          </div>
        ) : fallbackRepos.length > 0 ? (
          <ul className="link-list">
            {fallbackRepos.map((item, idx) => (
              <li key={idx}>
                <a href={item.url} target="_blank" rel="noreferrer">
                  {item.title} <ExternalLink size={12} />
                </a>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted-dark">Repository context unavailable.</p>
        )}
      </div>

      {advisories.length > 0 ? (
        <div className="card-block">
          <h4>Live Security Advisories (Tavily)</h4>
          <ul className="link-list">
            {advisories.map((a, idx) => (
              <li key={idx}>
                <a href={a.url} target="_blank" rel="noreferrer">
                  {a.title} <ExternalLink size={12} />
                </a>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {stories.length > 0 ? (
        <div className="card-block">
          <h4>
            Community Pulse (Hacker News ·{" "}
            {scorecard.community?.direct_match ? "direct match" : "trending dev threads"})
          </h4>
          <ul className="link-list">
            {stories.map((s, idx) => (
              <li key={s.id || idx}>
                <a href={s.url} target="_blank" rel="noreferrer">
                  {s.title} <ExternalLink size={12} />
                </a>
                <span className="hn-meta"> ({s.score || 0} pts)</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {scorecard.recommendations?.length ? (
        <div className="card-block">
          <h4>Recommended Actions</h4>
          <ul className="rec-list">
            {scorecard.recommendations.map((rec, idx) => (
              <li key={idx}>{rec}</li>
            ))}
          </ul>
        </div>
      ) : null}

      <details className="raw-details">
        <summary>Inspect raw JSON payload</summary>
        <pre className="code-block">{JSON.stringify(scorecard, null, 2)}</pre>
      </details>
    </section>
  );
}

function isValidBenchmark(benchmark) {
  return Boolean(
    benchmark &&
      benchmark.cold?.status !== "error" &&
      benchmark.replay?.status !== "error" &&
      benchmark.cold?.result?.mode !== "invalid_target" &&
      benchmark.replay?.result?.mode !== "invalid_target" &&
      benchmark.cold_total_ms > 0 &&
      benchmark.replay_total_ms > 0 &&
      benchmark.search_calls_cold > 0
  );
}

function BenchmarkCard({ benchmark }) {
  if (!isValidBenchmark(benchmark)) return null;
  const maxMs = Math.max(benchmark.cold_total_ms, benchmark.replay_total_ms, 1);
  const coldPct = Math.max(8, Math.round((benchmark.cold_total_ms / maxMs) * 100));
  const replayPct = Math.max(8, Math.round((benchmark.replay_total_ms / maxMs) * 100));
  const beatCold = benchmark.time_saved_ms >= 0;

  return (
    <section className="panel bench-card" aria-label="Cold Run vs Produck Replay Benchmark">
      <div className="section-label">
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <Gauge size={14} /> Proof: Cold Run vs Produck Replay
        </span>
        <span className={beatCold ? "bench-pill ok" : "bench-pill warn"}>
          <Zap size={11} />
          {beatCold ? `${benchmark.speedup_pct}% Faster (${benchmark.speedup_ratio}x)` : "1 search() Skipped"}
        </span>
      </div>

      <p className="bench-summary">{benchmark.summary}</p>

      <div className="bench-bars">
        <div className="bench-row">
          <div className="bench-row-head">
            <span>Cold Run (search + execute)</span>
            <strong>{(benchmark.cold_total_ms / 1000).toFixed(2)}s</strong>
          </div>
          <div className="bench-track">
            <div className="bench-fill cold" style={{ width: `${coldPct}%` }} />
          </div>
          <span className="bench-meta">
            {benchmark.search_calls_cold} MCP search() call ({(benchmark.cold_discovery_ms / 1000).toFixed(2)}s discovery)
          </span>
        </div>

        <div className="bench-row">
          <div className="bench-row-head">
            <span>Produck Replay (pinned routeIds)</span>
            <strong>{(benchmark.replay_total_ms / 1000).toFixed(2)}s</strong>
          </div>
          <div className="bench-track">
            <div className="bench-fill replay" style={{ width: `${replayPct}%` }} />
          </div>
          <span className="bench-meta">
            {benchmark.search_calls_replay} MCP search() calls · live execute() data
          </span>
        </div>
      </div>
    </section>
  );
}

export default function App() {
  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState(null);
  const [prompts, setPrompts] = useState(FALLBACK_SAMPLE_PROMPTS);
  const [query, setQuery] = useState(FALLBACK_SAMPLE_PROMPTS[0].query);
  const [maxSteps, setMaxSteps] = useState(4);
  const [loading, setLoading] = useState(false);
  const [benching, setBenching] = useState(false);
  const [error, setError] = useState(null);
  const [response, setResponse] = useState(null);
  const [benchmark, setBenchmark] = useState(null);

  useEffect(() => {
    let active = true;
    async function loadMeta() {
      try {
        const res = await fetch("/api/health");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const data = await res.json();
        if (active) setHealth(data);
      } catch {
        if (active) setHealthError("Backend offline — start uvicorn on port 8000");
      }

      try {
        const pRes = await fetch("/api/sample-prompts");
        if (pRes.ok) {
          const pData = await pRes.json();
          if (active && Array.isArray(pData) && pData.length > 0) {
            setPrompts(pData);
          }
        }
      } catch {
        // Keep local fallback prompts while backend starts.
      }
    }
    loadMeta();
    return () => {
      active = false;
    };
  }, []);

  async function runWorkflow(targetQuery, runMode = "auto") {
    const trimmed = targetQuery.trim();
    if (!trimmed) {
      setError("Please enter a repository or package name before running the audit.");
      return;
    }

    setLoading(true);
    setError(null);
    setBenchmark(null);
    setQuery(targetQuery);

    try {
      const res = await fetch("/api/run-workflow", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: trimmed, max_steps: maxSteps, run_mode: runMode }),
      });

      const data = await res.json().catch(() => null);
      if (!res.ok) {
        const detail =
          data?.detail && typeof data.detail === "string"
            ? data.detail
            : `Request failed with HTTP ${res.status}`;
        throw new Error(detail);
      }
      setResponse(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run audit workflow.");
    } finally {
      setLoading(false);
    }
  }

  async function runBenchmark() {
    const trimmed = query.trim();
    if (!trimmed) {
      setError("Enter a package or repo name to run Cold vs Replay benchmark.");
      return;
    }
    setBenching(true);
    setLoading(true);
    setError(null);
    setBenchmark(null);
    try {
      const res = await fetch("/api/benchmark", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: trimmed, max_steps: maxSteps }),
      });
      const data = await res.json().catch(() => null);
      if (!res.ok) {
        const detail =
          data?.detail && typeof data.detail === "string"
            ? data.detail
            : `Benchmark failed with HTTP ${res.status}`;
        throw new Error(detail);
      }
      setBenchmark(isValidBenchmark(data) ? data : null);
      setResponse(data.replay);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run benchmark.");
    } finally {
      setBenching(false);
      setLoading(false);
    }
  }

  function handleSubmit(event) {
    event.preventDefault();
    runWorkflow(query);
  }

  const scorecard = response?.result?.scorecard;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <div className="brand-eyebrow">Quackathon · Produck Hosted MCP Router</div>
          <h1 className="brand-title">OSS Supply-Chain &amp; Security Brief</h1>
          <p className="brand-sub">
            Zero-login package auditor chaining live <code>github</code> (<code>exa</code> fallback),{" "}
            <code>osv</code>, <code>tavily</code>, and <code>hackernews</code> via Produck MCP.
          </p>
        </div>

        <div className="health-group">
          {healthError ? (
            <span className="pill err">
              <WifiOff size={13} /> Backend Offline
            </span>
          ) : health ? (
            <>
              <span className="pill ok">
                <CheckCircle2 size={13} /> API Online
              </span>
              <span className={`pill ${health.api_key_configured ? "ok" : "warn"}`}>
                <ShieldCheck size={13} />
                {health.api_key_configured ? "Produck MCP Ready" : "MCP Key Pending"}
              </span>
            </>
          ) : (
            <span className="pill">Checking API…</span>
          )}
        </div>
      </header>

      <main className="workspace-grid">
        <div>
          <section className="panel" aria-label="Audit Prompt">
            <div className="section-label">
              <span>Run Security Audit</span>
              <span style={{ color: "#767168" }}>No login required</span>
            </div>

            <form className="query-form" onSubmit={handleSubmit}>
              <textarea
                className="query-input"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="e.g. Audit lodash/lodash (npm) vulnerabilities and advisories"
                aria-label="Audit prompt"
                disabled={loading}
              />

              <div className="form-row">
                <label className="steps-select">
                  Services chained
                  <select
                    value={maxSteps}
                    onChange={(e) => setMaxSteps(Number(e.target.value))}
                    disabled={loading}
                  >
                    <option value={2}>2 APIs (GitHub + OSV)</option>
                    <option value={3}>3 APIs (+ Tavily)</option>
                    <option value={4}>4 APIs (+ Hacker News)</option>
                  </select>
                </label>

                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                  <button
                    type="button"
                    className="btn-secondary"
                    disabled={loading}
                    onClick={runBenchmark}
                    title="Run a real Cold Run followed by Produck Replay and compare latency"
                  >
                    {benching ? (
                      <>
                        <Loader2 size={15} className="spin" /> Benchmarking…
                      </>
                    ) : (
                      <>
                        <Gauge size={15} /> Cold vs Replay
                      </>
                    )}
                  </button>
                  <button type="submit" className="btn-primary" disabled={loading}>
                    {loading && !benching ? (
                      <>
                        <Loader2 size={16} className="spin" /> Auditing…
                      </>
                    ) : (
                      <>
                        <Play size={15} /> Run Audit
                      </>
                    )}
                  </button>
                </div>
              </div>
            </form>

            {error ? (
              <div className="banner err" role="alert">
                <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
                <span>{error}</span>
              </div>
            ) : null}

            <div className="prompts-list">
              <div className="section-label" style={{ color: "#111111", margin: "4px 0 0" }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <Sparkles size={13} /> One-Click Package Audits
                </span>
              </div>

              {prompts.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  className="prompt-card"
                  disabled={loading}
                  onClick={() => runWorkflow(item.query)}
                >
                  <div className="prompt-title">
                    <span>{item.label}</span>
                    <ArrowRight size={14} color="#d9531e" />
                  </div>
                  <p className="prompt-desc">{item.description}</p>
                  <div className="service-tags">
                    {item.expected_services.map((svc) => (
                      <span className="service-tag" key={svc}>
                        {svc}
                      </span>
                    ))}
                  </div>
                </button>
              ))}
            </div>
          </section>

          {benchmark ? <BenchmarkCard benchmark={benchmark} /> : null}

          {scorecard ? (
            <Scorecard
              scorecard={scorecard}
              usedFallback={response.used_fallback}
              status={response.status}
              warnings={response.warnings || []}
            />
          ) : response ? (
            <section className="panel panel-dark result-box" aria-label="Fallback Output">
              <div className="section-label">
                <span>Result</span>
                <span style={{ color: "#b7b1a6" }}>{response.status}</span>
              </div>
              <p className="result-summary">{response.summary}</p>
              <pre className="code-block">{JSON.stringify(response.result, null, 2)}</pre>
            </section>
          ) : null}
        </div>

        <TracePanel response={response} loading={loading} />
      </main>
    </div>
  );
}
