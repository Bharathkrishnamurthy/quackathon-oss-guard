import React from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Compass,
  Download,
  Layers,
  XCircle,
  Zap,
} from "lucide-react";

function statusIcon(status) {
  if (status === "ok") return <CheckCircle2 size={15} color="#156b44" />;
  if (status === "error") return <XCircle size={15} color="#b42318" />;
  return <AlertTriangle size={15} color="#9a5b08" />;
}

export default function TracePanel({ response, loading }) {
  function handleDownloadTrace() {
    if (!response) return;
    const blob = new Blob([JSON.stringify(response, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${response.request_id}-trace.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="panel" aria-label="Live Execution Trace Panel">
      <div className="section-label">
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <Activity size={14} /> Live Execution Trace
        </span>
        {response ? (
          <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
            <span style={{ color: "#767168" }}>{response.request_id}</span>
            <button
              type="button"
              className="btn-ghost-xs"
              onClick={handleDownloadTrace}
              title="Download verified JSON trace proof"
            >
              <Download size={12} /> Trace JSON
            </button>
          </span>
        ) : null}
      </div>

      {!response && !loading ? (
        <div className="trace-empty">
          <strong>No trace recorded yet.</strong>
          <br />
          Click a one-click package audit or submit any <code>owner/repo</code> to inspect:
          <br />
          1. Live routes discovered via <code>search({"{ code }"})</code>
          <br />
          2. Chained calls across <code>github</code> (<code>exa</code> fallback),{" "}
          <code>osv</code>, <code>tavily</code>, and <code>hackernews</code>
          <br />
          3. Computed Supply-Chain Health &amp; Risk Scorecard
        </div>
      ) : null}

      {loading && !response ? (
        <div className="trace-empty">
          Discovering live routes and running multi-API security audit…
        </div>
      ) : null}

      {response ? (
        <>
          <div className="trace-meta">
            <span>
              Status: <strong>{response.status.toUpperCase()}</strong>
            </span>
            <span>
              Routes: <strong>{response.discovered_routes.length}</strong>
            </span>
            <span>
              Steps: <strong>{response.trace.length}</strong>
            </span>
            <span>
              Latency: <strong>{response.total_latency_ms.toFixed(1)} ms</strong>
            </span>
            {response.replay_stats ? (
              <span
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 4,
                  color: response.replay_stats.run_mode === "replay" ? "#156b44" : "#4e4b45",
                  fontWeight: 700,
                }}
              >
                <Zap size={12} />
                {response.replay_stats.run_mode.toUpperCase()}
                {response.replay_stats.discovery_skipped ? " (0 search calls)" : " (1 search call)"}
              </span>
            ) : null}
            {response.used_fallback ? (
              <span style={{ color: "#9a5b08" }}>
                <strong>Fallback Active</strong>
              </span>
            ) : null}
          </div>

          {response.discovered_routes.length > 0 ? (
            <div style={{ marginBottom: 18 }}>
              <div className="section-label" style={{ color: "#111111", marginBottom: 8 }}>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <Compass size={13} /> Discovered Live Routes (search)
                </span>
              </div>
              <div className="routes-grid">
                {response.discovered_routes.map((route, idx) => (
                  <div className="route-card" key={`${route.route_id || route.path}-${idx}`}>
                    <div className="route-header">
                      <span className="method-badge">{route.method}</span>
                      <span>{route.service}</span>
                      <span style={{ color: "#767168", fontWeight: 500 }}>{route.path}</span>
                      {route.auth_status ? (
                        <span className={`auth-pill ${route.auth_status}`}>
                          {route.auth_status}
                        </span>
                      ) : null}
                    </div>
                    {route.description ? (
                      <p className="route-desc">{route.description}</p>
                    ) : null}
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          <div className="section-label" style={{ color: "#111111", marginBottom: 8 }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <Layers size={13} /> Step-by-Step Pipeline
            </span>
          </div>

          <div className="trace-timeline">
            {response.trace.map((step) => (
              <article className={`trace-step ${step.status}`} key={step.step_index}>
                <div className="trace-step-head">
                  <div className="trace-step-title">
                    {statusIcon(step.status)}
                    <span className="stage-badge">
                      #{step.step_index} · {step.stage}
                    </span>
                    <span>{step.service || step.tool}</span>
                  </div>
                  <div className="trace-metrics">
                    {step.http_status ? <span>HTTP {step.http_status}</span> : null}
                    {step.attempt_count > 1 ? (
                      <span style={{ color: "#9a5b08", fontWeight: 700 }}>
                        {step.attempt_count} attempts
                      </span>
                    ) : (
                      <span>1 attempt</span>
                    )}
                    <span>{step.latency_ms.toFixed(1)} ms</span>
                  </div>
                </div>

                <div className="trace-endpoint">{step.endpoint}</div>
                <p className="trace-summary">{step.summary}</p>

                {step.error ? <div className="trace-error">{step.error}</div> : null}

                {step.data_preview ? (
                  <pre className="trace-preview">
                    {typeof step.data_preview === "string"
                      ? step.data_preview
                      : JSON.stringify(step.data_preview, null, 2)}
                  </pre>
                ) : null}
              </article>
            ))}
          </div>
        </>
      ) : null}
    </section>
  );
}
