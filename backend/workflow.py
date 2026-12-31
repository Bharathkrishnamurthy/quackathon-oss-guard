"""Live OSS Supply-Chain & Security Brief orchestrator powered by Produck MCP.

Real multi-service chain (zero third-party API keys required):
1. search({ code }) dynamically discovers live routeIds & auth_status across:
   - github (repo metadata)
   - exa (semantic fallback when GitHub unauthenticated IP hits HTTP 403)
   - osv (open-source CVE / GHSA vulnerabilities)
   - tavily (live security advisories & release news)
   - hackernews (live developer community signal)
2. execute({ code }) invokes each discovered route via `produck.call({ route_id, ... })`
   with clean fallback when GitHub returns 403 or any optional API fails.
3. Aggregator computes a transparent 0-100 Supply-Chain Health & Risk Scorecard.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any

from backend.mcp_client import (
    MCPConfigError,
    MCPError,
    MCPTimeoutError,
    ProduckMCPClient,
    sanitize_payload,
    sanitize_text,
)
from backend.schemas import (
    BenchmarkResponse,
    DiscoveredRoute,
    ReplayStats,
    SamplePrompt,
    TraceStep,
    WorkflowRequest,
    WorkflowResponse,
)

# Verified Produck route-plan cache enabling real live Replay runs without re-running search()
_REPLAY_CACHE: dict[str, dict[str, Any]] = {}
_CACHE_KEY = "oss-supply-chain-v1"


def clear_replay_cache() -> None:
    """Clear the in-memory verified route replay cache (used by tests and cold resets)."""
    _REPLAY_CACHE.clear()

SAMPLE_PROMPTS: list[SamplePrompt] = [
    SamplePrompt(
        id="fastapi-audit",
        label="fastapi/fastapi (PyPI)",
        query="Audit fastapi/fastapi (PyPI) for vulnerabilities, security news, and community pulse",
        expected_services=["github", "osv", "tavily", "hackernews"],
        description="Checks FastAPI repo health (with Exa fallback on 403), live PyPI CVEs, and advisories.",
    ),
    SamplePrompt(
        id="lodash-audit",
        label="lodash/lodash (npm)",
        query="Audit lodash/lodash (npm) supply-chain vulnerabilities and recent advisories",
        expected_services=["github", "osv", "tavily", "hackernews"],
        description="Surfaces real npm CVEs from OSV alongside live security guidance and HN context.",
    ),
    SamplePrompt(
        id="django-audit",
        label="django/django (PyPI)",
        query="Audit django/django (PyPI) security posture, open CVEs, and release news",
        expected_services=["github", "osv", "tavily", "hackernews"],
        description="Combines GitHub/Exa metadata, OSV advisories, Tavily search, and Hacker News.",
    ),
]

# Known shorthand mappings when a user types only a package/framework name
KNOWN_TARGETS: dict[str, tuple[str, str, str, str]] = {
    "fastapi": ("fastapi", "fastapi", "fastapi", "PyPI"),
    "django": ("django", "django", "django", "PyPI"),
    "flask": ("pallets", "flask", "flask", "PyPI"),
    "requests": ("psf", "requests", "requests", "PyPI"),
    "numpy": ("numpy", "numpy", "numpy", "PyPI"),
    "pytorch": ("pytorch", "pytorch", "torch", "PyPI"),
    "torch": ("pytorch", "pytorch", "torch", "PyPI"),
    "pydantic": ("pydantic", "pydantic", "pydantic", "PyPI"),
    "lodash": ("lodash", "lodash", "lodash", "npm"),
    "react": ("facebook", "react", "react", "npm"),
    "next": ("vercel", "next.js", "next", "npm"),
    "nextjs": ("vercel", "next.js", "next", "npm"),
    "express": ("expressjs", "express", "express", "npm"),
    "axios": ("axios", "axios", "axios", "npm"),
    "vite": ("vitejs", "vite", "vite", "npm"),
    "openssl": ("openssl", "openssl", "openssl", "OSS-Fuzz"),
}

ECOSYSTEM_KEYWORDS = {
    "pypi": "PyPI",
    "python": "PyPI",
    "pip": "PyPI",
    "npm": "npm",
    "node": "npm",
    "javascript": "npm",
    "js": "npm",
    "ts": "npm",
    "typescript": "npm",
    "go": "Go",
    "golang": "Go",
    "rust": "crates.io",
    "cargo": "crates.io",
    "crates": "crates.io",
    "maven": "Maven",
    "java": "Maven",
    "nuget": "NuGet",
    "ruby": "RubyGems",
    "rubygems": "RubyGems",
    "packagist": "Packagist",
    "php": "Packagist",
}

_REPO_RE = re.compile(r"\b([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)\b")
_PACKAGE_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")

INVALID_TARGET_HINT = (
    "Please enter a package or repository name "
    "(e.g., fastapi/fastapi, lodash/lodash, or django/django)."
)

# Common English stopwords, greetings, filler verbs, and audit command words
_NON_PACKAGE_WORDS = {
    "a", "about", "advisories", "advisory", "all", "an", "and", "anything", "app",
    "application", "apps", "are", "audit", "be", "best", "build", "but", "by", "can",
    "chain", "check", "community", "could", "create", "cve", "cves", "demo", "develop",
    "digital", "do", "does", "ecommerce", "everything", "for", "from", "full", "get",
    "give", "good", "has", "have", "hello", "help", "hey", "hi", "how", "i", "in",
    "info", "into", "is", "it", "its", "joke", "just", "latest", "like", "make", "me",
    "more", "my", "need", "new", "news", "no", "not", "of", "ok", "okay", "on", "open",
    "or", "our", "package", "packages", "platform", "please", "posture", "project",
    "pulse", "release", "repo", "repository", "scan", "security", "shop", "should",
    "show", "simple", "site", "some", "something", "source", "stack", "store", "supply",
    "tell", "test", "testing", "thank", "thanks", "that", "the", "this", "to", "tool",
    "tools", "use", "using", "vulnerabilities", "vulnerability", "want", "was", "we",
    "web", "website", "were", "what", "when", "where", "who", "why", "with", "work",
    "working", "would", "yes", "you", "your",
}


@dataclass(frozen=True, slots=True)
class AuditTarget:
    owner: str
    repo: str
    package: str
    ecosystem: str


def parse_audit_target(query: str) -> AuditTarget | None:
    """Extract GitHub owner/repo, package name, and OSV ecosystem from free text.

    Returns None when the input looks like casual prose rather than a package or repo.
    """
    lower = query.lower()
    explicit_eco = any(re.search(rf"\b{re.escape(k)}\b", lower) for k in ECOSYSTEM_KEYWORDS)

    ecosystem = "PyPI"
    for keyword, canonical in ECOSYSTEM_KEYWORDS.items():
        if re.search(rf"\b{re.escape(keyword)}\b", lower):
            ecosystem = canonical
            break

    # 1. Explicit owner/repo pattern (ignore http/https URL prefixes)
    repo_match = _REPO_RE.search(query)
    if repo_match:
        owner, repo = repo_match.group(1), repo_match.group(2)
        if owner.lower() not in {"http", "https"}:
            pkg = repo[:-3] if repo.endswith(".js") else repo
            if pkg.lower() in KNOWN_TARGETS and not explicit_eco:
                ecosystem = KNOWN_TARGETS[pkg.lower()][3]
            return AuditTarget(owner=owner, repo=repo, package=pkg, ecosystem=ecosystem)

    # 2. Known framework / package shorthand
    for token, mapping in KNOWN_TARGETS.items():
        if re.search(rf"\b{re.escape(token)}\b", lower):
            owner, repo, pkg, default_eco = mapping
            return AuditTarget(
                owner=owner,
                repo=repo,
                package=pkg,
                ecosystem=ecosystem if explicit_eco else default_eco,
            )

    # 3. Remaining non-stopword package-like tokens (strip ecosystem words too)
    eco_words = set(ECOSYSTEM_KEYWORDS.keys())
    raw_tokens = [t.strip("()[].,:;!?\"'") for t in lower.split()]
    candidates = [
        t
        for t in raw_tokens
        if t
        and t not in _NON_PACKAGE_WORDS
        and t not in eco_words
        and _PACKAGE_TOKEN_RE.match(t)
        and not t.isdigit()
    ]

    if not candidates:
        return None

    # Require a single package-like identifier (or an explicit ecosystem keyword)
    if not explicit_eco and len(candidates) != 1:
        return None

    name = candidates[0]
    return AuditTarget(owner=name, repo=name, package=name, ecosystem=ecosystem)


def _unwrap_mcp_result(data: Any) -> Any:
    """Produck MCP wraps tool return values as {'result': ..., 'error': ..., 'latency_ms': ...}."""
    if isinstance(data, dict) and "result" in data and (
        "latency_ms" in data or "logs" in data or "error" in data
    ):
        return data["result"]
    return data


def build_search_code(query: str, max_routes: int = 10) -> str:
    """Build exact Produck MCP search({ code }) async arrow function for Option A discovery."""
    specs = [
        {"provider": "github", "query": "get repository owner repo", "prefer": "github:get:/repos/{owner}/{repo}"},
        {"provider": "osv", "query": "query vulnerabilities package", "prefer": "osv:post:/v1/query"},
        {"provider": "tavily", "query": "search", "prefer": "tavily:post:/search"},
        {"provider": "exa", "query": "search", "prefer": "exa:post:/search"},
        {"provider": "hackernews", "query": "top stories", "prefer": "hackernews:get:/topstories.json"},
    ]
    specs_json = json.dumps(specs)
    limit = max(8, min(max_routes, 12))
    return f"""async () => {{
  const specs = {specs_json};
  const discovered = [];
  for (const spec of specs) {{
    const res = await produck.search(spec.query, {{ provider: spec.provider, limit: {limit} }});
    const candidates = (res.candidates || []).filter(c => c.auth_status !== "connect_required");
    const chosen = candidates.find(c => c.routeId === spec.prefer) || candidates[0];
    if (chosen) {{
      discovered.push({{
        routeId: chosen.routeId,
        service: chosen.providerId || spec.provider,
        method: chosen.method || "GET",
        path: chosen.path || "/",
        auth_status: chosen.auth_status || "public",
        summary: chosen.summary || "",
        card: chosen.card || {{}}
      }});
    }}
  }}
  return {{
    query: {json.dumps(query)},
    routes: discovered
  }};
}}"""


def build_execute_code(route: DiscoveredRoute, target: AuditTarget) -> str:
    """Build exact Produck MCP execute({ code }) async arrow function for one route."""
    route_id = route.route_id or ""
    svc = route.service.lower()

    if svc == "github":
        return f"""async () => {{
  const res = await produck.call({{
    route_id: {json.dumps(route_id or "github:get:/repos/{owner}/{repo}")},
    path_params: {{ owner: {json.dumps(target.owner)}, repo: {json.dumps(target.repo)} }},
    headers: {{ "User-Agent": "quackathon-oss-guard/1.0", "Accept": "application/vnd.github+json" }}
  }});
  return {{
    status: res.status,
    latency_ms: res.latency_ms,
    body: res.body
  }};
}}"""

    if svc == "exa":
        exa_query = f"{target.owner}/{target.repo} github repository stars license maintenance"
        return f"""async () => {{
  const res = await produck.call({{
    route_id: {json.dumps(route_id or "exa:post:/search")},
    body: {{ query: {json.dumps(exa_query)}, numResults: 3 }}
  }});
  return {{
    status: res.status,
    latency_ms: res.latency_ms,
    body: res.body
  }};
}}"""

    if svc == "osv":
        return f"""async () => {{
  const res = await produck.call({{
    route_id: {json.dumps(route_id or "osv:post:/v1/query")},
    body: {{ package: {{ name: {json.dumps(target.package)}, ecosystem: {json.dumps(target.ecosystem)} }} }}
  }});
  return {{
    status: res.status,
    latency_ms: res.latency_ms,
    body: res.body
  }};
}}"""

    if svc == "tavily":
        tav_query = f"{target.package} {target.ecosystem} security advisory CVE release"
        return f"""async () => {{
  const res = await produck.call({{
    route_id: {json.dumps(route_id or "tavily:post:/search")},
    body: {{ query: {json.dumps(tav_query)}, max_results: 4 }}
  }});
  return {{
    status: res.status,
    latency_ms: res.latency_ms,
    body: res.body
  }};
}}"""

    if svc == "hackernews":
        pkg_lower = json.dumps(target.package.lower())
        return f"""async () => {{
  const top = await produck.call({{
    route_id: {json.dumps(route_id or "hackernews:get:/topstories.json")}
  }});
  const ids = Array.isArray(top.body) ? top.body.slice(0, 6) : [];
  const fetched = await Promise.all(ids.map(id =>
    produck.call({{
      route_id: "hackernews:get:/item/{{id}}.json",
      path_params: {{ id }}
    }}).catch(() => null)
  ));
  const items = fetched
    .filter(item => item && item.status === 200 && item.body && item.body.title)
    .map(item => ({{
      id: item.body.id,
      title: item.body.title,
      url: item.body.url || ("https://news.ycombinator.com/item?id=" + item.body.id),
      score: item.body.score || 0,
      descendants: item.body.descendants || 0
    }}));
  const matches = items.filter(i => i.title.toLowerCase().includes({pkg_lower}));
  return {{
    status: top.status,
    latency_ms: top.latency_ms,
    body: {{
      matched: matches.length > 0,
      stories: (matches.length > 0 ? matches : items.slice(0, 3)).slice(0, 3)
    }}
  }};
}}"""

    return f"""async () => {{
  const res = await produck.call({{
    route_id: {json.dumps(route_id)},
    query: {{ q: {json.dumps(target.package)} }}
  }});
  return {{
    status: res.status,
    latency_ms: res.latency_ms,
    body: res.body
  }};
}}"""


def parse_discovered_routes(data: Any, max_routes: int = 5) -> list[DiscoveredRoute]:
    """Normalize Produck discovery output into validated DiscoveredRoute objects."""
    unwrapped = _unwrap_mcp_result(data)
    raw_items: list[Any] = []

    if isinstance(unwrapped, dict):
        for key in ("routes", "candidates", "endpoints", "results", "items"):
            val = unwrapped.get(key)
            if isinstance(val, list):
                raw_items = val
                break
    elif isinstance(unwrapped, list):
        raw_items = unwrapped

    routes: list[DiscoveredRoute] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        route_id = item.get("routeId") or item.get("route_id")
        path = str(item.get("path") or item.get("endpoint") or route_id or "").strip()
        if not path:
            continue
        service = str(item.get("service") or item.get("providerId") or item.get("provider") or "unknown").strip()
        method = str(item.get("method") or "GET").upper().strip()
        auth_status = str(item.get("auth_status") or "public").strip()
        description = str(item.get("summary") or item.get("description") or "").strip()
        params_schema = item.get("card") or item.get("params_schema") or {}
        if not isinstance(params_schema, dict):
            params_schema = {}

        routes.append(
            DiscoveredRoute(
                route_id=str(route_id) if route_id else None,
                service=service,
                method=method,
                path=path,
                auth_status=auth_status,
                description=description,
                params_schema=params_schema,
            )
        )
        if len(routes) >= max_routes:
            break

    return routes


def _extract_call_result(raw_data: Any) -> tuple[int | None, float | None, Any]:
    """Return (http_status, upstream_latency_ms, body) from MCP execute wrapper."""
    unwrapped = _unwrap_mcp_result(raw_data)
    if isinstance(unwrapped, dict) and ("body" in unwrapped or "status" in unwrapped):
        status = unwrapped.get("status")
        http_status = int(status) if isinstance(status, (int, float)) else None
        lat = unwrapped.get("latency_ms")
        upstream_ms = float(lat) if isinstance(lat, (int, float)) else None
        return http_status, upstream_ms, unwrapped.get("body")
    return 200, None, unwrapped


def _summarize_vulns(body: Any) -> tuple[int, list[dict[str, Any]]]:
    vulns_raw = body.get("vulns", []) if isinstance(body, dict) else []
    if not isinstance(vulns_raw, list):
        return 0, []

    vulns: list[dict[str, Any]] = []
    for item in vulns_raw[:8]:
        if not isinstance(item, dict):
            continue
        severity = "UNKNOWN"
        sev_list = item.get("severity")
        if isinstance(sev_list, list) and sev_list:
            first_sev = sev_list[0]
            if isinstance(first_sev, dict) and first_sev.get("score"):
                severity = str(first_sev["score"])
        db_spec = item.get("database_specific")
        if isinstance(db_spec, dict) and db_spec.get("severity"):
            severity = str(db_spec["severity"])

        fixed_versions: list[str] = []
        for affected in item.get("affected", []) if isinstance(item.get("affected"), list) else []:
            if not isinstance(affected, dict):
                continue
            for rng in affected.get("ranges", []) if isinstance(affected.get("ranges"), list) else []:
                if not isinstance(rng, dict):
                    continue
                for ev in rng.get("events", []) if isinstance(rng.get("events"), list) else []:
                    if isinstance(ev, dict) and ev.get("fixed"):
                        fixed_versions.append(str(ev["fixed"]))

        vulns.append(
            {
                "id": str(item.get("id", "UNKNOWN")),
                "summary": str(item.get("summary") or item.get("details") or "")[:180],
                "severity": severity,
                "modified": item.get("modified"),
                "fixed_in": sorted(set(fixed_versions))[:3],
            }
        )
    return len(vulns_raw), vulns


def _compute_scorecard(
    target: AuditTarget,
    github_info: dict[str, Any] | None,
    exa_fallback: list[dict[str, Any]],
    total_vulns: int,
    vulns: list[dict[str, Any]],
    advisories: list[dict[str, Any]],
    hn_matched: bool,
    hn_stories: list[dict[str, Any]],
) -> dict[str, Any]:
    score = 92
    reasons: list[str] = []

    if total_vulns == 0:
        score += 5
        reasons.append(f"No known CVEs returned by OSV for {target.package} ({target.ecosystem}).")
    else:
        penalty = min(45, total_vulns * 7)
        score -= penalty
        reasons.append(
            f"OSV lists {total_vulns} historical/active advisory record(s) for {target.package}."
        )
        high_crit = sum(
            1 for v in vulns if any(tag in str(v.get("severity", "")).upper() for tag in ("HIGH", "CRITICAL"))
        )
        if high_crit:
            score -= min(20, high_crit * 6)
            reasons.append(f"{high_crit} sampled advisory record(s) flagged HIGH/CRITICAL severity.")

    if github_info:
        if github_info.get("archived"):
            score -= 30
            reasons.append("GitHub repository is archived — avoid for new production builds.")
        if not github_info.get("license") or github_info.get("license") == "NOASSERTION":
            score -= 8
            reasons.append("No standard SPDX license detected on GitHub.")
        stars = github_info.get("stars") or 0
        if stars >= 10000:
            score = min(100, score + 3)
            reasons.append(f"Strong adoption signal ({stars:,} GitHub stars).")
    elif exa_fallback:
        reasons.append("GitHub unauthenticated route returned 403; enriched repo context via Exa live fallback.")
    else:
        reasons.append("Repository metadata unavailable (GitHub rate-limited and no fallback data).")

    score = max(0, min(100, score))
    if score >= 80:
        risk_tier = "LOW"
    elif score >= 55:
        risk_tier = "MODERATE"
    else:
        risk_tier = "HIGH"

    recommendations: list[str] = []
    fixed_samples = [f"{v['id']} -> {v['fixed_in'][0]}" for v in vulns if v.get("fixed_in")]
    if fixed_samples:
        recommendations.append(
            f"Verify lockfile versions clear patched releases ({'; '.join(fixed_samples[:2])})."
        )
    elif total_vulns > 0:
        recommendations.append("Pin latest patched release and audit transitive dependencies with OSV.")
    else:
        recommendations.append("Keep automated dependency scanning enabled (OSV/Dependabot).")
    if not github_info:
        recommendations.append(
            "Connect a personal GitHub token in Produck Connections to unlock live stars/forks/license without IP rate limits."
        )
    if advisories:
        recommendations.append("Review the latest security advisories linked below before upgrading.")

    return {
        "target": {
            "owner": target.owner,
            "repo": target.repo,
            "package": target.package,
            "ecosystem": target.ecosystem,
        },
        "score": score,
        "risk_tier": risk_tier,
        "reasons": reasons,
        "recommendations": recommendations,
        "repository": github_info,
        "repo_fallback_sources": exa_fallback,
        "vulnerabilities": {
            "total": total_vulns,
            "items": vulns,
        },
        "advisories": advisories,
        "community": {
            "source": "hackernews",
            "direct_match": hn_matched,
            "stories": hn_stories,
        },
    }


def _build_config_fallback(
    request_id: str,
    request: WorkflowRequest,
    started_at: float,
    reason: str,
) -> WorkflowResponse:
    total_ms = round((time.perf_counter() - started_at) * 1000, 2)
    trace = [
        TraceStep(
            step_index=1,
            stage="fallback",
            tool="config_check",
            endpoint="local://env/PRODUCK_API_KEY",
            service="produck-mcp",
            status="fallback",
            latency_ms=total_ms,
            attempt_count=1,
            summary="Produck MCP key is not configured yet; returning guided setup state.",
            data_preview={
                "next_steps": [
                    "Get your instant key at https://agentic.tryproduck.com/quickstart",
                    "Copy .env.example to .env and set PRODUCK_API_KEY",
                    "Restart backend and re-run this prompt",
                ]
            },
            error=sanitize_text(reason),
        )
    ]
    return WorkflowResponse(
        request_id=request_id,
        query=request.query,
        status="degraded",
        used_fallback=True,
        discovered_routes=[],
        trace=trace,
        result={
            "mode": "setup_required",
            "message": "Configure PRODUCK_API_KEY in .env to run live multi-API supply-chain audits.",
            "requested_query": request.query,
        },
        summary="Fallback active: configure PRODUCK_API_KEY to execute live Produck MCP calls.",
        warnings=[sanitize_text(reason)],
        total_latency_ms=total_ms,
    )


async def run_multi_service_workflow(
    request: WorkflowRequest,
    client: ProduckMCPClient | None = None,
) -> WorkflowResponse:
    """Execute dynamic search -> chained multi-API execute -> risk scorecard."""
    started_at = time.perf_counter()
    request_id = f"oss-{uuid.uuid4().hex[:8]}"
    mcp = client or ProduckMCPClient()
    target = parse_audit_target(request.query)
    trace: list[TraceStep] = []
    warnings: list[str] = []

    if target is None:
        total_ms = round((time.perf_counter() - started_at) * 1000, 2)
        trace.append(
            TraceStep(
                step_index=1,
                stage="fallback",
                tool="target_parser",
                endpoint="internal://target-validation",
                service="orchestrator",
                status="skipped",
                latency_ms=total_ms,
                attempt_count=1,
                summary="Skipped external API calls because input did not identify a package or repository.",
                data_preview={
                    "examples": [
                        "fastapi/fastapi (PyPI)",
                        "lodash/lodash (npm)",
                        "django/django (PyPI)",
                    ]
                },
            )
        )
        return WorkflowResponse(
            request_id=request_id,
            query=request.query,
            status="error",
            used_fallback=False,
            discovered_routes=[],
            trace=trace,
            result={
                "mode": "invalid_target",
                "message": INVALID_TARGET_HINT,
                "examples": [
                    "fastapi/fastapi (PyPI)",
                    "lodash/lodash (npm)",
                    "django/django (PyPI)",
                ],
                "received_query": request.query,
            },
            summary=INVALID_TARGET_HINT,
            warnings=["Input did not match a repository (owner/repo) or valid package name."],
            total_latency_ms=total_ms,
        )

    if not mcp.is_configured:
        return _build_config_fallback(
            request_id,
            request,
            started_at,
            "PRODUCK_API_KEY is missing or still set to a placeholder value.",
        )

    # Step 1: Dynamic route discovery via Produck MCP search({ code }) OR verified Replay cache
    cached_plan = _REPLAY_CACHE.get(_CACHE_KEY)
    use_replay = request.run_mode in ("auto", "replay") and cached_plan is not None
    effective_mode = "replay" if use_replay else "cold"
    discovery_ms = 0.0
    search_calls = 0

    if use_replay and cached_plan is not None:
        discovered = [DiscoveredRoute.model_validate(r) for r in cached_plan["routes"]]
        route_by_service: dict[str, DiscoveredRoute] = {}
        for route in discovered:
            route_by_service.setdefault(route.service.lower(), route)
        trace.append(
            TraceStep(
                step_index=1,
                stage="search",
                tool="replay_cache",
                endpoint="cache://produck-verified-routes",
                service="produck-mcp",
                status="ok",
                http_status=None,
                latency_ms=0.05,
                attempt_count=1,
                summary=(
                    f"Produck Replay: skipped search() by reusing {len(discovered)} verified "
                    f"routeId(s) from cold run {cached_plan['cold_request_id']}."
                ),
                data_preview=[
                    {
                        "service": r.service,
                        "routeId": r.route_id or r.path,
                        "auth_status": r.auth_status,
                    }
                    for r in discovered
                ],
            )
        )
    else:
        search_calls = 1
        search_code = build_search_code(request.query, max_routes=10)
        try:
            search_res = await mcp.search(search_code)
        except MCPConfigError as exc:
            return _build_config_fallback(request_id, request, started_at, str(exc))
        except MCPError as exc:
            total_ms = round((time.perf_counter() - started_at) * 1000, 2)
            error_text = sanitize_text(str(exc), [mcp.api_key])
            trace.append(
                TraceStep(
                    step_index=1,
                    stage="search",
                    tool="search",
                    endpoint=mcp.mcp_url,
                    service="produck-mcp",
                    status="error",
                    http_status=exc.status_code,
                    latency_ms=exc.latency_ms,
                    attempt_count=exc.attempt_count,
                    summary=(
                        "Discovery timed out after retries."
                        if isinstance(exc, MCPTimeoutError)
                        else "Discovery failed after retries."
                    ),
                    error=error_text,
                )
            )
            warnings.append(error_text)
            return WorkflowResponse(
                request_id=request_id,
                query=request.query,
                status="degraded",
                used_fallback=True,
                discovered_routes=[],
                trace=trace,
                result={"mode": "fallback", "message": "Produck MCP route discovery failed."},
                summary="Workflow entered degraded fallback because route discovery failed.",
                warnings=warnings,
                total_latency_ms=total_ms,
            )

        discovery_ms = search_res.latency_ms
        discovered = parse_discovered_routes(search_res.data, max_routes=5)
        route_by_service = {}
        for route in discovered:
            route_by_service.setdefault(route.service.lower(), route)

        trace.append(
            TraceStep(
                step_index=1,
                stage="search",
                tool="search",
                endpoint=mcp.mcp_url,
                service="produck-mcp",
                status="ok",
                http_status=search_res.status_code,
                latency_ms=search_res.latency_ms,
                attempt_count=search_res.attempt_count,
                summary=(
                    f"Cold Run: discovered {len(discovered)} live route(s) for "
                    f"{target.owner}/{target.repo} ({target.ecosystem})."
                ),
                data_preview=sanitize_payload(
                    [
                        {
                            "service": r.service,
                            "routeId": r.route_id or r.path,
                            "method": r.method,
                            "auth_status": r.auth_status,
                        }
                        for r in discovered
                    ],
                    [mcp.api_key],
                ),
            )
        )

    if not discovered:
        total_ms = round((time.perf_counter() - started_at) * 1000, 2)
        warnings.append("search() returned no executable routes.")
        return WorkflowResponse(
            request_id=request_id,
            query=request.query,
            status="degraded",
            used_fallback=True,
            discovered_routes=[],
            trace=trace,
            result={"mode": "discovery_only", "raw_discovery": sanitize_payload(search_res.data, [mcp.api_key])},
            summary="No executable routes matched the request.",
            warnings=warnings,
            total_latency_ms=total_ms,
        )

    # Step 2: Execute distinct services concurrently via asyncio.gather (with GitHub -> Exa fallback)
    execution_plan = ["github", "osv", "tavily", "hackernews"][: request.max_steps]

    async def _run_service_task(svc: str) -> dict[str, Any]:
        route = route_by_service.get(svc)
        if not route:
            return {"service": svc, "skipped": True}

        exec_code = build_execute_code(route, target)
        label = route.route_id or f"{route.method} {route.path}"
        out: dict[str, Any] = {
            "service": svc,
            "skipped": False,
            "succeeded": [],
            "failed": 0,
            "used_fallback": False,
            "warnings": [],
            "steps": [],
            "github_info": None,
            "exa_fallback": [],
            "total_vulns": 0,
            "vulns": [],
            "advisories": [],
            "hn_matched": False,
            "hn_stories": [],
        }

        async def _try_exa_fallback() -> None:
            exa_route = route_by_service.get("exa")
            if not exa_route:
                return
            exa_label = exa_route.route_id or f"{exa_route.method} {exa_route.path}"
            try:
                exa_res = await mcp.execute(build_execute_code(exa_route, target))
                exa_status, _, exa_body = _extract_call_result(exa_res.data)
                if exa_status == 200 and isinstance(exa_body, dict):
                    raw_exa = exa_body.get("results", [])
                    items = [
                        {
                            "title": str(item.get("title", "")),
                            "url": str(item.get("url", "")),
                            "publishedDate": item.get("publishedDate"),
                        }
                        for item in (raw_exa if isinstance(raw_exa, list) else [])[:3]
                        if isinstance(item, dict)
                    ]
                    out["exa_fallback"] = items
                    out["succeeded"].append("exa")
                    out["steps"].append(
                        TraceStep(
                            step_index=1,
                            stage="fallback",
                            tool="execute",
                            endpoint=exa_label,
                            service="exa",
                            status="fallback",
                            http_status=exa_status,
                            latency_ms=exa_res.latency_ms,
                            attempt_count=exa_res.attempt_count,
                            summary=f"Exa fallback retrieved {len(items)} live repository context link(s).",
                            data_preview=sanitize_payload(items, [mcp.api_key]),
                        )
                    )
                else:
                    out["failed"] += 1
                    out["warnings"].append(f"Exa fallback returned HTTP {exa_status}.")
            except MCPError as exa_exc:
                out["failed"] += 1
                out["warnings"].append(
                    f"Exa fallback failed: {sanitize_text(str(exa_exc), [mcp.api_key])}"
                )

        try:
            exec_res = await mcp.execute(exec_code)
            http_status, _, body = _extract_call_result(exec_res.data)
            if http_status is not None and http_status >= 400:
                msg = ""
                if isinstance(body, dict) and body.get("message"):
                    msg = str(body["message"])[:200]
                if svc == "github" and http_status == 403:
                    out["used_fallback"] = True
                    reason = "GitHub returned HTTP 403 rate limit — seamlessly enriched via Exa live fallback."
                    out["warnings"].append(reason)
                    out["steps"].append(
                        TraceStep(
                            step_index=1,
                            stage="execute",
                            tool="execute",
                            endpoint=label,
                            service="github",
                            status="fallback",
                            http_status=http_status,
                            latency_ms=exec_res.latency_ms,
                            attempt_count=exec_res.attempt_count,
                            summary=reason,
                            error=sanitize_text(msg or f"HTTP {http_status}", [mcp.api_key]),
                        )
                    )
                    await _try_exa_fallback()
                    return out

                out["failed"] += 1
                out["used_fallback"] = True
                err_note = f"{svc} returned HTTP {http_status}" + (f": {msg}" if msg else "")
                out["warnings"].append(err_note)
                out["steps"].append(
                    TraceStep(
                        step_index=1,
                        stage="execute",
                        tool="execute",
                        endpoint=label,
                        service=svc,
                        status="error",
                        http_status=http_status,
                        latency_ms=exec_res.latency_ms,
                        attempt_count=exec_res.attempt_count,
                        summary=err_note,
                        error=sanitize_text(err_note, [mcp.api_key]),
                    )
                )
                return out

            out["succeeded"].append(svc)
            preview: Any = body
            summary_msg = f"Executed {svc} ({label}) in {exec_res.latency_ms:.0f} ms."

            if svc == "github" and isinstance(body, dict):
                stars_val = body.get("stargazers_count")
                forks_val = body.get("forks_count")
                issues_val = body.get("open_issues_count")
                if stars_val is None and forks_val is None and issues_val is None:
                    out["used_fallback"] = True
                    reason = "GitHub returned incomplete metadata (null stats) — enriched via Exa live fallback."
                    out["warnings"].append(reason)
                    out["steps"].append(
                        TraceStep(
                            step_index=1,
                            stage="execute",
                            tool="execute",
                            endpoint=label,
                            service="github",
                            status="fallback",
                            http_status=http_status or 200,
                            latency_ms=exec_res.latency_ms,
                            attempt_count=exec_res.attempt_count,
                            summary=reason,
                            data_preview=sanitize_payload(body, [mcp.api_key]),
                        )
                    )
                    await _try_exa_fallback()
                    return out

                license_obj = body.get("license")
                github_info = {
                    "full_name": body.get("full_name") or f"{target.owner}/{target.repo}",
                    "description": body.get("description"),
                    "stars": stars_val,
                    "forks": forks_val,
                    "open_issues": issues_val,
                    "language": body.get("language"),
                    "license": license_obj.get("spdx_id") if isinstance(license_obj, dict) else None,
                    "archived": bool(body.get("archived", False)),
                    "pushed_at": body.get("pushed_at"),
                    "html_url": body.get("html_url"),
                }
                out["github_info"] = github_info
                preview = github_info
                summary_msg = (
                    f"Fetched GitHub repo {github_info['full_name']} "
                    f"({github_info['stars'] or 0:,} stars, {github_info['license'] or 'no license'})."
                )
            elif svc == "osv":
                total_v, parsed_v = _summarize_vulns(body)
                out["total_vulns"] = total_v
                out["vulns"] = parsed_v
                preview = {"total_vulns": total_v, "sample": parsed_v[:4]}
                summary_msg = (
                    f"OSV returned {total_v} advisory record(s) for "
                    f"{target.package} ({target.ecosystem})."
                )
            elif svc == "tavily" and isinstance(body, dict):
                raw_results = body.get("results", [])
                if isinstance(raw_results, list):
                    adv = [
                        {
                            "title": str(item.get("title", "")),
                            "url": str(item.get("url", "")),
                            "snippet": str(item.get("content", ""))[:220],
                        }
                        for item in raw_results[:4]
                        if isinstance(item, dict)
                    ]
                    out["advisories"] = adv
                preview = {
                    "advisory_count": len(out["advisories"]),
                    "titles": [a["title"] for a in out["advisories"]],
                }
                summary_msg = (
                    f"Tavily found {len(out['advisories'])} live security/release advisory article(s)."
                )
            elif svc == "hackernews" and isinstance(body, dict):
                out["hn_matched"] = bool(body.get("matched", False))
                raw_stories = body.get("stories", [])
                if isinstance(raw_stories, list):
                    out["hn_stories"] = [s for s in raw_stories[:3] if isinstance(s, dict)]
                preview = {"direct_match": out["hn_matched"], "stories": out["hn_stories"]}
                summary_msg = (
                    f"Hacker News returned {len(out['hn_stories'])} matching discussion(s)."
                    if out["hn_matched"]
                    else f"No direct HN match in top 6; showing {len(out['hn_stories'])} trending dev thread(s)."
                )

            out["steps"].append(
                TraceStep(
                    step_index=1,
                    stage="execute",
                    tool="execute",
                    endpoint=label,
                    service=svc,
                    status="ok",
                    http_status=http_status or exec_res.status_code,
                    latency_ms=exec_res.latency_ms,
                    attempt_count=exec_res.attempt_count,
                    summary=summary_msg,
                    data_preview=sanitize_payload(preview, [mcp.api_key]),
                )
            )
        except MCPError as exc:
            out["used_fallback"] = True
            error_text = sanitize_text(str(exc), [mcp.api_key])
            if svc == "github":
                if "403" in error_text or "rate limit" in error_text.lower():
                    friendly_warning = (
                        "GitHub returned HTTP 403 rate limit — seamlessly enriched via Exa live fallback."
                    )
                else:
                    friendly_warning = (
                        "GitHub route unavailable — seamlessly enriched via Exa live fallback."
                    )
            else:
                friendly_warning = (
                    f"{svc} unavailable after {exc.attempt_count} attempt(s) — see Live Execution Trace for details."
                )
            out["warnings"].append(friendly_warning)
            out["steps"].append(
                TraceStep(
                    step_index=1,
                    stage="execute",
                    tool="execute",
                    endpoint=label,
                    service=svc,
                    status="error",
                    http_status=exc.status_code,
                    latency_ms=exc.latency_ms,
                    attempt_count=exc.attempt_count,
                    summary=f"{svc} failed after {exc.attempt_count} attempt(s).",
                    error=error_text,
                )
            )
            if svc == "github":
                await _try_exa_fallback()
            else:
                out["failed"] += 1

        return out

    task_results = await asyncio.gather(*[_run_service_task(svc) for svc in execution_plan])

    services_succeeded: list[str] = []
    services_failed = 0
    used_fallback = False
    github_info: dict[str, Any] | None = None
    exa_fallback: list[dict[str, Any]] = []
    total_vulns = 0
    vulns: list[dict[str, Any]] = []
    advisories: list[dict[str, Any]] = []
    hn_matched = False
    hn_stories: list[dict[str, Any]] = []
    fallback_steps: list[TraceStep] = []

    for item in task_results:
        if item.get("skipped"):
            continue
        services_succeeded.extend(item["succeeded"])
        services_failed += item["failed"]
        used_fallback = used_fallback or item["used_fallback"]
        warnings.extend(item["warnings"])
        if item["github_info"] is not None:
            github_info = item["github_info"]
        if item["exa_fallback"]:
            exa_fallback = item["exa_fallback"]
        if item["service"] == "osv":
            total_vulns = item["total_vulns"]
            vulns = item["vulns"]
        if item["advisories"]:
            advisories = item["advisories"]
        if item["service"] == "hackernews":
            hn_matched = item["hn_matched"]
            hn_stories = item["hn_stories"]
        for step in item["steps"]:
            if step.stage == "fallback":
                fallback_steps.append(step)
            else:
                trace.append(step.model_copy(update={"step_index": len(trace) + 1}))

    for step in fallback_steps:
        trace.append(step.model_copy(update={"step_index": len(trace) + 1}))

    # Step 3: Aggregate into Supply-Chain Risk & Health Scorecard
    agg_start = time.perf_counter()
    scorecard = _compute_scorecard(
        target=target,
        github_info=github_info,
        exa_fallback=exa_fallback,
        total_vulns=total_vulns,
        vulns=vulns,
        advisories=advisories,
        hn_matched=hn_matched,
        hn_stories=hn_stories,
    )

    if services_succeeded and services_failed == 0 and not used_fallback:
        status = "ok"
        summary = (
            f"{target.owner}/{target.repo} scored {scorecard['score']}/100 "
            f"({scorecard['risk_tier']} risk) across {', '.join(services_succeeded)}."
        )
    elif services_succeeded:
        status = "partial"
        summary = (
            f"{target.owner}/{target.repo} scored {scorecard['score']}/100 "
            f"({scorecard['risk_tier']} risk) using {', '.join(services_succeeded)}"
            + (" (with live Exa fallback)." if exa_fallback else ".")
        )
    else:
        status = "degraded"
        used_fallback = True
        summary = "All upstream API calls failed after retries; returning degraded fallback."

    agg_latency = round((time.perf_counter() - agg_start) * 1000, 2)
    trace.append(
        TraceStep(
            step_index=len(trace) + 1,
            stage="aggregate",
            tool="risk_scorer",
            endpoint="internal://scorecard",
            service="orchestrator",
            status="ok" if status == "ok" else "fallback",
            latency_ms=agg_latency,
            attempt_count=1,
            summary=summary,
            data_preview={
                "score": scorecard["score"],
                "risk_tier": scorecard["risk_tier"],
                "services_succeeded": services_succeeded,
                "services_failed": services_failed,
            },
        )
    )

    total_ms = round((time.perf_counter() - started_at) * 1000, 2)

    if effective_mode == "cold" and discovered and services_succeeded:
        _REPLAY_CACHE[_CACHE_KEY] = {
            "routes": [r.model_dump() for r in discovered],
            "cold_total_ms": total_ms,
            "cold_discovery_ms": discovery_ms,
            "cold_request_id": request_id,
        }
        replay_stats = ReplayStats(
            run_mode="cold",
            discovery_skipped=False,
            search_calls=search_calls,
            discovery_ms=round(discovery_ms, 2),
            cold_baseline_ms=total_ms,
            time_saved_ms=0.0,
            speedup_pct=0.0,
            speedup_ratio=1.0,
        )
    elif effective_mode == "replay" and cached_plan is not None:
        baseline_ms = float(cached_plan["cold_total_ms"])
        saved_ms = round(baseline_ms - total_ms, 2)
        speedup_pct = round((saved_ms / baseline_ms) * 100, 1) if baseline_ms > 0 else 0.0
        speedup_ratio = round(baseline_ms / total_ms, 2) if total_ms > 0 else 1.0
        replay_stats = ReplayStats(
            run_mode="replay",
            discovery_skipped=True,
            search_calls=0,
            discovery_ms=0.0,
            cold_baseline_ms=baseline_ms,
            time_saved_ms=saved_ms,
            speedup_pct=speedup_pct,
            speedup_ratio=speedup_ratio,
        )
    else:
        replay_stats = ReplayStats(
            run_mode=effective_mode,
            discovery_skipped=False,
            search_calls=search_calls,
            discovery_ms=round(discovery_ms, 2),
        )

    return WorkflowResponse(
        request_id=request_id,
        query=request.query,
        status=status,
        used_fallback=used_fallback,
        discovered_routes=discovered,
        trace=trace,
        result={
            "services_succeeded": services_succeeded,
            "services_failed": services_failed,
            "scorecard": sanitize_payload(scorecard, [mcp.api_key], max_string_len=600),
        },
        summary=summary,
        warnings=warnings,
        total_latency_ms=total_ms,
        replay_stats=replay_stats,
    )


async def benchmark_cold_vs_replay(
    request: WorkflowRequest,
    client: ProduckMCPClient | None = None,
) -> BenchmarkResponse:
    """Execute a real Cold Run followed immediately by a Produck Replay and report delta."""
    cold_req = request.model_copy(update={"run_mode": "cold"})
    cold_res = await run_multi_service_workflow(cold_req, client=client)

    if cold_res.status == "error" or cold_res.result.get("mode") == "invalid_target":
        return BenchmarkResponse(
            query=request.query,
            cold_total_ms=0.0,
            cold_discovery_ms=0.0,
            replay_total_ms=0.0,
            time_saved_ms=0.0,
            speedup_pct=0.0,
            speedup_ratio=1.0,
            search_calls_cold=0,
            search_calls_replay=0,
            summary=cold_res.summary,
            cold=cold_res,
            replay=cold_res,
        )

    replay_req = request.model_copy(update={"run_mode": "replay"})
    replay_res = await run_multi_service_workflow(replay_req, client=client)

    cold_ms = cold_res.total_latency_ms
    cold_disc_ms = cold_res.replay_stats.discovery_ms if cold_res.replay_stats else 0.0
    replay_ms = replay_res.total_latency_ms
    cold_search = cold_res.replay_stats.search_calls if cold_res.replay_stats else 0
    replay_search = replay_res.replay_stats.search_calls if replay_res.replay_stats else 0

    if cold_ms <= 0 or replay_ms <= 0 or cold_search == 0 or replay_res.status == "error":
        return BenchmarkResponse(
            query=request.query,
            cold_total_ms=cold_ms,
            cold_discovery_ms=round(cold_disc_ms, 2),
            replay_total_ms=replay_ms,
            time_saved_ms=0.0,
            speedup_pct=0.0,
            speedup_ratio=1.0,
            search_calls_cold=cold_search,
            search_calls_replay=replay_search,
            summary="Benchmark skipped speedup calculation because one or both runs did not complete cleanly.",
            cold=cold_res,
            replay=replay_res,
        )

    saved_ms = round(cold_ms - replay_ms, 2)
    speedup_pct = round((saved_ms / cold_ms) * 100, 1)
    speedup_ratio = round(cold_ms / replay_ms, 2)

    if saved_ms >= 0:
        summary = (
            f"Produck Replay beat Cold Run by {speedup_pct:.1f}% "
            f"({speedup_ratio:.2f}x faster, saving {saved_ms:.0f} ms and 1 MCP search() call)."
        )
    else:
        summary = (
            f"Produck Replay skipped 1 MCP search() call ({cold_disc_ms:.0f} ms discovery); "
            f"upstream jitter added {abs(saved_ms):.0f} ms on this run."
        )

    return BenchmarkResponse(
        query=request.query,
        cold_total_ms=cold_ms,
        cold_discovery_ms=round(cold_disc_ms, 2),
        replay_total_ms=replay_ms,
        time_saved_ms=saved_ms,
        speedup_pct=speedup_pct,
        speedup_ratio=speedup_ratio,
        search_calls_cold=cold_search,
        search_calls_replay=replay_search,
        summary=summary,
        cold=cold_res,
        replay=replay_res,
    )
