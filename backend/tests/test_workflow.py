"""Automated tests covering validation, retries, timeouts, sanitization, and Option A chaining."""

from __future__ import annotations

import asyncio
import json

import httpx
from fastapi.testclient import TestClient

from backend.main import app
from backend.mcp_client import (
    ProduckMCPClient,
    sanitize_payload,
    sanitize_text,
)
from backend.schemas import WorkflowRequest
from backend.workflow import (
    benchmark_cold_vs_replay,
    clear_replay_cache,
    parse_audit_target,
    run_multi_service_workflow,
)


def _mcp_result(result_value: object, status_code: int = 200) -> httpx.Response:
    wrapped = {"result": result_value, "error": None, "logs": [], "latency_ms": 12}
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": json.dumps(wrapped)}],
            "structuredContent": wrapped,
        },
    }
    return httpx.Response(status_code=status_code, json=body)


def _sample_routes() -> dict:
    return {
        "query": "audit",
        "routes": [
            {
                "routeId": "github:get:/repos/{owner}/{repo}",
                "service": "github",
                "method": "GET",
                "path": "/repos/{owner}/{repo}",
                "auth_status": "public",
                "summary": "Get a repository",
            },
            {
                "routeId": "osv:post:/v1/query",
                "service": "osv",
                "method": "POST",
                "path": "/v1/query",
                "auth_status": "public",
                "summary": "Query vulnerabilities",
            },
            {
                "routeId": "tavily:post:/search",
                "service": "tavily",
                "method": "POST",
                "path": "/search",
                "auth_status": "instant",
                "summary": "Search web advisories",
            },
            {
                "routeId": "exa:post:/search",
                "service": "exa",
                "method": "POST",
                "path": "/search",
                "auth_status": "instant",
                "summary": "Semantic search fallback",
            },
            {
                "routeId": "hackernews:get:/topstories.json",
                "service": "hackernews",
                "method": "GET",
                "path": "/topstories.json",
                "auth_status": "public",
                "summary": "Top HN stories",
            },
        ],
    }


def test_health_endpoint_never_leaks_api_key(monkeypatch) -> None:
    monkeypatch.setenv("PRODUCK_API_KEY", "super-secret-produck-key-123")
    client = TestClient(app)
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["api_key_configured"] is True
    assert "super-secret-produck-key-123" not in json.dumps(body)


def test_empty_and_whitespace_query_rejected() -> None:
    client = TestClient(app)
    assert client.post("/api/run-workflow", json={"query": ""}).status_code == 422
    assert client.post("/api/run-workflow", json={"query": "   \t\n  "}).status_code == 422


def test_parse_audit_target_extracts_owner_repo_and_ecosystem() -> None:
    t1 = parse_audit_target("Audit lodash/lodash (npm) vulnerabilities")
    assert t1 is not None
    assert (t1.owner, t1.repo, t1.package, t1.ecosystem) == ("lodash", "lodash", "lodash", "npm")

    t2 = parse_audit_target("check django security posture")
    assert t2 is not None
    assert (t2.owner, t2.repo, t2.package, t2.ecosystem) == ("django", "django", "django", "PyPI")

    t3 = parse_audit_target("audit httpx")
    assert t3 is not None
    assert (t3.owner, t3.repo, t3.package, t3.ecosystem) == ("httpx", "httpx", "httpx", "PyPI")

    t4 = parse_audit_target("scan chalk npm package")
    assert t4 is not None
    assert (t4.owner, t4.repo, t4.package, t4.ecosystem) == ("chalk", "chalk", "chalk", "npm")


def test_casual_non_package_sentence_rejected_without_api_calls() -> None:
    assert parse_audit_target("i want working app for my digital store") is None
    assert parse_audit_target("hello") is None
    assert parse_audit_target("build me a website") is None

    called = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        called["count"] += 1
        return _mcp_result({"routes": []})

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )
    res = asyncio.run(
        run_multi_service_workflow(
            WorkflowRequest(query="i want working app for my digital store"),
            client=mcp,
        )
    )
    assert called["count"] == 0
    assert res.status == "error"
    assert res.used_fallback is False
    assert res.result["mode"] == "invalid_target"
    assert "fastapi/fastapi" in res.summary
    assert "lodash/lodash" in res.summary
    assert "django/django" in res.summary
    assert res.trace[0].tool == "target_parser"


def test_secret_sanitization_redacts_tokens_and_headers() -> None:
    text = "Failed Authorization: Bearer pk_live_abcdef123456 produck_api_key=mysecretvalue"
    cleaned = sanitize_text(text, extra_secrets=["mysecretvalue"])
    assert "pk_live_abcdef123456" not in cleaned
    assert "mysecretvalue" not in cleaned
    assert "[REDACTED]" in cleaned

    nested = sanitize_payload(
        {
            "authorization": "Bearer abc123",
            "api_key": "xyz789",
            "result": {"note": "Bearer secret_token_999"},
        }
    )
    assert nested["authorization"] == "[REDACTED]"
    assert nested["api_key"] == "[REDACTED]"
    assert "secret_token_999" not in nested["result"]["note"]


def test_missing_api_key_returns_clean_fallback() -> None:
    mcp = ProduckMCPClient(api_key="your_key_here", retry_base_delay=0.0)
    res = asyncio.run(
        run_multi_service_workflow(WorkflowRequest(query="Audit fastapi/fastapi"), client=mcp)
    )
    assert res.status == "degraded"
    assert res.used_fallback is True
    assert res.trace[0].stage == "fallback"


def test_retries_transient_503_and_429_then_succeeds() -> None:
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(status_code=503, text="Service temporarily unavailable")
        if attempts["count"] == 2:
            return httpx.Response(status_code=429, text="Rate limited")
        return _mcp_result({"ok": True})

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        max_retries=2,
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )
    result = asyncio.run(mcp.search("async () => ({ ok: true })"))
    assert attempts["count"] == 3
    assert result.attempt_count == 3
    assert result.data["result"]["ok"] is True


def test_timeout_triggers_retries_and_clean_degraded_fallback() -> None:
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        raise httpx.ReadTimeout("Upstream read timed out")

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        timeout_seconds=1.0,
        max_retries=2,
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )
    res = asyncio.run(
        run_multi_service_workflow(WorkflowRequest(query="Audit fastapi/fastapi"), client=mcp)
    )
    assert attempts["count"] == 3
    assert res.status == "degraded"
    assert res.used_fallback is True
    assert res.trace[0].status == "error"
    assert res.trace[0].attempt_count == 3
    assert "test-key-999999" not in json.dumps(res.model_dump())


def test_full_oss_audit_chain_succeeds() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode())
        tool = body["params"]["name"]
        code = body["params"]["arguments"]["code"]
        if tool == "search":
            return _mcp_result(_sample_routes())
        if "github:get:/repos/" in code:
            return _mcp_result(
                {
                    "status": 200,
                    "latency_ms": 80,
                    "body": {
                        "full_name": "fastapi/fastapi",
                        "description": "FastAPI framework",
                        "stargazers_count": 85000,
                        "forks_count": 7200,
                        "open_issues_count": 120,
                        "language": "Python",
                        "license": {"spdx_id": "MIT"},
                        "archived": False,
                    },
                }
            )
        if "osv:post:/v1/query" in code:
            return _mcp_result(
                {
                    "status": 200,
                    "latency_ms": 60,
                    "body": {
                        "vulns": [
                            {
                                "id": "GHSA-8h2j-cgx8-6xv7",
                                "summary": "Sample advisory",
                                "database_specific": {"severity": "MODERATE"},
                                "affected": [{"ranges": [{"events": [{"fixed": "0.109.1"}]}]}],
                            }
                        ]
                    },
                }
            )
        if "tavily:post:/search" in code:
            return _mcp_result(
                {
                    "status": 200,
                    "latency_ms": 140,
                    "body": {
                        "results": [
                            {"title": "FastAPI Security Guide", "url": "https://example.com", "content": "Details"}
                        ]
                    },
                }
            )
        return _mcp_result(
            {
                "status": 200,
                "latency_ms": 110,
                "body": {
                    "matched": True,
                    "stories": [{"id": 1, "title": "FastAPI 0.115", "url": "https://hn.example", "score": 250}],
                },
            }
        )

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        max_retries=1,
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )
    res = asyncio.run(
        run_multi_service_workflow(WorkflowRequest(query="Audit fastapi/fastapi (PyPI)"), client=mcp)
    )
    assert res.status == "ok"
    assert res.used_fallback is False
    assert res.result["services_succeeded"] == ["github", "osv", "tavily", "hackernews"]
    sc = res.result["scorecard"]
    assert sc["repository"]["stars"] == 85000
    assert sc["vulnerabilities"]["total"] == 1
    assert sc["advisories"][0]["title"] == "FastAPI Security Guide"
    assert sc["community"]["direct_match"] is True


def test_github_403_triggers_live_exa_fallback() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode())
        tool = body["params"]["name"]
        code = body["params"]["arguments"]["code"]
        if tool == "search":
            return _mcp_result(_sample_routes())
        if "github:get:/repos/" in code:
            return _mcp_result(
                {"status": 403, "latency_ms": 50, "body": {"message": "API rate limit exceeded"}}
            )
        if "exa:post:/search" in code:
            return _mcp_result(
                {
                    "status": 200,
                    "latency_ms": 95,
                    "body": {
                        "results": [
                            {"title": "Overview · fastapi/fastapi · GitHub", "url": "https://github.com/fastapi/fastapi"}
                        ]
                    },
                }
            )
        if "osv:post:/v1/query" in code:
            return _mcp_result({"status": 200, "latency_ms": 55, "body": {"vulns": []}})
        if "tavily:post:/search" in code:
            return _mcp_result({"status": 200, "latency_ms": 90, "body": {"results": []}})
        return _mcp_result({"status": 200, "latency_ms": 70, "body": {"matched": False, "stories": []}})

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        max_retries=1,
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )
    res = asyncio.run(
        run_multi_service_workflow(WorkflowRequest(query="Audit fastapi/fastapi (PyPI)"), client=mcp)
    )
    assert res.status == "partial"
    assert res.used_fallback is True
    assert "exa" in res.result["services_succeeded"]
    assert res.result["scorecard"]["repo_fallback_sources"][0]["title"] == "Overview · fastapi/fastapi · GitHub"
    assert any(s.service == "exa" and s.stage == "fallback" for s in res.trace)


def test_replay_skips_search_and_reports_speedup() -> None:
    clear_replay_cache()
    calls = {"search": 0, "execute": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode())
        tool = body["params"]["name"]
        calls[tool] += 1
        code = body["params"]["arguments"]["code"]
        if tool == "search":
            return _mcp_result(_sample_routes())
        if "github:get:/repos/" in code:
            return _mcp_result({"status": 200, "latency_ms": 20, "body": {"full_name": "fastapi/fastapi", "stargazers_count": 85000, "license": {"spdx_id": "MIT"}}})
        if "osv:post:/v1/query" in code:
            return _mcp_result({"status": 200, "latency_ms": 15, "body": {"vulns": []}})
        if "tavily:post:/search" in code:
            return _mcp_result({"status": 200, "latency_ms": 15, "body": {"results": []}})
        return _mcp_result({"status": 200, "latency_ms": 15, "body": {"matched": False, "stories": []}})

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        max_retries=1,
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )

    cold = asyncio.run(
        run_multi_service_workflow(
            WorkflowRequest(query="Audit fastapi/fastapi (PyPI)", run_mode="cold"),
            client=mcp,
        )
    )
    assert cold.replay_stats is not None
    assert cold.replay_stats.run_mode == "cold"
    assert cold.replay_stats.search_calls == 1
    assert calls["search"] == 1

    replay = asyncio.run(
        run_multi_service_workflow(
            WorkflowRequest(query="Audit django/django (PyPI)", run_mode="replay"),
            client=mcp,
        )
    )
    assert replay.replay_stats is not None
    assert replay.replay_stats.run_mode == "replay"
    assert replay.replay_stats.discovery_skipped is True
    assert replay.replay_stats.search_calls == 0
    assert calls["search"] == 1  # No extra search() call!
    assert replay.trace[0].tool == "replay_cache"


def test_benchmark_cold_vs_replay_proof() -> None:
    clear_replay_cache()

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode())
        tool = body["params"]["name"]
        code = body["params"]["arguments"]["code"]
        if tool == "search":
            return _mcp_result(_sample_routes())
        if "github:get:/repos/" in code:
            return _mcp_result({"status": 200, "latency_ms": 10, "body": {"full_name": "fastapi/fastapi", "stargazers_count": 85000}})
        if "osv:post:/v1/query" in code:
            return _mcp_result({"status": 200, "latency_ms": 10, "body": {"vulns": []}})
        if "tavily:post:/search" in code:
            return _mcp_result({"status": 200, "latency_ms": 10, "body": {"results": []}})
        return _mcp_result({"status": 200, "latency_ms": 10, "body": {"matched": False, "stories": []}})

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        max_retries=1,
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )
    bench = asyncio.run(
        benchmark_cold_vs_replay(
            WorkflowRequest(query="Audit fastapi/fastapi (PyPI)"),
            client=mcp,
        )
    )
    assert bench.search_calls_cold == 1
    assert bench.search_calls_replay == 0
    assert bench.cold.replay_stats is not None and bench.cold.replay_stats.run_mode == "cold"
    assert bench.replay.replay_stats is not None and bench.replay.replay_stats.run_mode == "replay"
    assert "search()" in bench.summary


def test_benchmark_invalid_target_reports_zero_speedup() -> None:
    clear_replay_cache()
    called = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        called["count"] += 1
        return _mcp_result({"routes": []})

    mcp = ProduckMCPClient(
        api_key="test-key-999999",
        retry_base_delay=0.0,
        transport=httpx.MockTransport(handler),
    )
    bench = asyncio.run(
        benchmark_cold_vs_replay(
            WorkflowRequest(query="Switch to 4 APIs and click Cold vs Replay"),
            client=mcp,
        )
    )
    assert called["count"] == 0
    assert bench.cold.status == "error"
    assert bench.cold_total_ms == 0.0
    assert bench.replay_total_ms == 0.0
    assert bench.speedup_pct == 0.0
    assert bench.speedup_ratio == 1.0
    assert bench.search_calls_cold == 0
    assert "fastapi/fastapi" in bench.summary
