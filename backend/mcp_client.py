"""Async HTTP client for the Produck Hosted MCP Router.

Features:
- Bearer authentication via PRODUCK_API_KEY (never logged or returned)
- Strict request timeouts via httpx.Timeout
- Exponential-backoff retries on transient 429, 5xx, timeout, and connection errors
- Support for both application/json and text/event-stream (SSE) MCP responses
- Recursive secret sanitization for trace logs and error messages
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx
from dotenv import load_dotenv

load_dotenv()

DEFAULT_MCP_URL = "https://agentic.tryproduck.com/mcp"
TRANSIENT_STATUS_CODES = {429, 500, 502, 503, 504}
SENSITIVE_KEY_MARKERS = (
    "authorization",
    "api_key",
    "apikey",
    "x-api-key",
    "token",
    "secret",
    "password",
    "bearer",
    "cookie",
)

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_KEY_ASSIGN_RE = re.compile(
    r"((?:produck_api_key|api_key|apikey|token|secret|password)\s*[=:]\s*['\"]?)([^'\"\s,;\}]+)",
    re.IGNORECASE,
)


class MCPError(Exception):
    """Base error for Produck MCP client failures."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        attempt_count: int = 1,
        latency_ms: float = 0.0,
    ) -> None:
        super().__init__(sanitize_text(message))
        self.status_code = status_code
        self.attempt_count = attempt_count
        self.latency_ms = latency_ms


class MCPConfigError(MCPError):
    """Raised when required MCP configuration (such as PRODUCK_API_KEY) is missing."""


class MCPTimeoutError(MCPError):
    """Raised when an MCP request exceeds the timeout across all retries."""


class MCPUpstreamError(MCPError):
    """Raised when the MCP router or upstream API returns an unrecoverable error."""


@dataclass(slots=True)
class MCPCallResult:
    """Structured result returned by a single MCP tool invocation."""

    tool: str
    data: Any
    raw_text: str
    status_code: int
    attempt_count: int
    latency_ms: float


def sanitize_text(text: str, extra_secrets: list[str] | None = None) -> str:
    """Redact credentials, Bearer tokens, and explicit secret values from text."""
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", text)
    cleaned = _KEY_ASSIGN_RE.sub(r"\1[REDACTED]", cleaned)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 6:
                cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def sanitize_payload(
    payload: Any,
    extra_secrets: list[str] | None = None,
    *,
    max_string_len: int = 400,
    max_items: int = 12,
    _depth: int = 0,
) -> Any:
    """Recursively sanitize and bound data structures for safe trace logging."""
    if _depth > 5:
        return "[TRUNCATED]"

    if payload is None or isinstance(payload, (bool, int, float)):
        return payload

    if isinstance(payload, str):
        redacted = sanitize_text(payload, extra_secrets)
        if len(redacted) > max_string_len:
            return redacted[:max_string_len] + "...[truncated]"
        return redacted

    if isinstance(payload, list):
        items = [
            sanitize_payload(
                item,
                extra_secrets,
                max_string_len=max_string_len,
                max_items=max_items,
                _depth=_depth + 1,
            )
            for item in payload[:max_items]
        ]
        if len(payload) > max_items:
            items.append(f"...(+{len(payload) - max_items} more)")
        return items

    if isinstance(payload, dict):
        result: dict[str, Any] = {}
        for idx, (key, value) in enumerate(payload.items()):
            if idx >= max_items:
                result["_truncated"] = f"+{len(payload) - max_items} more keys"
                break
            key_str = str(key)
            if any(marker in key_str.lower() for marker in SENSITIVE_KEY_MARKERS):
                result[key_str] = "[REDACTED]"
            else:
                result[key_str] = sanitize_payload(
                    value,
                    extra_secrets,
                    max_string_len=max_string_len,
                    max_items=max_items,
                    _depth=_depth + 1,
                )
        return result

    return sanitize_text(str(payload), extra_secrets)


def is_placeholder_key(api_key: str) -> bool:
    """Return True if the API key is empty or clearly a template placeholder."""
    normalized = api_key.strip().lower()
    return not normalized or normalized in {
        "your_key_here",
        "your_api_key",
        "changeme",
        "replace_me",
        "todo",
    }


def _extract_json_rpc_payload(response: httpx.Response) -> dict[str, Any]:
    """Parse an MCP Streamable HTTP response (JSON or SSE data frames)."""
    content_type = response.headers.get("content-type", "").lower()
    body = response.text.strip()

    if "text/event-stream" in content_type or body.startswith("data:") or "\ndata:" in body:
        last_json: dict[str, Any] | None = None
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped.startswith("data:"):
                continue
            chunk = stripped[5:].strip()
            if not chunk or chunk == "[DONE]":
                continue
            try:
                parsed = json.loads(chunk)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                last_json = parsed
        if last_json is not None:
            return last_json

    try:
        parsed = response.json()
    except ValueError as exc:
        raise MCPUpstreamError(
            f"MCP router returned non-JSON response (HTTP {response.status_code}).",
            status_code=response.status_code,
        ) from exc

    if not isinstance(parsed, dict):
        raise MCPUpstreamError(
            f"MCP router returned unexpected payload type: {type(parsed).__name__}.",
            status_code=response.status_code,
        )
    return parsed


def _unwrap_tool_result(rpc_payload: dict[str, Any]) -> tuple[Any, str]:
    """Extract structured data and raw text from a JSON-RPC tools/call response."""
    if "error" in rpc_payload and rpc_payload["error"]:
        err = rpc_payload["error"]
        message = err.get("message", str(err)) if isinstance(err, dict) else str(err)
        code = err.get("code") if isinstance(err, dict) else None
        raise MCPUpstreamError(
            f"MCP tool error: {message}",
            status_code=code if isinstance(code, int) else None,
        )

    result = rpc_payload.get("result", rpc_payload)
    if not isinstance(result, dict):
        raw_text = str(result)
        return result, raw_text

    if result.get("isError"):
        content = result.get("content", [])
        detail = _extract_content_text(content) or "Upstream tool reported an error."
        raise MCPUpstreamError(f"MCP tool execution failed: {detail}")

    if "structuredContent" in result and result["structuredContent"] is not None:
        structured = result["structuredContent"]
        if isinstance(structured, dict) and structured.get("error"):
            raise MCPUpstreamError(f"MCP sandbox error: {structured['error']}")
        return structured, json.dumps(structured, ensure_ascii=False)

    content = result.get("content")
    if isinstance(content, list):
        raw_text = _extract_content_text(content)
        if not raw_text:
            return {}, ""
        try:
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict) and parsed.get("error"):
                raise MCPUpstreamError(f"MCP sandbox error: {parsed['error']}")
            return parsed, raw_text
        except json.JSONDecodeError:
            return {"text": raw_text}, raw_text

    return result, json.dumps(result, ensure_ascii=False)


def _extract_content_text(content: list[Any]) -> str:
    parts: list[str] = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text":
            text = item.get("text")
            if isinstance(text, str):
                parts.append(text)
        elif isinstance(item, str):
            parts.append(item)
    return "\n".join(parts).strip()


class ProduckMCPClient:
    """Async MCP router client with strict timeouts and exponential-backoff retries."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        mcp_url: str | None = None,
        timeout_seconds: float | None = None,
        max_retries: int | None = None,
        retry_base_delay: float | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        raw_key = os.getenv("PRODUCK_API_KEY", "") if api_key is None else api_key
        self.api_key = raw_key.strip()
        self.mcp_url = (
            os.getenv("PRODUCK_MCP_URL", DEFAULT_MCP_URL) if mcp_url is None else mcp_url
        ).strip()
        self.timeout_seconds = float(
            os.getenv("MCP_TIMEOUT_SECONDS", "15") if timeout_seconds is None else timeout_seconds
        )
        self.max_retries = int(
            os.getenv("MCP_MAX_RETRIES", "2") if max_retries is None else max_retries
        )
        self.retry_base_delay = float(
            os.getenv("MCP_RETRY_BASE_DELAY", "0.5")
            if retry_base_delay is None
            else retry_base_delay
        )
        self._transport = transport
        self._session_id: str | None = None
        self._request_counter = 0

    @property
    def is_configured(self) -> bool:
        """Return True when a non-placeholder PRODUCK_API_KEY is available."""
        return not is_placeholder_key(self.api_key)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    def _next_id(self) -> int:
        self._request_counter += 1
        return self._request_counter

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> MCPCallResult:
        """Invoke a Produck MCP tool (search or execute) with retry & timeout controls."""
        if not self.is_configured:
            raise MCPConfigError(
                "PRODUCK_API_KEY is not configured. Copy .env.example to .env and add your key."
            )

        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
            },
        }

        total_attempts = self.max_retries + 1
        start = time.perf_counter()
        last_error: MCPError | None = None
        secrets = [self.api_key]

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout_seconds),
            transport=self._transport,
        ) as client:
            for attempt in range(1, total_attempts + 1):
                try:
                    response = await client.post(
                        self.mcp_url,
                        headers=self._headers(),
                        json=payload,
                    )
                except httpx.TimeoutException as exc:
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                    last_error = MCPTimeoutError(
                        f"Timed out calling MCP tool '{tool_name}' after {self.timeout_seconds}s "
                        f"(attempt {attempt}/{total_attempts}): {sanitize_text(str(exc), secrets)}",
                        attempt_count=attempt,
                        latency_ms=elapsed_ms,
                    )
                    if attempt < total_attempts:
                        await asyncio.sleep(self.retry_base_delay * (2 ** (attempt - 1)))
                        continue
                    raise last_error from exc
                except (httpx.ConnectError, httpx.RemoteProtocolError) as exc:
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                    last_error = MCPUpstreamError(
                        f"Network error calling MCP tool '{tool_name}' "
                        f"(attempt {attempt}/{total_attempts}): {sanitize_text(str(exc), secrets)}",
                        attempt_count=attempt,
                        latency_ms=elapsed_ms,
                    )
                    if attempt < total_attempts:
                        await asyncio.sleep(self.retry_base_delay * (2 ** (attempt - 1)))
                        continue
                    raise last_error from exc

                session_header = response.headers.get("mcp-session-id")
                if session_header:
                    self._session_id = session_header

                if response.status_code in TRANSIENT_STATUS_CODES:
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                    last_error = MCPUpstreamError(
                        f"Transient HTTP {response.status_code} from MCP router on '{tool_name}' "
                        f"(attempt {attempt}/{total_attempts}).",
                        status_code=response.status_code,
                        attempt_count=attempt,
                        latency_ms=elapsed_ms,
                    )
                    if attempt < total_attempts:
                        await asyncio.sleep(self.retry_base_delay * (2 ** (attempt - 1)))
                        continue
                    raise last_error

                if response.status_code >= 400:
                    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                    detail = sanitize_text(response.text[:250], secrets)
                    raise MCPUpstreamError(
                        f"MCP router rejected '{tool_name}' with HTTP {response.status_code}: {detail}",
                        status_code=response.status_code,
                        attempt_count=attempt,
                        latency_ms=elapsed_ms,
                    )

                rpc_payload = _extract_json_rpc_payload(response)
                try:
                    data, raw_text = _unwrap_tool_result(rpc_payload)
                except MCPUpstreamError as exc:
                    exc.attempt_count = attempt
                    exc.latency_ms = round((time.perf_counter() - start) * 1000, 2)
                    raise

                elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
                return MCPCallResult(
                    tool=tool_name,
                    data=sanitize_payload(data, secrets, max_string_len=1200, max_items=25),
                    raw_text=sanitize_text(raw_text, secrets),
                    status_code=response.status_code,
                    attempt_count=attempt,
                    latency_ms=elapsed_ms,
                )

        if last_error is not None:
            raise last_error
        raise MCPUpstreamError(f"Unexpected retry termination for '{tool_name}'.")

    async def search(self, code: str) -> MCPCallResult:
        """Call Produck MCP search({ code }) to discover relevant API endpoints."""
        return await self.call_tool("search", {"code": code})

    async def execute(self, code: str) -> MCPCallResult:
        """Call Produck MCP execute({ code }) to invoke a discovered API route."""
        return await self.call_tool("execute", {"code": code})
