"""Strict Pydantic v2 schemas for the OSS Supply-Chain & Security Brief app."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class WorkflowRequest(BaseModel):
    """Incoming request to audit an open-source repo/package via Produck MCP."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        ...,
        min_length=1,
        max_length=1000,
        description="Repo/package prompt such as 'fastapi/fastapi (PyPI)' or 'lodash npm'.",
    )
    max_steps: int = Field(
        default=4,
        ge=1,
        le=5,
        description="Maximum number of distinct API services to chain.",
    )

    @field_validator("query")
    @classmethod
    def strip_and_require_content(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Query must not be empty or whitespace.")
        return cleaned


class DiscoveredRoute(BaseModel):
    """Metadata for a live API route discovered via Produck MCP search()."""

    model_config = ConfigDict(extra="ignore")

    route_id: str | None = Field(default=None, description="Produck routeId identifier.")
    service: str = Field(..., description="Produck provider ID (e.g., github, osv, tavily).")
    method: str = Field(default="GET", description="HTTP method for the route.")
    path: str = Field(..., description="Endpoint path template.")
    auth_status: str = Field(default="public", description="Caller-specific auth status.")
    description: str = Field(default="", description="Short usage description.")
    params_schema: dict[str, Any] = Field(
        default_factory=dict,
        description="Parameter schema summary returned by discovery.",
    )


class TraceStep(BaseModel):
    """Sanitized trace entry for one step in the execution pipeline."""

    model_config = ConfigDict(extra="forbid")

    step_index: int = Field(..., ge=1)
    stage: Literal["search", "execute", "aggregate", "fallback"]
    tool: str = Field(..., description="MCP tool name or internal stage name.")
    endpoint: str = Field(..., description="Discovered routeId or endpoint label.")
    service: str | None = Field(default=None, description="Upstream API/service name.")
    status: Literal["ok", "retrying", "error", "skipped", "fallback"]
    http_status: int | None = Field(default=None)
    latency_ms: float = Field(..., ge=0.0)
    attempt_count: int = Field(default=1, ge=1)
    summary: str = Field(..., description="Human-readable outcome summary.")
    data_preview: dict[str, Any] | list[Any] | str | None = Field(default=None)
    error: str | None = Field(default=None)


class WorkflowResponse(BaseModel):
    """Complete structured output returned by POST /api/run-workflow."""

    model_config = ConfigDict(extra="forbid")

    request_id: str
    query: str
    status: Literal["ok", "partial", "degraded", "error"]
    used_fallback: bool = False
    discovered_routes: list[DiscoveredRoute] = Field(default_factory=list)
    trace: list[TraceStep] = Field(default_factory=list)
    result: dict[str, Any] = Field(default_factory=dict)
    summary: str
    warnings: list[str] = Field(default_factory=list)
    total_latency_ms: float = Field(..., ge=0.0)


class HealthResponse(BaseModel):
    """Backend and MCP configuration health status (never exposes secrets)."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]
    service: str = "quackathon-oss-guard"
    mcp_url: str
    api_key_configured: bool
    timeout_seconds: float
    max_retries: int


class SamplePrompt(BaseModel):
    """One-click sample prompt displayed in the zero-login workspace."""

    model_config = ConfigDict(extra="forbid")

    id: str
    label: str
    query: str
    expected_services: list[str]
    description: str
