"""FastAPI entrypoint for the Quackathon multi-service MCP backend."""

from __future__ import annotations

import os

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware

from backend.mcp_client import ProduckMCPClient
from backend.schemas import (
    BenchmarkResponse,
    HealthResponse,
    SamplePrompt,
    WorkflowRequest,
    WorkflowResponse,
)
from backend.workflow import (
    SAMPLE_PROMPTS,
    benchmark_cold_vs_replay,
    run_multi_service_workflow,
)

load_dotenv()


def _parse_cors_origins() -> list[str]:
    raw = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    origins = [item.strip() for item in raw.split(",") if item.strip()]
    return origins or ["http://localhost:5173"]


app = FastAPI(
    title="Quackathon Produck MCP Orchestrator",
    description=(
        "Multi-service FastAPI backend that dynamically discovers and chains real APIs "
        "through the Produck Hosted MCP Router (search + execute)."
    ),
    version="0.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_parse_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.get("/api/health", response_model=HealthResponse, tags=["system"])
async def health_check() -> HealthResponse:
    """Return service health and non-secret MCP configuration status."""
    client = ProduckMCPClient()
    return HealthResponse(
        status="ok",
        mcp_url=client.mcp_url,
        api_key_configured=client.is_configured,
        timeout_seconds=client.timeout_seconds,
        max_retries=client.max_retries,
    )


@app.get("/api/sample-prompts", response_model=list[SamplePrompt], tags=["workflow"])
async def list_sample_prompts() -> list[SamplePrompt]:
    """Return curated one-click sample prompts for the zero-login UI."""
    return SAMPLE_PROMPTS


@app.post("/api/run-workflow", response_model=WorkflowResponse, tags=["workflow"])
async def run_workflow_endpoint(payload: WorkflowRequest) -> WorkflowResponse:
    """Discover routes via MCP search() (or replay verified cache) and execute concurrently."""
    try:
        return await run_multi_service_workflow(payload)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Unexpected orchestration failure while running the multi-service workflow.",
        ) from None


@app.post("/api/benchmark", response_model=BenchmarkResponse, tags=["workflow"])
async def benchmark_endpoint(payload: WorkflowRequest) -> BenchmarkResponse:
    """Run a live Cold Run followed by a Produck Replay and return measured speedup proof."""
    try:
        return await benchmark_cold_vs_replay(payload)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Unexpected failure while running the Cold vs Replay benchmark.",
        ) from None
