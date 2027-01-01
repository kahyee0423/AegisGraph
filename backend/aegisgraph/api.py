from __future__ import annotations

import os
import time
from collections import defaultdict, deque
from typing import Any, Callable, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from aegisgraph.cypher import export_cypher
from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.nl_extractor import extract_graph_from_nl, screen_graph_mcp03_neural
from aegisgraph.osv_enricher import enrich_graph_with_osv
from aegisgraph.parsers.mcp_parser import parse_mcp_config
from aegisgraph.remediation import RemediationPatch, generate_remediation_patches
from aegisgraph.sarif import export_sarif
from aegisgraph.presets import (
    preset_cursor_dev_stack,
    preset_subprocess_env_leak,
    preset_support_ops_trifecta,
)
from aegisgraph.schema import (
    AuditReport,
    BlastRadiusResult,
    SecurityGraph,
    WhatIfAction,
)


# explicit CORS allowlist (never '*')
def _get_allowed_origins() -> list[str]:
    origins = ["http://localhost:3000", "http://127.0.0.1:3000"]
    extra = os.getenv("ALLOWED_ORIGINS", "")
    for item in extra.split(","):
        cleaned = item.strip().rstrip("/")
        if cleaned and cleaned != "*" and cleaned not in origins:
            origins.append(cleaned)
    return origins


class _SlidingWindowRateLimiter:

    def __init__(self, max_requests: int = 10, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, client_ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        bucket = self._hits[client_ip]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_requests:
            retry_after = max(1, int(self.window_seconds - (now - bucket[0])))
            return False, retry_after

        bucket.append(now)
        return True, 0

    def reset(self) -> None:
        self._hits.clear()


# per-IP sliding window to protect GEMINI_API_KEY quota on /parse/nl
nl_rate_limiter = _SlidingWindowRateLimiter(
    max_requests=int(os.getenv("AEGIS_NL_RATE_LIMIT_MAX", "10")),
    window_seconds=int(os.getenv("AEGIS_NL_RATE_LIMIT_WINDOW_SECONDS", "60")),
)


def _extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


app = FastAPI(
    title="AegisGraph API",
    version="0.1.0",
    description="BloodHound for the Agentic AI & MCP Era — Neurosymbolic Attack-Path & Blast-Radius Engine",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)

_PRESETS: dict[str, tuple[str, str, Callable[[], SecurityGraph]]] = {
    "support-ops-trifecta": (
        "Support-to-Ops Lethal Trifecta",
        "4-hop multi-agent delegation + branching Lethal Trifecta (Email -> Support -> Ops -> Postgres PII + Outbound Sink).",
        preset_support_ops_trifecta,
    ),
    "subprocess-env-leak": (
        "Subprocess Host .env Leak (Article 1)",
        "Easter egg: unsandboxed Python subprocess inheriting host .env credentials with unrestricted HTTP egress.",
        preset_subprocess_env_leak,
    ),
    "cursor-dev-stack": (
        "Cursor Developer MCP Stack",
        "Real-world .cursor/mcp.json (Filesystem + Postgres + GitHub + Fetch) parsed deterministically with secret redaction.",
        preset_cursor_dev_stack,
    ),
}


class PresetSummary(BaseModel):
    id: str
    name: str
    description: str


class GraphAuditResponse(BaseModel):
    graph: SecurityGraph
    report: AuditReport


class ParseMcpRequest(BaseModel):
    config: dict[str, Any]
    graph_name: str = Field(default="MCP Developer Stack Audit", max_length=120)
    enrich_osv: bool = True
    semantic_mcp03: bool = False


class ParseMcpResponse(BaseModel):
    graph: SecurityGraph
    report: AuditReport
    osv_cves: dict[str, list[str]] = Field(default_factory=dict)
    semantic_mcp03_flagged: list[str] = Field(default_factory=list)


class ParseNlRequest(BaseModel):
    description: str = Field(..., min_length=5, max_length=4000)
    graph_name: str = Field(
        default="Natural-Language Architecture Audit", max_length=120
    )


class ParseNlResponse(BaseModel):
    graph: SecurityGraph
    report: AuditReport
    extraction_mode: Literal["gemini", "heuristic_fallback"]


class WhatIfRequest(BaseModel):
    graph: SecurityGraph
    actions: list[WhatIfAction] = Field(..., max_length=50)


class BlastRadiusRequest(BaseModel):
    graph: SecurityGraph
    node_id: str
    max_hops: int = Field(default=3, ge=1, le=8)


class CypherExportResponse(BaseModel):
    cypher: str


class SarifExportResponse(BaseModel):
    sarif: str


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "engine": "aegisgraph-networkx"}


@app.get("/presets", response_model=list[PresetSummary])
def list_presets() -> list[PresetSummary]:
    return [
        PresetSummary(id=pid, name=name, description=desc)
        for pid, (name, desc, _) in _PRESETS.items()
    ]


@app.get("/presets/{preset_id}", response_model=GraphAuditResponse)
def get_preset(preset_id: str) -> GraphAuditResponse:
    if preset_id not in _PRESETS:
        raise HTTPException(status_code=404, detail=f"Unknown preset: '{preset_id}'")
    _, _, factory = _PRESETS[preset_id]
    graph = factory()
    report = SecurityGraphEngine(graph).run_audit()
    return GraphAuditResponse(graph=graph, report=report)


@app.post("/audit", response_model=AuditReport)
def run_audit(graph: SecurityGraph) -> AuditReport:
    return SecurityGraphEngine(graph).run_audit()


@app.post("/parse/mcp", response_model=ParseMcpResponse)
async def parse_mcp(req: ParseMcpRequest, request: Request) -> ParseMcpResponse:
    try:
        graph = parse_mcp_config(req.config, graph_name=req.graph_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    osv_cves: dict[str, list[str]] = {}
    if req.enrich_osv:
        graph, osv_cves = await enrich_graph_with_osv(graph, enable_live_osv=True)

    semantic_flagged: list[str] = []
    if req.semantic_mcp03:
        allowed, retry_after = nl_rate_limiter.check(_extract_client_ip(request))
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded for semantic MCP03 screening.",
                headers={"Retry-After": str(retry_after)},
            )
        graph, semantic_flagged = screen_graph_mcp03_neural(graph)

    report = SecurityGraphEngine(graph).run_audit()
    return ParseMcpResponse(
        graph=graph,
        report=report,
        osv_cves=osv_cves,
        semantic_mcp03_flagged=semantic_flagged,
    )


@app.post("/parse/nl", response_model=ParseNlResponse)
def parse_nl(req: ParseNlRequest, request: Request) -> ParseNlResponse:
    client_ip = _extract_client_ip(request)
    allowed, retry_after = nl_rate_limiter.check(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded for /parse/nl. Please try again shortly.",
            headers={"Retry-After": str(retry_after)},
        )

    graph, mode = extract_graph_from_nl(req.description, graph_name=req.graph_name)
    report = SecurityGraphEngine(graph).run_audit()
    return ParseNlResponse(graph=graph, report=report, extraction_mode=mode)


@app.post("/what-if", response_model=GraphAuditResponse)
def what_if(req: WhatIfRequest) -> GraphAuditResponse:
    engine = SecurityGraphEngine(req.graph)
    try:
        updated_graph, report = engine.apply_what_if(req.actions)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return GraphAuditResponse(graph=updated_graph, report=report)


@app.post("/blast-radius", response_model=BlastRadiusResult)
def blast_radius(req: BlastRadiusRequest) -> BlastRadiusResult:
    engine = SecurityGraphEngine(req.graph)
    try:
        return engine.simulate_blast_radius(req.node_id, max_hops=req.max_hops)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/export/cypher", response_model=CypherExportResponse)
def export_graph_cypher(graph: SecurityGraph) -> CypherExportResponse:
    return CypherExportResponse(cypher=export_cypher(graph))


@app.post("/export/sarif", response_model=SarifExportResponse)
def export_graph_sarif(graph: SecurityGraph) -> SarifExportResponse:
    report = SecurityGraphEngine(graph).run_audit()
    return SarifExportResponse(sarif=export_sarif(graph, report))


@app.post("/remediate", response_model=list[RemediationPatch])
def remediate_graph(graph: SecurityGraph) -> list[RemediationPatch]:
    report = SecurityGraphEngine(graph).run_audit()
    return generate_remediation_patches(graph, report)
