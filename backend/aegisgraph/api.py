"""FastAPI server for AegisGraph — Neurosymbolic Attack-Path & Blast-Radius Engine."""

from __future__ import annotations

from typing import Any, Callable, Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from aegisgraph.cypher import export_cypher
from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.nl_extractor import extract_graph_from_nl
from aegisgraph.osv_enricher import enrich_graph_with_osv
from aegisgraph.parsers.mcp_parser import parse_mcp_config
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

app = FastAPI(
    title="AegisGraph API",
    version="0.1.0",
    description="BloodHound for the Agentic AI & MCP Era — Neurosymbolic Attack-Path & Blast-Radius Engine",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000", "*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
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
    graph_name: str = "MCP Developer Stack Audit"
    enrich_osv: bool = True


class ParseMcpResponse(BaseModel):
    graph: SecurityGraph
    report: AuditReport
    osv_cves: dict[str, list[str]] = Field(default_factory=dict)


class ParseNlRequest(BaseModel):
    description: str = Field(..., min_length=5)
    graph_name: str = "Natural-Language Architecture Audit"


class ParseNlResponse(BaseModel):
    graph: SecurityGraph
    report: AuditReport
    extraction_mode: Literal["gemini", "heuristic_fallback"]


class WhatIfRequest(BaseModel):
    graph: SecurityGraph
    actions: list[WhatIfAction]


class BlastRadiusRequest(BaseModel):
    graph: SecurityGraph
    node_id: str
    max_hops: int = Field(default=3, ge=1, le=8)


class CypherExportResponse(BaseModel):
    cypher: str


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
async def parse_mcp(req: ParseMcpRequest) -> ParseMcpResponse:
    try:
        graph = parse_mcp_config(req.config, graph_name=req.graph_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    osv_cves: dict[str, list[str]] = {}
    if req.enrich_osv:
        graph, osv_cves = await enrich_graph_with_osv(graph, enable_live_osv=True)

    report = SecurityGraphEngine(graph).run_audit()
    return ParseMcpResponse(graph=graph, report=report, osv_cves=osv_cves)


@app.post("/parse/nl", response_model=ParseNlResponse)
def parse_nl(req: ParseNlRequest) -> ParseNlResponse:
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
