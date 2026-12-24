"""Strongly typed Pydantic v2 schema for AegisGraph security knowledge graphs."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


class EntityType(str, Enum):
    """5 core color-coded entity classes rendered on the AegisGraph canvas."""

    ENTRY_POINT = "EntryPoint"  # Red: untrusted inputs (emails, prompts, GitHub issues)
    AGENT = "Agent"  # Blue: LLM agents, orchestrators, coding assistants
    TOOL = "Tool"  # Yellow: MCP servers, function tools, shell/HTTP tools
    IDENTITY = "Identity"  # Orange: service accounts, API keys, OAuth tokens, .env secrets
    CROWN_JEWEL = "CrownJewel"  # Purple: PII databases, secret vaults, outbound exfil sinks


class EdgeType(str, Enum):
    """Typed directed security relationships between entities."""

    INGESTS = "INGESTS"
    DELEGATES_TO = "DELEGATES_TO"
    INVOKES = "INVOKES"
    USES_IDENTITY = "USES_IDENTITY"
    INHERITS_ENV = "INHERITS_ENV"
    READS = "READS"
    WRITES = "WRITES"
    EXFILTRATES_TO = "EXFILTRATES_TO"
    HAS_VULNERABILITY = "HAS_VULNERABILITY"
    PRIVILEGE_ESCALATES = "PRIVILEGE_ESCALATES"


class Provenance(str, Enum):
    """Whether a graph element came from deterministic parsing or LLM extraction."""

    DETERMINISTIC = "deterministic"
    INFERRED = "inferred"


class OwaspTag(str, Enum):
    """OWASP Top 10 for Agentic Applications (2026) & OWASP MCP Top 10."""

    # OWASP Agentic Security Issues (ASI)
    ASI01 = "ASI01: Agent Goal Hijacking"
    ASI02 = "ASI02: Tool Misuse & Exploitation"
    ASI03 = "ASI03: Identity & Privilege Abuse"
    ASI04 = "ASI04: Agentic Supply Chain Vulnerabilities"
    ASI05 = "ASI05: Unexpected Code Execution"
    ASI06 = "ASI06: Memory & Context Poisoning"
    ASI07 = "ASI07: Insecure Inter-Agent Communication"
    ASI08 = "ASI08: Cascading Failures"
    ASI09 = "ASI09: Human-Agent Trust Exploitation"
    ASI10 = "ASI10: Rogue Agents"

    # OWASP MCP Top 10
    MCP01 = "MCP01: Secret & Token Exposure"
    MCP02 = "MCP02: Permission Creep & Over-Privileged Tools"
    MCP03 = "MCP03: Tool Poisoning"
    MCP04 = "MCP04: Supply Chain & Server Compromise"
    MCP05 = "MCP05: Command Injection"
    MCP06 = "MCP06: Prompt Injection via Context"


class GraphNode(BaseModel):
    """A security-relevant node in the Agentic AI / MCP architecture."""

    id: str = Field(..., min_length=1, description="Canonical unique identifier")
    label: str = Field(..., min_length=1, description="Human-readable display name")
    type: EntityType
    description: str = ""
    provenance: Provenance = Provenance.DETERMINISTIC
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    risk_score: float = Field(default=0.0, ge=0.0, le=10.0)

    # Explicit Lethal Trifecta role flags (auto-populated for common types if unset)
    is_untrusted_input: bool = False
    is_private_data: bool = False
    is_exfiltration_sink: bool = False

    capabilities: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    owasp_tags: list[OwaspTag] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _infer_default_trifecta_flags(self) -> GraphNode:
        if self.type == EntityType.ENTRY_POINT and not self.is_untrusted_input:
            self.is_untrusted_input = True
        if (
            self.type == EntityType.CROWN_JEWEL
            and not self.is_private_data
            and not self.is_exfiltration_sink
        ):
            self.is_private_data = True
        return self


class GraphEdge(BaseModel):
    """A directed, weighted permission or data-flow edge between two nodes."""

    id: str = Field(..., min_length=1, description="Unique edge identifier")
    source: str = Field(..., min_length=1)
    target: str = Field(..., min_length=1)
    type: EdgeType
    label: str = ""
    provenance: Provenance = Provenance.DETERMINISTIC
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    # Higher risk_weight = easier/more dangerous for an attacker to traverse
    risk_weight: float = Field(default=5.0, gt=0.0, le=10.0)

    # Remediation modeling for weighted min-cut:
    # Immutable edges (e.g. external attacker emailing a support inbox) cannot be revoked.
    mutable: bool = True
    remediation_cost: float = Field(default=1.0, gt=0.0)

    # Interactive "What-If" remediation toggles
    revoked: bool = False
    has_hitl_gate: bool = False

    owasp_tags: list[OwaspTag] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def is_active_for_autonomous_attack(self) -> bool:
        """An edge is traversable by an autonomous exploit unless revoked or HITL-gated."""
        return not self.revoked and not self.has_hitl_gate


class SecurityGraph(BaseModel):
    """Complete typed security knowledge graph ready for deterministic analysis."""

    name: str = Field(..., min_length=1)
    description: str = ""
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    max_hops: int = Field(default=5, ge=1, le=10)


class AttackPath(BaseModel):
    """A verified multi-hop exploit chain from an untrusted entry point to a target."""

    path_nodes: list[str]
    path_edges: list[str]
    hop_count: int
    risk_score: float = Field(..., ge=0.0, le=100.0)
    entry_point: str
    target: str
    owasp_tags: list[OwaspTag] = Field(default_factory=list)
    contains_inferred_edge: bool = False


class LethalTrifectaFinding(BaseModel):
    """
    Branching Lethal Trifecta detection:
    An agent or execution component reachable from untrusted input that can
    simultaneously reach both private data and an external exfiltration sink.
    """

    pivot_node_id: str
    pivot_node_label: str
    entry_points: list[str]
    private_data_nodes: list[str]
    exfiltration_sinks: list[str]
    severity: Literal["Critical", "High"] = "Critical"
    summary: str


class BlastRadiusResult(BaseModel):
    """Directed BFS reachability from a compromised node."""

    source_node_id: str
    max_hops: int
    reachable_by_hop: dict[int, list[str]]
    total_reachable: int
    coverage_pct: float = Field(..., ge=0.0, le=100.0)
    reachable_crown_jewels: list[str]
    reachable_identities: list[str]
    reachable_exfil_sinks: list[str]


class ChokepointRecommendation(BaseModel):
    """Mathematically derived highest-ROI remediation action."""

    edge_ids: list[str]
    edge_labels: list[str]
    paths_eliminated: int
    paths_eliminated_pct: float = Field(..., ge=0.0, le=100.0)
    strategy: Literal["weighted_min_cut", "single_edge_impact"]
    remediation_action: str


class InvariantViolation(BaseModel):
    """A schema or security invariant failure caught by the deterministic validator."""

    code: str
    severity: Literal["error", "warning"]
    message: str
    entity_id: str | None = None


class WhatIfAction(BaseModel):
    """Interactive remediation toggle applied to an edge."""

    edge_id: str
    action: Literal["revoke", "restore", "add_hitl", "remove_hitl"]


class AuditReport(BaseModel):
    """Complete deterministic security audit returned by SecurityGraphEngine."""

    graph_name: str
    global_risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["Low", "Medium", "High", "Critical"]
    total_attack_paths: int
    shortest_hop_depth: int | None
    longest_hop_depth: int | None
    attack_paths: list[AttackPath]
    lethal_trifectas: list[LethalTrifectaFinding]
    chokepoints: list[ChokepointRecommendation]
    betweenness_top_nodes: list[tuple[str, float]]
    owasp_summary: dict[str, int]
    invariants_passed: bool
    invariant_violations: list[InvariantViolation]
    computation_ms: float
