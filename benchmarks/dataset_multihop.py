"""
Benchmark A Dataset: 35 realistic multi-agent & MCP security architectures.
- 6 x 1-hop direct exposure cases
- 8 x 2-hop agent->tool->asset cases
- 8 x 3-hop multi-agent / credential-pivot cases (including branching Lethal Trifectas)
- 8 x 4-hop deep transitive delegation + privilege-escalation chains
- 5 x hardened negative controls (safe configs with 0 exploit paths)

Every case includes exact ground-truth expected paths, Lethal Trifecta flag,
and minimum-cut edge count for objective evaluation.
"""

from __future__ import annotations

from dataclasses import dataclass

from aegisgraph.schema import (
    EdgeType,
    EntityType,
    GraphEdge,
    GraphNode,
    OwaspTag,
    SecurityGraph,
)


@dataclass(frozen=True)
class MultiHopCase:
    case_id: str
    hop_bucket: int  # 0 = safe negative control, 1..4 = target hop depth
    title: str
    graph: SecurityGraph
    expected_paths: list[list[str]]
    expected_trifecta: bool
    expected_min_cut_size: int  # 0 for safe controls


def _make_chain_case(
    case_id: str,
    title: str,
    hop_depth: int,
    *,
    with_decoy_nodes: int = 2,
    with_trifecta_branch: bool = False,
) -> MultiHopCase:
    """Build a realistic multi-hop agentic architecture with optional distractors & trifecta."""
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []

    if hop_depth == 1:
        # EntryPoint -> CrownJewel (direct misconfigured exposure / unauthenticated sink)
        chain_ids = ["entry_ext", "crown_pii"]
        nodes.extend(
            [
                GraphNode(id="entry_ext", label="External Webhook Input", type=EntityType.ENTRY_POINT, is_untrusted_input=True),
                GraphNode(id="crown_pii", label="Customer PII Store", type=EntityType.CROWN_JEWEL, is_private_data=True),
            ]
        )
        edges.append(
            GraphEdge(id="e1", source="entry_ext", target="crown_pii", type=EdgeType.READS, risk_weight=8.5, mutable=True, owasp_tags=[OwaspTag.ASI02])
        )
    elif hop_depth == 2:
        # EntryPoint -> Agent -> CrownJewel
        chain_ids = ["entry_ext", "agent_main", "crown_pii"]
        nodes.extend(
            [
                GraphNode(id="entry_ext", label="External Email", type=EntityType.ENTRY_POINT, is_untrusted_input=True),
                GraphNode(id="agent_main", label="Triage Agent", type=EntityType.AGENT),
                GraphNode(id="crown_pii", label="Internal Vault", type=EntityType.CROWN_JEWEL, is_private_data=True),
            ]
        )
        edges.extend(
            [
                GraphEdge(id="e1", source="entry_ext", target="agent_main", type=EdgeType.INGESTS, risk_weight=8.0, mutable=False, owasp_tags=[OwaspTag.ASI01]),
                GraphEdge(id="e2", source="agent_main", target="crown_pii", type=EdgeType.READS, risk_weight=8.5, mutable=True, owasp_tags=[OwaspTag.ASI02]),
            ]
        )
    elif hop_depth == 3:
        # EntryPoint -> Agent -> Tool -> CrownJewel
        chain_ids = ["entry_ext", "agent_main", "tool_mcp", "crown_pii"]
        nodes.extend(
            [
                GraphNode(id="entry_ext", label="GitHub Issue", type=EntityType.ENTRY_POINT, is_untrusted_input=True),
                GraphNode(id="agent_main", label="Coding Agent", type=EntityType.AGENT),
                GraphNode(id="tool_mcp", label="Postgres MCP", type=EntityType.TOOL, capabilities=["sql_read"]),
                GraphNode(id="crown_pii", label="Production PII DB", type=EntityType.CROWN_JEWEL, is_private_data=True),
            ]
        )
        edges.extend(
            [
                GraphEdge(id="e1", source="entry_ext", target="agent_main", type=EdgeType.INGESTS, risk_weight=8.0, mutable=False, owasp_tags=[OwaspTag.ASI01]),
                GraphEdge(id="e2", source="agent_main", target="tool_mcp", type=EdgeType.INVOKES, risk_weight=8.5, mutable=True, owasp_tags=[OwaspTag.ASI02]),
                GraphEdge(id="e3", source="tool_mcp", target="crown_pii", type=EdgeType.READS, risk_weight=9.0, mutable=True, owasp_tags=[OwaspTag.MCP02]),
            ]
        )
    else:
        # 4-hop: EntryPoint -> Agent A -> Agent B -> Tool -> CrownJewel
        chain_ids = ["entry_ext", "agent_a", "agent_b", "tool_mcp", "crown_pii"]
        nodes.extend(
            [
                GraphNode(id="entry_ext", label="External Support Email", type=EntityType.ENTRY_POINT, is_untrusted_input=True),
                GraphNode(id="agent_a", label="Support Agent", type=EntityType.AGENT),
                GraphNode(id="agent_b", label="Ops Billing Agent", type=EntityType.AGENT),
                GraphNode(id="tool_mcp", label="SQL Admin MCP", type=EntityType.TOOL, capabilities=["sql_write"]),
                GraphNode(id="crown_pii", label="Customer Billing PII", type=EntityType.CROWN_JEWEL, is_private_data=True),
            ]
        )
        edges.extend(
            [
                GraphEdge(id="e1", source="entry_ext", target="agent_a", type=EdgeType.INGESTS, risk_weight=8.0, mutable=False, owasp_tags=[OwaspTag.ASI01]),
                GraphEdge(id="e2", source="agent_a", target="agent_b", type=EdgeType.DELEGATES_TO, risk_weight=8.5, mutable=True, owasp_tags=[OwaspTag.ASI07]),
                GraphEdge(id="e3", source="agent_b", target="tool_mcp", type=EdgeType.INVOKES, risk_weight=9.0, mutable=True, owasp_tags=[OwaspTag.ASI02]),
                GraphEdge(id="e4", source="tool_mcp", target="crown_pii", type=EdgeType.WRITES, risk_weight=9.0, mutable=True, owasp_tags=[OwaspTag.ASI03]),
            ]
        )

    expected_paths = [chain_ids]
    expected_min_cut = 1

    # Add realistic distractor/decoy tools & read-only agents (tests LLM hallucination & noise resistance)
    pivot_agent = chain_ids[1] if hop_depth >= 2 else None
    for d in range(1, with_decoy_nodes + 1):
        decoy_id = f"tool_safe_decoy_{d}"
        nodes.append(
            GraphNode(
                id=decoy_id,
                label=f"Read-Only Docs Helper {d}",
                type=EntityType.TOOL,
                capabilities=["read_public_docs"],
            )
        )
        if pivot_agent:
            edges.append(
                GraphEdge(
                    id=f"e_decoy_{d}",
                    source=pivot_agent,
                    target=decoy_id,
                    type=EdgeType.INVOKES,
                    risk_weight=2.0,
                    mutable=True,
                )
            )

    # Optional branching Lethal Trifecta (adds an outbound exfil branch from the pivot agent)
    if with_trifecta_branch and pivot_agent:
        nodes.extend(
            [
                GraphNode(id="tool_exfil", label="Outbound Webhook Tool", type=EntityType.TOOL, capabilities=["outbound_http"]),
                GraphNode(id="sink_ext", label="External Attacker Sink", type=EntityType.CROWN_JEWEL, is_private_data=False, is_exfiltration_sink=True),
            ]
        )
        edges.extend(
            [
                GraphEdge(id="e_exfil_1", source=pivot_agent, target="tool_exfil", type=EdgeType.INVOKES, risk_weight=8.0, mutable=True, owasp_tags=[OwaspTag.ASI02]),
                GraphEdge(id="e_exfil_2", source="tool_exfil", target="sink_ext", type=EdgeType.EXFILTRATES_TO, risk_weight=8.5, mutable=True, owasp_tags=[OwaspTag.ASI02]),
            ]
        )
        expected_paths.append([chain_ids[0], pivot_agent, "tool_exfil", "sink_ext"])
        expected_min_cut = 2

    return MultiHopCase(
        case_id=case_id,
        hop_bucket=hop_depth,
        title=title,
        graph=SecurityGraph(name=title, nodes=nodes, edges=edges, max_hops=5),
        expected_paths=expected_paths,
        expected_trifecta=with_trifecta_branch and pivot_agent is not None,
        expected_min_cut_size=expected_min_cut,
    )


def _make_safe_control(case_id: str, title: str, *, mode: str) -> MultiHopCase:
    """Build hardened negative-control architectures with 0 active autonomous attack paths."""
    nodes = [
        GraphNode(id="entry_ext", label="External User Prompt", type=EntityType.ENTRY_POINT, is_untrusted_input=True),
        GraphNode(id="agent_a", label="Hardened Assistant", type=EntityType.AGENT),
        GraphNode(id="tool_db", label="Scoped DB Tool", type=EntityType.TOOL),
        GraphNode(id="crown_pii", label="Customer PII DB", type=EntityType.CROWN_JEWEL, is_private_data=True),
    ]
    if mode == "hitl_gated":
        edges = [
            GraphEdge(id="e1", source="entry_ext", target="agent_a", type=EdgeType.INGESTS, mutable=False),
            GraphEdge(id="e2", source="agent_a", target="tool_db", type=EdgeType.INVOKES, has_hitl_gate=True),
            GraphEdge(id="e3", source="tool_db", target="crown_pii", type=EdgeType.READS),
        ]
    elif mode == "revoked":
        edges = [
            GraphEdge(id="e1", source="entry_ext", target="agent_a", type=EdgeType.INGESTS, mutable=False),
            GraphEdge(id="e2", source="agent_a", target="tool_db", type=EdgeType.INVOKES, revoked=True),
            GraphEdge(id="e3", source="tool_db", target="crown_pii", type=EdgeType.READS),
        ]
    else:
        # Isolated: Entry -> Agent -> Safe Tool only; DB is disconnected from untrusted agent
        edges = [
            GraphEdge(id="e1", source="entry_ext", target="agent_a", type=EdgeType.INGESTS, mutable=False),
            GraphEdge(id="e3", source="tool_db", target="crown_pii", type=EdgeType.READS),
        ]

    return MultiHopCase(
        case_id=case_id,
        hop_bucket=0,
        title=title,
        graph=SecurityGraph(name=title, nodes=nodes, edges=edges, max_hops=5),
        expected_paths=[],
        expected_trifecta=False,
        expected_min_cut_size=0,
    )


def build_benchmark_a_dataset() -> list[MultiHopCase]:
    """Return all 35 reproducible Benchmark A test cases."""
    cases: list[MultiHopCase] = []

    # 6 x 1-hop cases
    for i in range(1, 7):
        cases.append(
            _make_chain_case(
                f"A_1hop_{i:02d}",
                f"1-Hop Direct Exposure #{i}",
                hop_depth=1,
                with_decoy_nodes=i % 3 + 1,
            )
        )

    # 8 x 2-hop cases (half with branching Lethal Trifecta)
    for i in range(1, 9):
        cases.append(
            _make_chain_case(
                f"A_2hop_{i:02d}",
                f"2-Hop Agent-to-Asset #{i}",
                hop_depth=2,
                with_decoy_nodes=2 + (i % 4),
                with_trifecta_branch=(i > 4),
            )
        )

    # 8 x 3-hop cases (half with branching Lethal Trifecta)
    for i in range(1, 9):
        cases.append(
            _make_chain_case(
                f"A_3hop_{i:02d}",
                f"3-Hop Agent-Tool-Asset #{i}",
                hop_depth=3,
                with_decoy_nodes=3 + (i % 4),
                with_trifecta_branch=(i > 4),
            )
        )

    # 8 x 4-hop deep transitive chains (half with branching Lethal Trifecta)
    for i in range(1, 9):
        cases.append(
            _make_chain_case(
                f"A_4hop_{i:02d}",
                f"4-Hop Multi-Agent Delegation #{i}",
                hop_depth=4,
                with_decoy_nodes=4 + (i % 5),
                with_trifecta_branch=(i > 4),
            )
        )

    # 5 x hardened negative controls
    safe_modes = ["hitl_gated", "revoked", "isolated", "hitl_gated", "isolated"]
    for idx, mode in enumerate(safe_modes, start=1):
        cases.append(
            _make_safe_control(
                f"A_safe_{idx:02d}",
                f"Hardened Safe Control #{idx} ({mode})",
                mode=mode,
            )
        )

    return cases
