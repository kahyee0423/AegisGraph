"""Unit tests for the deterministic NetworkX SecurityGraphEngine."""

from __future__ import annotations

from aegisgraph.cypher import export_cypher
from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.presets import (
    preset_subprocess_env_leak,
    preset_support_ops_trifecta,
)
from aegisgraph.schema import (
    EdgeType,
    EntityType,
    GraphEdge,
    GraphNode,
    Provenance,
    SecurityGraph,
    WhatIfAction,
)


def test_support_ops_multi_hop_and_branching_lethal_trifecta() -> None:
    graph = preset_support_ops_trifecta()
    engine = SecurityGraphEngine(graph)
    report = engine.run_audit()

    assert report.invariants_passed is True
    assert report.total_attack_paths >= 3
    assert report.shortest_hop_depth == 3
    assert report.longest_hop_depth == 5
    assert report.risk_level == "Critical"
    assert report.global_risk_score >= 80
    assert report.computation_ms < 50.0

    # Branching Lethal Trifecta: Support Agent reaches PII via Ops Agent AND reaches Sink via Email Tool
    assert len(report.lethal_trifectas) == 1
    trifecta = report.lethal_trifectas[0]
    assert trifecta.pivot_node_id == "agent_support"
    assert "entry_ext_email" in trifecta.entry_points
    assert "crown_customer_pii" in trifecta.private_data_nodes
    assert "sink_external_webhook" in trifecta.exfiltration_sinks


def test_weighted_min_cut_respects_immutable_entry_edges() -> None:
    graph = preset_support_ops_trifecta()
    engine = SecurityGraphEngine(graph)
    report = engine.run_audit()

    min_cuts = [c for c in report.chokepoints if c.strategy == "weighted_min_cut"]
    assert len(min_cuts) == 1
    cut = min_cuts[0]

    # Immutable external email ingress must NEVER be recommended for revocation
    assert "e1_email_to_support" not in cut.edge_ids
    assert cut.paths_eliminated_pct == 100.0
    assert len(cut.edge_ids) == 2  # One edge on the Ops/PII branch + one on the Email/Exfil branch

    # Applying the recommended min-cut via What-If must eliminate 100% of attack paths
    actions = [WhatIfAction(edge_id=eid, action="revoke") for eid in cut.edge_ids]
    _, updated_report = engine.apply_what_if(actions)
    assert updated_report.total_attack_paths == 0
    assert len(updated_report.lethal_trifectas) == 0
    assert updated_report.risk_level == "Low"
    assert updated_report.global_risk_score < report.global_risk_score


def test_what_if_hitl_gate_breaks_trifecta_fast() -> None:
    graph = preset_support_ops_trifecta()
    engine = SecurityGraphEngine(graph)

    # Insert a HITL gate on Support -> Ops delegation
    _, updated = engine.apply_what_if(
        [WhatIfAction(edge_id="e2_support_delegates_ops", action="add_hitl")]
    )
    assert updated.computation_ms < 50.0
    # Private data is no longer reachable from Support Agent, so Lethal Trifecta vanishes
    assert len(updated.lethal_trifectas) == 0
    assert all("crown_customer_pii" not in p.path_nodes for p in updated.attack_paths)


def test_blast_radius_simulation() -> None:
    graph = preset_support_ops_trifecta()
    engine = SecurityGraphEngine(graph)

    blast = engine.simulate_blast_radius("agent_ops", max_hops=3)
    assert blast.source_node_id == "agent_ops"
    assert blast.reachable_by_hop[1] == ["tool_sql_mcp"]
    assert blast.reachable_by_hop[2] == ["identity_db_sa"]
    assert blast.reachable_by_hop[3] == ["crown_customer_pii"]
    assert "crown_customer_pii" in blast.reachable_crown_jewels
    assert "identity_db_sa" in blast.reachable_identities


def test_article1_subprocess_env_leak_preset() -> None:
    graph = preset_subprocess_env_leak()
    engine = SecurityGraphEngine(graph)
    report = engine.run_audit()

    assert report.invariants_passed is True
    assert report.total_attack_paths == 2
    assert len(report.lethal_trifectas) == 1
    assert report.lethal_trifectas[0].pivot_node_id == "agent_sim"

    # Single-edge min-cut should identify e2_sim_to_subproc (cost 1.0)
    min_cut = next(c for c in report.chokepoints if c.strategy == "weighted_min_cut")
    assert min_cut.edge_ids == ["e2_sim_to_subproc"]


def test_invariants_catch_dangling_and_low_confidence_edges() -> None:
    graph = SecurityGraph(
        name="Broken Graph",
        nodes=[
            GraphNode(id="a", label="Entry", type=EntityType.ENTRY_POINT),
            GraphNode(
                id="b",
                label="Agent",
                type=EntityType.AGENT,
                provenance=Provenance.INFERRED,
                confidence=0.45,
            ),
        ],
        edges=[
            GraphEdge(
                id="e_dangling",
                source="a",
                target="missing_node",
                type=EdgeType.INGESTS,
            )
        ],
    )
    report = SecurityGraphEngine(graph).run_audit()
    assert report.invariants_passed is False
    codes = {v.code for v in report.invariant_violations}
    assert "DANGLING_EDGE_TARGET" in codes
    assert "LOW_CONFIDENCE_INFERRED_NODE" in codes


def test_cypher_export_generates_valid_merge_statements() -> None:
    graph = preset_subprocess_env_leak()
    cypher = export_cypher(graph)
    assert "MERGE (n:EntryPoint" in cypher
    assert "MERGE (a)-[r:INHERITS_ENV" in cypher
    assert "CVE-2026-0756" in cypher
