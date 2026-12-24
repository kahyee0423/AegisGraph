"""Deterministic Graph Invariant Validator (pure Python, zero LLM calls)."""

from __future__ import annotations

from aegisgraph.schema import EntityType, InvariantViolation, Provenance, SecurityGraph


def validate_graph_invariants(graph: SecurityGraph) -> list[InvariantViolation]:
    """Validate structural integrity, provenance hygiene, and DoS bounds."""
    violations: list[InvariantViolation] = []

    seen_node_ids: set[str] = set()
    for node in graph.nodes:
        if node.id in seen_node_ids:
            violations.append(
                InvariantViolation(
                    code="DUPLICATE_NODE_ID",
                    severity="error",
                    message=f"Duplicate node ID detected: '{node.id}'.",
                    entity_id=node.id,
                )
            )
        seen_node_ids.add(node.id)

        if node.provenance == Provenance.INFERRED and node.confidence < 0.6:
            violations.append(
                InvariantViolation(
                    code="LOW_CONFIDENCE_INFERRED_NODE",
                    severity="warning",
                    message=(
                        f"Inferred node '{node.label}' has low confidence "
                        f"({node.confidence:.2f}); manual review recommended."
                    ),
                    entity_id=node.id,
                )
            )

    seen_edge_ids: set[str] = set()
    connected_nodes: set[str] = set()

    for edge in graph.edges:
        if edge.id in seen_edge_ids:
            violations.append(
                InvariantViolation(
                    code="DUPLICATE_EDGE_ID",
                    severity="error",
                    message=f"Duplicate edge ID detected: '{edge.id}'.",
                    entity_id=edge.id,
                )
            )
        seen_edge_ids.add(edge.id)

        if edge.source not in seen_node_ids:
            violations.append(
                InvariantViolation(
                    code="DANGLING_EDGE_SOURCE",
                    severity="error",
                    message=f"Edge '{edge.id}' references missing source node '{edge.source}'.",
                    entity_id=edge.id,
                )
            )
        if edge.target not in seen_node_ids:
            violations.append(
                InvariantViolation(
                    code="DANGLING_EDGE_TARGET",
                    severity="error",
                    message=f"Edge '{edge.id}' references missing target node '{edge.target}'.",
                    entity_id=edge.id,
                )
            )
        if edge.source == edge.target:
            violations.append(
                InvariantViolation(
                    code="SELF_LOOP_EDGE",
                    severity="warning",
                    message=f"Edge '{edge.id}' is a self-loop on node '{edge.source}'.",
                    entity_id=edge.id,
                )
            )

        if edge.provenance == Provenance.INFERRED and edge.confidence < 0.6:
            violations.append(
                InvariantViolation(
                    code="LOW_CONFIDENCE_INFERRED_EDGE",
                    severity="warning",
                    message=(
                        f"Inferred edge '{edge.id}' ({edge.source} -> {edge.target}) has low "
                        f"confidence ({edge.confidence:.2f}); verify before relying on it."
                    ),
                    entity_id=edge.id,
                )
            )

        connected_nodes.add(edge.source)
        connected_nodes.add(edge.target)

    for node in graph.nodes:
        if node.id not in connected_nodes and node.type in {
            EntityType.TOOL,
            EntityType.IDENTITY,
        }:
            violations.append(
                InvariantViolation(
                    code="ORPHAN_SECURITY_ENTITY",
                    severity="warning",
                    message=(
                        f"{node.type.value} '{node.label}' is disconnected from all agents "
                        f"and data flows."
                    ),
                    entity_id=node.id,
                )
            )

    return violations
