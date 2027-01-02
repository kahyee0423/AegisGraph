from __future__ import annotations

import json
import re

from aegisgraph.schema import SecurityGraph

_SAFE_IDENT_RE = re.compile(r"[^A-Za-z0-9_]")
_CTRL_WS_RE = re.compile(r"[\r\n\x00-\x1f]+")


def _cypher_ident(value: str) -> str:
    cleaned = _SAFE_IDENT_RE.sub("_", value)
    if not cleaned or cleaned[0].isdigit():
        cleaned = f"n_{cleaned}"
    return cleaned


def _cypher_str(value: str) -> str:
    return json.dumps(value)


def _cypher_comment(value: str) -> str:
    return _CTRL_WS_RE.sub(" ", value).strip()


def export_cypher(graph: SecurityGraph) -> str:
    lines: list[str] = [
        f"// AegisGraph Cypher Export: {_cypher_comment(graph.name)}",
        "// Paste into Neo4j Browser or cypher-shell to materialize this attack graph.",
        "",
    ]

    for node in graph.nodes:
        label = _cypher_ident(node.type.value)
        props = {
            "id": node.id,
            "label": node.label,
            "description": node.description,
            "provenance": node.provenance.value,
            "confidence": node.confidence,
            "risk_score": node.risk_score,
            "is_untrusted_input": node.is_untrusted_input,
            "is_private_data": node.is_private_data,
            "is_exfiltration_sink": node.is_exfiltration_sink,
            "capabilities": node.capabilities,
            "cves": node.cves,
            "owasp_tags": [t.name for t in node.owasp_tags],
        }
        prop_pairs = ", ".join(f"n.{k} = {json.dumps(v)}" for k, v in props.items())
        lines.append(
            f"MERGE (n:{label} {{id: {_cypher_str(node.id)}}}) SET {prop_pairs};"
        )

    lines.append("")

    for edge in graph.edges:
        rel_type = _cypher_ident(edge.type.value)
        edge_props = {
            "id": edge.id,
            "label": edge.label,
            "provenance": edge.provenance.value,
            "confidence": edge.confidence,
            "risk_weight": edge.risk_weight,
            "mutable": edge.mutable,
            "remediation_cost": edge.remediation_cost,
            "revoked": edge.revoked,
            "has_hitl_gate": edge.has_hitl_gate,
            "owasp_tags": [t.name for t in edge.owasp_tags],
        }
        prop_pairs = ", ".join(f"r.{k} = {json.dumps(v)}" for k, v in edge_props.items())
        lines.append(
            f"MATCH (a {{id: {_cypher_str(edge.source)}}}), "
            f"(b {{id: {_cypher_str(edge.target)}}}) "
            f"MERGE (a)-[r:{rel_type} {{id: {_cypher_str(edge.id)}}}]->(b) "
            f"SET {prop_pairs};"
        )

    return "\n".join(lines) + "\n"
