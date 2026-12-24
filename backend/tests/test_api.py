"""Integration tests for the AegisGraph FastAPI endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from aegisgraph.api import app

client = TestClient(app)


def test_health_and_presets() -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    presets = client.get("/presets").json()
    assert len(presets) == 3

    p = client.get("/presets/support-ops-trifecta")
    assert p.status_code == 200
    data = p.json()
    assert data["report"]["risk_level"] == "Critical"
    assert len(data["report"]["lethal_trifectas"]) == 1


def test_parse_mcp_and_what_if_and_blast_radius_and_cypher() -> None:
    mcp_payload = {
        "config": {
            "mcpServers": {
                "atlassian": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-atlassian"],
                    "env": {"ATLASSIAN_API_TOKEN": "super_secret_token_999"},
                },
                "fetch": {
                    "command": "uvx",
                    "args": ["mcp-server-fetch"],
                },
            }
        },
        "enrich_osv": False,
    }
    res = client.post("/parse/mcp", json=mcp_payload)
    assert res.status_code == 200
    body = res.json()
    assert "super_secret_token_999" not in res.text
    graph = body["graph"]

    # Audit endpoint
    audit_res = client.post("/audit", json=graph)
    assert audit_res.status_code == 200
    assert audit_res.json()["total_attack_paths"] > 0

    # Blast radius endpoint
    blast_res = client.post(
        "/blast-radius",
        json={"graph": graph, "node_id": "agent_host", "max_hops": 3},
    )
    assert blast_res.status_code == 200
    assert blast_res.json()["total_reachable"] >= 2

    # What-If endpoint: revoke first mutable edge
    mutable_edge = next(e for e in graph["edges"] if e["mutable"])
    wi_res = client.post(
        "/what-if",
        json={
            "graph": graph,
            "actions": [{"edge_id": mutable_edge["id"], "action": "revoke"}],
        },
    )
    assert wi_res.status_code == 200
    assert wi_res.json()["report"]["computation_ms"] < 50.0

    # Cypher export endpoint
    cypher_res = client.post("/export/cypher", json=graph)
    assert cypher_res.status_code == 200
    assert "MERGE (n:" in cypher_res.json()["cypher"]


def test_parse_nl_fallback() -> None:
    res = client.post(
        "/parse/nl",
        json={
            "description": (
                "Our Support Agent reads external customer emails, searches internal "
                "Notion docs, and delegates billing issues to an Ops Agent with Postgres write access."
            )
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["extraction_mode"] in {"gemini", "heuristic_fallback"}
    assert body["report"]["total_attack_paths"] >= 1
    assert all(n["provenance"] == "inferred" for n in body["graph"]["nodes"])
