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
    from aegisgraph.api import nl_rate_limiter

    nl_rate_limiter.reset()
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


def test_parse_nl_payload_limit_and_rate_limit() -> None:
    from aegisgraph.api import nl_rate_limiter

    nl_rate_limiter.reset()

    # Oversized description (>4000 chars) rejected with 422
    too_long = client.post("/parse/nl", json={"description": "A" * 4005})
    assert too_long.status_code == 422

    # Temporarily tighten limit to verify 429 behavior
    orig_max = nl_rate_limiter.max_requests
    nl_rate_limiter.max_requests = 2
    try:
        headers = {"x-forwarded-for": "203.0.113.42"}
        r1 = client.post("/parse/nl", json={"description": "Support Agent reads email"}, headers=headers)
        r2 = client.post("/parse/nl", json={"description": "Support Agent reads email"}, headers=headers)
        r3 = client.post("/parse/nl", json={"description": "Support Agent reads email"}, headers=headers)
        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert "retry-after" in r3.headers
    finally:
        nl_rate_limiter.max_requests = orig_max
        nl_rate_limiter.reset()


def test_osv_ttl_cache_avoids_duplicate_requests(monkeypatch) -> None:
    import asyncio
    from aegisgraph import osv_enricher

    osv_enricher.clear_osv_cache()
    call_count = 0

    class _DummyResp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"results": [{"vulns": [{"id": "GHSA-test-1234"}]}]}

    class _DummyClient:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def post(self, url, json):
            nonlocal call_count
            call_count += 1
            return _DummyResp()

    monkeypatch.setattr(osv_enricher.httpx, "AsyncClient", _DummyClient)

    pkg = osv_enricher.PackageRef(ecosystem="npm", name="@test/mcp-pkg", version="1.0.0")
    first = asyncio.run(osv_enricher.query_osv_batch([pkg]))
    second = asyncio.run(osv_enricher.query_osv_batch([pkg]))

    assert first == {"@test/mcp-pkg": ["GHSA-test-1234"]}
    assert second == {"@test/mcp-pkg": ["GHSA-test-1234"]}
    assert call_count == 1
    osv_enricher.clear_osv_cache()

