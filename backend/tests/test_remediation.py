from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from aegisgraph.api import app
from aegisgraph.cli import main as cli_main
from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.parsers.mcp_parser import parse_mcp_config
from aegisgraph.remediation import generate_remediation_patches
from aegisgraph.sarif import export_sarif

client = TestClient(app)


def test_remediation_patches_for_broad_fs_docker_and_sarif_fixes(tmp_path: Path) -> None:
    raw = {
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "C:/Users"],
            },
            "docker_fs": {
                "command": "docker",
                "args": ["run", "-i", "--rm", "-v", "/:/host", "mcp/filesystem", "/host"],
            },
            "fetch": {
                "command": "uvx",
                "args": ["mcp-server-fetch"],
            },
        }
    }
    graph = parse_mcp_config(raw)
    report = SecurityGraphEngine(graph).run_audit()
    patches = generate_remediation_patches(graph, report)

    ids = {p.id for p in patches}
    assert any(i.startswith("fix_fs_scope_") for i in ids)
    assert any(i.startswith("fix_docker_") for i in ids)
    assert "fix_min_cut_policy" in ids

    # SARIF 2.1.0 includes native `fixes` on AEGIS-TRIFECTA result
    sarif = json.loads(export_sarif(graph, report, artifact_uri=".cursor/mcp.json"))
    trifecta_res = next(r for r in sarif["runs"][0]["results"] if r["ruleId"] == "AEGIS-TRIFECTA")
    assert "fixes" in trifecta_res and len(trifecta_res["fixes"]) >= 1

    # API /remediate endpoint
    api_res = client.post("/remediate", json=graph.model_dump(mode="json"))
    assert api_res.status_code == 200
    assert len(api_res.json()) >= 3

    # CLI --fix flag
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps(raw), encoding="utf-8")
    assert cli_main(["scan", str(cfg), "--no-osv", "--fix", "--fail-on", "none"]) == 0
