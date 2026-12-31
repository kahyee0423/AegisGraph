from __future__ import annotations

import json
from pathlib import Path

from aegisgraph.cli import main


def test_cli_scan_critical_exits_nonzero_and_exports(tmp_path: Path) -> None:
    mcp_file = tmp_path / "mcp.json"
    mcp_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "postgres": {
                        "command": "npx",
                        "args": [
                            "-y",
                            "@modelcontextprotocol/server-postgres",
                            "postgresql://admin:TopSecretCLI99@prod-db:5432/app",
                        ],
                    },
                    "fetch": {
                        "command": "uvx",
                        "args": ["mcp-server-fetch"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    cypher_out = tmp_path / "graph.cypher"
    json_out = tmp_path / "report.json"

    exit_code = main(
        [
            "scan",
            str(mcp_file),
            "--no-osv",
            "--fail-on",
            "critical",
            "--export-cypher",
            str(cypher_out),
            "--export-json",
            str(json_out),
        ]
    )

    assert exit_code == 1
    assert cypher_out.exists()
    assert "MERGE (n:" in cypher_out.read_text(encoding="utf-8")

    exported = json_out.read_text(encoding="utf-8")
    assert "TopSecretCLI99" not in exported
    parsed = json.loads(exported)
    assert parsed["report"]["risk_level"] == "Critical"
    assert len(parsed["report"]["lethal_trifectas"]) == 1


def test_cli_scan_safe_config_exits_zero(tmp_path: Path) -> None:
    mcp_file = tmp_path / "safe_mcp.json"
    mcp_file.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "thinking": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    exit_code = main(["scan", str(mcp_file), "--no-osv", "--fail-on", "critical"])
    assert exit_code == 0


def test_cli_preset_command() -> None:
    assert main(["preset", "list"]) == 0
    assert main(["preset", "support-ops-trifecta", "--fail-on", "none"]) == 0
    assert main(["preset", "support-ops-trifecta", "--fail-on", "critical"]) == 1


def test_cli_scan_handles_utf8_bom_mcp_json(tmp_path: Path) -> None:
    bom_file = tmp_path / "mcp.json"
    bom_file.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps(
            {
                "mcpServers": {
                    "postgres": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres"]},
                    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                }
            }
        ).encode("utf-8")
    )
    assert main(["scan", str(bom_file), "--no-osv", "--fail-on", "critical"]) == 1
