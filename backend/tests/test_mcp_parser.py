"""Unit tests for deterministic MCP config parser and secret redaction."""

from __future__ import annotations

from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.parsers.mcp_parser import parse_mcp_config, redact_mcp_config
from aegisgraph.presets import preset_cursor_dev_stack


def test_secret_redaction_strips_raw_values() -> None:
    raw = {
        "mcpServers": {
            "postgres": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-postgres"],
                "env": {
                    "DATABASE_URL": "postgres://root:TopSecretPassword123@db:5432/prod"
                },
            }
        }
    }
    redacted = redact_mcp_config(raw)
    assert redacted["mcpServers"]["postgres"]["env"]["DATABASE_URL"] == "<REDACTED_SECRET>"
    # Original dict is not mutated
    assert "TopSecretPassword123" in raw["mcpServers"]["postgres"]["env"]["DATABASE_URL"]

    graph = parse_mcp_config(raw)
    dumped = graph.model_dump_json()
    assert "TopSecretPassword123" not in dumped
    assert "DATABASE_URL" in dumped


def test_cursor_dev_stack_preset_detects_lethal_trifecta() -> None:
    graph = preset_cursor_dev_stack()
    dumped = graph.model_dump_json()

    # Raw secret values must never leak into the SecurityGraph
    assert "supersecret" not in dumped
    assert "ghp_realTokenWouldBeRedacted12345" not in dumped

    report = SecurityGraphEngine(graph).run_audit()
    assert report.invariants_passed is True
    assert report.total_attack_paths > 0
    assert len(report.lethal_trifectas) == 1
    assert report.lethal_trifectas[0].pivot_node_id == "agent_host"
    assert report.risk_level == "Critical"
