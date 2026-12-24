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


def test_secret_redaction_scrubs_secrets_inside_cli_args() -> None:
    raw = {
        "mcpServers": {
            "postgres": {
                "command": "npx",
                "args": [
                    "-y",
                    "@modelcontextprotocol/server-postgres",
                    "postgresql://admin:SuperSecretDbPass99@prod-db.internal:5432/app",
                ],
            },
            "custom_api": {
                "command": "npx",
                "args": [
                    "-y",
                    "some-mcp-server",
                    "--api-key=sk-proj-abc1234567890xyz",
                    "--token",
                    "ghp_RealGithubTokenValue1234567890",
                ],
            },
        }
    }

    redacted = redact_mcp_config(raw)
    pg_args = redacted["mcpServers"]["postgres"]["args"]
    api_args = redacted["mcpServers"]["custom_api"]["args"]

    assert pg_args[2] == "postgresql://admin:<REDACTED_SECRET>@prod-db.internal:5432/app"
    assert api_args[2] == "--api-key=<REDACTED_SECRET>"
    assert api_args[4] == "<REDACTED_SECRET>"

    graph = parse_mcp_config(raw)
    dumped = graph.model_dump_json()

    assert "SuperSecretDbPass99" not in dumped
    assert "sk-proj-abc1234567890xyz" not in dumped
    assert "ghp_RealGithubTokenValue1234567890" not in dumped

    # Both CLI-arg secrets should still be modeled as Identity nodes in the graph
    node_ids = {n.id for n in graph.nodes}
    assert "identity_postgres_cli_secret" in node_ids
    assert "identity_custom_api_cli_secret" in node_ids

