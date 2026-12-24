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


def test_messy_real_world_mcp_formats_and_expanded_catalog() -> None:
    from aegisgraph.osv_enricher import extract_package_ref

    raw = {
        "mcpServers": {
            "playwright": {
                "command": "npx",
                "args": ["-y", "@playwright/mcp@0.1.5"],
            },
            "supabase": {
                "command": "npx",
                "args": ["-y", "@supabase/mcp-server-supabase@0.2.1", "--access-token", "sbp_1234567890abcdef"],
            },
            "sqlite_uvx": {
                "command": "uvx",
                "args": ["--from", "mcp-server-sqlite==0.6.2", "mcp-server-sqlite", "--db-path", "/data/app.db"],
            },
            "docker_fs_escape": {
                "command": "docker",
                "args": ["run", "-i", "--rm", "-v", "/:/host", "mcp/filesystem", "/host"],
            },
            "safe_thinking": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"],
            },
        }
    }

    graph = parse_mcp_config(raw)
    node_ids = {n.id for n in graph.nodes}

    # Expanded catalog matched playwright, supabase, sqlite, filesystem (via docker), sequential-thinking
    assert "crown_supabase_data" in node_ids
    assert "crown_sqlite_data" in node_ids
    assert "sink_playwright_exfil" in node_ids
    assert "entry_playwright" in node_ids

    # Docker host root mount (-v /:/host) flagged as host escape CrownJewel
    assert "crown_docker_host_fs" in node_ids

    # OSV package extractor handles pinned scoped npm & uvx --from
    pw_ref = extract_package_ref("npx", ["-y", "@playwright/mcp@0.1.5"])
    assert pw_ref is not None and pw_ref.name == "@playwright/mcp" and pw_ref.version == "0.1.5"

    sq_ref = extract_package_ref("uvx", ["--from", "mcp-server-sqlite==0.6.2", "mcp-server-sqlite"])
    assert sq_ref is not None and sq_ref.name == "mcp-server-sqlite" and sq_ref.version == "0.6.2"


def test_safe_reasoning_only_mcp_config_has_zero_attack_paths() -> None:
    raw = {
        "mcpServers": {
            "thinking": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"],
            },
            "docs": {
                "command": "npx",
                "args": ["-y", "@upstash/context7-mcp"],
            },
        }
    }
    graph = parse_mcp_config(raw)
    report = SecurityGraphEngine(graph).run_audit()
    assert report.total_attack_paths == 0
    assert len(report.lethal_trifectas) == 0
    assert report.risk_level == "Low"


