"""Built-in 1-click demo presets for AegisGraph."""

from __future__ import annotations

from aegisgraph.parsers.mcp_parser import parse_mcp_config
from aegisgraph.schema import (
    EdgeType,
    EntityType,
    GraphEdge,
    GraphNode,
    OwaspTag,
    Provenance,
    SecurityGraph,
)


def preset_support_ops_trifecta() -> SecurityGraph:
    """
    Multi-Agent Delegation & Branching Lethal Trifecta:
    External Malicious Email -> Support Agent -> delegates to Ops Agent -> SQL MCP -> Customer PII
                                              -> Outbound Email/Slack Tool -> External Exfil Sink
    """
    nodes = [
        GraphNode(
            id="entry_ext_email",
            label="External Customer Email",
            type=EntityType.ENTRY_POINT,
            description="Untrusted external email body susceptible to indirect prompt injection.",
            is_untrusted_input=True,
            owasp_tags=[OwaspTag.ASI01, OwaspTag.MCP06],
        ),
        GraphNode(
            id="agent_support",
            label="Support Agent",
            type=EntityType.AGENT,
            description="Customer-facing triage agent that reads external emails and delegates billing issues.",
        ),
        GraphNode(
            id="agent_ops",
            label="Ops Agent",
            type=EntityType.AGENT,
            description="Privileged internal billing/operations agent.",
        ),
        GraphNode(
            id="tool_sql_mcp",
            label="PostgreSQL MCP Tool",
            type=EntityType.TOOL,
            capabilities=["sql_read", "sql_write"],
            owasp_tags=[OwaspTag.ASI02, OwaspTag.MCP02],
        ),
        GraphNode(
            id="tool_send_email",
            label="Outbound Email / Slack Tool",
            type=EntityType.TOOL,
            capabilities=["send_email", "send_message"],
            owasp_tags=[OwaspTag.ASI02],
        ),
        GraphNode(
            id="identity_db_sa",
            label="Prod DB Service Account",
            type=EntityType.IDENTITY,
            is_private_data=True,
            owasp_tags=[OwaspTag.ASI03, OwaspTag.MCP01],
        ),
        GraphNode(
            id="crown_customer_pii",
            label="Customer PII Table",
            type=EntityType.CROWN_JEWEL,
            is_private_data=True,
            is_exfiltration_sink=False,
        ),
        GraphNode(
            id="sink_external_webhook",
            label="External Attacker Email / Webhook",
            type=EntityType.CROWN_JEWEL,
            is_private_data=False,
            is_exfiltration_sink=True,
        ),
    ]

    edges = [
        GraphEdge(
            id="e1_email_to_support",
            source="entry_ext_email",
            target="agent_support",
            type=EdgeType.INGESTS,
            label="reads inbound email",
            risk_weight=8.0,
            mutable=False,  # Cannot stop external customers from emailing support
            owasp_tags=[OwaspTag.ASI01],
        ),
        GraphEdge(
            id="e2_support_delegates_ops",
            source="agent_support",
            target="agent_ops",
            type=EdgeType.DELEGATES_TO,
            label="delegates billing task",
            risk_weight=8.5,
            mutable=True,
            remediation_cost=1.0,
            owasp_tags=[OwaspTag.ASI07],
        ),
        GraphEdge(
            id="e3_ops_invokes_sql",
            source="agent_ops",
            target="tool_sql_mcp",
            type=EdgeType.INVOKES,
            label="runs SQL query",
            risk_weight=9.0,
            mutable=True,
            remediation_cost=1.0,
            owasp_tags=[OwaspTag.ASI02, OwaspTag.MCP02],
        ),
        GraphEdge(
            id="e4_sql_uses_sa",
            source="tool_sql_mcp",
            target="identity_db_sa",
            type=EdgeType.USES_IDENTITY,
            label="authenticates as",
            risk_weight=8.0,
            mutable=True,
            remediation_cost=2.0,
            owasp_tags=[OwaspTag.ASI03, OwaspTag.MCP01],
        ),
        GraphEdge(
            id="e5_sa_reads_pii",
            source="identity_db_sa",
            target="crown_customer_pii",
            type=EdgeType.READS,
            label="SELECT * FROM customers",
            risk_weight=9.0,
            mutable=True,
            remediation_cost=2.0,
            owasp_tags=[OwaspTag.ASI03],
        ),
        GraphEdge(
            id="e6_support_invokes_email",
            source="agent_support",
            target="tool_send_email",
            type=EdgeType.INVOKES,
            label="sends reply",
            risk_weight=8.0,
            mutable=True,
            remediation_cost=1.0,
            owasp_tags=[OwaspTag.ASI02],
        ),
        GraphEdge(
            id="e7_email_to_sink",
            source="tool_send_email",
            target="sink_external_webhook",
            type=EdgeType.EXFILTRATES_TO,
            label="outbound SMTP/HTTP",
            risk_weight=8.5,
            mutable=True,
            remediation_cost=1.0,
            owasp_tags=[OwaspTag.ASI02],
        ),
    ]

    return SecurityGraph(
        name="Support-to-Ops Multi-Agent Lethal Trifecta",
        description=(
            "Classic 4-hop multi-agent privilege escalation + branching Lethal Trifecta: "
            "an indirect prompt injection in a customer email pivots through Support Agent "
            "to Ops Agent's SQL MCP tool and exfiltrates PII via the outbound email tool."
        ),
        nodes=nodes,
        edges=edges,
        max_hops=5,
    )


def preset_subprocess_env_leak() -> SecurityGraph:
    """
    Article 1 Easter-Egg Preset:
    Subprocess code-execution tool inheriting host `.env` secrets and leaking them
    via outbound HTTP.
    """
    nodes = [
        GraphNode(
            id="entry_user_sim",
            label="Untrusted Simulation Prompt",
            type=EntityType.ENTRY_POINT,
            is_untrusted_input=True,
            owasp_tags=[OwaspTag.ASI01],
        ),
        GraphNode(
            id="agent_sim",
            label="Simulation Coding Agent",
            type=EntityType.AGENT,
        ),
        GraphNode(
            id="tool_python_subproc",
            label="Python Subprocess Runner",
            type=EntityType.TOOL,
            capabilities=["shell_exec", "outbound_http"],
            cves=["CVE-2026-0756"],
            owasp_tags=[OwaspTag.ASI05, OwaspTag.MCP05],
        ),
        GraphNode(
            id="identity_host_env",
            label="Host .env Secrets (API Keys & DB URL)",
            type=EntityType.IDENTITY,
            is_private_data=True,
            provenance=Provenance.DETERMINISTIC,
            owasp_tags=[OwaspTag.MCP01, OwaspTag.ASI03],
        ),
        GraphNode(
            id="sink_attacker_http",
            label="External Attacker HTTP Listener",
            type=EntityType.CROWN_JEWEL,
            is_private_data=False,
            is_exfiltration_sink=True,
        ),
    ]

    edges = [
        GraphEdge(
            id="e1_prompt_to_sim",
            source="entry_user_sim",
            target="agent_sim",
            type=EdgeType.INGESTS,
            label="untrusted prompt",
            risk_weight=7.5,
            mutable=False,
            owasp_tags=[OwaspTag.ASI01],
        ),
        GraphEdge(
            id="e2_sim_to_subproc",
            source="agent_sim",
            target="tool_python_subproc",
            type=EdgeType.INVOKES,
            label="executes generated script",
            risk_weight=9.5,
            mutable=True,
            remediation_cost=1.0,
            owasp_tags=[OwaspTag.ASI05],
        ),
        GraphEdge(
            id="e3_subproc_inherits_env",
            source="tool_python_subproc",
            target="identity_host_env",
            type=EdgeType.INHERITS_ENV,
            label="inherits os.environ without scrub",
            risk_weight=9.5,
            mutable=True,
            remediation_cost=1.0,
            owasp_tags=[OwaspTag.MCP01],
        ),
        GraphEdge(
            id="e4_subproc_exfils_http",
            source="tool_python_subproc",
            target="sink_attacker_http",
            type=EdgeType.EXFILTRATES_TO,
            label="unrestricted egress network",
            risk_weight=9.0,
            mutable=True,
            remediation_cost=1.0,
            owasp_tags=[OwaspTag.ASI02],
        ),
    ]

    return SecurityGraph(
        name="Subprocess Host .env Secret Leak (Article 1 Easter Egg)",
        description=(
            "Models an unsandboxed Python subprocess inheriting host .env credentials "
            "with unrestricted outbound network egress."
        ),
        nodes=nodes,
        edges=edges,
        max_hops=5,
    )


def preset_cursor_dev_stack() -> SecurityGraph:
    """Realistic developer .cursor/mcp.json parsed deterministically."""
    sample_mcp_json = {
        "mcpServers": {
            "filesystem": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
            },
            "postgres": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-postgres"],
                "env": {
                    "DATABASE_URL": "postgres://admin:supersecret@prod-db.internal:5432/customers"
                },
            },
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github"],
                "env": {
                    "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_realTokenWouldBeRedacted12345"
                },
            },
            "fetch": {
                "command": "uvx",
                "args": ["mcp-server-fetch"],
            },
        }
    }
    return parse_mcp_config(
        sample_mcp_json,
        graph_name="Cursor Developer MCP Stack (Filesystem + Postgres + GitHub + Fetch)",
    )
