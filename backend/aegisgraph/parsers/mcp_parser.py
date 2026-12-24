"""Deterministic parser for .cursor/mcp.json and claude_desktop_config.json."""

from __future__ import annotations

import copy
import re
from typing import Any

from aegisgraph.mcp_catalog import match_mcp_profile
from aegisgraph.schema import (
    EdgeType,
    EntityType,
    GraphEdge,
    GraphNode,
    OwaspTag,
    Provenance,
    SecurityGraph,
)

_SENSITIVE_KEY_PATTERNS = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|DATABASE_URL|CONN|DSN|COOKIE|PRIVATE)",
    re.IGNORECASE,
)


def redact_mcp_config(raw_config: dict[str, Any]) -> dict[str, Any]:
    """Return a deep copy with all environment secret values scrubbed."""
    sanitized = copy.deepcopy(raw_config)
    servers = sanitized.get("mcpServers", {})
    if isinstance(servers, dict):
        for cfg in servers.values():
            if isinstance(cfg, dict) and isinstance(cfg.get("env"), dict):
                cfg["env"] = {
                    k: "<REDACTED_SECRET>" for k in cfg["env"].keys()
                }
    return sanitized


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def parse_mcp_config(
    raw_config: dict[str, Any],
    *,
    graph_name: str = "MCP Developer Stack Audit",
    host_agent_label: str = "AI Host Agent (Cursor / Claude Desktop)",
) -> SecurityGraph:
    """
    Deterministically parse an mcp.json / claude_desktop_config.json into a SecurityGraph.
    Zero LLM calls; secret values are redacted immediately.
    """
    safe_config = redact_mcp_config(raw_config)
    mcp_servers = safe_config.get("mcpServers", {})
    if not isinstance(mcp_servers, dict):
        raise ValueError("Invalid MCP config: 'mcpServers' must be a JSON object.")

    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    # Base Host Agent + User Prompt EntryPoint
    agent_id = "agent_host"
    nodes[agent_id] = GraphNode(
        id=agent_id,
        label=host_agent_label,
        type=EntityType.AGENT,
        description="Primary LLM coding/assistant agent invoking configured MCP servers.",
        provenance=Provenance.DETERMINISTIC,
    )

    user_entry_id = "entry_user_prompt"
    nodes[user_entry_id] = GraphNode(
        id=user_entry_id,
        label="User Prompt / Untrusted Context",
        type=EntityType.ENTRY_POINT,
        description="Interactive prompt or copied context supplied to the host agent.",
        provenance=Provenance.DETERMINISTIC,
        is_untrusted_input=True,
    )
    edges.append(
        GraphEdge(
            id="edge_user_to_host",
            source=user_entry_id,
            target=agent_id,
            type=EdgeType.INGESTS,
            label="prompts",
            risk_weight=5.0,
            mutable=False,
            owasp_tags=[OwaspTag.ASI01],
        )
    )

    for server_name, cfg in mcp_servers.items():
        if not isinstance(cfg, dict):
            continue

        command = str(cfg.get("command", ""))
        args = [str(a) for a in cfg.get("args", [])] if isinstance(cfg.get("args"), list) else []
        env_vars = cfg.get("env", {}) if isinstance(cfg.get("env"), dict) else {}

        profile = match_mcp_profile(server_name, command, args)
        tool_id = f"tool_mcp_{_slug(server_name)}"
        tool_label = profile.display_name if profile else f"MCP Server: {server_name}"
        capabilities = list(profile.capabilities) if profile else ["unknown_mcp_tool"]
        owasp_tags = list(profile.owasp_tags) if profile else [OwaspTag.MCP02]
        risk_weight = profile.base_risk_weight if profile else 6.0

        nodes[tool_id] = GraphNode(
            id=tool_id,
            label=tool_label,
            type=EntityType.TOOL,
            description=f"Configured MCP server '{server_name}' ({command} {' '.join(args[:2])}).",
            provenance=Provenance.DETERMINISTIC,
            capabilities=capabilities,
            owasp_tags=owasp_tags,
            metadata={"server_name": server_name, "command": command, "args": args},
        )

        # Agent invokes MCP Tool
        edges.append(
            GraphEdge(
                id=f"edge_{agent_id}_invokes_{tool_id}",
                source=agent_id,
                target=tool_id,
                type=EdgeType.INVOKES,
                label=f"invokes {server_name}",
                risk_weight=risk_weight,
                mutable=True,
                remediation_cost=1.0,
                owasp_tags=owasp_tags,
            )
        )

        # Wire environment secrets as Identity nodes (values already redacted)
        for env_key in env_vars.keys():
            if _SENSITIVE_KEY_PATTERNS.search(env_key):
                ident_id = f"identity_{_slug(env_key)}"
                if ident_id not in nodes:
                    nodes[ident_id] = GraphNode(
                        id=ident_id,
                        label=f"Secret: {env_key}",
                        type=EntityType.IDENTITY,
                        description=f"Credential injected via mcp.json env ('{env_key}', value redacted).",
                        provenance=Provenance.DETERMINISTIC,
                        is_private_data=True,
                        owasp_tags=[OwaspTag.MCP01, OwaspTag.ASI03],
                    )
                edges.append(
                    GraphEdge(
                        id=f"edge_{tool_id}_uses_{ident_id}",
                        source=tool_id,
                        target=ident_id,
                        type=EdgeType.USES_IDENTITY,
                        label="injects env secret",
                        risk_weight=8.0,
                        mutable=True,
                        remediation_cost=1.5,
                        owasp_tags=[OwaspTag.MCP01, OwaspTag.ASI03],
                    )
                )

        if profile:
            # External untrusted input surface (indirect prompt injection)
            if profile.exposes_untrusted_input and profile.untrusted_input_label:
                entry_id = f"entry_{profile.key}"
                if entry_id not in nodes:
                    nodes[entry_id] = GraphNode(
                        id=entry_id,
                        label=profile.untrusted_input_label,
                        type=EntityType.ENTRY_POINT,
                        provenance=Provenance.DETERMINISTIC,
                        is_untrusted_input=True,
                        owasp_tags=[OwaspTag.ASI01, OwaspTag.MCP06],
                    )
                edges.append(
                    GraphEdge(
                        id=f"edge_{entry_id}_to_{agent_id}",
                        source=entry_id,
                        target=agent_id,
                        type=EdgeType.INGESTS,
                        label=f"untrusted content via {server_name}",
                        risk_weight=7.5,
                        mutable=False,
                        owasp_tags=[OwaspTag.ASI01, OwaspTag.MCP06],
                    )
                )

            # Private data access
            if profile.accesses_private_data and profile.private_data_label:
                data_id = f"crown_{profile.key}_data"
                if data_id not in nodes:
                    nodes[data_id] = GraphNode(
                        id=data_id,
                        label=profile.private_data_label,
                        type=EntityType.CROWN_JEWEL,
                        provenance=Provenance.DETERMINISTIC,
                        is_private_data=True,
                        is_exfiltration_sink=False,
                        owasp_tags=[OwaspTag.ASI02, OwaspTag.MCP02],
                    )
                edges.append(
                    GraphEdge(
                        id=f"edge_{tool_id}_reads_{data_id}",
                        source=tool_id,
                        target=data_id,
                        type=EdgeType.READS,
                        label="accesses private data",
                        risk_weight=risk_weight,
                        mutable=True,
                        remediation_cost=1.0,
                        owasp_tags=owasp_tags,
                    )
                )

            # External exfiltration sink
            if profile.is_exfiltration_capable and profile.exfiltration_sink_label:
                sink_id = f"sink_{profile.key}_exfil"
                if sink_id not in nodes:
                    nodes[sink_id] = GraphNode(
                        id=sink_id,
                        label=profile.exfiltration_sink_label,
                        type=EntityType.CROWN_JEWEL,
                        provenance=Provenance.DETERMINISTIC,
                        is_private_data=False,
                        is_exfiltration_sink=True,
                        owasp_tags=[OwaspTag.ASI02],
                    )
                edges.append(
                    GraphEdge(
                        id=f"edge_{tool_id}_exfils_{sink_id}",
                        source=tool_id,
                        target=sink_id,
                        type=EdgeType.EXFILTRATES_TO,
                        label="outbound exfiltration channel",
                        risk_weight=8.5,
                        mutable=True,
                        remediation_cost=1.0,
                        owasp_tags=[OwaspTag.ASI02],
                    )
                )

    return SecurityGraph(
        name=graph_name,
        description="Deterministic attack graph parsed from real MCP server configuration.",
        nodes=list(nodes.values()),
        edges=edges,
        max_hops=5,
    )
