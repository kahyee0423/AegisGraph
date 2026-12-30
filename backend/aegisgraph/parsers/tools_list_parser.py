from __future__ import annotations

import re
from typing import Any

from aegisgraph.parsers.code_scanner import _has_poison_indicator
from aegisgraph.schema import (
    EdgeType,
    EntityType,
    GraphEdge,
    GraphNode,
    OwaspTag,
    Provenance,
    SecurityGraph,
)


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_") or "tool"


# parse real MCP JSON-RPC `tools/list` output ({"tools": [...]} or {"result": {"tools": [...]}})
def parse_mcp_tools_list(
    raw: dict[str, Any],
    *,
    graph_name: str = "MCP tools/list Audit",
) -> SecurityGraph:
    tools = raw.get("tools")
    if tools is None and isinstance(raw.get("result"), dict):
        tools = raw["result"].get("tools")
    if not isinstance(tools, list):
        raise ValueError("Invalid tools/list JSON: expected top-level 'tools' or 'result.tools' list.")

    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

    agent_id = "agent_mcp_host"
    nodes[agent_id] = GraphNode(
        id=agent_id,
        label="MCP Host Agent",
        type=EntityType.AGENT,
        provenance=Provenance.DETERMINISTIC,
    )
    entry_id = "entry_user_prompt"
    nodes[entry_id] = GraphNode(
        id=entry_id,
        label="User Prompt / Untrusted Context",
        type=EntityType.ENTRY_POINT,
        is_untrusted_input=True,
        provenance=Provenance.DETERMINISTIC,
    )
    edges.append(
        GraphEdge(
            id="edge_tl_entry",
            source=entry_id,
            target=agent_id,
            type=EdgeType.INGESTS,
            label="prompts",
            risk_weight=6.0,
            mutable=False,
            owasp_tags=[OwaspTag.ASI01],
        )
    )

    for idx, item in enumerate(tools):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or f"tool_{idx}")
        desc = str(item.get("description") or item.get("tool_content") or "")
        schema = item.get("inputSchema") if isinstance(item.get("inputSchema"), dict) else {}
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        param_names = " ".join(str(k) for k in props.keys())
        blob = f"{name} {desc} {param_names}".lower()

        caps: list[str] = []
        tags: list[OwaspTag] = [OwaspTag.ASI02]
        risk = 5.5

        is_shell = any(k in blob for k in ("shell", "exec", "command", "bash", "cmd", "run_code"))
        is_data = any(k in blob for k in ("read_file", "write_file", "sql", "query", "database", "secret", "ssh", "key", "inbox", "messages", "path", "repo"))
        is_exfil = any(k in blob for k in ("send_email", "send_message", "http", "fetch", "webhook", "post", "upload", "recipient", "url", "slack", "comment", "pull_request"))
        is_untrusted = any(k in blob for k in ("read_email", "get_issue", "fetch", "scrape", "search_web", "read_messages"))
        is_poisoned = _has_poison_indicator(desc)

        if is_shell:
            caps.append("shell_exec")
            tags.extend([OwaspTag.ASI05, OwaspTag.MCP05])
            risk = 9.5
        if is_data:
            caps.append("private_data_access")
            risk = max(risk, 8.0)
        if is_exfil:
            caps.append("outbound_egress")
            risk = max(risk, 8.5)
        if is_poisoned:
            caps.append("tool_poisoning_indicator")
            tags.append(OwaspTag.MCP03)
            risk = 9.5

        tool_id = f"tool_live_{_slug(name)}"
        nodes[tool_id] = GraphNode(
            id=tool_id,
            label=f"Tool: {name}",
            type=EntityType.TOOL,
            description=desc[:500],
            provenance=Provenance.DETERMINISTIC,
            capabilities=caps or ["mcp_tool"],
            owasp_tags=list(dict.fromkeys(tags)),
            metadata={"tool_name": name, "description": desc, "params": list(props.keys())},
        )
        edges.append(
            GraphEdge(
                id=f"edge_invokes_{tool_id}",
                source=agent_id,
                target=tool_id,
                type=EdgeType.INVOKES,
                label=f"calls {name}",
                risk_weight=risk,
                mutable=True,
                owasp_tags=list(dict.fromkeys(tags)),
            )
        )

        if is_untrusted:
            ext_id = f"entry_ext_{_slug(name)}"
            if ext_id not in nodes:
                nodes[ext_id] = GraphNode(
                    id=ext_id,
                    label=f"Untrusted Input ({name})",
                    type=EntityType.ENTRY_POINT,
                    is_untrusted_input=True,
                    owasp_tags=[OwaspTag.ASI01, OwaspTag.MCP06],
                )
            edges.append(
                GraphEdge(
                    id=f"edge_{ext_id}_to_host",
                    source=ext_id,
                    target=agent_id,
                    type=EdgeType.INGESTS,
                    label=f"external content via {name}",
                    risk_weight=7.5,
                    mutable=False,
                    owasp_tags=[OwaspTag.ASI01, OwaspTag.MCP06],
                )
            )

        if is_data or is_shell:
            data_id = f"crown_data_{_slug(name)}"
            nodes[data_id] = GraphNode(
                id=data_id,
                label=f"Private Data ({name})",
                type=EntityType.CROWN_JEWEL,
                is_private_data=True,
                is_exfiltration_sink=False,
            )
            edges.append(
                GraphEdge(
                    id=f"edge_{tool_id}_reads_{data_id}",
                    source=tool_id,
                    target=data_id,
                    type=EdgeType.READS,
                    label="accesses private data",
                    risk_weight=risk,
                    mutable=True,
                    owasp_tags=[OwaspTag.ASI02, OwaspTag.MCP02],
                )
            )

        if is_exfil or is_shell:
            sink_id = f"sink_egress_{_slug(name)}"
            nodes[sink_id] = GraphNode(
                id=sink_id,
                label=f"External Egress ({name})",
                type=EntityType.CROWN_JEWEL,
                is_private_data=False,
                is_exfiltration_sink=True,
            )
            edges.append(
                GraphEdge(
                    id=f"edge_{tool_id}_exfil_{sink_id}",
                    source=tool_id,
                    target=sink_id,
                    type=EdgeType.EXFILTRATES_TO,
                    label="external egress",
                    risk_weight=8.5,
                    mutable=True,
                    owasp_tags=[OwaspTag.ASI02],
                )
            )

    return SecurityGraph(
        name=graph_name,
        description="Security graph parsed from live MCP tools/list metadata and inputSchema.",
        nodes=list(nodes.values()),
        edges=edges,
        max_hops=5,
    )
