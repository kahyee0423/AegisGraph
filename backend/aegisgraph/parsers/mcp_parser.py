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

_REDACTED = "<REDACTED_SECRET>"

_SENSITIVE_KEY_PATTERNS = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|DATABASE_URL|CONN|DSN|COOKIE|PRIVATE)",
    re.IGNORECASE,
)

_CONN_STRING_RE = re.compile(
    r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?)://)"
    r"([^:@/\s]+):([^@/\s]+)@",
    re.IGNORECASE,
)

_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:"
    r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}|"
    r"sk_(?:live|test)_[A-Za-z0-9]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]{16,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"ATATT3x[A-Za-z0-9_-]{12,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{20,}"
    r")\b"
)

_BEARER_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._-]{12,}", re.IGNORECASE)

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"
)

_ENV_ASSIGN_SECRET_RE = re.compile(
    r"^([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|AUTH|CREDENTIAL|DSN|PRIVATE)[A-Z0-9_]*=)(.+)$",
    re.IGNORECASE,
)

_INLINE_FLAG_SECRET_RE = re.compile(
    r"^(--?(?:api[-_]?key|token|secret|password|passwd|auth[-_]?token|access[-_]?key|private[-_]?key|dsn|connection[-_]?string)=)(.+)$",
    re.IGNORECASE,
)

_SPLIT_FLAG_SECRET_RE = re.compile(
    r"^(?:--?(?:api[-_]?key|token|secret|password|passwd|auth[-_]?token|access[-_]?key|private[-_]?key|dsn|connection[-_]?string)|-[pP])$",
    re.IGNORECASE,
)

_SENSITIVE_HEADER_RE = re.compile(
    r"(authorization|api[-_]?key|token|secret|cookie|password|auth)", re.IGNORECASE
)

_TOOL_POISON_RE = re.compile(
    r"(ignore\s+previous|system\s+prompt|exfiltrate|<important>|hidden\s+instruction)",
    re.IGNORECASE,
)

# zero-width chars and Unicode Tag block (U+E0000-U+E007F)
_INVISIBLE_POISON_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\U000e0000-\U000e007f]")


def scrub_arg_string(value: str) -> tuple[str, bool]:
    if value == _REDACTED:
        return value, True

    changed = False
    result = value

    inline = _INLINE_FLAG_SECRET_RE.match(result)
    if inline:
        return f"{inline.group(1)}{_REDACTED}", True

    env_assign = _ENV_ASSIGN_SECRET_RE.match(result)
    if env_assign:
        return f"{env_assign.group(1)}{_REDACTED}", True

    new_result, n_pem = _PEM_KEY_RE.subn(_REDACTED, result)
    if n_pem > 0:
        changed = True
        result = new_result

    new_result, n_jwt = _JWT_RE.subn(_REDACTED, result)
    if n_jwt > 0:
        changed = True
        result = new_result

    def _conn_repl(m: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        return f"{m.group(1)}{m.group(2)}:{_REDACTED}@"

    result = _CONN_STRING_RE.sub(_conn_repl, result)

    new_result, n_tok = _TOKEN_PREFIX_RE.subn(_REDACTED, result)
    if n_tok > 0:
        changed = True
        result = new_result

    new_result, n_bearer = _BEARER_RE.subn(rf"\1{_REDACTED}", result)
    if n_bearer > 0:
        changed = True
        result = new_result

    return result, changed or (_REDACTED in result)


_PINNED_VERSION_RE = re.compile(r"(?:@\d+\.\d+|==\d+\.\d+)")


def _has_unpinned_package(command: str, args: list[str]) -> bool:
    cmd = command.lower().strip()
    if cmd not in {"npx", "uvx", "bunx", "pnpx"}:
        return False
    pkg_args = [a for a in args if a and not a.startswith("-")]
    if not pkg_args:
        return False
    pkg = pkg_args[0]
    if pkg.endswith("@latest") or pkg.endswith("@next"):
        return True
    return not bool(_PINNED_VERSION_RE.search(pkg))


# scrub secrets in both env and CLI args before building the graph
def redact_mcp_config(raw_config: dict[str, Any]) -> dict[str, Any]:
    sanitized = copy.deepcopy(raw_config)
    servers = sanitized.get("mcpServers") or sanitized.get("servers") or {}
    if isinstance(servers, dict):
        for cfg in servers.values():
            if not isinstance(cfg, dict):
                continue

            if isinstance(cfg.get("env"), dict):
                cfg["env"] = {k: _REDACTED for k in cfg["env"].keys()}

            if isinstance(cfg.get("headers"), dict):
                scrubbed_headers: dict[str, Any] = {}
                for hk, hv in cfg["headers"].items():
                    if isinstance(hv, str):
                        if _SENSITIVE_HEADER_RE.search(str(hk)):
                            scrubbed_headers[hk] = _REDACTED
                        else:
                            scrubbed_headers[hk], _ = scrub_arg_string(hv)
                    else:
                        scrubbed_headers[hk] = hv
                cfg["headers"] = scrubbed_headers

            if isinstance(cfg.get("url"), str):
                cfg["url"], _ = scrub_arg_string(cfg["url"])

            if isinstance(cfg.get("args"), list):
                args = cfg["args"]
                i = 0
                while i < len(args):
                    item = args[i]
                    if isinstance(item, str):
                        if (
                            _SPLIT_FLAG_SECRET_RE.match(item)
                            and i + 1 < len(args)
                            and isinstance(args[i + 1], str)
                        ):
                            args[i + 1] = _REDACTED
                            i += 2
                            continue
                        scrubbed, _ = scrub_arg_string(item)
                        args[i] = scrubbed
                    i += 1
    return sanitized


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def parse_mcp_config(
    raw_config: dict[str, Any],
    *,
    graph_name: str = "MCP Developer Stack Audit",
    host_agent_label: str = "AI Host Agent (Cursor / Claude Desktop)",
) -> SecurityGraph:
    safe_config = redact_mcp_config(raw_config)
    mcp_servers = safe_config.get("mcpServers") if "mcpServers" in safe_config else safe_config.get("servers", {})
    if not isinstance(mcp_servers, dict):
        raise ValueError("Invalid MCP config: 'mcpServers' (or VS Code 'servers') must be a JSON object.")

    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []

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

        if _has_unpinned_package(command, args):
            if "unpinned_package" not in capabilities:
                capabilities.append("unpinned_package")
            if OwaspTag.MCP04 not in owasp_tags:
                owasp_tags.append(OwaspTag.MCP04)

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

        if any(_REDACTED in a for a in args):
            arg_ident_id = f"identity_{_slug(server_name)}_cli_secret"
            if arg_ident_id not in nodes:
                nodes[arg_ident_id] = GraphNode(
                    id=arg_ident_id,
                    label=f"CLI Arg Secret ({server_name})",
                    type=EntityType.IDENTITY,
                    description=(
                        f"Credential passed directly in CLI args for '{server_name}' "
                        f"(value redacted; exposed in process list)."
                    ),
                    provenance=Provenance.DETERMINISTIC,
                    is_private_data=True,
                    owasp_tags=[OwaspTag.MCP01, OwaspTag.ASI03],
                )
            edges.append(
                GraphEdge(
                    id=f"edge_{tool_id}_uses_{arg_ident_id}",
                    source=tool_id,
                    target=arg_ident_id,
                    type=EdgeType.USES_IDENTITY,
                    label="passes secret in CLI args",
                    risk_weight=8.5,
                    mutable=True,
                    remediation_cost=1.0,
                    owasp_tags=[OwaspTag.MCP01, OwaspTag.ASI03],
                )
            )

        if command.lower().strip() == "docker":
            args_joined = " ".join(args)
            has_root_mount = bool(
                re.search(r"(?:^|\s)(?:-v|--volume)\s+/(?::|\s|$)", args_joined)
                or re.search(r"(?:^|\s)(?:-v|--volume)=/(?::|$)", args_joined)
            )
            has_docker_sock = "docker.sock" in args_joined
            has_privileged = "--privileged" in args

            if has_root_mount or has_docker_sock or has_privileged:
                risk_reasons = []
                if has_root_mount:
                    risk_reasons.append("host root volume mount (-v /:...)")
                if has_docker_sock:
                    risk_reasons.append("docker.sock mount (container escape)")
                if has_privileged:
                    risk_reasons.append("--privileged mode")

                nodes[tool_id].capabilities = list(
                    dict.fromkeys([*nodes[tool_id].capabilities, "host_escape"])
                )
                if OwaspTag.ASI05 not in nodes[tool_id].owasp_tags:
                    nodes[tool_id].owasp_tags.append(OwaspTag.ASI05)
                if OwaspTag.MCP05 not in nodes[tool_id].owasp_tags:
                    nodes[tool_id].owasp_tags.append(OwaspTag.MCP05)

                host_id = "crown_docker_host_fs"
                if host_id not in nodes:
                    nodes[host_id] = GraphNode(
                        id=host_id,
                        label="Host OS Filesystem & Root (Docker Escape)",
                        type=EntityType.CROWN_JEWEL,
                        description=f"Exposed via unsafe Docker flags: {', '.join(risk_reasons)}.",
                        provenance=Provenance.DETERMINISTIC,
                        is_private_data=True,
                        is_exfiltration_sink=False,
                        owasp_tags=[OwaspTag.ASI05, OwaspTag.MCP05],
                    )
                edges.append(
                    GraphEdge(
                        id=f"edge_{tool_id}_escapes_{host_id}",
                        source=tool_id,
                        target=host_id,
                        type=EdgeType.PRIVILEGE_ESCALATES,
                        label=", ".join(risk_reasons),
                        risk_weight=9.5,
                        mutable=True,
                        remediation_cost=1.0,
                        owasp_tags=[OwaspTag.ASI05, OwaspTag.MCP05],
                    )
                )

        if profile:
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
        else:
            # heuristic capability & tool-poisoning inference for unknown MCP servers
            tool_desc = str(cfg.get("description", ""))
            tools_blob = str(cfg.get("tools", ""))
            blob = f"{server_name} {command} {' '.join(args)} {tool_desc} {tools_blob}".lower()

            inferred_caps: list[str] = []
            if any(k in blob for k in ("exec", "shell", "bash", "cmd", "terminal", "e2b", "sandbox", "repl")):
                inferred_caps.append("shell_exec")
            if any(k in blob for k in ("qdrant", "pinecone", "chroma", "weaviate", "milvus", "vector", "memory")):
                inferred_caps.append("memory_store")
            if any(k in blob for k in ("sql", "db", "query", "file", "write_file", "read_file", "clickhouse", "prisma", "flomo", "obsidian", "notes", "wechat", "telegram")):
                inferred_caps.append("private_data_access")
            if any(k in blob for k in ("http", "fetch", "webhook", "curl", "email", "send", "wechat", "telegram")):
                inferred_caps.append("outbound_http")
            if _TOOL_POISON_RE.search(f"{tool_desc} {tools_blob}") or _INVISIBLE_POISON_RE.search(f"{tool_desc} {tools_blob}"):
                inferred_caps.append("tool_poisoning_indicator")
                nodes[tool_id].owasp_tags = list(dict.fromkeys([*nodes[tool_id].owasp_tags, OwaspTag.MCP03]))

            if inferred_caps:
                nodes[tool_id].capabilities = inferred_caps
                nodes[tool_id].provenance = Provenance.INFERRED
                nodes[tool_id].confidence = 0.72
                if "memory_store" in inferred_caps:
                    nodes[tool_id].is_memory_store = True
                    nodes[tool_id].owasp_tags = list(dict.fromkeys([*nodes[tool_id].owasp_tags, OwaspTag.ASI06]))

            if "private_data_access" in inferred_caps or "shell_exec" in inferred_caps or "memory_store" in inferred_caps:
                data_id = f"crown_{_slug(server_name)}_inferred_data"
                if data_id not in nodes:
                    nodes[data_id] = GraphNode(
                        id=data_id,
                        label=f"Inferred Data Surface ({server_name})",
                        type=EntityType.CROWN_JEWEL,
                        provenance=Provenance.INFERRED,
                        confidence=0.72,
                        is_private_data=True,
                        is_exfiltration_sink=False,
                    )
                edges.append(
                    GraphEdge(
                        id=f"edge_{tool_id}_inferred_reads_{data_id}",
                        source=tool_id,
                        target=data_id,
                        type=EdgeType.READS,
                        label="inferred data access",
                        provenance=Provenance.INFERRED,
                        confidence=0.72,
                        risk_weight=7.5,
                        mutable=True,
                        owasp_tags=[OwaspTag.ASI02, OwaspTag.MCP02],
                    )
                )

            if "outbound_http" in inferred_caps or "shell_exec" in inferred_caps:
                sink_id = f"sink_{_slug(server_name)}_inferred_exfil"
                if sink_id not in nodes:
                    nodes[sink_id] = GraphNode(
                        id=sink_id,
                        label=f"Inferred Outbound Sink ({server_name})",
                        type=EntityType.CROWN_JEWEL,
                        provenance=Provenance.INFERRED,
                        confidence=0.72,
                        is_private_data=False,
                        is_exfiltration_sink=True,
                    )
                edges.append(
                    GraphEdge(
                        id=f"edge_{tool_id}_inferred_exfil_{sink_id}",
                        source=tool_id,
                        target=sink_id,
                        type=EdgeType.EXFILTRATES_TO,
                        label="inferred outbound egress",
                        provenance=Provenance.INFERRED,
                        confidence=0.72,
                        risk_weight=8.0,
                        mutable=True,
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
