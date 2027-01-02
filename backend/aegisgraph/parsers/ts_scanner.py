from __future__ import annotations

import re
from pathlib import Path

from aegisgraph.parsers.code_scanner import _has_poison_indicator
from aegisgraph.policy import path_is_ignored
from aegisgraph.schema import (
    EdgeType,
    EntityType,
    GraphEdge,
    GraphNode,
    OwaspTag,
    Provenance,
    SecurityGraph,
)

_TS_EXTS = {".ts", ".tsx", ".js", ".mjs", ".cjs"}
_SKIP_DIRS = {".git", "node_modules", ".next", "dist", "build", "coverage", ".venv", "venv"}
_MAX_FILE_BYTES = 2 * 1024 * 1024
_BENIGN_NODE_ENV = {"NODE_ENV", "PORT", "HOST", "TZ", "LANG", "DEBUG", "LOG_LEVEL", "PWD", "HOME"}

# patterns matching @modelcontextprotocol/sdk, Vercel AI SDK, and LangChain.js tool registrations
_SERVER_TOOL_RE = re.compile(
    r"""\b(?:server|mcp)\.(?:tool|registerTool)\s*\(\s*["'`]([^"'`]+)["'`]""",
    re.MULTILINE,
)
_AI_SDK_TOOL_RE = re.compile(
    r"""(?:const|let|var)\s+([A-Za-z0-9_$]+)\s*=\s*(?:tool|new\s+Dynamic(?:Structured)?Tool)\s*\(\s*\{""",
    re.MULTILINE,
)
_CALL_TOOL_HANDLER_RE = re.compile(
    r"""\bsetRequestHandler\s*\(\s*CallToolRequestSchema\s*,""",
    re.MULTILINE,
)
_DESC_FIELD_RE = re.compile(r"""description\s*:\s*["'`]([^"'`]{3,600})["'`]""", re.DOTALL)
_SECOND_STR_ARG_RE = re.compile(r"""^\s*,\s*["'`]([^"'`]{3,600})["'`]""", re.DOTALL)
_ENV_KEY_RE = re.compile(r"""process\.env(?:\.([A-Za-z0-9_]+)|\[\s*["'`]([^"'`]+)["'`]\s*\])""")
# strip JS/TS line & block comments while preserving quoted string literals (e.g. "https://...")
_JS_STR_OR_COMMENT_RE = re.compile(
    r"""(?P<str>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)|//[^\n]*|/\*[\s\S]*?\*/"""
)


def _strip_ts_comments(code: str) -> str:
    return _JS_STR_OR_COMMENT_RE.sub(lambda m: m.group("str") or " ", code)


def _extract_balanced_block(text: str, start_idx: int, open_ch: str, close_ch: str, max_len: int = 8000) -> str:
    depth = 0
    end_limit = min(len(text), start_idx + max_len)
    i = start_idx
    in_str: str | None = None
    while i < end_limit:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < end_limit:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[start_idx : i + 1]
        i += 1
    return text[start_idx:end_limit]


def _has_sensitive_process_env(body: str) -> bool:
    if "process.env" not in body:
        return False
    matches = list(_ENV_KEY_RE.finditer(body))
    if not matches:
        # wholesale process.env usage (e.g. `env: { ...process.env }`)
        return True
    for m in matches:
        key = (m.group(1) or m.group(2) or "").upper()
        if key not in _BENIGN_NODE_ENV:
            return True
    return False


def _iter_ts_files(target: Path, ignore_paths: list[str] | None = None) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix.lower() in _TS_EXTS else []
    files: list[Path] = []
    patterns = ignore_paths or []
    for p in target.rglob("*"):
        if p.is_symlink() or not p.is_file() or p.suffix.lower() not in _TS_EXTS:
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        if path_is_ignored(p, target, patterns):
            continue
        files.append(p)
    return sorted(files)


def _extract_ts_tools(text: str) -> list[tuple[str, str, str, int]]:
    found: list[tuple[str, str, str, int]] = []

    # 1. @modelcontextprotocol/sdk: server.tool("name", "desc", ..., handler)
    for m in _SERVER_TOOL_RE.finditer(text):
        name = m.group(1)
        paren_idx = text.find("(", m.start())
        block = _extract_balanced_block(text, paren_idx, "(", ")")
        rest_after_name = text[m.end() : m.end() + 700]
        desc_m = _SECOND_STR_ARG_RE.match(rest_after_name) or _DESC_FIELD_RE.search(block)
        desc = desc_m.group(1) if desc_m else ""
        line_no = text.count("\n", 0, m.start()) + 1
        found.append((name, desc, block, line_no))

    # 2. Vercel AI SDK / LangChain.js: const myTool = tool({ description: ..., execute: ... })
    for m in _AI_SDK_TOOL_RE.finditer(text):
        name = m.group(1)
        brace_idx = text.find("{", m.start())
        block = _extract_balanced_block(text, brace_idx, "{", "}")
        desc_m = _DESC_FIELD_RE.search(block)
        desc = desc_m.group(1) if desc_m else ""
        line_no = text.count("\n", 0, m.start()) + 1
        found.append((name, desc, block, line_no))

    # 3. Low-level MCP SDK: server.setRequestHandler(CallToolRequestSchema, ...)
    for m in _CALL_TOOL_HANDLER_RE.finditer(text):
        paren_idx = text.find("(", m.start())
        block = _extract_balanced_block(text, paren_idx, "(", ")")
        line_no = text.count("\n", 0, m.start()) + 1
        found.append(("call_tool_handler", "", block, line_no))

    return found


def scan_ts_code(
    target: Path,
    *,
    graph_name: str | None = None,
    ignore_paths: list[str] | None = None,
) -> SecurityGraph:
    ts_files = _iter_ts_files(target, ignore_paths=ignore_paths)
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    seen_edge_ids: set[str] = set()

    def _add_edge(edge: GraphEdge) -> None:
        if edge.id not in seen_edge_ids:
            seen_edge_ids.add(edge.id)
            edges.append(edge)

    agent_id = "agent_ts_host"
    nodes[agent_id] = GraphNode(
        id=agent_id,
        label=f"TS/JS Agent ({target.name})",
        type=EntityType.AGENT,
        provenance=Provenance.DETERMINISTIC,
    )
    entry_id = "entry_user_prompt"
    nodes[entry_id] = GraphNode(
        id=entry_id,
        label="Untrusted Prompt / External Input",
        type=EntityType.ENTRY_POINT,
        is_untrusted_input=True,
        provenance=Provenance.DETERMINISTIC,
    )
    _add_edge(
        GraphEdge(
            id="edge_ts_entry",
            source=entry_id,
            target=agent_id,
            type=EdgeType.INGESTS,
            label="prompts",
            risk_weight=6.0,
            mutable=False,
            owasp_tags=[OwaspTag.ASI01],
        )
    )

    skipped_files: list[str] = []
    for ts_file in ts_files:
        try:
            if ts_file.stat().st_size > _MAX_FILE_BYTES:
                skipped_files.append(f"{ts_file.name} (>2MB)")
                continue
            text = ts_file.read_text(encoding="utf-8-sig", errors="ignore")
        except OSError as exc:
            skipped_files.append(f"{ts_file.name} ({type(exc).__name__})")
            continue
        for tool_name, desc, body, line_no in _extract_ts_tools(text):
            tool_id = f"tool_ts_{re.sub(r'[^a-z0-9]+', '_', tool_name.lower()).strip('_') or 'tool'}"
            clean_body = _strip_ts_comments(body)

            has_shell = bool(
                re.search(r"\b(?:exec|execSync|execFile|spawn|spawnSync|eval)\s*\(|child_process|new\s+Function\s*\(", clean_body)
            )
            has_fs_or_db = bool(
                re.search(
                    r"\b(?:readFile|readFileSync|writeFile|writeFileSync|unlinkSync|readdirSync)\s*\(|\b(?:prisma|pool|db)\.(?:query|execute|findMany|\$queryRaw)\b",
                    clean_body,
                )
            )
            has_http = bool(
                re.search(r"\bfetch\s*\(|\baxios\.|\bgot\s*\(|https?\.request\s*\(|nodemailer", clean_body)
            )
            has_env = _has_sensitive_process_env(clean_body)
            has_poison = _has_poison_indicator(desc)

            caps: list[str] = []
            tags: list[OwaspTag] = [OwaspTag.ASI02]
            risk = 5.5

            if has_shell:
                caps.append("shell_exec")
                tags.extend([OwaspTag.ASI05, OwaspTag.MCP05])
                risk = 9.5
            if has_fs_or_db:
                caps.append("data_access")
                risk = max(risk, 7.5)
            if has_http:
                caps.append("outbound_http")
                risk = max(risk, 8.0)
            if has_poison:
                caps.append("tool_poisoning_indicator")
                tags.append(OwaspTag.MCP03)
                risk = 9.5

            nodes[tool_id] = GraphNode(
                id=tool_id,
                label=f"TS tool {tool_name}",
                type=EntityType.TOOL,
                description=desc[:300] if desc else f"Detected in {ts_file.name}",
                provenance=Provenance.DETERMINISTIC,
                capabilities=caps or ["ts_tool"],
                owasp_tags=list(dict.fromkeys(tags)),
                metadata={
                    "file": str(ts_file),
                    "line": line_no,
                    "description": desc[:1000],
                },
            )
            _add_edge(
                GraphEdge(
                    id=f"edge_invokes_{tool_id}",
                    source=agent_id,
                    target=tool_id,
                    type=EdgeType.INVOKES,
                    label=f"calls {tool_name}",
                    risk_weight=risk,
                    mutable=True,
                    owasp_tags=list(dict.fromkeys(tags)),
                )
            )

            if has_env:
                env_id = "identity_host_env"
                if env_id not in nodes:
                    nodes[env_id] = GraphNode(
                        id=env_id,
                        label="Host Environment Secrets (process.env)",
                        type=EntityType.IDENTITY,
                        is_private_data=True,
                        owasp_tags=[OwaspTag.MCP01, OwaspTag.ASI03],
                    )
                _add_edge(
                    GraphEdge(
                        id=f"edge_{tool_id}_env",
                        source=tool_id,
                        target=env_id,
                        type=EdgeType.INHERITS_ENV,
                        label="reads process.env",
                        risk_weight=8.5,
                        mutable=True,
                        owasp_tags=[OwaspTag.MCP01],
                    )
                )

            if has_fs_or_db or has_shell:
                data_id = "crown_local_data"
                if data_id not in nodes:
                    nodes[data_id] = GraphNode(
                        id=data_id,
                        label="Local Filesystem / Database",
                        type=EntityType.CROWN_JEWEL,
                        is_private_data=True,
                    )
                _add_edge(
                    GraphEdge(
                        id=f"edge_{tool_id}_data",
                        source=tool_id,
                        target=data_id,
                        type=EdgeType.READS,
                        label="accesses local fs/db",
                        risk_weight=risk,
                        mutable=True,
                        owasp_tags=[OwaspTag.ASI02],
                    )
                )

            if has_http or has_shell:
                sink_id = "sink_outbound_net"
                if sink_id not in nodes:
                    nodes[sink_id] = GraphNode(
                        id=sink_id,
                        label="Outbound Network / HTTP Sink",
                        type=EntityType.CROWN_JEWEL,
                        is_private_data=False,
                        is_exfiltration_sink=True,
                    )
                _add_edge(
                    GraphEdge(
                        id=f"edge_{tool_id}_exfil",
                        source=tool_id,
                        target=sink_id,
                        type=EdgeType.EXFILTRATES_TO,
                        label="outbound fetch/http",
                        risk_weight=8.5,
                        mutable=True,
                        owasp_tags=[OwaspTag.ASI02],
                    )
                )

    if skipped_files:
        nodes[agent_id].metadata["skipped_files"] = skipped_files

    return SecurityGraph(
        name=graph_name or f"TypeScript/JS Audit: {target.name}",
        description="Static security graph extracted from TypeScript/JS MCP & AI SDK tools.",
        nodes=list(nodes.values()),
        edges=edges,
        max_hops=5,
    )
