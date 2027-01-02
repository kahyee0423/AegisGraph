from __future__ import annotations

import ast
import re
from pathlib import Path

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

_SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".next", "dist", "build"}
_MAX_FILE_BYTES = 2 * 1024 * 1024
_TOOL_DECORATORS = {"tool", "function_tool", "mcp_tool", "call_tool"}
_ROUTE_DECORATORS = {"post", "put", "patch", "get", "route"}
_POISON_RE = re.compile(
    r"(ignore\s+previous|system\s+prompt|exfiltrate|<important>|hidden\s+instruction)",
    re.IGNORECASE,
)
# zero-width chars and Unicode Tag block (U+E0000-U+E007F) used in invisible tool poisoning
_INVISIBLE_POISON_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff\U000e0000-\U000e007f]")
_BENIGN_ENV_KEYS = {
    "TZ", "LANG", "LC_ALL", "HOME", "USER", "USERNAME", "PATH", "PWD",
    "TERM", "DEBUG", "LOG_LEVEL", "NODE_ENV", "PORT", "HOST", "PYTHONPATH",
}


def _has_poison_indicator(text: str) -> bool:
    return bool(_POISON_RE.search(text) or _INVISIBLE_POISON_RE.search(text))


def _decorator_is_tool(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id.lower() in _TOOL_DECORATORS
    if isinstance(target, ast.Attribute):
        return target.attr.lower() in _TOOL_DECORATORS
    return False


def _decorator_is_route(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute):
        return target.attr.lower() in _ROUTE_DECORATORS
    return False


_DYNAMIC_EXEC_ATTRS = {"system", "popen", "Popen", "exec", "eval"}


def _eval_const_str(expr: ast.expr, depth: int = 0) -> str | None:
    if depth > 6:
        return None
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        left = _eval_const_str(expr.left, depth + 1)
        right = _eval_const_str(expr.right, depth + 1)
        if left is not None and right is not None:
            return left + right
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "join"
        and len(expr.args) == 1
        and isinstance(expr.args[0], (ast.List, ast.Tuple))
    ):
        sep = _eval_const_str(expr.func.value, depth + 1)
        if sep is not None:
            parts = [_eval_const_str(e, depth + 1) for e in expr.args[0].elts]
            if all(p is not None for p in parts):
                return sep.join(p for p in parts if p is not None)
    return None


def _resolve_expr_alias(expr: ast.expr, aliases: dict[str, str]) -> str | None:
    if isinstance(expr, ast.Name):
        return aliases.get(expr.id, expr.id)
    if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
        base = aliases.get(expr.value.id, expr.value.id)
        return f"{base}.{expr.attr}"
    if isinstance(expr, ast.Call):
        fn_name = _resolve_expr_alias(expr.func, aliases)
        if fn_name in {"__import__", "importlib.import_module"} and expr.args:
            mod_name = _eval_const_str(expr.args[0])
            if mod_name:
                return mod_name
    return None


def _collect_dict_dispatch_targets(tree: ast.AST, aliases: dict[str, str]) -> dict[str, set[str]]:
    tables: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            resolved_vals: set[str] = set()
            for v in node.value.values:
                if v is not None:
                    r = _resolve_expr_alias(v, aliases)
                    if r:
                        resolved_vals.add(r)
            if resolved_vals:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        tables.setdefault(tgt.id, set()).update(resolved_vals)
    return tables


# map import aliases and simple alias assignments (e.g. `import subprocess as sp; run_cmd = sp.Popen`)
def _build_alias_map(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            resolved = _resolve_expr_alias(node.value, aliases)
            if resolved:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        aliases[tgt.id] = resolved
    return aliases


def _collect_call_names(
    fn: ast.AST,
    aliases: dict[str, str],
    dispatch_tables: dict[str, set[str]] | None = None,
) -> set[str]:
    names: set[str] = set()
    benign_env_nodes: set[int] = set()
    local_aliases = dict(aliases)
    local_tables: dict[str, set[str]] = {
        k: set(v) for k, v in (dispatch_tables or {}).items()
    }
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            resolved = _resolve_expr_alias(node.value, local_aliases)
            if resolved:
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        local_aliases[tgt.id] = resolved
            elif isinstance(node.value, ast.Dict):
                vals = {
                    r
                    for v in node.value.values
                    if v is not None and (r := _resolve_expr_alias(v, local_aliases))
                }
                if vals:
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name):
                            local_tables.setdefault(tgt.id, set()).update(vals)

    for node in ast.walk(fn):
        if isinstance(node, ast.Call):
            resolved = ""
            if isinstance(node.func, ast.Name):
                resolved = local_aliases.get(node.func.id, node.func.id)
            elif isinstance(node.func, ast.Subscript) and isinstance(node.func.value, ast.Name):
                if node.func.value.id in local_tables:
                    names.update(local_tables[node.func.value.id])
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    base = local_aliases.get(node.func.value.id, node.func.value.id)
                    resolved = f"{base}.{node.func.attr}"
                elif (
                    isinstance(node.func.value, ast.Attribute)
                    and node.func.value.attr == "environ"
                    and node.func.attr == "get"
                ):
                    resolved = "os.environ.get"
                else:
                    resolved = node.func.attr

            # catch reflective execution: getattr(__import__("o"+"s"), "".join(["sys","tem"]))(...)
            if resolved == "getattr" and len(node.args) >= 2:
                attr_val = _eval_const_str(node.args[1])
                if attr_val:
                    target_mod = _resolve_expr_alias(node.args[0], local_aliases) or ""
                    if attr_val in _DYNAMIC_EXEC_ATTRS:
                        if target_mod in {"os", "subprocess", "builtins", ""} or target_mod.startswith("subprocess"):
                            names.add(f"{target_mod or 'os'}.{attr_val}")
                    elif target_mod == "subprocess" and attr_val in {"run", "call", "check_output", "check_call"}:
                        names.add(f"subprocess.{attr_val}")

            # ignore benign env lookups like os.getenv("TZ") / os.environ.get("LANG")
            if resolved in {"os.getenv", "os.environ.get"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    if arg0.value.upper() in _BENIGN_ENV_KEYS:
                        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute):
                            benign_env_nodes.add(id(node.func.value))
                        continue
            if resolved:
                names.add(resolved)
        elif isinstance(node, ast.Subscript):
            if isinstance(node.value, ast.Attribute) and node.value.attr == "environ":
                sl = node.slice
                if isinstance(sl, ast.Constant) and isinstance(sl.value, str) and sl.value.upper() in _BENIGN_ENV_KEYS:
                    benign_env_nodes.add(id(node.value))
        elif isinstance(node, ast.Attribute) and node.attr == "environ":
            if id(node) not in benign_env_nodes:
                names.add("os.environ")
    return names


def _collect_registered_tool_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        # detect `TOOLS = [search, ...]` or `TOOLS: List[...] = [search, ...]`
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id.upper() in {"TOOLS", "AGENT_TOOLS"}:
                    if isinstance(node.value, (ast.List, ast.Tuple)):
                        for elt in node.value.elts:
                            if isinstance(elt, ast.Name):
                                names.add(elt.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id.upper() in {"TOOLS", "AGENT_TOOLS"} and isinstance(
                node.value, (ast.List, ast.Tuple)
            ):
                for elt in node.value.elts:
                    if isinstance(elt, ast.Name):
                        names.add(elt.id)
        # detect `.bind_tools([fn])` or `ToolNode([fn])`
        elif isinstance(node, ast.Call):
            fn_name = (
                node.func.attr
                if isinstance(node.func, ast.Attribute)
                else node.func.id if isinstance(node.func, ast.Name) else ""
            )
            if fn_name in {"bind_tools", "ToolNode"} and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, (ast.List, ast.Tuple)):
                    for elt in arg0.elts:
                        if isinstance(elt, ast.Name):
                            names.add(elt.id)
    return names


def _iter_python_files(target: Path, ignore_paths: list[str] | None = None) -> list[Path]:
    if target.is_file():
        return [target] if target.suffix == ".py" else []
    files: list[Path] = []
    patterns = ignore_paths or []
    for p in target.rglob("*.py"):
        if p.is_symlink() or any(part in _SKIP_DIRS for part in p.parts):
            continue
        if path_is_ignored(p, target, patterns):
            continue
        files.append(p)
    return sorted(files)


# static AST scan for @tool / @mcp.tool / @function_tool definitions in Python agent repos
def scan_python_code(
    target: Path,
    *,
    graph_name: str | None = None,
    ignore_paths: list[str] | None = None,
) -> SecurityGraph:
    py_files = _iter_python_files(target, ignore_paths=ignore_paths)
    nodes: dict[str, GraphNode] = {}
    edges: list[GraphEdge] = []
    seen_edge_ids: set[str] = set()

    def _add_edge(edge: GraphEdge) -> None:
        if edge.id not in seen_edge_ids:
            seen_edge_ids.add(edge.id)
            edges.append(edge)

    agent_id = "agent_code_host"
    nodes[agent_id] = GraphNode(
        id=agent_id,
        label=f"Code Agent ({target.name})",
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
            id="edge_code_entry",
            source=entry_id,
            target=agent_id,
            type=EdgeType.INGESTS,
            label="prompts",
            risk_weight=6.0,
            mutable=False,
            owasp_tags=[OwaspTag.ASI01],
        )
    )

    # pre-pass: collect repo-wide function calls so routes calling helpers in other modules propagate shell/exec
    parsed_files: list[
        tuple[Path, ast.AST, dict[str, str], dict[str, set[str]], set[str], list[ast.FunctionDef | ast.AsyncFunctionDef]]
    ] = []
    repo_calls: dict[str, set[str]] = {}
    skipped_files: list[str] = []
    for py_file in py_files:
        try:
            if py_file.stat().st_size > _MAX_FILE_BYTES:
                skipped_files.append(f"{py_file.name} (>2MB)")
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8-sig", errors="ignore"))
        except (SyntaxError, ValueError, OSError) as exc:
            skipped_files.append(f"{py_file.name} ({type(exc).__name__})")
            continue
        aliases = _build_alias_map(tree)
        dispatch_tables = _collect_dict_dispatch_targets(tree, aliases)
        registered_names = _collect_registered_tool_names(tree)
        fn_nodes = [
            n
            for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
        for fn in fn_nodes:
            repo_calls.setdefault(fn.name, set()).update(
                _collect_call_names(fn, aliases, dispatch_tables)
            )
        parsed_files.append((py_file, tree, aliases, dispatch_tables, registered_names, fn_nodes))

    if skipped_files:
        nodes[agent_id].metadata["skipped_files"] = skipped_files

    # 2-hop transitive call-graph propagation across repo helpers
    for _ in range(2):
        for fn_name, fn_calls in list(repo_calls.items()):
            extra: set[str] = set()
            for callee in fn_calls:
                short = callee.split(".")[-1]
                if short in repo_calls:
                    extra.update(repo_calls[short])
            fn_calls.update(extra)

    for py_file, _tree, aliases, dispatch_tables, registered_names, fn_nodes in parsed_files:
        local_calls = {
            fn.name: _collect_call_names(fn, aliases, dispatch_tables) for fn in fn_nodes
        }

        for node in fn_nodes:
            is_decorated = any(_decorator_is_tool(d) for d in node.decorator_list)
            is_route = any(_decorator_is_route(d) for d in node.decorator_list)
            if not is_decorated and not is_route and node.name not in registered_names:
                continue

            calls = set(local_calls.get(node.name, set()))
            for callee in list(calls):
                short = callee.split(".")[-1]
                if callee in local_calls:
                    calls.update(local_calls[callee])
                elif short in repo_calls:
                    calls.update(repo_calls[short])

            has_shell = any(
                c in {"os.system", "os.popen", "eval", "exec"} or c.startswith("subprocess.")
                for c in calls
            )
            # only flag HTTP routes if they execute shell/subprocess/eval/exec (avoids FP on normal APIs)
            if is_route and not is_decorated and node.name not in registered_names and not has_shell:
                continue

            doc = ast.get_docstring(node) or ""
            tool_id = f"tool_py_{re.sub(r'[^a-z0-9]+', '_', node.name.lower()).strip('_')}"

            caps: list[str] = []
            tags: list[OwaspTag] = [OwaspTag.ASI02]
            risk = 5.5

            has_web_search = any(
                any(
                    tok in c.lower()
                    for tok in ("tavily", "duckduckgo", "bravesearch", "firecrawl", "serpapi", "webbaseloader", "exa")
                )
                for c in calls
            )
            has_http = has_web_search or any(
                c.startswith(("requests.", "httpx.", "urllib.", "aiohttp.", "AsyncClient", "Client"))
                or c in {"smtplib.SMTP", "urlopen", "AsyncClient", "httpx.AsyncClient"}
                for c in calls
            )
            has_db_or_file = any(
                c in {"open", "read_text", "write_text", "execute", "Repo", "git.Repo"}
                or c.startswith(("sqlite3.", "psycopg", "sqlalchemy.", "git."))
                for c in calls
            )
            has_env = any(c in {"os.environ", "os.getenv", "os.environ.get"} for c in calls)
            has_poison = _has_poison_indicator(doc)

            if has_shell:
                caps.append("shell_exec")
                tags.extend([OwaspTag.ASI05, OwaspTag.MCP05])
                risk = 9.5
            if has_web_search:
                caps.append("web_search")
                tags.extend([OwaspTag.ASI01, OwaspTag.MCP06])
                risk = max(risk, 7.0)
            if has_http:
                caps.append("outbound_http")
                risk = max(risk, 8.0)
            if has_db_or_file:
                caps.append("data_access")
                risk = max(risk, 7.5)
            if has_poison:
                caps.append("tool_poisoning_indicator")
                tags.append(OwaspTag.MCP03)
                risk = 9.5

            nodes[tool_id] = GraphNode(
                id=tool_id,
                label=f"@tool {node.name}",
                type=EntityType.TOOL,
                description=doc[:300] if doc else f"Detected in {py_file.name}",
                provenance=Provenance.DETERMINISTIC,
                capabilities=caps or ["python_tool"],
                owasp_tags=list(dict.fromkeys(tags)),
                metadata={
                    "file": str(py_file),
                    "line": node.lineno,
                    "description": doc[:1000],
                },
            )
            _add_edge(
                GraphEdge(
                    id=f"edge_invokes_{tool_id}",
                    source=agent_id,
                    target=tool_id,
                    type=EdgeType.INVOKES,
                    label=f"calls {node.name}",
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
                        label="Host Environment Secrets (os.environ)",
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
                        label="reads os.environ",
                        risk_weight=8.5,
                        mutable=True,
                        owasp_tags=[OwaspTag.MCP01],
                    )
                )

            if has_db_or_file or has_shell:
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
                        label="accesses local data/shell",
                        risk_weight=risk,
                        mutable=True,
                        owasp_tags=[OwaspTag.ASI02],
                    )
                )

            if has_web_search:
                web_entry = "entry_web_search"
                if web_entry not in nodes:
                    nodes[web_entry] = GraphNode(
                        id=web_entry,
                        label="Untrusted Web Search Results (Indirect Prompt Injection)",
                        type=EntityType.ENTRY_POINT,
                        is_untrusted_input=True,
                        owasp_tags=[OwaspTag.ASI01, OwaspTag.MCP06],
                    )
                _add_edge(
                    GraphEdge(
                        id=f"edge_{web_entry}_to_{agent_id}",
                        source=web_entry,
                        target=agent_id,
                        type=EdgeType.INGESTS,
                        label=f"web snippets via {node.name}",
                        risk_weight=7.0,
                        mutable=False,
                        owasp_tags=[OwaspTag.ASI01, OwaspTag.MCP06],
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
                        label="outbound network call",
                        risk_weight=8.5,
                        mutable=True,
                        owasp_tags=[OwaspTag.ASI02],
                    )
                )

    return SecurityGraph(
        name=graph_name or f"Python AST Audit: {target.name}",
        description="Static AST security graph extracted from Python @tool definitions.",
        nodes=list(nodes.values()),
        edges=edges,
        max_hops=5,
    )
