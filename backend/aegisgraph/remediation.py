from __future__ import annotations

import re

from pydantic import BaseModel

from aegisgraph.schema import AuditReport, EntityType, OwaspTag, SecurityGraph

_BROAD_PATHS = re.compile(r"^(?:[A-Za-z]:[/\\](?:Users|Windows|)?|/|/home|/root|~)$", re.IGNORECASE)
_DIFF_CTRL_RE = re.compile(r"[\r\n\x00-\x1f]+")


def _clean_diff_token(value: str) -> str:
    return _DIFF_CTRL_RE.sub(" ", value).strip()


class RemediationPatch(BaseModel):
    id: str
    title: str
    target_file: str
    diff: str


# deterministic remediation diff generator for MCP configs, Docker mounts, Python @tools, and Min-Cut HITL
def generate_remediation_patches(
    graph: SecurityGraph, report: AuditReport
) -> list[RemediationPatch]:
    patches: list[RemediationPatch] = []

    for node in graph.nodes:
        if node.type != EntityType.TOOL:
            continue

        server_name = _clean_diff_token(str(node.metadata.get("server_name") or ""))
        command = _clean_diff_token(str(node.metadata.get("command") or ""))
        args = node.metadata.get("args") if isinstance(node.metadata.get("args"), list) else []
        py_file = _clean_diff_token(str(node.metadata.get("file") or ""))

        # 1. Over-broad filesystem MCP path (e.g. C:/Users, /, /home)
        if "file_read" in node.capabilities or "file_write" in node.capabilities:
            broad = [str(a) for a in args if _BROAD_PATHS.match(str(a).strip())]
            if broad:
                bad = _clean_diff_token(broad[0])
                patches.append(
                    RemediationPatch(
                        id=f"fix_fs_scope_{node.id}",
                        title=f"Restrict '{server_name or node.label}' filesystem root to ./workspace",
                        target_file=".cursor/mcp.json",
                        diff=(
                            "--- a/.cursor/mcp.json\n"
                            "+++ b/.cursor/mcp.json\n"
                            f"@@ mcpServers.{server_name or 'filesystem'}.args @@\n"
                            f'-  "{bad}"\n'
                            '+  "./workspace"\n'
                        ),
                    )
                )

        # 2. Unsafe Docker host-root mount / docker.sock / --privileged
        if command.lower() == "docker" and "host_escape" in node.capabilities:
            patches.append(
                RemediationPatch(
                    id=f"fix_docker_{node.id}",
                    title=f"Harden Docker runner flags for '{server_name or node.label}'",
                    target_file=".cursor/mcp.json",
                    diff=(
                        "--- a/.cursor/mcp.json\n"
                        "+++ b/.cursor/mcp.json\n"
                        f"@@ mcpServers.{server_name or 'docker'}.args @@\n"
                        '-  "-v", "/:/host"\n'
                        '+  "-v", "./workspace:/workspace:ro", "--read-only", "--cap-drop=ALL"\n'
                    ),
                )
            )

        # 3. Python @tool reading local files or executing subprocess
        if py_file:
            fn_name = node.label.replace("@tool ", "").strip()
            if "shell_exec" in node.capabilities:
                patches.append(
                    RemediationPatch(
                        id=f"fix_py_subproc_{node.id}",
                        title=f"Sandbox subprocess env and disable shell=True in '{fn_name}'",
                        target_file=py_file,
                        diff=(
                            f"--- a/{py_file}\n"
                            f"+++ b/{py_file}\n"
                            f"@@ def {fn_name} @@\n"
                            "-    subprocess.run(cmd, shell=True)\n"
                            '+    safe_env = {"PATH": "/usr/bin:/bin"}\n'
                            "+    subprocess.run(cmd_args, shell=False, env=safe_env, timeout=10, check=True)\n"
                        ),
                    )
                )
            elif "data_access" in node.capabilities:
                patches.append(
                    RemediationPatch(
                        id=f"fix_py_path_{node.id}",
                        title=f"Enforce workspace path allowlist (os.path.commonpath) in '{fn_name}'",
                        target_file=py_file,
                        diff=(
                            f"--- a/{py_file}\n"
                            f"+++ b/{py_file}\n"
                            f"@@ def {fn_name} @@\n"
                            "+    root = os.path.realpath('./workspace')\n"
                            "+    target = os.path.realpath(path)\n"
                            "+    if os.path.commonpath([root, target]) != root:\n"
                            "+        raise PermissionError('Path outside ./workspace allowlist')\n"
                        ),
                    )
                )

    # 4. Secrets passed directly in CLI args (visible in process list)
    for node in graph.nodes:
        if node.type == EntityType.IDENTITY and node.id.endswith("_cli_secret"):
            patches.append(
                RemediationPatch(
                    id=f"fix_cli_secret_{node.id}",
                    title=f"Move '{node.label}' out of CLI args into scoped env variable",
                    target_file=".cursor/mcp.json",
                    diff=(
                        "--- a/.cursor/mcp.json\n"
                        "+++ b/.cursor/mcp.json\n"
                        "@@ args -> env @@\n"
                        '-  "args": ["...", "postgresql://user:<SECRET>@host/db"]\n'
                        '+  "args": ["..."],\n'
                        '+  "env": { "DATABASE_URL": "${DATABASE_URL}" }\n'
                    ),
                )
            )

    # 5. Optimal Min-Cut HITL / Least-Privilege Policy Patch
    if report.chokepoints:
        top = report.chokepoints[0]
        gated_lines = "\n".join(f"+  - edge: {eid}\n+    action: require_hitl" for eid in top.edge_ids)
        patches.append(
            RemediationPatch(
                id="fix_min_cut_policy",
                title=f"Apply Optimal Min-Cut HITL Policy (-{top.paths_eliminated_pct}% attack paths)",
                target_file="aegis-policy.yaml",
                diff=(
                    "--- /dev/null\n"
                    "+++ b/aegis-policy.yaml\n"
                    "@@ -0,0 +1 @@\n"
                    "+version: 1\n"
                    "+rules:\n"
                    f"{gated_lines}\n"
                ),
            )
        )

    # 6. MCP03 Tool Poisoning Quarantine
    poisoned = [n for n in graph.nodes if OwaspTag.MCP03 in n.owasp_tags]
    for node in poisoned:
        patches.append(
            RemediationPatch(
                id=f"fix_mcp03_{node.id}",
                title=f"Quarantine poisoned tool '{node.label}' (OWASP MCP03)",
                target_file=".cursor/mcp.json",
                diff=(
                    "--- a/.cursor/mcp.json\n"
                    "+++ b/.cursor/mcp.json\n"
                    f"-  \"{node.metadata.get('server_name') or node.label}\": {{ ... }}\n"
                    "+  // Removed untrusted tool flagged for OWASP MCP03 Tool Poisoning\n"
                ),
            )
        )

    return patches
