"""Live OSV.dev CVE enrichment + curated 2025-2026 MCP advisory intelligence."""

from __future__ import annotations

import re
from dataclasses import dataclass

import httpx

from aegisgraph.schema import EntityType, OwaspTag, SecurityGraph

_OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


@dataclass(frozen=True)
class PackageRef:
    ecosystem: str  # "npm" or "PyPI"
    name: str
    version: str | None = None


# Curated 2025-2026 MCP & AI Agent advisories for offline/unpinned fallback
_CURATED_MCP_ADVISORIES: dict[str, list[dict[str, str]]] = {
    "atlassian": [
        {
            "id": "CVE-2026-27825",
            "summary": "Atlassian MCP Server arbitrary file write / RCE via unsanitized path arguments.",
        }
    ],
    "mcp-atlassian": [
        {
            "id": "CVE-2026-27825",
            "summary": "Atlassian MCP Server arbitrary file write / RCE via unsanitized path arguments.",
        }
    ],
    "shell": [
        {
            "id": "CVE-2026-0756",
            "summary": "MCP shell execution command injection via unescaped tool parameters.",
        }
    ],
    "mcp-shell": [
        {
            "id": "CVE-2026-0756",
            "summary": "MCP shell execution command injection via unescaped tool parameters.",
        }
    ],
}


def extract_package_ref(command: str, args: list[str]) -> PackageRef | None:
    """Extract an npm or PyPI package name (and optional version) from an MCP server command."""
    cmd_lower = command.lower().strip()
    if not args:
        return None

    # Skip flags and flag-values (e.g. `uvx --from pkg==1.0.0 ...`, `npx -y --package @scope/pkg`)
    filtered_args: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in {"--from", "--package", "-p"} and i + 1 < len(args):
            filtered_args.append(args[i + 1])
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        filtered_args.append(tok)
        i += 1

    if not filtered_args:
        return None

    candidate = filtered_args[0]

    if cmd_lower in {"npx", "npm", "pnpx", "bunx"}:
        # Handle scoped npm packages: @scope/pkg@1.2.3
        if candidate.startswith("@"):
            m = re.match(r"^(@[^/]+/[^@]+)(?:@(.+))?$", candidate)
            if m:
                return PackageRef(ecosystem="npm", name=m.group(1), version=m.group(2))
        else:
            m = re.match(r"^([^@]+)(?:@(.+))?$", candidate)
            if m:
                return PackageRef(ecosystem="npm", name=m.group(1), version=m.group(2))

    if cmd_lower in {"uvx", "pipx", "python", "python3"}:
        # Handle python -m pkg or uvx pkg==1.0.0
        target = filtered_args[1] if (cmd_lower.startswith("python") and len(filtered_args) > 1 and "-m" in args) else candidate
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:==([A-Za-z0-9_.-]+))?$", target)
        if m:
            return PackageRef(ecosystem="PyPI", name=m.group(1), version=m.group(2))

    return None


async def query_osv_batch(
    packages: list[PackageRef], timeout_seconds: float = 4.0
) -> dict[str, list[str]]:
    """Query OSV.dev batch API for known CVEs/GHSAs across extracted packages."""
    if not packages:
        return {}

    queries = []
    for pkg in packages:
        q: dict[str, object] = {
            "package": {"name": pkg.name, "ecosystem": pkg.ecosystem}
        }
        if pkg.version:
            q["version"] = pkg.version
        queries.append(q)

    try:
        async with httpx.AsyncClient(timeout=timeout_seconds) as client:
            resp = await client.post(_OSV_BATCH_URL, json={"queries": queries})
            resp.raise_for_status()
            payload = resp.json()
    except Exception:
        # Network unavailable or timeout — fail gracefully without breaking deterministic audit
        return {}

    results: dict[str, list[str]] = {}
    for pkg, entry in zip(packages, payload.get("results", [])):
        vulns = entry.get("vulns", [])
        ids = [v.get("id") for v in vulns if isinstance(v, dict) and v.get("id")]
        if ids:
            results[pkg.name] = ids[:10]
    return results


async def enrich_graph_with_osv(
    graph: SecurityGraph, *, enable_live_osv: bool = True
) -> tuple[SecurityGraph, dict[str, list[str]]]:
    """
    Enrich Tool nodes in a SecurityGraph with live OSV.dev CVEs and curated MCP advisories.
    Returns (enriched_graph, mapping of node_id -> discovered_cve_ids).
    """
    enriched = graph.model_copy(deep=True)
    node_pkg_map: dict[str, PackageRef] = {}

    for node in enriched.nodes:
        if node.type != EntityType.TOOL:
            continue
        cmd = str(node.metadata.get("command", ""))
        args = node.metadata.get("args", [])
        if cmd and isinstance(args, list):
            ref = extract_package_ref(cmd, [str(a) for a in args])
            if ref:
                node_pkg_map[node.id] = ref

    osv_hits: dict[str, list[str]] = {}
    if enable_live_osv and node_pkg_map:
        osv_hits = await query_osv_batch(list(node_pkg_map.values()))

    discovered_by_node: dict[str, list[str]] = {}
    for node in enriched.nodes:
        if node.type != EntityType.TOOL:
            continue

        found_cves: list[str] = list(node.cves)

        # 1. Live OSV hits
        pkg = node_pkg_map.get(node.id)
        if pkg and pkg.name in osv_hits:
            found_cves.extend(osv_hits[pkg.name])

        # 2. Curated MCP advisory intelligence
        haystack = f"{node.id} {node.label} {node.metadata.get('server_name', '')}".lower()
        for token, advisories in _CURATED_MCP_ADVISORIES.items():
            if token in haystack:
                for adv in advisories:
                    found_cves.append(adv["id"])

        deduped = list(dict.fromkeys(found_cves))
        if deduped:
            node.cves = deduped
            discovered_by_node[node.id] = deduped
            if OwaspTag.ASI04 not in node.owasp_tags:
                node.owasp_tags.append(OwaspTag.ASI04)
            if OwaspTag.MCP04 not in node.owasp_tags:
                node.owasp_tags.append(OwaspTag.MCP04)

    return enriched, discovered_by_node
