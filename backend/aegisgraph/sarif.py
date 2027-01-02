from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegisgraph.remediation import generate_remediation_patches
from aegisgraph.schema import AuditReport, OwaspTag, SecurityGraph

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


# GitHub upload-sarif requires relative POSIX artifact URIs (no leading '/' or drive letters)
def _normalize_sarif_uri(raw_uri: str) -> str:
    p = Path(raw_uri)
    if p.is_absolute():
        try:
            p = p.relative_to(Path.cwd())
        except ValueError:
            return p.name
    return p.as_posix().lstrip("/")


# export AuditReport to SARIF 2.1.0 for GitHub Code Scanning / Security Tab
def export_sarif(
    graph: SecurityGraph,
    report: AuditReport,
    *,
    artifact_uri: str = ".cursor/mcp.json",
) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _add_rule(rule_id: str, name: str, short_desc: str, level: str) -> None:
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": name,
                "shortDescription": {"text": short_desc},
                "defaultConfiguration": {"level": level},
            }

    def _loc(uri: str, line: int = 1) -> list[dict[str, Any]]:
        return [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _normalize_sarif_uri(uri)},
                    "region": {"startLine": max(1, line)},
                }
            }
        ]

    patches = generate_remediation_patches(graph, report)
    min_cut_fixes = [
        {"description": {"text": f"{p.title}\n\n{p.diff}"}}
        for p in patches
        if p.id in {"fix_min_cut_policy"} or p.id.startswith(("fix_fs_scope_", "fix_docker_"))
    ]

    for tf in report.lethal_trifectas:
        _add_rule(
            "AEGIS-TRIFECTA",
            "LethalTrifectaExposure",
            "Agent combines untrusted input, private data access, and external exfiltration.",
            "error",
        )
        fix_hint = (
            f" Recommended fix: {report.chokepoints[0].remediation_action}"
            if report.chokepoints
            else ""
        )
        entry: dict[str, Any] = {
            "ruleId": "AEGIS-TRIFECTA",
            "level": "error",
            "message": {"text": f"{tf.summary}{fix_hint}"},
            "locations": _loc(artifact_uri),
        }
        if min_cut_fixes:
            entry["fixes"] = min_cut_fixes
        results.append(entry)

    for node in graph.nodes:
        file_uri = str(node.metadata.get("file") or artifact_uri)
        line_no = int(node.metadata.get("line") or 1)

        if OwaspTag.MCP03 in node.owasp_tags:
            _add_rule(
                "AEGIS-MCP03",
                "McpToolPoisoning",
                "Tool description or docstring exhibits OWASP MCP03 Tool Poisoning indicators.",
                "error",
            )
            results.append(
                {
                    "ruleId": "AEGIS-MCP03",
                    "level": "error",
                    "message": {
                        "text": f"Potential Tool Poisoning (MCP03) on '{node.label}' (provenance={node.provenance.value})."
                    },
                    "locations": _loc(file_uri, line_no),
                }
            )

        for cve in node.cves:
            _add_rule(
                "AEGIS-CVE",
                "KnownMcpVulnerability",
                "Configured MCP server package matches a known CVE/GHSA advisory.",
                "error",
            )
            results.append(
                {
                    "ruleId": "AEGIS-CVE",
                    "level": "error",
                    "message": {
                        "text": f"Tool '{node.label}' is affected by known advisory {cve}."
                    },
                    "locations": _loc(file_uri, line_no),
                }
            )

    if not report.lethal_trifectas and report.attack_paths:
        _add_rule(
            "AEGIS-MULTIHOP",
            "MultiHopAttackPath",
            "Multi-hop attack path connects untrusted input to a sensitive asset.",
            "warning",
        )
        top = report.attack_paths[0]
        results.append(
            {
                "ruleId": "AEGIS-MULTIHOP",
                "level": "warning",
                "message": {
                    "text": f"{top.hop_count}-hop attack path (risk {top.risk_score}): {' -> '.join(top.path_nodes)}"
                },
                "locations": _loc(artifact_uri),
            }
        )

    sarif = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AegisGraph",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/kahyee0423/mcp-attack-graph",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"
