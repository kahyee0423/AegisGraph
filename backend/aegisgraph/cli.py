from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Sequence

from aegisgraph.cypher import export_cypher
from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.nl_extractor import screen_graph_mcp03_neural
from aegisgraph.osv_enricher import enrich_graph_with_osv
from aegisgraph.parsers.code_scanner import scan_python_code
from aegisgraph.parsers.mcp_parser import parse_mcp_config
from aegisgraph.parsers.tools_list_parser import parse_mcp_tools_list
from aegisgraph.parsers.ts_scanner import scan_ts_code
from aegisgraph.policy import AegisPolicy, apply_policy_to_graph, load_policy
from aegisgraph.remediation import generate_remediation_patches
from aegisgraph.sarif import export_sarif
from aegisgraph.presets import (
    preset_cursor_dev_stack,
    preset_subprocess_env_leak,
    preset_support_ops_trifecta,
)
from aegisgraph.schema import AuditReport, SecurityGraph

_RISK_ORDER = {"none": 99, "low": 1, "medium": 2, "high": 3, "critical": 4}

_CLI_PRESETS = {
    "support-ops-trifecta": preset_support_ops_trifecta,
    "subprocess-env-leak": preset_subprocess_env_leak,
    "cursor-dev-stack": preset_cursor_dev_stack,
}


def _ansi(text: str, code: str) -> str:
    if not sys.stdout.isatty():
        return text
    return f"\033[{code}m{text}\033[0m"


def _risk_color(level: str) -> str:
    return {
        "Critical": "1;31",
        "High": "1;33",
        "Medium": "33",
        "Low": "1;32",
    }.get(level, "0")


def _print_report(
    graph: SecurityGraph,
    report: AuditReport,
    osv_cves: dict[str, list[str]],
) -> None:
    level_styled = _ansi(f"{report.global_risk_score}/100 ({report.risk_level})", _risk_color(report.risk_level))
    print("")
    print(_ansi("AegisGraph Security Audit", "1;36"))
    print(f"Target:        {graph.name}")
    print(f"Risk Score:    {level_styled}")
    print(f"Attack Paths:  {report.total_attack_paths} (hops: {report.shortest_hop_depth or 0}-{report.longest_hop_depth or 0})")
    print(f"Latency:       {report.computation_ms:.2f} ms (deterministic NetworkX)")

    skipped = [
        item
        for n in graph.nodes
        for item in (n.metadata.get("skipped_files") or [])
        if isinstance(n.metadata.get("skipped_files"), list)
    ]
    if skipped:
        preview = ", ".join(str(s) for s in skipped[:5])
        extra = f" (+{len(skipped) - 5} more)" if len(skipped) > 5 else ""
        print(_ansi(f"[!] Partial Coverage: skipped {len(skipped)} file(s): {preview}{extra}", "1;33"))

    if report.lethal_trifectas:
        print("")
        print(_ansi(f"[!] LETHAL TRIFECTA DETECTED ({len(report.lethal_trifectas)})", "1;31"))
        for tf in report.lethal_trifectas:
            print(f"    - {tf.summary}")

    if osv_cves:
        print("")
        print(_ansi("[!] CVE / ADVISORY FINDINGS (OSV + MCP Intelligence)", "1;33"))
        for node_id, cves in osv_cves.items():
            print(f"    - {node_id}: {', '.join(cves)}")

    if report.chokepoints:
        print("")
        print(_ansi("[+] OPTIMAL CHOKEPOINT FIX (Weighted Min-Cut)", "1;32"))
        top = report.chokepoints[0]
        print(f"    - {top.remediation_action}")

    if report.attack_paths:
        print("")
        print(_ansi(f"Attack Paths ({len(report.attack_paths)}):", "1"))
        for idx, path in enumerate(report.attack_paths, start=1):
            chain = " -> ".join(path.path_nodes)
            print(f"    {idx}. [{path.hop_count} hops | risk {path.risk_score}] {chain}")

    if report.owasp_summary:
        tags = ", ".join(k.split(":")[0] for k in report.owasp_summary.keys())
        print("")
        print(f"OWASP Mapping: {tags}")
    print("")


def _should_fail(risk_level: str, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    return _RISK_ORDER.get(risk_level.lower(), 0) >= _RISK_ORDER.get(fail_on.lower(), 4)


def _merge_graphs(base: SecurityGraph, extra: SecurityGraph) -> SecurityGraph:
    nodes_by_id = {n.id: n for n in base.nodes}
    for n in extra.nodes:
        if n.id not in nodes_by_id:
            nodes_by_id[n.id] = n
    edges_by_id = {e.id: e for e in base.edges}
    for e in extra.edges:
        if e.id not in edges_by_id:
            edges_by_id[e.id] = e
    return SecurityGraph(
        name=base.name,
        description=base.description,
        nodes=list(nodes_by_id.values()),
        edges=list(edges_by_id.values()),
        max_hops=base.max_hops,
    )


def _load_graph_from_file(
    path: Path, max_hops: int, policy: AegisPolicy | None = None
) -> SecurityGraph:
    ignore = policy.ignore_paths if policy else None
    if path.suffix.lower() in {".ts", ".tsx", ".js", ".mjs", ".cjs"}:
        graph = scan_ts_code(path, ignore_paths=ignore)
        graph.max_hops = max_hops
        return graph

    if path.suffix == ".py":
        graph = scan_python_code(path, ignore_paths=ignore)
        graph.max_hops = max_hops
        return graph

    if path.is_dir():
        py_graph = scan_python_code(path, ignore_paths=ignore)
        ts_graph = scan_ts_code(path, ignore_paths=ignore)
        has_ts_tools = any(n.type.value == "Tool" for n in ts_graph.nodes)
        has_py_tools = any(n.type.value == "Tool" for n in py_graph.nodes)
        if has_ts_tools and not has_py_tools:
            graph = ts_graph
        elif has_ts_tools and has_py_tools:
            graph = _merge_graphs(py_graph, ts_graph)
            graph.name = f"Polyglot Code Audit: {path.name}"
        else:
            graph = py_graph
        graph.max_hops = max_hops
        return graph

    raw_text = path.read_text(encoding="utf-8-sig")
    data = json.loads(raw_text)

    if isinstance(data, dict) and ("mcpServers" in data or "servers" in data):
        graph = parse_mcp_config(data, graph_name=f"MCP Audit: {path.name}")
    elif isinstance(data, dict) and (
        "tools" in data or (isinstance(data.get("result"), dict) and "tools" in data["result"])
    ):
        graph = parse_mcp_tools_list(data, graph_name=f"MCP tools/list Audit: {path.name}")
    elif isinstance(data, dict) and "nodes" in data and "edges" in data:
        graph = SecurityGraph.model_validate(data)
    else:
        raise ValueError(
            "Unsupported JSON format: expected mcp.json ('mcpServers'/'servers'), MCP 'tools/list', or SecurityGraph."
        )

    graph.max_hops = max_hops
    return graph


def _run_scan(args: argparse.Namespace) -> int:
    target = Path(args.path)
    if not target.exists():
        print(f"Error: file not found: {target}", file=sys.stderr)
        return 2

    if getattr(args, "no_policy", False):
        policy, loaded_from = AegisPolicy(), None
    else:
        policy_path = Path(args.policy) if args.policy else None
        policy, loaded_from = load_policy(target, explicit_path=policy_path)

    try:
        graph = _load_graph_from_file(target, max_hops=args.max_hops, policy=policy)
    except Exception as exc:
        print(f"Error parsing {target}: {exc}", file=sys.stderr)
        return 2

    graph = apply_policy_to_graph(graph, policy)
    if loaded_from:
        print(f"Loaded policy: {loaded_from}")

    osv_cves: dict[str, list[str]] = {}
    if not args.no_osv:
        graph, osv_cves = asyncio.run(enrich_graph_with_osv(graph, enable_live_osv=True))

    if args.semantic:
        graph, flagged = screen_graph_mcp03_neural(graph)
        if flagged:
            print(_ansi(f"[!] Neural MCP03 Screening Flagged: {', '.join(flagged)} (provenance=inferred)", "1;31"))

    report = SecurityGraphEngine(graph).run_audit()
    _print_report(graph, report, osv_cves)

    if args.fix:
        patches = generate_remediation_patches(graph, report)
        if patches:
            print(_ansi(f"[+] AUTO-FIX REMEDIATION PATCHES ({len(patches)})", "1;32"))
            for patch in patches:
                print(f"\n# {patch.title} ({patch.target_file})")
                print(patch.diff.rstrip())
            print("")
        else:
            print("No remediation patches needed.\n")

    if args.export_cypher:
        out_path = Path(args.export_cypher)
        out_path.write_text(export_cypher(graph), encoding="utf-8")
        print(f"Exported Neo4j Cypher to {out_path}")

    if args.export_json:
        out_path = Path(args.export_json)
        payload = {
            "graph": graph.model_dump(mode="json"),
            "report": report.model_dump(mode="json"),
            "osv_cves": osv_cves,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(f"Exported JSON report to {out_path}")

    if args.export_sarif:
        out_path = Path(args.export_sarif)
        out_path.write_text(
            export_sarif(graph, report, artifact_uri=target.as_posix()),
            encoding="utf-8",
        )
        print(f"Exported SARIF 2.1.0 report to {out_path}")

    effective_fail_on = args.fail_on if args.fail_on is not None else (policy.fail_on or "critical")
    return 1 if _should_fail(report.risk_level, effective_fail_on) else 0


def _run_preset(args: argparse.Namespace) -> int:
    if args.name == "list" or args.name not in _CLI_PRESETS:
        print("Available presets:")
        for pid in _CLI_PRESETS:
            print(f"  - {pid}")
        return 0 if args.name == "list" else 2

    graph = _CLI_PRESETS[args.name]()
    report = SecurityGraphEngine(graph).run_audit()
    _print_report(graph, report, {})
    return 1 if _should_fail(report.risk_level, args.fail_on) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegisgraph",
        description="AegisGraph — Local Neurosymbolic Attack-Path & Blast-Radius Scanner for MCP & Agentic AI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser(
        "scan",
        help="Scan a local .cursor/mcp.json, claude_desktop_config.json, or SecurityGraph JSON",
    )
    scan_p.add_argument("path", help="Path to mcp.json or SecurityGraph JSON file")
    scan_p.add_argument(
        "--no-osv",
        action="store_true",
        help="Disable live OSV.dev CVE lookups (100%% offline scan)",
    )
    scan_p.add_argument(
        "--semantic",
        action="store_true",
        help="Enable optional Layer 1 neural MCP03 tool-poisoning screening (requires GEMINI_API_KEY)",
    )
    scan_p.add_argument(
        "--fix",
        action="store_true",
        help="Print deterministic Git Diff remediation patches for detected findings",
    )
    scan_p.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default=None,
        help="Exit with code 1 if risk level meets or exceeds threshold (default: policy or critical)",
    )
    scan_p.add_argument(
        "--policy",
        metavar="FILE",
        help="Path to .aegisgraph.yml policy file (auto-discovered in target/repo root if omitted)",
    )
    scan_p.add_argument(
        "--no-policy",
        action="store_true",
        help="Ignore any .aegisgraph.yml policy file (prevents PR policy hijacking in CI)",
    )
    scan_p.add_argument(
        "--max-hops",
        type=int,
        default=5,
        help="Maximum attack-path hop depth (default: 5)",
    )
    scan_p.add_argument(
        "--export-cypher",
        metavar="FILE",
        help="Write Neo4j Cypher MERGE statements to FILE",
    )
    scan_p.add_argument(
        "--export-json",
        metavar="FILE",
        help="Write redacted graph and full AuditReport JSON to FILE",
    )
    scan_p.add_argument(
        "--export-sarif",
        metavar="FILE",
        help="Write SARIF 2.1.0 report to FILE for GitHub Code Scanning / Security Tab",
    )
    scan_p.set_defaults(func=_run_scan)

    preset_p = sub.add_parser(
        "preset",
        help="Run a built-in demo preset (use 'list' to see available presets)",
    )
    preset_p.add_argument("name", help="Preset ID or 'list'")
    preset_p.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Exit with code 1 if risk level meets or exceeds threshold (default: none)",
    )
    preset_p.set_defaults(func=_run_preset)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
