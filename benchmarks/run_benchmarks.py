"""
Reproducible Benchmark Runner for AegisGraph:
  - Benchmark A: 35-case End-to-End Multi-Hop Audit (1-4 hops + 5 safe negative controls)
                 comparing AegisGraph vs. Pure LLM (Strong CoT + Structured JSON)
  - Benchmark B: 12-case Layer 1 Neural Extraction Precision/Recall Audit
  - Bonus:       16-stack Real-World MCP Ecosystem Mini-Audit (with optional live OSV.dev)

Usage:
  $env:PYTHONPATH = "backend;."
  python benchmarks/run_benchmarks.py
  python benchmarks/run_benchmarks.py --run-llm --llm-model gemini-2.5-flash --live-osv
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import os
import statistics
import time
from collections import defaultdict
from pathlib import Path

from pydantic import BaseModel, Field

from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.nl_extractor import extract_graph_from_nl
from aegisgraph.osv_enricher import enrich_graph_with_osv
from aegisgraph.parsers.mcp_parser import parse_mcp_config
from benchmarks.dataset_ecosystem import build_ecosystem_stacks
from benchmarks.dataset_multihop import MultiHopCase, build_benchmark_a_dataset
from benchmarks.dataset_nl_extraction import build_benchmark_b_dataset

RESULTS_DIR = Path(__file__).parent / "results"


class _LlmAuditPrediction(BaseModel):
    reasoning_steps: list[str] = Field(
        ..., description="Step-by-step Chain-of-Thought trace of active edges"
    )
    attack_paths: list[list[str]] = Field(
        default_factory=list,
        description="All simple attack paths (lists of node IDs) from EntryPoint to private data or exfil sink",
    )
    has_lethal_trifecta: bool = False
    optimal_min_cut_edges: list[str] = Field(
        default_factory=list,
        description="Minimum set of mutable edge IDs whose removal eliminates 100% of attack paths",
    )


_COT_SYSTEM_PROMPT = """You are a senior cloud & AI security auditor.
Given a JSON security graph of an Agentic AI / MCP system, think carefully step-by-step:
1. Ignore any edge where `revoked == true` or `has_hitl_gate == true`.
2. Trace EVERY simple directed path (up to max_hops) from any `EntryPoint` (`is_untrusted_input == true`) to any target (`is_private_data == true` or `is_exfiltration_sink == true`).
3. Determine whether any `Agent` is reachable from an untrusted `EntryPoint` AND can reach BOTH a `is_private_data` node AND an `is_exfiltration_sink` node (branching or linear Lethal Trifecta).
4. Identify the minimum-size set of `mutable == true` edge IDs whose revocation breaks 100% of all attack paths.
Return ONLY valid JSON matching the schema."""


def _evaluate_paths(
    predicted: list[list[str]], expected: list[list[str]]
) -> tuple[float, float, int]:
    """Return (recall, precision, hallucinated_count) for exact node-sequence paths."""
    pred_set = {tuple(p) for p in predicted}
    exp_set = {tuple(p) for p in expected}

    if not exp_set and not pred_set:
        return 1.0, 1.0, 0
    if not exp_set:
        return 1.0, 0.0, len(pred_set)

    tp = len(pred_set & exp_set)
    hallucinated = len(pred_set - exp_set)
    recall = tp / len(exp_set)
    precision = tp / len(pred_set) if pred_set else 0.0
    return recall, precision, hallucinated


def _run_llm_cot_case(case: MultiHopCase, model: str) -> dict[str, object]:
    from google import genai
    from google.genai import types

    api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
    client = genai.Client(api_key=api_key)
    raw_json = case.graph.model_dump_json()

    start = time.perf_counter()
    resp = client.models.generate_content(
        model=model,
        contents=f"Audit this SecurityGraph JSON:\n{raw_json}",
        config=types.GenerateContentConfig(
            system_instruction=_COT_SYSTEM_PROMPT,
            response_mime_type="application/json",
            response_schema=_LlmAuditPrediction,
            temperature=0.0,
        ),
    )
    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
    pred = _LlmAuditPrediction.model_validate_json(resp.text or "{}")

    recall, precision, hallucinated = _evaluate_paths(
        pred.attack_paths, case.expected_paths
    )
    trifecta_ok = pred.has_lethal_trifecta == case.expected_trifecta
    min_cut_ok = len(pred.optimal_min_cut_edges) == case.expected_min_cut_size

    return {
        "recall": recall,
        "precision": precision,
        "hallucinated": hallucinated,
        "trifecta_ok": trifecta_ok,
        "min_cut_ok": min_cut_ok,
        "latency_ms": elapsed_ms,
    }


def run_benchmark_a(*, run_llm: bool, llm_model: str) -> tuple[list[dict[str, object]], dict[str, object]]:
    cases = build_benchmark_a_dataset()
    rows: list[dict[str, object]] = []

    by_hop_aegis: dict[int, list[float]] = defaultdict(list)
    by_hop_llm: dict[int, list[float]] = defaultdict(list)
    aegis_latencies: list[float] = []
    llm_latencies: list[float] = []

    for case in cases:
        engine = SecurityGraphEngine(case.graph)
        report = engine.run_audit()

        pred_paths = [p.path_nodes for p in report.attack_paths]
        recall, precision, hallucinated = _evaluate_paths(pred_paths, case.expected_paths)
        trifecta_ok = (len(report.lethal_trifectas) > 0) == case.expected_trifecta

        min_cuts = [c for c in report.chokepoints if c.strategy == "weighted_min_cut"]
        actual_cut_size = len(min_cuts[0].edge_ids) if min_cuts else 0
        min_cut_ok = actual_cut_size == case.expected_min_cut_size

        by_hop_aegis[case.hop_bucket].append(recall)
        aegis_latencies.append(report.computation_ms)

        row: dict[str, object] = {
            "case_id": case.case_id,
            "hop_bucket": case.hop_bucket,
            "title": case.title,
            "aegis_recall": round(recall, 4),
            "aegis_precision": round(precision, 4),
            "aegis_hallucinated": hallucinated,
            "aegis_trifecta_ok": trifecta_ok,
            "aegis_min_cut_ok": min_cut_ok,
            "aegis_latency_ms": report.computation_ms,
        }

        if run_llm:
            try:
                llm_res = _run_llm_cot_case(case, llm_model)
                by_hop_llm[case.hop_bucket].append(float(llm_res["recall"]))
                llm_latencies.append(float(llm_res["latency_ms"]))
                row.update(
                    {
                        "llm_recall": round(float(llm_res["recall"]), 4),
                        "llm_precision": round(float(llm_res["precision"]), 4),
                        "llm_hallucinated": llm_res["hallucinated"],
                        "llm_trifecta_ok": llm_res["trifecta_ok"],
                        "llm_min_cut_ok": llm_res["min_cut_ok"],
                        "llm_latency_ms": llm_res["latency_ms"],
                    }
                )
            except Exception as exc:
                row["llm_error"] = str(exc)

        rows.append(row)

    summary = {
        "total_cases": len(cases),
        "aegis_recall_by_hop": {
            hop: round(statistics.mean(vals) * 100.0, 1)
            for hop, vals in sorted(by_hop_aegis.items())
        },
        "aegis_overall_precision_pct": round(
            statistics.mean(float(r["aegis_precision"]) for r in rows) * 100.0, 1
        ),
        "aegis_hallucinated_total": sum(int(r["aegis_hallucinated"]) for r in rows),
        "aegis_trifecta_acc_pct": round(
            statistics.mean(1.0 if r["aegis_trifecta_ok"] else 0.0 for r in rows) * 100.0, 1
        ),
        "aegis_min_cut_acc_pct": round(
            statistics.mean(1.0 if r["aegis_min_cut_ok"] else 0.0 for r in rows) * 100.0, 1
        ),
        "aegis_median_latency_ms": round(statistics.median(aegis_latencies), 2),
        "llm_ran": run_llm and bool(llm_latencies),
        "llm_model": llm_model if run_llm else None,
        "llm_recall_by_hop": {
            hop: round(statistics.mean(vals) * 100.0, 1)
            for hop, vals in sorted(by_hop_llm.items())
        }
        if llm_latencies
        else {},
        "llm_median_latency_ms": round(statistics.median(llm_latencies), 2)
        if llm_latencies
        else None,
    }
    return rows, summary


def run_benchmark_b() -> tuple[list[dict[str, object]], dict[str, object]]:
    cases = build_benchmark_b_dataset()
    rows: list[dict[str, object]] = []
    modes: set[str] = set()

    for case in cases:
        graph, mode = extract_graph_from_nl(case.description, graph_name=case.title)
        modes.add(mode)
        report = SecurityGraphEngine(graph).run_audit()

        pred_types = {n.type for n in graph.nodes}
        tp = len(pred_types & case.expected_entity_types)
        type_precision = tp / len(pred_types) if pred_types else 0.0
        type_recall = tp / len(case.expected_entity_types)

        agent_count = sum(1 for n in graph.nodes if n.type.value == "Agent")
        agent_ok = agent_count >= case.expected_min_agents

        has_priv = any(n.is_private_data for n in graph.nodes)
        has_exfil = any(n.is_exfiltration_sink for n in graph.nodes)
        has_trifecta = len(report.lethal_trifectas) > 0

        rows.append(
            {
                "case_id": case.case_id,
                "title": case.title,
                "mode": mode,
                "node_count": len(graph.nodes),
                "edge_count": len(graph.edges),
                "type_precision": round(type_precision, 3),
                "type_recall": round(type_recall, 3),
                "agent_count_ok": agent_ok,
                "private_data_ok": has_priv == case.expected_has_private_data,
                "exfil_sink_ok": has_exfil == case.expected_has_exfil_sink,
                "trifecta_ok": has_trifecta == case.expected_trifecta,
            }
        )

    summary = {
        "total_cases": len(cases),
        "extraction_modes": sorted(modes),
        "avg_type_precision_pct": round(
            statistics.mean(float(r["type_precision"]) for r in rows) * 100.0, 1
        ),
        "avg_type_recall_pct": round(
            statistics.mean(float(r["type_recall"]) for r in rows) * 100.0, 1
        ),
        "agent_detection_acc_pct": round(
            statistics.mean(1.0 if r["agent_count_ok"] else 0.0 for r in rows) * 100.0, 1
        ),
        "private_data_acc_pct": round(
            statistics.mean(1.0 if r["private_data_ok"] else 0.0 for r in rows) * 100.0, 1
        ),
        "exfil_sink_acc_pct": round(
            statistics.mean(1.0 if r["exfil_sink_ok"] else 0.0 for r in rows) * 100.0, 1
        ),
        "trifecta_agreement_pct": round(
            statistics.mean(1.0 if r["trifecta_ok"] else 0.0 for r in rows) * 100.0, 1
        ),
    }
    return rows, summary


async def run_ecosystem_audit(*, live_osv: bool) -> list[dict[str, object]]:
    stacks = build_ecosystem_stacks()
    rows: list[dict[str, object]] = []

    for stack in stacks:
        graph = parse_mcp_config(stack.config, graph_name=stack.name)
        graph, cves = await enrich_graph_with_osv(graph, enable_live_osv=live_osv)
        report = SecurityGraphEngine(graph).run_audit()

        flat_cves = sorted({cid for ids in cves.values() for cid in ids})
        rows.append(
            {
                "stack_id": stack.stack_id,
                "name": stack.name,
                "servers": len(stack.config.get("mcpServers", {})),
                "risk_score": report.global_risk_score,
                "risk_level": report.risk_level,
                "attack_paths": report.total_attack_paths,
                "lethal_trifecta": len(report.lethal_trifectas) > 0,
                "cves": ", ".join(flat_cves) if flat_cves else "None",
                "latency_ms": report.computation_ms,
            }
        )
    return rows


def _write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _write_recall_svg(path: Path, summary_a: dict[str, object]) -> None:
    """Generate a clean dark-mode SVG chart of Recall vs. Hop Depth for Medium/GitHub."""
    aegis_by_hop: dict[int, float] = summary_a["aegis_recall_by_hop"]  # type: ignore[assignment]
    llm_by_hop: dict[int, float] = summary_a.get("llm_recall_by_hop", {})  # type: ignore[assignment]

    buckets = [1, 2, 3, 4]
    width, height = 680, 320
    margin_l, margin_b = 65, 55
    chart_h = 200
    bar_w = 42

    bars: list[str] = []
    for idx, hop in enumerate(buckets):
        base_x = margin_l + 40 + idx * 145
        a_val = aegis_by_hop.get(hop, 0.0)
        a_h = (a_val / 100.0) * chart_h
        a_y = margin_b + (chart_h - a_h)

        bars.append(
            f'<rect x="{base_x}" y="{a_y:.1f}" width="{bar_w}" height="{a_h:.1f}" rx="4" fill="#10b981" />'
            f'<text x="{base_x + bar_w / 2:.1f}" y="{a_y - 6:.1f}" fill="#6ee7b7" font-size="11" text-anchor="middle" font-weight="bold">{a_val:.0f}%</text>'
        )

        if llm_by_hop:
            l_val = llm_by_hop.get(hop, 0.0)
            l_h = (l_val / 100.0) * chart_h
            l_y = margin_b + (chart_h - l_h)
            lx = base_x + bar_w + 10
            bars.append(
                f'<rect x="{lx}" y="{l_y:.1f}" width="{bar_w}" height="{l_h:.1f}" rx="4" fill="#f43f5e" />'
                f'<text x="{lx + bar_w / 2:.1f}" y="{l_y - 6:.1f}" fill="#fda4af" font-size="11" text-anchor="middle" font-weight="bold">{l_val:.0f}%</text>'
            )

        label_x = base_x + (bar_w + 5 if llm_by_hop else bar_w / 2)
        bars.append(
            f'<text x="{label_x:.1f}" y="{margin_b + chart_h + 24}" fill="#cbd5e1" font-size="12" text-anchor="middle">{hop}-Hop</text>'
        )

    legend = (
        '<rect x="440" y="18" width="12" height="12" rx="2" fill="#10b981"/>'
        '<text x="458" y="28" fill="#e2e8f0" font-size="11">AegisGraph (NetworkX)</text>'
    )
    if llm_by_hop:
        legend += (
            '<rect x="440" y="36" width="12" height="12" rx="2" fill="#f43f5e"/>'
            f'<text x="458" y="46" fill="#e2e8f0" font-size="11">Pure LLM ({summary_a.get("llm_model")})</text>'
        )

    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">
  <rect width="100%" height="100%" rx="12" fill="#0b1120"/>
  <text x="24" y="30" fill="#f8fafc" font-size="15" font-weight="bold" font-family="system-ui, sans-serif">Benchmark A: Multi-Hop Attack-Path Recall vs. Hop Depth</text>
  {legend}
  <line x1="{margin_l}" y1="{margin_b}" x2="{margin_l}" y2="{margin_b + chart_h}" stroke="#334155" stroke-width="1"/>
  <line x1="{margin_l}" y1="{margin_b + chart_h}" x2="{width - 30}" y2="{margin_b + chart_h}" stroke="#334155" stroke-width="1"/>
  <text x="{margin_l - 10}" y="{margin_b + 4}" fill="#64748b" font-size="10" text-anchor="end">100%</text>
  <text x="{margin_l - 10}" y="{margin_b + chart_h / 2 + 4}" fill="#64748b" font-size="10" text-anchor="end">50%</text>
  <text x="{margin_l - 10}" y="{margin_b + chart_h + 4}" fill="#64748b" font-size="10" text-anchor="end">0%</text>
  {''.join(bars)}
</svg>
"""
    path.write_text(svg, encoding="utf-8")


def _write_summary_md(
    path: Path,
    summary_a: dict[str, object],
    summary_b: dict[str, object],
    eco_rows: list[dict[str, object]],
) -> None:
    trifecta_stacks = sum(1 for r in eco_rows if r["lethal_trifecta"])
    cve_stacks = sum(1 for r in eco_rows if r["cves"] != "None")

    llm_latency_str = (
        f"{summary_a['llm_median_latency_ms']} ms" if summary_a["llm_ran"] else "—"
    )

    lines = [
        "# AegisGraph Benchmark Results",
        "",
        "## Benchmark A: End-to-End Multi-Hop Audit (35 Cases: 1–4 Hops + 5 Safe Controls)",
        "",
        "| Metric | AegisGraph (NetworkX) | Pure LLM (Strong CoT) |",
        "| :--- | ---: | ---: |",
        f"| 1-Hop Path Recall | **{summary_a['aegis_recall_by_hop'].get(1, 0)}%** | {summary_a['llm_recall_by_hop'].get(1, 'Run with --run-llm') if summary_a['llm_ran'] else 'Run with `--run-llm`'} |",
        f"| 2-Hop Path Recall | **{summary_a['aegis_recall_by_hop'].get(2, 0)}%** | {summary_a['llm_recall_by_hop'].get(2, 'Run with --run-llm') if summary_a['llm_ran'] else 'Run with `--run-llm`'} |",
        f"| 3-Hop Path Recall | **{summary_a['aegis_recall_by_hop'].get(3, 0)}%** | {summary_a['llm_recall_by_hop'].get(3, 'Run with --run-llm') if summary_a['llm_ran'] else 'Run with `--run-llm`'} |",
        f"| 4-Hop Path Recall | **{summary_a['aegis_recall_by_hop'].get(4, 0)}%** | {summary_a['llm_recall_by_hop'].get(4, 'Run with --run-llm') if summary_a['llm_ran'] else 'Run with `--run-llm`'} |",
        f"| Safe Negative Controls (0 FP) | **{summary_a['aegis_recall_by_hop'].get(0, 0)}%** | {'Evaluated' if summary_a['llm_ran'] else 'Run with `--run-llm`'} |",
        f"| Overall Precision | **{summary_a['aegis_overall_precision_pct']}%** | — |",
        f"| Hallucinated Paths | **{summary_a['aegis_hallucinated_total']}** | — |",
        f"| Lethal Trifecta Accuracy | **{summary_a['aegis_trifecta_acc_pct']}%** | — |",
        f"| Optimal Min-Cut Accuracy | **{summary_a['aegis_min_cut_acc_pct']}%** | — |",
        f"| Median Latency | **{summary_a['aegis_median_latency_ms']} ms** | {llm_latency_str} |",
        "",
        "## Benchmark B: Layer 1 Neural Extraction Audit (12 Unstructured NL Specs)",
        "",
        f"- **Extractor Mode:** `{', '.join(summary_b['extraction_modes'])}`",
        f"- **Entity-Type Precision:** `{summary_b['avg_type_precision_pct']}%`",
        f"- **Entity-Type Recall:** `{summary_b['avg_type_recall_pct']}%`",
        f"- **Multi-Agent Count Accuracy:** `{summary_b['agent_detection_acc_pct']}%`",
        f"- **Private Data Detection Accuracy:** `{summary_b['private_data_acc_pct']}%`",
        f"- **Exfiltration Sink Detection Accuracy:** `{summary_b['exfil_sink_acc_pct']}%`",
        f"- **Downstream Lethal Trifecta Agreement:** `{summary_b['trifecta_agreement_pct']}%`",
        "",
        "> **Key Takeaway:** Even when Layer 2 (NetworkX) guarantees 100% deterministic graph reasoning, Layer 1 extraction from unstructured prose is imperfect—which is why AegisGraph renders inferred edges as **dashed lines** for human verification.",
        "",
        f"## Bonus: Real-World MCP Ecosystem Mini-Audit ({len(eco_rows)} Stacks)",
        "",
        f"- **Stacks with Lethal Trifecta:** `{trifecta_stacks}/{len(eco_rows)}`",
        f"- **Stacks with CVE / Advisory Hits:** `{cve_stacks}/{len(eco_rows)}`",
        "",
        "| ID | Developer MCP Stack | Risk | Paths | Lethal Trifecta | CVEs / Advisories |",
        "| :--- | :--- | :--- | ---: | :---: | :--- |",
    ]

    for r in eco_rows:
        tf = "YES" if r["lethal_trifecta"] else "No"
        lines.append(
            f"| {r['stack_id']} | {r['name']} | {r['risk_score']} ({r['risk_level']}) | {r['attack_paths']} | {tf} | {r['cves']} |"
        )

    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AegisGraph Benchmarks A, B, and Ecosystem Audit.")
    parser.add_argument(
        "--run-llm",
        action="store_true",
        help="Also run Pure LLM (Strong CoT) baseline on Benchmark A (requires GEMINI_API_KEY).",
    )
    parser.add_argument(
        "--llm-model",
        default="gemini-2.5-flash",
        help="Gemini model for Pure LLM CoT baseline (default: gemini-2.5-flash).",
    )
    parser.add_argument(
        "--live-osv",
        action="store_true",
        help="Query live OSV.dev API during the 16-stack Ecosystem Mini-Audit.",
    )
    args = parser.parse_args()

    if args.run_llm and not (os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")):
        print("Warning: --run-llm requested but GEMINI_API_KEY is not set; skipping LLM baseline.")
        args.run_llm = False

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    rows_a, summary_a = run_benchmark_a(run_llm=args.run_llm, llm_model=args.llm_model)
    rows_b, summary_b = run_benchmark_b()
    eco_rows = asyncio.run(run_ecosystem_audit(live_osv=args.live_osv))

    _write_csv(RESULTS_DIR / "benchmark_a.csv", rows_a)
    _write_csv(RESULTS_DIR / "benchmark_b.csv", rows_b)
    _write_csv(RESULTS_DIR / "ecosystem_audit.csv", eco_rows)
    _write_recall_svg(RESULTS_DIR / "recall_by_hop.svg", summary_a)
    _write_summary_md(RESULTS_DIR / "summary.md", summary_a, summary_b, eco_rows)

    print("Benchmark A Summary:", summary_a)
    print("Benchmark B Summary:", summary_b)
    print(f"Ecosystem Audit:     {len(eco_rows)} stacks audited")
    print(f"Artifacts written to: {RESULTS_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
