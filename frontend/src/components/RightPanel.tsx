"use client";

import React, { useState } from "react";
import {
  Activity,
  Check,
  Code2,
  Copy,
  Flame,
  GitFork,
  Scissors,
  ShieldCheck,
  X,
} from "lucide-react";
import type {
  AuditReport,
  BlastRadiusResult,
  WhatIfAction,
} from "@/lib/types";

interface RightPanelProps {
  report: AuditReport | null;
  blastRadius: BlastRadiusResult | null;
  selectedPathIdx: number | null;
  onSelectPathIdx: (idx: number | null) => void;
  onApplyWhatIf: (actions: WhatIfAction[]) => void;
  onExportCypher: () => Promise<string>;
}

const RISK_COLORS: Record<AuditReport["risk_level"], string> = {
  Critical: "text-rose-400 border-rose-500/50 bg-rose-950/40",
  High: "text-orange-400 border-orange-500/50 bg-orange-950/40",
  Medium: "text-amber-300 border-amber-500/50 bg-amber-950/40",
  Low: "text-emerald-400 border-emerald-500/50 bg-emerald-950/40",
};

export function RightPanel({
  report,
  blastRadius,
  selectedPathIdx,
  onSelectPathIdx,
  onApplyWhatIf,
  onExportCypher,
}: RightPanelProps) {
  const [cypherModal, setCypherModal] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const handleOpenCypher = async () => {
    const cypher = await onExportCypher();
    setCypherModal(cypher);
  };

  const handleCopy = () => {
    if (!cypherModal) return;
    navigator.clipboard.writeText(cypherModal);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  if (!report) {
    return (
      <aside className="w-96 shrink-0 h-full border-l border-slate-800/90 bg-[#0b1120] p-4 text-xs text-slate-500">
        Audit metrics will appear here once a graph is loaded.
      </aside>
    );
  }

  return (
    <aside className="w-96 shrink-0 h-full border-l border-slate-800/90 bg-[#0b1120] flex flex-col overflow-hidden">
      {/* Header */}
      <div className="px-4 py-3 border-b border-slate-800/90 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Activity className="w-4 h-4 text-sky-400" />
          <span className="text-xs font-bold uppercase tracking-wider text-slate-200">
            Deterministic Audit
          </span>
        </div>
        <span className="rounded bg-slate-800/90 px-2 py-0.5 text-[10px] font-mono text-emerald-300">
          {report.computation_ms.toFixed(2)} ms
        </span>
      </div>

      {/* Scrollable Dashboard */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Global Risk Score Card */}
        <div
          className={`rounded-xl border p-3.5 ${RISK_COLORS[report.risk_level]}`}
        >
          <div className="flex items-baseline justify-between">
            <span className="text-[11px] font-semibold uppercase tracking-wider opacity-80">
              Global Risk Score
            </span>
            <span className="text-xs font-bold uppercase">
              {report.risk_level}
            </span>
          </div>
          <div className="mt-1 flex items-baseline gap-1.5">
            <span className="text-3xl font-extrabold tracking-tight">
              {report.global_risk_score}
            </span>
            <span className="text-xs opacity-70">/ 100</span>
          </div>
          <div className="mt-2 h-1.5 w-full rounded-full bg-slate-950/60 overflow-hidden">
            <div
              className="h-full rounded-full bg-current transition-all duration-300"
              style={{ width: `${report.global_risk_score}%` }}
            />
          </div>
        </div>

        {/* Core Metrics Grid */}
        <div className="grid grid-cols-3 gap-2">
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
            <div className="text-[10px] text-slate-400">Attack Paths</div>
            <div className="text-lg font-bold text-slate-100 mt-0.5">
              {report.total_attack_paths}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
            <div className="text-[10px] text-slate-400">Hop Depth</div>
            <div className="text-lg font-bold text-slate-100 mt-0.5">
              {report.shortest_hop_depth !== null
                ? `${report.shortest_hop_depth}–${report.longest_hop_depth}`
                : "0"}
            </div>
          </div>
          <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-2.5">
            <div className="text-[10px] text-slate-400">Blast Cover</div>
            <div className="text-lg font-bold text-amber-300 mt-0.5">
              {blastRadius ? `${blastRadius.coverage_pct}%` : "—"}
            </div>
          </div>
        </div>

        {/* Optimal Chokepoint Recommendations */}
        <div className="space-y-2">
          <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-300">
            <Scissors className="w-3.5 h-3.5 text-emerald-400" />
            Optimal Chokepoints (Min-Cut)
          </div>

          {report.chokepoints.length === 0 ? (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3 text-xs text-emerald-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              No active attack paths remain. Architecture is hardened!
            </div>
          ) : (
            report.chokepoints.slice(0, 3).map((cp, idx) => (
              <div
                key={`${cp.strategy}-${idx}`}
                className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="rounded bg-emerald-500/15 border border-emerald-500/30 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                    {cp.strategy === "weighted_min_cut"
                      ? "OPTIMAL MIN-CUT"
                      : "SINGLE-EDGE QUICK WIN"}
                  </span>
                  <span className="text-[11px] font-bold text-emerald-400">
                    -{cp.paths_eliminated_pct}% paths
                  </span>
                </div>
                <p className="text-[11px] text-slate-300 leading-relaxed">
                  {cp.remediation_action}
                </p>
                <button
                  onClick={() =>
                    onApplyWhatIf(
                      cp.edge_ids.map((eid) => ({
                        edge_id: eid,
                        action: "add_hitl",
                      }))
                    )
                  }
                  className="w-full rounded-md bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-500/40 py-1.5 text-[11px] font-semibold text-emerald-200 transition"
                >
                  Apply HITL Gate to {cp.edge_ids.length} Edge(s)
                </button>
              </div>
            ))
          )}
        </div>

        {/* Multi-Hop Attack Paths List */}
        {report.attack_paths.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-300">
                <Flame className="w-3.5 h-3.5 text-rose-400" />
                Attack Paths ({report.attack_paths.length})
              </span>
              {selectedPathIdx !== null && (
                <button
                  onClick={() => onSelectPathIdx(null)}
                  className="text-[10px] text-sky-400 hover:underline"
                >
                  Show All
                </button>
              )}
            </div>

            <div className="space-y-1.5 max-h-52 overflow-y-auto pr-1">
              {report.attack_paths.slice(0, 8).map((path, idx) => {
                const isSelected = selectedPathIdx === idx;
                return (
                  <button
                    key={idx}
                    onClick={() =>
                      onSelectPathIdx(isSelected ? null : idx)
                    }
                    className={`w-full text-left rounded-lg border p-2.5 transition ${
                      isSelected
                        ? "border-rose-500 bg-rose-950/40"
                        : "border-slate-800 bg-slate-900/50 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="font-semibold text-rose-300">
                        {path.hop_count}-Hop Chain
                      </span>
                      <span className="font-mono text-slate-300">
                        Risk {path.risk_score}
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-slate-400 break-words">
                      {path.path_nodes.join(" → ")}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* OWASP Taxonomy Mapping */}
        {Object.keys(report.owasp_summary).length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-300">
              <GitFork className="w-3.5 h-3.5 text-purple-400" />
              OWASP Agentic &amp; MCP Mapping
            </div>
            <div className="space-y-1">
              {Object.entries(report.owasp_summary).map(([tag, count]) => (
                <div
                  key={tag}
                  className="flex items-center justify-between gap-2 rounded-md border border-slate-800/80 bg-slate-900/40 px-2.5 py-1.5 text-[11px]"
                >
                  <span className="text-slate-300 truncate">{tag}</span>
                  <span className="rounded bg-purple-500/20 px-1.5 py-0.5 font-mono text-[10px] text-purple-300 shrink-0">
                    {count}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Footer: Export Neo4j Cypher */}
      <div className="p-3 border-t border-slate-800/90 bg-slate-950/60">
        <button
          onClick={handleOpenCypher}
          className="w-full inline-flex items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 py-2 text-xs font-semibold text-slate-200 transition"
        >
          <Code2 className="w-4 h-4 text-sky-400" />
          Export Neo4j Cypher
        </button>
      </div>

      {/* Cypher Modal */}
      {cypherModal !== null && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-xl border border-slate-700 bg-slate-950 shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
              <span className="text-xs font-bold text-slate-100">
                Neo4j Cypher Export
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1 rounded bg-sky-600 hover:bg-sky-500 px-2.5 py-1 text-xs font-semibold text-white"
                >
                  {copied ? (
                    <>
                      <Check className="w-3.5 h-3.5" /> Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" /> Copy
                    </>
                  )}
                </button>
                <button
                  onClick={() => setCypherModal(null)}
                  className="text-slate-400 hover:text-slate-200 p-1"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <pre className="max-h-[65vh] overflow-auto p-4 font-mono text-[11px] text-emerald-300 bg-[#050811]">
              {cypherModal}
            </pre>
          </div>
        </div>
      )}
    </aside>
  );
}
