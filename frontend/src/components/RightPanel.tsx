"use client";

import React, { useState } from "react";
import { Check, Code2, Copy, Download, FileDiff, RotateCcw, ShieldCheck, X } from "lucide-react";
import type {
  AuditReport,
  BlastRadiusResult,
  WhatIfAction,
} from "@/lib/types";

interface RightPanelProps {
  report: AuditReport | null;
  blastRadius: BlastRadiusResult | null;
  selectedPathIdx: number | null;
  hasActiveFixes: boolean;
  onSelectPathIdx: (idx: number | null) => void;
  onApplyWhatIf: (actions: WhatIfAction[]) => void;
  onResetFixes: () => void;
  onExportCypher: () => Promise<string>;
  onDownloadSarif: () => Promise<void>;
  onExportPatches: () => Promise<string>;
}

const RISK_STYLE: Record<AuditReport["risk_level"], string> = {
  Critical: "text-rose-400",
  High: "text-orange-400",
  Medium: "text-amber-300",
  Low: "text-emerald-400",
};

export function RightPanel({
  report,
  blastRadius,
  selectedPathIdx,
  hasActiveFixes,
  onSelectPathIdx,
  onApplyWhatIf,
  onResetFixes,
  onExportCypher,
  onDownloadSarif,
  onExportPatches,
}: RightPanelProps) {
  const [modalContent, setModalContent] = useState<{ title: string; body: string } | null>(null);
  const [copied, setCopied] = useState(false);

  const handleOpenCypher = async () => {
    const cypher = await onExportCypher();
    setModalContent({ title: "Neo4j Cypher Export", body: cypher });
  };

  const handleOpenPatches = async () => {
    const diff = await onExportPatches();
    setModalContent({ title: "Auto-Fix Remediation Diffs", body: diff });
  };

  const handleCopy = () => {
    if (!modalContent) return;
    navigator.clipboard.writeText(modalContent.body);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  if (!report) {
    return (
      <aside className="w-80 shrink-0 h-full border-l border-slate-800/80 bg-[#0a0f1d] p-4 text-xs text-slate-500">
        Audit results will appear here.
      </aside>
    );
  }

  const topChokepoints = report.chokepoints.slice(0, 2);

  const strategyLabel = (s: string) => {
    if (s === "weighted_min_cut") return "Edge Min-Cut";
    if (s === "node_cut") return "Node-Cut (Disable Tool)";
    return "Quick Win";
  };

  return (
    <aside className="w-80 shrink-0 h-full border-l border-slate-800/80 bg-[#0a0f1d] flex flex-col">

      <div className="px-4 py-3.5 border-b border-slate-800/80 flex items-center justify-between">
        <span className="text-xs font-semibold text-slate-200">
          Security Audit
        </span>
        <span className="text-[10px] font-mono text-slate-400">
          {report.computation_ms.toFixed(1)} ms
        </span>
      </div>

      <div className="flex-1 overflow-y-auto p-4 space-y-5">

        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3.5 space-y-3">
          <div className="flex items-baseline justify-between">
            <div className="flex items-baseline gap-1.5">
              <span
                className={`text-3xl font-bold tracking-tight ${RISK_STYLE[report.risk_level]}`}
              >
                {report.global_risk_score}
              </span>
              <span className="text-xs text-slate-500">/ 100</span>
            </div>
            <span
              className={`text-xs font-semibold ${RISK_STYLE[report.risk_level]}`}
            >
              {report.risk_level}
            </span>
          </div>

          <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800/80 text-center">
            <div>
              <div className="text-sm font-semibold text-slate-100">
                {report.total_attack_paths}
              </div>
              <div className="text-[10px] text-slate-500">Paths</div>
            </div>
            <div>
              <div className="text-sm font-semibold text-slate-100">
                {report.shortest_hop_depth !== null
                  ? `${report.shortest_hop_depth}–${report.longest_hop_depth}`
                  : "0"}
              </div>
              <div className="text-[10px] text-slate-500">Hops</div>
            </div>
            <div>
              <div className="text-sm font-semibold text-amber-300">
                {blastRadius ? `${blastRadius.coverage_pct}%` : "—"}
              </div>
              <div className="text-[10px] text-slate-500">Blast</div>
            </div>
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-medium text-slate-400">Recommended Fixes</span>
            {hasActiveFixes && (
              <button
                onClick={onResetFixes}
                className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
              >
                <RotateCcw className="w-3 h-3" /> Reset
              </button>
            )}
          </div>
          {topChokepoints.length === 0 ? (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3 text-xs text-emerald-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              No active attack paths remain.
            </div>
          ) : (
            <div className="space-y-2">
              {topChokepoints.map((cp, idx) => (
                <div
                  key={`${cp.strategy}-${idx}`}
                  className="rounded-lg border border-slate-800 bg-slate-900/40 p-3 space-y-2"
                >
                  <div className="flex items-center justify-between text-[10px]">
                    <span className="font-semibold text-emerald-300">
                      {strategyLabel(cp.strategy)}
                    </span>
                    <span className="font-mono text-emerald-400">
                      -{cp.paths_eliminated_pct}%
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
                          action: cp.strategy === "node_cut" ? "revoke" : "add_hitl",
                        }))
                      )
                    }
                    className="w-full rounded-md bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-500/40 py-1.5 text-[11px] font-medium text-emerald-200 transition"
                  >
                    {idx === 0 ? "Preview Optimal Fix" : "Preview Alternative"}
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {report.attack_paths.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px]">
              <span className="font-medium text-slate-400">Attack Paths</span>
              {selectedPathIdx !== null && (
                <button
                  onClick={() => onSelectPathIdx(null)}
                  className="text-sky-400 hover:underline"
                >
                  All
                </button>
              )}
            </div>

            <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1">
              {report.attack_paths.map((path, idx) => {
                const active = selectedPathIdx === idx;
                return (
                  <button
                    key={idx}
                    onClick={() => onSelectPathIdx(active ? null : idx)}
                    className={`w-full text-left rounded-lg border px-2.5 py-2 transition ${
                      active
                        ? "border-rose-500/60 bg-rose-950/30"
                        : "border-slate-800/80 bg-slate-900/30 hover:border-slate-700"
                    }`}
                  >
                    <div className="flex items-center justify-between text-[11px]">
                      <span className="font-medium text-rose-300">
                        {path.hop_count} hops
                      </span>
                      <span className="font-mono text-slate-400">
                        {path.risk_score}
                      </span>
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-slate-400 truncate">
                      {path.path_nodes.join(" → ")}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {Object.keys(report.owasp_summary).length > 0 && (
          <div className="space-y-2">
            <div className="text-[11px] font-medium text-slate-400">
              OWASP Mapping
            </div>
            <div className="flex flex-wrap gap-1.5">
              {Object.keys(report.owasp_summary).map((tag) => (
                <span
                  key={tag}
                  title={tag}
                  className="rounded-md border border-slate-800 bg-slate-900/60 px-2 py-0.5 text-[10px] font-mono text-slate-300"
                >
                  {tag.split(":")[0]}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      <div className="p-3 border-t border-slate-800/80 grid grid-cols-3 gap-1.5">
        <button
          onClick={handleOpenPatches}
          className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-800 bg-slate-900/60 hover:bg-slate-800 py-1.5 text-[11px] font-medium text-slate-300 transition"
        >
          <FileDiff className="w-3.5 h-3.5 text-amber-400" />
          Patch
        </button>
        <button
          onClick={handleOpenCypher}
          className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-800 bg-slate-900/60 hover:bg-slate-800 py-1.5 text-[11px] font-medium text-slate-300 transition"
        >
          <Code2 className="w-3.5 h-3.5 text-sky-400" />
          Cypher
        </button>
        <button
          onClick={() => void onDownloadSarif()}
          className="inline-flex items-center justify-center gap-1 rounded-lg border border-slate-800 bg-slate-900/60 hover:bg-slate-800 py-1.5 text-[11px] font-medium text-slate-300 transition"
        >
          <Download className="w-3.5 h-3.5 text-emerald-400" />
          SARIF
        </button>
      </div>

      {modalContent !== null && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-xl border border-slate-800 bg-slate-950 shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-slate-800">
              <span className="text-xs font-semibold text-slate-100">
                {modalContent.title}
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1 rounded bg-sky-600 hover:bg-sky-500 px-2.5 py-1 text-xs font-medium text-white"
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
                  onClick={() => setModalContent(null)}
                  className="text-slate-400 hover:text-slate-200 p-1"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <pre className="max-h-[65vh] overflow-auto p-4 font-mono text-[11px] text-emerald-300 bg-[#050811]">
              {modalContent.body}
            </pre>
          </div>
        </div>
      )}
    </aside>
  );
}
