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
    setModalContent({ title: "Neo4j Cypher", body: cypher });
  };

  const handleOpenPatches = async () => {
    const diff = await onExportPatches();
    setModalContent({ title: "Remediation Diffs", body: diff });
  };

  const handleCopy = () => {
    if (!modalContent) return;
    navigator.clipboard.writeText(modalContent.body);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  if (!report) {
    return (
      <aside className="w-72 shrink-0 h-full border-l border-white/[0.06] bg-[#090d16] p-4 text-xs text-slate-500">
        Audit results will appear here.
      </aside>
    );
  }

  const topFix = report.chokepoints[0] ?? null;

  return (
    <aside className="w-72 shrink-0 h-full border-l border-white/[0.06] bg-[#090d16] flex flex-col">
      {/* Risk Summary */}
      <div className="px-4 py-4 border-b border-white/[0.06]">
        <div className="flex items-baseline justify-between">
          <div className="flex items-baseline gap-1.5">
            <span className={`text-3xl font-bold tracking-tight ${RISK_STYLE[report.risk_level]}`}>
              {report.global_risk_score}
            </span>
            <span className="text-xs text-slate-500">/ 100</span>
          </div>
          <span className={`text-xs font-semibold ${RISK_STYLE[report.risk_level]}`}>
            {report.risk_level}
          </span>
        </div>

        <div className="mt-2 flex items-center gap-2 text-[11px] text-slate-400">
          <span>{report.total_attack_paths} paths</span>
          <span>·</span>
          <span>
            {report.shortest_hop_depth !== null
              ? `${report.shortest_hop_depth}–${report.longest_hop_depth} hops`
              : "0 hops"}
          </span>
          <span>·</span>
          <span className="font-mono">{report.computation_ms.toFixed(1)} ms</span>
          {blastRadius && (
            <>
              <span>·</span>
              <span className="text-amber-300">{blastRadius.coverage_pct}%</span>
            </>
          )}
        </div>
      </div>

      {/* Main Content */}
      <div className="flex-1 overflow-y-auto p-4 space-y-5">
        {/* Optimal Fix */}
        <div className="space-y-2">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Optimal Fix</span>
            {hasActiveFixes && (
              <button
                onClick={onResetFixes}
                className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
              >
                <RotateCcw className="w-3 h-3" /> Reset
              </button>
            )}
          </div>

          {!topFix ? (
            <div className="flex items-center gap-2 text-xs text-emerald-400 py-1">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              All attack paths eliminated.
            </div>
          ) : (
            <div className="space-y-2.5">
              <p className="text-[11px] text-slate-300 leading-relaxed">
                {topFix.remediation_action}
              </p>
              <button
                onClick={() =>
                  onApplyWhatIf(
                    topFix.edge_ids.map((eid) => ({
                      edge_id: eid,
                      action: topFix.strategy === "node_cut" ? "revoke" : "add_hitl",
                    }))
                  )
                }
                className="w-full rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/30 py-1.5 text-[11px] font-medium text-emerald-200 transition"
              >
                Preview Fix (-{topFix.paths_eliminated_pct}%)
              </button>
            </div>
          )}
        </div>

        {/* Attack Paths */}
        {report.attack_paths.length > 0 && (
          <div className="space-y-2 pt-3 border-t border-white/[0.06]">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>Attack Paths ({report.attack_paths.length})</span>
              {selectedPathIdx !== null && (
                <button
                  onClick={() => onSelectPathIdx(null)}
                  className="text-sky-400 hover:underline"
                >
                  All
                </button>
              )}
            </div>

            <div className="space-y-1 max-h-60 overflow-y-auto pr-1">
              {report.attack_paths.map((path, idx) => {
                const active = selectedPathIdx === idx;
                return (
                  <button
                    key={idx}
                    onClick={() => onSelectPathIdx(active ? null : idx)}
                    className={`w-full text-left rounded-md px-2.5 py-1.5 transition ${
                      active
                        ? "bg-rose-500/15 text-rose-100"
                        : "hover:bg-white/[0.04] text-slate-300"
                    }`}
                  >
                    <div className="flex items-center justify-between text-[10px]">
                      <span className="text-rose-300">{path.hop_count} hops</span>
                      <span className="font-mono text-slate-500">{path.risk_score}</span>
                    </div>
                    <div className="font-mono text-[10px] text-slate-400 truncate">
                      {path.path_nodes.join(" → ")}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* OWASP Tags */}
        {Object.keys(report.owasp_summary).length > 0 && (
          <div className="space-y-2 pt-3 border-t border-white/[0.06]">
            <div className="text-[11px] text-slate-400">OWASP</div>
            <div className="flex flex-wrap gap-1">
              {Object.keys(report.owasp_summary).map((tag) => (
                <span
                  key={tag}
                  title={tag}
                  className="rounded bg-white/[0.05] px-1.5 py-0.5 text-[10px] font-mono text-slate-300"
                >
                  {tag.split(":")[0]}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Footer Actions */}
      <div className="p-2.5 border-t border-white/[0.06] grid grid-cols-3 gap-1">
        <button
          onClick={handleOpenPatches}
          className="inline-flex items-center justify-center gap-1 rounded-md hover:bg-white/[0.06] py-1.5 text-[11px] text-slate-300 transition"
        >
          <FileDiff className="w-3.5 h-3.5 text-amber-400" />
          Patch
        </button>
        <button
          onClick={handleOpenCypher}
          className="inline-flex items-center justify-center gap-1 rounded-md hover:bg-white/[0.06] py-1.5 text-[11px] text-slate-300 transition"
        >
          <Code2 className="w-3.5 h-3.5 text-sky-400" />
          Cypher
        </button>
        <button
          onClick={() => void onDownloadSarif()}
          className="inline-flex items-center justify-center gap-1 rounded-md hover:bg-white/[0.06] py-1.5 text-[11px] text-slate-300 transition"
        >
          <Download className="w-3.5 h-3.5 text-emerald-400" />
          SARIF
        </button>
      </div>

      {/* Export Modal */}
      {modalContent !== null && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-xl border border-white/10 bg-[#0b1120] shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-4 py-3 border-b border-white/[0.06]">
              <span className="text-xs font-semibold text-slate-100">
                {modalContent.title}
              </span>
              <div className="flex items-center gap-2">
                <button
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1 rounded-md bg-sky-600 hover:bg-sky-500 px-2.5 py-1 text-xs font-medium text-white"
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
