"use client";

import React, { useState } from "react";
import {
  Check,
  Code2,
  Copy,
  Download,
  FileDiff,
  RotateCcw,
  Shield,
  ShieldCheck,
  Upload,
  X,
} from "lucide-react";
import type { AuditHistoryEntry } from "@/lib/history";
import { redactMcpConfigClientSide } from "@/lib/redact";
import type {
  AuditReport,
  BlastRadiusResult,
  PresetSummary,
  WhatIfAction,
} from "@/lib/types";

const SAMPLE_MCP_TEXT = JSON.stringify(
  {
    mcpServers: {
      filesystem: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem", "C:/Users"],
      },
      postgres: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-postgres"],
        env: {
          DATABASE_URL: "postgres://admin:my_live_password@prod-db:5432/app",
        },
      },
      fetch: {
        command: "uvx",
        args: ["mcp-server-fetch"],
      },
    },
  },
  null,
  2
);

const SAMPLE_NL_TEXT =
  "Support Agent reads external customer emails, searches Notion docs, replies via Slack, and delegates billing to Ops Agent with Postgres write access.";

const RISK_STYLE: Record<AuditReport["risk_level"], string> = {
  Critical: "text-rose-400",
  High: "text-orange-400",
  Medium: "text-amber-300",
  Low: "text-emerald-400",
};

interface SidebarProps {
  presets: PresetSummary[];
  history: AuditHistoryEntry[];
  activePresetId: string | null;
  loading: boolean;
  extractionBadge: string | null;
  report: AuditReport | null;
  blastRadius: BlastRadiusResult | null;
  selectedPathIdx: number | null;
  hasActiveFixes: boolean;
  onLoadPreset: (presetId: string) => Promise<void>;
  onRestoreHistory: (entry: AuditHistoryEntry) => void;
  onClearHistory: () => void;
  onSubmitMcp: (
    redactedConfig: Record<string, unknown>,
    redactedCount: number,
    semanticMcp03: boolean
  ) => Promise<void>;
  onSubmitNl: (description: string) => Promise<void>;
  onSelectPathIdx: (idx: number | null) => void;
  onApplyWhatIf: (actions: WhatIfAction[]) => void;
  onResetFixes: () => void;
  onExportCypher: () => Promise<string>;
  onDownloadSarif: () => Promise<void>;
  onExportPatches: () => Promise<string>;
}

export function Sidebar({
  presets,
  history,
  activePresetId,
  loading,
  extractionBadge,
  report,
  blastRadius,
  selectedPathIdx,
  hasActiveFixes,
  onLoadPreset,
  onRestoreHistory,
  onClearHistory,
  onSubmitMcp,
  onSubmitNl,
  onSelectPathIdx,
  onApplyWhatIf,
  onResetFixes,
  onExportCypher,
  onDownloadSarif,
  onExportPatches,
}: SidebarProps) {
  const [panelTab, setPanelTab] = useState<"audit" | "input">("audit");
  const [inputMode, setInputMode] = useState<"presets" | "mcp" | "nl">("presets");
  const [mcpText, setMcpText] = useState(SAMPLE_MCP_TEXT);
  const [nlText, setNlText] = useState(SAMPLE_NL_TEXT);
  const [semanticMcp03, setSemanticMcp03] = useState(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [redactedCount, setRedactedCount] = useState<number | null>(null);
  const [modalContent, setModalContent] = useState<{ title: string; body: string } | null>(null);
  const [copied, setCopied] = useState(false);

  const topFix = report?.chokepoints[0] ?? null;

  const handleAnalyzeMcp = async () => {
    setParseError(null);
    try {
      const parsed = JSON.parse(mcpText) as Record<string, unknown>;
      const res = redactMcpConfigClientSide(parsed);
      setRedactedCount(res.redactedCount);
      setMcpText(JSON.stringify(res.redactedConfig, null, 2));
      await onSubmitMcp(res.redactedConfig, res.redactedCount, semanticMcp03);
      setPanelTab("audit");
    } catch {
      setParseError("Invalid JSON.");
    }
  };

  const handleAnalyzeNl = async () => {
    await onSubmitNl(nlText);
    setPanelTab("audit");
  };

  const handlePresetClick = async (id: string) => {
    await onLoadPreset(id);
    setPanelTab("audit");
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setMcpText(reader.result);
        setInputMode("mcp");
      }
    };
    reader.readAsText(file);
  };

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

  return (
    <aside className="w-96 shrink-0 h-full border-r border-white/[0.06] bg-[#090d16] flex flex-col">
      {/* Brand + Live Score Header */}
      <div className="px-4 py-3.5 border-b border-white/[0.06] flex items-center justify-between">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-rose-400" />
          <span className="text-sm font-semibold text-slate-100 tracking-tight">
            MCP Attack Graph
          </span>
        </div>
        {report && (
          <span className={`text-xs font-mono font-semibold ${RISK_STYLE[report.risk_level]}`}>
            {report.global_risk_score} · {report.risk_level}
          </span>
        )}
      </div>

      {/* Primary 2-Tab Switch */}
      <div className="grid grid-cols-2 gap-1 p-2 border-b border-white/[0.06]">
        <button
          onClick={() => setPanelTab("audit")}
          className={`rounded-md py-1.5 text-xs font-medium transition ${
            panelTab === "audit"
              ? "bg-white/10 text-slate-100"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          Audit
        </button>
        <button
          onClick={() => setPanelTab("input")}
          className={`rounded-md py-1.5 text-xs font-medium transition ${
            panelTab === "input"
              ? "bg-white/10 text-slate-100"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          Sources
        </button>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-5">
        {panelTab === "audit" && (
          <>
            {!report ? (
              <div className="text-xs text-slate-500">Loading audit...</div>
            ) : (
              <>
                {/* Compact Risk Header */}
                <div>
                  <div className="text-xs text-slate-400 truncate mb-1">
                    {report.graph_name}
                  </div>
                  <div className="flex items-baseline gap-2">
                    <span className={`text-3xl font-bold tracking-tight ${RISK_STYLE[report.risk_level]}`}>
                      {report.global_risk_score}
                    </span>
                    <span className="text-xs text-slate-500">/ 100</span>
                  </div>
                  <div className="mt-1.5 flex items-center gap-2 text-[11px] text-slate-400">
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

                {/* Optimal Fix */}
                <div className="space-y-2 pt-4 border-t border-white/[0.06]">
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
                  <div className="space-y-2 pt-4 border-t border-white/[0.06]">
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

                    <div className="space-y-1 max-h-56 overflow-y-auto pr-1">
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
                  <div className="space-y-2 pt-4 border-t border-white/[0.06]">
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
              </>
            )}
          </>
        )}

        {panelTab === "input" && (
          <div className="space-y-4">
            {/* Source Sub-Selector */}
            <div className="grid grid-cols-3 gap-1 rounded-lg bg-white/[0.03] p-1">
              {(["presets", "mcp", "nl"] as const).map((m) => (
                <button
                  key={m}
                  onClick={() => setInputMode(m)}
                  className={`rounded-md py-1 text-[11px] font-medium transition ${
                    inputMode === m
                      ? "bg-white/10 text-slate-100"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {m === "presets" ? "Presets" : m === "mcp" ? "MCP" : "NL"}
                </button>
              ))}
            </div>

            {inputMode === "presets" && (
              <>
                <div className="space-y-1">
                  {presets.map((preset) => {
                    const active = preset.id === activePresetId;
                    return (
                      <button
                        key={preset.id}
                        disabled={loading}
                        onClick={() => void handlePresetClick(preset.id)}
                        className={`w-full text-left rounded-md px-2.5 py-2 text-xs transition ${
                          active
                            ? "bg-rose-500/15 text-rose-100 font-medium"
                            : "text-slate-300 hover:bg-white/[0.04]"
                        }`}
                      >
                        {preset.name}
                      </button>
                    );
                  })}
                </div>

                {history.length > 0 && (
                  <div className="space-y-1 pt-3 border-t border-white/[0.06]">
                    <div className="flex items-center justify-between px-1 text-[10px] text-slate-500">
                      <span>Recent</span>
                      <button onClick={onClearHistory} className="hover:text-slate-300">
                        Clear
                      </button>
                    </div>
                    {history.map((entry) => (
                      <button
                        key={entry.id}
                        onClick={() => {
                          onRestoreHistory(entry);
                          setPanelTab("audit");
                        }}
                        className="w-full flex items-center justify-between gap-2 rounded-md px-2 py-1.5 text-[11px] text-slate-300 hover:bg-white/[0.04] transition"
                      >
                        <span className="truncate">{entry.graph.name}</span>
                        <span className="font-mono text-[10px] text-slate-400 shrink-0">
                          {entry.report.global_risk_score}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </>
            )}

            {inputMode === "mcp" && (
              <div className="space-y-2.5">
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span>Secrets scrubbed locally</span>
                  <label className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300 cursor-pointer">
                    <Upload className="w-3 h-3" /> File
                    <input
                      type="file"
                      accept=".json"
                      onChange={handleFileUpload}
                      className="hidden"
                    />
                  </label>
                </div>

                <textarea
                  value={mcpText}
                  onChange={(e) => setMcpText(e.target.value)}
                  rows={13}
                  spellCheck={false}
                  className="w-full rounded-lg border border-white/10 bg-[#050811] p-2 font-mono text-[11px] text-slate-200 focus:border-sky-500 focus:outline-none"
                />

                <label className="flex items-center gap-2 text-[11px] text-slate-400 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={semanticMcp03}
                    onChange={(e) => setSemanticMcp03(e.target.checked)}
                    className="accent-sky-500"
                  />
                  <span>Semantic MCP03</span>
                </label>

                {redactedCount !== null && redactedCount > 0 && (
                  <div className="text-[10px] text-emerald-400 font-mono">
                    Redacted {redactedCount} secret(s)
                  </div>
                )}

                {parseError && (
                  <div className="text-[11px] text-rose-400">{parseError}</div>
                )}

                <button
                  disabled={loading}
                  onClick={() => void handleAnalyzeMcp()}
                  className="w-full rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 py-1.5 text-xs font-medium text-white transition"
                >
                  {loading ? "Scanning..." : "Scan MCP"}
                </button>
              </div>
            )}

            {inputMode === "nl" && (
              <div className="space-y-2.5">
                <textarea
                  value={nlText}
                  onChange={(e) => setNlText(e.target.value)}
                  rows={8}
                  placeholder="Describe your agents, tools, and data..."
                  className="w-full rounded-lg border border-white/10 bg-[#050811] p-2.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
                />

                <button
                  disabled={loading || nlText.trim().length < 5}
                  onClick={() => void handleAnalyzeNl()}
                  className="w-full rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 py-1.5 text-xs font-medium text-white transition"
                >
                  {loading ? "Extracting..." : "Extract & Audit"}
                </button>

                {extractionBadge && (
                  <div className="text-[10px] text-slate-500 font-mono">
                    {extractionBadge}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Footer Exports */}
      {report && (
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
      )}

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
