"use client";

import React, { useState } from "react";
import { Shield, Upload } from "lucide-react";
import type { AuditHistoryEntry } from "@/lib/history";
import { redactMcpConfigClientSide } from "@/lib/redact";
import type { PresetSummary } from "@/lib/types";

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

interface LeftPanelProps {
  presets: PresetSummary[];
  history: AuditHistoryEntry[];
  activePresetId: string | null;
  loading: boolean;
  extractionBadge: string | null;
  onLoadPreset: (presetId: string) => void;
  onRestoreHistory: (entry: AuditHistoryEntry) => void;
  onClearHistory: () => void;
  onSubmitMcp: (
    redactedConfig: Record<string, unknown>,
    redactedCount: number,
    semanticMcp03: boolean
  ) => void;
  onSubmitNl: (description: string) => void;
}

export function LeftPanel({
  presets,
  history,
  activePresetId,
  loading,
  extractionBadge,
  onLoadPreset,
  onRestoreHistory,
  onClearHistory,
  onSubmitMcp,
  onSubmitNl,
}: LeftPanelProps) {
  const [tab, setTab] = useState<"presets" | "mcp" | "nl">("presets");
  const [mcpText, setMcpText] = useState(SAMPLE_MCP_TEXT);
  const [nlText, setNlText] = useState(SAMPLE_NL_TEXT);
  const [semanticMcp03, setSemanticMcp03] = useState(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [redactedCount, setRedactedCount] = useState<number | null>(null);

  const handleAnalyzeMcp = () => {
    setParseError(null);
    try {
      const parsed = JSON.parse(mcpText) as Record<string, unknown>;
      const res = redactMcpConfigClientSide(parsed);
      setRedactedCount(res.redactedCount);
      setMcpText(JSON.stringify(res.redactedConfig, null, 2));
      onSubmitMcp(res.redactedConfig, res.redactedCount, semanticMcp03);
    } catch {
      setParseError("Invalid JSON.");
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setMcpText(reader.result);
        setTab("mcp");
      }
    };
    reader.readAsText(file);
  };

  return (
    <aside className="w-60 shrink-0 h-full border-r border-white/[0.06] bg-[#090d16] flex flex-col">
      <div className="px-4 py-3.5 border-b border-white/[0.06] flex items-center gap-2">
        <Shield className="w-4 h-4 text-rose-400" />
        <span className="text-sm font-semibold text-slate-100 tracking-tight">
          AegisGraph
        </span>
      </div>

      <div className="grid grid-cols-3 gap-1 p-2 border-b border-white/[0.06]">
        {(["presets", "mcp", "nl"] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`rounded-md py-1 text-[11px] font-medium transition ${
              tab === t
                ? "bg-white/10 text-slate-100"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {t === "presets" ? "Presets" : t === "mcp" ? "MCP" : "NL"}
          </button>
        ))}
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-4">
        {tab === "presets" && (
          <>
            <div className="space-y-1">
              {presets.map((preset) => {
                const active = preset.id === activePresetId;
                return (
                  <button
                    key={preset.id}
                    disabled={loading}
                    onClick={() => onLoadPreset(preset.id)}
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
                    onClick={() => onRestoreHistory(entry)}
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

        {tab === "mcp" && (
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
              onClick={handleAnalyzeMcp}
              className="w-full rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 py-1.5 text-xs font-medium text-white transition"
            >
              {loading ? "Scanning..." : "Scan MCP"}
            </button>
          </div>
        )}

        {tab === "nl" && (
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
              onClick={() => onSubmitNl(nlText)}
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
    </aside>
  );
}
