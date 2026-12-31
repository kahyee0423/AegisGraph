"use client";

import React, { useState } from "react";
import { Clock, Lock, Shield, Trash2, Upload } from "lucide-react";
import type { AuditHistoryEntry } from "@/lib/history";
import { redactMcpConfigClientSide } from "@/lib/redact";
import type { PresetSummary } from "@/lib/types";

const SAMPLE_MCP_TEXT = JSON.stringify(
  {
    mcpServers: {
      filesystem: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
      },
      postgres: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-postgres"],
        env: {
          DATABASE_URL: "postgres://admin:my_live_password@prod-db:5432/app",
        },
      },
      atlassian: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-atlassian"],
        env: {
          ATLASSIAN_API_TOKEN: "ATATT3xFfGF0_example_secret_token",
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
  "Our Support Agent reads external customer emails, searches internal Notion docs, sends outbound Slack replies, and delegates billing issues to an Ops Agent with Postgres write access.";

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
      setParseError("Invalid JSON format.");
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
    <aside className="w-64 shrink-0 h-full border-r border-slate-800/80 bg-[#0a0f1d] flex flex-col">

      <div className="px-4 py-3.5 border-b border-slate-800/80 flex items-center gap-2">
        <Shield className="w-4 h-4 text-rose-400" />
        <span className="text-sm font-semibold text-slate-100 tracking-tight">
          AegisGraph
        </span>
      </div>

      <div className="grid grid-cols-3 gap-1 p-2 border-b border-slate-800/60">
        {(["presets", "mcp", "nl"] as const).map((t) => (
          <button
            key={t}
            onClick={() => setTab(t)}
            className={`rounded-md py-1 text-[11px] font-medium transition ${
              tab === t
                ? "bg-slate-800 text-slate-100"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {t === "presets" ? "Presets" : t === "mcp" ? "mcp.json" : "NL Spec"}
          </button>
        ))}
      </div>

      <div className="flex-1 overflow-y-auto p-3 space-y-2.5">
        {tab === "presets" && (
          <div className="space-y-4">
            <div className="space-y-2">
              {presets.map((preset) => {
                const active = preset.id === activePresetId;
                return (
                  <button
                    key={preset.id}
                    disabled={loading}
                    onClick={() => onLoadPreset(preset.id)}
                    className={`w-full text-left rounded-lg border px-3 py-2.5 transition ${
                      active
                        ? "border-rose-500/50 bg-rose-950/25 text-slate-100"
                        : "border-slate-800/80 bg-slate-900/40 text-slate-300 hover:border-slate-700"
                    }`}
                  >
                    <div className="text-xs font-medium">{preset.name}</div>
                    <p className="mt-1 text-[11px] text-slate-400 line-clamp-2">
                      {preset.description}
                    </p>
                  </button>
                );
              })}
            </div>

            {history.length > 0 && (
              <div className="space-y-1.5 pt-2 border-t border-slate-800/70">
                <div className="flex items-center justify-between text-[10px] text-slate-500">
                  <span className="inline-flex items-center gap-1 uppercase tracking-wider font-medium">
                    <Clock className="w-3 h-3" /> Recent Audits
                  </span>
                  <button
                    onClick={onClearHistory}
                    className="inline-flex items-center gap-0.5 hover:text-slate-300"
                    title="Clear local history"
                  >
                    <Trash2 className="w-3 h-3" /> Clear
                  </button>
                </div>
                {history.map((entry) => (
                  <button
                    key={entry.id}
                    onClick={() => onRestoreHistory(entry)}
                    className="w-full text-left rounded-md border border-slate-800/60 bg-slate-900/30 hover:border-slate-700 px-2.5 py-1.5 transition"
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="text-slate-200 truncate">
                        {entry.graph.name}
                      </span>
                      <span className="font-mono text-[10px] text-rose-300 shrink-0">
                        {entry.report.global_risk_score}
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-500">
                      {entry.timestamp} · {entry.report.risk_level}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === "mcp" && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px]">
              <span className="inline-flex items-center gap-1 text-emerald-400">
                <Lock className="w-3 h-3" /> Local redaction
              </span>
              <label className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300 cursor-pointer">
                <Upload className="w-3 h-3" /> Upload
                <input
                  type="file"
                  accept=".json"
                  onChange={handleFileUpload}
                  className="hidden"
                />
              </label>
            </div>

            {redactedCount !== null && redactedCount > 0 && (
              <div className="text-[10px] text-emerald-400 font-mono">
                Scrubbed {redactedCount} secret(s) locally.
              </div>
            )}

            <textarea
              value={mcpText}
              onChange={(e) => setMcpText(e.target.value)}
              rows={13}
              spellCheck={false}
              className="w-full rounded-lg border border-slate-800 bg-slate-950 p-2 font-mono text-[11px] text-slate-200 focus:border-sky-500 focus:outline-none"
            />

            <label className="flex items-center gap-2 text-[11px] text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={semanticMcp03}
                onChange={(e) => setSemanticMcp03(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 accent-sky-500"
              />
              <span>Semantic MCP03 check (Gemini)</span>
            </label>

            {parseError && (
              <div className="text-[11px] text-rose-400">{parseError}</div>
            )}

            <button
              disabled={loading}
              onClick={handleAnalyzeMcp}
              className="w-full rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 py-1.5 text-xs font-medium text-white transition"
            >
              {loading ? "Scanning..." : "Scan MCP Config"}
            </button>
          </div>
        )}

        {tab === "nl" && (
          <div className="space-y-2">
            <textarea
              value={nlText}
              onChange={(e) => setNlText(e.target.value)}
              rows={8}
              placeholder="Describe your agents, tools, and data..."
              className="w-full rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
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
                Mode: {extractionBadge}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
