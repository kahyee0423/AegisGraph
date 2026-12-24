"use client";

import React, { useState } from "react";
import { Lock, Shield, Upload } from "lucide-react";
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
  activePresetId: string | null;
  loading: boolean;
  extractionBadge: string | null;
  onLoadPreset: (presetId: string) => void;
  onSubmitMcp: (redactedConfig: Record<string, unknown>, redactedCount: number) => void;
  onSubmitNl: (description: string) => void;
}

export function LeftPanel({
  presets,
  activePresetId,
  loading,
  extractionBadge,
  onLoadPreset,
  onSubmitMcp,
  onSubmitNl,
}: LeftPanelProps) {
  const [tab, setTab] = useState<"presets" | "mcp" | "nl">("presets");
  const [mcpText, setMcpText] = useState(SAMPLE_MCP_TEXT);
  const [nlText, setNlText] = useState(SAMPLE_NL_TEXT);
  const [parseError, setParseError] = useState<string | null>(null);
  const [redactedCount, setRedactedCount] = useState<number | null>(null);

  const handleAnalyzeMcp = () => {
    setParseError(null);
    try {
      const parsed = JSON.parse(mcpText) as Record<string, unknown>;
      const res = redactMcpConfigClientSide(parsed);
      setRedactedCount(res.redactedCount);
      setMcpText(JSON.stringify(res.redactedConfig, null, 2));
      onSubmitMcp(res.redactedConfig, res.redactedCount);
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
      {/* Brand */}
      <div className="px-4 py-3.5 border-b border-slate-800/80 flex items-center gap-2">
        <Shield className="w-4 h-4 text-rose-400" />
        <span className="text-sm font-semibold text-slate-100 tracking-tight">
          AegisGraph
        </span>
      </div>

      {/* Tabs */}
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

      {/* Body */}
      <div className="flex-1 overflow-y-auto p-3 space-y-2.5">
        {tab === "presets" && (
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
