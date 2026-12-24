"use client";

import React, { useState } from "react";
import {
  FileJson,
  Lock,
  Play,
  Shield,
  Sparkles,
  Upload,
} from "lucide-react";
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
  const [lastRedactedCount, setLastRedactedCount] = useState<number | null>(null);

  const handleAnalyzeMcp = () => {
    setParseError(null);
    try {
      const parsed = JSON.parse(mcpText) as Record<string, unknown>;
      const { redactedConfig, redactedCount } = redactMcpConfigClientSide(parsed);
      setLastRedactedCount(redactedCount);
      setMcpText(JSON.stringify(redactedConfig, null, 2));
      onSubmitMcp(redactedConfig, redactedCount);
    } catch {
      setParseError("Invalid JSON. Paste a valid mcp.json or claude_desktop_config.json.");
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
    <aside className="w-80 shrink-0 h-full border-r border-slate-800/90 bg-[#0b1120] flex flex-col overflow-hidden">
      {/* Header */}
      <div className="px-4 py-3.5 border-b border-slate-800/90">
        <div className="flex items-center gap-2">
          <div className="w-7 h-7 rounded-lg bg-rose-500/15 border border-rose-500/40 flex items-center justify-center">
            <Shield className="w-4 h-4 text-rose-400" />
          </div>
          <div>
            <h1 className="text-sm font-bold tracking-tight text-slate-100">
              AegisGraph
            </h1>
            <p className="text-[10px] text-slate-400">
              Neurosymbolic Attack-Path Engine
            </p>
          </div>
        </div>
      </div>

      {/* Mode Tabs */}
      <div className="grid grid-cols-3 gap-1 p-2 border-b border-slate-800/80 bg-slate-950/40">
        <button
          onClick={() => setTab("presets")}
          className={`rounded-md py-1.5 text-[11px] font-semibold transition ${
            tab === "presets"
              ? "bg-slate-800 text-slate-100"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          Presets
        </button>
        <button
          onClick={() => setTab("mcp")}
          className={`rounded-md py-1.5 text-[11px] font-semibold transition ${
            tab === "mcp"
              ? "bg-slate-800 text-slate-100"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          mcp.json
        </button>
        <button
          onClick={() => setTab("nl")}
          className={`rounded-md py-1.5 text-[11px] font-semibold transition ${
            tab === "nl"
              ? "bg-slate-800 text-slate-100"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          NL Spec
        </button>
      </div>

      {/* Tab Body */}
      <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
        {tab === "presets" && (
          <div className="space-y-2.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              1-Click Demo Presets
            </div>
            {presets.map((preset) => {
              const active = preset.id === activePresetId;
              return (
                <button
                  key={preset.id}
                  disabled={loading}
                  onClick={() => onLoadPreset(preset.id)}
                  className={`w-full text-left rounded-xl border p-3 transition ${
                    active
                      ? "border-rose-500/60 bg-rose-950/25"
                      : "border-slate-800 bg-slate-900/50 hover:border-slate-700 hover:bg-slate-900"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100">
                      {preset.name}
                    </span>
                    <Play className="w-3 h-3 text-rose-400 shrink-0" />
                  </div>
                  <p className="mt-1 text-[11px] text-slate-400 leading-relaxed">
                    {preset.description}
                  </p>
                </button>
              );
            })}
          </div>
        )}

        {tab === "mcp" && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1">
                <FileJson className="w-3.5 h-3.5" />
                MCP Config Input
              </span>
              <label className="inline-flex items-center gap-1 text-[11px] text-sky-400 hover:text-sky-300 cursor-pointer">
                <Upload className="w-3 h-3" />
                Upload JSON
                <input
                  type="file"
                  accept=".json"
                  onChange={handleFileUpload}
                  className="hidden"
                />
              </label>
            </div>

            <div className="flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-950/30 px-2.5 py-1.5 text-[11px] text-emerald-300">
              <Lock className="w-3.5 h-3.5 shrink-0" />
              <span>
                Secrets redacted locally in your browser before scanning.
              </span>
            </div>

            {lastRedactedCount !== null && lastRedactedCount > 0 && (
              <div className="text-[11px] text-emerald-400 font-mono">
                Scrubbed {lastRedactedCount} secret value(s) client-side.
              </div>
            )}

            <textarea
              value={mcpText}
              onChange={(e) => setMcpText(e.target.value)}
              rows={14}
              spellCheck={false}
              className="w-full rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200 focus:border-sky-500 focus:outline-none"
            />

            {parseError && (
              <div className="text-xs text-rose-400">{parseError}</div>
            )}

            <button
              disabled={loading}
              onClick={handleAnalyzeMcp}
              className="w-full rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 py-2 text-xs font-semibold text-white transition"
            >
              {loading ? "Scanning & Enriching OSV CVEs..." : "Scan MCP Config"}
            </button>
          </div>
        )}

        {tab === "nl" && (
          <div className="space-y-2.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400 flex items-center gap-1">
              <Sparkles className="w-3.5 h-3.5 text-sky-400" />
              Neural Architecture Extractor
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Describe your multi-agent architecture. Extracted nodes and edges
              are tagged <code className="text-slate-200">inferred</code> and
              rendered with dashed borders for human verification.
            </p>
            <textarea
              value={nlText}
              onChange={(e) => setNlText(e.target.value)}
              rows={8}
              className="w-full rounded-lg border border-slate-800 bg-slate-950 p-2.5 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
            />
            <button
              disabled={loading || nlText.trim().length < 5}
              onClick={() => onSubmitNl(nlText)}
              className="w-full rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 py-2 text-xs font-semibold text-white transition"
            >
              {loading ? "Extracting Graph..." : "Extract & Audit Architecture"}
            </button>

            {extractionBadge && (
              <div className="text-[11px] text-slate-400 font-mono">
                Extractor: {extractionBadge}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Entity Legend */}
      <div className="p-3 border-t border-slate-800/90 bg-slate-950/60">
        <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
          Entity Classes
        </div>
        <div className="grid grid-cols-2 gap-1.5 text-[11px] text-slate-300">
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500" /> EntryPoint
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-sky-500" /> Agent
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Tool / MCP
          </span>
          <span className="flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-orange-500" /> Identity
          </span>
          <span className="flex items-center gap-1.5 col-span-2">
            <span className="w-2.5 h-2.5 rounded-full bg-purple-500" /> CrownJewel / Exfil Sink
          </span>
        </div>
      </div>
    </aside>
  );
}
