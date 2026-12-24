"use client";

import React from "react";
import { Handle, Position, type NodeProps } from "@xyflow/react";
import {
  Bot,
  Database,
  ExternalLink,
  KeyRound,
  MailWarning,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import type { EntityType, GraphNode } from "@/lib/types";

export interface SecurityNodeData extends Record<string, unknown> {
  graphNode: GraphNode;
  inAttackPath: boolean;
  isTrifectaPivot: boolean;
  blastHop: number | null; // 0 = source, 1/2/3 = hop distance
}

const STYLE_BY_TYPE: Record<
  EntityType,
  {
    border: string;
    bg: string;
    badgeBg: string;
    badgeText: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  EntryPoint: {
    border: "border-rose-500/70",
    bg: "bg-rose-950/40",
    badgeBg: "bg-rose-500/20",
    badgeText: "text-rose-300",
    icon: MailWarning,
  },
  Agent: {
    border: "border-sky-500/70",
    bg: "bg-sky-950/40",
    badgeBg: "bg-sky-500/20",
    badgeText: "text-sky-300",
    icon: Bot,
  },
  Tool: {
    border: "border-amber-500/70",
    bg: "bg-amber-950/40",
    badgeBg: "bg-amber-500/20",
    badgeText: "text-amber-300",
    icon: Wrench,
  },
  Identity: {
    border: "border-orange-500/70",
    bg: "bg-orange-950/40",
    badgeBg: "bg-orange-500/20",
    badgeText: "text-orange-300",
    icon: KeyRound,
  },
  CrownJewel: {
    border: "border-purple-500/70",
    bg: "bg-purple-950/40",
    badgeBg: "bg-purple-500/20",
    badgeText: "text-purple-300",
    icon: Database,
  },
};

export function SecurityNode({ data }: NodeProps) {
  const { graphNode, inAttackPath, isTrifectaPivot, blastHop } =
    data as SecurityNodeData;

  const style = STYLE_BY_TYPE[graphNode.type];
  const Icon =
    graphNode.is_exfiltration_sink && !graphNode.is_private_data
      ? ExternalLink
      : style.icon;

  const ringClass =
    blastHop === 0
      ? "ring-2 ring-amber-400 shadow-[0_0_24px_rgba(251,191,36,0.45)]"
      : blastHop !== null
        ? "ring-2 ring-orange-400/90 shadow-[0_0_18px_rgba(251,146,60,0.35)]"
        : isTrifectaPivot
          ? "ring-2 ring-rose-500 shadow-[0_0_24px_rgba(244,63,94,0.5)]"
          : inAttackPath
            ? "ring-1 ring-rose-400/80 shadow-[0_0_14px_rgba(244,63,94,0.28)]"
            : "";

  const borderStyle =
    graphNode.provenance === "inferred" ? "border-dashed" : "border-solid";

  return (
    <div
      className={`min-w-[215px] max-w-[240px] rounded-xl border ${borderStyle} ${style.border} ${style.bg} ${ringClass} backdrop-blur-md px-3.5 py-2.5 transition-all cursor-pointer`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!w-2.5 !h-2.5 !bg-slate-400 !border-slate-900"
      />

      <div className="flex items-center justify-between gap-2 mb-1">
        <span
          className={`inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider ${style.badgeBg} ${style.badgeText}`}
        >
          <Icon className="w-3 h-3" />
          {graphNode.is_exfiltration_sink && !graphNode.is_private_data
            ? "Exfil Sink"
            : graphNode.type}
        </span>

        <div className="flex items-center gap-1">
          {blastHop !== null && (
            <span className="rounded bg-amber-500/25 px-1.5 py-0.5 text-[10px] font-bold text-amber-200 border border-amber-400/40">
              {blastHop === 0 ? "COMPROMISED" : `HOP +${blastHop}`}
            </span>
          )}
          {graphNode.provenance === "inferred" && (
            <span
              title={`LLM-inferred (confidence ${(graphNode.confidence * 100).toFixed(0)}%)`}
              className="rounded bg-slate-700/80 px-1.5 py-0.5 text-[9px] font-medium text-slate-300"
            >
              INFERRED
            </span>
          )}
        </div>
      </div>

      <div className="text-xs font-semibold text-slate-100 leading-snug">
        {graphNode.label}
      </div>

      {isTrifectaPivot && (
        <div className="mt-1.5 inline-flex items-center gap-1 rounded bg-rose-500/20 border border-rose-500/40 px-1.5 py-0.5 text-[10px] font-semibold text-rose-200">
          <ShieldAlert className="w-3 h-3" />
          Lethal Trifecta Pivot
        </div>
      )}

      {graphNode.cves.length > 0 && (
        <div className="mt-1.5 flex flex-wrap gap-1">
          {graphNode.cves.slice(0, 2).map((cve) => (
            <span
              key={cve}
              className="rounded bg-red-600/30 border border-red-500/50 px-1.5 py-0.5 text-[9px] font-mono text-red-200"
            >
              {cve}
            </span>
          ))}
        </div>
      )}

      <Handle
        type="source"
        position={Position.Right}
        className="!w-2.5 !h-2.5 !bg-slate-400 !border-slate-900"
      />
    </div>
  );
}
