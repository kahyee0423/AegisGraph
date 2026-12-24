"use client";

import React from "react";
import { Handle, Position, type NodeProps } from "@xyflow/react";
import type { EntityType, GraphNode } from "@/lib/types";

export interface SecurityNodeData extends Record<string, unknown> {
  graphNode: GraphNode;
  inAttackPath: boolean;
  isTrifectaPivot: boolean;
  blastHop: number | null;
}

const ACCENT_BY_TYPE: Record<
  EntityType,
  { dot: string; border: string; label: string }
> = {
  EntryPoint: {
    dot: "bg-rose-500",
    border: "border-rose-500/40",
    label: "text-rose-300",
  },
  Agent: {
    dot: "bg-sky-500",
    border: "border-sky-500/40",
    label: "text-sky-300",
  },
  Tool: {
    dot: "bg-amber-500",
    border: "border-amber-500/40",
    label: "text-amber-300",
  },
  Identity: {
    dot: "bg-orange-500",
    border: "border-orange-500/40",
    label: "text-orange-300",
  },
  CrownJewel: {
    dot: "bg-purple-500",
    border: "border-purple-500/40",
    label: "text-purple-300",
  },
};

export function SecurityNode({ data }: NodeProps) {
  const { graphNode, inAttackPath, isTrifectaPivot, blastHop } =
    data as SecurityNodeData;

  const accent = ACCENT_BY_TYPE[graphNode.type];
  const typeText =
    graphNode.is_exfiltration_sink && !graphNode.is_private_data
      ? "Exfil Sink"
      : graphNode.type;

  const highlight =
    blastHop === 0
      ? "ring-2 ring-amber-400"
      : blastHop !== null
        ? "ring-1 ring-amber-400/70"
        : isTrifectaPivot
          ? "ring-2 ring-rose-500"
          : inAttackPath
            ? "ring-1 ring-rose-500/50"
            : "";

  const borderStyle =
    graphNode.provenance === "inferred" ? "border-dashed" : "border-solid";

  return (
    <div
      className={`min-w-[190px] max-w-[220px] rounded-xl border ${borderStyle} ${accent.border} bg-[#0e1526]/95 ${highlight} px-3 py-2.5 transition cursor-pointer`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!w-2 !h-2 !bg-slate-500 !border-slate-950"
      />

      <div className="flex items-center justify-between gap-2 mb-1">
        <span className={`inline-flex items-center gap-1.5 text-[10px] font-medium ${accent.label}`}>
          <span className={`w-1.5 h-1.5 rounded-full ${accent.dot}`} />
          {typeText}
        </span>

        {blastHop !== null && (
          <span className="text-[10px] font-semibold text-amber-300">
            {blastHop === 0 ? "Origin" : `+${blastHop}`}
          </span>
        )}
      </div>

      <div className="text-xs font-medium text-slate-100 leading-snug">
        {graphNode.label}
      </div>

      {(isTrifectaPivot || graphNode.cves.length > 0) && (
        <div className="mt-1.5 flex flex-wrap gap-1">
          {isTrifectaPivot && (
            <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[9px] font-semibold text-rose-300">
              Trifecta
            </span>
          )}
          {graphNode.cves.slice(0, 1).map((cve) => (
            <span
              key={cve}
              className="rounded bg-red-500/20 px-1.5 py-0.5 text-[9px] font-mono text-red-200"
            >
              {cve}
            </span>
          ))}
        </div>
      )}

      <Handle
        type="source"
        position={Position.Right}
        className="!w-2 !h-2 !bg-slate-500 !border-slate-950"
      />
    </div>
  );
}
