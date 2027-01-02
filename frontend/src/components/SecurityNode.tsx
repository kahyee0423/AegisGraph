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

const DOT_BY_TYPE: Record<EntityType, string> = {
  EntryPoint: "bg-rose-500",
  Agent: "bg-sky-400",
  Tool: "bg-amber-400",
  Identity: "bg-orange-400",
  CrownJewel: "bg-purple-400",
};

export function SecurityNode({ data }: NodeProps) {
  const { graphNode, inAttackPath, isTrifectaPivot, blastHop } =
    data as SecurityNodeData;

  const dot = DOT_BY_TYPE[graphNode.type];
  const borderColor =
    blastHop !== null
      ? "border-amber-400/70"
      : isTrifectaPivot
        ? "border-rose-500/80"
        : inAttackPath
          ? "border-rose-500/45"
          : "border-white/10";

  const borderStyle =
    graphNode.provenance === "inferred" ? "border-dashed" : "border-solid";

  return (
    <div
      className={`min-w-[175px] max-w-[210px] rounded-lg border ${borderStyle} ${borderColor} bg-[#0f1626]/95 px-3 py-2 transition cursor-pointer hover:border-white/25`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!w-1.5 !h-1.5 !bg-slate-500 !border-0"
      />

      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-[10px] text-slate-400">
          <span className={`w-1.5 h-1.5 rounded-full ${dot}`} />
          {graphNode.is_exfiltration_sink && !graphNode.is_private_data
            ? "Sink"
            : graphNode.type}
        </span>

        {blastHop !== null && (
          <span className="text-[10px] font-mono text-amber-300">
            {blastHop === 0 ? "src" : `+${blastHop}`}
          </span>
        )}
      </div>

      <div className="mt-0.5 text-xs font-medium text-slate-100 truncate">
        {graphNode.label}
      </div>

      {graphNode.cves.length > 0 && (
        <div className="mt-1 text-[9px] font-mono text-rose-300 truncate">
          {graphNode.cves[0]}
          {graphNode.cves.length > 1 ? ` +${graphNode.cves.length - 1}` : ""}
        </div>
      )}

      <Handle
        type="source"
        position={Position.Right}
        className="!w-1.5 !h-1.5 !bg-slate-500 !border-0"
      />
    </div>
  );
}
