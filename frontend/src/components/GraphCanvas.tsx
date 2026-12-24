"use client";

import React, { useMemo } from "react";
import {
  Background,
  Controls,
  MarkerType,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import { AlertTriangle, RotateCcw, ShieldCheck, ShieldOff, X } from "lucide-react";
import { computeLayeredPositions } from "@/lib/layout";
import type {
  AuditReport,
  BlastRadiusResult,
  GraphEdge,
  SecurityGraph,
  WhatIfAction,
} from "@/lib/types";
import { SecurityNode, type SecurityNodeData } from "./SecurityNode";

const NODE_TYPES = { securityNode: SecurityNode };

interface GraphCanvasProps {
  graph: SecurityGraph | null;
  report: AuditReport | null;
  selectedPathIdx: number | null;
  selectedEdge: GraphEdge | null;
  blastRadius: BlastRadiusResult | null;
  onSelectNode: (nodeId: string) => void;
  onClearBlastRadius: () => void;
  onSelectEdge: (edge: GraphEdge | null) => void;
  onApplyWhatIf: (actions: WhatIfAction[]) => void;
}

export function GraphCanvas({
  graph,
  report,
  selectedPathIdx,
  selectedEdge,
  blastRadius,
  onSelectNode,
  onClearBlastRadius,
  onSelectEdge,
  onApplyWhatIf,
}: GraphCanvasProps) {
  const { rfNodes, rfEdges } = useMemo(() => {
    if (!graph) return { rfNodes: [] as Node[], rfEdges: [] as Edge[] };

    const positions = computeLayeredPositions(graph.nodes);
    const activePaths = report?.attack_paths ?? [];
    const highlightedPaths =
      selectedPathIdx !== null && activePaths[selectedPathIdx]
        ? [activePaths[selectedPathIdx]]
        : activePaths;

    const attackNodeIds = new Set<string>();
    const attackEdgeIds = new Set<string>();
    for (const p of highlightedPaths) {
      p.path_nodes.forEach((n) => attackNodeIds.add(n));
      p.path_edges.forEach((e) => attackEdgeIds.add(e));
    }

    const trifectaPivots = new Set(
      (report?.lethal_trifectas ?? []).map((t) => t.pivot_node_id)
    );

    const blastHopMap = new Map<string, number>();
    if (blastRadius) {
      blastHopMap.set(blastRadius.source_node_id, 0);
      for (const [hopStr, nids] of Object.entries(blastRadius.reachable_by_hop)) {
        const hop = Number(hopStr);
        for (const nid of nids) {
          blastHopMap.set(nid, hop);
        }
      }
    }

    const rfNodes: Node<SecurityNodeData>[] = graph.nodes.map((node) => ({
      id: node.id,
      type: "securityNode",
      position: positions[node.id] ?? { x: 100, y: 100 },
      data: {
        graphNode: node,
        inAttackPath: attackNodeIds.has(node.id),
        isTrifectaPivot: trifectaPivots.has(node.id),
        blastHop: blastHopMap.has(node.id) ? blastHopMap.get(node.id)! : null,
      },
    }));

    const rfEdges: Edge[] = graph.edges.map((edge) => {
      const isRevoked = edge.revoked;
      const isHitl = edge.has_hitl_gate;
      const isAttack = !isRevoked && !isHitl && attackEdgeIds.has(edge.id);
      const isInferred = edge.provenance === "inferred";
      const isSelected = selectedEdge?.id === edge.id;

      let stroke = "#334155";
      if (isRevoked) stroke = "#1e293b";
      else if (isHitl) stroke = "#10b981";
      else if (isAttack) stroke = "#f43f5e";
      else if (isSelected) stroke = "#38bdf8";

      const edgeLabel = isRevoked
        ? "Revoked"
        : isHitl
          ? "HITL Gate"
          : edge.label || edge.type;

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: edgeLabel,
        animated: isAttack,
        className: isAttack ? "attack-edge-animated" : undefined,
        style: {
          stroke,
          strokeWidth: isSelected ? 3 : isAttack ? 2.2 : 1.5,
          strokeDasharray: isRevoked
            ? "3 5"
            : isInferred && !isAttack
              ? "5 4"
              : undefined,
          opacity: isRevoked ? 0.35 : 1,
        },
        labelStyle: {
          fill: isRevoked
            ? "#64748b"
            : isHitl
              ? "#6ee7b7"
              : isAttack
                ? "#fda4af"
                : "#94a3b8",
          fontSize: 10,
        },
        labelBgStyle: {
          fill: "#070b14",
          fillOpacity: 0.85,
        },
        labelBgPadding: [4, 2],
        labelBgBorderRadius: 4,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: stroke,
          width: 14,
          height: 14,
        },
      };
    });

    return { rfNodes, rfEdges };
  }, [graph, report, selectedPathIdx, selectedEdge, blastRadius]);

  if (!graph) {
    return (
      <div className="flex-1 flex items-center justify-center bg-[#070b14] text-slate-500 text-xs">
        Select a preset or paste an MCP config to begin.
      </div>
    );
  }

  const hasTrifecta = (report?.lethal_trifectas.length ?? 0) > 0;

  return (
    <div className="relative flex-1 h-full bg-[#070b14]">
      {/* Minimal Status Pills */}
      {(hasTrifecta || blastRadius) && (
        <div className="absolute top-3 left-3 z-10 flex flex-wrap items-center gap-2">
          {hasTrifecta && (
            <div className="flex items-center gap-1.5 rounded-full border border-rose-500/40 bg-rose-950/80 px-3 py-1 text-[11px] font-medium text-rose-200">
              <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
              Lethal Trifecta Detected
            </div>
          )}

          {blastRadius && (
            <div className="flex items-center gap-2 rounded-full border border-amber-500/40 bg-amber-950/80 px-3 py-1 text-[11px] text-amber-200">
              <span>
                Blast Radius: <strong>{blastRadius.total_reachable}</strong> nodes ({blastRadius.coverage_pct}%)
              </span>
              <button
                onClick={onClearBlastRadius}
                className="hover:text-white"
                title="Clear blast radius"
              >
                <X className="w-3 h-3" />
              </button>
            </div>
          )}
        </div>
      )}

      {/* Compact What-If Edge Bar */}
      {selectedEdge && (
        <div className="absolute bottom-4 left-1/2 -translate-x-1/2 z-20 flex items-center gap-3 rounded-full border border-slate-700 bg-slate-950/95 px-4 py-2 shadow-xl">
          <span className="text-xs font-mono text-slate-300">
            {selectedEdge.source} → {selectedEdge.target}
          </span>

          {!selectedEdge.mutable ? (
            <span className="text-[11px] text-slate-500">Immutable ingress</span>
          ) : (
            <div className="flex items-center gap-1.5">
              <button
                onClick={() =>
                  onApplyWhatIf([
                    {
                      edge_id: selectedEdge.id,
                      action: selectedEdge.revoked ? "restore" : "revoke",
                    },
                  ])
                }
                className="inline-flex items-center gap-1 rounded-full bg-rose-600/90 hover:bg-rose-500 px-3 py-1 text-[11px] font-medium text-white transition"
              >
                {selectedEdge.revoked ? (
                  <>
                    <RotateCcw className="w-3 h-3" /> Restore
                  </>
                ) : (
                  <>
                    <ShieldOff className="w-3 h-3" /> Revoke
                  </>
                )}
              </button>

              <button
                onClick={() =>
                  onApplyWhatIf([
                    {
                      edge_id: selectedEdge.id,
                      action: selectedEdge.has_hitl_gate
                        ? "remove_hitl"
                        : "add_hitl",
                    },
                  ])
                }
                className="inline-flex items-center gap-1 rounded-full bg-emerald-600/90 hover:bg-emerald-500 px-3 py-1 text-[11px] font-medium text-white transition"
              >
                {selectedEdge.has_hitl_gate ? (
                  <>
                    <RotateCcw className="w-3 h-3" /> Remove HITL
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-3 h-3" /> HITL Gate
                  </>
                )}
              </button>
            </div>
          )}

          <button
            onClick={() => onSelectEdge(null)}
            className="text-slate-500 hover:text-slate-200"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      )}

      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={NODE_TYPES}
        fitView
        fitViewOptions={{ padding: 0.22 }}
        onNodeClick={(_, node) => onSelectNode(node.id)}
        onEdgeClick={(_, rfEdge) => {
          const match = graph.edges.find((e) => e.id === rfEdge.id) ?? null;
          onSelectEdge(match);
        }}
        onPaneClick={() => onSelectEdge(null)}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="#172033" gap={24} size={1} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}
