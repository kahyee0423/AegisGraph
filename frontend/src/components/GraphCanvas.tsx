"use client";

import React, { useMemo } from "react";
import {
  Background,
  Controls,
  MarkerType,
  MiniMap,
  ReactFlow,
  type Edge,
  type Node,
} from "@xyflow/react";
import {
  AlertTriangle,
  Crosshair,
  RotateCcw,
  ShieldCheck,
  ShieldOff,
  X,
} from "lucide-react";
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

    // Determine highlighted attack paths (either user-selected path or all active attack paths)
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

      let stroke = "#475569";
      if (isRevoked) stroke = "#334155";
      else if (isHitl) stroke = "#10b981";
      else if (isAttack) stroke = "#f43f5e";
      else if (isSelected) stroke = "#38bdf8";

      const badgeSuffix = isRevoked
        ? " [REVOKED]"
        : isHitl
          ? " [HITL GATE]"
          : "";

      return {
        id: edge.id,
        source: edge.source,
        target: edge.target,
        label: `${edge.label || edge.type}${badgeSuffix}`,
        animated: isAttack,
        className: isAttack ? "attack-edge-animated" : undefined,
        style: {
          stroke,
          strokeWidth: isSelected ? 3.5 : isAttack ? 2.6 : 1.7,
          strokeDasharray: isRevoked
            ? "3 5"
            : isInferred && !isAttack
              ? "6 4"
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
                : "#cbd5e1",
          fontSize: 10,
          fontWeight: isAttack || isHitl ? 600 : 500,
        },
        labelBgStyle: {
          fill: "#0b1120",
          fillOpacity: 0.9,
        },
        labelBgPadding: [4, 2],
        labelBgBorderRadius: 4,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: stroke,
          width: 16,
          height: 16,
        },
      };
    });

    return { rfNodes, rfEdges };
  }, [graph, report, selectedPathIdx, selectedEdge, blastRadius]);

  if (!graph) {
    return (
      <div className="flex-1 flex items-center justify-center bg-[#070b14] text-slate-500 text-sm">
        Load a preset or paste an MCP config to generate the security graph.
      </div>
    );
  }

  const hasTrifecta = (report?.lethal_trifectas.length ?? 0) > 0;

  return (
    <div className="relative flex-1 h-full bg-[#070b14]">
      {/* Top Floating Alerts */}
      <div className="absolute top-3 left-3 right-3 z-10 flex flex-wrap items-center justify-between gap-2 pointer-events-none">
        <div className="flex flex-wrap items-center gap-2 pointer-events-auto">
          {hasTrifecta && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/60 bg-rose-950/85 backdrop-blur-md px-3 py-1.5 text-xs font-semibold text-rose-100 shadow-lg">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
              <span>
                LETHAL TRIFECTA DETECTED ({report?.lethal_trifectas.length}):
                Untrusted Input + Private Data + External Exfiltration
              </span>
            </div>
          )}

          {blastRadius && (
            <div className="flex items-center gap-2 rounded-lg border border-amber-500/60 bg-amber-950/85 backdrop-blur-md px-3 py-1.5 text-xs font-medium text-amber-100 shadow-lg">
              <Crosshair className="w-3.5 h-3.5 text-amber-400" />
              <span>
                Blast Radius from{" "}
                <strong className="font-mono">{blastRadius.source_node_id}</strong>:{" "}
                {blastRadius.total_reachable} nodes ({blastRadius.coverage_pct}%)
              </span>
              <button
                onClick={onClearBlastRadius}
                className="ml-1 rounded hover:bg-amber-500/20 p-0.5"
                title="Clear blast radius"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>

        {/* Canvas Hint Legend */}
        <div className="pointer-events-auto hidden xl:flex items-center gap-3 rounded-lg border border-slate-800 bg-slate-950/80 backdrop-blur-md px-3 py-1.5 text-[11px] text-slate-400">
          <span>Click node: Blast Radius</span>
          <span className="text-slate-700">|</span>
          <span>Click edge: What-If Fix</span>
          <span className="text-slate-700">|</span>
          <span className="inline-flex items-center gap-1">
            <span className="w-4 border-t border-dashed border-slate-400 inline-block" />
            Inferred
          </span>
        </div>
      </div>

      {/* Interactive Edge What-If Popover */}
      {selectedEdge && (
        <div className="absolute bottom-4 left-1/2 -translate-x-1/2 z-20 w-[440px] max-w-[92%] rounded-xl border border-slate-700 bg-slate-950/95 backdrop-blur-md p-3.5 shadow-2xl">
          <div className="flex items-start justify-between gap-2 mb-2">
            <div>
              <div className="text-[10px] font-semibold uppercase tracking-wider text-sky-400">
                What-If Remediation Simulator (&lt;50ms)
              </div>
              <div className="text-xs font-mono text-slate-100 mt-0.5">
                {selectedEdge.source} → {selectedEdge.target} ({selectedEdge.type})
              </div>
            </div>
            <button
              onClick={() => onSelectEdge(null)}
              className="text-slate-400 hover:text-slate-200 p-1"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {!selectedEdge.mutable ? (
            <div className="text-xs text-slate-400 bg-slate-900/80 border border-slate-800 rounded-lg px-2.5 py-2">
              This is an <strong>immutable external ingress edge</strong> (e.g., an attacker sending an email). Remediate downstream permissions or add a HITL gate instead.
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2 mt-2">
              {!selectedEdge.revoked ? (
                <button
                  onClick={() =>
                    onApplyWhatIf([
                      { edge_id: selectedEdge.id, action: "revoke" },
                    ])
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 px-3 py-1.5 text-xs font-semibold text-white transition"
                >
                  <ShieldOff className="w-3.5 h-3.5" />
                  Revoke Permission
                </button>
              ) : (
                <button
                  onClick={() =>
                    onApplyWhatIf([
                      { edge_id: selectedEdge.id, action: "restore" },
                    ])
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg bg-slate-700 hover:bg-slate-600 px-3 py-1.5 text-xs font-semibold text-white transition"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Restore Permission
                </button>
              )}

              {!selectedEdge.has_hitl_gate ? (
                <button
                  onClick={() =>
                    onApplyWhatIf([
                      { edge_id: selectedEdge.id, action: "add_hitl" },
                    ])
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white transition"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  Insert HITL Gate
                </button>
              ) : (
                <button
                  onClick={() =>
                    onApplyWhatIf([
                      { edge_id: selectedEdge.id, action: "remove_hitl" },
                    ])
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg bg-slate-700 hover:bg-slate-600 px-3 py-1.5 text-xs font-semibold text-white transition"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Remove HITL Gate
                </button>
              )}
            </div>
          )}
        </div>
      )}

      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        nodeTypes={NODE_TYPES}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        onNodeClick={(_, node) => onSelectNode(node.id)}
        onEdgeClick={(_, rfEdge) => {
          const match = graph.edges.find((e) => e.id === rfEdge.id) ?? null;
          onSelectEdge(match);
        }}
        onPaneClick={() => onSelectEdge(null)}
        proOptions={{ hideAttribution: true }}
      >
        <Background color="#1e293b" gap={22} size={1} />
        <Controls />
        <MiniMap
          nodeColor={(n) => {
            const t = (n.data as SecurityNodeData)?.graphNode?.type;
            if (t === "EntryPoint") return "#f43f5e";
            if (t === "Agent") return "#38bdf8";
            if (t === "Tool") return "#f59e0b";
            if (t === "Identity") return "#fb923c";
            return "#a855f7";
          }}
        />
      </ReactFlow>
    </div>
  );
}
