"use client";

import React, { useCallback, useEffect, useState } from "react";
import { GraphCanvas } from "@/components/GraphCanvas";
import { LeftPanel } from "@/components/LeftPanel";
import { RightPanel } from "@/components/RightPanel";
import { aegisApi } from "@/lib/api";
import {
  clearAuditHistory,
  loadAuditHistory,
  saveAuditSnapshot,
  type AuditHistoryEntry,
} from "@/lib/history";
import type {
  AuditReport,
  BlastRadiusResult,
  GraphEdge,
  PresetSummary,
  SecurityGraph,
  WhatIfAction,
} from "@/lib/types";

export default function AegisGraphDashboard() {
  const [presets, setPresets] = useState<PresetSummary[]>([]);
  const [history, setHistory] = useState<AuditHistoryEntry[]>([]);
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [graph, setGraph] = useState<SecurityGraph | null>(null);
  const [report, setReport] = useState<AuditReport | null>(null);
  const [selectedPathIdx, setSelectedPathIdx] = useState<number | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [blastRadius, setBlastRadius] = useState<BlastRadiusResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [extractionBadge, setExtractionBadge] = useState<string | null>(null);

  const loadPreset = useCallback(async (presetId: string) => {
    setLoading(true);
    setError(null);
    setSelectedPathIdx(null);
    setSelectedEdge(null);
    setBlastRadius(null);
    setExtractionBadge(null);
    try {
      const data = await aegisApi.loadPreset(presetId);
      setActivePresetId(presetId);
      setGraph(data.graph);
      setReport(data.report);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Failed to connect to AegisGraph FastAPI backend (http://localhost:8000)."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setHistory(loadAuditHistory());
    aegisApi
      .listPresets()
      .then((list) => {
        setPresets(list);
        if (list.length > 0) {
          void loadPreset(list[0].id);
        }
      })
      .catch((err) => {
        setError(
          err instanceof Error
            ? err.message
            : "Cannot reach AegisGraph API at http://localhost:8000."
        );
      });
  }, [loadPreset]);

  const handleSubmitMcp = async (
    redactedConfig: Record<string, unknown>,
    _redactedCount: number,
    semanticMcp03: boolean
  ) => {
    setLoading(true);
    setError(null);
    setActivePresetId(null);
    setSelectedPathIdx(null);
    setSelectedEdge(null);
    setBlastRadius(null);
    setExtractionBadge(null);
    try {
      const data = await aegisApi.parseMcp(
        redactedConfig,
        undefined,
        semanticMcp03
      );
      setGraph(data.graph);
      setReport(data.report);
      setHistory(saveAuditSnapshot(data.graph, data.report));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to parse MCP config.");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmitNl = async (description: string) => {
    setLoading(true);
    setError(null);
    setActivePresetId(null);
    setSelectedPathIdx(null);
    setSelectedEdge(null);
    setBlastRadius(null);
    try {
      const data = await aegisApi.parseNl(description);
      setGraph(data.graph);
      setReport(data.report);
      setExtractionBadge(data.extraction_mode);
      setHistory(saveAuditSnapshot(data.graph, data.report));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to extract architecture.");
    } finally {
      setLoading(false);
    }
  };

  const handleRestoreHistory = (entry: AuditHistoryEntry) => {
    setActivePresetId(null);
    setSelectedPathIdx(null);
    setSelectedEdge(null);
    setBlastRadius(null);
    setGraph(entry.graph);
    setReport(entry.report);
  };

  const handleClearHistory = () => {
    clearAuditHistory();
    setHistory([]);
  };

  const handleApplyWhatIf = async (actions: WhatIfAction[]) => {
    if (!graph) return;
    setError(null);
    try {
      const data = await aegisApi.runWhatIf(graph, actions);
      setGraph(data.graph);
      setReport(data.report);
      setSelectedPathIdx(null);
      if (selectedEdge) {
        const refreshed =
          data.graph.edges.find((e) => e.id === selectedEdge.id) ?? null;
        setSelectedEdge(refreshed);
      }
      if (blastRadius) {
        const updatedBlast = await aegisApi.simulateBlastRadius(
          data.graph,
          blastRadius.source_node_id
        );
        setBlastRadius(updatedBlast);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "What-If simulation failed.");
    }
  };

  const handleSelectNode = async (nodeId: string) => {
    if (!graph) return;
    try {
      const res = await aegisApi.simulateBlastRadius(graph, nodeId, 3);
      setBlastRadius(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Blast radius simulation failed.");
    }
  };

  const handleExportCypher = async (): Promise<string> => {
    if (!graph) return "";
    const res = await aegisApi.exportCypher(graph);
    return res.cypher;
  };

  const handleDownloadSarif = async (): Promise<void> => {
    if (!graph) return;
    try {
      const res = await aegisApi.exportSarif(graph);
      const blob = new Blob([res.sarif], { type: "application/sarif+json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "aegisgraph.sarif";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export SARIF.");
    }
  };

  const handleExportPatches = async (): Promise<string> => {
    if (!graph) return "";
    const patches = await aegisApi.getRemediationPatches(graph);
    if (patches.length === 0) return "# No remediation patches needed.";
    return patches
      .map((p) => `# ${p.title} (${p.target_file})\n${p.diff.trim()}`)
      .join("\n\n");
  };

  const hasActiveFixes = Boolean(
    graph?.edges.some((e) => e.revoked || e.has_hitl_gate)
  );

  const handleResetFixes = async () => {
    if (!graph) return;
    const resetActions: WhatIfAction[] = [];
    for (const e of graph.edges) {
      if (e.revoked) resetActions.push({ edge_id: e.id, action: "restore" });
      if (e.has_hitl_gate) resetActions.push({ edge_id: e.id, action: "remove_hitl" });
    }
    if (resetActions.length > 0) {
      await handleApplyWhatIf(resetActions);
    }
  };

  return (
    <main className="h-screen w-screen flex flex-col overflow-hidden bg-[#070b14]">
      {error && (
        <div className="bg-rose-950/90 border-b border-rose-500/40 px-4 py-2 text-xs text-rose-200 flex items-center justify-between">
          <span>{error}</span>
          <button
            onClick={() => setError(null)}
            className="underline text-rose-300 hover:text-white"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="flex-1 flex min-h-0">
        <LeftPanel
          presets={presets}
          history={history}
          activePresetId={activePresetId}
          loading={loading}
          extractionBadge={extractionBadge}
          onLoadPreset={loadPreset}
          onRestoreHistory={handleRestoreHistory}
          onClearHistory={handleClearHistory}
          onSubmitMcp={handleSubmitMcp}
          onSubmitNl={handleSubmitNl}
        />

        <GraphCanvas
          graph={graph}
          report={report}
          selectedPathIdx={selectedPathIdx}
          selectedEdge={selectedEdge}
          blastRadius={blastRadius}
          onSelectNode={handleSelectNode}
          onClearBlastRadius={() => setBlastRadius(null)}
          onSelectEdge={setSelectedEdge}
          onApplyWhatIf={handleApplyWhatIf}
        />

        <RightPanel
          report={report}
          blastRadius={blastRadius}
          selectedPathIdx={selectedPathIdx}
          hasActiveFixes={hasActiveFixes}
          onSelectPathIdx={setSelectedPathIdx}
          onApplyWhatIf={handleApplyWhatIf}
          onResetFixes={handleResetFixes}
          onExportCypher={handleExportCypher}
          onDownloadSarif={handleDownloadSarif}
          onExportPatches={handleExportPatches}
        />
      </div>
    </main>
  );
}
