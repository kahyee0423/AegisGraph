import type {
  BlastRadiusResult,
  GraphAuditResponse,
  PresetSummary,
  SecurityGraph,
  WhatIfAction,
} from "./types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") || "/api";

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  if (!res.ok) {
    const detail = await res.text();
    throw new Error(`API ${res.status}: ${detail}`);
  }
  return (await res.json()) as T;
}

export const aegisApi = {
  listPresets: () => requestJson<PresetSummary[]>("/presets"),

  loadPreset: (presetId: string) =>
    requestJson<GraphAuditResponse>(`/presets/${presetId}`),

  parseMcp: (
    config: Record<string, unknown>,
    graphName?: string,
    semanticMcp03 = false
  ) =>
    requestJson<
      GraphAuditResponse & {
        osv_cves: Record<string, string[]>;
        semantic_mcp03_flagged?: string[];
      }
    >("/parse/mcp", {
      method: "POST",
      body: JSON.stringify({
        config,
        graph_name: graphName || "MCP Developer Stack Audit",
        enrich_osv: true,
        semantic_mcp03: semanticMcp03,
      }),
    }),

  parseNl: (description: string, graphName?: string) =>
    requestJson<
      GraphAuditResponse & {
        extraction_mode: "gemini" | "heuristic_fallback";
      }
    >("/parse/nl", {
      method: "POST",
      body: JSON.stringify({
        description,
        graph_name: graphName || "Natural-Language Architecture Audit",
      }),
    }),

  runWhatIf: (graph: SecurityGraph, actions: WhatIfAction[]) =>
    requestJson<GraphAuditResponse>("/what-if", {
      method: "POST",
      body: JSON.stringify({ graph, actions }),
    }),

  simulateBlastRadius: (graph: SecurityGraph, nodeId: string, maxHops = 3) =>
    requestJson<BlastRadiusResult>("/blast-radius", {
      method: "POST",
      body: JSON.stringify({ graph, node_id: nodeId, max_hops: maxHops }),
    }),

  exportCypher: (graph: SecurityGraph) =>
    requestJson<{ cypher: string }>("/export/cypher", {
      method: "POST",
      body: JSON.stringify(graph),
    }),

  exportSarif: (graph: SecurityGraph) =>
    requestJson<{ sarif: string }>("/export/sarif", {
      method: "POST",
      body: JSON.stringify(graph),
    }),

  getRemediationPatches: (graph: SecurityGraph) =>
    requestJson<{ id: string; title: string; target_file: string; diff: string }[]>(
      "/remediate",
      {
        method: "POST",
        body: JSON.stringify(graph),
      }
    ),
};
