import type { AuditReport, SecurityGraph } from "./types";

const STORAGE_KEY = "aegisgraph_audit_history_v1";
const MAX_ITEMS = 8;

export interface AuditHistoryEntry {
  id: string;
  timestamp: string;
  graph: SecurityGraph;
  report: AuditReport;
}

export function loadAuditHistory(): AuditHistoryEntry[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as AuditHistoryEntry[]) : [];
  } catch {
    return [];
  }
}

export function saveAuditSnapshot(
  graph: SecurityGraph,
  report: AuditReport
): AuditHistoryEntry[] {
  if (typeof window === "undefined") return [];
  const existing = loadAuditHistory();
  const entry: AuditHistoryEntry = {
    id: `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    }),
    graph,
    report,
  };
  const deduped = existing.filter((e) => e.graph.name !== graph.name);
  const next = [entry, ...deduped].slice(0, MAX_ITEMS);
  try {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  } catch {
    return existing;
  }
  return next;
}

export function clearAuditHistory(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(STORAGE_KEY);
}
