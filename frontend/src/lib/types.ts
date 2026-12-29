export type EntityType =
  | "EntryPoint"
  | "Agent"
  | "Tool"
  | "Identity"
  | "CrownJewel";

export type Provenance = "deterministic" | "inferred";

export interface GraphNode {
  id: string;
  label: string;
  type: EntityType;
  description: string;
  provenance: Provenance;
  confidence: number;
  risk_score: number;
  is_untrusted_input: boolean;
  is_private_data: boolean;
  is_exfiltration_sink: boolean;
  capabilities: string[];
  cves: string[];
  owasp_tags: string[];
  metadata: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  label: string;
  provenance: Provenance;
  confidence: number;
  risk_weight: number;
  mutable: boolean;
  remediation_cost: number;
  revoked: boolean;
  has_hitl_gate: boolean;
  owasp_tags: string[];
  metadata: Record<string, unknown>;
}

export interface SecurityGraph {
  name: string;
  description: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  max_hops: number;
}

export interface AttackPath {
  path_nodes: string[];
  path_edges: string[];
  hop_count: number;
  risk_score: number;
  entry_point: string;
  target: string;
  owasp_tags: string[];
  contains_inferred_edge: boolean;
}

export interface LethalTrifectaFinding {
  pivot_node_id: string;
  pivot_node_label: string;
  entry_points: string[];
  private_data_nodes: string[];
  exfiltration_sinks: string[];
  severity: "Critical" | "High";
  summary: string;
}

export interface BlastRadiusResult {
  source_node_id: string;
  max_hops: number;
  reachable_by_hop: Record<string, string[]>;
  total_reachable: number;
  coverage_pct: number;
  reachable_crown_jewels: string[];
  reachable_identities: string[];
  reachable_exfil_sinks: string[];
}

export interface ChokepointRecommendation {
  edge_ids: string[];
  edge_labels: string[];
  node_ids?: string[];
  paths_eliminated: number;
  paths_eliminated_pct: number;
  strategy: "weighted_min_cut" | "node_cut" | "single_edge_impact";
  remediation_action: string;
}

export interface InvariantViolation {
  code: string;
  severity: "error" | "warning";
  message: string;
  entity_id: string | null;
}

export interface AuditReport {
  graph_name: string;
  global_risk_score: number;
  risk_level: "Low" | "Medium" | "High" | "Critical";
  total_attack_paths: number;
  shortest_hop_depth: number | null;
  longest_hop_depth: number | null;
  attack_paths: AttackPath[];
  lethal_trifectas: LethalTrifectaFinding[];
  chokepoints: ChokepointRecommendation[];
  betweenness_top_nodes: [string, number][];
  owasp_summary: Record<string, number>;
  invariants_passed: boolean;
  invariant_violations: InvariantViolation[];
  computation_ms: number;
}

export interface WhatIfAction {
  edge_id: string;
  action: "revoke" | "restore" | "add_hitl" | "remove_hitl";
}

export interface PresetSummary {
  id: string;
  name: string;
  description: string;
}

export interface GraphAuditResponse {
  graph: SecurityGraph;
  report: AuditReport;
}
