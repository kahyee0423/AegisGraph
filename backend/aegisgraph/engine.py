from __future__ import annotations

import time
from collections import Counter, defaultdict

import networkx as nx

from aegisgraph.invariants import validate_graph_invariants
from aegisgraph.schema import (
    AttackPath,
    AuditReport,
    BlastRadiusResult,
    ChokepointRecommendation,
    EntityType,
    GraphEdge,
    GraphNode,
    LethalTrifectaFinding,
    OwaspTag,
    Provenance,
    SecurityGraph,
    WhatIfAction,
)

_SUPER_SOURCE = "__AEGIS_SUPER_SOURCE__"
_SUPER_SINK = "__AEGIS_SUPER_SINK__"
_IMMUTABLE_CAPACITY = 1_000_000.0


class SecurityGraphEngine:

    def __init__(self, graph: SecurityGraph) -> None:
        self.graph = graph
        self._nodes_by_id: dict[str, GraphNode] = {n.id: n for n in graph.nodes}
        self._edges_by_id: dict[str, GraphEdge] = {e.id: e for e in graph.edges}
        self._active_edges_by_pair: dict[tuple[str, str], list[GraphEdge]] = defaultdict(
            list
        )
        self._nx = self._build_nx_graph()

    def _build_nx_graph(self) -> nx.DiGraph:
        g = nx.DiGraph()
        for node in self.graph.nodes:
            g.add_node(node.id, data=node)

        for edge in self.graph.edges:
            if not edge.is_active_for_autonomous_attack:
                continue
            if edge.source not in self._nodes_by_id or edge.target not in self._nodes_by_id:
                continue
            if edge.source == edge.target:
                continue

            pair = (edge.source, edge.target)
            self._active_edges_by_pair[pair].append(edge)

            # invert risk_weight so higher-risk edges have lower shortest-path cost
            traversal_cost = max(0.1, 11.0 - edge.risk_weight)
            if g.has_edge(edge.source, edge.target):
                existing_cost = g[edge.source][edge.target]["traversal_cost"]
                if traversal_cost < existing_cost:
                    g[edge.source][edge.target]["traversal_cost"] = traversal_cost
                    g[edge.source][edge.target]["primary_edge"] = edge
            else:
                g.add_edge(
                    edge.source,
                    edge.target,
                    traversal_cost=traversal_cost,
                    primary_edge=edge,
                )
        return g

    def _entry_nodes(self) -> list[GraphNode]:
        return [
            n
            for n in self.graph.nodes
            if n.type == EntityType.ENTRY_POINT or n.is_untrusted_input
        ]

    def _target_nodes(self) -> list[GraphNode]:
        return [
            n
            for n in self.graph.nodes
            if (
                (n.type == EntityType.CROWN_JEWEL or n.is_private_data)
                and n.data_classification != "public"
            )
            or (n.is_exfiltration_sink and n.scope_constraint != "internal_domain_only")
        ]

    def _private_data_nodes(self) -> set[str]:
        return {
            n.id
            for n in self.graph.nodes
            if n.is_private_data and n.data_classification != "public"
        }

    def _exfil_sink_nodes(self) -> set[str]:
        return {
            n.id
            for n in self.graph.nodes
            if n.is_exfiltration_sink and n.scope_constraint != "internal_domain_only"
        }

    def enumerate_attack_paths(
        self, max_hops: int | None = None, max_paths: int = 200
    ) -> list[AttackPath]:
        cutoff = max_hops if max_hops is not None else self.graph.max_hops
        entries = self._entry_nodes()
        targets = self._target_nodes()

        paths: list[AttackPath] = []
        for entry in entries:
            for target in targets:
                if len(paths) >= max_paths:
                    break
                if entry.id == target.id:
                    continue
                if entry.id not in self._nx or target.id not in self._nx:
                    continue
                # shortest_simple_paths yields by hop count so max_paths never drops short chains
                if not nx.has_path(self._nx, entry.id, target.id):
                    continue
                for node_seq in nx.shortest_simple_paths(
                    self._nx, source=entry.id, target=target.id
                ):
                    if len(node_seq) - 1 > cutoff or len(paths) >= max_paths:
                        break
                    edge_ids: list[str] = []
                    edge_weights: list[float] = []
                    owasp_tags: list[OwaspTag] = []
                    contains_inferred = False

                    for u, v in zip(node_seq, node_seq[1:]):
                        primary: GraphEdge = self._nx[u][v]["primary_edge"]
                        edge_ids.append(primary.id)
                        edge_weights.append(primary.risk_weight)
                        owasp_tags.extend(primary.owasp_tags)
                        if primary.provenance == Provenance.INFERRED:
                            contains_inferred = True

                    cve_bonus = 0.0
                    for nid in node_seq:
                        node = self._nodes_by_id[nid]
                        owasp_tags.extend(node.owasp_tags)
                        if node.provenance == Provenance.INFERRED:
                            contains_inferred = True
                        if node.cves:
                            cve_bonus += min(15.0, 7.5 * len(node.cves))

                    hop_count = len(node_seq) - 1
                    avg_edge_risk = sum(edge_weights) / max(1, len(edge_weights))
                    hop_factor = max(0.55, 1.0 - 0.08 * (hop_count - 1))
                    raw_score = (avg_edge_risk * 9.0 * hop_factor) + cve_bonus
                    risk_score = round(min(100.0, raw_score), 1)

                    dedup_tags = list(dict.fromkeys(owasp_tags))
                    paths.append(
                        AttackPath(
                            path_nodes=node_seq,
                            path_edges=edge_ids,
                            hop_count=hop_count,
                            risk_score=risk_score,
                            entry_point=entry.id,
                            target=target.id,
                            owasp_tags=dedup_tags,
                            contains_inferred_edge=contains_inferred,
                        )
                    )

        paths.sort(key=lambda p: (-p.risk_score, p.hop_count, p.path_nodes))
        return paths

    def detect_lethal_trifectas(
        self, max_hops: int | None = None
    ) -> list[LethalTrifectaFinding]:
        cutoff = max_hops if max_hops is not None else self.graph.max_hops
        entry_ids = {n.id for n in self._entry_nodes()}
        private_ids = self._private_data_nodes()
        exfil_ids = self._exfil_sink_nodes()

        if not entry_ids or not private_ids or not exfil_ids:
            return []

        reversed_g = self._nx.reverse(copy=False)
        findings: list[LethalTrifectaFinding] = []

        for node in self.graph.nodes:
            if node.type != EntityType.AGENT:
                continue
            if node.metadata.get("allow_trifecta"):
                continue
            if node.id not in self._nx:
                continue

            upstream_dists = nx.single_source_shortest_path_length(
                reversed_g, node.id, cutoff=cutoff
            )
            reaching_entries = sorted(
                nid for nid in upstream_dists if nid in entry_ids and nid != node.id
            )
            if not reaching_entries:
                continue

            downstream_dists = nx.single_source_shortest_path_length(
                self._nx, node.id, cutoff=cutoff
            )
            reachable_private = sorted(
                nid for nid in downstream_dists if nid in private_ids and nid != node.id
            )
            reachable_exfil = sorted(
                nid for nid in downstream_dists if nid in exfil_ids and nid != node.id
            )

            if reachable_private and reachable_exfil:
                findings.append(
                    LethalTrifectaFinding(
                        pivot_node_id=node.id,
                        pivot_node_label=node.label,
                        entry_points=reaching_entries,
                        private_data_nodes=reachable_private,
                        exfiltration_sinks=reachable_exfil,
                        severity="Critical",
                        summary=(
                            f"Lethal Trifecta on '{node.label}': exposed to untrusted input "
                            f"({len(reaching_entries)}), can access private data "
                            f"({len(reachable_private)}), and can reach external exfiltration "
                            f"sinks ({len(reachable_exfil)})."
                        ),
                    )
                )

        return findings

    def simulate_blast_radius(
        self, compromised_node_id: str, max_hops: int = 3
    ) -> BlastRadiusResult:
        if compromised_node_id not in self._nodes_by_id:
            raise ValueError(f"Unknown node ID: '{compromised_node_id}'")

        distances = nx.single_source_shortest_path_length(
            self._nx, compromised_node_id, cutoff=max_hops
        )

        by_hop: dict[int, list[str]] = defaultdict(list)
        reachable_crown_jewels: list[str] = []
        reachable_identities: list[str] = []
        reachable_exfil_sinks: list[str] = []

        for nid, dist in distances.items():
            if dist == 0:
                continue
            by_hop[dist].append(nid)
            node = self._nodes_by_id[nid]
            if node.type == EntityType.CROWN_JEWEL or node.is_private_data:
                reachable_crown_jewels.append(nid)
            if node.type == EntityType.IDENTITY:
                reachable_identities.append(nid)
            if node.is_exfiltration_sink:
                reachable_exfil_sinks.append(nid)

        for hop in by_hop:
            by_hop[hop].sort()

        total_other_nodes = max(1, len(self.graph.nodes) - 1)
        total_reachable = sum(len(v) for v in by_hop.values())
        coverage_pct = round((total_reachable / total_other_nodes) * 100.0, 1)

        return BlastRadiusResult(
            source_node_id=compromised_node_id,
            max_hops=max_hops,
            reachable_by_hop=dict(sorted(by_hop.items())),
            total_reachable=total_reachable,
            coverage_pct=coverage_pct,
            reachable_crown_jewels=sorted(set(reachable_crown_jewels)),
            reachable_identities=sorted(set(reachable_identities)),
            reachable_exfil_sinks=sorted(set(reachable_exfil_sinks)),
        )

    def find_optimal_chokepoints(
        self, attack_paths: list[AttackPath] | None = None
    ) -> list[ChokepointRecommendation]:
        paths = (
            attack_paths
            if attack_paths is not None
            else self.enumerate_attack_paths()
        )
        if not paths:
            return []

        recommendations: list[ChokepointRecommendation] = []

        # super-source / super-sink min-cut; immutable ingress gets infinite capacity
        flow_g = nx.DiGraph()
        for node in self.graph.nodes:
            flow_g.add_node(node.id)

        for entry in self._entry_nodes():
            flow_g.add_edge(_SUPER_SOURCE, entry.id, capacity=_IMMUTABLE_CAPACITY)
        for target in self._target_nodes():
            flow_g.add_edge(target.id, _SUPER_SINK, capacity=_IMMUTABLE_CAPACITY)

        for (u, v), active_edges in self._active_edges_by_pair.items():
            if any(not e.mutable for e in active_edges):
                cap = _IMMUTABLE_CAPACITY
            else:
                cap = sum(e.remediation_cost for e in active_edges)
            flow_g.add_edge(u, v, capacity=cap)

        if _SUPER_SOURCE in flow_g and _SUPER_SINK in flow_g:
            cut_value, (reachable, non_reachable) = nx.minimum_cut(
                flow_g, _SUPER_SOURCE, _SUPER_SINK
            )
            if 0 < cut_value < _IMMUTABLE_CAPACITY:
                cut_edges: list[GraphEdge] = []
                for u in reachable:
                    if u == _SUPER_SOURCE:
                        continue
                    for v in flow_g.successors(u):
                        if v in non_reachable and v != _SUPER_SINK:
                            cut_edges.extend(
                                e
                                for e in self._active_edges_by_pair.get((u, v), [])
                                if e.mutable
                            )
                if cut_edges:
                    cut_edges.sort(key=lambda e: e.id)
                    edge_ids = [e.id for e in cut_edges]
                    edge_labels = [self._format_edge_label(e) for e in cut_edges]
                    recommendations.append(
                        ChokepointRecommendation(
                            edge_ids=edge_ids,
                            edge_labels=edge_labels,
                            paths_eliminated=len(paths),
                            paths_eliminated_pct=100.0,
                            strategy="weighted_min_cut",
                            remediation_action=(
                                "Revoke or gate with HITL: "
                                + ", ".join(edge_labels)
                                + " (mathematically eliminates 100% of attack paths)."
                            ),
                        )
                    )

        # vertex-splitting node-cut (v_in -> v_out) to find replaceable Tools/Agents
        split_g = nx.DiGraph()
        for node in self.graph.nodes:
            v_in, v_out = f"{node.id}__in", f"{node.id}__out"
            cap = (
                node.replace_cost
                if node.type in {EntityType.TOOL, EntityType.AGENT}
                else _IMMUTABLE_CAPACITY
            )
            split_g.add_edge(v_in, v_out, capacity=cap)

        for entry in self._entry_nodes():
            split_g.add_edge(_SUPER_SOURCE, f"{entry.id}__in", capacity=_IMMUTABLE_CAPACITY)
        for target in self._target_nodes():
            split_g.add_edge(f"{target.id}__out", _SUPER_SINK, capacity=_IMMUTABLE_CAPACITY)

        for (u, v) in self._active_edges_by_pair:
            split_g.add_edge(f"{u}__out", f"{v}__in", capacity=_IMMUTABLE_CAPACITY)

        if _SUPER_SOURCE in split_g and _SUPER_SINK in split_g:
            ncut_val, (n_reach, n_unreach) = nx.minimum_cut(
                split_g, _SUPER_SOURCE, _SUPER_SINK
            )
            if 0 < ncut_val < _IMMUTABLE_CAPACITY:
                cut_nodes: list[GraphNode] = []
                for node in self.graph.nodes:
                    if (
                        f"{node.id}__in" in n_reach
                        and f"{node.id}__out" in n_unreach
                        and node.type in {EntityType.TOOL, EntityType.AGENT}
                    ):
                        cut_nodes.append(node)
                if cut_nodes:
                    cut_nodes.sort(key=lambda n: n.id)
                    affected_edges = sorted(
                        (
                            e
                            for e in self.graph.edges
                            if e.is_active_for_autonomous_attack
                            and e.mutable
                            and (e.source in {n.id for n in cut_nodes} or e.target in {n.id for n in cut_nodes})
                        ),
                        key=lambda e: e.id,
                    )
                    node_names = ", ".join(f"`{n.label}`" for n in cut_nodes)
                    recommendations.append(
                        ChokepointRecommendation(
                            edge_ids=[e.id for e in affected_edges],
                            edge_labels=[self._format_edge_label(e) for e in affected_edges],
                            node_ids=[n.id for n in cut_nodes],
                            paths_eliminated=len(paths),
                            paths_eliminated_pct=100.0,
                            strategy="node_cut",
                            remediation_action=(
                                f"Disable or sandbox {node_names} (node-cut isolates 100% of attack paths)."
                            ),
                        )
                    )

        edge_path_counts: Counter[str] = Counter()
        for path in paths:
            for eid in set(path.path_edges):
                edge = self._edges_by_id.get(eid)
                if edge and edge.mutable:
                    edge_path_counts[eid] += 1

        total_paths = len(paths)
        for eid, count in edge_path_counts.most_common(3):
            edge = self._edges_by_id[eid]
            label = self._format_edge_label(edge)
            pct = round((count / total_paths) * 100.0, 1)
            recommendations.append(
                ChokepointRecommendation(
                    edge_ids=[eid],
                    edge_labels=[label],
                    paths_eliminated=count,
                    paths_eliminated_pct=pct,
                    strategy="single_edge_impact",
                    remediation_action=(
                        f"Revoking or gating {label} eliminates {pct:.1f}% "
                        f"({count}/{total_paths}) of all attack paths."
                    ),
                )
            )

        return recommendations

    def _format_edge_label(self, edge: GraphEdge) -> str:
        src = self._nodes_by_id.get(edge.source)
        tgt = self._nodes_by_id.get(edge.target)
        src_name = src.label if src else edge.source
        tgt_name = tgt.label if tgt else edge.target
        return f"`{src_name} -> {tgt_name}` ({edge.type.value})"

    def compute_betweenness(self, top_k: int = 5) -> list[tuple[str, float]]:
        if len(self._nx.nodes) < 3:
            return []
        centrality = nx.betweenness_centrality(self._nx, normalized=True)
        ranked = sorted(
            ((nid, round(score, 4)) for nid, score in centrality.items() if score > 0),
            key=lambda x: (-x[1], x[0]),
        )
        return ranked[:top_k]

    def _compute_global_risk_score(
        self,
        attack_paths: list[AttackPath],
        trifectas: list[LethalTrifectaFinding],
    ) -> tuple[int, str]:
        poisoned_count = sum(
            1 for n in self.graph.nodes if OwaspTag.MCP03 in n.owasp_tags
        )
        if not attack_paths and not trifectas:
            cve_count = sum(len(n.cves) for n in self.graph.nodes)
            score = min(25, cve_count * 8)
            if poisoned_count:
                score = max(score, 78)
        else:
            max_path_risk = max((p.risk_score for p in attack_paths), default=0.0)
            path_volume_bonus = min(15.0, len(attack_paths) * 2.5)
            trifecta_bonus = min(28.0, len(trifectas) * 22.0)
            poison_bonus = min(25.0, poisoned_count * 20.0)
            raw = max_path_risk * 0.78 + path_volume_bonus + trifecta_bonus + poison_bonus
            if trifectas:
                raw = max(raw, 82.0)
            if poisoned_count:
                raw = max(raw, 78.0)
            score = int(round(min(100.0, raw)))

        if score >= 80:
            level = "Critical"
        elif score >= 60:
            level = "High"
        elif score >= 30:
            level = "Medium"
        else:
            level = "Low"
        return score, level

    def run_audit(self) -> AuditReport:
        start = time.perf_counter()

        violations = validate_graph_invariants(self.graph)
        invariants_passed = not any(v.severity == "error" for v in violations)

        attack_paths = self.enumerate_attack_paths()
        trifectas = self.detect_lethal_trifectas()
        chokepoints = self.find_optimal_chokepoints(attack_paths)
        betweenness = self.compute_betweenness()

        owasp_counts: Counter[str] = Counter()
        for path in attack_paths:
            for tag in path.owasp_tags:
                owasp_counts[tag.value] += 1
        for node in self.graph.nodes:
            if OwaspTag.MCP03 in node.owasp_tags:
                owasp_counts[OwaspTag.MCP03.value] += 1
        if trifectas:
            owasp_counts[OwaspTag.ASI01.value] += len(trifectas)

        global_score, risk_level = self._compute_global_risk_score(
            attack_paths, trifectas
        )
        hop_depths = [p.hop_count for p in attack_paths]

        elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)

        return AuditReport(
            graph_name=self.graph.name,
            global_risk_score=global_score,
            risk_level=risk_level,
            total_attack_paths=len(attack_paths),
            shortest_hop_depth=min(hop_depths) if hop_depths else None,
            longest_hop_depth=max(hop_depths) if hop_depths else None,
            attack_paths=attack_paths,
            lethal_trifectas=trifectas,
            chokepoints=chokepoints,
            betweenness_top_nodes=betweenness,
            owasp_summary=dict(owasp_counts.most_common()),
            invariants_passed=invariants_passed,
            invariant_violations=violations,
            computation_ms=elapsed_ms,
        )

    def apply_what_if(
        self, actions: list[WhatIfAction]
    ) -> tuple[SecurityGraph, AuditReport]:
        cloned = self.graph.model_copy(deep=True)
        edges_by_id = {e.id: e for e in cloned.edges}

        for act in actions:
            if act.edge_id not in edges_by_id:
                raise ValueError(f"Unknown edge ID in What-If action: '{act.edge_id}'")
            edge = edges_by_id[act.edge_id]
            if act.action == "revoke":
                edge.revoked = True
            elif act.action == "restore":
                edge.revoked = False
            elif act.action == "add_hitl":
                edge.has_hitl_gate = True
            elif act.action == "remove_hitl":
                edge.has_hitl_gate = False

        updated_engine = SecurityGraphEngine(cloned)
        return cloned, updated_engine.run_audit()
