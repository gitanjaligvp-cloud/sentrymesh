"""Correlation Rule Engine evaluating rules R1 to R7 against the NetworkX dependency graph

and forming ordered AttackPaths with fingerprints and risk scoring.
"""

from datetime import datetime, timezone
import hashlib
import json
import sqlite3
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid

import networkx as nx

from sentrymesh.config import get_settings
from sentrymesh.db import now_utc_iso
from sentrymesh.models.asset import Asset
from sentrymesh.models.attack_path import AttackPath
from sentrymesh.models.attack_path_edge import AttackPathEdge
from sentrymesh.models.attack_path_technique import AttackPathTechnique
from sentrymesh.models.correlation_rule import CorrelationRule
from sentrymesh.models.finding import Finding
from sentrymesh.models.graph_edge import GraphEdge
from sentrymesh.models.graph_node import GraphNode
from sentrymesh.models.mitre_technique import MitreTechnique
from sentrymesh.rules.scoring import (
    EXPOSURE_SCORES,
    PRIVILEGE_SCORES,
    calculate_risk_score,
)
from sentrymesh.rules.techniques import get_techniques_for_rule


class RuleEngine:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.settings = get_settings()

    def _get_rule_by_code(self, code: str) -> Optional[CorrelationRule]:
        """Fetch correlation rule record by its code."""
        return CorrelationRule.find_by_code(code, self.conn)

    def _get_worst_vulnerability_for_workload(
        self,
        G: nx.DiGraph,
        wl_node_id: str,
    ) -> Optional[Tuple[str, float, Dict[str, Any], str]]:
        """Find the single worst CVE affecting the given workload node in the graph.

        Returns (finding_node_id, raw_score, finding_detail, edge_id) or None.
        """
        worst_cve = None
        max_score = -1.0

        # Incoming edges to workload node
        for u, v, data in G.in_edges(wl_node_id, data=True):
            node_attrs = G.nodes[u]
            if node_attrs.get("finding_type") == "cve":
                score = float(node_attrs.get("raw_score", 0.0))
                if score > max_score:
                    max_score = score
                    worst_cve = (u, score, node_attrs.get("detail", {}), data.get("edge_id"))

        return worst_cve

    def match_r1(
        self,
        G: nx.DiGraph,
        inventory_data: Dict[str, Any],
    ) -> List[AttackPath]:
        """R1: Internet-exposed workload with critical or high CVE. Technique T1190."""
        paths = []
        rule = self._get_rule_by_code("R1")
        if not rule:
            return []

        workloads = {wl["name"]: wl for wl in inventory_data.get("workloads", [])}

        for node_id, attrs in G.nodes(data=True):
            if attrs.get("asset_type") == "workload":
                wl_name = attrs.get("name")
                wl_data = workloads.get(wl_name, {})
                exp_info = wl_data.get("exposure", {})
                is_exposed = exp_info.get("is_exposed", False) or exp_info.get("type") in ("LoadBalancer", "NodePort", "hostNetwork")

                if is_exposed:
                    worst_vuln = self._get_worst_vulnerability_for_workload(G, node_id)
                    if worst_vuln and worst_vuln[1] >= 7.0:  # High (7.0+) or Critical
                        f_node_id, max_cvss, f_detail, edge_id = worst_vuln
                        exposure_score = 10.0 if exp_info.get("type") in ("LoadBalancer", "hostNetwork") else 8.0
                        privilege_score = 1.0  # Base standard user

                        edge_keys = [f"edge:{edge_id}"]
                        asset_ids = [attrs["asset_id"]]

                        fingerprint = AttackPath.compute_fingerprint_static("R1", asset_ids, edge_keys)
                        breakdown = calculate_risk_score(
                            max_cvss=max_cvss,
                            exposure=exposure_score,
                            privilege=privilege_score,
                            hop_count=len(edge_keys),
                            evidence_level="potential",
                        )

                        path = AttackPath(
                            id=str(uuid.uuid4()),
                            rule_id=rule.id,
                            primary_asset_id=attrs["asset_id"],
                            fingerprint=fingerprint,
                            evidence_level="potential",
                            risk_score=breakdown["final_score"],
                            score_breakdown=breakdown,
                            status="open",
                            created_at=now_utc_iso(),
                            updated_at=now_utc_iso(),
                        )
                        paths.append((path, [edge_id], get_techniques_for_rule("R1")))

        return paths

    def match_r2(
        self,
        G: nx.DiGraph,
        inventory_data: Dict[str, Any],
    ) -> List[AttackPath]:
        """R2: Vulnerable workload that is privileged or allows privilege escalation. T1611."""
        paths = []
        rule = self._get_rule_by_code("R2")
        if not rule:
            return []

        workloads = {wl["name"]: wl for wl in inventory_data.get("workloads", [])}

        for node_id, attrs in G.nodes(data=True):
            if attrs.get("asset_type") == "workload":
                wl_name = attrs.get("name")
                wl_data = workloads.get(wl_name, {})
                sec = wl_data.get("security_context", {})
                is_priv = sec.get("privileged", False) or sec.get("allow_privilege_escalation", False)

                # Check if Kubescape flagged privileged container
                if not is_priv:
                    for u, v, data in G.in_edges(node_id, data=True):
                        det = G.nodes[u].get("detail", {})
                        if det.get("control_id") in ("C-0057", "C-0012") or "privileged" in det.get("control_name", "").lower():
                            is_priv = True
                            break

                if is_priv:
                    worst_vuln = self._get_worst_vulnerability_for_workload(G, node_id)
                    if worst_vuln and worst_vuln[1] >= 5.0:  # Vulnerable workload
                        f_node_id, max_cvss, f_detail, edge_id = worst_vuln
                        exposure_score = 3.0  # ClusterIP default
                        privilege_score = 9.0 if sec.get("privileged") else 7.0

                        edge_keys = [f"edge:{edge_id}"]
                        asset_ids = [attrs["asset_id"]]

                        fingerprint = AttackPath.compute_fingerprint_static("R2", asset_ids, edge_keys)
                        breakdown = calculate_risk_score(
                            max_cvss=max_cvss,
                            exposure=exposure_score,
                            privilege=privilege_score,
                            hop_count=len(edge_keys),
                            evidence_level="potential",
                        )

                        path = AttackPath(
                            id=str(uuid.uuid4()),
                            rule_id=rule.id,
                            primary_asset_id=attrs["asset_id"],
                            fingerprint=fingerprint,
                            evidence_level="potential",
                            risk_score=breakdown["final_score"],
                            score_breakdown=breakdown,
                            status="open",
                            created_at=now_utc_iso(),
                            updated_at=now_utc_iso(),
                        )
                        paths.append((path, [edge_id], get_techniques_for_rule("R2")))

        return paths

    def match_r3(
        self,
        G: nx.DiGraph,
        inventory_data: Dict[str, Any],
    ) -> List[AttackPath]:
        """R3: Vulnerable workload whose service account is bound to cluster-admin or wildcard role. T1078."""
        paths = []
        rule = self._get_rule_by_code("R3")
        if not rule:
            return []

        for node_id, attrs in G.nodes(data=True):
            if attrs.get("asset_type") == "workload":
                worst_vuln = self._get_worst_vulnerability_for_workload(G, node_id)
                if not worst_vuln or worst_vuln[1] < 5.0:
                    continue

                f_node_id, max_cvss, f_detail, f_edge_id = worst_vuln

                # Traverse: Workload -> ServiceAccount -> Role
                for _, sa_id, sa_edge_data in G.out_edges(node_id, data=True):
                    if sa_edge_data.get("relation_type") == "uses_service_account":
                        for _, role_id, role_edge_data in G.out_edges(sa_id, data=True):
                            if role_edge_data.get("relation_type") == "bound_to_role":
                                role_name = G.nodes[role_id].get("name", "")
                                if "cluster-admin" in role_name or "wildcard" in role_name:
                                    # Found match!
                                    edges = [f_edge_id, sa_edge_data["edge_id"], role_edge_data["edge_id"]]
                                    edge_keys = [f"edge:{e}" for e in edges]
                                    asset_ids = [attrs["asset_id"], G.nodes[sa_id]["asset_id"], G.nodes[role_id]["asset_id"]]

                                    fingerprint = AttackPath.compute_fingerprint_static("R3", asset_ids, edge_keys)
                                    breakdown = calculate_risk_score(
                                        max_cvss=max_cvss,
                                        exposure=3.0,
                                        privilege=10.0,
                                        hop_count=len(edges),
                                        evidence_level="potential",
                                    )

                                    path = AttackPath(
                                        id=str(uuid.uuid4()),
                                        rule_id=rule.id,
                                        primary_asset_id=attrs["asset_id"],
                                        fingerprint=fingerprint,
                                        evidence_level="potential",
                                        risk_score=breakdown["final_score"],
                                        score_breakdown=breakdown,
                                        status="open",
                                        created_at=now_utc_iso(),
                                        updated_at=now_utc_iso(),
                                    )
                                    paths.append((path, edges, get_techniques_for_rule("R3")))

        return paths

    def match_r4(
        self,
        G: nx.DiGraph,
        inventory_data: Dict[str, Any],
    ) -> List[AttackPath]:
        """R4: Vulnerable workload with a hostPath or runtime socket mount. T1611."""
        paths = []
        rule = self._get_rule_by_code("R4")
        if not rule:
            return []

        workloads = {wl["name"]: wl for wl in inventory_data.get("workloads", [])}

        for node_id, attrs in G.nodes(data=True):
            if attrs.get("asset_type") == "workload":
                wl_name = attrs.get("name")
                wl_data = workloads.get(wl_name, {})
                vols = wl_data.get("volumes", [])
                has_host_mount = any("hostPath" in v for v in vols)

                # Check if Kubescape flagged hostPath mount
                if not has_host_mount:
                    for u, v, data in G.in_edges(node_id, data=True):
                        det = G.nodes[u].get("detail", {})
                        if det.get("control_id") == "C-0048" or "hostpath" in det.get("control_name", "").lower():
                            has_host_mount = True
                            break

                if has_host_mount:
                    worst_vuln = self._get_worst_vulnerability_for_workload(G, node_id)
                    if worst_vuln and worst_vuln[1] >= 5.0:
                        f_node_id, max_cvss, f_detail, edge_id = worst_vuln
                        exposure_score = 3.0
                        privilege_score = 10.0 if any("docker.sock" in str(v) for v in vols) else 5.0

                        edge_keys = [f"edge:{edge_id}"]
                        asset_ids = [attrs["asset_id"]]

                        fingerprint = AttackPath.compute_fingerprint_static("R4", asset_ids, edge_keys)
                        breakdown = calculate_risk_score(
                            max_cvss=max_cvss,
                            exposure=exposure_score,
                            privilege=privilege_score,
                            hop_count=len(edge_keys),
                            evidence_level="potential",
                        )

                        path = AttackPath(
                            id=str(uuid.uuid4()),
                            rule_id=rule.id,
                            primary_asset_id=attrs["asset_id"],
                            fingerprint=fingerprint,
                            evidence_level="potential",
                            risk_score=breakdown["final_score"],
                            score_breakdown=breakdown,
                            status="open",
                            created_at=now_utc_iso(),
                            updated_at=now_utc_iso(),
                        )
                        paths.append((path, [edge_id], get_techniques_for_rule("R4")))

        return paths

    def match_r5(
        self,
        G: nx.DiGraph,
        inventory_data: Dict[str, Any],
    ) -> List[AttackPath]:
        """R5: Workload whose service account can read secrets or create pods. T1552."""
        paths = []
        rule = self._get_rule_by_code("R5")
        if not rule:
            return []

        # Find roles that allow secrets read or pod creation
        powerful_roles = set()
        for role in inventory_data.get("roles", []):
            for r_rule in role.get("rules", []):
                resources = r_rule.get("resources", [])
                verbs = r_rule.get("verbs", [])
                if ("secrets" in resources and any(v in ("get", "list", "*") for v in verbs)) or \
                   ("pods" in resources and any(v in ("create", "*") for v in verbs)):
                    powerful_roles.add(role["name"])

        for node_id, attrs in G.nodes(data=True):
            if attrs.get("asset_type") == "workload":
                worst_vuln = self._get_worst_vulnerability_for_workload(G, node_id)
                if not worst_vuln or worst_vuln[1] < 5.0:
                    continue

                f_node_id, max_cvss, f_detail, f_edge_id = worst_vuln

                # Traverse: Workload -> ServiceAccount -> Role
                for _, sa_id, sa_edge_data in G.out_edges(node_id, data=True):
                    if sa_edge_data.get("relation_type") == "uses_service_account":
                        for _, role_id, role_edge_data in G.out_edges(sa_id, data=True):
                            if role_edge_data.get("relation_type") == "bound_to_role":
                                role_name = G.nodes[role_id].get("name", "")
                                if role_name in powerful_roles:
                                    edges = [f_edge_id, sa_edge_data["edge_id"], role_edge_data["edge_id"]]
                                    edge_keys = [f"edge:{e}" for e in edges]
                                    asset_ids = [attrs["asset_id"], G.nodes[sa_id]["asset_id"], G.nodes[role_id]["asset_id"]]

                                    fingerprint = AttackPath.compute_fingerprint_static("R5", asset_ids, edge_keys)
                                    breakdown = calculate_risk_score(
                                        max_cvss=max_cvss,
                                        exposure=3.0,
                                        privilege=6.0,
                                        hop_count=len(edges),
                                        evidence_level="potential",
                                    )

                                    path = AttackPath(
                                        id=str(uuid.uuid4()),
                                        rule_id=rule.id,
                                        primary_asset_id=attrs["asset_id"],
                                        fingerprint=fingerprint,
                                        evidence_level="potential",
                                        risk_score=breakdown["final_score"],
                                        score_breakdown=breakdown,
                                        status="open",
                                        created_at=now_utc_iso(),
                                        updated_at=now_utc_iso(),
                                    )
                                    paths.append((path, edges, get_techniques_for_rule("R5")))

        return paths

    def match_runtime_r6(
        self,
        events: List[Finding],
        pod_asset: Asset,
    ) -> Optional[Tuple[AttackPath, List[str], List[str]]]:
        """R6: Shell or exec in a pod followed by service account token read within window. T1609 then T1552."""
        rule = self._get_rule_by_code("R6")
        if not rule:
            return None

        # Sort events by timestamp
        sorted_events = sorted(events, key=lambda e: e.event_time or e.detected_at or "")
        has_exec = False
        has_token = False

        for ev in sorted_events:
            ev_type = ev.detail.get("event_type") or ev.detail.get("action")
            if ev_type == "exec":
                has_exec = True
            elif ev_type == "token_read" and has_exec:
                has_token = True
                break

        if has_exec and has_token:
            edge_keys = ["runtime:exec", "runtime:token_read"]
            asset_ids = [pod_asset.id]
            fingerprint = AttackPath.compute_fingerprint_static("R6", asset_ids, edge_keys)
            breakdown = calculate_risk_score(
                max_cvss=8.5,
                exposure=5.0,
                privilege=8.0,
                hop_count=2,
                evidence_level="confirmed",
            )
            path = AttackPath(
                id=str(uuid.uuid4()),
                rule_id=rule.id,
                primary_asset_id=pod_asset.id,
                fingerprint=fingerprint,
                evidence_level="confirmed",
                risk_score=breakdown["final_score"],
                score_breakdown=breakdown,
                status="open",
                created_at=now_utc_iso(),
                updated_at=now_utc_iso(),
            )
            return path, [], get_techniques_for_rule("R6")
        return None

    def match_runtime_r7(
        self,
        events: List[Finding],
        pod_asset: Asset,
    ) -> Optional[Tuple[AttackPath, List[str], List[str]]]:
        """R7: Token read followed by secret read or pod create through the API. T1552 then T1610."""
        rule = self._get_rule_by_code("R7")
        if not rule:
            return None

        sorted_events = sorted(events, key=lambda e: e.event_time or e.detected_at or "")
        has_token = False
        has_next_step = False

        for ev in sorted_events:
            ev_type = ev.detail.get("event_type") or ev.detail.get("action")
            if ev_type == "token_read":
                has_token = True
            elif ev_type in ("secret_read", "pod_create") and has_token:
                has_next_step = True
                break

        if has_token and has_next_step:
            edge_keys = ["runtime:token_read", "runtime:api_action"]
            asset_ids = [pod_asset.id]
            fingerprint = AttackPath.compute_fingerprint_static("R7", asset_ids, edge_keys)
            breakdown = calculate_risk_score(
                max_cvss=9.0,
                exposure=5.0,
                privilege=9.0,
                hop_count=2,
                evidence_level="confirmed",
            )
            path = AttackPath(
                id=str(uuid.uuid4()),
                rule_id=rule.id,
                primary_asset_id=pod_asset.id,
                fingerprint=fingerprint,
                evidence_level="confirmed",
                risk_score=breakdown["final_score"],
                score_breakdown=breakdown,
                status="open",
                created_at=now_utc_iso(),
                updated_at=now_utc_iso(),
            )
            return path, [], get_techniques_for_rule("R7")
        return None

    def evaluate_static_rules(
        self,
        G: nx.DiGraph,
        inventory_data: Dict[str, Any],
    ) -> List[Tuple[AttackPath, List[str], List[str]]]:
        """Evaluate all static rules R1 to R5."""
        all_paths: List[Tuple[AttackPath, List[str], List[str]]] = []
        all_paths.extend(self.match_r1(G, inventory_data))
        all_paths.extend(self.match_r2(G, inventory_data))
        all_paths.extend(self.match_r3(G, inventory_data))
        all_paths.extend(self.match_r4(G, inventory_data))
        all_paths.extend(self.match_r5(G, inventory_data))
        return all_paths

    def persist_attack_paths(
        self,
        matched_paths: List[Tuple[AttackPath, List[str], List[str]]],
    ) -> List[Tuple[AttackPath, bool]]:
        """Persist or update attack paths in database with lifecycle handling.

        Returns list of (path, is_new_or_changed) tuples.
        """
        results: List[Tuple[AttackPath, bool]] = []
        cursor = self.conn.cursor()

        for path, edge_ids, technique_ids in matched_paths:
            existing = AttackPath.find_by_fingerprint(path.fingerprint, self.conn)
            if existing and existing.status != "suppressed":
                # Path exists and is unchanged
                existing.touch(now_utc_iso(), self.conn)
                # Reopen if it was resolved
                if existing.status == "resolved":
                    existing.reopen(self.conn)
                    results.append((existing, True))
                else:
                    results.append((existing, False))
            else:
                # New or previously suppressed path
                path.save(self.conn)

                # Save ordered edges
                for idx, edge_id in enumerate(edge_ids, start=1):
                    AttackPathEdge(
                        attack_path_id=path.id,
                        graph_edge_id=edge_id,
                        step_order=idx,
                    ).save(self.conn)

                # Save technique mappings
                for tech_id in technique_ids:
                    tech = MitreTechnique.find_by_id(tech_id, self.conn)
                    if tech:
                        AttackPathTechnique.link(path, tech, self.conn)

                results.append((path, True))

        self.conn.commit()
        return results
