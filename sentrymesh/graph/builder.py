"""GraphBuilder constructs the Kubernetes security dependency graph in NetworkX

and persists structural nodes and edges into SQLite.
"""

import json
import sqlite3
from typing import Any, Dict, List, Optional, Set, Tuple
import uuid

import networkx as nx

from sentrymesh.config import get_settings
from sentrymesh.models.asset import Asset
from sentrymesh.models.finding import Finding
from sentrymesh.models.graph_edge import GraphEdge
from sentrymesh.models.graph_node import GraphNode


SEVERITY_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class GraphBuilder:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.settings = get_settings()

    def is_severity_eligible(self, severity: str) -> bool:
        """Check if finding severity meets or exceeds SM_GRAPH_MIN_SEVERITY."""
        min_sev = self.settings.graph_min_severity.lower()
        min_rank = SEVERITY_ORDER.get(min_sev, 3)
        finding_rank = SEVERITY_ORDER.get(severity.lower(), 1)
        return finding_rank >= min_rank

    def build_from_scan(
        self,
        inventory_data: Dict[str, Any],
        findings: List[Finding],
    ) -> nx.DiGraph:
        """Construct graph nodes and structural edges from inventory and findings,

        persist them into SQLite, and return a loaded NetworkX DiGraph.
        """
        cursor = self.conn.cursor()

        # Cache existing asset records
        cursor.execute("SELECT * FROM assets;")
        asset_rows = cursor.fetchall()
        asset_map: Dict[str, Asset] = {row["id"]: Asset(**row) for row in asset_rows}

        # Index assets by join keys
        # 1. image digest / name
        image_assets_by_digest: Dict[str, Asset] = {}
        # 2. workload by (namespace, name)
        workload_assets_by_name: Dict[Tuple[str, str], Asset] = {}
        # 3. service account by (namespace, name)
        sa_assets_by_name: Dict[Tuple[str, str], Asset] = {}
        # 4. node by name
        node_assets_by_name: Dict[str, Asset] = {}
        # 5. namespace by name
        ns_assets_by_name: Dict[str, Asset] = {}
        # 6. role by (namespace, name)
        role_assets_by_name: Dict[Tuple[Optional[str], str], Asset] = {}

        for a in asset_map.values():
            if a.asset_type == "image":
                if a.image_digest:
                    image_assets_by_digest[a.image_digest] = a
                image_assets_by_digest[a.name] = a
            elif a.asset_type == "workload":
                workload_assets_by_name[(a.namespace or "default", a.name)] = a
            elif a.asset_type == "service_account":
                sa_assets_by_name[(a.namespace or "default", a.name)] = a
            elif a.asset_type == "node":
                node_assets_by_name[a.name] = a
            elif a.asset_type == "namespace":
                ns_assets_by_name[a.name] = a
            elif a.asset_type == "role":
                role_assets_by_name[(a.namespace, a.name)] = a
                role_assets_by_name[(None, a.name)] = a

        # 1. Upsert GraphNodes for all assets
        asset_node_map: Dict[str, GraphNode] = {}
        for a_id, asset in asset_map.items():
            node = GraphNode(
                id=str(uuid.uuid4()),
                asset_id=a_id,
                finding_id=None,
                node_type=f"asset:{asset.asset_type}",
            ).upsert(self.conn)
            asset_node_map[a_id] = node

        # 2. Upsert GraphNodes for eligible findings (severity >= SM_GRAPH_MIN_SEVERITY)
        finding_node_map: Dict[str, GraphNode] = {}
        for f in findings:
            if self.is_severity_eligible(f.severity):
                node = GraphNode(
                    id=str(uuid.uuid4()),
                    asset_id=None,
                    finding_id=f.id,
                    node_type=f"finding:{f.finding_type}",
                ).upsert(self.conn)
                finding_node_map[f.id] = node

        # 3. Create structural edges
        # Workloads structural relationships
        for wl in inventory_data.get("workloads", []):
            wl_ns = wl.get("namespace", "default")
            wl_name = wl.get("name")
            wl_asset = workload_assets_by_name.get((wl_ns, wl_name))
            if not wl_asset or wl_asset.id not in asset_node_map:
                continue
            wl_node = asset_node_map[wl_asset.id]

            # Workload in namespace
            if wl_ns in ns_assets_by_name:
                ns_asset = ns_assets_by_name[wl_ns]
                if ns_asset.id in asset_node_map:
                    GraphEdge.create(
                        source=wl_node,
                        target=asset_node_map[ns_asset.id],
                        relation="in_namespace",
                        rule_id=None,
                        conn=self.conn,
                    )

            # Workload runs on node
            node_name = wl.get("node_name")
            if node_name and node_name in node_assets_by_name:
                node_asset = node_assets_by_name[node_name]
                if node_asset.id in asset_node_map:
                    GraphEdge.create(
                        source=wl_node,
                        target=asset_node_map[node_asset.id],
                        relation="runs_on_node",
                        rule_id=None,
                        conn=self.conn,
                    )

            # Workload uses service account
            sa_name = wl.get("service_account")
            if sa_name and (wl_ns, sa_name) in sa_assets_by_name:
                sa_asset = sa_assets_by_name[(wl_ns, sa_name)]
                if sa_asset.id in asset_node_map:
                    GraphEdge.create(
                        source=wl_node,
                        target=asset_node_map[sa_asset.id],
                        relation="uses_service_account",
                        rule_id=None,
                        conn=self.conn,
                    )

            # Image runs in workload
            digest = wl.get("image_digest")
            img_tag = wl.get("image")
            img_asset = None
            if digest and digest in image_assets_by_digest:
                img_asset = image_assets_by_digest[digest]
            elif img_tag and img_tag in image_assets_by_digest:
                img_asset = image_assets_by_digest[img_tag]

            if img_asset and img_asset.id in asset_node_map:
                GraphEdge.create(
                    source=asset_node_map[img_asset.id],
                    target=wl_node,
                    relation="runs_in",
                    rule_id=None,
                    conn=self.conn,
                )

        # ServiceAccount bound to Role (from role_bindings)
        for rb in inventory_data.get("role_bindings", []):
            role_ref = rb.get("role_ref", {})
            role_name = role_ref.get("name")
            # Kubernetes RoleBinding can reference a namespaced Role or a ClusterRole;
            # ClusterRoleBinding always references a ClusterRole. Resolve by roleRef.kind
            # and binding namespace, not merely by a possibly duplicated role name.
            binding_ns = rb.get("namespace")
            role_kind = role_ref.get("kind")
            if role_kind == "ClusterRole":
                role_asset = role_assets_by_name.get((None, role_name))
            else:
                role_asset = role_assets_by_name.get((binding_ns, role_name))

            if role_asset and role_asset.id in asset_node_map:
                role_node = asset_node_map[role_asset.id]
                for subj in rb.get("subjects", []):
                    if subj.get("kind") == "ServiceAccount":
                        s_name = subj.get("name")
                        s_ns = subj.get("namespace", "default")
                        sa_asset = sa_assets_by_name.get((s_ns, s_name))
                        if sa_asset and sa_asset.id in asset_node_map:
                            GraphEdge.create(
                                source=asset_node_map[sa_asset.id],
                                target=role_node,
                                relation="bound_to_role",
                                rule_id=None,
                                conn=self.conn,
                            )

        # Finding affects asset
        for f_id, f_node in finding_node_map.items():
            f = next((x for x in findings if x.id == f_id), None)
            if f and f.asset_id in asset_node_map:
                GraphEdge.create(
                    source=f_node,
                    target=asset_node_map[f.asset_id],
                    relation="affects",
                    rule_id=None,
                    conn=self.conn,
                )

        self.conn.commit()
        return self.load_digraph()

    def load_digraph(self) -> nx.DiGraph:
        """Load persisted nodes and edges from SQLite into a NetworkX DiGraph."""
        G = nx.DiGraph()
        cursor = self.conn.cursor()

        # Load nodes
        cursor.execute(
            """
            SELECT gn.id, gn.node_type, gn.asset_id, gn.finding_id,
                   a.name AS asset_name, a.namespace AS asset_namespace, a.asset_type,
                   f.finding_type, f.severity, f.raw_score, f.detail AS finding_detail
            FROM graph_nodes gn
            LEFT JOIN assets a ON gn.asset_id = a.id
            LEFT JOIN findings f ON gn.finding_id = f.id;
            """
        )
        for row in cursor.fetchall():
            detail = {}
            if row["finding_detail"]:
                detail = json.loads(row["finding_detail"]) if isinstance(row["finding_detail"], str) else row["finding_detail"]

            G.add_node(
                row["id"],
                node_type=row["node_type"],
                asset_id=row["asset_id"],
                finding_id=row["finding_id"],
                name=row["asset_name"] or detail.get("cve_id") or detail.get("control_id") or row["id"],
                namespace=row["asset_namespace"],
                asset_type=row["asset_type"],
                finding_type=row["finding_type"],
                severity=row["severity"],
                raw_score=row["raw_score"],
                detail=detail,
            )

        # Load edges
        cursor.execute("SELECT * FROM graph_edges;")
        for row in cursor.fetchall():
            G.add_edge(
                row["source_node_id"],
                row["target_node_id"],
                edge_id=row["id"],
                relation_type=row["relation_type"],
                rule_id=row["rule_id"],
                confidence=row["confidence"],
            )

        return G
