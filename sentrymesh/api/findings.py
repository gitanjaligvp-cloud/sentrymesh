"""Findings, Assets, and Graph API router."""

import json
from typing import Optional

from fastapi import APIRouter, Depends, Query

from sentrymesh.auth import get_current_user
from sentrymesh.db import get_db

router = APIRouter(tags=["findings-assets-graph"])


@router.get("/findings")
def list_findings(
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
    asset_id: Optional[str] = Query(None),
    current_user: dict = Depends(get_current_user),
):
    """List findings with optional filtering."""
    query = """
        SELECT f.*, a.name AS asset_name, a.namespace AS asset_namespace, a.asset_type
        FROM findings f
        JOIN assets a ON f.asset_id = a.id
        WHERE 1=1
    """
    params = []
    if severity:
        query += " AND f.severity = ?"
        params.append(severity.lower())
    if source:
        query += " AND f.source = ?"
        params.append(source.lower())
    if asset_id:
        query += " AND f.asset_id = ?"
        params.append(asset_id)

    query += " ORDER BY f.detected_at DESC LIMIT 200;"

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        for r in rows:
            if isinstance(r.get("detail"), str):
                r["detail"] = json.loads(r["detail"])
        return rows


@router.get("/assets")
def list_assets(current_user: dict = Depends(get_current_user)):
    """List all discovered Kubernetes assets."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM assets ORDER BY asset_type, name ASC;")
        return cursor.fetchall()


@router.get("/graph")
def get_graph(current_user: dict = Depends(get_current_user)):
    """Return nodes and edges formatted for interactive visualization (vis-network)."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT gn.id, gn.node_type, gn.asset_id, gn.finding_id,
                   a.name AS asset_name, a.asset_type, a.namespace,
                   f.severity, f.raw_score, f.detail
            FROM graph_nodes gn
            LEFT JOIN assets a ON gn.asset_id = a.id
            LEFT JOIN findings f ON gn.finding_id = f.id;
            """
        )
        node_rows = cursor.fetchall()

        vis_nodes = []
        for r in node_rows:
            label = r["asset_name"] or "Node"
            group = "asset"
            if r["finding_id"]:
                group = "finding"
                detail = json.loads(r["detail"]) if isinstance(r["detail"], str) else (r["detail"] or {})
                cve = detail.get("cve_id") or detail.get("control_id") or "Finding"
                label = f"{cve}\n({r['severity']})"

            vis_nodes.append({
                "id": r["id"],
                "label": label,
                "group": r["asset_type"] or group,
                "title": f"Type: {r['node_type']}\nID: {r['id']}",
            })

        cursor.execute("SELECT id, source_node_id, target_node_id, relation_type FROM graph_edges;")
        edge_rows = cursor.fetchall()

        vis_edges = []
        for r in edge_rows:
            vis_edges.append({
                "id": r["id"],
                "from": r["source_node_id"],
                "to": r["target_node_id"],
                "label": r["relation_type"],
                "arrows": "to",
            })

        return {
            "nodes": vis_nodes,
            "edges": vis_edges,
        }
