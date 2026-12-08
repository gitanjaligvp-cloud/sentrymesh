"""Attack paths router for querying and managing identified attack paths."""

import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from sentrymesh.auth import get_current_user, require_admin
from sentrymesh.db import get_db
from sentrymesh.models.attack_path import AttackPath
from sentrymesh.models.llm_explanation import LLMExplanation

router = APIRouter(prefix="/paths", tags=["paths"])


@router.get("")
def list_paths(
    status: Optional[str] = Query(None, description="Filter by status: open, resolved, suppressed"),
    evidence_level: Optional[str] = Query(None, description="Filter by level: potential, corroborated, confirmed"),
    min_score: Optional[float] = Query(None, description="Filter by minimum risk score"),
    current_user: dict = Depends(get_current_user),
):
    """List attack paths with optional filtering and joined primary asset details."""
    query = """
        SELECT ap.*, cr.rule_code, cr.rule_name,
               a.name AS primary_asset_name, a.namespace AS primary_asset_namespace, a.asset_type AS primary_asset_type
        FROM attack_paths ap
        JOIN correlation_rules cr ON ap.rule_id = cr.id
        JOIN assets a ON ap.primary_asset_id = a.id
        WHERE 1=1
    """
    params = []
    if status:
        query += " AND ap.status = ?"
        params.append(status.lower())
    if evidence_level:
        query += " AND ap.evidence_level = ?"
        params.append(evidence_level.lower())
    if min_score is not None:
        query += " AND ap.risk_score >= ?"
        params.append(min_score)

    query += " ORDER BY ap.risk_score DESC, ap.updated_at DESC;"

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        results = []
        for r in rows:
            breakdown = json.loads(r["score_breakdown"]) if isinstance(r["score_breakdown"], str) else r["score_breakdown"]
            results.append({
                **r,
                "score_breakdown": breakdown,
            })
        return results


@router.get("/{path_id}")
def get_path_detail(path_id: str, current_user: dict = Depends(get_current_user)):
    """Get complete detail for an attack path including ordered steps, techniques, explanation, and alerts."""
    with get_db() as conn:
        path = AttackPath.find_by_id(path_id, conn)
        if not path:
            raise HTTPException(status_code=404, detail="Attack path not found")

        # Ordered steps
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT ape.step_order, ge.relation_type, ge.confidence,
                   sn.node_type AS source_type, sn.asset_id AS source_asset_id, sn.finding_id AS source_finding_id,
                   sa.name AS source_asset_name, sa.namespace AS source_asset_namespace,
                   sf.severity AS source_finding_severity, sf.finding_type AS source_finding_type,
                   sf.detail AS source_finding_detail,
                   tn.node_type AS target_type, tn.asset_id AS target_asset_id, tn.finding_id AS target_finding_id,
                   ta.name AS target_asset_name, ta.namespace AS target_asset_namespace,
                   tf.severity AS target_finding_severity, tf.finding_type AS target_finding_type,
                   tf.detail AS target_finding_detail
            FROM attack_path_edges ape
            JOIN graph_edges ge ON ape.graph_edge_id = ge.id
            JOIN graph_nodes sn ON ge.source_node_id = sn.id
            LEFT JOIN assets sa ON sn.asset_id = sa.id
            LEFT JOIN findings sf ON sn.finding_id = sf.id
            JOIN graph_nodes tn ON ge.target_node_id = tn.id
            LEFT JOIN assets ta ON tn.asset_id = ta.id
            LEFT JOIN findings tf ON tn.finding_id = tf.id
            WHERE ape.attack_path_id = ?
            ORDER BY ape.step_order ASC;
            """,
            (path_id,),
        )
        steps = cursor.fetchall()

        # Techniques
        techniques = [t.to_dict() for t in path.map_techniques(conn)]

        # Latest LLM explanation
        explanation = LLMExplanation.find_by_path_id(path_id, conn)

        # Associated alerts
        cursor.execute("SELECT * FROM alerts WHERE attack_path_id = ? ORDER BY created_at DESC;", (path_id,))
        alerts = cursor.fetchall()

        rule = conn.execute(
            "SELECT rule_code, rule_name FROM correlation_rules WHERE id = ?;", (path.rule_id,)
        ).fetchone() or {}
        for st in steps:
            src = st["source_asset_name"] or ("finding " + str(st["source_finding_id"] or "")[:8])
            tgt = st["target_asset_name"] or ("finding " + str(st["target_finding_id"] or "")[:8])
            st["description"] = f"{src} -[{st['relation_type']}]-> {tgt}"
            # Every displayed graph edge carries traceable evidence. Structural edges cite
            # the exact Kubernetes objects/relationship collected; finding edges cite the
            # persisted scanner finding. This is evidence metadata, not a claim of exploit.
            evidence = [{
                "type": "kubernetes_relationship",
                "source": {"name": st["source_asset_name"], "namespace": st["source_asset_namespace"], "node_type": st["source_type"]},
                "target": {"name": st["target_asset_name"], "namespace": st["target_asset_namespace"], "node_type": st["target_type"]},
                "relationship": st["relation_type"],
                "basis": "Collected Kubernetes inventory and persisted graph edge; validate against the named objects in the cluster.",
            }]
            for side in ("source", "target"):
                fid = st.get(f"{side}_finding_id")
                raw_detail = st.get(f"{side}_finding_detail")
                if fid:
                    try:
                        detail = json.loads(raw_detail) if isinstance(raw_detail, str) else (raw_detail or {})
                    except (TypeError, json.JSONDecodeError):
                        detail = {}
                    evidence.append({
                        "type": "scanner_finding", "finding_id": fid,
                        "finding_type": st.get(f"{side}_finding_type"),
                        "severity": st.get(f"{side}_finding_severity"),
                        "detail": detail,
                    })
            st["evidence"] = evidence

        return {
            **path.to_dict(),
            "rule_code": rule.get("rule_code"),
            "rule_name": rule.get("rule_name"),
            "steps": steps,
            "techniques": techniques,
            "explanation": explanation.to_dict() if explanation else None,
            "alerts": alerts,
        }


@router.post("/{path_id}/suppress")
def suppress_path(path_id: str, current_user: dict = Depends(require_admin)):
    """Mark an attack path as suppressed."""
    with get_db() as conn:
        path = AttackPath.find_by_id(path_id, conn)
        if not path:
            raise HTTPException(status_code=404, detail="Attack path not found")
        path.suppress(conn)
        return {"status": "suppressed", "path_id": path_id}
