"""Alerts router for viewing and acknowledging security alerts."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from sentrymesh.auth import get_current_user, require_analyst_or_admin
from sentrymesh.db import get_db
from sentrymesh.models.alert import Alert

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("")
def list_alerts(
    severity: Optional[str] = Query(None),
    acknowledged: Optional[bool] = Query(None),
    current_user: dict = Depends(get_current_user),
):
    """List all security alerts with optional filters."""
    query = """
        SELECT a.*, u.email AS acknowledged_by_email
        FROM alerts a
        LEFT JOIN users u ON a.acknowledged_by = u.id
        WHERE 1=1
    """
    params = []
    if severity:
        query += " AND a.severity = ?"
        params.append(severity.lower())
    if acknowledged is not None:
        query += " AND a.acknowledged = ?"
        params.append(1 if acknowledged else 0)

    query += " ORDER BY a.created_at DESC;"

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        return [
            {**r, "acknowledged": bool(r["acknowledged"])}
            for r in rows
        ]


@router.post("/{alert_id}/ack")
def acknowledge_alert(
    alert_id: str,
    current_user: dict = Depends(require_analyst_or_admin),
):
    """Acknowledge an alert (Analyst or Admin)."""
    with get_db() as conn:
        alert = Alert.find_by_id(alert_id, conn)
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        alert.acknowledge(current_user["id"], conn)
        return {"status": "acknowledged", "alert_id": alert_id}
