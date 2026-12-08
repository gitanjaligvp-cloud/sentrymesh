"""Alerting pipeline inserting alerts with template explanations and dispatching optional webhooks."""

import json
import logging
import sqlite3
from typing import Optional

import requests

from sentrymesh.config import get_settings
from sentrymesh.db import now_utc_iso
from sentrymesh.models.alert import Alert
from sentrymesh.models.attack_path import AttackPath
from sentrymesh.models.finding import Finding

logger = logging.getLogger("sentrymesh.alerting")


def send_webhook_alert(alert: Alert, webhook_url: Optional[str] = None, conn: Optional[sqlite3.Connection] = None) -> bool:
    """Dispatch webhook alert with timeout; never raises errors to caller."""
    url = webhook_url or get_settings().webhook_url
    if not url:
        alert.delivery_status = "skipped"
        if conn is not None:
            alert.save(conn)
        return True

    payload = {
        "alert_id": alert.id,
        "attack_path_id": alert.attack_path_id,
        "finding_id": alert.finding_id,
        "severity": alert.severity,
        "message": alert.message,
        "created_at": alert.created_at,
    }
    try:
        resp = requests.post(url, json=payload, timeout=3.0)
        if resp.status_code < 300:
            alert.mark_delivered(conn)
            return True
        else:
            alert.mark_delivery_failed(f"HTTP {resp.status_code}", conn)
            return False
    except Exception as e:
        logger.warning(f"Webhook delivery failed for alert {alert.id}: {e}")
        alert.mark_delivery_failed(str(e), conn)
        return False


def raise_attack_path_alert(
    path: AttackPath,
    is_escalated: bool,
    conn: sqlite3.Connection,
) -> Alert:
    """Insert an alert for an attack path first, then dispatch optional webhook."""
    settings = get_settings()
    severity = "critical" if path.risk_score >= 8.5 else "high" if path.risk_score >= 7.0 else "medium"

    prefix = "ESCALATED: " if is_escalated else ""
    msg = (
        f"{prefix}Attack path detected ({path.evidence_level.upper()}) - Risk Score: {path.risk_score}. "
        f"Affects primary asset {path.primary_asset_id}."
    )

    alert = Alert.raise_for_path(
        path=path,
        message=msg,
        severity=severity,
        channel="webhook",
        conn=conn,
    )

    # Dispatch webhook asynchronously or with short timeout
    send_webhook_alert(alert, settings.webhook_url, conn)
    return alert


def raise_finding_alert(
    finding: Finding,
    conn: sqlite3.Connection,
) -> Alert:
    """Insert an alert for a critical standalone finding."""
    settings = get_settings()
    cve_id = finding.detail.get("cve_id") or finding.detail.get("control_id") or ""
    msg = f"Critical standalone finding: {finding.finding_type.upper()} {cve_id} (Score: {finding.raw_score})"

    alert = Alert.raise_for_finding(
        finding=finding,
        message=msg,
        channel="webhook",
        conn=conn,
    )
    send_webhook_alert(alert, settings.webhook_url, conn)
    return alert
