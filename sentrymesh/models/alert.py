"""Alert domain model representing security alerts raised for attack paths or critical findings."""

from dataclasses import dataclass
import sqlite3
from typing import Optional, TYPE_CHECKING
import uuid

import requests

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.attack_path import AttackPath
    from sentrymesh.models.finding import Finding


@dataclass
class Alert:
    id: str
    attack_path_id: Optional[str]
    finding_id: Optional[str]
    acknowledged_by: Optional[str]
    severity: str
    message: str
    channel: str            # 'webhook', 'dashboard', 'internal'
    delivery_status: str    # 'delivered', 'failed', 'skipped', 'pending'
    acknowledged: bool
    created_at: str

    @classmethod
    def raise_for_path(
        cls,
        path: "AttackPath",
        message: str,
        severity: str = "high",
        channel: str = "webhook",
        conn: Optional[sqlite3.Connection] = None,
    ) -> "Alert":
        """Raise an alert for an attack path."""
        alert = cls(
            id=str(uuid.uuid4()),
            attack_path_id=path.id,
            finding_id=None,
            acknowledged_by=None,
            severity=severity,
            message=message,
            channel=channel,
            delivery_status="pending",
            acknowledged=False,
            created_at=now_utc_iso(),
        )
        if conn is not None:
            alert.save(conn)
        return alert

    @classmethod
    def raise_for_finding(
        cls,
        finding: "Finding",
        message: str,
        channel: str = "webhook",
        conn: Optional[sqlite3.Connection] = None,
    ) -> "Alert":
        """Raise an alert for a standalone critical finding."""
        alert = cls(
            id=str(uuid.uuid4()),
            attack_path_id=None,
            finding_id=finding.id,
            acknowledged_by=None,
            severity=finding.severity,
            message=message,
            channel=channel,
            delivery_status="pending",
            acknowledged=False,
            created_at=now_utc_iso(),
        )
        if conn is not None:
            alert.save(conn)
        return alert

    def send(self, webhook_url: Optional[str] = None, conn: Optional[sqlite3.Connection] = None) -> bool:
        """Send webhook notification if configured. Does not block or raise on failure."""
        if not webhook_url:
            self.delivery_status = "skipped"
            if conn is not None:
                self.save(conn)
            return True

        payload = {
            "alert_id": self.id,
            "attack_path_id": self.attack_path_id,
            "finding_id": self.finding_id,
            "severity": self.severity,
            "message": self.message,
            "created_at": self.created_at,
        }
        try:
            resp = requests.post(webhook_url, json=payload, timeout=3.0)
            if resp.status_code < 300:
                self.mark_delivered(conn)
                return True
            else:
                self.mark_delivery_failed(f"HTTP {resp.status_code}", conn)
                return False
        except Exception as e:
            self.mark_delivery_failed(str(e), conn)
            return False

    def mark_delivered(self, conn: Optional[sqlite3.Connection] = None) -> None:
        """Mark alert delivery as successful."""
        self.delivery_status = "delivered"
        if conn is not None:
            cursor = conn.cursor()
            cursor.execute("UPDATE alerts SET delivery_status = 'delivered' WHERE id = ?;", (self.id,))
            conn.commit()

    def mark_delivery_failed(self, reason: str, conn: Optional[sqlite3.Connection] = None) -> None:
        """Mark alert delivery as failed."""
        self.delivery_status = "failed"
        if conn is not None:
            cursor = conn.cursor()
            cursor.execute("UPDATE alerts SET delivery_status = 'failed' WHERE id = ?;", (self.id,))
            conn.commit()

    def acknowledge(self, user_id: str, conn: sqlite3.Connection) -> None:
        """Mark alert as acknowledged by user."""
        self.acknowledged = True
        self.acknowledged_by = user_id
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE alerts SET acknowledged = 1, acknowledged_by = ? WHERE id = ?;",
            (user_id, self.id),
        )
        conn.commit()

    def save(self, conn: sqlite3.Connection) -> "Alert":
        """Persist alert into database."""
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO alerts (id, attack_path_id, finding_id, acknowledged_by, severity, message, channel, delivery_status, acknowledged, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                self.id,
                self.attack_path_id,
                self.finding_id,
                self.acknowledged_by,
                self.severity,
                self.message,
                self.channel,
                self.delivery_status,
                1 if self.acknowledged else 0,
                self.created_at,
            ),
        )
        conn.commit()
        return self

    @classmethod
    def find_by_id(cls, alert_id: str, conn: sqlite3.Connection) -> Optional["Alert"]:
        """Find alert by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM alerts WHERE id = ?;", (alert_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(
            id=row["id"],
            attack_path_id=row["attack_path_id"],
            finding_id=row["finding_id"],
            acknowledged_by=row["acknowledged_by"],
            severity=row["severity"],
            message=row["message"],
            channel=row["channel"],
            delivery_status=row["delivery_status"],
            acknowledged=bool(row["acknowledged"]),
            created_at=row["created_at"],
        )

    def to_dict(self) -> dict:
        """Convert alert to dictionary."""
        return {
            "id": self.id,
            "attack_path_id": self.attack_path_id,
            "finding_id": self.finding_id,
            "acknowledged_by": self.acknowledged_by,
            "severity": self.severity,
            "message": self.message,
            "channel": self.channel,
            "delivery_status": self.delivery_status,
            "acknowledged": self.acknowledged,
            "created_at": self.created_at,
        }
