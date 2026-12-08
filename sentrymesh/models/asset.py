"""Asset domain model representing Kubernetes resources and images."""

from dataclasses import dataclass
from datetime import datetime, timezone
import sqlite3
from typing import List, Optional, TYPE_CHECKING
import uuid

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.finding import Finding


@dataclass
class Asset:
    id: str
    asset_type: str  # 'image', 'workload', 'service_account', 'role', 'namespace', 'node'
    name: str
    namespace: Optional[str]
    cluster_ref: Optional[str]
    k8s_uid: Optional[str]
    image_digest: Optional[str]
    first_seen: str
    last_seen: str

    def join_key(self) -> str:
        """Compute unique graph join key based on asset type."""
        ns = self.namespace or ""
        cluster = self.cluster_ref or ""
        if self.asset_type == "image":
            return f"image:{self.image_digest or self.name}"
        if self.asset_type == "workload":
            return f"workload:{ns}:{self.name}"
        if self.asset_type == "pod":
            return f"pod:{ns}:{self.name}"
        if self.asset_type == "service_account":
            return f"sa:{ns}:{self.name}"
        if self.asset_type == "role":
            return f"role:{ns}:{self.name}"
        if self.asset_type == "node":
            return f"node:{self.name}"
        if self.asset_type == "namespace":
            return f"namespace:{self.name}"
        return f"{self.asset_type}:{ns}:{self.name}:{cluster}"

    def upsert(self, conn: sqlite3.Connection) -> "Asset":
        """Insert or update asset by natural identity (asset_type, name, namespace, cluster_ref)."""
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, first_seen FROM assets
            WHERE asset_type = ? AND name = ? AND ifnull(namespace, '') = ifnull(?, '') AND ifnull(cluster_ref, '') = ifnull(?, '');
            """,
            (self.asset_type, self.name, self.namespace or "", self.cluster_ref or ""),
        )
        row = cursor.fetchone()
        now_str = now_utc_iso()

        if row:
            self.id = row["id"]
            self.first_seen = row["first_seen"]
            self.last_seen = now_str
            cursor.execute(
                """
                UPDATE assets
                SET k8s_uid = coalesce(?, k8s_uid),
                    image_digest = coalesce(?, image_digest),
                    last_seen = ?
                WHERE id = ?;
                """,
                (self.k8s_uid, self.image_digest, self.last_seen, self.id),
            )
        else:
            if not self.id:
                self.id = str(uuid.uuid4())
            if not self.first_seen:
                self.first_seen = now_str
            self.last_seen = now_str
            cursor.execute(
                """
                INSERT INTO assets (id, asset_type, name, namespace, cluster_ref, k8s_uid, image_digest, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    self.id,
                    self.asset_type,
                    self.name,
                    self.namespace,
                    self.cluster_ref,
                    self.k8s_uid,
                    self.image_digest,
                    self.first_seen,
                    self.last_seen,
                ),
            )
        conn.commit()
        return self

    def touch(self, now: Optional[str], conn: sqlite3.Connection) -> None:
        """Update last_seen timestamp."""
        now_str = now or now_utc_iso()
        self.last_seen = now_str
        cursor = conn.cursor()
        cursor.execute("UPDATE assets SET last_seen = ? WHERE id = ?;", (now_str, self.id))
        conn.commit()

    @classmethod
    def find_by_digest(cls, digest: str, conn: sqlite3.Connection) -> Optional["Asset"]:
        """Find image or workload asset matching given image digest."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM assets WHERE image_digest = ? LIMIT 1;", (digest,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(**row)

    @classmethod
    def find_by_pod_uid(cls, pod_uid: str, conn: sqlite3.Connection) -> Optional["Asset"]:
        """Find asset by Kubernetes pod UID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM assets WHERE k8s_uid = ? LIMIT 1;", (pod_uid,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(**row)

    @classmethod
    def find_by_id(cls, asset_id: str, conn: sqlite3.Connection) -> Optional["Asset"]:
        """Find asset by primary key ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM assets WHERE id = ?;", (asset_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(**row)

    def get_findings(self, conn: sqlite3.Connection) -> List["Finding"]:
        """Retrieve all findings affecting this asset."""
        from sentrymesh.models.finding import Finding
        import json

        cursor = conn.cursor()
        cursor.execute("SELECT * FROM findings WHERE asset_id = ? ORDER BY detected_at DESC;", (self.id,))
        results = []
        for row in cursor.fetchall():
            detail = json.loads(row["detail"]) if isinstance(row["detail"], str) else row["detail"]
            results.append(Finding(
                id=row["id"],
                scan_job_id=row["scan_job_id"],
                asset_id=row["asset_id"],
                source=row["source"],
                finding_type=row["finding_type"],
                severity=row["severity"],
                raw_score=row["raw_score"],
                detail=detail,
                pod_uid=row["pod_uid"],
                event_time=row["event_time"],
                detected_at=row["detected_at"],
            ))
        return results

    def get_runtime_events(self, seconds: int, conn: sqlite3.Connection) -> List["Finding"]:
        """Retrieve recent runtime findings within the specified time window."""
        from sentrymesh.models.finding import Finding
        from datetime import timedelta
        import json

        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT * FROM findings
            WHERE asset_id = ? AND source = 'runtime' AND detected_at >= ?
            ORDER BY detected_at ASC;
            """,
            (self.id, cutoff),
        )
        results = []
        for row in cursor.fetchall():
            detail = json.loads(row["detail"]) if isinstance(row["detail"], str) else row["detail"]
            results.append(Finding(
                id=row["id"],
                scan_job_id=row["scan_job_id"],
                asset_id=row["asset_id"],
                source=row["source"],
                finding_type=row["finding_type"],
                severity=row["severity"],
                raw_score=row["raw_score"],
                detail=detail,
                pod_uid=row["pod_uid"],
                event_time=row["event_time"],
                detected_at=row["detected_at"],
            ))
        return results

    def to_dict(self) -> dict:
        """Convert asset to dictionary representation."""
        return {
            "id": self.id,
            "asset_type": self.asset_type,
            "name": self.name,
            "namespace": self.namespace,
            "cluster_ref": self.cluster_ref,
            "k8s_uid": self.k8s_uid,
            "image_digest": self.image_digest,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }
