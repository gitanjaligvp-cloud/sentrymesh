"""Finding domain model representing a security finding (CVE, misconfig, rbac, runtime)."""

from dataclasses import dataclass
import json
import sqlite3
from typing import Any, Dict, Optional, TYPE_CHECKING
import uuid

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.asset import Asset
    from sentrymesh.models.graph_node import GraphNode


@dataclass
class Finding:
    id: str
    scan_job_id: Optional[str]
    asset_id: str
    source: str         # 'trivy', 'kubescape', 'runtime'
    finding_type: str   # 'cve', 'misconfiguration', 'rbac', 'runtime'
    severity: str       # 'low', 'medium', 'high', 'critical'
    raw_score: float
    detail: Dict[str, Any]
    pod_uid: Optional[str] = None
    event_time: Optional[str] = None
    detected_at: Optional[str] = None

    @staticmethod
    def stable_id(source: str, asset_id: str, finding_type: str, *identity: str) -> str:
        """Deterministic finding ID so the same issue keeps one ID across scans."""
        key = "|".join([source, asset_id, finding_type, *[str(i or "") for i in identity]])
        return str(uuid.uuid5(uuid.NAMESPACE_URL, "sentrymesh:finding:" + key))

    @classmethod
    def normalize(cls, raw: Dict[str, Any]) -> "Finding":
        """Factory method to construct a finding instance from raw normalized dict."""
        return cls(
            id=raw.get("id") or str(uuid.uuid4()),
            scan_job_id=raw.get("scan_job_id"),
            asset_id=raw["asset_id"],
            source=raw["source"],
            finding_type=raw["finding_type"],
            severity=raw["severity"].lower(),
            raw_score=float(raw.get("raw_score", 0.0)),
            detail=raw.get("detail", {}),
            pod_uid=raw.get("pod_uid"),
            event_time=raw.get("event_time"),
            detected_at=raw.get("detected_at") or now_utc_iso(),
        )

    def link_to_asset(self, conn: sqlite3.Connection) -> Optional["Asset"]:
        """Retrieve linked asset."""
        from sentrymesh.models.asset import Asset
        return Asset.find_by_id(self.asset_id, conn)

    def is_duplicate_of(self, other: "Finding") -> bool:
        """Check if this finding is a duplicate of another finding on the same asset.

        Overlapping CVEs have the same CVE ID and package name on the same asset.
        """
        if self.asset_id != other.asset_id:
            return False
        if self.finding_type == "cve" and other.finding_type == "cve":
            cve1 = self.detail.get("cve_id") or self.detail.get("id")
            cve2 = other.detail.get("cve_id") or other.detail.get("id")
            pkg1 = self.detail.get("package")
            pkg2 = other.detail.get("package")
            if cve1 and cve2 and cve1 == cve2 and pkg1 == pkg2:
                return True
        return False

    def is_runtime(self) -> bool:
        """Check if finding originated from runtime collector."""
        return self.source == "runtime"

    def is_critical(self) -> bool:
        """Check if finding is of critical severity."""
        return self.severity.lower() == "critical" or self.raw_score >= 9.0

    def to_graph_node(self, conn: sqlite3.Connection) -> "GraphNode":
        """Ensure a corresponding GraphNode exists for this finding."""
        from sentrymesh.models.graph_node import GraphNode

        node = GraphNode(
            id=str(uuid.uuid4()),
            asset_id=None,
            finding_id=self.id,
            node_type=f"finding:{self.finding_type}",
        )
        return node.upsert(conn)

    def save(self, conn: sqlite3.Connection) -> "Finding":
        """Persist finding into database."""
        if not self.id:
            self.id = str(uuid.uuid4())
        if not self.detected_at:
            self.detected_at = now_utc_iso()
        cursor = conn.cursor()
        detail_json = json.dumps(self.detail)
        cursor.execute(
            """
            INSERT INTO findings (id, scan_job_id, asset_id, source, finding_type, severity, raw_score, detail, pod_uid, event_time, detected_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                scan_job_id = excluded.scan_job_id,
                severity = excluded.severity,
                raw_score = excluded.raw_score,
                detail = excluded.detail,
                detected_at = excluded.detected_at;
            """,
            (
                self.id,
                self.scan_job_id,
                self.asset_id,
                self.source,
                self.finding_type,
                self.severity,
                self.raw_score,
                detail_json,
                self.pod_uid,
                self.event_time,
                self.detected_at,
            ),
        )
        conn.commit()
        return self

    @classmethod
    def find_by_id(cls, finding_id: str, conn: sqlite3.Connection) -> Optional["Finding"]:
        """Find finding by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM findings WHERE id = ?;", (finding_id,))
        row = cursor.fetchone()
        if not row:
            return None
        detail = json.loads(row["detail"]) if isinstance(row["detail"], str) else row["detail"]
        return cls(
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
        )

    def to_dict(self) -> dict:
        """Convert finding to dictionary."""
        return {
            "id": self.id,
            "scan_job_id": self.scan_job_id,
            "asset_id": self.asset_id,
            "source": self.source,
            "finding_type": self.finding_type,
            "severity": self.severity,
            "raw_score": self.raw_score,
            "detail": self.detail,
            "pod_uid": self.pod_uid,
            "event_time": self.event_time,
            "detected_at": self.detected_at,
        }
