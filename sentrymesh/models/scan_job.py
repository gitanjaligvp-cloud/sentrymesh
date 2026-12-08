"""ScanJob domain model representing an execution of the scanning pipeline."""

from dataclasses import dataclass
import sqlite3
from typing import List, Optional, TYPE_CHECKING
import uuid

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.finding import Finding
    from sentrymesh.models.scanner_run import ScannerRun


@dataclass
class ScanJob:
    id: str
    triggered_by: Optional[str]
    job_type: str  # 'fixtures' or 'live'
    status: str    # 'queued', 'running', 'completed', 'partial', 'failed'
    started_at: str
    finished_at: Optional[str] = None
    error_message: Optional[str] = None

    def enqueue(self, conn: sqlite3.Connection) -> str:
        """Enqueue scan job into database."""
        if not self.id:
            self.id = str(uuid.uuid4())
        self.status = "queued"
        self.started_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO scan_jobs (id, triggered_by, job_type, status, started_at, finished_at)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (self.id, self.triggered_by, self.job_type, self.status, self.started_at, self.finished_at),
        )
        conn.commit()
        return self.id

    def start(self, conn: sqlite3.Connection) -> None:
        """Mark scan job as running."""
        self.status = "running"
        cursor = conn.cursor()
        cursor.execute("UPDATE scan_jobs SET status = 'running' WHERE id = ?;", (self.id,))
        conn.commit()

    def run_scanners(self, conn: sqlite3.Connection) -> List["ScannerRun"]:
        """Retrieve associated scanner runs."""
        from sentrymesh.models.scanner_run import ScannerRun

        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scanner_runs WHERE scan_job_id = ?;", (self.id,))
        return [ScannerRun(**row) for row in cursor.fetchall()]

    def collect_findings(self, conn: sqlite3.Connection) -> List["Finding"]:
        """Retrieve all findings produced by this scan job."""
        from sentrymesh.models.finding import Finding
        import json

        cursor = conn.cursor()
        cursor.execute("SELECT * FROM findings WHERE scan_job_id = ?;", (self.id,))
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

    def mark_completed(self, conn: sqlite3.Connection) -> None:
        """Mark scan job as completed."""
        self.status = "completed"
        self.finished_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE scan_jobs SET status = 'completed', finished_at = ? WHERE id = ?;",
            (self.finished_at, self.id),
        )
        conn.commit()

    def mark_partial(self, conn: sqlite3.Connection, reason: Optional[str] = None) -> None:
        """Mark scan job as partial (one scanner succeeded, one failed)."""
        self.error_message = reason
        self.status = "partial"
        self.finished_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE scan_jobs SET status = 'partial', finished_at = ?, error_message = ? WHERE id = ?;",
            (self.finished_at, self.error_message, self.id),
        )
        conn.commit()

    def mark_failed(self, reason: str, conn: sqlite3.Connection) -> None:
        """Mark scan job as failed."""
        self.status = "failed"
        self.error_message = (reason or "")[:2000] or None
        self.finished_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE scan_jobs SET status = 'failed', finished_at = ?, error_message = ? WHERE id = ?;",
            (self.finished_at, self.error_message, self.id),
        )
        conn.commit()

    def get_status(self) -> str:
        """Return the current status."""
        return self.status

    @classmethod
    def find_by_id(cls, job_id: str, conn: sqlite3.Connection) -> Optional["ScanJob"]:
        """Find scan job by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scan_jobs WHERE id = ?;", (job_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(**row)

    def to_dict(self) -> dict:
        """Convert to dictionary representation."""
        return {
            "id": self.id,
            "triggered_by": self.triggered_by,
            "job_type": self.job_type,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "error_message": self.error_message,
        }
