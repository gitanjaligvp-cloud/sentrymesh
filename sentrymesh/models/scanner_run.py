"""ScannerRun domain model representing individual scanner execution (Trivy or Kubescape)."""

from dataclasses import dataclass
import sqlite3
from typing import Any, Dict, List, Optional, TYPE_CHECKING
import uuid

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.finding import Finding


@dataclass
class ScannerRun:
    id: str
    scan_job_id: str
    scanner: str  # 'trivy' or 'kubescape'
    status: str   # 'queued', 'running', 'completed', 'partial', 'failed'
    error_message: Optional[str]
    started_at: str
    finished_at: Optional[str] = None

    def execute(self) -> Dict[str, Any]:
        """Placeholder interface to run the underlying scanner."""
        return {}

    def parse_report(self, raw: Dict[str, Any]) -> List["Finding"]:
        """Parse raw report JSON into normalized findings."""
        return []

    def record_error(self, message: str, conn: sqlite3.Connection) -> None:
        """Record scanner execution failure."""
        self.status = "failed"
        self.error_message = message
        self.finished_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE scanner_runs
            SET status = 'failed', error_message = ?, finished_at = ?
            WHERE id = ?;
            """,
            (message, self.finished_at, self.id),
        )
        conn.commit()

    def succeeded(self) -> bool:
        """Check if scanner run succeeded."""
        return self.status == "completed"

    def save(self, conn: sqlite3.Connection) -> "ScannerRun":
        """Save or insert scanner run into database."""
        if not self.id:
            self.id = str(uuid.uuid4())
        if not self.started_at:
            self.started_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO scanner_runs (id, scan_job_id, scanner, status, error_message, started_at, finished_at)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (self.id, self.scan_job_id, self.scanner, self.status, self.error_message, self.started_at, self.finished_at),
        )
        conn.commit()
        return self

    def to_dict(self) -> dict:
        """Convert to dictionary representation."""
        return {
            "id": self.id,
            "scan_job_id": self.scan_job_id,
            "scanner": self.scanner,
            "status": self.status,
            "error_message": self.error_message,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }
