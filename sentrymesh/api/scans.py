"""Scans router for initiating and tracking scan jobs."""

import threading
from typing import List, Optional, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from sentrymesh.auth import get_current_user, require_admin
from sentrymesh.config import get_settings
from sentrymesh.db import get_db, now_utc_iso
from sentrymesh.models.scan_job import ScanJob
from sentrymesh.orchestrator import ScanOrchestrator

router = APIRouter(prefix="/scans", tags=["scans"])


class ScanTriggerRequest(BaseModel):
    mode: Optional[Literal["fixtures", "live", "snapshot"]] = None


class ScanTriggerResponse(BaseModel):
    job_id: str
    status: str
    message: str


def _run_scan_job(job_id: str, user_id: str, mode: Optional[str]):
    orchestrator = ScanOrchestrator()
    orchestrator.execute_scan(job_id=job_id, triggered_by=user_id, scan_mode=mode)


@router.post("", status_code=status.HTTP_202_ACCEPTED, response_model=ScanTriggerResponse)
def trigger_scan(
    req: Optional[ScanTriggerRequest] = None,
    admin_user: dict = Depends(require_admin),
):
    """Trigger a new scan job (admin only). Returns 202 Accepted with job_id."""
    job_id = str(uuid.uuid4())
    # No explicit mode -> honour SM_SCAN_MODE (so a live-configured server never silently runs fixtures).
    mode = (req.mode if req and req.mode else None) or get_settings().scan_mode

    with get_db() as conn:
        job = ScanJob(
            id=job_id,
            triggered_by=admin_user["id"],
            job_type=mode,
            status="queued",
            started_at=now_utc_iso(),
        )
        job.enqueue(conn)

    # Launch execution in background thread
    t = threading.Thread(target=_run_scan_job, args=(job_id, admin_user["id"], mode), daemon=True)
    t.start()

    return {
        "job_id": job_id,
        "status": "queued",
        "message": "Scan job successfully queued",
    }


@router.get("")
def list_scans(current_user: dict = Depends(get_current_user)):
    """List recent scan jobs."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM scan_jobs ORDER BY started_at DESC LIMIT 50;")
        return cursor.fetchall()


@router.get("/{job_id}")
def get_scan(job_id: str, current_user: dict = Depends(get_current_user)):
    """Get status and details of a specific scan job."""
    with get_db() as conn:
        job = ScanJob.find_by_id(job_id, conn)
        if not job:
            raise HTTPException(status_code=404, detail="Scan job not found")
        runs = job.run_scanners(conn)
        return {
            **job.to_dict(),
            "scanner_runs": [r.to_dict() for r in runs],
        }
