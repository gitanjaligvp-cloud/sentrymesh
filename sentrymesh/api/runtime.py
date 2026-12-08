"""Runtime events ingest router."""

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from sentrymesh.auth import get_current_user
from sentrymesh.correlation import process_runtime_event
from sentrymesh.db import get_db
from sentrymesh.runtime.resolver import extract_fields, normalize_event_type

router = APIRouter(prefix="/runtime", tags=["runtime"])


class RuntimeEventPayload(BaseModel):
    event_type: Optional[str] = None  # exec, token_read, secret_read, pod_create
    pod_uid: Optional[str] = None
    pod_name: Optional[str] = None
    namespace: Optional[str] = None
    node_name: Optional[str] = None
    event_time: Optional[str] = None
    raw: Optional[Dict[str, Any]] = None


@router.post("/events")
def ingest_runtime_event(event: RuntimeEventPayload, current_user: dict = Depends(get_current_user)):
    """Ingest a runtime event and run the runtime confirmation pipeline."""
    etype = normalize_event_type(event.event_type, event.raw)
    if not etype:
        return {"status": "dropped", "reason": "Event type not used by correlation rules"}

    fields = extract_fields(event.raw) if event.raw else {}
    with get_db() as conn:
        return process_runtime_event(
            conn,
            event_type=etype,
            event_time=event.event_time or fields.get("event_time"),
            pod_uid=event.pod_uid or fields.get("pod_uid"),
            pod_name=event.pod_name or fields.get("pod_name"),
            namespace=event.namespace or fields.get("namespace"),
            node_name=event.node_name or fields.get("node_name"),
            sa_name=fields.get("sa_name"),
            sa_namespace=fields.get("sa_namespace"),
            raw=event.raw,
        )
