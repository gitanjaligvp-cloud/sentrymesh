"""Runtime confirmation flow: store runtime evidence, upgrade attack paths, raise escalated alerts."""

from datetime import datetime, timedelta
import json
import logging
import sqlite3
from typing import Any, Dict, List, Optional, Sequence, Tuple
import uuid

from sentrymesh.alerting import raise_attack_path_alert
from sentrymesh.config import get_settings
from sentrymesh.db import now_utc_iso
from sentrymesh.llm.provider import get_llm_provider
from sentrymesh.models import Asset, AttackPath, Finding, LLMExplanation
from sentrymesh.models.attack_path import EVIDENCE_LEVEL_ORDER
from sentrymesh.rules.rules import RuleEngine
from sentrymesh.runtime.resolver import parse_timestamp, resolve_asset

logger = logging.getLogger("sentrymesh.correlation")

TimedEvent = Tuple[str, datetime]


def canonical_time(dt: datetime) -> str:
    """Fixed-width UTC timestamp so lexical order equals chronological order."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def evaluate_evidence_level(
    pattern: Dict[str, Any],
    events: Sequence[TimedEvent],
    window_seconds: int,
) -> str:
    """Return the evidence level an ordered event sequence supports for a static rule.

    - a trigger event (default exec) gives 'corroborated'
    - a later-step event after a trigger, within the window of that trigger, gives 'confirmed'
    - anything else leaves the path 'potential'
    """
    trigger = pattern.get("trigger_event", "exec")
    later = set(pattern.get("later_steps", []))
    window = timedelta(seconds=window_seconds)
    ordered = sorted(events, key=lambda e: e[1])
    triggers = [t for kind, t in ordered if kind == trigger]
    if not triggers:
        return "potential"
    for kind, t in ordered:
        if kind in later and any(t0 <= t <= t0 + window for t0 in triggers):
            return "confirmed"
    return "corroborated"


def _asset_runtime_events(conn: sqlite3.Connection, asset_id: str) -> List[Finding]:
    rows = conn.execute(
        "SELECT * FROM findings WHERE asset_id = ? AND source = 'runtime' ORDER BY event_time ASC;",
        (asset_id,),
    ).fetchall()
    out = []
    for row in rows:
        detail = json.loads(row["detail"]) if isinstance(row["detail"], str) else row["detail"]
        out.append(Finding(
            id=row["id"], scan_job_id=row["scan_job_id"], asset_id=row["asset_id"],
            source=row["source"], finding_type=row["finding_type"], severity=row["severity"],
            raw_score=row["raw_score"], detail=detail, pod_uid=row["pod_uid"],
            event_time=row["event_time"], detected_at=row["detected_at"],
        ))
    return out


def _within_window(events: List[Finding], ref: datetime, window_seconds: int) -> List[Finding]:
    lo = ref - timedelta(seconds=window_seconds)
    kept = []
    for ev in events:
        t = parse_timestamp(ev.event_time)
        if t is not None and lo <= t <= ref:
            kept.append(ev)
    return kept


def _load_open_static_paths(conn: sqlite3.Connection, asset_id: str) -> List[Tuple[AttackPath, Dict[str, Any]]]:
    rows = conn.execute(
        """
        SELECT ap.*, cr.pattern_definition AS _pattern FROM attack_paths ap
        JOIN correlation_rules cr ON cr.id = ap.rule_id
        WHERE ap.status = 'open' AND ap.primary_asset_id = ? AND cr.rule_type = 'static';
        """,
        (asset_id,),
    ).fetchall()
    result = []
    for row in rows:
        pattern = json.loads(row.pop("_pattern"))
        if isinstance(row["score_breakdown"], str):
            row["score_breakdown"] = json.loads(row["score_breakdown"])
        result.append((AttackPath(**row), pattern))
    return result


def explain_and_store(conn: sqlite3.Connection, path: AttackPath, extra_evidence_ids: Optional[List[str]] = None) -> LLMExplanation:
    """Generate (or fall back to) an explanation constrained to the path's own evidence."""
    allowed: List[str] = list(extra_evidence_ids or [])
    for f in Asset(**conn.execute("SELECT * FROM assets WHERE id = ?;", (path.primary_asset_id,)).fetchone()).get_findings(conn):
        allowed.append(f.id)
        for key in ("cve_id", "control_id"):
            if f.detail.get(key):
                allowed.append(f.detail[key])
    techniques = [t.id for t in path.map_techniques(conn)]
    summary = {
        "path_id": path.id,
        "risk_score": path.risk_score,
        "evidence_level": path.evidence_level,
        "primary_asset_id": path.primary_asset_id,
        "score_breakdown": path.score_breakdown,
    }
    res = get_llm_provider().explain_path(summary, sorted(set(allowed)), techniques)
    return LLMExplanation(
        id=str(uuid.uuid4()),
        attack_path_id=path.id,
        finding_id=None,
        model_name=res.get("model_name", "template"),
        prompt_used=res.get("prompt_used", ""),
        explanation_text=res.get("explanation", ""),
        cited_evidence_ids=res.get("cited_evidence_ids", []),
        validation_status=res.get("validation_status", "valid"),
        is_fallback=res.get("is_fallback", False),
        generated_at=now_utc_iso(),
    ).save(conn)


def process_runtime_event(
    conn: sqlite3.Connection,
    event_type: str,
    event_time: Optional[str] = None,
    pod_uid: Optional[str] = None,
    pod_name: Optional[str] = None,
    namespace: Optional[str] = None,
    node_name: Optional[str] = None,
    sa_name: Optional[str] = None,
    sa_namespace: Optional[str] = None,
    raw: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Store one runtime event and run the evidence-upgrade flow. Idempotent per event."""
    settings = get_settings()
    window = settings.evidence_window_seconds
    ts = parse_timestamp(event_time) or parse_timestamp(now_utc_iso())
    ts_str = canonical_time(ts)

    asset = resolve_asset(conn, pod_uid, pod_name, namespace, sa_name, sa_namespace)
    if asset is None:
        asset = Asset(
            id=str(uuid.uuid4()), asset_type="workload",
            name=pod_name or pod_uid or sa_name or "runtime-workload",
            namespace=namespace, cluster_ref=None, k8s_uid=pod_uid,
            image_digest=None, first_seen="", last_seen="",
        ).upsert(conn)

    high = event_type in ("secret_read", "pod_create")
    finding = Finding(
        id=Finding.stable_id("runtime", asset.id, "runtime", event_type, ts_str, pod_uid or ""),
        scan_job_id=None,
        asset_id=asset.id,
        source="runtime",
        finding_type="runtime",
        severity="high" if high else "medium",
        raw_score=7.0 if high else 5.0,
        detail={"event_type": event_type, "node_name": node_name, "raw": raw},
        pod_uid=pod_uid,
        event_time=ts_str,
        detected_at=now_utc_iso(),
    ).save(conn)

    events = _within_window(_asset_runtime_events(conn, asset.id), ts, window)
    timed: List[TimedEvent] = [
        (e.detail.get("event_type", ""), parse_timestamp(e.event_time)) for e in events
    ]

    upgraded: List[AttackPath] = []
    for path, pattern in _load_open_static_paths(conn, asset.id):
        level = evaluate_evidence_level(pattern, timed, window)
        if EVIDENCE_LEVEL_ORDER[level] > EVIDENCE_LEVEL_ORDER[path.evidence_level]:
            if path.upgrade_evidence(level, conn):
                upgraded.append(path)

    new_runtime: List[AttackPath] = []
    engine = RuleEngine(conn)
    for match in (engine.match_runtime_r6(events, asset), engine.match_runtime_r7(events, asset)):
        if match:
            for p, is_new in engine.persist_attack_paths([match]):
                if is_new:
                    new_runtime.append(p)

    alerts_raised = 0
    for path, escalated in [(p, True) for p in upgraded] + [(p, False) for p in new_runtime]:
        if not path.exceeds_threshold(settings.alert_threshold):
            continue
        raise_attack_path_alert(path, is_escalated=escalated, conn=conn)
        alerts_raised += 1
        try:
            explain_and_store(conn, path, [finding.id])
        except Exception as exc:  # an LLM failure must never block alerting
            logger.warning("Explanation failed for path %s: %s", path.id, exc)

    return {
        "status": "ingested",
        "finding_id": finding.id,
        "asset_id": asset.id,
        "event_type": event_type,
        "paths_upgraded": len(upgraded),
        "runtime_paths_created": len(new_runtime),
        "alerts_raised": alerts_raised,
    }
