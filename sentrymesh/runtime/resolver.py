"""Normalise Falco, Kubernetes audit and API-posted events, and resolve them to assets."""

from datetime import datetime, timezone
import re
import sqlite3
from typing import Any, Dict, Optional

from sentrymesh.models.asset import Asset

EVENT_TYPES = ("exec", "token_read", "secret_read", "pod_create")


def parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse ISO 8601 timestamps, including nanosecond precision with a trailing Z."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    m = re.match(r"^(.*?T[0-9:]+)(\.\d+)?(.*)$", text)
    if m:
        frac = (m.group(2) or "")[:7]  # keep microsecond precision at most
        text = m.group(1) + frac + m.group(3)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def normalize_event_type(raw_type: Optional[str], raw: Optional[Dict[str, Any]]) -> Optional[str]:
    """Map an explicit type, Falco rule keywords or an audit record to a canonical event type."""
    if raw_type and raw_type.lower() in EVENT_TYPES:
        return raw_type.lower()
    if not raw:
        return None

    # Kubernetes audit record
    if raw.get("kind") == "Event" or "requestURI" in raw:
        uri = str(raw.get("requestURI", "")).lower().split("?")[0]
        verb = str(raw.get("verb", "")).lower()
        ref = raw.get("objectRef") or {}
        resource = str(ref.get("resource", "")).lower()
        sub = str(ref.get("subresource", "")).lower()
        if sub == "exec" or uri.endswith("/exec"):
            return "exec"
        if resource == "serviceaccounts" and sub == "token" or uri.endswith("/token"):
            return "token_read"
        if resource == "secrets" and verb in ("get", "list", "watch"):
            return "secret_read"
        if resource == "pods" and verb == "create" and not sub:
            return "pod_create"
        return None

    # Falco record
    rule = str(raw.get("rule", "")).lower()
    output = str(raw.get("output", "")).lower()
    fields = raw.get("output_fields") or {}
    fd_name = str(fields.get("fd.name", "")).lower()
    combined = f"{rule} {output} {fd_name}"
    if "terminal shell" in combined or "execve" in combined or "shell spawned" in combined:
        return "exec"
    if "serviceaccount/token" in combined or "service account token" in combined:
        return "token_read"
    if "secret" in rule:
        return "secret_read"
    if "pod" in rule and "create" in rule:
        return "pod_create"
    return None


def extract_fields(raw: Dict[str, Any]) -> Dict[str, Optional[str]]:
    """Pull pod UID, pod name, namespace, node, service account and timestamp from a raw event."""
    fields = raw.get("output_fields") or {}
    ref = raw.get("objectRef") or {}
    user = (raw.get("user") or {}).get("username", "") or ""

    pod_uid = fields.get("k8s.pod.uid") or ref.get("uid")
    pod_name = fields.get("k8s.pod.name") or (ref.get("name") if ref.get("resource") == "pods" else None)
    namespace = fields.get("k8s.ns.name") or ref.get("namespace")

    sa_ns = sa_name = None
    m = re.match(r"^system:serviceaccount:([^:]+):(.+)$", user)
    if m:
        sa_ns, sa_name = m.group(1), m.group(2)

    ts = raw.get("time") or raw.get("stageTimestamp") or raw.get("requestReceivedTimestamp")
    return {
        "pod_uid": pod_uid,
        "pod_name": pod_name,
        "namespace": namespace or sa_ns,
        "node_name": fields.get("k8s.node.name") or raw.get("node_name"),
        "sa_name": sa_name,
        "sa_namespace": sa_ns,
        "event_time": ts,
    }


def _workload_name_from_pod(pod_name: str) -> str:
    """Strip ReplicaSet hash and pod suffix: web-portal-78d6b9f48-a1b2c -> web-portal."""
    parts = pod_name.split("-")
    if len(parts) >= 3:
        return "-".join(parts[:-2])
    if len(parts) == 2:
        return parts[0]
    return pod_name


def _controller_workload(conn: sqlite3.Connection, asset: Asset) -> Asset:
    """Pods are stored as workload-typed assets; map them to their controller workload.

    Attack paths hang off the controller workload (e.g. web-portal), not the individual pod
    (web-portal-78d6b9f48-a1b2c), so runtime evidence must land on the controller.
    """
    if asset.asset_type != "workload":
        return asset
    candidate = _workload_name_from_pod(asset.name)
    if candidate == asset.name:
        return asset
    row = conn.execute(
        "SELECT * FROM assets WHERE asset_type = 'workload' AND name = ? "
        "AND ifnull(namespace, '') = ifnull(?, '');",
        (candidate, asset.namespace or ""),
    ).fetchone()
    return Asset(**row) if row else asset


def resolve_asset(
    conn: sqlite3.Connection,
    pod_uid: Optional[str] = None,
    pod_name: Optional[str] = None,
    namespace: Optional[str] = None,
    sa_name: Optional[str] = None,
    sa_namespace: Optional[str] = None,
) -> Optional[Asset]:
    """Resolve an event to a workload asset by pod UID, pod name, then service account."""
    if pod_uid:
        asset = Asset.find_by_pod_uid(pod_uid, conn)
        if asset:
            return _controller_workload(conn, asset)

    if pod_name:
        row = conn.execute(
            "SELECT * FROM assets WHERE asset_type = 'workload' AND name = ? "
            "AND ifnull(namespace, '') = ifnull(?, '');",
            (_workload_name_from_pod(pod_name), namespace or ""),
        ).fetchone()
        if row:
            return Asset(**row)

    if sa_name:
        row = conn.execute(
            """
            SELECT w.* FROM assets w
            JOIN graph_nodes wn ON wn.asset_id = w.id
            JOIN graph_edges e ON e.source_node_id = wn.id AND e.relation_type = 'uses_service_account'
            JOIN graph_nodes sn ON sn.id = e.target_node_id
            JOIN assets s ON s.id = sn.asset_id
            WHERE w.asset_type = 'workload' AND s.name = ?
              AND ifnull(s.namespace, '') = ifnull(?, '')
            LIMIT 1;
            """,
            (sa_name, sa_namespace or namespace or ""),
        ).fetchone()
        if row:
            return Asset(**row)
    return None
