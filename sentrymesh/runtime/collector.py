"""Poll Falco JSON-lines and Kubernetes audit log files and feed events into correlation."""

import json
import logging
from pathlib import Path
import threading
from typing import Any, Dict, List, Optional

from sentrymesh.config import get_settings
from sentrymesh.correlation import process_runtime_event
from sentrymesh.db import get_db
from sentrymesh.runtime.resolver import extract_fields, normalize_event_type, parse_timestamp

logger = logging.getLogger("sentrymesh.runtime.collector")


def parse_line(line: str) -> Optional[Dict[str, Any]]:
    """Turn one log line into keyword arguments for process_runtime_event, or None to skip it."""
    line = line.strip()
    if not line:
        return None
    try:
        raw = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(raw, dict):
        return None
    # Audit logs repeat each request per stage; only the completed stage is counted.
    if raw.get("kind") == "Event" and raw.get("stage") not in (None, "ResponseComplete"):
        return None
    etype = normalize_event_type(None, raw)
    if not etype:
        return None
    f = extract_fields(raw)
    return {
        "event_type": etype,
        "event_time": f["event_time"],
        "pod_uid": f["pod_uid"],
        "pod_name": f["pod_name"],
        "namespace": f["namespace"],
        "node_name": f["node_name"],
        "sa_name": f["sa_name"],
        "sa_namespace": f["sa_namespace"],
        "raw": raw,
    }


def read_events(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        parsed = [parse_line(l) for l in fh]
    return [p for p in parsed if p]


def replay_files(files: List[Path], db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Replay whole files in chronological order (by event timestamp, not file order)."""
    events: List[Dict[str, Any]] = []
    for f in files:
        events.extend(read_events(Path(f)))
    events.sort(key=lambda e: parse_timestamp(e["event_time"]) or parse_timestamp("1970-01-01T00:00:00Z"))
    results = []
    with get_db(db_path) as conn:
        for ev in events:
            results.append(process_runtime_event(conn, **ev))
    return results


class RuntimeCollector:
    """Tail the configured Falco and audit files by polling, remembering byte offsets."""

    def __init__(self, db_path: Optional[str] = None, interval: float = 2.0):
        s = get_settings()
        self.files = [Path(s.runtime_falco_file), Path(s.runtime_audit_file)]
        self.db_path = db_path
        self.interval = interval
        self._offsets: Dict[Path, int] = {}
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def poll_once(self) -> int:
        count = 0
        for path in self.files:
            if not path.is_file():
                continue
            size = path.stat().st_size
            offset = self._offsets.get(path, 0)
            if size < offset:  # log rotated
                offset = 0
            if size == offset:
                continue
            with open(path, "rb") as fh:
                fh.seek(offset)
                chunk = fh.read()
            # Only consume complete lines; keep a partial trailing line for the next poll.
            end = chunk.rfind(b"\n") + 1
            self._offsets[path] = offset + end
            lines = chunk[:end].decode("utf-8", errors="replace").splitlines()
            with get_db(self.db_path) as conn:
                for line in lines:
                    ev = parse_line(line)
                    if ev:
                        try:
                            process_runtime_event(conn, **ev)
                            count += 1
                        except Exception as exc:
                            logger.warning("Runtime event failed: %s", exc)
        return count

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                logger.warning("Collector poll failed: %s", exc)
            self._stop.wait(self.interval)

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="runtime-collector", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
