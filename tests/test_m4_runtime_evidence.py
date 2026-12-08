"""Milestone 4: runtime normalisation, evidence ordering, window handling, replay and idempotency."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import sqlite3
import uuid

import pytest

from sentrymesh.correlation import evaluate_evidence_level, process_runtime_event
from sentrymesh.db import INITIAL_CORRELATION_RULES, INITIAL_MITRE_TECHNIQUES, SCHEMA_SQL, get_db
from sentrymesh.orchestrator import ScanOrchestrator
from sentrymesh.runtime.collector import RuntimeCollector, parse_line, replay_files
from sentrymesh.runtime.resolver import normalize_event_type, parse_timestamp

T0 = datetime(2026, 10, 4, 10, 0, 0, tzinfo=timezone.utc)
PATTERN = {"trigger_event": "exec", "later_steps": ["token_read"]}


def _seed(path):
    conn = sqlite3.connect(str(path))
    conn.executescript(SCHEMA_SQL)
    for t in INITIAL_MITRE_TECHNIQUES:
        conn.execute("INSERT INTO mitre_techniques (id, name, tactic, matrix) VALUES (?, ?, ?, ?);",
                     (t["id"], t["name"], t["tactic"], t["matrix"]))
    for r in INITIAL_CORRELATION_RULES:
        conn.execute(
            "INSERT INTO correlation_rules (id, rule_code, rule_name, rule_type, description, pattern_definition, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?);",
            (str(uuid.uuid4()), r["rule_code"], r["rule_name"], r["rule_type"], r["description"], r["pattern_definition"], "2026-10-04T00:00:00+00:00"))
    conn.commit(); conn.close()


@pytest.fixture
def scanned_db(tmp_path, monkeypatch):
    db = tmp_path / "rt.db"
    _seed(db)
    monkeypatch.setenv("SM_DB_PATH", str(db))
    monkeypatch.setenv("SM_SCAN_MODE", "fixtures")
    monkeypatch.setenv("SM_LLM_PROVIDER", "template")
    ScanOrchestrator(db_path=str(db)).execute_scan("job-m4", scan_mode="fixtures")
    return str(db)


def _levels(db):
    with get_db(db) as c:
        rows = c.execute(
            "SELECT cr.rule_code r, ap.evidence_level e FROM attack_paths ap JOIN correlation_rules cr ON cr.id = ap.rule_id "
            "JOIN assets a ON a.id = ap.primary_asset_id WHERE a.name = 'web-portal' ORDER BY 1;").fetchall()
    return {r["r"]: r["e"] for r in rows}


class TestNormalisation:
    def test_timestamp_nanoseconds(self):
        dt = parse_timestamp("2026-10-04T10:45:00.123456789Z")
        assert dt.year == 2026 and dt.microsecond == 123456 and dt.tzinfo is not None

    def test_bad_timestamp(self):
        assert parse_timestamp("not a time") is None

    def test_falco_and_audit_mapping(self):
        assert normalize_event_type(None, {"rule": "Terminal shell in container"}) == "exec"
        assert normalize_event_type(None, {"rule": "Read sensitive file untrusted",
                                           "output_fields": {"fd.name": "/var/run/secrets/kubernetes.io/serviceaccount/token"}}) == "token_read"
        assert normalize_event_type(None, {"kind": "Event", "requestURI": "/api/v1/namespaces/a/secrets", "verb": "list",
                                           "objectRef": {"resource": "secrets"}}) == "secret_read"
        assert normalize_event_type(None, {"kind": "Event", "requestURI": "/api/v1/namespaces/a/pods", "verb": "create",
                                           "objectRef": {"resource": "pods"}}) == "pod_create"
        assert normalize_event_type(None, {"rule": "Unrelated noise"}) is None

    def test_audit_non_final_stage_ignored(self):
        line = json.dumps({"kind": "Event", "stage": "RequestReceived", "requestURI": "/x/exec", "verb": "create",
                           "objectRef": {"resource": "pods", "subresource": "exec"}})
        assert parse_line(line) is None


class TestEvidenceOrdering:
    def test_no_events_is_potential(self):
        assert evaluate_evidence_level(PATTERN, [], 3600) == "potential"

    def test_trigger_corroborates(self):
        assert evaluate_evidence_level(PATTERN, [("exec", T0)], 3600) == "corroborated"

    def test_later_step_after_trigger_confirms(self):
        ev = [("exec", T0), ("token_read", T0 + timedelta(seconds=30))]
        assert evaluate_evidence_level(PATTERN, ev, 3600) == "confirmed"

    def test_later_step_before_trigger_does_not_confirm(self):
        ev = [("token_read", T0), ("exec", T0 + timedelta(seconds=30))]
        assert evaluate_evidence_level(PATTERN, ev, 3600) == "corroborated"

    def test_later_step_without_trigger_does_nothing(self):
        assert evaluate_evidence_level(PATTERN, [("token_read", T0)], 3600) == "potential"

    def test_later_step_outside_window_does_not_confirm(self):
        ev = [("exec", T0), ("token_read", T0 + timedelta(seconds=3601))]
        assert evaluate_evidence_level(PATTERN, ev, 3600) == "corroborated"


class TestReplay:
    def test_replay_confirms_paths_with_escalated_alerts(self, scanned_db):
        assert set(_levels(scanned_db).values()) == {"potential"}
        replay_files([Path("fixtures/falco_events.jsonl"), Path("fixtures/audit_events.jsonl")], scanned_db)
        levels = _levels(scanned_db)
        assert levels["R1"] == "confirmed" and levels["R5"] == "confirmed"
        assert levels["R6"] == "confirmed" and levels["R7"] == "confirmed"
        with get_db(scanned_db) as c:
            esc = c.execute("SELECT COUNT(*) n FROM alerts WHERE message LIKE 'ESCALATED:%'").fetchone()["n"]
        assert esc >= 2

    def test_corroborated_before_confirmed(self, scanned_db):
        ev = [json.loads(l) for l in open("fixtures/falco_events.jsonl")]
        with get_db(scanned_db) as c:
            f = parse_line(json.dumps(ev[0]))
            process_runtime_event(c, **f)
        assert _levels(scanned_db)["R1"] == "corroborated"
        with get_db(scanned_db) as c:
            process_runtime_event(c, **parse_line(json.dumps(ev[1])))
        assert _levels(scanned_db)["R1"] == "confirmed"

    def test_replay_is_idempotent(self, scanned_db):
        files = [Path("fixtures/falco_events.jsonl"), Path("fixtures/audit_events.jsonl")]
        replay_files(files, scanned_db)
        with get_db(scanned_db) as c:
            before = (c.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"],
                      c.execute("SELECT COUNT(*) n FROM findings WHERE source='runtime'").fetchone()["n"],
                      c.execute("SELECT COUNT(*) n FROM attack_paths").fetchone()["n"])
        replay_files(files, scanned_db)
        with get_db(scanned_db) as c:
            after = (c.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"],
                     c.execute("SELECT COUNT(*) n FROM findings WHERE source='runtime'").fetchone()["n"],
                     c.execute("SELECT COUNT(*) n FROM attack_paths").fetchone()["n"])
        assert before == after

    def test_event_outside_window_changes_nothing(self, scanned_db, monkeypatch):
        monkeypatch.setenv("SM_EVIDENCE_WINDOW_SECONDS", "60")
        with get_db(scanned_db) as c:
            process_runtime_event(c, "exec", "2026-10-04T10:00:00Z", pod_uid="pod-uid-web-portal-001")
            process_runtime_event(c, "token_read", "2026-10-04T11:00:00Z", pod_uid="pod-uid-web-portal-001")
        assert _levels(scanned_db)["R1"] == "corroborated"

    def test_pod_resolves_to_controller_workload_and_by_pod_uid_not_name(self, scanned_db):
        with get_db(scanned_db) as c:
            res = process_runtime_event(c, "exec", "2026-10-04T10:00:00Z",
                                        pod_uid="pod-uid-web-portal-001", pod_name="wrong-name-here")
            name = c.execute("SELECT name FROM assets WHERE id = ?;", (res["asset_id"],)).fetchone()["name"]
        assert name == "web-portal"

    def test_service_account_resolution_for_audit_without_pod(self, scanned_db):
        with get_db(scanned_db) as c:
            res = process_runtime_event(c, "secret_read", "2026-10-04T10:00:00Z",
                                        sa_name="web-sa", sa_namespace="sentrymesh-demo")
            name = c.execute("SELECT name FROM assets WHERE id = ?;", (res["asset_id"],)).fetchone()["name"]
        assert name == "web-portal"


class TestCollector:
    def test_poll_reads_only_complete_lines_and_offsets(self, scanned_db, tmp_path, monkeypatch):
        falco = tmp_path / "falco.log"
        monkeypatch.setenv("SM_RUNTIME_FALCO_FILE", str(falco))
        monkeypatch.setenv("SM_RUNTIME_AUDIT_FILE", str(tmp_path / "audit.log"))
        lines = open("fixtures/falco_events.jsonl").read().splitlines()
        falco.write_text(lines[0] + "\n" + lines[1][:40])  # second line incomplete
        col = RuntimeCollector(db_path=scanned_db)
        assert col.poll_once() == 1
        with open(falco, "a") as fh:
            fh.write(lines[1][40:] + "\n")
        assert col.poll_once() == 1
        assert col.poll_once() == 0
