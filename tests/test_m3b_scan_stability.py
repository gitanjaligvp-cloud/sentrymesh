"""Repeated identical scans must not grow the graph, duplicate findings or raise new alerts."""

import sqlite3
import uuid

import pytest

from sentrymesh.config import get_settings
from sentrymesh.db import INITIAL_CORRELATION_RULES, INITIAL_MITRE_TECHNIQUES, SCHEMA_SQL, get_db
from sentrymesh.models import Finding
from sentrymesh.orchestrator import ScanOrchestrator


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = tmp_path / "stab.db"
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
    monkeypatch.setenv("SM_DB_PATH", str(path))
    monkeypatch.setenv("SM_LLM_PROVIDER", "template")
    return str(path)


def _counts(db):
    with get_db(db) as c:
        return {t: c.execute(f"SELECT COUNT(*) n FROM {t}").fetchone()["n"]
                for t in ("findings", "graph_nodes", "graph_edges", "attack_paths", "alerts", "llm_explanations")}


class TestScanStability:
    def test_second_identical_scan_changes_nothing(self, db):
        orch = ScanOrchestrator(db_path=db)
        assert orch.execute_scan("s1", scan_mode="fixtures").status == "completed"
        first = _counts(db)
        assert orch.execute_scan("s2", scan_mode="fixtures").status == "completed"
        assert _counts(db) == first

    def test_finding_ids_are_deterministic(self):
        a = Finding.stable_id("trivy", "asset-1", "cve", "CVE-2023-1", "openssl")
        assert a == Finding.stable_id("trivy", "asset-1", "cve", "CVE-2023-1", "openssl")
        assert a != Finding.stable_id("trivy", "asset-1", "cve", "CVE-2023-2", "openssl")

    def test_resolved_path_reopens_and_no_paths_lost_on_rescan(self, db):
        orch = ScanOrchestrator(db_path=db)
        orch.execute_scan("s1", scan_mode="fixtures")
        with get_db(db) as c:
            c.execute("UPDATE attack_paths SET status = 'resolved'")
            c.commit()
        orch.execute_scan("s2", scan_mode="fixtures")
        with get_db(db) as c:
            open_n = c.execute("SELECT COUNT(*) n FROM attack_paths WHERE status = 'open'").fetchone()["n"]
            total = c.execute("SELECT COUNT(*) n FROM attack_paths").fetchone()["n"]
        assert open_n == total

    def test_no_default_admin_password_in_settings(self, monkeypatch):
        monkeypatch.delenv("SM_ADMIN_PASSWORD")
        assert get_settings().admin_password == ""
