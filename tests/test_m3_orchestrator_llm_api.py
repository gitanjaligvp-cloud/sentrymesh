"""Milestone 3 Test Suite: Orchestrator, Alerts, LLM layer with template fallback, and REST API."""

import json
from pathlib import Path
import sqlite3
import pytest
from fastapi.testclient import TestClient

from sentrymesh.api.app import create_app
from sentrymesh.auth import hash_password, create_session, ensure_admin_user
from sentrymesh.config import get_settings
from sentrymesh.db import (
    INITIAL_CORRELATION_RULES,
    INITIAL_MITRE_TECHNIQUES,
    SCHEMA_SQL,
    get_db,
    get_db_connection,
    init_db,
    now_utc_iso,
)
from sentrymesh.llm.provider import LLMProvider, TemplateProvider, get_llm_provider
from sentrymesh.llm.template import generate_template_explanation
from sentrymesh.llm.validator import validate_llm_response
from sentrymesh.models import Alert, AttackPath, ScanJob, User
from sentrymesh.orchestrator import ScanOrchestrator


@pytest.fixture
def test_db_path(tmp_path):
    """Create a temporary SQLite database for test isolation."""
    db_file = tmp_path / "test_sentrymesh.db"
    conn = sqlite3.connect(str(db_file))
    conn.executescript(SCHEMA_SQL)
    for tech in INITIAL_MITRE_TECHNIQUES:
        conn.execute(
            "INSERT INTO mitre_techniques (id, name, tactic, matrix) VALUES (?, ?, ?, ?);",
            (tech["id"], tech["name"], tech["tactic"], tech["matrix"]),
        )
    for rule in INITIAL_CORRELATION_RULES:
        conn.execute(
            """
            INSERT INTO correlation_rules (id, rule_code, rule_name, rule_type, description, pattern_definition, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            ("rule-" + rule["rule_code"], rule["rule_code"], rule["rule_name"], rule["rule_type"], rule["description"], rule["pattern_definition"], now_utc_iso()),
        )
    ensure_admin_user(conn)
    conn.commit()
    conn.close()
    return str(db_file)


class TestLLMValidationAndFallback:
    def test_llm_validation_rejects_hallucinated_ids(self):
        allowed_ids = ["CVE-2023-38606", "C-0057"]
        hallucinated_output = json.dumps({
            "explanation": "Exploits CVE-2023-99999 and C-0057 to compromise host.",
            "cited_evidence_ids": ["CVE-2023-99999", "C-0057"],
        })
        is_valid, data, err = validate_llm_response(hallucinated_output, allowed_ids)
        assert is_valid is False
        assert "CVE-2023-99999" in err

    def test_llm_validation_accepts_valid_json(self):
        allowed_ids = ["CVE-2023-38606", "C-0057"]
        valid_output = "```json\n" + json.dumps({
            "explanation": "Exploits CVE-2023-38606 in the vulnerable container.",
            "cited_evidence_ids": ["CVE-2023-38606"],
        }) + "\n```"
        is_valid, data, err = validate_llm_response(valid_output, allowed_ids)
        assert is_valid is True
        assert data["cited_evidence_ids"] == ["CVE-2023-38606"]

    def test_template_fallback_provider(self):
        provider = TemplateProvider()
        res = provider.explain_path(
            path_summary={"risk_score": 8.5},
            allowed_evidence_ids=["CVE-2023-38606"],
            allowed_technique_ids=["T1190"],
        )
        assert res["validation_status"] == "valid"
        assert len(res["explanation"]) > 0


class TestScanOrchestrator:
    def test_orchestrator_e2e_fixture_scan(self, test_db_path, monkeypatch):
        monkeypatch.setenv("SM_DB_PATH", test_db_path)
        monkeypatch.setenv("SM_SCAN_MODE", "fixtures")

        orchestrator = ScanOrchestrator(db_path=test_db_path)
        job = orchestrator.execute_scan(job_id="job-e2e-1", triggered_by="admin-user", scan_mode="fixtures")

        assert job.status == "completed"

        # Check findings stored in DB
        with get_db(test_db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS c FROM findings;")
            assert cursor.fetchone()["c"] > 0

            # Check attack paths generated
            cursor.execute("SELECT * FROM attack_paths;")
            paths = cursor.fetchall()
            assert len(paths) >= 1

            # Check alerts generated for paths above threshold
            cursor.execute("SELECT * FROM alerts;")
            alerts = cursor.fetchall()
            assert len(alerts) >= 1

            # Check LLM explanations stored
            cursor.execute("SELECT * FROM llm_explanations;")
            expls = cursor.fetchall()
            assert len(expls) >= 1

    def test_second_scan_no_duplicate_alert(self, test_db_path, monkeypatch):
        monkeypatch.setenv("SM_DB_PATH", test_db_path)
        monkeypatch.setenv("SM_SCAN_MODE", "fixtures")

        orchestrator = ScanOrchestrator(db_path=test_db_path)

        # Run 1
        job1 = orchestrator.execute_scan(job_id="job-run-1", scan_mode="fixtures")
        assert job1.status == "completed"

        with get_db(test_db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS c FROM alerts;")
            initial_alert_count = cursor.fetchone()["c"]
            assert initial_alert_count > 0

        # Run 2 on identical fixtures
        job2 = orchestrator.execute_scan(job_id="job-run-2", scan_mode="fixtures")
        assert job2.status == "completed"

        with get_db(test_db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) AS c FROM alerts;")
            second_alert_count = cursor.fetchone()["c"]

            # Must not raise new alerts for unchanged scan
            assert second_alert_count == initial_alert_count

    def test_partial_scanner_failure(self, test_db_path, monkeypatch):
        monkeypatch.setenv("SM_DB_PATH", test_db_path)
        monkeypatch.setenv("SM_SCAN_MODE", "fixtures")

        # Mock Kubescape to simulate failure while Trivy succeeds
        from sentrymesh.scanners.kubescape import KubescapeScanner
        def failing_run(self):
            raise RuntimeError("Simulated Kubescape error")

        monkeypatch.setattr(KubescapeScanner, "run", failing_run)

        orchestrator = ScanOrchestrator(db_path=test_db_path)
        job = orchestrator.execute_scan(job_id="job-partial-test", scan_mode="fixtures")

        assert job.status == "partial"


class TestRestAPI:
    @pytest.fixture
    def client(self, test_db_path, monkeypatch):
        monkeypatch.setenv("SM_DB_PATH", test_db_path)
        monkeypatch.setenv("SM_SCAN_MODE", "fixtures")
        # The test runs the scan itself; stop the endpoint's background thread racing it on the same job id.
        import sentrymesh.api.scans as scans_api
        monkeypatch.setattr(scans_api, "_run_scan_job", lambda *a, **k: None)
        app = create_app()
        return TestClient(app)

    @pytest.fixture
    def admin_token(self, client, test_db_path):
        resp = client.post("/auth/login", json={
            "email": get_settings().admin_email,
            "password": get_settings().admin_password,
        })
        assert resp.status_code == 200
        return resp.json()["access_token"]

    @pytest.fixture
    def analyst_token(self, client, test_db_path):
        with get_db(test_db_path) as conn:
            user = User.create("analyst@sentrymesh.local", "AnalystPass123!", "analyst", conn)
            raw_token, _ = create_session(user.id, conn)
            return raw_token

    def test_auth_401_unauthorized(self, client):
        # Protected endpoints must reject unauthenticated requests
        resp = client.get("/paths")
        assert resp.status_code == 401

        resp = client.post("/scans", json={})
        assert resp.status_code == 401

        resp = client.get("/findings")
        assert resp.status_code == 401

    def test_auth_403_forbidden_for_analyst(self, client, analyst_token):
        # Triggering scans requires admin
        headers = {"Authorization": f"Bearer {analyst_token}"}
        resp = client.post("/scans", json={"mode": "fixtures"}, headers=headers)
        assert resp.status_code == 403

    def test_end_to_end_api_flow(self, client, admin_token, test_db_path):
        headers = {"Authorization": f"Bearer {admin_token}"}

        # 1. Health checks (unauthenticated)
        h_resp = client.get("/health")
        assert h_resp.status_code == 200
        assert h_resp.json()["status"] == "ok"

        ht_resp = client.get("/health/tools")
        assert ht_resp.status_code == 200
        assert "tools" in ht_resp.json()

        # 2. Trigger scan (admin)
        scan_resp = client.post("/scans", json={"mode": "fixtures"}, headers=headers)
        assert scan_resp.status_code == 202
        job_id = scan_resp.json()["job_id"]

        # Run scan synchronously to ensure completion for the assertions
        orchestrator = ScanOrchestrator(db_path=test_db_path)
        orchestrator.execute_scan(job_id=job_id, scan_mode="fixtures")

        # 3. Query scan job status
        job_resp = client.get(f"/scans/{job_id}", headers=headers)
        assert job_resp.status_code == 200
        assert job_resp.json()["status"] == "completed"

        # 4. Query attack paths
        paths_resp = client.get("/paths", headers=headers)
        assert paths_resp.status_code == 200
        paths = paths_resp.json()
        assert len(paths) >= 1
        path_id = paths[0]["id"]

        # 5. Query attack path detail
        detail_resp = client.get(f"/paths/{path_id}", headers=headers)
        assert detail_resp.status_code == 200
        detail = detail_resp.json()
        assert "steps" in detail
        assert "techniques" in detail
        assert "explanation" in detail

        # 6. Suppress attack path
        suppress_resp = client.post(f"/paths/{path_id}/suppress", headers=headers)
        assert suppress_resp.status_code == 200
        assert suppress_resp.json()["status"] == "suppressed"

        # 7. Query alerts and acknowledge
        alerts_resp = client.get("/alerts", headers=headers)
        assert alerts_resp.status_code == 200
        alerts = alerts_resp.json()
        if alerts:
            alert_id = alerts[0]["id"]
            ack_resp = client.post(f"/alerts/{alert_id}/ack", headers=headers)
            assert ack_resp.status_code == 200
            assert ack_resp.json()["status"] == "acknowledged"

        # 8. Query graph representation
        graph_resp = client.get("/graph", headers=headers)
        assert graph_resp.status_code == 200
        assert "nodes" in graph_resp.json()
        assert "edges" in graph_resp.json()

        # 9. Query LLM status
        llm_resp = client.get("/llm/status", headers=headers)
        assert llm_resp.status_code == 200
        assert "provider" in llm_resp.json()
