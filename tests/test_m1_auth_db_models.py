"""Milestone 1 Test Suite: Database Schema, Models, Password Hashing, Sessions, and Config."""

from datetime import datetime, timedelta, timezone
import json
import sqlite3
import pytest

from sentrymesh.auth import (
    create_session,
    ensure_admin_user,
    hash_password,
    hash_token,
    invalidate_session,
    validate_session,
    verify_password,
)
from sentrymesh.config import get_settings
from sentrymesh.db import get_db_connection, init_db, now_utc_iso
from sentrymesh.models import (
    Alert,
    Asset,
    AttackPath,
    AttackPathEdge,
    AttackPathTechnique,
    CorrelationRule,
    Finding,
    GraphEdge,
    GraphNode,
    LLMExplanation,
    MitreTechnique,
    ScanJob,
    ScannerRun,
    Session,
    User,
)


@pytest.fixture
def mem_db():
    """Create an in-memory SQLite database initialized with SentryMesh schema and seeds."""
    conn = get_db_connection(":memory:")
    init_db(":memory:")
    # Re-apply schema directly on this connection because :memory: is per-connection
    from sentrymesh.db import SCHEMA_SQL, INITIAL_MITRE_TECHNIQUES, INITIAL_CORRELATION_RULES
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
    conn.commit()
    yield conn
    conn.close()


class TestDatabaseSchema:
    def test_all_15_tables_exist(self, mem_db):
        cursor = mem_db.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row["name"] for row in cursor.fetchall()}
        expected_tables = {
            "users",
            "sessions",
            "assets",
            "scan_jobs",
            "scanner_runs",
            "findings",
            "graph_nodes",
            "graph_edges",
            "correlation_rules",
            "attack_paths",
            "attack_path_edges",
            "mitre_techniques",
            "attack_path_techniques",
            "alerts",
            "llm_explanations",
        }
        for table in expected_tables:
            assert table in tables, f"Expected table {table} not found in database"

    def test_seeded_data(self, mem_db):
        cursor = mem_db.cursor()
        cursor.execute("SELECT COUNT(*) AS c FROM correlation_rules;")
        assert cursor.fetchone()["c"] == 7

        cursor.execute("SELECT COUNT(*) AS c FROM mitre_techniques;")
        assert cursor.fetchone()["c"] == 6

    def test_foreign_keys_enforced(self, mem_db):
        cursor = mem_db.cursor()
        with pytest.raises(sqlite3.IntegrityError):
            # Attempt inserting session with non-existent user_id
            cursor.execute(
                "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at) VALUES ('s1', 'nonexistent', 'thash', 'now', 'later');"
            )

    def test_check_constraints(self, mem_db):
        cursor = mem_db.cursor()
        # Invalid role
        with pytest.raises(sqlite3.IntegrityError):
            cursor.execute(
                "INSERT INTO users (id, email, password_hash, role, created_at) VALUES ('u1', 'u@test.local', 'h', 'superadmin', 'now');"
            )

        # Invalid scan_job status
        with pytest.raises(sqlite3.IntegrityError):
            cursor.execute(
                "INSERT INTO scan_jobs (id, job_type, status, started_at) VALUES ('j1', 'fixtures', 'unknown_status', 'now');"
            )

        # Alert must reference exactly one of attack_path_id or finding_id (XOR constraint)
        with pytest.raises(sqlite3.IntegrityError):
            cursor.execute(
                """
                INSERT INTO alerts (id, attack_path_id, finding_id, severity, message, channel, delivery_status, acknowledged, created_at)
                VALUES ('a1', NULL, NULL, 'high', 'msg', 'webhook', 'pending', 0, 'now');
                """
            )


class TestPasswordHashingAndAuth:
    def test_hash_format_and_verification(self):
        password = "SuperSecretPassword!456"
        hashed = hash_password(password)
        assert hashed.startswith("pbkdf2_sha256$200000$")
        assert verify_password(password, hashed) is True
        assert verify_password("WrongPassword", hashed) is False

    def test_salt_uniqueness(self):
        p = "IdenticalPassword"
        h1 = hash_password(p)
        h2 = hash_password(p)
        assert h1 != h2
        assert verify_password(p, h1) is True
        assert verify_password(p, h2) is True

    def test_user_creation_and_login(self, mem_db):
        user = User.create("analyst@sentrymesh.local", "AnalystPass123!", "analyst", mem_db)
        assert user.id is not None
        assert user.role == "analyst"

        # Successful login
        result = User.login("analyst@sentrymesh.local", "AnalystPass123!", mem_db)
        assert result is not None
        raw_token, session = result
        assert isinstance(raw_token, str)
        assert session.user_id == user.id

        # Failed login
        assert User.login("analyst@sentrymesh.local", "BadPassword", mem_db) is None
        assert User.login("unknown@sentrymesh.local", "AnalystPass123!", mem_db) is None

    def test_ensure_admin_user(self, mem_db):
        admin = ensure_admin_user(mem_db)
        assert admin["role"] == "admin"
        assert admin["email"] == get_settings().admin_email

        # Running again is idempotent
        admin2 = ensure_admin_user(mem_db)
        assert admin2["id"] == admin["id"]


class TestSessionsAndTokenManagement:
    def test_session_lifecycle(self, mem_db):
        user = User.create("test@sentrymesh.local", "password123", "admin", mem_db)
        raw_token, session_dict = create_session(user.id, mem_db, ttl_minutes=60)
        assert hash_token(raw_token) == session_dict["token_hash"]

        # Validate active session
        validated_user = validate_session(raw_token, mem_db)
        assert validated_user is not None
        assert validated_user["id"] == user.id

        # Invalidate session
        assert invalidate_session(raw_token, mem_db) is True
        assert validate_session(raw_token, mem_db) is None

    def test_session_expiry(self, mem_db):
        user = User.create("expired@sentrymesh.local", "password123", "analyst", mem_db)
        # Create session with -10 minute TTL (already expired)
        raw_token, session_dict = create_session(user.id, mem_db, ttl_minutes=-10)

        # Validate should return None for expired session
        assert validate_session(raw_token, mem_db) is None

        # Check Session domain object is_expired method
        session = Session(
            id=session_dict["id"],
            user_id=session_dict["user_id"],
            token_hash=session_dict["token_hash"],
            created_at=session_dict["created_at"],
            expires_at=session_dict["expires_at"],
        )
        assert session.is_expired() is True


class TestModelsAndActiveRecord:
    def test_asset_lifecycle_and_join_keys(self, mem_db):
        img = Asset(
            id="a-img-1",
            asset_type="image",
            name="vuln-app",
            namespace=None,
            cluster_ref="kind-sentrymesh",
            k8s_uid=None,
            image_digest="sha256:1234567890abcdef",
            first_seen="",
            last_seen="",
        ).upsert(mem_db)
        assert img.join_key() == "image:sha256:1234567890abcdef"

        workload = Asset(
            id="a-wl-1",
            asset_type="workload",
            name="frontend",
            namespace="default",
            cluster_ref="kind-sentrymesh",
            k8s_uid="uid-wl-1",
            image_digest="sha256:1234567890abcdef",
            first_seen="",
            last_seen="",
        ).upsert(mem_db)
        assert workload.join_key() == "workload:default:frontend"

        # Find by digest
        found = Asset.find_by_digest("sha256:1234567890abcdef", mem_db)
        assert found is not None
        assert found.image_digest == "sha256:1234567890abcdef"

    def test_finding_and_deduplication(self, mem_db):
        workload = Asset(
            id="a-wl-dedup",
            asset_type="workload",
            name="api-server",
            namespace="prod",
            cluster_ref=None,
            k8s_uid=None,
            image_digest=None,
            first_seen="",
            last_seen="",
        ).upsert(mem_db)

        f1 = Finding(
            id="f1",
            scan_job_id=None,
            asset_id=workload.id,
            source="trivy",
            finding_type="cve",
            severity="high",
            raw_score=7.8,
            detail={"cve_id": "CVE-2023-1234", "package": "openssl", "installed_version": "1.1.1"},
            detected_at=now_utc_iso(),
        ).save(mem_db)

        f2 = Finding(
            id="f2",
            scan_job_id=None,
            asset_id=workload.id,
            source="trivy",
            finding_type="cve",
            severity="critical",
            raw_score=9.8,
            detail={"cve_id": "CVE-2023-1234", "package": "openssl", "installed_version": "1.1.1"},
            detected_at=now_utc_iso(),
        )

        assert f1.is_duplicate_of(f2) is True

    def test_attack_path_scoring_and_fingerprint(self, mem_db):
        rule = CorrelationRule.find_by_code("R1", mem_db)
        assert rule is not None

        workload = Asset(
            id="a-wl-path",
            asset_type="workload",
            name="web-portal",
            namespace="sentrymesh-demo",
            cluster_ref=None,
            k8s_uid=None,
            image_digest=None,
            first_seen="",
            last_seen="",
        ).upsert(mem_db)

        path = AttackPath(
            id="p-1",
            rule_id=rule.id,
            primary_asset_id=workload.id,
            fingerprint="",
            evidence_level="potential",
            risk_score=0.0,
            score_breakdown={},
            status="open",
            created_at="",
            updated_at="",
        )
        fp = path.compute_fingerprint("R1", [workload.id], ["edge-1", "edge-2"])
        assert len(fp) == 64  # SHA-256 hex string

        # Risk score calculation formula check
        score = path.compute_risk_score(max_cvss=9.8, exposure=8.0, privilege=5.0, hops=2)
        # base = min(10, 0.40 * 9.8 + 0.25 * 8.0 + 0.20 * 5.0 + 0.15 * (1 * 10/3))
        # 3.92 + 2.0 + 1.0 + 0.5 = 7.42 * 1.0 = 7.42
        assert score == 7.42
        assert path.exceeds_threshold(5.0) is True

        # Upgrade evidence to corroborated (multiplier 1.25)
        upgraded = path.upgrade_evidence("corroborated", mem_db)
        assert upgraded is True
        assert path.evidence_level == "corroborated"
        assert path.risk_score == round(min(10.0, 7.42 * 1.25), 2)  # 9.28

    def test_alert_and_llm_explanation_xor_constraint(self, mem_db):
        rule = CorrelationRule.find_by_code("R1", mem_db)
        workload = Asset(
            id="a-wl-alert",
            asset_type="workload",
            name="db",
            namespace="default",
            cluster_ref=None,
            k8s_uid=None,
            image_digest=None,
            first_seen="",
            last_seen="",
        ).upsert(mem_db)

        path = AttackPath(
            id="p-alert-test",
            rule_id=rule.id,
            primary_asset_id=workload.id,
            fingerprint="test-fp-1",
            evidence_level="potential",
            risk_score=8.5,
            score_breakdown={"final_score": 8.5},
            status="open",
            created_at="",
            updated_at="",
        ).save(mem_db)

        # Alert for path
        alert = Alert.raise_for_path(path, "Critical attack path detected", "critical", conn=mem_db)
        assert alert.id is not None
        assert alert.attack_path_id == path.id
        assert alert.finding_id is None

        # Template fallback explanation
        expl = LLMExplanation.use_template_fallback(path=path).save(mem_db)
        assert expl.attack_path_id == path.id
        assert expl.is_fallback is True
        assert expl.validation_status == "valid"
