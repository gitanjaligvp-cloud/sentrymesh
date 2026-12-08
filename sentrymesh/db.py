"""Database initialization, schema management, and connection helpers for SentryMesh.

Uses SQLite with WAL mode, foreign keys enabled, busy timeout, and provides
a context manager for transactions and an active-record-like repository pattern.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import sqlite3
from typing import Any, Dict, Generator, List, Optional
import uuid

from sentrymesh.config import get_settings


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'analyst')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    asset_type TEXT NOT NULL CHECK(asset_type IN ('image', 'workload', 'service_account', 'role', 'namespace', 'node')),
    name TEXT NOT NULL,
    namespace TEXT,
    cluster_ref TEXT,
    k8s_uid TEXT,
    image_digest TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_identity
    ON assets(asset_type, name, ifnull(namespace, ''), ifnull(cluster_ref, ''));

CREATE TABLE IF NOT EXISTS scan_jobs (
    id TEXT PRIMARY KEY,
    triggered_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    job_type TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    error_message TEXT
);

CREATE TABLE IF NOT EXISTS scanner_runs (
    id TEXT PRIMARY KEY,
    scan_job_id TEXT NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    scanner TEXT NOT NULL CHECK(scanner IN ('trivy', 'kubescape')),
    status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'completed', 'partial', 'failed')),
    error_message TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_job_id TEXT REFERENCES scan_jobs(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source TEXT NOT NULL CHECK(source IN ('trivy', 'kubescape', 'runtime')),
    finding_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    raw_score REAL NOT NULL,
    detail TEXT NOT NULL,
    pod_uid TEXT,
    event_time TEXT,
    detected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT PRIMARY KEY,
    asset_id TEXT REFERENCES assets(id) ON DELETE CASCADE,
    finding_id TEXT REFERENCES findings(id) ON DELETE CASCADE,
    node_type TEXT NOT NULL,
    CHECK ((asset_id IS NOT NULL AND finding_id IS NULL) OR (asset_id IS NULL AND finding_id IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS correlation_rules (
    id TEXT PRIMARY KEY,
    rule_code TEXT UNIQUE NOT NULL,
    rule_name TEXT NOT NULL,
    rule_type TEXT NOT NULL CHECK(rule_type IN ('static', 'runtime')),
    description TEXT NOT NULL,
    pattern_definition TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_edges (
    id TEXT PRIMARY KEY,
    source_node_id TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    target_node_id TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    rule_id TEXT REFERENCES correlation_rules(id) ON DELETE SET NULL,
    relation_type TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 1.0
);

CREATE TABLE IF NOT EXISTS attack_paths (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL REFERENCES correlation_rules(id),
    primary_asset_id TEXT NOT NULL REFERENCES assets(id),
    fingerprint TEXT UNIQUE NOT NULL,
    evidence_level TEXT NOT NULL CHECK(evidence_level IN ('potential', 'corroborated', 'confirmed')),
    risk_score REAL NOT NULL,
    score_breakdown TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open', 'resolved', 'suppressed')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_path_edges (
    attack_path_id TEXT NOT NULL REFERENCES attack_paths(id) ON DELETE CASCADE,
    graph_edge_id TEXT NOT NULL REFERENCES graph_edges(id) ON DELETE CASCADE,
    step_order INTEGER NOT NULL,
    PRIMARY KEY (attack_path_id, graph_edge_id)
);

CREATE TABLE IF NOT EXISTS mitre_techniques (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    tactic TEXT NOT NULL,
    matrix TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS attack_path_techniques (
    attack_path_id TEXT NOT NULL REFERENCES attack_paths(id) ON DELETE CASCADE,
    technique_id TEXT NOT NULL REFERENCES mitre_techniques(id) ON DELETE CASCADE,
    PRIMARY KEY (attack_path_id, technique_id)
);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    attack_path_id TEXT REFERENCES attack_paths(id) ON DELETE CASCADE,
    finding_id TEXT REFERENCES findings(id) ON DELETE CASCADE,
    acknowledged_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    message TEXT NOT NULL,
    channel TEXT NOT NULL,
    delivery_status TEXT NOT NULL CHECK(delivery_status IN ('delivered', 'failed', 'skipped', 'pending')),
    acknowledged INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    CHECK ((attack_path_id IS NOT NULL AND finding_id IS NULL) OR (attack_path_id IS NULL AND finding_id IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS llm_explanations (
    id TEXT PRIMARY KEY,
    attack_path_id TEXT REFERENCES attack_paths(id) ON DELETE CASCADE,
    finding_id TEXT REFERENCES findings(id) ON DELETE CASCADE,
    model_name TEXT NOT NULL,
    prompt_used TEXT NOT NULL,
    explanation_text TEXT NOT NULL,
    cited_evidence_ids TEXT NOT NULL,
    validation_status TEXT NOT NULL CHECK(validation_status IN ('valid', 'invalid', 'error')),
    is_fallback INTEGER NOT NULL DEFAULT 0,
    generated_at TEXT NOT NULL,
    CHECK ((attack_path_id IS NOT NULL AND finding_id IS NULL) OR (attack_path_id IS NULL AND finding_id IS NOT NULL))
);
"""

# Seed MITRE techniques
INITIAL_MITRE_TECHNIQUES = [
    {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "matrix": "Containers"},
    {"id": "T1611", "name": "Escape to Host", "tactic": "Privilege Escalation", "matrix": "Containers"},
    {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion", "matrix": "Enterprise"},
    {"id": "T1552", "name": "Unsecured Credentials", "tactic": "Credential Access", "matrix": "Enterprise"},
    {"id": "T1609", "name": "Execution in Container", "tactic": "Execution", "matrix": "Containers"},
    {"id": "T1610", "name": "Deploy Container", "tactic": "Execution", "matrix": "Containers"},
]

# Seed Correlation Rules R1 to R7
INITIAL_CORRELATION_RULES = [
    {
        "rule_code": "R1",
        "rule_name": "Internet-exposed workload with critical/high CVE",
        "rule_type": "static",
        "description": "Internet-exposed workload (LoadBalancer, NodePort or hostNetwork) with a critical or high CVE. Technique T1190.",
        "pattern_definition": json.dumps({
            "trigger_event": "exec",
            "later_steps": ["token_read"],
            "technique_ids": ["T1190"],
            "min_cve_severity": "high",
            "exposure_required": ["load_balancer", "node_port", "host_network"]
        }),
    },
    {
        "rule_code": "R2",
        "rule_name": "Vulnerable privileged workload enabling container escape",
        "rule_type": "static",
        "description": "Vulnerable workload that is privileged or allows privilege escalation, enabling container escape. Technique T1611.",
        "pattern_definition": json.dumps({
            "trigger_event": "exec",
            "later_steps": ["pod_create"],
            "technique_ids": ["T1611"],
            "min_cve_severity": "medium",
            "privilege_required": ["privileged", "allow_privilege_escalation"]
        }),
    },
    {
        "rule_code": "R3",
        "rule_name": "Vulnerable workload with cluster-admin service account",
        "rule_type": "static",
        "description": "Vulnerable workload whose service account is bound to cluster-admin or a wildcard role. Technique T1078.",
        "pattern_definition": json.dumps({
            "trigger_event": "exec",
            "later_steps": ["token_read", "secret_read"],
            "technique_ids": ["T1078"],
            "min_cve_severity": "medium",
            "role_binding_required": ["cluster-admin", "wildcard"]
        }),
    },
    {
        "rule_code": "R4",
        "rule_name": "Vulnerable workload with dangerous host mount",
        "rule_type": "static",
        "description": "Vulnerable workload with a hostPath or runtime socket mount, enabling node compromise. Technique T1611.",
        "pattern_definition": json.dumps({
            "trigger_event": "exec",
            "later_steps": ["token_read"],
            "technique_ids": ["T1611"],
            "min_cve_severity": "medium",
            "mount_required": ["host_path", "docker_socket", "containerd_socket"]
        }),
    },
    {
        "rule_code": "R5",
        "rule_name": "Workload with powerful service account for credential theft",
        "rule_type": "static",
        "description": "Workload whose service account can read secrets or create pods, enabling credential theft and lateral movement. Technique T1552.",
        "pattern_definition": json.dumps({
            "trigger_event": "exec",
            "later_steps": ["secret_read", "pod_create"],
            "technique_ids": ["T1552"],
            "min_cve_severity": "medium",
            "sa_permissions": ["secrets:get", "pods:create"]
        }),
    },
    {
        "rule_code": "R6",
        "rule_name": "Pod exec followed by token read",
        "rule_type": "runtime",
        "description": "Shell or exec in a pod followed by a service account token read within the window. T1609 then T1552.",
        "pattern_definition": json.dumps({
            "steps": ["exec", "token_read"],
            "technique_ids": ["T1609", "T1552"]
        }),
    },
    {
        "rule_code": "R7",
        "rule_name": "Token read followed by secret read or pod create",
        "rule_type": "runtime",
        "description": "Token read followed by a secret read or pod create through the API. T1552 then T1610.",
        "pattern_definition": json.dumps({
            "steps": ["token_read", ["secret_read", "pod_create"]],
            "technique_ids": ["T1552", "T1610"]
        }),
    },
]


def dict_factory(cursor: sqlite3.Cursor, row: tuple) -> Dict[str, Any]:
    """Convert SQLite row to dictionary."""
    fields = [column[0] for column in cursor.description]
    return {key: value for key, value in zip(fields, row)}


def get_db_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Create and configure a SQLite connection."""
    if db_path is None:
        db_path = get_settings().db_path
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.row_factory = dict_factory
    conn.execute("PRAGMA foreign_keys = ON;")
    if db_path != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
    return conn


@contextmanager
def get_db(db_path: Optional[str] = None) -> Generator[sqlite3.Connection, None, None]:
    """Context manager for obtaining a database connection."""
    conn = get_db_connection(db_path)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Generator[sqlite3.Cursor, None, None]:
    """Context manager for atomic database transaction."""
    cursor = conn.cursor()
    try:
        yield cursor
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_db(db_path: Optional[str] = None) -> None:
    """Initialize database tables and seed required initial data."""
    with get_db(db_path) as conn:
        with transaction(conn) as cursor:
            cursor.executescript(SCHEMA_SQL)

            # Lightweight migration for databases created before scan_jobs.error_message existed.
            cols = [c["name"] for c in cursor.execute("PRAGMA table_info(scan_jobs);").fetchall()]
            if "error_message" not in cols:
                cursor.execute("ALTER TABLE scan_jobs ADD COLUMN error_message TEXT;")

            # Seed MITRE techniques if empty
            cursor.execute("SELECT COUNT(*) AS count FROM mitre_techniques;")
            res = cursor.fetchone()
            if res and res["count"] == 0:
                for tech in INITIAL_MITRE_TECHNIQUES:
                    cursor.execute(
                        "INSERT INTO mitre_techniques (id, name, tactic, matrix) VALUES (?, ?, ?, ?);",
                        (tech["id"], tech["name"], tech["tactic"], tech["matrix"])
                    )

            # Seed correlation rules if empty
            cursor.execute("SELECT COUNT(*) AS count FROM correlation_rules;")
            res = cursor.fetchone()
            if res and res["count"] == 0:
                now_str = datetime.now(timezone.utc).isoformat()
                for rule in INITIAL_CORRELATION_RULES:
                    rule_id = str(uuid.uuid4())
                    cursor.execute(
                        """
                        INSERT INTO correlation_rules (id, rule_code, rule_name, rule_type, description, pattern_definition, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        (rule_id, rule["rule_code"], rule["rule_name"], rule["rule_type"], rule["description"], rule["pattern_definition"], now_str)
                    )


def now_utc_iso() -> str:
    """Helper returning current UTC datetime formatted as ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat()
