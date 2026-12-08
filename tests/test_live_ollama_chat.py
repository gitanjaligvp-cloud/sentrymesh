import pytest
from fastapi.testclient import TestClient

from sentrymesh.api.app import create_app
from sentrymesh.auth import create_session
from sentrymesh.config import get_settings
from sentrymesh.db import SCHEMA_SQL, get_db
from sentrymesh.models.user import User


def _setup_db(path, monkeypatch):
    monkeypatch.setenv("SM_DB_PATH", str(path))
    monkeypatch.setenv("SM_LLM_PROVIDER", "template")
    import sqlite3
    conn = sqlite3.connect(str(path))
    conn.executescript(SCHEMA_SQL)
    from sentrymesh.db import INITIAL_MITRE_TECHNIQUES, INITIAL_CORRELATION_RULES, now_utc_iso
    for tech in INITIAL_MITRE_TECHNIQUES:
        conn.execute("INSERT INTO mitre_techniques (id,name,tactic,matrix) VALUES (?,?,?,?)", (tech["id"], tech["name"], tech["tactic"], tech["matrix"]))
    for rule in INITIAL_CORRELATION_RULES:
        conn.execute("INSERT INTO correlation_rules (id,rule_code,rule_name,rule_type,description,pattern_definition,created_at) VALUES (?,?,?,?,?,?,?)", ("rule-"+rule["rule_code"],rule["rule_code"],rule["rule_name"],rule["rule_type"],rule["description"],rule["pattern_definition"],now_utc_iso()))
    user = User.create("admin@sentrymesh.local", "pass", "admin", conn)
    conn.commit(); conn.close()


def test_chat_endpoint_uses_grounded_scan_context(tmp_path, monkeypatch):
    db = tmp_path / "chat.db"
    _setup_db(db, monkeypatch)
    app = create_app()
    client = TestClient(app)
    with get_db(str(db)) as conn:
        user = User.find_by_email("admin@sentrymesh.local", conn)
        token, _ = create_session(user.id, conn)
    res = client.post("/llm/chat", json={"question": "What should I investigate first?"}, headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["answer"]
    assert res.json()["context_scope"] == "latest scan + attack paths + findings"
