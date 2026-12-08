"""Local-dev login bypass (SM_AUTH_DISABLED) must only work for loopback servers and loopback clients."""

import pytest
from fastapi import HTTPException, Request

from sentrymesh.auth import get_current_user
from sentrymesh.db import get_db, init_db


def _request(host: str) -> Request:
    return Request({"type": "http", "client": (host, 50000), "headers": [], "method": "GET", "path": "/"})


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("SM_DB_PATH", str(tmp_path / "bypass.db"))
    monkeypatch.setenv("SM_ADMIN_PASSWORD", "test-admin-password-1")
    init_db()


def test_login_required_by_default(db, monkeypatch):
    monkeypatch.delenv("SM_AUTH_DISABLED", raising=False)
    with pytest.raises(HTTPException) as exc:
        get_current_user(_request("127.0.0.1"), None)
    assert exc.value.status_code == 401


def test_bypass_returns_real_admin_user(db, monkeypatch):
    monkeypatch.setenv("SM_AUTH_DISABLED", "true")
    monkeypatch.setenv("SM_HOST", "127.0.0.1")
    user = get_current_user(_request("127.0.0.1"), None)
    assert user["role"] == "admin"
    with get_db() as conn:  # scan_jobs.triggered_by is a foreign key to users(id)
        assert conn.execute("SELECT 1 AS x FROM users WHERE id = ?;", (user["id"],)).fetchone()


def test_bypass_refused_for_remote_client(db, monkeypatch):
    monkeypatch.setenv("SM_AUTH_DISABLED", "true")
    monkeypatch.setenv("SM_HOST", "127.0.0.1")
    with pytest.raises(HTTPException) as exc:
        get_current_user(_request("10.0.0.5"), None)
    assert exc.value.status_code == 401


def test_bypass_ignored_when_not_bound_to_loopback(db, monkeypatch):
    monkeypatch.setenv("SM_AUTH_DISABLED", "true")
    monkeypatch.setenv("SM_HOST", "0.0.0.0")
    with pytest.raises(HTTPException) as exc:
        get_current_user(_request("127.0.0.1"), None)
    assert exc.value.status_code == 401
