"""Authentication, session management, and authorization module for SentryMesh.

Implements PBKDF2-HMAC-SHA256 password hashing with per-user salt and 200,000 iterations,
SHA-256 session token hashing with TTL expiration, and role-based access control.
"""

from datetime import datetime, timedelta, timezone
import sys
import hashlib
import hmac
import os
import secrets
import sqlite3
from typing import Optional, Tuple
import uuid

from fastapi import Depends, Header, HTTPException, Request, status

from sentrymesh.config import auth_bypass_active, get_settings
from sentrymesh.db import get_db, now_utc_iso


ITERATIONS = 200000


def hash_password(plain_password: str, salt: Optional[bytes] = None) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with per-user salt."""
    if salt is None:
        salt = os.urandom(16)
    hash_bytes = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt,
        ITERATIONS,
    )
    return f"pbkdf2_sha256${ITERATIONS}${salt.hex()}${hash_bytes.hex()}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Verify plain password against stored hash using constant-time comparison."""
    try:
        parts = stored_hash.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_hash = parts[3]
        test_hash_bytes = hashlib.pbkdf2_hmac(
            "sha256",
            plain_password.encode("utf-8"),
            salt,
            iterations,
        )
        return hmac.compare_digest(test_hash_bytes.hex(), expected_hash)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hash of a raw session token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_token() -> str:
    """Generate a cryptographically secure random session token."""
    return secrets.token_urlsafe(32)


def create_session(
    user_id: str,
    conn: sqlite3.Connection,
    ttl_minutes: Optional[int] = None,
) -> Tuple[str, dict]:
    """Create a new session, storing only the token hash and returning (raw_token, session_dict)."""
    if ttl_minutes is None:
        ttl_minutes = get_settings().session_ttl_minutes

    raw_token = generate_session_token()
    token_hash_str = hash_token(raw_token)
    session_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    expires_at = (now + timedelta(minutes=ttl_minutes)).isoformat()
    created_at = now.isoformat()

    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at)
        VALUES (?, ?, ?, ?, ?);
        """,
        (session_id, user_id, token_hash_str, created_at, expires_at),
    )
    conn.commit()

    return raw_token, {
        "id": session_id,
        "user_id": user_id,
        "token_hash": token_hash_str,
        "created_at": created_at,
        "expires_at": expires_at,
    }


def validate_session(raw_token: str, conn: sqlite3.Connection) -> Optional[dict]:
    """Validate a session token. Returns user record dictionary if valid and not expired, else None."""
    token_hash_str = hash_token(raw_token)
    now_str = now_utc_iso()

    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT s.id AS session_id, s.expires_at, u.id AS user_id, u.email, u.role, u.created_at
        FROM sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.token_hash = ? AND s.expires_at > ?;
        """,
        (token_hash_str, now_str),
    )
    row = cursor.fetchone()
    if not row:
        return None
    return {
        "session_id": row["session_id"],
        "id": row["user_id"],
        "email": row["email"],
        "role": row["role"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
    }


def invalidate_session(raw_token: str, conn: sqlite3.Connection) -> bool:
    """Invalidate / delete a session by its raw token."""
    token_hash_str = hash_token(raw_token)
    cursor = conn.cursor()
    cursor.execute("DELETE FROM sessions WHERE token_hash = ?;", (token_hash_str,))
    conn.commit()
    return cursor.rowcount > 0


def ensure_admin_user(conn: sqlite3.Connection) -> dict:
    """Ensure the initial admin user from configuration exists."""
    settings = get_settings()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email = ?;", (settings.admin_email,))
    user = cursor.fetchone()
    if user:
        return user

    user_id = str(uuid.uuid4())
    password = settings.admin_password
    if not password:
        # No secret in code: generate one and show it exactly once.
        password = secrets.token_urlsafe(16)
        print(
            f"[sentrymesh] Generated admin password for {settings.admin_email} (shown once): {password}\n"
            "[sentrymesh] Set SM_ADMIN_PASSWORD to choose your own.",
            file=sys.stderr,
        )
    hashed_pw = hash_password(password)
    created_at = now_utc_iso()

    cursor.execute(
        """
        INSERT INTO users (id, email, password_hash, role, created_at)
        VALUES (?, ?, ?, 'admin', ?);
        """,
        (user_id, settings.admin_email, hashed_pw, created_at),
    )
    conn.commit()
    return {
        "id": user_id,
        "email": settings.admin_email,
        "password_hash": hashed_pw,
        "role": "admin",
        "created_at": created_at,
    }


_LOCAL_CLIENTS = ("127.0.0.1", "::1", "localhost", "testclient")


def _local_dev_user() -> dict:
    """The real admin row, used when the loopback-only login bypass is enabled.

    A real user id is required because scan_jobs.triggered_by is a foreign key to users(id).
    """
    with get_db() as conn:
        user = ensure_admin_user(conn)
        return {
            "id": user["id"],
            "email": user["email"],
            "role": user["role"],
            "created_at": user["created_at"],
            "auth_mode": "local-dev (SM_AUTH_DISABLED)",
        }


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(None),
) -> dict:
    """FastAPI dependency for authenticating requests via Bearer token."""
    if auth_bypass_active(get_settings()):
        client_host = request.client.host if request.client else ""
        if client_host in _LOCAL_CLIENTS:
            return _local_dev_user()
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid Authorization header format. Expected 'Bearer <token>'",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_token = parts[1]
    with get_db() as conn:
        user = validate_session(raw_token, conn)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session invalid or expired",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user


def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    """FastAPI dependency requiring 'admin' role."""
    if current_user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required",
        )
    return current_user


def require_analyst_or_admin(current_user: dict = Depends(get_current_user)) -> dict:
    """FastAPI dependency requiring at least 'analyst' or 'admin' role."""
    if current_user.get("role") not in ("admin", "analyst"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst or Admin privileges required",
        )
    return current_user
