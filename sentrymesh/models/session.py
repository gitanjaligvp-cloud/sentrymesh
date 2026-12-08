"""Session domain model."""

from dataclasses import dataclass
from datetime import datetime, timezone
import sqlite3
from typing import Optional

from sentrymesh.auth import hash_token
from sentrymesh.models.user import User


@dataclass
class Session:
    id: str
    user_id: str
    token_hash: str
    created_at: str
    expires_at: str

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        """Check if session is expired relative to current or given time."""
        if now is None:
            now = datetime.now(timezone.utc)
        exp = datetime.fromisoformat(self.expires_at)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return now >= exp

    @classmethod
    def validate(cls, token: str, conn: sqlite3.Connection) -> Optional[User]:
        """Validate raw token against stored hash and expiry, returning associated User if valid."""
        token_hash_str = hash_token(token)
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT s.*, u.id AS u_id, u.email, u.password_hash, u.role, u.created_at AS u_created_at
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.token_hash = ?;
            """,
            (token_hash_str,),
        )
        row = cursor.fetchone()
        if not row:
            return None

        session = cls(
            id=row["id"],
            user_id=row["user_id"],
            token_hash=row["token_hash"],
            created_at=row["created_at"],
            expires_at=row["expires_at"],
        )
        if session.is_expired():
            return None

        return User(
            id=row["u_id"],
            email=row["email"],
            password_hash=row["password_hash"],
            role=row["role"],
            created_at=row["u_created_at"],
        )

    def invalidate(self, conn: sqlite3.Connection) -> None:
        """Invalidate / delete this session."""
        cursor = conn.cursor()
        cursor.execute("DELETE FROM sessions WHERE id = ?;", (self.id,))
        conn.commit()
