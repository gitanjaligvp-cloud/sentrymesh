"""User domain model."""

from dataclasses import dataclass
import sqlite3
from typing import Optional, TYPE_CHECKING
import uuid

from sentrymesh.auth import hash_password, verify_password
from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.session import Session


@dataclass
class User:
    id: str
    email: str
    password_hash: str
    role: str
    created_at: str

    def verify_password(self, plain: str) -> bool:
        """Verify plain password against this user's password hash."""
        return verify_password(plain, self.password_hash)

    def has_role(self, role: str) -> bool:
        """Check if user has a specific role."""
        return self.role == role

    def can_perform(self, action: str) -> bool:
        """Check if user can perform an action (e.g. trigger_scan, manage_users, ack_alert, view)."""
        if self.role == "admin":
            return True
        if self.role == "analyst":
            return action in ("view", "ack_alert")
        return False

    @classmethod
    def login(cls, email: str, password: str, conn: sqlite3.Connection) -> Optional[tuple[str, "Session"]]:
        """Verify credentials and create session if valid. Returns (raw_token, session)."""
        from sentrymesh.auth import create_session
        from sentrymesh.models.session import Session

        user = cls.find_by_email(email, conn)
        if not user or not user.verify_password(password):
            return None
        raw_token, session_dict = create_session(user.id, conn)
        return raw_token, Session(
            id=session_dict["id"],
            user_id=session_dict["user_id"],
            token_hash=session_dict["token_hash"],
            created_at=session_dict["created_at"],
            expires_at=session_dict["expires_at"],
        )

    @classmethod
    def create(cls, email: str, password: str, role: str, conn: sqlite3.Connection) -> "User":
        """Create and persist a new user."""
        user_id = str(uuid.uuid4())
        hashed_pw = hash_password(password)
        created_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO users (id, email, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, ?);
            """,
            (user_id, email, hashed_pw, role, created_at),
        )
        conn.commit()
        return cls(
            id=user_id,
            email=email,
            password_hash=hashed_pw,
            role=role,
            created_at=created_at,
        )

    @classmethod
    def find_by_id(cls, user_id: str, conn: sqlite3.Connection) -> Optional["User"]:
        """Find user by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE id = ?;", (user_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(
            id=row["id"],
            email=row["email"],
            password_hash=row["password_hash"],
            role=row["role"],
            created_at=row["created_at"],
        )

    @classmethod
    def find_by_email(cls, email: str, conn: sqlite3.Connection) -> Optional["User"]:
        """Find user by email."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE email = ?;", (email,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(
            id=row["id"],
            email=row["email"],
            password_hash=row["password_hash"],
            role=row["role"],
            created_at=row["created_at"],
        )

    def to_dict(self) -> dict:
        """Convert to dict without sensitive fields."""
        return {
            "id": self.id,
            "email": self.email,
            "role": self.role,
            "created_at": self.created_at,
        }
