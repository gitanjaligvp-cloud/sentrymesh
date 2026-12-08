"""Authentication router for SentryMesh."""

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel
from typing import Optional

from sentrymesh.auth import get_current_user, invalidate_session
from sentrymesh.config import auth_bypass_active, get_settings
from sentrymesh.db import get_db
from sentrymesh.models.user import User

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: dict


@router.get("/config")
def auth_config():
    """Unauthenticated: tells the dashboard whether it can connect without logging in."""
    settings = get_settings()
    return {"auth_disabled": auth_bypass_active(settings), "scan_mode": settings.scan_mode}


@router.post("/login", response_model=LoginResponse)
def login(req: LoginRequest):
    """Authenticate user with email and password, returning bearer token."""
    with get_db() as conn:
        res = User.login(req.email, req.password, conn)
        if not res:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
            )
        raw_token, session = res
        user = User.find_by_id(session.user_id, conn)
        return {
            "access_token": raw_token,
            "token_type": "bearer",
            "user": user.to_dict() if user else {},
        }


@router.post("/logout")
def logout(authorization: Optional[str] = Header(None)):
    """Invalidate active session."""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split()[1]
        with get_db() as conn:
            invalidate_session(token, conn)
    return {"status": "logged_out"}


@router.get("/me")
def me(current_user: dict = Depends(get_current_user)):
    """Return currently authenticated user profile."""
    return current_user
