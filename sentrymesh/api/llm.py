"""LLM status, attack-path explanations, and interactive Ollama chat."""

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from sentrymesh.auth import get_current_user
from sentrymesh.config import get_settings
from sentrymesh.db import get_db
from sentrymesh.llm.provider import LLM_STATS, get_llm_provider

router = APIRouter(prefix="/llm", tags=["llm"])


class ChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    path_id: Optional[str] = None


def _build_scan_context(path_id: Optional[str] = None) -> str:
    """Build a compact, evidence-grounded context from the latest scan state."""
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, status, job_type, started_at, finished_at FROM scan_jobs ORDER BY started_at DESC LIMIT 1;")
        scan = cursor.fetchone()
        cursor.execute(
            """SELECT id, rule_id, primary_asset_id, risk_score, evidence_level, status, score_breakdown
               FROM attack_paths ORDER BY risk_score DESC LIMIT 20;"""
        )
        paths = cursor.fetchall()
        cursor.execute(
            """SELECT id, asset_id, finding_type, severity, raw_score, detail
               FROM findings ORDER BY detected_at DESC LIMIT 80;"""
        )
        findings = cursor.fetchall()

        selected = None
        if path_id:
            cursor.execute("SELECT * FROM attack_paths WHERE id = ? LIMIT 1;", (path_id,))
            selected = cursor.fetchone()

        payload = {
            "latest_scan": dict(scan) if scan else None,
            "attack_paths": [dict(r) for r in paths],
            "findings": [dict(r) for r in findings],
            "selected_attack_path": dict(selected) if selected else None,
        }
        return json.dumps(payload, indent=2, default=str)[:30000]


@router.get("/status")
def get_llm_status(current_user: dict = Depends(get_current_user)):
    """Return LLM provider health status, current model, and explanation generation metrics."""
    settings = get_settings()
    provider = get_llm_provider()
    reachable, msg = provider.check_health()

    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) AS c FROM llm_explanations WHERE validation_status = 'valid' AND is_fallback = 0;")
        db_valid = cursor.fetchone()["c"]
        cursor.execute("SELECT COUNT(*) AS c FROM llm_explanations WHERE is_fallback = 1;")
        db_fallback = cursor.fetchone()["c"]

    return {
        "provider": settings.llm_provider,
        "model": settings.ollama_model if settings.llm_provider == "ollama" else getattr(provider, "model_name", "template"),
        "reachable": reachable,
        "status_message": msg,
        "validated_explanations_count": max(LLM_STATS["validated_count"], db_valid),
        "fallback_explanations_count": max(LLM_STATS["fallback_count"], db_fallback),
    }


@router.get("/context")
def context(path_id: Optional[str] = None, current_user: dict = Depends(get_current_user)):
    """Return the exact JSON grounding context prepared for an interactive Ollama request."""
    raw = _build_scan_context(path_id)
    return {"path_id": path_id, "context": json.loads(raw), "note": "This is the scan context supplied to Ollama; the user's question is appended separately."}


@router.post("/chat")
def chat(req: ChatRequest, current_user: dict = Depends(get_current_user)):
    """Interact with the configured LLM using the current SentryMesh scan as grounding context."""
    provider = get_llm_provider()
    context = _build_scan_context(req.path_id)
    try:
        answer = provider.chat(req.question.strip(), context)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Ollama is unavailable: {exc}") from exc
    return {
        "answer": answer,
        "model": getattr(provider, "model_name", get_settings().llm_provider),
        "path_id": req.path_id,
        "context_scope": "latest scan + attack paths + findings",
    }
