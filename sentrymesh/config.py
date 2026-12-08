"""Configuration module for SentryMesh.

Reads environment variables prefixed with SM_ and exposes a frozen Settings dataclass.
"""

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Optional


@dataclass(frozen=True)
class Settings:
    scan_mode: str = "fixtures"
    session_ttl_minutes: int = 480
    admin_email: str = "admin@sentrymesh.local"
    admin_password: str = ""
    alert_threshold: float = 5.0
    graph_min_severity: str = "high"
    evidence_window_seconds: int = 3600
    webhook_url: Optional[str] = None
    llm_provider: str = "ollama"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2:3b"
    llm_anonymise: str = "auto"
    kubescape_framework: str = "nsa"
    allow_any_context: bool = False
    db_path: str = "sentrymesh.db"
    fixtures_dir: str = ""
    runtime_falco_file: str = "runtime/falco.log"
    runtime_audit_file: str = "runtime/audit.log"
    kubeconfig: str = "./sentrymesh.kubeconfig"
    host: str = "127.0.0.1"
    port: int = 8000
    auth_disabled: bool = False
    trivy_path: str = ""
    kubescape_path: str = ""


LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def auth_bypass_active(settings: "Settings") -> bool:
    """Local-dev login bypass: only honoured when the server is bound to a loopback address."""
    return bool(settings.auth_disabled and settings.host in LOOPBACK_HOSTS)


def get_settings() -> Settings:
    """Load settings from environment variables with SM_ prefix."""
    raw_scan_mode = os.environ.get("SM_SCAN_MODE", "fixtures").strip().lower()
    raw_ttl = os.environ.get("SM_SESSION_TTL_MINUTES", "480")
    try:
        session_ttl_minutes = int(raw_ttl)
    except ValueError:
        session_ttl_minutes = 480

    admin_email = os.environ.get("SM_ADMIN_EMAIL", "admin@sentrymesh.local").strip()
    admin_password = os.environ.get("SM_ADMIN_PASSWORD", "").strip()

    raw_threshold = os.environ.get("SM_ALERT_THRESHOLD", "5.0")
    try:
        alert_threshold = float(raw_threshold)
    except ValueError:
        alert_threshold = 5.0

    graph_min_severity = os.environ.get("SM_GRAPH_MIN_SEVERITY", "high").strip().lower()

    raw_window = os.environ.get("SM_EVIDENCE_WINDOW_SECONDS", "3600")
    try:
        evidence_window_seconds = int(raw_window)
    except ValueError:
        evidence_window_seconds = 3600

    webhook_url = os.environ.get("SM_WEBHOOK_URL", None)
    if webhook_url:
        webhook_url = webhook_url.strip()

    llm_provider = os.environ.get("SM_LLM_PROVIDER", "ollama").strip().lower()
    ollama_url = os.environ.get("SM_OLLAMA_URL", "http://localhost:11434").strip()
    ollama_model = os.environ.get("SM_OLLAMA_MODEL", "llama3.2:3b").strip()
    llm_anonymise = os.environ.get("SM_LLM_ANONYMISE", "auto").strip().lower()
    kubescape_framework = os.environ.get("SM_KUBESCAPE_FRAMEWORK", "nsa").strip().lower()

    raw_allow_any = os.environ.get("SM_ALLOW_ANY_CONTEXT", "false").strip().lower()
    allow_any_context = raw_allow_any in ("1", "true", "yes")

    db_path = os.environ.get("SM_DB_PATH", "sentrymesh.db").strip()
    fixtures_dir = os.environ.get("SM_FIXTURES_DIR", "").strip() or str(Path(__file__).resolve().parent.parent / "fixtures")
    runtime_falco_file = os.environ.get("SM_RUNTIME_FALCO_FILE", "runtime/falco.log").strip()
    runtime_audit_file = os.environ.get("SM_RUNTIME_AUDIT_FILE", "runtime/audit.log").strip()
    kubeconfig = os.environ.get("KUBECONFIG", "./sentrymesh.kubeconfig").strip()

    raw_port = os.environ.get("SM_PORT", "8000")
    try:
        port = int(raw_port)
    except ValueError:
        port = 8000
    host = os.environ.get("SM_HOST", "127.0.0.1").strip()
    auth_disabled = os.environ.get("SM_AUTH_DISABLED", "false").strip().lower() in ("1", "true", "yes")
    trivy_path = os.environ.get("SM_TRIVY_PATH", "").strip()
    kubescape_path = os.environ.get("SM_KUBESCAPE_PATH", "").strip()

    return Settings(
        scan_mode=raw_scan_mode,
        session_ttl_minutes=session_ttl_minutes,
        admin_email=admin_email,
        admin_password=admin_password,
        alert_threshold=alert_threshold,
        graph_min_severity=graph_min_severity,
        evidence_window_seconds=evidence_window_seconds,
        webhook_url=webhook_url,
        llm_provider=llm_provider,
        ollama_url=ollama_url,
        ollama_model=ollama_model,
        llm_anonymise=llm_anonymise,
        kubescape_framework=kubescape_framework,
        allow_any_context=allow_any_context,
        db_path=db_path,
        fixtures_dir=fixtures_dir,
        runtime_falco_file=runtime_falco_file,
        runtime_audit_file=runtime_audit_file,
        kubeconfig=kubeconfig,
        host=host,
        port=port,
        auth_disabled=auth_disabled,
        trivy_path=trivy_path,
        kubescape_path=kubescape_path,
    )
