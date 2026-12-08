"""Health checks and toolchain diagnostic router."""

import shutil
import subprocess
from typing import Any, Dict

from fastapi import APIRouter

from sentrymesh.llm.provider import get_llm_provider
from sentrymesh.scanners.tools import find_tool

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check() -> Dict[str, str]:
    """Basic service health check endpoint (unauthenticated)."""
    return {"status": "ok", "service": "SentryMesh"}


@router.get("/health/tools")
def health_tools() -> Dict[str, Any]:
    """Diagnostic endpoint checking availability of required external tools with remediation hints."""
    tools: Dict[str, Any] = {}

    # 1. Docker CLI
    has_docker = shutil.which("docker") is not None
    docker_running = False
    if has_docker:
        try:
            res = subprocess.run(["docker", "ps"], capture_output=True, timeout=3)
            docker_running = (res.returncode == 0)
        except Exception:
            docker_running = False

    tools["docker"] = {
        "installed": has_docker,
        "running": docker_running,
        "status": "ready" if (has_docker and docker_running) else "degraded",
        "fix_hint": None if (has_docker and docker_running) else "Install Docker Desktop and start the Docker daemon.",
    }

    # 2. Kubectl CLI
    has_kubectl = shutil.which("kubectl") is not None
    tools["kubectl"] = {
        "installed": has_kubectl,
        "status": "ready" if has_kubectl else "missing",
        "fix_hint": None if has_kubectl else "Download and install kubectl from https://kubernetes.io/docs/tasks/tools/",
    }

    # 3. Kubescape
    has_kubescape = find_tool("kubescape") is not None
    tools["kubescape"] = {
        "installed": has_kubescape,
        "status": "ready" if has_kubescape else "missing (fixtures mode available)",
        "fix_hint": None if has_kubescape else "Install Kubescape, or set SM_KUBESCAPE_PATH to kubescape.exe.",
    }

    # 4. Trivy (binary or docker fallback)
    has_trivy_bin = find_tool("trivy") is not None
    has_trivy = has_trivy_bin or (has_docker and docker_running)
    tools["trivy"] = {
        "installed": has_trivy_bin,
        "docker_fallback": has_docker and docker_running,
        "status": "ready" if has_trivy else "missing (fixtures mode available)",
        "mode": "binary" if has_trivy_bin else "docker fallback" if (has_docker and docker_running) else "none",
        "fix_hint": None if has_trivy else "Set SM_TRIVY_PATH to trivy.exe, add it to PATH, OR start Docker Desktop for the container fallback.",
    }

    # 5. Kind Kubernetes Context
    current_ctx = None
    if has_kubectl:
        try:
            from sentrymesh.scanners.live import cluster_env
            proc = subprocess.run(["kubectl", "config", "current-context"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3, env=cluster_env())
            if proc.returncode == 0:
                current_ctx = proc.stdout.strip()
        except Exception:
            pass

    is_kind_ctx = current_ctx == "kind-sentrymesh" or (current_ctx is not None and current_ctx.startswith("kind-"))
    tools["kubernetes_context"] = {
        "current_context": current_ctx,
        "is_kind_sentrymesh": current_ctx == "kind-sentrymesh",
        "status": "ready" if is_kind_ctx else "missing / not selected",
        "fix_hint": None if is_kind_ctx else "Run 'scripts/setup_cluster.ps1' or 'kind create cluster --name sentrymesh --kubeconfig ./sentrymesh.kubeconfig'.",
    }

    # 6. Ollama
    provider = get_llm_provider("ollama")
    ollama_ready, ollama_msg = provider.check_health()
    tools["ollama"] = {
        "reachable": ollama_ready,
        "status": "ready" if ollama_ready else "template fallback active",
        "status_message": ollama_msg,
        "fix_hint": None if ollama_ready else "Start Ollama locally: 'ollama serve' and pull model: 'ollama pull llama3.2:3b'.",
    }

    all_ready = (
        tools["docker"]["running"]
        and tools["kubectl"]["installed"]
        and (tools["kubernetes_context"]["is_kind_sentrymesh"])
    )

    return {
        "all_live_tools_ready": all_ready,
        "tools": tools,
    }
