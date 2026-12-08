"""Read-only Kubernetes connection diagnostics for the dashboard."""
from fastapi import APIRouter, Depends
from sentrymesh.auth import get_current_user
from sentrymesh.config import get_settings
from sentrymesh.scanners.live import current_context, load_live_inventory
from sentrymesh.scanners.tools import find_tool

router = APIRouter(prefix="/cluster", tags=["cluster"])

@router.get("/status")
def cluster_status(current_user: dict = Depends(get_current_user)):
    settings = get_settings()
    result = {"connected": False, "context": None, "kubeconfig": settings.kubeconfig,
              "trivy_available": bool(find_tool("trivy")),
              "kubescape_available": bool(find_tool("kubescape")),
              "runtime_mode": settings.scan_mode, "inventory_counts": {}, "error": None}
    try:
        result["context"] = current_context()
        inv = load_live_inventory()
        result["connected"] = True
        result["inventory_counts"] = {
            "namespaces": len(inv.get("namespaces", [])), "nodes": len(inv.get("nodes", [])),
            "workloads": len(inv.get("workloads", [])), "pods": len(inv.get("pods", [])),
            "service_accounts": len(inv.get("service_accounts", [])),
            "roles": len(inv.get("roles", [])), "role_bindings": len(inv.get("role_bindings", []))}
    except Exception as exc:
        result["error"] = str(exc)
    return result
