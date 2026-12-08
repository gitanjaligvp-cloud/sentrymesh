"""Live-cluster helpers: safe kubectl access and inventory collection (read-only)."""

import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Optional

from sentrymesh.config import get_settings

EXPECTED_CONTEXT = "kind-sentrymesh"


def cluster_env() -> Dict[str, str]:
    """Environment for cluster tools: the normal environment, with KUBECONFIG pinned to the configured file.

    A stripped-down environment breaks kubectl/kubescape on Windows (they need APPDATA, LOCALAPPDATA,
    HOMEDRIVE/HOMEPATH, etc.), so only KUBECONFIG is overridden.
    """
    s = get_settings()
    env = dict(os.environ)
    env["KUBECONFIG"] = str(Path(s.kubeconfig))
    return env


def current_context(timeout: int = 10) -> str:
    proc = subprocess.run(
        ["kubectl", "config", "current-context"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=cluster_env()
    )
    if proc.returncode != 0:
        raise RuntimeError(f"kubectl could not determine the current context: {proc.stderr.strip()}")
    return proc.stdout.strip()


def assert_safe_context() -> str:
    """Refuse to touch any cluster that is not the project's kind cluster."""
    ctx = current_context()
    if not get_settings().allow_any_context and not ctx.startswith("kind-"):
        raise PermissionError(
            f"Safety check failed: current context is '{ctx}', not a kind-* context. "
            "Set SM_ALLOW_ANY_CONTEXT=true to override."
        )
    return ctx


def kubectl_json(args: List[str], timeout: int = 40) -> Dict[str, Any]:
    proc = subprocess.run(
        ["kubectl", *args, "-o", "json"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=cluster_env()
    )
    if proc.returncode != 0:
        raise RuntimeError(f"kubectl {' '.join(args)} failed: {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout)


def _digest_from_image_id(image_id: str) -> Optional[str]:
    return "sha256:" + image_id.split("@sha256:")[1] if "@sha256:" in image_id else None


def load_live_inventory() -> Dict[str, Any]:
    """Build an inventory dict shaped like fixtures/inventory.json from a live cluster."""
    ctx = assert_safe_context()
    pods_raw = kubectl_json(["get", "pods", "-A"]).get("items", [])
    ns_raw = kubectl_json(["get", "namespaces"]).get("items", [])
    nodes_raw = kubectl_json(["get", "nodes"]).get("items", [])
    rs_raw = kubectl_json(["get", "replicasets", "-A"]).get("items", [])
    sa_raw = kubectl_json(["get", "serviceaccounts", "-A"]).get("items", [])
    svc_raw = kubectl_json(["get", "services", "-A"]).get("items", [])
    roles_raw = kubectl_json(["get", "roles", "-A"]).get("items", [])
    croles_raw = kubectl_json(["get", "clusterroles"]).get("items", [])
    rb_raw = kubectl_json(["get", "rolebindings", "-A"]).get("items", [])
    crb_raw = kubectl_json(["get", "clusterrolebindings"]).get("items", [])
    ctrl_raw: List[Dict[str, Any]] = []
    for resource, kind_name in (("deployments", "Deployment"), ("daemonsets", "DaemonSet"), ("statefulsets", "StatefulSet")):
        for item in kubectl_json(["get", resource, "-A"]).get("items", []):
            item.setdefault("kind", kind_name)
            ctrl_raw.append(item)

    pods: List[Dict[str, Any]] = []
    digest_by_workload: Dict[str, str] = {}
    for p in pods_raw:
        md, spec, status = p["metadata"], p.get("spec", {}), p.get("status", {})
        statuses = {cs["name"]: cs.get("imageID", "") for cs in status.get("containerStatuses", [])}
        containers = [
            {"name": c["name"], "image": c["image"], "image_id": statuses.get(c["name"], "")}
            for c in spec.get("containers", [])
        ]
        pods.append({
            "name": md["name"], "namespace": md["namespace"], "uid": md["uid"],
            "node_name": spec.get("nodeName"), "labels": md.get("labels", {}),
            "owner_references": [{"kind": o["kind"], "name": o["name"]} for o in md.get("ownerReferences", [])],
            "containers": containers,
        })

    replica_sets = [
        {"name": r["metadata"]["name"], "namespace": r["metadata"]["namespace"],
         "owner_references": [{"kind": o["kind"], "name": o["name"]} for o in r["metadata"].get("ownerReferences", [])]}
        for r in rs_raw
    ]

    def exposure_for(ns: str, labels: Dict[str, str], host_network: bool) -> Dict[str, Any]:
        if host_network:
            return {"type": "hostNetwork", "is_exposed": True}
        for svc in svc_raw:
            if svc["metadata"]["namespace"] != ns:
                continue
            selector = svc.get("spec", {}).get("selector") or {}
            if selector and all(labels.get(k) == v for k, v in selector.items()):
                stype = svc["spec"].get("type", "ClusterIP")
                if stype in ("NodePort", "LoadBalancer"):
                    return {"type": stype, "is_exposed": True}
        return {"type": "ClusterIP", "is_exposed": False}

    workloads: List[Dict[str, Any]] = []
    for w in ctrl_raw:
        md, tmpl = w["metadata"], w["spec"]["template"]
        pspec = tmpl.get("spec", {})
        labels = tmpl.get("metadata", {}).get("labels", {})
        containers = pspec.get("containers", [])
        first = containers[0] if containers else {}
        privileged = any((c.get("securityContext") or {}).get("privileged") for c in containers)
        allow_esc = any((c.get("securityContext") or {}).get("allowPrivilegeEscalation") for c in containers)
        digest = None
        for pod in pods:
            if pod["namespace"] == md["namespace"] and all(pod["labels"].get(k) == v for k, v in labels.items()) and labels:
                for c in pod["containers"]:
                    digest = digest or _digest_from_image_id(c["image_id"])
        workloads.append({
            "kind": w["kind"], "name": md["name"], "namespace": md["namespace"],
            "image": first.get("image"), "image_digest": digest,
            "service_account": pspec.get("serviceAccountName", "default"),
            "node_name": next((p["node_name"] for p in pods if p["namespace"] == md["namespace"]
                               and labels and all(p["labels"].get(k) == v for k, v in labels.items())), None),
            "exposure": exposure_for(md["namespace"], labels, bool(pspec.get("hostNetwork"))),
            "security_context": {"privileged": privileged, "allow_privilege_escalation": allow_esc},
            "volumes": [{"name": v["name"], "hostPath": v["hostPath"]["path"]} for v in pspec.get("volumes", []) if "hostPath" in v],
            "pod_template_labels": labels,
        })

    def role_entry(r: Dict[str, Any], kind: str) -> Dict[str, Any]:
        return {"name": r["metadata"]["name"], "namespace": r["metadata"].get("namespace"), "kind": kind, "rules": r.get("rules") or []}

    def binding_entry(b: Dict[str, Any], kind: str) -> Dict[str, Any]:
        ref = b.get("roleRef", {})
        return {
            "name": b["metadata"]["name"], "namespace": b["metadata"].get("namespace"), "kind": kind,
            "role_ref": {"kind": ref.get("kind"), "name": ref.get("name")},
            "subjects": [{"kind": s.get("kind"), "name": s.get("name"), "namespace": s.get("namespace", "default")}
                         for s in b.get("subjects") or []],
        }

    return {
        "cluster_name": ctx,
        "namespaces": [{"name": n["metadata"]["name"]} for n in ns_raw],
        "nodes": [{"name": n["metadata"]["name"]} for n in nodes_raw],
        "workloads": workloads,
        "pods": pods,
        "replica_sets": replica_sets,
        "service_accounts": [{"name": s["metadata"]["name"], "namespace": s["metadata"]["namespace"]} for s in sa_raw],
        "roles": [role_entry(r, "Role") for r in roles_raw] + [role_entry(r, "ClusterRole") for r in croles_raw],
        "role_bindings": [binding_entry(b, "RoleBinding") for b in rb_raw] + [binding_entry(b, "ClusterRoleBinding") for b in crb_raw],
    }


def image_refs_from_inventory(inventory: Dict[str, Any]) -> List[str]:
    """Unique image references to scan: digest-pinned where the registry digest is known."""
    refs: List[str] = []
    for pod in inventory.get("pods", []):
        for c in pod.get("containers", []):
            image_id = c.get("image_id", "")
            ref = None
            if "@sha256:" in image_id:
                repo = image_id.split("@")[0].replace("docker-pullable://", "")
                ref = f"{repo}@sha256:{image_id.split('@sha256:')[1]}"
            else:
                ref = c.get("image")
            if ref and ref not in refs:
                refs.append(ref)
    return refs
