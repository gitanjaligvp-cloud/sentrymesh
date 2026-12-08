"""Send exec, token_read and secret_read events for the live web-portal pod to /runtime/events.

Looks up the real pod UID with kubectl (project kubeconfig, kind context only), logs in with
SM_ADMIN_EMAIL / SM_ADMIN_PASSWORD and posts three ordered events. Use this when audit logging is off.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from sentrymesh.scanners.live import assert_safe_context, cluster_env  # noqa: E402


def find_pod(app: str, namespace: str) -> dict:
    assert_safe_context()
    proc = subprocess.run(
        ["kubectl", "-n", namespace, "get", "pods", "-l", f"app={app}", "-o", "json"],
        capture_output=True, text=True, timeout=30, env=cluster_env(),
    )
    if proc.returncode != 0:
        sys.exit(f"kubectl failed: {proc.stderr.strip()}")
    items = json.loads(proc.stdout).get("items", [])
    if not items:
        sys.exit(f"No pod with label app={app} in namespace {namespace}.")
    md = items[0]["metadata"]
    return {"name": md["name"], "uid": md["uid"], "node": items[0]["spec"].get("nodeName")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", default="web-portal")
    ap.add_argument("--namespace", default="sentrymesh-demo")
    ap.add_argument("--url", default="http://127.0.0.1:8000")
    ap.add_argument("--delay", type=float, default=2.0, help="seconds between events")
    args = ap.parse_args()

    email, password = os.environ.get("SM_ADMIN_EMAIL"), os.environ.get("SM_ADMIN_PASSWORD")
    if not email or not password:
        sys.exit("Set SM_ADMIN_EMAIL and SM_ADMIN_PASSWORD in this shell first.")

    pod = find_pod(args.app, args.namespace)
    print(f"Using pod {pod['name']} (uid {pod['uid']})")
    login = requests.post(f"{args.url}/auth/login", json={"email": email, "password": password}, timeout=10)
    login.raise_for_status()
    headers = {"Authorization": "Bearer " + login.json()["access_token"]}

    for etype in ("exec", "token_read", "secret_read"):
        body = {
            "event_type": etype, "pod_uid": pod["uid"], "pod_name": pod["name"],
            "namespace": args.namespace, "node_name": pod["node"],
            "event_time": datetime.now(timezone.utc).isoformat(),
            "raw": {"source": "simulate_runtime.py"},
        }
        r = requests.post(f"{args.url}/runtime/events", json=body, headers=headers, timeout=15)
        r.raise_for_status()
        print(etype, "->", r.json())
        time.sleep(args.delay)
    return 0


if __name__ == "__main__":
    sys.exit(main())
