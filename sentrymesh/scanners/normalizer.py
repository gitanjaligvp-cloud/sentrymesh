"""Normalizer converting raw cluster inventory, Trivy reports, and Kubescape reports

into canonical Asset and Finding database entities with deduplication and workload resolution.
"""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple
import uuid

from sentrymesh.config import get_settings
from sentrymesh.db import now_utc_iso
from sentrymesh.models.asset import Asset
from sentrymesh.models.finding import Finding


SEVERITY_DEFAULT_SCORES = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 2.5,
    "unknown": 1.0,
}


class Normalizer:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

    def match_pod_to_workload(
        self,
        pod_data: Dict[str, Any],
        workloads: List[Dict[str, Any]],
        replica_sets: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[str]:
        """Resolve a pod to its controlling workload name.

        Uses ownerReferences (Pod -> ReplicaSet -> Deployment) first, falling back to
        pod template labels (app, app.kubernetes.io/name) or name prefix.
        """
        pod_name = pod_data.get("name", "")
        pod_ns = pod_data.get("namespace", "default")
        owner_refs = pod_data.get("owner_references", [])

        # 1. OwnerReferences traversal
        if owner_refs and replica_sets:
            rs_map = {rs["name"]: rs for rs in replica_sets if rs.get("namespace") == pod_ns}
            for ref in owner_refs:
                ref_kind = ref.get("kind")
                ref_name = ref.get("name")
                if ref_kind == "Deployment":
                    return ref_name
                elif ref_kind == "ReplicaSet" and ref_name in rs_map:
                    rs = rs_map[ref_name]
                    for rs_ref in rs.get("owner_references", []):
                        if rs_ref.get("kind") == "Deployment":
                            return rs_ref.get("name")

        # 2. Labels fallback
        labels = pod_data.get("labels", {})
        app_label = labels.get("app") or labels.get("app.kubernetes.io/name")
        if app_label:
            for wl in workloads:
                if wl.get("namespace") == pod_ns:
                    if wl.get("name") == app_label or wl.get("pod_template_labels", {}).get("app") == app_label:
                        return wl.get("name")

        # 3. Name prefix fallback
        for wl in workloads:
            wl_name = wl.get("name", "")
            if wl.get("namespace") == pod_ns and pod_name.startswith(wl_name):
                return wl_name

        return None

    def normalize_inventory(
        self,
        inventory_data: Dict[str, Any],
    ) -> Dict[str, Asset]:
        """Normalize cluster inventory JSON into Asset records in database."""
        cluster_name = inventory_data.get("cluster_name", "kind-sentrymesh")
        assets: Dict[str, Asset] = {}

        # 1. Namespaces
        for ns in inventory_data.get("namespaces", []):
            ns_name = ns["name"]
            asset = Asset(
                id=str(uuid.uuid4()),
                asset_type="namespace",
                name=ns_name,
                namespace=ns_name,
                cluster_ref=cluster_name,
                k8s_uid=None,
                image_digest=None,
                first_seen="",
                last_seen="",
            ).upsert(self.conn)
            assets[f"namespace:{ns_name}"] = asset

        # 2. Nodes
        for node in inventory_data.get("nodes", []):
            node_name = node["name"]
            asset = Asset(
                id=str(uuid.uuid4()),
                asset_type="node",
                name=node_name,
                namespace=None,
                cluster_ref=cluster_name,
                k8s_uid=None,
                image_digest=None,
                first_seen="",
                last_seen="",
            ).upsert(self.conn)
            assets[f"node:{node_name}"] = asset

        # 3. Roles and ClusterRoles
        for role in inventory_data.get("roles", []):
            role_name = role["name"]
            role_ns = role.get("namespace")
            asset = Asset(
                id=str(uuid.uuid4()),
                asset_type="role",
                name=role_name,
                namespace=role_ns,
                cluster_ref=cluster_name,
                k8s_uid=None,
                image_digest=None,
                first_seen="",
                last_seen="",
            ).upsert(self.conn)
            assets[f"role:{role_ns or 'cluster'}:{role_name}"] = asset

        # 4. Service Accounts
        for sa in inventory_data.get("service_accounts", []):
            sa_name = sa["name"]
            sa_ns = sa.get("namespace", "default")
            asset = Asset(
                id=str(uuid.uuid4()),
                asset_type="service_account",
                name=sa_name,
                namespace=sa_ns,
                cluster_ref=cluster_name,
                k8s_uid=None,
                image_digest=None,
                first_seen="",
                last_seen="",
            ).upsert(self.conn)
            assets[f"sa:{sa_ns}:{sa_name}"] = asset

        # 5. Workloads and Images
        workloads = inventory_data.get("workloads", [])
        for wl in workloads:
            wl_name = wl["name"]
            wl_ns = wl.get("namespace", "default")
            digest = wl.get("image_digest")
            img_tag = wl.get("image")

            # Image asset
            if digest or img_tag:
                img_asset = Asset(
                    id=str(uuid.uuid4()),
                    asset_type="image",
                    name=img_tag or digest or "unknown-image",
                    namespace=None,
                    cluster_ref=cluster_name,
                    k8s_uid=None,
                    image_digest=digest,
                    first_seen="",
                    last_seen="",
                ).upsert(self.conn)
                if digest:
                    assets[f"image:{digest}"] = img_asset
                if img_tag:
                    assets[f"image:{img_tag}"] = img_asset

            # Workload asset
            wl_asset = Asset(
                id=str(uuid.uuid4()),
                asset_type="workload",
                name=wl_name,
                namespace=wl_ns,
                cluster_ref=cluster_name,
                k8s_uid=None,
                image_digest=digest,
                first_seen="",
                last_seen="",
            ).upsert(self.conn)
            assets[f"workload:{wl_ns}:{wl_name}"] = wl_asset

        # 6. Pods
        replica_sets = inventory_data.get("replica_sets", [])
        for pod in inventory_data.get("pods", []):
            pod_name = pod["name"]
            pod_ns = pod.get("namespace", "default")
            pod_uid = pod.get("uid")

            # Extract image digest if available from containers
            pod_digest = None
            containers = pod.get("containers", [])
            if containers:
                img_id = containers[0].get("image_id", "")
                if "@sha256:" in img_id:
                    pod_digest = "sha256:" + img_id.split("@sha256:")[1]

            # Link pod to workload if possible
            matched_wl = self.match_pod_to_workload(pod, workloads, replica_sets)

            pod_asset = Asset(
                id=str(uuid.uuid4()),
                asset_type="workload",  # Can also be queried by pod_uid
                name=pod_name,
                namespace=pod_ns,
                cluster_ref=cluster_name,
                k8s_uid=pod_uid,
                image_digest=pod_digest,
                first_seen="",
                last_seen="",
            ).upsert(self.conn)
            if pod_uid:
                assets[f"pod_uid:{pod_uid}"] = pod_asset
            assets[f"pod:{pod_ns}:{pod_name}"] = pod_asset

            # If matched workload, ensure workload asset also has the pod UID or image digest if missing
            if matched_wl:
                wl_key = f"workload:{pod_ns}:{matched_wl}"
                if wl_key in assets:
                    wl_asset = assets[wl_key]
                    if not wl_asset.image_digest and pod_digest:
                        wl_asset.image_digest = pod_digest
                        wl_asset.upsert(self.conn)

        return assets

    def deduplicate_cves(self, findings: List[Finding]) -> List[Finding]:
        """Deduplicate overlapping CVEs for the same package and CVE on the same asset,

        keeping only the entry with the highest raw_score.
        """
        dedup_map: Dict[Tuple[str, str, str], Finding] = {}
        non_cves: List[Finding] = []

        for f in findings:
            if f.finding_type == "cve":
                cve_id = f.detail.get("cve_id") or f.detail.get("id") or ""
                pkg = f.detail.get("package") or ""
                key = (f.asset_id, cve_id, pkg)
                if key not in dedup_map or f.raw_score > dedup_map[key].raw_score:
                    dedup_map[key] = f
            else:
                non_cves.append(f)

        return list(dedup_map.values()) + non_cves

    def normalize_trivy(
        self,
        trivy_report: Any,
        scan_job_id: Optional[str],
        inventory_assets: Dict[str, Asset],
    ) -> List[Finding]:
        """Normalize Trivy report into Finding records and persist into database."""
        reports = trivy_report if isinstance(trivy_report, list) else [trivy_report]
        raw_findings: List[Finding] = []
        now_str = now_utc_iso()

        for rep in reports:
            artifact_name = rep.get("ArtifactName", "")
            metadata = rep.get("Metadata", {})
            repo_digests = metadata.get("RepoDigests", [])
            digest = None
            for rd in repo_digests:
                if "@sha256:" in rd:
                    digest = "sha256:" + rd.split("@sha256:")[1]
                    break

            # Find matching workload or image asset
            target_asset: Optional[Asset] = None
            if digest and f"image:{digest}" in inventory_assets:
                target_asset = inventory_assets[f"image:{digest}"]
            elif f"image:{artifact_name}" in inventory_assets:
                target_asset = inventory_assets[f"image:{artifact_name}"]

            # If not found directly, check if any workload uses this digest or artifact name
            if not target_asset:
                for a in inventory_assets.values():
                    if a.asset_type == "workload" and (a.image_digest == digest or a.name in artifact_name):
                        target_asset = a
                        break

            # Fallback: create an image asset if not found
            if not target_asset:
                target_asset = Asset(
                    id=str(uuid.uuid4()),
                    asset_type="image",
                    name=artifact_name,
                    namespace=None,
                    cluster_ref=None,
                    k8s_uid=None,
                    image_digest=digest,
                    first_seen="",
                    last_seen="",
                ).upsert(self.conn)

            # Resolve to the workload asset if the image is run in a workload
            workload_asset = target_asset
            if target_asset.asset_type == "image":
                for a in inventory_assets.values():
                    if a.asset_type == "workload" and a.image_digest and a.image_digest == target_asset.image_digest:
                        workload_asset = a
                        break

            # Process vulnerabilities in Results
            for res in rep.get("Results", []):
                for vuln in res.get("Vulnerabilities", []):
                    cve_id = vuln.get("VulnerabilityID", "UNKNOWN")
                    pkg_name = vuln.get("PkgName", "")
                    installed_ver = vuln.get("InstalledVersion", "")
                    fixed_ver = vuln.get("FixedVersion", "")
                    severity = vuln.get("Severity", "UNKNOWN").lower()

                    # Extract CVSS score
                    raw_score = 0.0
                    cvss = vuln.get("CVSS", {})
                    if "nvd" in cvss and "V3Score" in cvss["nvd"]:
                        raw_score = float(cvss["nvd"]["V3Score"])
                    elif "redhat" in cvss and "V3Score" in cvss["redhat"]:
                        raw_score = float(cvss["redhat"]["V3Score"])
                    else:
                        raw_score = SEVERITY_DEFAULT_SCORES.get(severity, 1.0)

                    detail = {
                        "cve_id": cve_id,
                        "package": pkg_name,
                        "installed_version": installed_ver,
                        "fixed_version": fixed_ver,
                        "title": vuln.get("Title", ""),
                        "artifact_name": artifact_name,
                    }

                    f = Finding(
                        id=Finding.stable_id("trivy", workload_asset.id, "cve", cve_id, pkg_name),
                        scan_job_id=scan_job_id,
                        asset_id=workload_asset.id,
                        source="trivy",
                        finding_type="cve",
                        severity=severity,
                        raw_score=raw_score,
                        detail=detail,
                        detected_at=now_str,
                    )
                    raw_findings.append(f)

        # Deduplicate overlapping CVEs
        deduped = self.deduplicate_cves(raw_findings)
        for f in deduped:
            f.save(self.conn)

        return deduped

    def normalize_kubescape(
        self,
        kubescape_report: Dict[str, Any],
        scan_job_id: Optional[str],
        inventory_assets: Dict[str, Asset],
    ) -> List[Finding]:
        """Normalize Kubescape report into Finding records and persist into database."""
        findings: List[Finding] = []
        now_str = now_utc_iso()

        fw_report = kubescape_report.get("frameworkReport", kubescape_report)
        control_reports = fw_report.get("controlReports", [])

        for ctrl in control_reports:
            ctrl_id = ctrl.get("id", "UNKNOWN")
            ctrl_name = ctrl.get("name", "")
            base_score = float(ctrl.get("baseScore", ctrl.get("score", 5.0)))
            remediation = ctrl.get("remediation", "")

            # Determine severity from score
            if base_score >= 9.0:
                severity = "critical"
            elif base_score >= 7.0:
                severity = "high"
            elif base_score >= 4.0:
                severity = "medium"
            else:
                severity = "low"

            for rule_rep in ctrl.get("ruleReports", []):
                for failed_res in rule_rep.get("failedResources", []):
                    kind = failed_res.get("kind", "")
                    name = failed_res.get("name", "")
                    ns = failed_res.get("namespace")
                    details = failed_res.get("details", {})

                    # Find target asset
                    target_asset: Optional[Asset] = None
                    if kind in ("Deployment", "DaemonSet", "StatefulSet", "Pod"):
                        key = f"workload:{ns or 'default'}:{name}"
                        target_asset = inventory_assets.get(key)
                    elif kind == "ServiceAccount":
                        key = f"sa:{ns or 'default'}:{name}"
                        target_asset = inventory_assets.get(key)
                    elif kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
                        key = f"role:{ns or 'cluster'}:{name}"
                        target_asset = inventory_assets.get(key)

                    # If not found, match by name across inventory assets
                    if not target_asset:
                        for a in inventory_assets.values():
                            if a.name == name and (ns is None or a.namespace == ns):
                                target_asset = a
                                break

                    # Fallback asset creation if still not found
                    if not target_asset:
                        asset_type = "workload" if kind in ("Deployment", "DaemonSet") else "role" if "Role" in kind else "service_account"
                        target_asset = Asset(
                            id=str(uuid.uuid4()),
                            asset_type=asset_type,
                            name=name,
                            namespace=ns,
                            cluster_ref=None,
                            k8s_uid=None,
                            image_digest=None,
                            first_seen="",
                            last_seen="",
                        ).upsert(self.conn)

                    finding_type = "rbac" if "role" in ctrl_name.lower() or "rbac" in ctrl_name.lower() or "service account" in ctrl_name.lower() else "misconfiguration"

                    detail = {
                        "control_id": ctrl_id,
                        "control_name": ctrl_name,
                        "remediation": remediation,
                        "failed_resource_kind": kind,
                        "failed_resource_name": name,
                        "details": details,
                    }

                    f = Finding(
                        id=Finding.stable_id(
                            "kubescape", target_asset.id, finding_type, ctrl_id, kind, name,
                            json.dumps(details, sort_keys=True, default=str),
                        ),
                        scan_job_id=scan_job_id,
                        asset_id=target_asset.id,
                        source="kubescape",
                        finding_type=finding_type,
                        severity=severity,
                        raw_score=base_score,
                        detail=detail,
                        detected_at=now_str,
                    ).save(self.conn)
                    findings.append(f)

        return findings
