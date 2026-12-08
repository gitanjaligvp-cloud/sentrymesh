"""Scan Orchestrator running scanners in parallel, normalizing findings,

building the correlation graph, evaluating rules, and generating alerts with LLM explanations.
"""

from concurrent.futures import ThreadPoolExecutor
import json
import logging
from pathlib import Path
import sqlite3
import subprocess
from typing import Any, Dict, List, Optional
import uuid

from sentrymesh.alerting import raise_attack_path_alert, raise_finding_alert
from sentrymesh.config import get_settings
from sentrymesh.db import get_db, now_utc_iso
from sentrymesh.graph.builder import GraphBuilder
from sentrymesh.llm.provider import get_llm_provider
from sentrymesh.models import (
    Alert,
    Asset,
    AttackPath,
    Finding,
    LLMExplanation,
    ScanJob,
    ScannerRun,
)
from sentrymesh.rules.rules import RuleEngine
from sentrymesh.scanners.kubescape import KubescapeScanner
from sentrymesh.scanners.normalizer import Normalizer
from sentrymesh.scanners.trivy import TrivyScanner

logger = logging.getLogger("sentrymesh.orchestrator")


class ScanOrchestrator:
    def __init__(self, db_path: Optional[str] = None):
        self.settings = get_settings()
        self.db_path = db_path or self.settings.db_path

    def _load_inventory(self, mode: str) -> Dict[str, Any]:
        """Load inventory JSON from disk in fixture mode or query live cluster."""
        if mode in ("fixtures", "snapshot"):
            inv_path = Path(self.settings.fixtures_dir) / "inventory.json"
            if not inv_path.is_file():
                raise FileNotFoundError(f"Inventory file not found at {inv_path.resolve()}")
            with open(inv_path, "r", encoding="utf-8") as f:
                return json.load(f)

        from sentrymesh.scanners.live import load_live_inventory
        return load_live_inventory()

    def execute_scan(
        self,
        job_id: str,
        triggered_by: Optional[str] = None,
        scan_mode: Optional[str] = None,
    ) -> ScanJob:
        """Run the end-to-end scanning and correlation pipeline.

        Any unexpected error marks the job failed (with the reason) instead of leaving it 'running'.
        """
        try:
            return self._execute_scan(job_id, triggered_by, scan_mode)
        except Exception as exc:  # noqa: BLE001 - last-resort guard for the background thread
            logger.exception("Scan %s crashed", job_id)
            reason = f"Unexpected error: {type(exc).__name__}: {exc}"
            with get_db(self.db_path) as conn:
                job = ScanJob.find_by_id(job_id, conn)
                if job is None:
                    job = ScanJob(id=job_id, triggered_by=triggered_by, job_type=scan_mode or self.settings.scan_mode,
                                  status="failed", started_at=now_utc_iso())
                    job.enqueue(conn)
                job.mark_failed(reason, conn)
                return job

    def _execute_scan(
        self,
        job_id: str,
        triggered_by: Optional[str] = None,
        scan_mode: Optional[str] = None,
    ) -> ScanJob:
        mode = scan_mode or self.settings.scan_mode
        llm = get_llm_provider()

        with get_db(self.db_path) as conn:
            job = ScanJob.find_by_id(job_id, conn)
            if not job:
                job = ScanJob(
                    id=job_id,
                    triggered_by=triggered_by,
                    job_type=mode,
                    status="running",
                    started_at=now_utc_iso(),
                )
                job.enqueue(conn)
            job.start(conn)

            # Scanner run tracking
            trivy_run = ScannerRun(
                id=str(uuid.uuid4()),
                scan_job_id=job.id,
                scanner="trivy",
                status="running",
                error_message=None,
                started_at=now_utc_iso(),
            ).save(conn)

            kubescape_run = ScannerRun(
                id=str(uuid.uuid4()),
                scan_job_id=job.id,
                scanner="kubescape",
                status="running",
                error_message=None,
                started_at=now_utc_iso(),
            ).save(conn)

            # 1. Run scanners in parallel
            trivy_result = None
            kubescape_result = None
            trivy_err = None
            kubescape_err = None

            trivy_scanner = TrivyScanner(mode=mode)
            ksc_scanner = KubescapeScanner(mode=mode)

            # Inventory is needed up front: live Trivy scans the images the pods actually run.
            try:
                inventory_data = self._load_inventory(mode)
            except Exception as exc:
                msg = f"Inventory collection failed: {exc}"
                for run in (trivy_run, kubescape_run):
                    run.record_error(msg, conn)
                job.mark_failed(msg, conn)
                return job

            def _run_trivy():
                try:
                    if mode in ("fixtures", "snapshot"):
                        return trivy_scanner.run(), None
                    from sentrymesh.scanners.live import image_refs_from_inventory
                    return trivy_scanner.run(image_refs_from_inventory(inventory_data)), None
                except Exception as e:
                    return None, str(e)

            def _run_kubescape():
                try:
                    return ksc_scanner.run(), None
                except Exception as e:
                    return None, str(e)

            with ThreadPoolExecutor(max_workers=2) as executor:
                f_trv = executor.submit(_run_trivy)
                f_ksc = executor.submit(_run_kubescape)
                trivy_result, trivy_err = f_trv.result()
                kubescape_result, kubescape_err = f_ksc.result()

            # Record scanner outcomes
            if trivy_err:
                trivy_run.record_error(trivy_err, conn)
            else:
                trivy_run.status = "completed"
                trivy_run.finished_at = now_utc_iso()
                trivy_run.save(conn)

            if kubescape_err:
                kubescape_run.record_error(kubescape_err, conn)
            else:
                kubescape_run.status = "completed"
                kubescape_run.finished_at = now_utc_iso()
                kubescape_run.save(conn)

            # Check if both failed
            if trivy_err and kubescape_err:
                job.mark_failed(f"Both scanners failed. Trivy: {trivy_err} | Kubescape: {kubescape_err}", conn)
                return job

            has_partial = bool(trivy_err or kubescape_err)

            # 2. Normalization
            normalizer = Normalizer(conn)
            inv_assets = normalizer.normalize_inventory(inventory_data)

            all_findings: List[Finding] = []
            if trivy_result:
                all_findings.extend(normalizer.normalize_trivy(trivy_result, job.id, inv_assets))
            if kubescape_result:
                all_findings.extend(normalizer.normalize_kubescape(kubescape_result, job.id, inv_assets))

            # 3. Build Graph
            builder = GraphBuilder(conn)
            G = builder.build_from_scan(inventory_data, all_findings)

            # 4. Correlation Rules
            engine = RuleEngine(conn)
            matched_tuples = engine.evaluate_static_rules(G, inventory_data)
            persisted_results = engine.persist_attack_paths(matched_tuples)

            matched_fingerprints = set()

            # 5. Alerting & LLM explanations for paths
            for path, is_new_or_changed in persisted_results:
                matched_fingerprints.add(path.fingerprint)
                if is_new_or_changed and path.exceeds_threshold(self.settings.alert_threshold):
                    # Raise Alert first with template
                    alert = raise_attack_path_alert(path, is_escalated=False, conn=conn)

                    # Gather allowed evidence IDs and technique IDs for LLM prompt
                    allowed_evidence_ids = []
                    for f in all_findings:
                        cve = f.detail.get("cve_id")
                        ctrl = f.detail.get("control_id")
                        if cve:
                            allowed_evidence_ids.append(cve)
                        if ctrl:
                            allowed_evidence_ids.append(ctrl)
                        allowed_evidence_ids.append(f.id)

                    allowed_techniques = [t.id for t in path.map_techniques(conn)]

                    # Request LLM explanation
                    path_summary = {
                        "path_id": path.id,
                        "risk_score": path.risk_score,
                        "evidence_level": path.evidence_level,
                        "primary_asset_id": path.primary_asset_id,
                        "score_breakdown": path.score_breakdown,
                    }
                    expl_res = llm.explain_path(path_summary, allowed_evidence_ids, allowed_techniques)

                    llm_expl = LLMExplanation(
                        id=str(uuid.uuid4()),
                        attack_path_id=path.id,
                        finding_id=None,
                        model_name=expl_res.get("model_name", "template"),
                        prompt_used=expl_res.get("prompt_used", ""),
                        explanation_text=expl_res.get("explanation", ""),
                        cited_evidence_ids=expl_res.get("cited_evidence_ids", []),
                        validation_status=expl_res.get("validation_status", "valid"),
                        is_fallback=expl_res.get("is_fallback", False),
                        generated_at=now_utc_iso(),
                    ).save(conn)

            # 6. Standalone Critical Findings
            matched_finding_ids = set()
            for path, _ in persisted_results:
                for edge in path.ordered_steps(conn):
                    g_edge = edge.get_edge(conn)
                    if g_edge:
                        s_node = g_edge.get_source(conn)
                        if s_node and s_node.finding_id:
                            matched_finding_ids.add(s_node.finding_id)

            for f in all_findings:
                if f.is_critical() and f.id not in matched_finding_ids:
                    already = conn.execute(
                        "SELECT 1 AS x FROM alerts WHERE finding_id = ? LIMIT 1;", (f.id,)
                    ).fetchone()
                    if already:
                        continue
                    # Raise standalone alert & explanation (once per finding)
                    raise_finding_alert(f, conn)
                    LLMExplanation.use_template_fallback(
                        finding=f, reason="Critical standalone finding with no rule match"
                    ).save(conn)

            # 7. Path Lifecycle Resolution: Mark open paths that were not matched as resolved
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM attack_paths WHERE status = 'open';")
            for row in cursor.fetchall():
                if row["fingerprint"] not in matched_fingerprints:
                    p = AttackPath(**{
                        **row,
                        "score_breakdown": json.loads(row["score_breakdown"]) if isinstance(row["score_breakdown"], str) else row["score_breakdown"]
                    })
                    p.close(conn)

            # 8. Finalize ScanJob status
            if has_partial:
                job.mark_partial(conn, "; ".join(
                    m for m in (f"Trivy: {trivy_err}" if trivy_err else "", f"Kubescape: {kubescape_err}" if kubescape_err else "") if m))
            else:
                job.mark_completed(conn)

            return job
