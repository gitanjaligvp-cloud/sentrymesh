"""Deterministic template explanation generator for fallback or no-network mode."""

from typing import Any, Dict, List, Optional


def generate_template_explanation(
    path: Optional[Any] = None,
    finding: Optional[Any] = None,
    reason: str = "Automated deterministic template",
) -> Dict[str, Any]:
    """Generate a structured, deterministic security explanation without calling external models."""
    if path:
        score_breakdown = getattr(path, "score_breakdown", {}) or {}
        max_cvss = score_breakdown.get("max_cvss", "N/A")
        exposure = score_breakdown.get("exposure", "N/A")
        privilege = score_breakdown.get("privilege", "N/A")
        evidence = getattr(path, "evidence_level", "potential")
        score = getattr(path, "risk_score", 0.0)

        explanation = (
            f"Attack path identified with risk score {score} at '{evidence}' evidence level. "
            f"Workload vulnerability (CVSS: {max_cvss}) combined with Kubernetes exposure (Score: {exposure}) "
            f"and pod/cluster privilege levels (Score: {privilege}) enables potential unauthorized lateral movement. "
            f"Remediation requires patching the affected container image and applying least-privilege security controls. "
            f"({reason})"
        )
        return {
            "explanation": explanation,
            "cited_evidence_ids": [],
            "is_fallback": True,
            "validation_status": "valid",
        }
    elif finding:
        f_type = getattr(finding, "finding_type", "issue")
        f_sev = getattr(finding, "severity", "critical")
        score = getattr(finding, "raw_score", 0.0)
        cve_id = finding.detail.get("cve_id") if hasattr(finding, "detail") else ""
        identifier = f" ({cve_id})" if cve_id else ""

        explanation = (
            f"Standalone critical finding '{f_type}'{identifier} with severity '{f_sev}' and score {score} detected. "
            f"This finding represents an immediate high-risk threat in the cluster requiring urgent investigation. "
            f"({reason})"
        )
        return {
            "explanation": explanation,
            "cited_evidence_ids": [getattr(finding, "id", "")],
            "is_fallback": True,
            "validation_status": "valid",
        }
    else:
        return {
            "explanation": f"Security alert detected. ({reason})",
            "cited_evidence_ids": [],
            "is_fallback": True,
            "validation_status": "valid",
        }
