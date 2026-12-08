"""Documented risk scoring model and formulas for SentryMesh attack paths.

Formula:
Risk score = min(10.0, 0.40 * max_CVSS + 0.25 * exposure + 0.20 * privilege + 0.15 * chain_bonus) * evidence_multiplier
"""

from typing import Any, Dict


EXPOSURE_SCORES: Dict[str, float] = {
    "load_balancer": 10.0,
    "host_network": 10.0,
    "node_port": 8.0,
    "ingress_internal": 6.0,
    "cluster_ip": 3.0,
    "isolated": 0.0,
}

PRIVILEGE_SCORES: Dict[str, float] = {
    "cluster_admin": 10.0,
    "privileged_with_host_mount": 10.0,
    "privileged": 9.0,
    "wildcard_role": 9.0,
    "allow_privilege_escalation": 7.0,
    "secrets_or_pods_admin": 6.0,
    "host_path_mount": 5.0,
    "standard_user": 1.0,
    "restricted": 0.0,
}

EVIDENCE_MULTIPLIERS: Dict[str, float] = {
    "potential": 1.0,
    "corroborated": 1.25,
    "confirmed": 1.5,
}


def calculate_risk_score(
    max_cvss: float,
    exposure: float,
    privilege: float,
    hop_count: int,
    evidence_level: str = "potential",
) -> Dict[str, Any]:
    """Calculate the comprehensive risk score and breakdown dictionary."""
    cvss_val = max(0.0, min(10.0, float(max_cvss)))
    exp_val = max(0.0, min(10.0, float(exposure)))
    priv_val = max(0.0, min(10.0, float(privilege)))
    hops = max(1, int(hop_count))

    extra_hops = max(0, hops - 1)
    chain_bonus = min(10.0, extra_hops * (10.0 / 3.0))

    base_score = min(
        10.0,
        (0.40 * cvss_val) + (0.25 * exp_val) + (0.20 * priv_val) + (0.15 * chain_bonus),
    )

    multiplier = EVIDENCE_MULTIPLIERS.get(evidence_level.lower(), 1.0)
    final_score = round(min(10.0, base_score * multiplier), 2)

    return {
        "max_cvss": round(cvss_val, 2),
        "exposure": round(exp_val, 2),
        "privilege": round(priv_val, 2),
        "hops": hops,
        "chain_bonus": round(chain_bonus, 2),
        "base_score": round(base_score, 2),
        "evidence_multiplier": multiplier,
        "final_score": final_score,
    }
