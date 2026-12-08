"""Prompt generator and anonymization helper for LLM explanations."""

import json
from typing import Any, Dict, List, Optional, Tuple


SYSTEM_PROMPT = """You are a Kubernetes security analysis engine. You explain attack paths clearly and concisely based ONLY on the evidence provided.

You MUST reply with ONLY a single JSON object conforming to this schema:
{
  "explanation": "concise explanation of how the attack path progresses and potential impact",
  "cited_evidence_ids": ["id1", "id2"]
}

Rules:
1. Every ID in cited_evidence_ids MUST exist in the Allowed Evidence IDs list.
2. Only mention MITRE techniques that appear in the Allowed Techniques list.
3. Do not include markdown code fences or conversational text. Output pure JSON.
"""

EXAMPLE_JSON = """{
  "explanation": "An attacker exploits the remote vulnerability in the public-facing application (T1190) and pivots to access the cluster using the service account.",
  "cited_evidence_ids": ["CVE-2023-38606"]
}"""


def build_explanation_prompt(
    path_summary: Dict[str, Any],
    allowed_evidence_ids: List[str],
    allowed_technique_ids: List[str],
    anonymise: bool = False,
) -> Tuple[str, Dict[str, str]]:
    """Build a concise, structured prompt for generating an attack path explanation.

    Returns (prompt_text, reverse_anonymize_map).
    """
    anon_map: Dict[str, str] = {}
    reverse_map: Dict[str, str] = {}

    summary_str = json.dumps(path_summary, indent=2)

    if anonymise:
        # Replace workload names, namespaces, and images with anonymous tokens
        ns = path_summary.get("namespace")
        if ns:
            token = "namespace-redacted"
            anon_map[ns] = token
            reverse_map[token] = ns
            summary_str = summary_str.replace(ns, token)

        wl = path_summary.get("workload_name")
        if wl:
            token = "workload-redacted"
            anon_map[wl] = token
            reverse_map[token] = wl
            summary_str = summary_str.replace(wl, token)

    prompt = (
        f"Attack Path Summary:\n{summary_str}\n\n"
        f"Allowed Evidence IDs:\n{json.dumps(allowed_evidence_ids)}\n\n"
        f"Allowed MITRE Techniques:\n{json.dumps(allowed_technique_ids)}\n\n"
        f"Output JSON Example:\n{EXAMPLE_JSON}\n\n"
        "Generate the JSON explanation now:"
    )
    return prompt, reverse_map


def restore_anonymized_text(text: str, reverse_map: Dict[str, str]) -> str:
    """Restore anonymized tokens back to original resource names."""
    for token, original in reverse_map.items():
        text = text.replace(token, original)
    return text
