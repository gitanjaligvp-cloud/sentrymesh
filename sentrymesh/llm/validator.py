"""Validator ensuring small model outputs conform to JSON schema and cite only valid IDs."""

import json
import re
from typing import Any, Dict, List, Optional, Tuple


TECHNIQUE_REGEX = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def clean_json_text(raw: str) -> str:
    """Strip markdown code block fences and whitespace from raw LLM output."""
    text = raw.strip()
    # Strip markdown code blocks ```json ... ``` or ``` ... ```
    if text.startswith("```"):
        lines = text.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    return text


def validate_llm_response(
    raw_text: str,
    allowed_evidence_ids: List[str],
    allowed_technique_ids: Optional[List[str]] = None,
) -> Tuple[bool, Dict[str, Any], str]:
    """Validate that LLM response is valid JSON, contains explanation,

    and cites ONLY evidence IDs present in the input prompt.
    Returns (is_valid, data_dict, error_message).
    """
    cleaned = clean_json_text(raw_text)
    try:
        data = json.loads(cleaned)
    except Exception as e:
        return False, {}, f"Invalid JSON: {e}"

    if not isinstance(data, dict):
        return False, {}, "Output must be a JSON object"

    explanation = data.get("explanation")
    if not isinstance(explanation, str) or not explanation.strip():
        return False, data, "Missing or empty 'explanation' string"

    cited_ids = data.get("cited_evidence_ids", [])
    if not isinstance(cited_ids, list):
        return False, data, "'cited_evidence_ids' must be a JSON array of strings"

    # Validate evidence IDs: every cited ID MUST be in allowed_evidence_ids
    allowed_set = set(allowed_evidence_ids)
    invented_ids = [cid for cid in cited_ids if cid not in allowed_set]
    if invented_ids:
        return False, data, f"Hallucinated evidence IDs cited: {invented_ids}"

    # Validate MITRE techniques if specified
    if allowed_technique_ids is not None:
        allowed_tech_set = set(allowed_technique_ids)
        mentioned_techniques = TECHNIQUE_REGEX.findall(explanation)
        unauthorized_techs = [t for t in mentioned_techniques if t not in allowed_tech_set]
        if unauthorized_techs:
            return False, data, f"Unauthorized MITRE technique mentioned: {unauthorized_techs}"

    return True, data, ""
