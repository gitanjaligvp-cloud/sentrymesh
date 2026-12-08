"""Fixed lookup table and mappings for MITRE ATT&CK techniques."""

from typing import Dict, List

RULE_TECHNIQUE_MAPPING: Dict[str, List[str]] = {
    "R1": ["T1190"],          # Exploit Public-Facing Application
    "R2": ["T1611"],          # Escape to Host
    "R3": ["T1078"],          # Valid Accounts
    "R4": ["T1611"],          # Escape to Host
    "R5": ["T1552"],          # Unsecured Credentials
    "R6": ["T1609", "T1552"],  # Execution in Container then Unsecured Credentials
    "R7": ["T1552", "T1610"],  # Unsecured Credentials then Deploy Container
}

TECHNIQUE_METADATA: Dict[str, Dict[str, str]] = {
    "T1190": {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "matrix": "Containers",
    },
    "T1611": {
        "id": "T1611",
        "name": "Escape to Host",
        "tactic": "Privilege Escalation",
        "matrix": "Containers",
    },
    "T1078": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Defense Evasion",
        "matrix": "Enterprise",
    },
    "T1552": {
        "id": "T1552",
        "name": "Unsecured Credentials",
        "tactic": "Credential Access",
        "matrix": "Enterprise",
    },
    "T1609": {
        "id": "T1609",
        "name": "Execution in Container",
        "tactic": "Execution",
        "matrix": "Containers",
    },
    "T1610": {
        "id": "T1610",
        "name": "Deploy Container",
        "tactic": "Execution",
        "matrix": "Containers",
    },
}


def get_techniques_for_rule(rule_code: str) -> List[str]:
    """Return fixed list of technique IDs for a given rule code."""
    return RULE_TECHNIQUE_MAPPING.get(rule_code, [])
