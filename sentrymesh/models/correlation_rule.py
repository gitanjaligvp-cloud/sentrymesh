"""CorrelationRule domain model representing R1 to R7 security rules."""

from dataclasses import dataclass
import json
import sqlite3
from typing import Any, Dict, List, Optional, TYPE_CHECKING
import uuid

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.attack_path import AttackPath
    from sentrymesh.models.finding import Finding
    from sentrymesh.models.mitre_technique import MitreTechnique


@dataclass
class CorrelationRule:
    id: str
    rule_code: str  # 'R1' through 'R7'
    rule_name: str
    rule_type: str  # 'static' or 'runtime'
    description: str
    pattern_definition: Dict[str, Any]
    created_at: str

    def match(self, graph: Any) -> List["AttackPath"]:
        """Match graph against rule pattern (invoked via rule engine)."""
        return []

    def matches_step(self, event: "Finding", path: "AttackPath") -> bool:
        """Check if a runtime event matches this rule's trigger or later step."""
        event_type = event.detail.get("event_type") or event.detail.get("action")
        if not event_type:
            return False
        trigger = self.pattern_definition.get("trigger_event")
        later_steps = self.pattern_definition.get("later_steps", [])
        if trigger == event_type or event_type in later_steps:
            return True
        # For runtime rules R6 and R7
        steps = self.pattern_definition.get("steps", [])
        for step in steps:
            if isinstance(step, list) and event_type in step:
                return True
            if step == event_type:
                return True
        return False

    def is_runtime_rule(self) -> bool:
        """Check if rule is runtime-driven (R6 or R7)."""
        return self.rule_type == "runtime"

    def get_techniques(self, conn: sqlite3.Connection) -> List["MitreTechnique"]:
        """Retrieve MITRE techniques associated with this rule."""
        from sentrymesh.models.mitre_technique import MitreTechnique

        tech_ids = self.pattern_definition.get("technique_ids", [])
        if not tech_ids:
            return []
        placeholders = ",".join("?" for _ in tech_ids)
        cursor = conn.cursor()
        cursor.execute(f"SELECT * FROM mitre_techniques WHERE id IN ({placeholders});", tech_ids)
        return [MitreTechnique(**row) for row in cursor.fetchall()]

    @classmethod
    def find_by_code(cls, rule_code: str, conn: sqlite3.Connection) -> Optional["CorrelationRule"]:
        """Find correlation rule by code (e.g. 'R1')."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM correlation_rules WHERE rule_code = ?;", (rule_code,))
        row = cursor.fetchone()
        if not row:
            return None
        pattern = json.loads(row["pattern_definition"]) if isinstance(row["pattern_definition"], str) else row["pattern_definition"]
        return cls(
            id=row["id"],
            rule_code=row["rule_code"],
            rule_name=row["rule_name"],
            rule_type=row["rule_type"],
            description=row["description"],
            pattern_definition=pattern,
            created_at=row["created_at"],
        )

    @classmethod
    def list_all(cls, conn: sqlite3.Connection) -> List["CorrelationRule"]:
        """List all correlation rules."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM correlation_rules ORDER BY rule_code ASC;")
        results = []
        for row in cursor.fetchall():
            pattern = json.loads(row["pattern_definition"]) if isinstance(row["pattern_definition"], str) else row["pattern_definition"]
            results.append(cls(
                id=row["id"],
                rule_code=row["rule_code"],
                rule_name=row["rule_name"],
                rule_type=row["rule_type"],
                description=row["description"],
                pattern_definition=pattern,
                created_at=row["created_at"],
            ))
        return results

    def to_dict(self) -> dict:
        """Convert rule to dictionary."""
        return {
            "id": self.id,
            "rule_code": self.rule_code,
            "rule_name": self.rule_name,
            "rule_type": self.rule_type,
            "description": self.description,
            "pattern_definition": self.pattern_definition,
            "created_at": self.created_at,
        }
