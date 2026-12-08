"""MitreTechnique domain model representing MITRE ATT&CK techniques."""

from dataclasses import dataclass
import json
import sqlite3
from typing import List, Optional


@dataclass
class MitreTechnique:
    id: str      # e.g. 'T1190'
    name: str    # e.g. 'Exploit Public-Facing Application'
    tactic: str  # e.g. 'Initial Access'
    matrix: str  # e.g. 'Containers' or 'Enterprise'

    @classmethod
    def find_by_id(cls, technique_id: str, conn: sqlite3.Connection) -> Optional["MitreTechnique"]:
        """Find MITRE technique by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM mitre_techniques WHERE id = ?;", (technique_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(**row)

    @classmethod
    def for_rule(cls, rule_code: str, conn: sqlite3.Connection) -> List["MitreTechnique"]:
        """Retrieve MITRE techniques mapped to a specific rule code."""
        from sentrymesh.models.correlation_rule import CorrelationRule
        rule = CorrelationRule.find_by_code(rule_code, conn)
        if not rule:
            return []
        return rule.get_techniques(conn)

    @classmethod
    def load_table(cls, path: str, conn: sqlite3.Connection) -> None:
        """Load MITRE techniques from a JSON file into the database."""
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        cursor = conn.cursor()
        for item in data:
            cursor.execute(
                """
                INSERT OR REPLACE INTO mitre_techniques (id, name, tactic, matrix)
                VALUES (?, ?, ?, ?);
                """,
                (item["id"], item["name"], item["tactic"], item["matrix"]),
            )
        conn.commit()

    @classmethod
    def list_all(cls, conn: sqlite3.Connection) -> List["MitreTechnique"]:
        """List all seeded techniques."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM mitre_techniques ORDER BY id ASC;")
        return [cls(**row) for row in cursor.fetchall()]

    def to_dict(self) -> dict:
        """Convert technique to dictionary."""
        return {
            "id": self.id,
            "name": self.name,
            "tactic": self.tactic,
            "matrix": self.matrix,
        }
