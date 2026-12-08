"""AttackPathTechnique model mapping an AttackPath to a MitreTechnique."""

from dataclasses import dataclass
import sqlite3
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from sentrymesh.models.attack_path import AttackPath
    from sentrymesh.models.mitre_technique import MitreTechnique


@dataclass
class AttackPathTechnique:
    attack_path_id: str
    technique_id: str

    @classmethod
    def link(
        cls,
        path: "AttackPath",
        technique: "MitreTechnique",
        conn: sqlite3.Connection,
    ) -> "AttackPathTechnique":
        """Link an attack path to a MITRE technique in the database."""
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR IGNORE INTO attack_path_techniques (attack_path_id, technique_id)
            VALUES (?, ?);
            """,
            (path.id, technique.id),
        )
        conn.commit()
        return cls(attack_path_id=path.id, technique_id=technique.id)

    def get_technique(self, conn: sqlite3.Connection) -> Optional["MitreTechnique"]:
        """Retrieve the associated MitreTechnique."""
        from sentrymesh.models.mitre_technique import MitreTechnique
        return MitreTechnique.find_by_id(self.technique_id, conn)

    def get_path(self, conn: sqlite3.Connection) -> Optional["AttackPath"]:
        """Retrieve the associated AttackPath."""
        from sentrymesh.models.attack_path import AttackPath
        return AttackPath.find_by_id(self.attack_path_id, conn)

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "attack_path_id": self.attack_path_id,
            "technique_id": self.technique_id,
        }
