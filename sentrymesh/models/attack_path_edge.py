"""AttackPathEdge domain model representing an ordered step in an AttackPath."""

from dataclasses import dataclass
import sqlite3
from typing import Optional, TYPE_CHECKING

if TYPE_CHECKING:
    from sentrymesh.models.graph_edge import GraphEdge


@dataclass
class AttackPathEdge:
    attack_path_id: str
    graph_edge_id: str
    step_order: int

    def get_edge(self, conn: sqlite3.Connection) -> Optional["GraphEdge"]:
        """Retrieve associated GraphEdge."""
        from sentrymesh.models.graph_edge import GraphEdge
        return GraphEdge.find_by_id(self.graph_edge_id, conn)

    def get_step_order(self) -> int:
        """Return the step order index."""
        return self.step_order

    def is_last_step(self, conn: sqlite3.Connection) -> bool:
        """Check if this step is the final step in the path."""
        cursor = conn.cursor()
        cursor.execute(
            "SELECT MAX(step_order) AS max_order FROM attack_path_edges WHERE attack_path_id = ?;",
            (self.attack_path_id,),
        )
        row = cursor.fetchone()
        if not row or row["max_order"] is None:
            return True
        return self.step_order == row["max_order"]

    def save(self, conn: sqlite3.Connection) -> "AttackPathEdge":
        """Persist attack path edge."""
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO attack_path_edges (attack_path_id, graph_edge_id, step_order)
            VALUES (?, ?, ?);
            """,
            (self.attack_path_id, self.graph_edge_id, self.step_order),
        )
        conn.commit()
        return self

    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "attack_path_id": self.attack_path_id,
            "graph_edge_id": self.graph_edge_id,
            "step_order": self.step_order,
        }
