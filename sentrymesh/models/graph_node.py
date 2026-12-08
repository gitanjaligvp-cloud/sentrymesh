"""GraphNode domain model representing a vertex in the SentryMesh correlation graph."""

from dataclasses import dataclass
import sqlite3
from typing import List, Optional, TYPE_CHECKING
import uuid

if TYPE_CHECKING:
    from sentrymesh.models.graph_edge import GraphEdge


@dataclass
class GraphNode:
    id: str
    asset_id: Optional[str]
    finding_id: Optional[str]
    node_type: str

    def upsert(self, conn: sqlite3.Connection) -> "GraphNode":
        """Insert or find existing graph node."""
        cursor = conn.cursor()
        if self.asset_id:
            cursor.execute("SELECT * FROM graph_nodes WHERE asset_id = ?;", (self.asset_id,))
        elif self.finding_id:
            cursor.execute("SELECT * FROM graph_nodes WHERE finding_id = ?;", (self.finding_id,))
        else:
            raise ValueError("GraphNode must have either asset_id or finding_id")

        row = cursor.fetchone()
        if row:
            self.id = row["id"]
            self.node_type = row["node_type"]
            return self

        if not self.id:
            self.id = str(uuid.uuid4())

        cursor.execute(
            """
            INSERT INTO graph_nodes (id, asset_id, finding_id, node_type)
            VALUES (?, ?, ?, ?);
            """,
            (self.id, self.asset_id, self.finding_id, self.node_type),
        )
        conn.commit()
        return self

    def get_edges(self, conn: sqlite3.Connection) -> List["GraphEdge"]:
        """Retrieve all edges where this node is either source or target."""
        from sentrymesh.models.graph_edge import GraphEdge

        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT * FROM graph_edges
            WHERE source_node_id = ? OR target_node_id = ?;
            """,
            (self.id, self.id),
        )
        return [GraphEdge(**row) for row in cursor.fetchall()]

    def neighbours(self, conn: sqlite3.Connection) -> List["GraphNode"]:
        """Retrieve all neighbouring graph nodes connected via an edge."""
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT gn.* FROM graph_nodes gn
            JOIN graph_edges ge ON (ge.target_node_id = gn.id AND ge.source_node_id = ?)
                               OR (ge.source_node_id = gn.id AND ge.target_node_id = ?)
            WHERE gn.id != ?;
            """,
            (self.id, self.id, self.id),
        )
        return [GraphNode(**row) for row in cursor.fetchall()]

    @classmethod
    def find_by_id(cls, node_id: str, conn: sqlite3.Connection) -> Optional["GraphNode"]:
        """Find node by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM graph_nodes WHERE id = ?;", (node_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(**row)

    @classmethod
    def load(cls, conn: sqlite3.Connection) -> List["GraphNode"]:
        """Load all graph nodes from database."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM graph_nodes;")
        return [cls(**row) for row in cursor.fetchall()]

    def to_dict(self) -> dict:
        """Convert graph node to dictionary."""
        return {
            "id": self.id,
            "asset_id": self.asset_id,
            "finding_id": self.finding_id,
            "node_type": self.node_type,
        }
