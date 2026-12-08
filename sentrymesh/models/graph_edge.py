"""GraphEdge domain model representing a directed edge between GraphNodes."""

from dataclasses import dataclass
import sqlite3
from typing import Optional, TYPE_CHECKING
import uuid

if TYPE_CHECKING:
    from sentrymesh.models.graph_node import GraphNode


@dataclass
class GraphEdge:
    id: str
    source_node_id: str
    target_node_id: str
    rule_id: Optional[str]
    relation_type: str
    confidence: float = 1.0

    @classmethod
    def create(
        cls,
        source: "GraphNode",
        target: "GraphNode",
        relation: str,
        rule_id: Optional[str] = None,
        confidence: float = 1.0,
        conn: Optional[sqlite3.Connection] = None,
    ) -> "GraphEdge":
        """Instantiate and optionally persist a graph edge."""
        edge_id = str(uuid.uuid4())
        edge = cls(
            id=edge_id,
            source_node_id=source.id,
            target_node_id=target.id,
            rule_id=rule_id,
            relation_type=relation,
            confidence=confidence,
        )
        if conn is not None:
            edge.save(conn)
        return edge

    def is_structural(self) -> bool:
        """Check if edge is structural (not created by a correlation rule)."""
        return self.rule_id is None

    def get_source(self, conn: sqlite3.Connection) -> Optional["GraphNode"]:
        """Retrieve the source GraphNode."""
        from sentrymesh.models.graph_node import GraphNode
        return GraphNode.find_by_id(self.source_node_id, conn)

    def get_target(self, conn: sqlite3.Connection) -> Optional["GraphNode"]:
        """Retrieve the target GraphNode."""
        from sentrymesh.models.graph_node import GraphNode
        return GraphNode.find_by_id(self.target_node_id, conn)

    def save(self, conn: sqlite3.Connection) -> "GraphEdge":
        """Persist or upsert edge into database."""
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id FROM graph_edges
            WHERE source_node_id = ? AND target_node_id = ? AND relation_type = ? AND ifnull(rule_id, '') = ifnull(?, '');
            """,
            (self.source_node_id, self.target_node_id, self.relation_type, self.rule_id or ""),
        )
        row = cursor.fetchone()
        if row:
            self.id = row["id"]
            return self

        if not self.id:
            self.id = str(uuid.uuid4())
        cursor.execute(
            """
            INSERT INTO graph_edges (id, source_node_id, target_node_id, rule_id, relation_type, confidence)
            VALUES (?, ?, ?, ?, ?, ?);
            """,
            (self.id, self.source_node_id, self.target_node_id, self.rule_id, self.relation_type, self.confidence),
        )
        conn.commit()
        return self

    @classmethod
    def find_by_id(cls, edge_id: str, conn: sqlite3.Connection) -> Optional["GraphEdge"]:
        """Find edge by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM graph_edges WHERE id = ?;", (edge_id,))
        row = cursor.fetchone()
        if not row:
            return None
        return cls(**row)

    def to_dict(self) -> dict:
        """Convert graph edge to dictionary."""
        return {
            "id": self.id,
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "rule_id": self.rule_id,
            "relation_type": self.relation_type,
            "confidence": self.confidence,
        }
