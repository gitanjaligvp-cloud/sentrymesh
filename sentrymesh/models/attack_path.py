"""AttackPath domain model representing an identified attack path in Kubernetes."""

from dataclasses import dataclass
import hashlib
import json
import sqlite3
from typing import Any, Dict, List, Optional, TYPE_CHECKING
import uuid

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.attack_path_edge import AttackPathEdge
    from sentrymesh.models.graph_edge import GraphEdge
    from sentrymesh.models.mitre_technique import MitreTechnique


EVIDENCE_MULTIPLIERS = {
    "potential": 1.0,
    "corroborated": 1.25,
    "confirmed": 1.5,
}

EVIDENCE_LEVEL_ORDER = {
    "potential": 1,
    "corroborated": 2,
    "confirmed": 3,
}


@dataclass
class AttackPath:
    id: str
    rule_id: str
    primary_asset_id: str
    fingerprint: str
    evidence_level: str  # 'potential', 'corroborated', 'confirmed'
    risk_score: float
    score_breakdown: Dict[str, Any]
    status: str          # 'open', 'resolved', 'suppressed'
    created_at: str
    updated_at: str

    @staticmethod
    def compute_fingerprint_static(rule_code: str, asset_ids: List[str], edge_keys: List[str]) -> str:
        """Compute SHA-256 fingerprint: rule code, sorted asset IDs, and ordered edge keys."""
        sorted_assets = sorted(asset_ids)
        content = f"{rule_code}|{','.join(sorted_assets)}|{','.join(edge_keys)}"
        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def compute_fingerprint(self, rule_code: str, asset_ids: List[str], edge_keys: List[str]) -> str:
        """Compute and set fingerprint."""
        self.fingerprint = AttackPath.compute_fingerprint_static(rule_code, asset_ids, edge_keys)
        return self.fingerprint

    def is_unchanged(self, existing: "AttackPath") -> bool:
        """Check if path is identical in structure and score breakdown to an existing one."""
        return (
            self.fingerprint == existing.fingerprint
            and self.rule_id == existing.rule_id
            and self.primary_asset_id == existing.primary_asset_id
            and self.evidence_level == existing.evidence_level
        )

    def ordered_steps(self, conn: sqlite3.Connection) -> List["AttackPathEdge"]:
        """Retrieve ordered steps/edges in this attack path."""
        from sentrymesh.models.attack_path_edge import AttackPathEdge

        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT * FROM attack_path_edges
            WHERE attack_path_id = ?
            ORDER BY step_order ASC;
            """,
            (self.id,),
        )
        return [AttackPathEdge(**row) for row in cursor.fetchall()]

    def evaluate_evidence(self, events: List[Any]) -> str:
        """Determine highest evidence level reached given chronological events."""
        level = self.evidence_level
        for ev in events:
            ev_level = ev.get("level") if isinstance(ev, dict) else getattr(ev, "evidence_level", None)
            if ev_level and EVIDENCE_LEVEL_ORDER.get(ev_level, 0) > EVIDENCE_LEVEL_ORDER.get(level, 0):
                level = ev_level
        return level

    def upgrade_evidence(self, new_level: str, conn: Optional[sqlite3.Connection] = None) -> bool:
        """Upgrade evidence level if new level is higher than current level."""
        current_rank = EVIDENCE_LEVEL_ORDER.get(self.evidence_level, 1)
        new_rank = EVIDENCE_LEVEL_ORDER.get(new_level, 1)
        if new_rank > current_rank:
            self.evidence_level = new_level
            self.updated_at = now_utc_iso()
            self.compute_risk_score()
            if conn is not None:
                cursor = conn.cursor()
                cursor.execute(
                    """
                    UPDATE attack_paths
                    SET evidence_level = ?, risk_score = ?, score_breakdown = ?, updated_at = ?
                    WHERE id = ?;
                    """,
                    (self.evidence_level, self.risk_score, json.dumps(self.score_breakdown), self.updated_at, self.id),
                )
                conn.commit()
            return True
        return False

    def compute_risk_score(
        self,
        max_cvss: Optional[float] = None,
        exposure: Optional[float] = None,
        privilege: Optional[float] = None,
        hops: Optional[int] = None,
    ) -> float:
        """Compute risk score using the formula:
        min(10, 0.40 x max_CVSS + 0.25 x exposure + 0.20 x privilege + 0.15 x chain_bonus) x evidence_multiplier
        """
        # Pull from current score_breakdown if not explicitly given
        b = self.score_breakdown or {}
        cvss_val = max_cvss if max_cvss is not None else float(b.get("max_cvss", 0.0))
        exp_val = exposure if exposure is not None else float(b.get("exposure", 0.0))
        priv_val = privilege if privilege is not None else float(b.get("privilege", 0.0))
        hop_count = hops if hops is not None else int(b.get("hops", 0))

        # Chain bonus: 10/3 per extra hop, capped at 10
        extra_hops = max(0, hop_count - 1)
        chain_bonus = min(10.0, extra_hops * (10.0 / 3.0))

        base_score = min(
            10.0,
            (0.40 * cvss_val) + (0.25 * exp_val) + (0.20 * priv_val) + (0.15 * chain_bonus),
        )
        multiplier = EVIDENCE_MULTIPLIERS.get(self.evidence_level, 1.0)
        final_score = round(min(10.0, base_score * multiplier), 2)

        self.risk_score = final_score
        self.score_breakdown = {
            "max_cvss": cvss_val,
            "exposure": exp_val,
            "privilege": priv_val,
            "hops": hop_count,
            "chain_bonus": round(chain_bonus, 2),
            "base_score": round(base_score, 2),
            "evidence_multiplier": multiplier,
            "final_score": final_score,
        }
        return final_score

    def map_techniques(self, conn: sqlite3.Connection) -> List["MitreTechnique"]:
        """Retrieve MITRE techniques associated with this path."""
        from sentrymesh.models.mitre_technique import MitreTechnique

        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT mt.* FROM mitre_techniques mt
            JOIN attack_path_techniques apt ON apt.technique_id = mt.id
            WHERE apt.attack_path_id = ?;
            """,
            (self.id,),
        )
        return [MitreTechnique(**row) for row in cursor.fetchall()]

    def exceeds_threshold(self, threshold: float = 5.0) -> bool:
        """Check if risk score meets or exceeds alert threshold."""
        return self.risk_score >= threshold

    def touch(self, now: Optional[str], conn: sqlite3.Connection) -> None:
        """Update updated_at timestamp without modifying other state."""
        now_str = now or now_utc_iso()
        self.updated_at = now_str
        cursor = conn.cursor()
        cursor.execute("UPDATE attack_paths SET updated_at = ? WHERE id = ?;", (now_str, self.id))
        conn.commit()

    def close(self, conn: sqlite3.Connection) -> None:
        """Mark attack path as resolved."""
        self.status = "resolved"
        self.updated_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute("UPDATE attack_paths SET status = 'resolved', updated_at = ? WHERE id = ?;", (self.updated_at, self.id))
        conn.commit()

    def suppress(self, conn: sqlite3.Connection) -> None:
        """Mark attack path as suppressed."""
        self.status = "suppressed"
        self.updated_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute("UPDATE attack_paths SET status = 'suppressed', updated_at = ? WHERE id = ?;", (self.updated_at, self.id))
        conn.commit()

    def reopen(self, conn: sqlite3.Connection) -> None:
        """Reopen a previously resolved path."""
        if self.status != "suppressed":
            self.status = "open"
            self.updated_at = now_utc_iso()
            cursor = conn.cursor()
            cursor.execute("UPDATE attack_paths SET status = 'open', updated_at = ? WHERE id = ?;", (self.updated_at, self.id))
            conn.commit()

    def save(self, conn: sqlite3.Connection) -> "AttackPath":
        """Persist or upsert attack path."""
        if not self.id:
            self.id = str(uuid.uuid4())
        now_str = now_utc_iso()
        if not self.created_at:
            self.created_at = now_str
        if not self.updated_at:
            self.updated_at = now_str

        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO attack_paths (id, rule_id, primary_asset_id, fingerprint, evidence_level, risk_score, score_breakdown, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fingerprint) DO UPDATE SET
                evidence_level = excluded.evidence_level,
                risk_score = excluded.risk_score,
                score_breakdown = excluded.score_breakdown,
                status = excluded.status,
                updated_at = excluded.updated_at;
            """,
            (
                self.id,
                self.rule_id,
                self.primary_asset_id,
                self.fingerprint,
                self.evidence_level,
                self.risk_score,
                json.dumps(self.score_breakdown),
                self.status,
                self.created_at,
                self.updated_at,
            ),
        )
        conn.commit()
        return self

    @classmethod
    def find_by_fingerprint(cls, fingerprint: str, conn: sqlite3.Connection) -> Optional["AttackPath"]:
        """Find path by fingerprint."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attack_paths WHERE fingerprint = ?;", (fingerprint,))
        row = cursor.fetchone()
        if not row:
            return None
        breakdown = json.loads(row["score_breakdown"]) if isinstance(row["score_breakdown"], str) else row["score_breakdown"]
        return cls(
            id=row["id"],
            rule_id=row["rule_id"],
            primary_asset_id=row["primary_asset_id"],
            fingerprint=row["fingerprint"],
            evidence_level=row["evidence_level"],
            risk_score=row["risk_score"],
            score_breakdown=breakdown,
            status=row["status"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @classmethod
    def find_by_id(cls, path_id: str, conn: sqlite3.Connection) -> Optional["AttackPath"]:
        """Find path by ID."""
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM attack_paths WHERE id = ?;", (path_id,))
        row = cursor.fetchone()
        if not row:
            return None
        breakdown = json.loads(row["score_breakdown"]) if isinstance(row["score_breakdown"], str) else row["score_breakdown"]
        return cls(
            id=row["id"],
            rule_id=row["rule_id"],
            primary_asset_id=row["primary_asset_id"],
            fingerprint=row["fingerprint"],
            evidence_level=row["evidence_level"],
            risk_score=row["risk_score"],
            score_breakdown=breakdown,
            status=row["status"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def to_dict(self) -> dict:
        """Convert attack path to dictionary."""
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "primary_asset_id": self.primary_asset_id,
            "fingerprint": self.fingerprint,
            "evidence_level": self.evidence_level,
            "risk_score": self.risk_score,
            "score_breakdown": self.score_breakdown,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }
