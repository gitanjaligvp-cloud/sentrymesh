"""LLMExplanation domain model representing generated or template explanations of attack paths."""

from dataclasses import dataclass
import json
import sqlite3
from typing import List, Optional, TYPE_CHECKING
import uuid

from sentrymesh.db import now_utc_iso

if TYPE_CHECKING:
    from sentrymesh.models.attack_path import AttackPath
    from sentrymesh.models.finding import Finding


@dataclass
class LLMExplanation:
    id: str
    attack_path_id: Optional[str]
    finding_id: Optional[str]
    model_name: str
    prompt_used: str
    explanation_text: str
    cited_evidence_ids: List[str]
    validation_status: str  # 'valid', 'invalid', 'error'
    is_fallback: bool
    generated_at: str

    def build_prompt(self, path: "AttackPath") -> str:
        """Helper to format prompt for an attack path."""
        return f"Explain attack path {path.id} with risk score {path.risk_score}."

    def generate(self) -> str:
        """Return the explanation text."""
        return self.explanation_text

    def validate(self, allowed_ids: List[str]) -> bool:
        """Validate that all cited evidence IDs exist within the allowed evidence IDs."""
        if not self.cited_evidence_ids:
            # If no cited IDs, consider valid if explanation text is present
            return bool(self.explanation_text.strip())
        is_ok = all(cid in allowed_ids for cid in self.cited_evidence_ids)
        self.validation_status = "valid" if is_ok else "invalid"
        return is_ok

    @classmethod
    def use_template_fallback(
        cls,
        path: Optional["AttackPath"] = None,
        finding: Optional["Finding"] = None,
        reason: str = "Fallback template used",
    ) -> "LLMExplanation":
        """Construct a deterministic template fallback explanation."""
        if path:
            text = (
                f"Attack path identified with evidence level '{path.evidence_level}' and risk score {path.risk_score}. "
                f"Workload vulnerability combined with Kubernetes permissions or network exposure allows potential unauthorized lateral movement. ({reason})"
            )
            return cls(
                id=str(uuid.uuid4()),
                attack_path_id=path.id,
                finding_id=None,
                model_name="template",
                prompt_used="template_fallback",
                explanation_text=text,
                cited_evidence_ids=[],
                validation_status="valid",
                is_fallback=True,
                generated_at=now_utc_iso(),
            )
        elif finding:
            text = (
                f"Standalone critical finding '{finding.finding_type}' detected with score {finding.raw_score}. "
                f"Immediate patching or remediation required. ({reason})"
            )
            return cls(
                id=str(uuid.uuid4()),
                attack_path_id=None,
                finding_id=finding.id,
                model_name="template",
                prompt_used="template_fallback",
                explanation_text=text,
                cited_evidence_ids=[finding.id],
                validation_status="valid",
                is_fallback=True,
                generated_at=now_utc_iso(),
            )
        else:
            return cls(
                id=str(uuid.uuid4()),
                attack_path_id=None,
                finding_id=None,
                model_name="template",
                prompt_used="template_fallback",
                explanation_text=f"Security alert triggered. ({reason})",
                cited_evidence_ids=[],
                validation_status="valid",
                is_fallback=True,
                generated_at=now_utc_iso(),
            )

    def get_cited_ids(self) -> List[str]:
        """Return list of cited evidence IDs."""
        return self.cited_evidence_ids

    def save(self, conn: sqlite3.Connection) -> "LLMExplanation":
        """Persist explanation into database."""
        if not self.id:
            self.id = str(uuid.uuid4())
        if not self.generated_at:
            self.generated_at = now_utc_iso()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT OR REPLACE INTO llm_explanations (id, attack_path_id, finding_id, model_name, prompt_used, explanation_text, cited_evidence_ids, validation_status, is_fallback, generated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                self.id,
                self.attack_path_id,
                self.finding_id,
                self.model_name,
                self.prompt_used,
                self.explanation_text,
                json.dumps(self.cited_evidence_ids),
                self.validation_status,
                1 if self.is_fallback else 0,
                self.generated_at,
            ),
        )
        conn.commit()
        return self

    @classmethod
    def find_by_path_id(cls, path_id: str, conn: sqlite3.Connection) -> Optional["LLMExplanation"]:
        """Find latest explanation for a path."""
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM llm_explanations WHERE attack_path_id = ? ORDER BY generated_at DESC LIMIT 1;",
            (path_id,),
        )
        row = cursor.fetchone()
        if not row:
            return None
        cids = json.loads(row["cited_evidence_ids"]) if isinstance(row["cited_evidence_ids"], str) else row["cited_evidence_ids"]
        return cls(
            id=row["id"],
            attack_path_id=row["attack_path_id"],
            finding_id=row["finding_id"],
            model_name=row["model_name"],
            prompt_used=row["prompt_used"],
            explanation_text=row["explanation_text"],
            cited_evidence_ids=cids,
            validation_status=row["validation_status"],
            is_fallback=bool(row["is_fallback"]),
            generated_at=row["generated_at"],
        )

    def to_dict(self) -> dict:
        """Convert explanation to dictionary."""
        return {
            "id": self.id,
            "attack_path_id": self.attack_path_id,
            "finding_id": self.finding_id,
            "model_name": self.model_name,
            "prompt_used": self.prompt_used,
            "explanation_text": self.explanation_text,
            "cited_evidence_ids": self.cited_evidence_ids,
            "validation_status": self.validation_status,
            "is_fallback": self.is_fallback,
            "generated_at": self.generated_at,
        }
