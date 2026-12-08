"""Rules and MITRE ATT&CK techniques query router."""

from fastapi import APIRouter, Depends

from sentrymesh.auth import get_current_user
from sentrymesh.db import get_db
from sentrymesh.models.correlation_rule import CorrelationRule
from sentrymesh.models.mitre_technique import MitreTechnique

router = APIRouter(tags=["rules-techniques"])


@router.get("/rules")
def list_rules(current_user: dict = Depends(get_current_user)):
    """List all correlation rules R1 to R7."""
    with get_db() as conn:
        rules = CorrelationRule.list_all(conn)
        return [r.to_dict() for r in rules]


@router.get("/techniques")
def list_techniques(current_user: dict = Depends(get_current_user)):
    """List seeded MITRE ATT&CK techniques."""
    with get_db() as conn:
        techniques = MitreTechnique.list_all(conn)
        return [t.to_dict() for t in techniques]
