#!/usr/bin/env bash
# Fixture demo: scan, then replay runtime events, showing potential -> corroborated -> confirmed. No cluster needed.
set -euo pipefail
cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
[ -x .venv/bin/python ] && PY=.venv/bin/python
export SM_SCAN_MODE=fixtures SM_LLM_PROVIDER="${SM_LLM_PROVIDER:-template}" SM_DB_PATH=data/demo.db
export SM_ADMIN_PASSWORD="${SM_ADMIN_PASSWORD:-demo-$(date +%s)}"
mkdir -p data; rm -f data/demo.db data/demo.db-wal data/demo.db-shm
echo "== init + scan =="; $PY -m sentrymesh.cli init-db; $PY -m sentrymesh.cli scan
echo; echo "== replay runtime events =="; $PY -m sentrymesh.cli replay-runtime
echo; echo "== paths after runtime evidence =="
$PY - <<'PYEOF'
from sentrymesh.db import get_db
with get_db() as c:
    for r in c.execute("""SELECT cr.rule_code, a.name, ap.evidence_level, ap.risk_score FROM attack_paths ap
        JOIN correlation_rules cr ON cr.id = ap.rule_id JOIN assets a ON a.id = ap.primary_asset_id ORDER BY ap.risk_score DESC"""):
        print(f"  {r['rule_code']:<3} {r['name']:<28} {r['evidence_level']:<13} {r['risk_score']}")
PYEOF
echo; echo "Start the UI with:  SM_DB_PATH=data/demo.db SM_ADMIN_PASSWORD=<pw> $PY -m sentrymesh.cli serve"
