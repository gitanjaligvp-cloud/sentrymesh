# Fixture demo: scan, then replay runtime events, showing potential -> corroborated -> confirmed. No cluster needed.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$py = "python"
if (Test-Path ".\.venv\Scripts\python.exe") { $py = ".\.venv\Scripts\python.exe" }
$env:SM_SCAN_MODE = "fixtures"
if (-not $env:SM_LLM_PROVIDER) { $env:SM_LLM_PROVIDER = "template" }
$env:SM_DB_PATH = "data/demo.db"
if (-not $env:SM_ADMIN_PASSWORD) { $env:SM_ADMIN_PASSWORD = "demo-" + [guid]::NewGuid().ToString("N").Substring(0, 12) }
New-Item -ItemType Directory -Force -Path data | Out-Null
Remove-Item -ErrorAction SilentlyContinue data/demo.db, data/demo.db-wal, data/demo.db-shm

Write-Host "== init + scan =="
& $py -m sentrymesh.cli init-db
& $py -m sentrymesh.cli scan
Write-Host "`n== replay runtime events =="
& $py -m sentrymesh.cli replay-runtime
Write-Host "`n== paths after runtime evidence =="
$code = @'
from sentrymesh.db import get_db
with get_db() as c:
    for r in c.execute("""SELECT cr.rule_code, a.name, ap.evidence_level, ap.risk_score FROM attack_paths ap
        JOIN correlation_rules cr ON cr.id = ap.rule_id JOIN assets a ON a.id = ap.primary_asset_id ORDER BY ap.risk_score DESC"""):
        print(f"  {r['rule_code']:<3} {r['name']:<28} {r['evidence_level']:<13} {r['risk_score']}")
'@
& $py -c $code
Write-Host "`nStart the UI with:  `$env:SM_DB_PATH='data/demo.db'; & $py -m sentrymesh.cli serve   (admin password: $env:SM_ADMIN_PASSWORD)"
