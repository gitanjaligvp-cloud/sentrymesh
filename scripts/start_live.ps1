# Start the SentryMesh API/UI against the project's local kind cluster.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$env:SM_SCAN_MODE = "live"
$env:KUBECONFIG = Join-Path (Get-Location).Path "sentrymesh.kubeconfig"
if (-not $env:SM_ADMIN_PASSWORD) {
    Write-Host "SM_ADMIN_PASSWORD is not set; SentryMesh will generate and print a password once."
}
Write-Host "Live mode enabled. KUBECONFIG=$env:KUBECONFIG"
python -m sentrymesh.cli serve
