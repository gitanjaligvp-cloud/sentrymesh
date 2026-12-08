param(
  [string]$KubeconfigPath = "$HOME\.kube\config",
  [switch]$AllowNonKindContext,
  # Local development only: skip the login screen. Forces the server to bind to 127.0.0.1.
  [switch]$NoLogin
)
$ErrorActionPreference = "Stop"

# Use the normal user kubeconfig unless an explicit path is provided.
Set-Location (Join-Path $PSScriptRoot "..")
if (-not (Test-Path $KubeconfigPath)) { throw "Kubeconfig not found: $KubeconfigPath" }
$env:KUBECONFIG = (Resolve-Path $KubeconfigPath).Path
$env:SM_SCAN_MODE = "live"
if ($AllowNonKindContext) { $env:SM_ALLOW_ANY_CONTEXT = "true" }
if ($NoLogin) {
  $env:SM_HOST = "127.0.0.1"
  $env:SM_AUTH_DISABLED = "true"
  Write-Host "Login disabled for local development (bound to 127.0.0.1 only)." -ForegroundColor Yellow
}

Write-Host "Kubeconfig: $env:KUBECONFIG"
Write-Host "Selected context:"
kubectl config current-context
Write-Host "Checking read access..."
kubectl get namespaces
Write-Host "Starting SentryMesh. The scanner uses read-only Kubernetes get/list calls."
python -m sentrymesh.cli serve
