# Replace the demo web-portal container image in the local SentryMesh kind cluster.
# Usage: .\scripts\feed_image.ps1 -ImageRef nginx:1.14.0
param(
    [Parameter(Mandatory=$true)]
    [string]$ImageRef
)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$env:KUBECONFIG = Join-Path (Get-Location).Path "sentrymesh.kubeconfig"

$ctx = kubectl config current-context
if (-not $ctx.StartsWith("kind-")) { throw "Refusing to modify non-kind context '$ctx'." }

Write-Host "Feeding image into SentryMesh demo workload: $ImageRef"
kubectl -n sentrymesh-demo set image deployment/web-portal web-portal=$ImageRef
kubectl -n sentrymesh-demo rollout status deployment/web-portal --timeout=180s
Write-Host "Current image:"
kubectl -n sentrymesh-demo get deployment web-portal -o jsonpath='{.spec.template.spec.containers[0].image}'
Write-Host ""
