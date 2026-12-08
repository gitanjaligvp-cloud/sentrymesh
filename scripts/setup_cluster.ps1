# Create the kind cluster "sentrymesh" with its own kubeconfig and apply the demo manifests.
# Usage: .\scripts\setup_cluster.ps1 [-Audit]
param([switch]$Audit)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$ProjectDir = (Get-Location).Path
$env:KUBECONFIG = Join-Path $ProjectDir "sentrymesh.kubeconfig"
New-Item -ItemType Directory -Force -Path runtime | Out-Null

$Config = "kind/cluster.yaml"
if ($Audit) {
    $Config = Join-Path ([System.IO.Path]::GetTempPath()) "sentrymesh-kind-audit.yaml"
    $fwd = $ProjectDir -replace '\\', '/'
    (Get-Content kind/cluster-audit.yaml -Raw) -replace '__PROJECT_DIR__', $fwd | Set-Content -Path $Config -Encoding utf8
    New-Item -ItemType File -Force -Path runtime/audit.log | Out-Null
}

$existing = kind get clusters
if ($existing -contains "sentrymesh") {
    Write-Host "kind cluster 'sentrymesh' already exists; reusing it."
    kind export kubeconfig --name sentrymesh --kubeconfig $env:KUBECONFIG
} else {
    kind create cluster --name sentrymesh --kubeconfig $env:KUBECONFIG --config $Config
}

kubectl config use-context kind-sentrymesh | Out-Null
$ctx = kubectl config current-context
if ($ctx -ne "kind-sentrymesh") { throw "Wrong context: $ctx. Stopping." }

kubectl apply -f kind/demo/namespace.yaml
kubectl apply -f kind/demo/
kubectl -n sentrymesh-demo rollout status deployment --timeout=180s
kubectl -n sentrymesh-demo get pods
Write-Host "Done. In this shell KUBECONFIG is set to $env:KUBECONFIG"
