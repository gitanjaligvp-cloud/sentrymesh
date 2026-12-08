# Delete only the kind cluster this project created.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
kind delete cluster --name sentrymesh --kubeconfig .\sentrymesh.kubeconfig
