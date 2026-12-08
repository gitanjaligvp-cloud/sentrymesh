param(
  [string]$KubeconfigPath = "$HOME\.kube\config",
  [string]$OutputPath = ".\cluster-snapshot.zip",
  [switch]$AllowNonKindContext
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
if (-not (Test-Path $KubeconfigPath)) { throw "Kubeconfig not found: $KubeconfigPath" }
$env:KUBECONFIG = (Resolve-Path $KubeconfigPath).Path
$ctx = (kubectl config current-context).Trim()
if (-not $AllowNonKindContext -and -not $ctx.StartsWith('kind-')) {
  throw "Context '$ctx' is not kind-*. If this is your own Minikube/Docker Desktop cluster, rerun with -AllowNonKindContext."
}
Write-Host "Exporting read-only snapshot from context: $ctx"
kubectl get namespaces | Out-Host
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$outDir = Join-Path (Get-Location) "exports\cluster-snapshot-$stamp"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
# Preserve raw Kubernetes objects for auditability and later reprocessing.
$resources = @(
  @{ name='namespaces'; args=@('get','namespaces','-o','json') },
  @{ name='nodes'; args=@('get','nodes','-o','json') },
  @{ name='pods'; args=@('get','pods','-A','-o','json') },
  @{ name='deployments'; args=@('get','deployments','-A','-o','json') },
  @{ name='daemonsets'; args=@('get','daemonsets','-A','-o','json') },
  @{ name='statefulsets'; args=@('get','statefulsets','-A','-o','json') },
  @{ name='replicasets'; args=@('get','replicasets','-A','-o','json') },
  @{ name='services'; args=@('get','services','-A','-o','json') },
  @{ name='serviceaccounts'; args=@('get','serviceaccounts','-A','-o','json') },
  @{ name='roles'; args=@('get','roles','-A','-o','json') },
  @{ name='clusterroles'; args=@('get','clusterroles','-o','json') },
  @{ name='rolebindings'; args=@('get','rolebindings','-A','-o','json') },
  @{ name='clusterrolebindings'; args=@('get','clusterrolebindings','-o','json') },
  @{ name='networkpolicies'; args=@('get','networkpolicies','-A','-o','json') }
)
foreach ($r in $resources) {
  $dest = Join-Path $outDir ($r.name + '.json')
  $kubectlArgs = $r.args
  $data = & kubectl @kubectlArgs
  if ($LASTEXITCODE -ne 0) { throw "kubectl failed exporting $($r.name)" }
  [System.IO.File]::WriteAllLines($dest, [string[]]@($data), (New-Object System.Text.UTF8Encoding($false)))
}
# Create the exact normalized inventory SentryMesh expects from the live collector.
$env:SM_ALLOW_ANY_CONTEXT = if ($AllowNonKindContext) { 'true' } else { 'false' }
@'
import json
from sentrymesh.scanners.live import load_live_inventory
with open(r"__OUTDIR__\inventory.json", "w", encoding="utf-8") as f:
    json.dump(load_live_inventory(), f, indent=2)
'@.Replace('__OUTDIR__', $outDir) | python -
if ($LASTEXITCODE -ne 0) { throw 'Could not create SentryMesh inventory.json' }
# Locate Trivy / Kubescape: PATH first, then an unpacked release folder in Downloads.
function Resolve-Tool([string]$Name) {
  $cmd = Get-Command $Name -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $dl = Join-Path $HOME 'Downloads'
  if (Test-Path $dl) {
    $hit = Get-ChildItem -Path $dl -Recurse -Depth 2 -Filter "$Name.exe" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($hit) { return $hit.FullName }
  }
  return $null
}
$trivyExe = Resolve-Tool 'trivy'
$kubescapeExe = Resolve-Tool 'kubescape'

# Unique images from running Pods. Parsed with Python: Windows PowerShell 5.1 cannot reliably
# ConvertFrom-Json large files (2 MB limit) and has no -AsHashtable.
$imageScript = @'
import json, sys
with open(sys.argv[1], encoding="utf-8-sig") as f:
    pods = json.load(f)
seen = []
for pod in pods.get("items", []):
    for c in pod.get("spec", {}).get("containers", []):
        if c.get("image") and c["image"] not in seen:
            seen.append(c["image"])
print("\n".join(sorted(seen)))
'@
$images = @($imageScript | python - (Join-Path $outDir 'pods.json') | Where-Object { $_ -and $_.Trim() })
if ($LASTEXITCODE -ne 0) { throw 'Could not read images from pods.json' }

$trivyDir = Join-Path $outDir 'trivy-reports'
New-Item -ItemType Directory -Force -Path $trivyDir | Out-Null
if (-not $trivyExe) {
  Write-Warning 'Trivy not found on PATH or in Downloads; skipping image scans. Add it to PATH or pass its folder in PATH first.'
} else {
  Write-Host "Using Trivy: $trivyExe"
  foreach ($image in $images) {
    $safe = ($image -replace '[^a-zA-Z0-9_.-]', '_')
    $report = Join-Path $trivyDir "trivy-$safe.json"
    Write-Host "Trivy scanning image: $image"
    & $trivyExe image --quiet --format json --output $report $image
    if ($LASTEXITCODE -ne 0) { Write-Warning "Trivy did not complete successfully for $image; check registry access."; if (Test-Path $report) { Remove-Item $report -Force } }
  }
}
# Merge the per-image reports into one JSON array (always an array, even for 0 or 1 images).
$mergeScript = @'
import glob, json, os, sys
reports = []
for path in sorted(glob.glob(os.path.join(sys.argv[1], "trivy-*.json"))):
    with open(path, encoding="utf-8-sig") as f:
        reports.append(json.load(f))
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(reports, f)
print(f"Merged {len(reports)} Trivy report(s)")
'@
$mergeScript | python - $trivyDir (Join-Path $outDir 'trivy.json')
if ($LASTEXITCODE -ne 0) { throw 'Could not merge Trivy reports' }

if (-not $kubescapeExe) {
  Write-Warning 'Kubescape not found on PATH or in Downloads; skipping configuration scan.'
} else {
  Write-Host "Running Kubescape cluster scan ($kubescapeExe)..."
  & $kubescapeExe scan framework nsa --format json --output (Join-Path $outDir 'kubescape.json')
  if ($LASTEXITCODE -gt 1) { Write-Warning 'Kubescape returned an error; inspect its output and rerun if needed.' }
}
@"
cluster_context: $ctx
exported_at: $(Get-Date -Format o)
source: live Kubernetes API snapshot
contains_credentials: false
notes:
  - This bundle intentionally excludes kubeconfig, tokens, Secrets, and certificate private keys.
  - Trivy image findings and Kubescape configuration findings are snapshots from export time.
  - Runtime history is not included unless separately collected from Falco or Kubernetes audit logs.
"@ | Set-Content -Encoding utf8 (Join-Path $outDir 'SNAPSHOT_README.txt')
$zip = [System.IO.Path]::GetFullPath($OutputPath)
New-Item -ItemType Directory -Force -Path (Split-Path $zip) | Out-Null
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $outDir '*') -DestinationPath $zip -CompressionLevel Optimal
Write-Host "Snapshot bundle created: $zip" -ForegroundColor Green
Write-Host 'To scan this bundle offline, extract it and set SM_SCAN_MODE=snapshot and SM_FIXTURES_DIR to the extracted folder.'
