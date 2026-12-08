# SentryMesh

Kubernetes security finding correlation. Trivy (images) and Kubescape (configuration) findings are joined with cluster inventory into a graph; correlation rules turn that graph into **attack paths** mapped to MITRE ATT&CK; runtime events (Falco, audit log) **confirm** them; an LLM (Ollama by default, template fallback) **explains** each path using only the evidence it is given. Everything is free and local.

## Quick start (no cluster needed)

PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
.\run_demo.ps1                       # scan + runtime replay: potential -> corroborated -> confirmed
$env:SM_ADMIN_PASSWORD = "choose-one"
$env:SM_DB_PATH = "data/demo.db"
python -m sentrymesh.cli serve       # http://127.0.0.1:8000  (login: admin@sentrymesh.local)
```

bash: `./run_demo.sh`, then `SM_ADMIN_PASSWORD=... SM_DB_PATH=data/demo.db python -m sentrymesh.cli serve`.

If `SM_ADMIN_PASSWORD` is unset the first start generates a password and prints it once to stderr.

## Live scan + interactive Ollama

The web UI now has a **Live Kubernetes** scan mode and an **Ollama Chat** tab. The live scan reads the current safe kind context, collects Kubernetes inventory, scans every image used by running Pods with Trivy, scans Kubernetes configuration with Kubescape, normalizes both into SentryMesh findings, builds the graph, and evaluates attack-path rules.

1. Start Docker Desktop.
2. Install `kubectl`, `kind`, Trivy, and Kubescape.
3. From the project directory run `scripts\setup_cluster.ps1` (PowerShell).
4. Start Ollama and pull the configured model: `ollama pull llama3.2:3b`.
5. Start SentryMesh with `python -m sentrymesh.cli serve`.
6. Sign in, choose **Live Kubernetes**, and click **Run scan**.
7. Open **Ollama Chat** and ask questions about the latest scan or select a specific attack path.

The chat endpoint is `POST /llm/chat`; it grounds answers in the latest scan, attack paths, and findings rather than giving the model unrestricted cluster access.

To feed a different container image into the live scan without editing manifests:

```powershell
.\scripts\feed_image.ps1 -ImageRef nginx:1.14.0
```

That changes the demo `web-portal` Deployment, waits for the rollout, and prints the image now running in Kubernetes. The next **Live Kubernetes** scan will discover that image from the Pod and pass it to Trivy automatically.

The **View LLM context** button in the Ollama Chat tab shows the exact normalized scan context supplied to the conversational model.

## Live cluster (kind)

```powershell
.\scripts\setup_cluster.ps1            # add -Audit for API-server audit logging to .\runtime\audit.log
$env:SM_SCAN_MODE = "live"             # KUBECONFIG is set by the script in that shell
python -m sentrymesh.cli serve         # then "Run scan" in the UI
python scripts\simulate_runtime.py     # real pod UID -> exec, token_read, secret_read events
.\scripts\teardown_cluster.ps1         # deletes only the sentrymesh kind cluster
```

Safety: only `kind-*` contexts are scanned (override: `SM_ALLOW_ANY_CONTEXT=true`); only `./sentrymesh.kubeconfig` is used; the live scanner only does get/list; the server binds to 127.0.0.1.


## Connect an existing local Kubernetes cluster (Windows / PowerShell)

You do **not** upload a cluster or kubeconfig into the dashboard. SentryMesh runs on your machine and uses your local `kubectl` credentials. Keep kubeconfig files private; they can contain credentials.

1. Ensure `kubectl config get-contexts` lists the cluster you want and `kubectl get namespaces` works.
2. Install Trivy and Kubescape and ensure both commands are on `PATH`. Trivy scans images referenced by live Pods; Kubescape scans cluster configuration.
3. From the extracted project folder, run:

   ```powershell
   .\scripts\start_existing_cluster.ps1
   ```

   If your kubeconfig is elsewhere, pass its path: ` .\scripts\start_existing_cluster.ps1 -KubeconfigPath 'C:\path\to\config' `.
4. By default, SentryMesh only permits `kind-*` contexts. For a different local context (for example Minikube or Docker Desktop Kubernetes), explicitly opt in for that PowerShell session:

   ```powershell
   .\scripts\start_existing_cluster.ps1 -AllowNonKindContext
   ```

   Only do this for a cluster you own or are authorized to assess. The scanner performs Kubernetes `get/list` inventory reads; scanner image pulls may contact registries.
5. Sign in to the UI, choose **Live Kubernetes**, and run a scan. `GET /cluster/status` (also visible in `/docs`) reports context, tool availability, and collected inventory counts.

For a real runtime signal, configure Falco to write JSON-lines to the path in `SM_RUNTIME_FALCO_FILE` (default `runtime/falco.log`) and/or enable Kubernetes API-server audit logging to `SM_RUNTIME_AUDIT_FILE` (default `runtime/audit.log`). SentryMesh tails these files. `python scripts/simulate_runtime.py` is a **demo replay**, not evidence of activity on your cluster. Runtime evidence is only as real as the configured source.

Attack-path detail now returns an `evidence` array on each step/edge. It includes the collected object relationship and, when the edge touches a finding node, the persisted scanner finding details. These support traceability but do not by themselves prove exploitability.

## Architecture

```
scanners (trivy, kubescape, live inventory) -> normalizer -> findings + assets
   -> graph builder (SQLite + NetworkX) -> rules R1-R5 -> attack paths (potential)
runtime collector / POST /runtime/events -> resolver -> correlation -> upgrade evidence, R6/R7
   -> alerts (template first, webhook, then LLM) -> explanations (validated or template fallback)
```

Package layout: `config`, `db`, `models/` (15 entities), `scanners/`, `graph/`, `rules/`, `runtime/`, `correlation`, `llm/`, `alerting`, `orchestrator`, `auth`, `cli`, `api/`, `static/`.

## Correlation rules

| Rule | Type | Pattern | ATT&CK | Trigger -> later steps |
|---|---|---|---|---|
| R1 | static | Internet-exposed workload (LoadBalancer, NodePort, hostNetwork) with critical/high CVE | T1190 | exec -> token_read |
| R2 | static | Vulnerable workload that is privileged / allows privilege escalation | T1611 | exec -> pod_create |
| R3 | static | Vulnerable workload whose service account is bound to cluster-admin or wildcard role | T1078 | exec -> token_read, secret_read |
| R4 | static | Vulnerable workload with hostPath or runtime-socket mount | T1611 | exec -> token_read |
| R5 | static | Workload whose service account can read secrets or create pods | T1552 | exec -> secret_read, pod_create |
| R6 | runtime | exec then service-account token read within the window | T1609, T1552 | exec, token_read |
| R7 | runtime | token read then secret read or pod create | T1552, T1610 | token_read, then secret_read or pod_create |

Each static match keeps only the single worst vulnerability, so paths do not multiply. Technique IDs come from a fixed table in `rules/techniques.py`; the LLM never chooses them. The path fingerprint is SHA-256 of the rule code, sorted asset IDs and ordered edge keys.

## Evidence levels

New static paths are `potential`. A trigger event (exec) on the same workload gives `corroborated`; a later-step event that follows a trigger within `SM_EVIDENCE_WINDOW_SECONDS` (default 3600) gives `confirmed`. Levels only go up. Event timestamps (not arrival time) and pod UIDs (not pod names) are used; pods resolve to their controller workload, and audit events that carry only a service account resolve through the workload that uses it. Replaying the same events changes nothing (event IDs are deterministic).

## Scoring

```
score = min(10, 0.40*max_CVSS + 0.25*exposure + 0.20*privilege + 0.15*chain_bonus) * evidence_multiplier
chain_bonus = min(10, (hops - 1) * 10/3)          multiplier: potential 1.0, corroborated 1.25, confirmed 1.5
```

Exposure and privilege are 0-10 from fixed tables in `rules/rules.py`. All components are stored in `score_breakdown`.

## Lifecycle and alerts

Same fingerprint and unchanged: only `updated_at` moves, no alert. New or changed: path, edges and techniques are saved. An open path missing from the latest full scan becomes `resolved`; if it matches again it reopens; `suppressed` stays suppressed. At or above `SM_ALERT_THRESHOLD` (default 5.0) the alert row is written first (template text), then the optional webhook, then the LLM. LLM or webhook failures never block an alert. Evidence upgrades raise an `ESCALATED:` alert and a fresh explanation. Critical findings that match no rule raise one standalone alert.

## LLM

`SM_LLM_PROVIDER` = `ollama` (default), `template`, or `openai_compat`. Ollama is called with `stream=false`, `format=json`, temperature 0. Output must be JSON with `explanation` and `cited_evidence_ids`; every cited ID and every ATT&CK ID in the text must come from the prompt. One retry, then the deterministic template is stored with `is_fallback=true`. If Ollama or the model is missing, the exact `ollama pull <model>` command is reported by `/llm/status`. Remote providers get anonymised workload/namespace/image names (`SM_LLM_ANONYMISE`: auto, true, false).

## Environment variables

`SM_SCAN_MODE` (fixtures|live), `SM_ADMIN_EMAIL`, `SM_ADMIN_PASSWORD`, `SM_SESSION_TTL_MINUTES` (480), `SM_ALERT_THRESHOLD` (5.0), `SM_GRAPH_MIN_SEVERITY` (high), `SM_EVIDENCE_WINDOW_SECONDS` (3600), `SM_WEBHOOK_URL`, `SM_LLM_PROVIDER`, `SM_OLLAMA_URL`, `SM_OLLAMA_MODEL`, `SM_LLM_ANONYMISE`, `SM_KUBESCAPE_FRAMEWORK` (nsa), `SM_ALLOW_ANY_CONTEXT`, `SM_DB_PATH`, `SM_FIXTURES_DIR`, `SM_RUNTIME_FALCO_FILE`, `SM_RUNTIME_AUDIT_FILE`, `SM_COLLECTOR` (true), `SM_HOST`, `SM_PORT`, `KUBECONFIG`.

## API

Open: `GET /health`, `GET /health/tools`, `POST /auth/login`. Authenticated (Bearer): `POST /auth/logout`, `GET /auth/me`, `POST /scans` (admin, 202), `GET /scans`, `GET /scans/{id}`, `GET /paths` (status, evidence_level, min_score), `GET /paths/{id}`, `POST /paths/{id}/suppress` (admin), `GET /findings`, `GET /assets`, `GET /graph`, `GET /alerts`, `POST /alerts/{id}/ack`, `POST /runtime/events`, `GET /rules`, `GET /techniques`, `GET /llm/status`. Swagger at `/docs`.

## Tests

```powershell
$env:SM_ADMIN_PASSWORD = "test-admin-password-1"   # tests/conftest.py also sets this
python -m pytest -q
```

## Known limitations

- Pods are stored as workload-typed assets (the ER diagram has no `pod` asset type); runtime evidence is mapped to the controller workload by name, so a rolling update with two live pods of one workload share one path.
- Kubescape/Trivy live output formats vary by version; the parsers target the `frameworkReport` and standard Trivy JSON shapes used in `fixtures/`.
- Docker, kind, Ollama, audit logging and the container image were written to the spec but must be validated on your machine (see `STATUS.md`).

## Export a cluster snapshot and scan it offline

If you want to capture a point-in-time copy and feed it to SentryMesh later, use the Windows PowerShell exporter. It exports workload/RBAC inventory and raw Kubernetes objects, scans images with Trivy, runs Kubescape, and creates a ZIP. It deliberately does **not** export kubeconfig, Secrets, tokens, or private keys.

```powershell
# From the SentryMesh project directory; requires kubectl, Trivy, Kubescape and Python dependencies
.\scripts\export_cluster_snapshot.ps1 -OutputPath .\cluster-snapshot.zip
# For a cluster you own that is not kind (e.g. Minikube / Docker Desktop):
.\scripts\export_cluster_snapshot.ps1 -AllowNonKindContext -OutputPath .\cluster-snapshot.zip
```

To scan the exported snapshot without connecting SentryMesh to the live cluster, extract the ZIP and point the snapshot mode at that folder:

```powershell
Expand-Archive .\cluster-snapshot.zip -DestinationPath .\cluster-snapshot -Force
$env:SM_SCAN_MODE = 'snapshot'
$env:SM_FIXTURES_DIR = (Resolve-Path .\cluster-snapshot).Path
$env:SM_DB_PATH = '.\data\snapshot.db'
python -m sentrymesh.cli serve
```

In the UI, select **Imported cluster snapshot** and click **Run scan**. Snapshot mode uses the exported inventory and saved Trivy/Kubescape reports; it does not reconnect to the cluster. Each snapshot is point-in-time evidence. It does not contain runtime history unless Falco/audit logs are separately collected and replayed. Review the bundle before sharing it because object metadata can reveal internal names, labels, and image references.


## White-theme intelligence frontend

The dashboard served at `/` is the new SentryMesh white-theme intelligence UI (`sentrymesh/static/index.html`). It keeps the dashboard login screen out of the way and starts in clearly-labelled demo mode. To use real backend data, start SentryMesh, click the bottom-right API status pill, and sign in with the configured admin email/password. Set `SM_ADMIN_PASSWORD` before first startup to choose a password; otherwise the backend generates one and prints it once in the server console. Do not expose this development instance to an untrusted network.

The same page is copied to `frontend-preview.html` for quick design review.
