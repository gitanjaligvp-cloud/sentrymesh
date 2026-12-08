# SentryMesh Architectural & Implementation Decisions

## Step 0 / Initial Decisions
- **Environment**: Python 3.14.2 detected on Windows. Docker 27.5.1 detected and running.
- **Virtual Environment**: Using `.venv` inside `sentrymesh-project` to isolate all dependencies.
- **Missing Tools Strategy**:
  - Trivy: Use Docker fallback `docker run --rm -v ... aquasec/trivy` when binary is missing in host PATH.
  - Kubescape: Use container or python wrappers / fixtures for tests and mock environments.
  - LLM: When Ollama is not available locally on port 11434, fallback cleanly to `template` provider with `is_fallback=True` per requirements, with optional docker-compose profile for local Ollama.
- **Database**: SQLite with WAL mode, foreign keys enabled (`PRAGMA foreign_keys = ON;`), busy timeout (5000ms), UUID primary keys formatted as standard 36-char strings.

## Milestone 2 Decisions
- **CVE Deduplication**: Deduplication groups by `(asset_id, cve_id, package)` and keeps the finding with `max(raw_score)`.
- **Graph Eligibility**: Findings with severity `< SM_GRAPH_MIN_SEVERITY` (default: high) are stored in the database for auditing but excluded from graph nodes to avoid noise and path explosion.
- **Single Worst Vulnerability per Path**: To prevent path multiplication when a workload has multiple critical/high vulnerabilities, correlation rules R1-R5 identify the single highest-scoring vulnerability for each workload pattern match.
- **ATT&CK Techniques**: Techniques are retrieved strictly from the fixed table mapping `R1->T1190`, `R2->T1611`, `R3->T1078`, `R4->T1611`, `R5->T1552`, `R6->[T1609, T1552]`, `R7->[T1552, T1610]`.
- **Fingerprinting**: Path fingerprint is computed via deterministic SHA-256 of `rule_code`, sorted `asset_ids`, and ordered `edge_keys`, guaranteeing stable idempotent deduplication.

## Completion pass
- **Stable finding IDs**: `uuid5` over source, asset, type and identity fields (CVE+package, or control+resource+details). Needed so repeated scans reuse graph nodes and do not re-alert.
- **Runtime resolution order**: pod UID, then pod name, then service account via the `uses_service_account` edge; pods map to the controller workload by stripping the ReplicaSet hash and pod suffix.
- **Evidence rule**: trigger (exec) -> corroborated; a later step at or after a trigger and within the window of it -> confirmed. Only events within the window of the newest event are considered; levels never go down.
- **Event idempotency**: runtime finding ID is derived from asset, type, canonical timestamp and pod UID, so replays are no-ops.
- **Admin password**: no default in code; generated and printed once if `SM_ADMIN_PASSWORD` is unset.
- **Demo images**: `nginx:1.14.0`, `alpine:3.12.0`, `python:3.7.0-alpine` (old pinned tags with known CVEs); `registry.k8s.io/pause:3.9` as the clean control. The privileged demo mounts `/run/containerd` from the kind node, not from the host.
- **Test tooling**: the sandbox had no network, so a throwaway pytest stand-in was used locally; it is not part of the project.
