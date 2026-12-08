# Fix pass (October 10, 2026)

The previous summary described fixes that were not actually present in the ZIP. This pass implements them and fixes the bugs found while reviewing.

## Backend
- `SM_AUTH_DISABLED=true` login bypass (new). Honoured only when `SM_HOST` is loopback AND the request comes from loopback. Uses the real admin user so `scan_jobs.triggered_by` satisfies its foreign key. New unauthenticated `GET /auth/config` tells the dashboard whether it can connect without login.
- Scans: unexpected exceptions no longer leave a job stuck in `running`; failures store a readable reason (`scan_jobs.error_message`, auto-migrated on startup). "Both scanners failed" now includes each scanner's error. A scan with no explicit mode now follows `SM_SCAN_MODE` (before, it silently ran fixtures).
- Trivy: found via `SM_TRIVY_PATH`, PATH, or an unpacked folder in `~/Downloads`; one failing image no longer aborts the scan; timeout raised to 15 minutes (first run downloads the vulnerability DB).
- Kubescape: report is written to a file (progress text on stdout broke JSON parsing); found the same way via `SM_KUBESCAPE_PATH`.
- `cluster_env()` no longer strips the environment (kubectl/kubescape need APPDATA etc. on Windows). All subprocess output decoded as UTF-8.
- `/health/tools` and `/cluster/status` use the same tool discovery.

## Dashboard (`sentrymesh/static/index.html`)
- `API.refresh()` destructured 7 names from 6 requests, so paths/findings/etc. were shifted and the connected view broke.
- Connects automatically on startup (no token needed in local no-login mode); waits for the UI to finish booting before rendering API data.
- Real attack paths no longer inherit the hard-coded demo text; steps, techniques, explanation and score come from the API. Duplicate rule codes get unique ids (R5, R5-2).
- Empty scan results now show empty states instead of leftover demo data.
- Handlers were re-attached on every render (clicks toggled twice after refresh); fixed.
- API text is HTML-escaped before it is inserted into the page.
- Enter key in the scan box and both scan buttons use the API once connected; scan failures show the backend's reason.
- Still demo-only: the 3D topology and the scan-target text (the backend scans the whole cluster; it does not filter by namespace).

## Scripts
- `export_cluster_snapshot.ps1`: removed `-AsHashtable` (PowerShell 7 only), no more `ConvertFrom-Json` on large files, `trivy.json` is always an array, BOM-free output, tools discovered automatically.
- `start_existing_cluster.ps1`: `param()` must be the first statement; added `-NoLogin`.

## Tests
- Added `tests/test_m5_local_auth_bypass.py`; the e2e API test no longer races the background scan thread.
