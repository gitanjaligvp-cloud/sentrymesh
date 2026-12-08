# SentryMesh Project Status

| Milestone | Description | Status | How it was checked |
|---|---|---|---|
| Step 0 | Environment inspection | PASS (earlier session) | `ENVIRONMENT.md` |
| M1 | Database, models, auth, config | PASS | 14 unit tests |
| M2 | Fixtures, normalizer, graph, rules R1-R7, scoring | PASS | 14 unit tests |
| M3 | Orchestrator, alerts, LLM layer, API | PASS for orchestrator/alerts/LLM; API code written, **HTTP layer not executed here** | scan stability tests; `tests/test_m3_orchestrator_llm_api.py` needs fastapi + httpx |
| M4 | Runtime collector and evidence upgrades | PASS | 17 tests incl. replay, window, ordering, idempotency |
| M5 | HTML frontend | WRITTEN, **not run in a browser** | `node --check` on `app.js` only |
| M6 | Docker and live cluster | WRITTEN, **not run** | needs Docker, kind, Kubescape, Trivy on your machine |
| M7 | Real Ollama | WRITTEN (provider existed), **not run** | needs Ollama |
| M8 | Live runtime events | WRITTEN (`simulate_runtime.py`, audit config), **not run** | needs the kind cluster |

## What was verified (in a sandbox with no network, so no fastapi/pytest/Docker)

- 49 tests passed using a small local pytest stand-in and a fastapi import stub: M1, M2, M3b (scan stability), M4.
- Fixture demo (`run_demo.sh`): 5 static paths, then runtime replay moves web-portal paths potential -> corroborated -> confirmed with `ESCALATED:` alerts; a second scan and a second replay add no rows or alerts.

## What you must run yourself (not verified here)

```powershell
pip install -r requirements.txt
python -m pytest -q                 # includes the API tests (401/403, end-to-end /scans -> /paths)
.\run_demo.ps1
python -m sentrymesh.cli serve      # open http://127.0.0.1:8000 and exercise login, Run scan, path detail, alerts, graph
```

Then, if you want the live parts: `.\scripts\setup_cluster.ps1`, set `SM_SCAN_MODE=live`, run a scan, `python scripts\simulate_runtime.py`, and `ollama pull llama3.2:3b` for real LLM output. Treat the Dockerfile, compose file, kind audit config and live parsers as untested until you have done this; expect small fixes (Kubescape/Trivy JSON shapes vary by version).

## Bugs fixed in this pass

- Finding IDs were random per scan, so the graph grew and standalone alerts repeated; IDs are now deterministic and `Finding.save` is a true upsert (`INSERT OR REPLACE` was cascade-deleting graph nodes and alerts).
- "Matched by a path" check for standalone findings used unsaved path objects on re-scan.
- Runtime events landed on pod assets instead of controller workloads, so static paths were never upgraded; confirmation also ignored event order and window. Rewritten in `correlation.py`.
- Login used `EmailStr` (needs an extra package and rejects `.local`); replaced with `str`.
- Default admin password was hard-coded; now from `SM_ADMIN_PASSWORD` or generated and printed once.
- Fixture paths depended on the working directory; static files too.

## Known limitations

See README. Also: `.venv` in the original zip is a Windows environment and is not included here; recreate it with the commands above.

## Read first

`README.md`, `sentrymesh/correlation.py`, `sentrymesh/rules/rules.py`, `sentrymesh/orchestrator.py`, `sentrymesh/runtime/resolver.py`.
