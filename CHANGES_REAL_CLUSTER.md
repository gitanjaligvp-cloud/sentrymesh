# Real-cluster integration changes

- Added authenticated `GET /cluster/status` for kubeconfig/context/tool readiness and live inventory counts.
- Added `scripts/start_existing_cluster.ps1` to point SentryMesh at an existing local kubeconfig without uploading credentials.
- Attack-path detail now attaches evidence metadata to every persisted edge/step, and the UI renders it inline.
- Fixed RBAC graph resolution so RoleBindings resolve a namespaced Role or ClusterRole according to `roleRef.kind`, namespace, and binding type rather than selecting the first role with the same name.
- Expanded README with live cluster attachment and real-vs-simulated runtime event setup.

Validation: Python compileall passed; focused test run passed (27 passed, 1 deselected). Full suite had one failure in the pre-existing fixture end-to-end test: `sqlite3.IntegrityError: FOREIGN KEY constraint failed` when the test inserts a scan job referencing `admin-user`; this was not caused by the changed code paths and should be fixed in test setup / user seeding.
