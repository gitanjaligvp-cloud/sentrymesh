# Environment Inspection Results (Step 0)

| Tool | Version / Status | Notes |
| --- | --- | --- |
| **Python** | `Python 3.14.2` | Supported (Python 3.11+) |
| **Docker** | `Docker version 27.5.1, build 9f9e405` (Engine 27.5.1, Docker Desktop 4.38.0) | Daemon running |
| **Docker Containers (`docker ps`)** | None active | No active project or foreign containers |
| **Kubescape** | Not found in PATH | Will install locally / fallback to container or fixtures |
| **Trivy** | Not found in PATH | Docker fallback available (`docker run aquasec/trivy`) |
| **Kind** | Not found in PATH | Required for live cluster milestone M6 |
| **Ollama** | Not found in PATH | LLM template fallback active; optional Docker service |
| **Kubectl** | `Client Version: v1.31.4` | Client installed |
