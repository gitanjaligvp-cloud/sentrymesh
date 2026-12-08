"""Kubescape scanner integration supporting fixtures and live cluster scanning."""

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Dict, Optional

from sentrymesh.config import get_settings
from sentrymesh.scanners.tools import find_tool


class KubescapeScanner:
    def __init__(self, mode: Optional[str] = None):
        self.settings = get_settings()
        self.mode = mode or self.settings.scan_mode

    def binary_path(self) -> Optional[str]:
        return find_tool("kubescape")

    def is_binary_available(self) -> bool:
        """Check if a Kubescape binary can be found (config, PATH or Downloads)."""
        return self.binary_path() is not None

    def scan_fixtures(self, fixture_path: Optional[str] = None) -> Dict[str, Any]:
        """Read Kubescape scan report from fixtures directory."""
        if fixture_path is None:
            fixture_path = str(Path(self.settings.fixtures_dir) / "kubescape.json")
        p = Path(fixture_path)
        if not p.is_file():
            raise FileNotFoundError(f"Kubescape fixture not found at {p.resolve()}")
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)

    def scan_live(self, timeout_seconds: int = 600) -> Dict[str, Any]:
        """Run Kubescape against the current cluster context (guarded by assert_safe_context)."""
        framework = self.settings.kubescape_framework

        from sentrymesh.scanners.live import assert_safe_context, cluster_env
        assert_safe_context()

        binary = self.binary_path()
        if not binary:
            raise RuntimeError("Kubescape was not found. Set SM_KUBESCAPE_PATH or add it to PATH.")

        # Write the report to a file: kubescape mixes progress text into stdout on some versions.
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "kubescape.json"
            cmd = [binary, "scan", "framework", framework, "--format", "json", "--output", str(out_file)]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                      timeout=timeout_seconds, env=cluster_env())
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"Kubescape timed out after {timeout_seconds}s") from exc
            if proc.returncode not in (0, 1):  # 1 = findings above threshold
                raise RuntimeError(f"Kubescape execution failed: {(proc.stderr or proc.stdout or '').strip()[-400:]}")
            if out_file.is_file():
                text = out_file.read_text(encoding="utf-8", errors="replace")
            else:
                text = proc.stdout
            start = text.find("{")
            if start < 0:
                raise RuntimeError("Kubescape produced no JSON report")
            try:
                return json.loads(text[start:])
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"Kubescape report was not valid JSON: {exc}") from exc

    def run(self) -> Dict[str, Any]:
        """Execute Kubescape in 'fixtures'/'snapshot' or 'live' mode."""
        if self.mode in ("fixtures", "snapshot"):
            return self.scan_fixtures()
        return self.scan_live()
