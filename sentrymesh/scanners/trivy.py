"""Trivy scanner integration supporting fixtures and live cluster scanning."""

import json
from pathlib import Path
import shutil
import subprocess
from typing import Any, Dict, List, Optional

from sentrymesh.config import get_settings
from sentrymesh.scanners.tools import find_tool

# The first run downloads the vulnerability database, which can take several minutes.
IMAGE_TIMEOUT_SECONDS = 900


class TrivyScanner:
    def __init__(self, mode: Optional[str] = None):
        self.settings = get_settings()
        self.mode = mode or self.settings.scan_mode

    def binary_path(self) -> Optional[str]:
        return find_tool("trivy")

    def is_binary_available(self) -> bool:
        """Check if a Trivy binary can be found (config, PATH or Downloads)."""
        return self.binary_path() is not None

    def is_docker_available(self) -> bool:
        """Check if 'docker' CLI is available on PATH."""
        return shutil.which("docker") is not None

    def scan_fixtures(self, fixture_path: Optional[str] = None) -> List[Dict[str, Any]]:
        """Read Trivy scan report from fixtures directory."""
        if fixture_path is None:
            fixture_path = str(Path(self.settings.fixtures_dir) / "trivy.json")
        p = Path(fixture_path)
        if not p.is_file():
            raise FileNotFoundError(f"Trivy fixture not found at {p.resolve()}")
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)

    def scan_image_live(self, image_ref: str, timeout_seconds: int = IMAGE_TIMEOUT_SECONDS) -> Dict[str, Any]:
        """Scan a single container image using the local Trivy binary or docker run aquasec/trivy."""
        binary = self.binary_path()
        if binary:
            cmd = [binary, "image", "--quiet", "--format", "json", image_ref]
        elif self.is_docker_available():
            cmd = ["docker", "run", "--rm", "aquasec/trivy", "image", "--quiet", "--format", "json", image_ref]
        else:
            raise RuntimeError("Trivy was not found. Set SM_TRIVY_PATH, add it to PATH, or install Docker for the fallback.")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout_seconds)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Trivy timed out after {timeout_seconds}s scanning {image_ref}") from exc
        if proc.returncode != 0:
            raise RuntimeError(f"Trivy failed for {image_ref}: {(proc.stderr or '').strip()[-400:]}")
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Trivy returned non-JSON output for {image_ref}") from exc

    def run(self, image_refs: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Execute Trivy in 'fixtures'/'snapshot' or 'live' mode.

        Live mode keeps going when one image fails (private registry, no network for that image)
        and only raises if no image could be scanned at all.
        """
        if self.mode in ("fixtures", "snapshot"):
            return self.scan_fixtures()

        results: List[Dict[str, Any]] = []
        errors: List[str] = []
        for ref in image_refs or []:
            try:
                results.append(self.scan_image_live(ref))
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
        if image_refs and not results:
            raise RuntimeError("; ".join(errors[:3]) or "Trivy could not scan any image")
        return results
