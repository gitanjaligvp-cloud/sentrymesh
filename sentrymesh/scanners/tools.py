"""Locate external scanner binaries (Trivy, Kubescape) without requiring PATH changes.

Order: SM_TRIVY_PATH / SM_KUBESCAPE_PATH -> PATH -> unpacked release folders in ~/Downloads
(e.g. trivy_0.75.0_windows-64bit) so a freshly downloaded Windows build works as-is.
"""

from pathlib import Path
import shutil
from typing import List, Optional

from sentrymesh.config import get_settings


def _download_candidates(name: str) -> List[Path]:
    downloads = Path.home() / "Downloads"
    if not downloads.is_dir():
        return []
    found: List[Path] = []
    for pattern in (f"{name}*/{name}.exe", f"{name}*/{name}", f"{name}.exe", f"{name}"):
        found.extend(sorted(downloads.glob(pattern), reverse=True))
    return [p for p in found if p.is_file()]


def find_tool(name: str) -> Optional[str]:
    """Return an executable path for 'trivy' or 'kubescape', or None."""
    settings = get_settings()
    configured = {"trivy": settings.trivy_path, "kubescape": settings.kubescape_path}.get(name, "")
    if configured:
        p = Path(configured)
        if p.is_dir():
            for exe in (p / f"{name}.exe", p / name):
                if exe.is_file():
                    return str(exe)
        elif p.is_file():
            return str(p)
    on_path = shutil.which(name)
    if on_path:
        return on_path
    candidates = _download_candidates(name)
    return str(candidates[0]) if candidates else None
