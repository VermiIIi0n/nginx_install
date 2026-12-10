from __future__ import annotations

from importlib import metadata
from pathlib import Path
import re


def get_package_version() -> str:
    """Return the installed package version, falling back to pyproject.toml in a source tree."""
    for dist_name in ("nginx_install", "nginx-install"):
        try:
            return metadata.version(dist_name)
        except metadata.PackageNotFoundError:
            continue

    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    if pyproject.is_file():
        text = pyproject.read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if match:
            return match.group(1)

    return "0.0.0+unknown"


__version__ = get_package_version()

__all__ = ["__version__", "get_package_version"]
