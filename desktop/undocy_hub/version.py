"""Version resolution for the Undocy Hub desktop shell.

The UI must never hardcode a version string. We read the Cargo workspace
version (the single source of truth for the product) and fall back to a
conservative constant when the repository layout is not available.
"""

from __future__ import annotations

import re
from pathlib import Path

FALLBACK_VERSION = "0.0.0"

_CARGO_VERSION_RE = re.compile(
    r"^\s*version\s*=\s*\"([^\"]+)\"", re.MULTILINE
)


def _read_workspace_version(repo_root: Path) -> str | None:
    cargo = repo_root / "Cargo.toml"
    if not cargo.is_file():
        return None
    try:
        text = cargo.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    section = text.split("[workspace.package]", 1)
    if len(section) != 2:
        return None
    body = section[1].split("\n[", 1)[0]
    match = _CARGO_VERSION_RE.search(body)
    return match.group(1) if match else None


def app_version(repo_root: Path | None = None) -> str:
    """Return the product version shown in the UI header."""
    if repo_root is not None:
        version = _read_workspace_version(repo_root)
        if version:
            return version
        ver_file = repo_root / "VERSION"
        if ver_file.is_file():
            try:
                raw = ver_file.read_text(encoding="utf-8", errors="replace").strip()
                if raw:
                    return raw
            except OSError:
                pass
    # Fallback: walk up from this file until Cargo.toml with [workspace.package].
    here = Path(__file__).resolve()
    for parent in here.parents:
        version = _read_workspace_version(parent)
        if version:
            return version
    return FALLBACK_VERSION
