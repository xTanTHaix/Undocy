"""Resolve the Undocy workspace hub root exactly like the Rust backend does.

Resolution order (mirrors ``crates/undocy-discover/src/workspace_hub.rs``):

1. ``UNDOCY_WORKSPACE_HOME`` environment override
2. installation-relative ``<install_root>/workspaces``
3. ``%USERPROFILE%/Undocy-Workspaces`` (``$HOME`` on POSIX)
4. ``<tempdir>/Undocy-Workspaces`` with ``hub_fallback = True``
"""

from __future__ import annotations

import os
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

WORKSPACE_HOME_ENV = "UNDOCY_WORKSPACE_HOME"

SOURCE_ENV = "env"
SOURCE_CLI = "cli"
SOURCE_INSTALL = "install"
SOURCE_HOME = "home"
SOURCE_TEMP = "temp"


@dataclass(frozen=True)
class HubRoot:
    """Resolved hub root plus provenance for the UI status line."""

    path: Path
    source: str
    fallback: bool

    @property
    def exists(self) -> bool:
        return self.path.is_dir()


def _is_writable_dir(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        return False
    probe = path / ".undocy-write-probe"
    try:
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
    except OSError:
        return False
    return True


def _is_usable_dir(path: Path, *, read_only: bool) -> bool:
    if read_only:
        return path.is_dir() and os.access(path, os.R_OK)
    return _is_writable_dir(path)


def install_root(app_file: Path | None = None) -> Path:
    """Best-effort installation root for the hub launcher.

    Three layouts are recognized:
      * ``<repo>/desktop/hub_app.py``      -> ``<repo>``   (source checkout)
      * ``<repo>/hub_app.py``              -> ``<repo>``
      * ``<install>/desktop/hub_app.py``   -> ``<install>`` (packaged)
    """
    here = (app_file or Path(__file__)).resolve()
    for parent in [here.parent, *here.parents]:
        if (parent / "Cargo.toml").is_file() and (parent / "crates").is_dir():
            return parent
    if here.parent.name == "desktop":
        return here.parent.parent
    return here.parent


def default_home_hub_dir() -> Path | None:
    var = "USERPROFILE" if os.name == "nt" else "HOME"
    home = os.environ.get(var, "").strip()
    if not home:
        return None
    return Path(home) / "Undocy-Workspaces"


def resolve_hub_root(
    override: str | Path | None = None,
    app_file: Path | None = None,
    *,
    read_only: bool = False,
) -> HubRoot:
    """Resolve the hub root using the same precedence as the Rust backend.

    When ``read_only`` is true (used by ``--selftest``), resolution never
    creates directories or writes/unlinks ``.undocy-write-probe``.
    """
    if override:
        path = Path(override).expanduser()
        if read_only:
            if path.exists() and not path.is_dir():
                raise OSError(f"hub root is not a directory: {path}")
            if path.is_dir() and not os.access(path, os.R_OK):
                raise OSError(f"hub root is not readable: {path}")
            return HubRoot(path.resolve(), SOURCE_CLI, False)
        if _is_writable_dir(path):
            return HubRoot(path.resolve(), SOURCE_CLI, False)
        raise OSError(f"hub root is not writable: {path}")

    env_value = os.environ.get(WORKSPACE_HOME_ENV, "").strip()
    if env_value:
        path = Path(env_value).expanduser()
        if read_only and not path.exists():
            return HubRoot(path.resolve(), SOURCE_ENV, False)
        if _is_usable_dir(path, read_only=read_only):
            return HubRoot(path.resolve(), SOURCE_ENV, False)
        return _temp_hub(read_only=read_only)

    if not getattr(sys, "frozen", False):
        candidate = install_root(app_file) / "workspaces"
        if _is_usable_dir(candidate, read_only=read_only):
            return HubRoot(candidate.resolve(), SOURCE_INSTALL, False)

    home = default_home_hub_dir()
    if home is not None and _is_usable_dir(home, read_only=read_only):
        return HubRoot(home.resolve(), SOURCE_HOME, False)

    return _temp_hub(read_only=read_only)


def _temp_hub(*, read_only: bool = False) -> HubRoot:
    path = Path(tempfile.gettempdir()) / "Undocy-Workspaces"
    if read_only:
        if path.exists() and not path.is_dir():
            raise OSError(f"fallback hub root is not a directory: {path}")
        return HubRoot(path.resolve(), SOURCE_TEMP, True)
    if not _is_writable_dir(path):
        raise OSError(f"cannot create fallback hub root: {path}")
    return HubRoot(path.resolve(), SOURCE_TEMP, True)
