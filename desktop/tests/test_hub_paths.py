"""Hub root resolution must mirror the Rust backend precedence."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from undocy_hub.hub_paths import (
    SOURCE_ENV,
    SOURCE_HOME,
    SOURCE_INSTALL,
    SOURCE_TEMP,
    default_home_hub_dir,
    install_root,
    resolve_hub_root,
)


def test_env_override_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    target = tmp_path / "custom-hub"
    monkeypatch.setenv("UNDOCY_WORKSPACE_HOME", str(target))
    hub = resolve_hub_root(None, app_file=tmp_path / "desktop" / "hub_app.py")
    assert hub.path == target.resolve()
    assert hub.source == SOURCE_ENV
    assert hub.fallback is False


def test_cli_override_beats_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("UNDOCY_WORKSPACE_HOME", str(tmp_path / "env-hub"))
    explicit = tmp_path / "explicit-hub"
    hub = resolve_hub_root(explicit, app_file=tmp_path / "desktop" / "hub_app.py")
    assert hub.path == explicit.resolve()
    assert hub.source == "cli"


def test_install_relative_hub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("UNDOCY_WORKSPACE_HOME", raising=False)
    repo = tmp_path / "repo"
    (repo / "crates").mkdir(parents=True)
    (repo / "Cargo.toml").write_text("[workspace.package]\nversion = \"9.9.9\"\n", encoding="utf-8")
    app_file = repo / "desktop" / "hub_app.py"
    app_file.parent.mkdir(parents=True)
    app_file.touch()

    assert install_root(app_file) == repo
    hub = resolve_hub_root(None, app_file=app_file)
    assert hub.path == (repo / "workspaces").resolve()
    assert hub.source == SOURCE_INSTALL
    assert hub.fallback is False


def test_home_fallback_when_install_unwritable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("UNDOCY_WORKSPACE_HOME", raising=False)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    if os.name != "nt":
        monkeypatch.setenv("HOME", str(home))

    # A *file* squats on <install>/workspaces so the install hub is unusable.
    install = tmp_path / "install"
    (install / "desktop").mkdir(parents=True)
    (install / "workspaces").write_text("not a dir", encoding="utf-8")
    app_file = install / "desktop" / "hub_app.py"
    app_file.touch()

    hub = resolve_hub_root(None, app_file=app_file)
    assert hub.source == SOURCE_HOME
    assert hub.path == (home / "Undocy-Workspaces").resolve()
    assert hub.fallback is False


def test_temp_fallback_flagged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("UNDOCY_WORKSPACE_HOME", raising=False)
    # Home is pointed at a path that cannot be created (a file occupies it).
    blocked_home = tmp_path / "blocked-home"
    blocked_home.write_text("file", encoding="utf-8")
    monkeypatch.setenv("USERPROFILE", str(blocked_home))
    if os.name != "nt":
        monkeypatch.setenv("HOME", str(blocked_home))

    install = tmp_path / "install"
    (install / "desktop").mkdir(parents=True)
    (install / "workspaces").write_text("squatter", encoding="utf-8")
    app_file = install / "desktop" / "hub_app.py"
    app_file.touch()

    hub = resolve_hub_root(None, app_file=app_file)
    assert hub.fallback is True
    assert hub.source == SOURCE_TEMP
    assert hub.path.name == "Undocy-Workspaces"


def test_install_root_recognizes_packaged_layout(tmp_path: Path):
    install = tmp_path / "pkg"
    (install / "desktop").mkdir(parents=True)
    app_file = install / "desktop" / "hub_app.py"
    app_file.touch()
    assert install_root(app_file) == install


def test_default_home_dir_matches_backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    if os.name != "nt":
        monkeypatch.setenv("HOME", str(tmp_path))
    home = default_home_hub_dir()
    assert home is not None
    assert home.name == "Undocy-Workspaces"


def test_unwritable_cli_override_raises(tmp_path: Path):
    blocker = tmp_path / "blocked"
    blocker.write_text("file", encoding="utf-8")
    with pytest.raises(OSError):
        resolve_hub_root(blocker)


def test_read_only_cli_override_never_writes_probe_or_creates_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    def fail_write(*_args, **_kwargs):
        raise AssertionError("read_only resolution must never write files")

    monkeypatch.setattr(Path, "write_text", fail_write)

    existing = tmp_path / "existing-hub"
    existing.mkdir()
    hub = resolve_hub_root(existing, read_only=True)
    assert hub.path == existing.resolve()
    assert not (existing / ".undocy-write-probe").exists()

    missing = tmp_path / "missing-hub"
    hub_missing = resolve_hub_root(missing, read_only=True)
    assert hub_missing.path == missing.resolve()
    assert not missing.exists()
    assert not (missing / ".undocy-write-probe").exists()


def test_read_only_cli_file_path_raises(tmp_path: Path):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("file", encoding="utf-8")
    with pytest.raises(OSError):
        resolve_hub_root(blocker, read_only=True)
