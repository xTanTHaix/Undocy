"""Bounded, contained readers for ``<slug>/reports/*``."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .registry import is_safe_slug

MAX_REPORT_BYTES = 512 * 1024
AI_CONTEXT_CEILING = 10_240
DOC_SUFFIXES = (".md", ".txt")

_AI_CONTEXT = "AI_CONTEXT.md"


def reports_dir(hub_root: Path, slug: str) -> Path | None:
    if not is_safe_slug(slug):
        return None
    base = hub_root.resolve()
    candidate = (base / slug / "reports").resolve()
    try:
        if not candidate.is_relative_to(base):
            return None
    except (OSError, ValueError):
        return None
    return candidate if candidate.is_dir() else None


def resolve_report(hub_root: Path, slug: str, name: str) -> Path | None:
    """Resolve a report file strictly inside ``<slug>/reports``."""
    if not name or "/" in name or "\\" in name or name in {".", ".."}:
        return None
    if not name.lower().endswith(DOC_SUFFIXES):
        return None
    directory = reports_dir(hub_root, slug)
    if directory is None:
        return None
    candidate = (directory / name).resolve()
    try:
        if not candidate.is_relative_to(directory) or not candidate.is_file():
            return None
    except (OSError, ValueError):
        return None
    return candidate


def resolve_asset(hub_root: Path, slug: str, rel_path: str) -> Path | None:
    """Resolve a viewer asset (e.g. ``index.html``) inside the reports folder."""
    if not rel_path or rel_path.startswith(("/", "\\")) or ".." in rel_path.replace("\\", "/").split("/"):
        return None
    directory = reports_dir(hub_root, slug)
    if directory is None:
        return None
    candidate = (directory / rel_path).resolve()
    try:
        if not candidate.is_relative_to(directory) or not candidate.is_file():
            return None
    except (OSError, ValueError):
        return None
    return candidate


def list_reports(hub_root: Path, slug: str) -> list[dict[str, Any]]:
    directory = reports_dir(hub_root, slug)
    if directory is None:
        return []
    entries: list[dict[str, Any]] = []
    try:
        children = sorted(directory.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return []
    for child in children:
        if not child.is_file():
            continue
        suffix = child.suffix.lower()
        if suffix not in DOC_SUFFIXES and child.name != "index.html":
            continue
        try:
            size = child.stat().st_size
        except OSError:
            size = 0
        entries.append(
            {
                "name": child.name,
                "size": size,
                "kind": "html" if suffix == ".html" else "doc",
                "is_ai_context": child.name == _AI_CONTEXT,
                "ceiling": AI_CONTEXT_CEILING if child.name == _AI_CONTEXT else None,
                "over_ceiling": child.name == _AI_CONTEXT and size > AI_CONTEXT_CEILING,
            }
        )
    return entries


def read_report(hub_root: Path, slug: str, name: str) -> dict[str, Any]:
    path = resolve_report(hub_root, slug, name)
    if path is None:
        return {"ok": False, "error": "not_found", "name": name}
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            raw = handle.read(MAX_REPORT_BYTES + 1)
    except OSError:
        return {"ok": False, "error": "unreadable", "name": name}
    truncated = len(raw) > MAX_REPORT_BYTES
    if truncated:
        raw = raw[:MAX_REPORT_BYTES]
    text = raw.decode("utf-8", errors="replace")
    return {
        "ok": True,
        "name": name,
        "size": size,
        "bytes_read": len(raw),
        "truncated": truncated,
        "is_ai_context": name == _AI_CONTEXT,
        "ceiling": AI_CONTEXT_CEILING if name == _AI_CONTEXT else None,
        "text": text,
    }
