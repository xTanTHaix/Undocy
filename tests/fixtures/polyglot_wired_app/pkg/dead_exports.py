"""Module defining an exported helper that is never called anywhere."""

from __future__ import annotations

__all__ = ["unused_exported_helper"]


def unused_exported_helper(prefix: str, index: int) -> str:
    """Formats a deterministic identifier string left intentionally unreferenced."""
    cleaned = prefix.strip().lower().replace(" ", "-")
    return f"{cleaned}-{index:04d}"
