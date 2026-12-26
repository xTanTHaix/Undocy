"""Core layer module that intentionally imports mcp.adapter to trigger a layer violation."""

from __future__ import annotations

from mcp.adapter import format_payload


def build_leaky_response(status: str) -> dict[str, str]:
    """Builds a response by leaking across the core-to-mcp architectural boundary."""
    return format_payload({"status": status})
