"""MCP adapter module intentionally imported by core.leaky."""

from __future__ import annotations


def format_payload(payload: dict[str, str]) -> dict[str, str]:
    """Wraps a string payload with a fixture source marker."""
    return {**payload, "source": "mcp.adapter"}
