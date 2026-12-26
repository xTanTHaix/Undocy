"""Unreferenced orphan utility module containing bare except and pass smells."""

from __future__ import annotations


def parse_int_silently(raw: str) -> int:
    """Attempts integer conversion with an intentional bare-except pass smell."""
    result = 0
    try:
        result = int(raw)
    except:  # noqa: E722, S110 - intentional fixture smell for analyzer verification
        pass
    return result
