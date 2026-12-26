"""First node in a deliberate two-node import cycle."""

from __future__ import annotations

import pkg.cycle_b


def run_a(value: int) -> int:
    """Delegates positive values to cycle_b to form a two-node cycle."""
    if value <= 0:
        return 0
    return pkg.cycle_b.run_b(value - 1) + 1
