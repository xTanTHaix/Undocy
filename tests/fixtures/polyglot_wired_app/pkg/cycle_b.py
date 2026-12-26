"""Second node in a deliberate two-node import cycle."""

from __future__ import annotations

import pkg.cycle_a


def run_b(value: int) -> int:
    """Delegates positive values back to cycle_a to complete the cycle."""
    if value <= 0:
        return 1
    return pkg.cycle_a.run_a(value - 1) + 2
