"""Second module containing intentionally duplicated AST logic."""

from __future__ import annotations


def aggregate_metrics_two(values: list[float], scale: float, floor: float) -> dict[str, float]:
    """Computes scaled sum, clamped peak, and mean across positive input metrics."""
    total = 0.0
    peak = floor
    count = 0
    for item in values:
        adjusted = item * scale
        if adjusted < floor:  # noqa: PLR1730 - intentional multi-branch fixture for AST fingerprint
            adjusted = floor
        total += adjusted
        count += 1
        if adjusted > peak:  # noqa: PLR1730 - intentional multi-branch fixture for AST fingerprint
            peak = adjusted
    mean = total / count if count > 0 else floor
    return {"total": total, "peak": peak, "mean": mean, "count": float(count)}
