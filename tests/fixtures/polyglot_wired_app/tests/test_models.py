"""Pytest-style unit tests covering the dataclass domain models."""

from __future__ import annotations

from models import Item, Order


def test_order_holds_items() -> None:
    """Verifies that an Order stores its Item instances in order."""
    first = Item(id=1, name="alpha", price_cents=150)
    second = Item(id=2, name="beta", price_cents=250)
    order = Order(order_id="ord-001", items=[first, second])
    assert order.order_id == "ord-001"
    assert len(order.items) == 2
    assert order.items[0].name == "alpha"
