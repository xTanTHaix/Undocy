"""Dataclass domain models for fixture entity extraction."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Item:
    """Represents a single catalog item in the fixture domain."""

    id: int
    name: str
    price_cents: int = 0


@dataclass
class Order:
    """Represents an order aggregating one or more Item records."""

    order_id: str
    items: list[Item] = field(default_factory=list)
