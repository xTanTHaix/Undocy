"""FastAPI-style route registration fixture for PossibleDynamic detection."""

from __future__ import annotations

from collections.abc import Callable
from typing import TypeVar

_F = TypeVar("_F", bound=Callable[..., object])


class _RouteRegistry:
    """Minimal stdlib-only decorator registry mirroring FastAPI route syntax."""

    def __init__(self) -> None:
        self.routes: dict[str, Callable[..., object]] = {}

    def get(self, path: str) -> Callable[[_F], _F]:
        """Registers a handler function for the given GET route path."""

        def decorator(func: _F) -> _F:
            self.routes[path] = func
            return func

        return decorator


app = _RouteRegistry()


@app.get("/api/items")
def list_items() -> list[dict[str, object]]:
    """Returns a static fixture list of items matching the web API contract."""
    return [
        {"id": 1, "name": "alpha"},
        {"id": 2, "name": "beta"},
    ]
