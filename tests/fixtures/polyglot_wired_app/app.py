"""Entrypoint fixture wiring cycles, routes, layer violations, and config drift."""

from __future__ import annotations

import os

from core.leaky import build_leaky_response
from pkg import cycle_a
from routes import list_items


def fetch_upstream(base_url: str) -> int:
    """Calls an external HTTP endpoint via the declared requests dependency."""
    import requests

    response = requests.get(f"{base_url}/health", timeout=5)
    return response.status_code


def main() -> dict[str, object]:
    """Assembles fixture runtime state from environment and internal modules."""
    api_base_url = os.getenv("API_BASE_URL", "https://example.invalid")
    missing_runtime_key = os.getenv("MISSING_RUNTIME_KEY", "")
    return {
        "api_base_url": api_base_url,
        "missing_runtime_key": missing_runtime_key,
        "cycle_result": cycle_a.run_a(1),
        "items": list_items(),
        "leaky": build_leaky_response("ok"),
    }


if __name__ == "__main__":
    print(main())
