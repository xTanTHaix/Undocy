"""Graph queries over a project's ``project_graph_ir.json``.

Every response is bounded: the desktop shell never receives all 1 525 edges of
a large repo at once unless it explicitly pages through them.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable, Mapping
from typing import Any

DEFAULT_NODE_LIMIT = 600
MAX_NODE_LIMIT = 4000
MAX_PATH_DEPTH = 64

SCOPE_MACRO = "macro"
SCOPE_MESO = "meso"
SCOPE_MICRO = "micro"


def _as_str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def build_adjacency(
    nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]]
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Return forward and reverse adjacency over node IDs."""
    forward: dict[str, list[str]] = {node.get("id", ""): [] for node in nodes}
    reverse: dict[str, list[str]] = {node.get("id", ""): [] for node in nodes}
    for edge in edges:
        src = _as_str(edge.get("from"))
        dst = _as_str(edge.get("to"))
        if not src or not dst:
            continue
        forward.setdefault(src, []).append(dst)
        reverse.setdefault(dst, []).append(src)
    return forward, reverse


def slice_graph(nodes: list[Mapping[str, Any]], edges: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Project node records onto the fields the UI renders."""
    return [
        {
            "id": _as_str(node.get("id")),
            "label": _as_str(node.get("label")),
            "kind": _as_str(node.get("kind")),
            "language": _as_str(node.get("language")),
            "file": _as_str(node.get("file")),
            "line": node.get("line", 0),
            "wiring_status": _as_str(node.get("wiring_status")),
            "fan_in": node.get("fan_in", 0),
            "fan_out": node.get("fan_out", 0),
            "complexity": node.get("complexity", 0),
            "runtime_verified": bool(node.get("runtime_verified")),
        }
        for node in nodes
    ]


def slice_edges(edges: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "from": _as_str(edge.get("from")),
            "to": _as_str(edge.get("to")),
            "kind": _as_str(edge.get("kind")),
            "in_cycle": bool(edge.get("in_cycle")),
            "runtime_verified": bool(edge.get("runtime_verified")),
            "layer_violation": bool(edge.get("layer_violation")),
        }
        for edge in edges
    ]


def filter_nodes(nodes: Iterable[dict[str, Any]], filters: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Apply UI chip filters (language, wiring status, flags)."""
    languages = {str(x).lower() for x in filters.get("languages", []) if isinstance(x, str)}
    statuses = {str(x).lower() for x in filters.get("statuses", []) if isinstance(x, str)}
    runtime_only = bool(filters.get("runtime_verified"))
    out = []
    for node in nodes:
        if languages and str(node.get("language", "")).lower() not in languages:
            continue
        if statuses and str(node.get("wiring_status", "")).lower() not in statuses:
            continue
        if runtime_only and not node.get("runtime_verified"):
            continue
        out.append(node)
    return out


def slice_by_limit(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    limit: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Cap the graph deterministically by degree so the heaviest nodes survive."""
    limit = max(1, min(int(limit or DEFAULT_NODE_LIMIT), MAX_NODE_LIMIT))
    if len(nodes) <= limit:
        return nodes, edges, {
            "truncated": False,
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "displayed_nodes": len(nodes),
        }
    ranked = sorted(
        nodes,
        key=lambda node: (-(node.get("fan_in", 0) + node.get("fan_out", 0)), node.get("id", "")),
    )
    kept = ranked[:limit]
    kept_ids = {node["id"] for node in kept}
    kept_edges = [edge for edge in edges if edge["from"] in kept_ids and edge["to"] in kept_ids]
    return kept, kept_edges, {
        "truncated": True,
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "displayed_nodes": len(kept),
    }


def shortest_path(
    nodes: list[Mapping[str, Any]],
    edges: list[Mapping[str, Any]],
    source: str,
    target: str,
) -> dict[str, Any] | None:
    """Breadth-first shortest hop chain between two node IDs (undirected)."""
    if not source or not target or source == target:
        return None
    forward, reverse = build_adjacency(nodes, edges)
    if source not in forward or target not in forward:
        return None
    previous: dict[str, str | None] = {source: None}
    queue: deque[str] = deque([source])
    found = False
    while queue:
        current = queue.popleft()
        if current == target:
            found = True
            break
        neighbours = forward.get(current, []) + reverse.get(current, [])
        for neighbour in neighbours:
            if neighbour in previous:
                continue
            previous[neighbour] = current
            queue.append(neighbour)
    if not found:
        return None
    chain: list[str] = []
    cursor: str | None = target
    while cursor is not None:
        chain.append(cursor)
        cursor = previous.get(cursor)
    chain.reverse()
    return {"path": chain, "hops": len(chain) - 1}


def neighbourhood(
    nodes: list[Mapping[str, Any]],
    edges: list[Mapping[str, Any]],
    node_id: str,
    depth: int = 1,
) -> dict[str, Any]:
    """Collect callers (reverse) and callees (forward) up to ``depth`` hops."""
    depth = max(1, min(int(depth or 1), MAX_PATH_DEPTH))
    forward, reverse = build_adjacency(nodes, edges)
    if node_id not in forward and node_id not in reverse:
        return {"node": node_id, "upstream": [], "downstream": [], "cross_language": []}

    def walk(adjacency: dict[str, list[str]]) -> list[str]:
        seen: set[str] = set()
        frontier = [node_id]
        for _ in range(depth):
            next_frontier: list[str] = []
            for item in frontier:
                for neighbour in adjacency.get(item, []):
                    if neighbour in seen or neighbour == node_id:
                        continue
                    seen.add(neighbour)
                    next_frontier.append(neighbour)
            frontier = next_frontier
            if not frontier:
                break
        return sorted(seen)

    upstream = walk(reverse)
    downstream = walk(forward)
    cross = [
        {
            "from": _as_str(edge.get("from")),
            "to": _as_str(edge.get("to")),
            "kind": _as_str(edge.get("kind")),
        }
        for edge in edges
        if _as_str(edge.get("kind")) in {"pyo3_link", "http_bridge"}
        and (
            _as_str(edge.get("from")) in set(upstream) | set(downstream)
            or _as_str(edge.get("to")) in set(upstream) | set(downstream)
        )
    ]
    return {
        "node": node_id,
        "upstream": upstream,
        "downstream": downstream,
        "cross_language": cross,
    }


def impacted_tests(
    nodes: list[Mapping[str, Any]],
    edges: list[Mapping[str, Any]],
    node_id: str,
) -> list[str]:
    """Files under the reverse-reachable set that look like tests."""
    _forward, reverse = build_adjacency(nodes, edges)
    seen = {node_id}
    frontier = [node_id]
    while frontier:
        next_frontier: list[str] = []
        for item in frontier:
            for neighbour in reverse.get(item, []):
                if neighbour in seen:
                    continue
                seen.add(neighbour)
                next_frontier.append(neighbour)
        frontier = next_frontier
    tests: list[str] = []
    for node in nodes:
        path = _as_str(node.get("file"))
        if not path or node.get("id") == node_id:
            continue
        name = path.rsplit("/", 1)[-1].lower()
        if not (name.startswith("test_") or name.endswith("_test.py") or "/test" in path.lower()):
            continue
        if node.get("id") in seen:
            tests.append(path)
    return sorted(set(tests))


def parse_hotspot(text: str) -> dict[str, Any]:
    """Parse ``path (fan_in=N, fan_out=N, complexity=N)`` into structured data."""
    raw = _as_str(text)
    if not raw:
        return {"file": "", "fan_in": 0, "fan_out": 0, "complexity": 0, "raw": ""}
    file_part, _, rest = raw.partition(" (")
    values = {"fan_in": 0, "fan_out": 0, "complexity": 0}
    for token in rest.rstrip(")").split(","):
        key, _, value = token.strip().partition("=")
        if key in values:
            try:
                values[key] = int(value.strip())
            except ValueError:
                continue
    return {"file": file_part.strip(), **values, "raw": raw}
