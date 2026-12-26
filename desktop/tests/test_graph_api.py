"""Graph queries: slicing, filtering, shortest path, impact radius."""

from __future__ import annotations

from undocy_hub import graph_api

NODES = [
    {"id": "a", "file": "a.py", "language": "python", "wiring_status": "wired", "fan_in": 0, "fan_out": 1},
    {"id": "b", "file": "b.py", "language": "python", "wiring_status": "wired", "fan_in": 1, "fan_out": 1},
    {"id": "c", "file": "c.py", "language": "rust", "wiring_status": "orphan_file", "fan_in": 1, "fan_out": 0},
    {"id": "d", "file": "d.py", "language": "python", "wiring_status": "test_only", "fan_in": 0, "fan_out": 0},
    {"id": "e", "file": "tests/test_x.py", "language": "python", "wiring_status": "test_only", "fan_in": 0, "fan_out": 1},
]

EDGES = [
    {"from": "a", "to": "b", "kind": "import"},
    {"from": "b", "to": "c", "kind": "import"},
    {"from": "e", "to": "b", "kind": "import"},
]


def test_adjacency_forward_and_reverse():
    forward, reverse = graph_api.build_adjacency(NODES, EDGES)
    assert forward["a"] == ["b"]
    assert "a" in reverse["b"]


def test_filter_by_language_and_status():
    nodes = [dict(n) for n in NODES]
    rust = graph_api.filter_nodes(nodes, {"languages": ["rust"]})
    assert [n["id"] for n in rust] == ["c"]
    orphan = graph_api.filter_nodes(nodes, {"statuses": ["orphan_file"]})
    assert [n["id"] for n in orphan] == ["c"]
    tests = graph_api.filter_nodes(nodes, {"statuses": ["test_only"], "languages": ["python"]})
    assert {n["id"] for n in tests} == {"d", "e"}


def test_shortest_path_direct_and_multi_hop():
    direct = graph_api.shortest_path(NODES, EDGES, "a", "b")
    assert direct["path"] == ["a", "b"]
    assert direct["hops"] == 1

    multi = graph_api.shortest_path(NODES, EDGES, "a", "c")
    assert multi["path"] == ["a", "b", "c"]
    assert multi["hops"] == 2


def test_shortest_path_is_undirected():
    # c -> a requires walking edges backwards.
    result = graph_api.shortest_path(NODES, EDGES, "c", "a")
    assert result["path"] == ["c", "b", "a"]


def test_shortest_path_disconnected_and_unknown():
    assert graph_api.shortest_path(NODES, EDGES, "a", "d") is None
    assert graph_api.shortest_path(NODES, EDGES, "a", "zzz") is None
    assert graph_api.shortest_path(NODES, EDGES, "a", "a") is None


def test_neighbourhood_depth():
    one = graph_api.neighbourhood(NODES, EDGES, "b", depth=1)
    assert set(one["upstream"]) == {"a", "e"}
    assert one["downstream"] == ["c"]

    two = graph_api.neighbourhood(NODES, EDGES, "a", depth=2)
    assert "c" in two["downstream"]


def test_impacted_tests_finds_reverse_reachable_tests():
    tests = graph_api.impacted_tests(NODES, EDGES, "b")
    assert tests == ["tests/test_x.py"]


def test_neighbourhood_unknown_node_is_empty():
    hood = graph_api.neighbourhood(NODES, EDGES, "nope", depth=2)
    assert hood["upstream"] == [] and hood["downstream"] == []


def test_slice_by_limit_keeps_top_degree():
    nodes = [dict(n) for n in NODES]
    kept, edges, meta = graph_api.slice_by_limit(nodes, EDGES, 2)
    assert meta["truncated"] is True
    assert len(kept) == 2
    # Hub "b" has the highest degree so it must survive.
    assert "b" in {n["id"] for n in kept}
    assert all(e["from"] in {n["id"] for n in kept} and e["to"] in {n["id"] for n in kept} for e in edges)


def test_slice_by_limit_noop_when_under():
    _, _, meta = graph_api.slice_by_limit(NODES, EDGES, 100)
    assert meta["truncated"] is False


def test_parse_hotspot_string():
    parsed = graph_api.parse_hotspot("lib/core.py (fan_in=29, fan_out=6, complexity=35)")
    assert parsed["file"] == "lib/core.py"
    assert parsed["fan_in"] == 29
    assert parsed["complexity"] == 35


def test_parse_hotspot_malformed():
    assert graph_api.parse_hotspot("")["file"] == ""
    parsed = graph_api.parse_hotspot("weird")
    assert parsed["fan_in"] == 0


def test_cross_language_edges_surface():
    nodes = [
        {"id": "py:x", "file": "x.py", "language": "python"},
        {"id": "rs:y", "file": "y.rs", "language": "rust"},
    ]
    edges = [{"from": "py:x", "to": "rs:y", "kind": "pyo3_link"}]
    hood = graph_api.neighbourhood(nodes, edges, "py:x", depth=1)
    assert hood["cross_language"] == [{"from": "py:x", "to": "rs:y", "kind": "pyo3_link"}]
