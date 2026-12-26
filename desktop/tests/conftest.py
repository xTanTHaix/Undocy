"""Shared fixtures: build throwaway workspace hubs so tests never touch real data."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

DESKTOP_ROOT = Path(__file__).resolve().parent.parent
if str(DESKTOP_ROOT) not in sys.path:
    sys.path.insert(0, str(DESKTOP_ROOT))


def _ir(slug: str, **overrides):
    base = {
        "schema_version": "0.1.0b",
        "project_slug": slug,
        "project_root": f"L:/Projects/{slug}",
        "analyzed_at": "2026-01-02T03:04:05Z",
        "workspace_digest": "deadbeef",
        "languages": ["python", "rust"],
        "hub_dir": f"L:/Hub/{slug}",
        "hub_fallback": False,
        "nodes": [
            {
                "id": "file:app.py",
                "label": "app.py",
                "kind": "file",
                "language": "python",
                "file": "app.py",
                "line": 0,
                "loc": 40,
                "wiring_status": "wired",
                "exported": True,
                "has_docs": True,
                "has_tests": True,
                "complexity": 4,
                "max_nesting": 2,
                "fan_in": 0,
                "fan_out": 1,
                "runtime_verified": True,
                "covered_by_sessions": ["s1"],
            },
            {
                "id": "file:lib/core.py",
                "label": "lib/core.py",
                "kind": "file",
                "language": "python",
                "file": "lib/core.py",
                "line": 0,
                "loc": 120,
                "wiring_status": "orphan_file",
                "exported": False,
                "has_docs": False,
                "has_tests": False,
                "complexity": 30,
                "max_nesting": 5,
                "fan_in": 0,
                "fan_out": 0,
                "runtime_verified": False,
                "covered_by_sessions": [],
            },
            {
                "id": "file:tests/test_core.py",
                "label": "tests/test_core.py",
                "kind": "file",
                "language": "python",
                "file": "tests/test_core.py",
                "line": 0,
                "loc": 20,
                "wiring_status": "test_only",
                "exported": False,
                "has_docs": False,
                "has_tests": True,
                "complexity": 1,
                "max_nesting": 0,
                "fan_in": 1,
                "fan_out": 0,
                "runtime_verified": False,
                "covered_by_sessions": [],
            },
        ],
        "edges": [
            {
                "from": "file:app.py",
                "to": "file:lib/core.py",
                "kind": "import",
                "file": "app.py",
                "line": 3,
                "in_cycle": False,
                "layer_violation": False,
                "runtime_verified": True,
            },
            {
                "from": "file:tests/test_core.py",
                "to": "file:lib/core.py",
                "kind": "import",
                "file": "tests/test_core.py",
                "line": 1,
                "in_cycle": False,
                "layer_violation": False,
                "runtime_verified": False,
            },
        ],
        "cycles": [["file:lib/core.py", "file:app.py"]],
        "orphans": ["lib/core.py"],
        "dead_exports": ["lib/core.py:helper"],
        "test_only": ["tests/test_core.py"],
        "possible_dynamic": [],
        "layer_violations": [],
        "hotspots": ["lib/core.py (fan_in=7, fan_out=3, complexity=30)"],
        "untested_hotspots": [{"file": "lib/core.py", "fan_in": 7, "max_complexity": 30, "risk_score": 210}],
        "god_files": [{"file": "lib/core.py", "loc": 900, "fan_out": 3, "max_complexity": 30}],
        "code_smells": [
            {
                "rule_id": "py_silent_except_pass",
                "severity": "medium",
                "file": "lib/core.py",
                "line": 12,
                "message": "except block silently passes",
            },
            {
                "rule_id": "rs_unwrap",
                "severity": "high",
                "file": "src/lib.rs",
                "line": 40,
                "message": "unwrap on Result",
            },
        ],
        "unused_imports": [{"name": "typing", "file": "lib/core.py", "line": 2}],
        "duplicate_blocks": [
            {
                "hash": "a" * 64,
                "token_count": 100,
                "occurrences": [
                    {"file": "lib/core.py", "symbol": "f", "line": 10},
                    {"file": "lib/core.py", "symbol": "g", "line": 60},
                ],
            }
        ],
        "secret_findings": [
            {
                "rule_id": "github_token",
                "file": "app.py",
                "line": 9,
                "variable_name": "token",
                "length": 40,
                "masked_hint": "ghp_LEAKEDVALUEshouldNOTappear",
            },
            {
                "rule_id": "private_key_header",
                "file": "lib/core.py",
                "line": 88,
                "variable_name": "pem_block",
                "length": 91,
                "masked_hint": "-----BEGIN PRIVATE KEY-----LEAK",
            },
        ],
        "config_drift": {
            "pyproject_files": ["pyproject.toml"],
            "requirements_files": [],
            "package_json_files": [],
            "tsconfig_files": [],
            "env_template_files": [],
            "docker_files": [],
            "missing_in_env_example": ["GH_TOKEN"],
            "unused_in_env_example": [],
            "declared_unused_deps": ["rich"],
            "exposed_ports": [],
        },
        "env_reads": ["GH_TOKEN"],
        "side_effects": [],
        "entities": [
            {
                "id": "app.py::User",
                "name": "User",
                "kind": "class",
                "language": "python",
                "file": "app.py",
                "line": 12,
                "fields": [{"name": "id", "type_expr": "int", "optional": False}],
                "related_entities": [],
            }
        ],
        "routes": [
            {
                "method": "GET",
                "path": "/health",
                "handler": "health",
                "language": "python",
                "file": "app.py",
                "line": 30,
            }
        ],
        "config_keys": [
            {
                "key": "GH_TOKEN",
                "read_in_files": ["app.py"],
                "in_env_template": False,
                "in_docker": False,
            }
        ],
        "external_systems": [
            {
                "id": "ext:postgres",
                "name": "Postgres",
                "category": "database",
                "detected_in": ["docker-compose.yml"],
            }
        ],
        "health": {
            "overall_score": 51,
            "doc_score": 86,
            "wiring_score": 56,
            "coupling_score": 53,
            "quality_score": 39,
            "safety_score": 23,
            "test_coverage_score": 83,
        },
        "delta": {
            "baseline_only": False,
            "previous_analyzed_at": "2026-01-01T00:00:00Z",
            "added_files": ["app.py"],
            "removed_files": [],
            "new_cycles": [],
            "resolved_cycles": [],
            "new_orphans": [],
            "resolved_orphans": [],
            "new_dead_exports": [],
            "health_delta": 3,
            "added_contracts": [],
            "removed_contracts": [],
            "new_env_keys": ["GH_TOKEN"],
            "new_secrets": ["app.py:9 raw_should_never_leak"],
        },
        "state_models": [
            {
                "session_id": "sess-1",
                "target_id": "app.py",
                "state_count": 3,
                "transition_count": 4,
                "anomaly_count": 0,
                "mermaid": "stateDiagram-v2\n  [*] --> Idle\n  Idle --> Busy\n  Busy --> [*]",
            }
        ],
    }
    base.update(overrides)
    return base


def build_hub(root: Path, projects: list[dict]) -> Path:
    """Materialize a hub. Each project dict: slug, original_path, ir overrides, meta extras."""
    hub = root / "workspaces"
    hub.mkdir(parents=True, exist_ok=True)
    registry = {"schema_version": "0.1.0b", "projects": {}}
    for index, item in enumerate(projects):
        slug = item["slug"]
        key = item.get("key") or f"{index + 1:064x}"
        ir = _ir(slug, **(item.get("ir") or {}))
        directory = hub / slug
        (directory / "reports").mkdir(parents=True, exist_ok=True)
        (directory / "history").mkdir(exist_ok=True)
        meta = {
            "slug": slug,
            "canonical_root_hash": key,
            "original_path": item.get("original_path", f"L:/Projects/{slug}"),
            "hub_fallback": item.get("hub_fallback", False),
            "created_at": "2026-01-01T00:00:00Z",
            "last_analyzed_at": ir["analyzed_at"],
            "languages": ir["languages"],
            "health_score": ir["health"]["overall_score"],
            "health_delta": 0,
            "files_scanned": len(ir["nodes"]),
        }
        (directory / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
        (directory / "reports" / "project_graph_ir.json").write_text(json.dumps(ir), encoding="utf-8")
        (directory / "reports" / "AI_CONTEXT.md").write_text("# ctx\nhello\n", encoding="utf-8")
        (directory / "reports" / "PROJECT_OVERVIEW.md").write_text("# overview\n", encoding="utf-8")
        (directory / "reports" / "index.html").write_text("<!DOCTYPE html><html><body>viewer</body></html>", encoding="utf-8")
        registry["projects"][key] = {
            "slug": slug,
            "original_path": meta["original_path"],
            "created_at": meta["created_at"],
            "last_analyzed_at": meta["last_analyzed_at"],
            "languages": meta["languages"],
            "health_score": meta["health_score"],
            "health_delta": 0,
        }
    (hub / "registry.json").write_text(json.dumps(registry), encoding="utf-8")
    return hub


@pytest.fixture()
def hub_root(tmp_path: Path) -> Path:
    return build_hub(
        tmp_path,
        [
            {"slug": "app-b", "original_path": "L:/Projects/B"},
            {"slug": "app-b-2", "original_path": "L:/Projects/B-copy"},
            {"slug": "app-b-3", "original_path": "L:/Projects/B-third"},
        ],
    )


@pytest.fixture()
def empty_hub(tmp_path: Path) -> Path:
    hub = tmp_path / "empty" / "workspaces"
    hub.mkdir(parents=True)
    return hub


@pytest.fixture()
def api(hub_root: Path):
    from undocy_hub.api import HubApi
    from undocy_hub.hub_paths import HubRoot

    return HubApi(HubRoot(hub_root, "cli", False))


@pytest.fixture()
def empty_api(empty_hub: Path):
    from undocy_hub.api import HubApi
    from undocy_hub.hub_paths import HubRoot

    return HubApi(HubRoot(empty_hub, "cli", False))
