"""Registry/meta/IR tolerance: collisions, corruption, missing artifacts."""

from __future__ import annotations

import json
from pathlib import Path

from undocy_hub.api import HubApi
from undocy_hub.hub_paths import HubRoot
from undocy_hub.registry import (
    ISSUE_IR_CORRUPT,
    ISSUE_IR_MISSING,
    ISSUE_META_CORRUPT,
    ISSUE_META_MISSING,
    ISSUE_SCHEMA_MISMATCH,
    is_safe_slug,
    slug_base,
)


def _api(hub: Path) -> HubApi:
    return HubApi(HubRoot(hub, "cli", False))


def test_collision_suffixes_are_real_slugs(api: HubApi):
    res = api.list_projects()
    assert res["ok"] is True
    slugs = [item["slug"] for item in res["projects"]]
    assert slugs == ["app-b", "app-b-2", "app-b-3"]

    base = next(item for item in res["projects"] if item["slug"] == "app-b")
    second = next(item for item in res["projects"] if item["slug"] == "app-b-2")
    third = next(item for item in res["projects"] if item["slug"] == "app-b-3")

    assert base["slug_base"] == second["slug_base"] == third["slug_base"] == "app-b"
    assert second["duplicate_group"] is True
    assert second["sibling_count"] == 3
    # Real paths stay distinct and visible so the user can tell them apart.
    assert len({base["original_path"], second["original_path"], third["original_path"]}) == 3


def test_slug_base_handles_non_suffixes():
    assert slug_base("app") == "app"
    assert slug_base("app-2") == "app"
    assert slug_base("app-2-beta") == "app-2-beta"
    assert slug_base("my-app") == "my-app"


def test_unsafe_slugs_rejected():
    for bad in ["..", "a/b", "a\\b", "", ".hidden", "-lead", "trail-", "Upper", "sp ace", "under_score"]:
        assert is_safe_slug(bad) is False, bad
    for good in ["app", "app-2", "tauhaulity", "a1"]:
        assert is_safe_slug(good) is True, good


def test_missing_registry_is_empty_not_fatal(empty_api: HubApi):
    res = empty_api.list_projects()
    assert res["ok"] is True
    assert res["project_count"] == 0
    assert res["projects"] == []


def test_corrupt_registry_degrades(hub_root: Path):
    (hub_root / "registry.json").write_text("{not json", encoding="utf-8")
    api = _api(hub_root)
    res = api.list_projects()
    assert res["ok"] is True
    assert res["project_count"] == 0


def test_missing_meta_and_ir_flagged(tmp_path: Path):
    hub = tmp_path / "workspaces"
    (hub / "solo" / "reports").mkdir(parents=True)
    (hub / "registry.json").write_text(
        json.dumps(
            {
                "schema_version": "0.1.0b",
                "projects": {
                    "k1": {
                        "slug": "solo",
                        "original_path": "L:/solo",
                        "created_at": "2026-01-01T00:00:00Z",
                        "last_analyzed_at": "2026-01-01T00:00:00Z",
                        "languages": ["python"],
                        "health_score": 70,
                        "health_delta": None,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    project = _api(hub).list_projects()["projects"][0]
    assert ISSUE_META_MISSING in project["issues"]
    assert ISSUE_IR_MISSING in project["issues"]
    assert project["health_score"] == 70
    assert project["has_ir"] is False


def test_corrupt_meta_and_ir_flagged(tmp_path: Path):
    hub = tmp_path / "workspaces"
    directory = hub / "solo" / "reports"
    directory.mkdir(parents=True)
    (hub / "registry.json").write_text(
        json.dumps(
            {
                "projects": {
                    "k1": {
                        "slug": "solo",
                        "original_path": "L:/solo",
                        "created_at": "",
                        "last_analyzed_at": "",
                        "languages": [],
                        "health_score": 0,
                        "health_delta": None,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    (hub / "solo" / "meta.json").write_text("{{{", encoding="utf-8")
    (directory / "project_graph_ir.json").write_text("not json", encoding="utf-8")

    project = _api(hub).list_projects()["projects"][0]
    assert ISSUE_META_CORRUPT in project["issues"]
    assert ISSUE_IR_CORRUPT in project["issues"]


def test_schema_mismatch_is_reported_not_fatal(api: HubApi):
    project = api.list_projects()["projects"][0]
    assert project["ir_schema_version"] == "0.1.0b"
    assert ISSUE_SCHEMA_MISMATCH not in project["issues"]


def test_schema_mismatch_flag(tmp_path: Path):
    from conftest import build_hub

    hub = build_hub(tmp_path, [{"slug": "old", "ir": {"schema_version": "0.0.9"}}])
    project = _api(hub).list_projects()["projects"][0]
    assert ISSUE_SCHEMA_MISMATCH in project["issues"]
    # Data still renders: the UI must not blank out on a version drift.
    assert project["counts"]["nodes"] == 3


def test_registry_missing_issue_surface(hub_root: Path):
    (hub_root / "registry.json").unlink()
    res = _api(hub_root).list_projects()
    assert res["project_count"] == 0


def test_ir_payload_counts(api: HubApi):
    payload = api.list_projects()["projects"][0]
    counts = payload["counts"]
    assert counts["nodes"] == 3
    assert counts["edges"] == 2
    assert counts["secret_findings"] == 2
    assert counts["entities"] == 1
