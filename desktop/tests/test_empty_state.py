"""Empty-state behaviour: a hub with no projects must explain itself.

The product rule is explicit: never show fake sample projects. When the hub is
empty the UI states `No analyzed projects yet in <HUB_ROOT_PATH>` using the
path resolved at runtime.
"""

from __future__ import annotations

import json

from undocy_hub.api import HubApi
from undocy_hub.hub_paths import HubRoot


def _api(path):
    return HubApi(HubRoot(path, "cli", False))


def test_empty_hub_reports_zero_projects(empty_api: HubApi):
    res = empty_api.list_projects()
    assert res["ok"] is True
    assert res["project_count"] == 0
    assert res["projects"] == []
    assert res["hub_root"]


def test_empty_hub_status_is_clean(empty_api: HubApi):
    status = empty_api.get_hub_status()
    assert status["ok"] is True
    assert status["project_count"] == 0
    assert status["registry_present"] is False
    assert status["redaction_marker"] == "[REDACTED]"


def test_empty_hub_project_lookup_fails_softly(empty_api: HubApi):
    assert empty_api.get_project("anything") == {"ok": False, "error": "not_found", "slug": "anything"}


def test_empty_hub_graph_and_audit_do_not_crash(empty_api: HubApi):
    for call in (
        lambda: empty_api.get_graph("ghost"),
        lambda: empty_api.get_audit("ghost"),
        lambda: empty_api.get_contracts("ghost"),
        lambda: empty_api.get_diff("ghost"),
        lambda: empty_api.get_state_models("ghost"),
        lambda: empty_api.list_reports("ghost"),
    ):
        res = call()
        assert res["ok"] is False
        assert res["error"] in {"ir_missing", "not_found", "slug_unsafe", "ir_corrupt"}


def test_hub_with_only_registry_entry_still_lists(tmp_path):
    hub = tmp_path / "workspaces"
    hub.mkdir(parents=True)
    (hub / "registry.json").write_text(
        json.dumps(
            {
                "schema_version": "0.1.0b",
                "projects": {
                    "a" * 64: {
                        "slug": "solo",
                        "original_path": "L:/solo",
                        "created_at": "2026-01-01T00:00:00Z",
                        "last_analyzed_at": "2026-01-01T00:00:00Z",
                        "languages": ["python"],
                        "health_score": 0,
                        "health_delta": None,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    res = _api(hub).list_projects()
    assert res["project_count"] == 1
    project = res["projects"][0]
    # The card renders but clearly says what is missing.
    assert "meta_missing" in project["issues"]
    assert "ir_missing" in project["issues"]
    assert project["health_score"] == 0
