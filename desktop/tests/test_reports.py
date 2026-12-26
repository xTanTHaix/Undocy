"""Report listing/reading: containment, suffix allowlist, byte ceilings."""

from __future__ import annotations

# Reports live under <slug>/reports and only .md/.txt are readable as text.
from undocy_hub import reports
from undocy_hub.api import HubApi


def test_list_reports_includes_viewer_and_docs(api: HubApi):
    res = api.list_reports("app-b")
    assert res["ok"] is True
    names = {item["name"] for item in res["reports"]}
    assert {"AI_CONTEXT.md", "PROJECT_OVERVIEW.md", "index.html"} <= names


def test_ai_context_ceiling_metadata(api: HubApi):
    res = api.list_reports("app-b")
    ai = next(item for item in res["reports"] if item["name"] == "AI_CONTEXT.md")
    assert ai["ceiling"] == reports.AI_CONTEXT_CEILING
    assert ai["is_ai_context"] is True
    assert ai["over_ceiling"] is False


def test_read_report_returns_text(api: HubApi):
    res = api.read_report("app-b", "AI_CONTEXT.md")
    assert res["ok"] is True
    assert "ctx" in res["text"]
    assert res["is_ai_context"] is True


def test_read_report_rejects_traversal(api: HubApi):
    for bad in ["../meta.json", "..\\meta.json", "/etc/passwd", "sub/dir.md", "..", "."]:
        res = api.read_report("app-b", bad)
        assert res["ok"] is False, bad


def test_read_report_rejects_non_doc_suffixes(api: HubApi):
    for bad in ["project_graph_ir.json", "index.html", "cache.bin"]:
        res = api.read_report("app-b", bad)
        assert res["ok"] is False, bad


def test_read_report_rejects_unsafe_slug(api: HubApi):
    res = api.read_report("../app-b", "AI_CONTEXT.md")
    assert res["ok"] is False


def test_read_report_truncates_large_files(tmp_path, api):
    from conftest import build_hub

    hub = build_hub(tmp_path, [{"slug": "big"}])
    target = hub / "big" / "reports" / "HUGE.md"
    target.write_text("x" * (reports.MAX_REPORT_BYTES + 5000), encoding="utf-8")

    from undocy_hub.api import HubApi
    from undocy_hub.hub_paths import HubRoot

    api = HubApi(HubRoot(hub, "cli", False))
    res = api.read_report("big", "HUGE.md")
    assert res["ok"] is True
    assert res["truncated"] is True
    assert res["bytes_read"] == reports.MAX_REPORT_BYTES


def test_resolve_asset_blocks_escape(api: HubApi):
    assert reports.resolve_asset(api.hub.path, "app-b", "../meta.json") is None
    assert reports.resolve_asset(api.hub.path, "app-b", "/abs/index.html") is None
    assert reports.resolve_asset(api.hub.path, "app-b", "index.html") is not None


def test_resolve_asset_allows_nested_but_contained(tmp_path):
    from conftest import build_hub

    hub = build_hub(tmp_path, [{"slug": "nest"}])
    nested = hub / "nest" / "reports" / "assets"
    nested.mkdir()
    (nested / "x.svg").write_text("<svg/>", encoding="utf-8")
    assert reports.resolve_asset(hub, "nest", "assets/x.svg") is not None
