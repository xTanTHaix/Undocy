"""HTTP surface: token gate, containment, headers, method policy."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest
from undocy_hub.server import make_server


@pytest.fixture()
def server(api):
    instance = make_server(api, port=0)
    instance.start()
    yield instance
    instance.stop()


def _get(server, path: str, token: str | None = None) -> tuple[int, bytes, dict]:
    url = f"{server.base_url}{path}"
    if token is not None:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}t={token}"
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


def test_api_requires_token(server):
    status, body, _ = _get(server, "/api/get_hub_status")
    assert status == 403
    assert json.loads(body)["error"] == "forbidden"


def test_api_rejects_wrong_token(server):
    status, _, _ = _get(server, "/api/get_hub_status", token="nope")
    assert status == 403


def test_api_works_with_token(server):
    status, body, headers = _get(server, "/api/get_hub_status", token=server.token)
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True
    assert payload["project_count"] == 3
    assert headers["Content-Type"].startswith("application/json")


def test_list_projects_via_http(server):
    status, body, _ = _get(server, "/api/list_projects", token=server.token)
    assert status == 200
    slugs = [item["slug"] for item in json.loads(body)["projects"]]
    assert slugs == ["app-b", "app-b-2", "app-b-3"]


def test_secret_category_never_leaks(server):
    status, body, _ = _get(
        server, "/api/get_audit?slug=app-b&category=secret_findings&page_size=100", token=server.token
    )
    assert status == 200
    payload = json.loads(body)
    text = body.decode("utf-8")
    assert "LEAK" not in text
    assert all(row["masked_hint"] == "[REDACTED]" for row in payload["items"])


def test_unknown_method_is_rejected(server):
    status, body, _ = _get(server, "/api/__init__", token=server.token)
    assert status == 200
    assert json.loads(body)["ok"] is False


def test_shell_is_served_with_strict_csp(server):
    status, body, headers = _get(server, "/", token=server.token)
    assert status == 200
    assert b"Undocy Hub" in body
    csp = headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "script-src 'self'" in csp
    assert "connect-src 'self'" in csp


def test_static_assets_served(server):
    for path in ["/app.js", "/dom.js", "/tokens.css", "/views/home.js"]:
        status, body, _ = _get(server, path, token=server.token)
        assert status == 200, path
        assert body


def test_static_traversal_blocked(server):
    for path in ["/../hub_app.py", "/..%2f..%2fhub_app.py", "/%2e%2e/hub_app.py", "/sub/../../hub_app.py"]:
        status, _, _ = _get(server, path, token=server.token)
        assert status == 404, path


def test_viewer_asset_served(server):
    status, body, headers = _get(server, "/w/app-b/reports/index.html", token=server.token)
    assert status == 200
    assert b"viewer" in body
    assert b"data-undocy-embed" not in body
    # The viewer keeps inline script/style but is still offline-only.
    assert "unsafe-inline" in headers["Content-Security-Policy"]
    assert "default-src 'none'" in headers["Content-Security-Policy"]


def test_viewer_embed_hides_duplicate_chrome(server):
    status, body, _ = _get(server, "/w/app-b/reports/index.html?embed=1&theme=light", token=server.token)
    assert status == 200
    assert b"data-undocy-embed" in body
    assert b".topbar" in body


def test_viewer_embed_theme_does_not_rewrite_css_selector():
    from undocy_hub.server import _apply_embed_chrome

    sample = (
        b'<!DOCTYPE html><html lang="en" data-theme="dark"><head>'
        b'<style>[data-theme="dark"]{color:#fff}[data-theme="light"]{color:#000}</style>'
        b"</head><body></body></html>"
    )
    dark = _apply_embed_chrome(sample, "dark")
    assert b'<html lang="en" data-theme="dark">' in dark
    assert b'[data-theme="light"]{color:#000}' in dark
    assert dark.count(b'[data-theme="dark"]') == 1

    light = _apply_embed_chrome(sample, "light")
    assert b'<html lang="en" data-theme="light">' in light
    assert b'[data-theme="dark"]{color:#fff}' in light
    assert b'[data-theme="light"]{color:#000}' in light


def test_viewer_blocks_escape(server):
    for path in [
        "/w/app-b/reports/../../../meta.json",
        "/w/app-b/reports/..%2f..%2fmeta.json",
        "/w/../reports/index.html",
        "/w/app-b/reports/../project_graph_ir.json",
    ]:
        status, _, _ = _get(server, path, token=server.token)
        assert status == 404, path


def test_post_is_not_allowed(server):
    url = f"{server.base_url}/api/list_projects?t={server.token}"
    request = urllib.request.Request(url, data=b"{}", method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    assert status == 405


def test_security_headers_present(server):
    _, _, headers = _get(server, "/", token=server.token)
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"


def test_bad_arguments_are_reported_not_crashing(server):
    status, body, _ = _get(server, "/api/get_graph?slug=app-b&limit=notanumber", token=server.token)
    assert status == 200
    payload = json.loads(body)
    assert payload["ok"] is True  # limit falls back to the default


def test_path_not_allowed_for_open_folder(server, tmp_path):
    status, body, _ = _get(server, f"/api/open_folder?path={tmp_path}", token=server.token)
    assert status == 200
    assert json.loads(body)["ok"] is False


def test_get_file_url_allows_contained_paths(tmp_path):
    from conftest import build_hub
    from undocy_hub.api import HubApi
    from undocy_hub.hub_paths import HubRoot

    repo_root = tmp_path / "repo"
    (repo_root / "src").mkdir(parents=True)
    target = repo_root / "src" / "main.py"
    target.write_text("print('ok')\n", encoding="utf-8")

    hub = build_hub(tmp_path, [{"slug": "proj", "original_path": str(repo_root)}])
    api = HubApi(HubRoot(hub, "cli", False))

    for rel in ("src/main.py", r"src\main.py"):
        res = api.get_file_url("proj", rel, line=12)
        assert res["ok"] is True, rel
        assert res["url"].startswith("file:///")
        assert res["url"].endswith("/src/main.py#L12")


def test_get_file_url_blocks_escapes_and_drive_jumps(tmp_path):
    from conftest import build_hub
    from undocy_hub.api import HubApi
    from undocy_hub.hub_paths import HubRoot

    repo_root = tmp_path / "repo"
    repo_root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("outside\n", encoding="utf-8")

    hub = build_hub(tmp_path, [{"slug": "proj", "original_path": str(repo_root)}])
    api = HubApi(HubRoot(hub, "cli", False))

    attacks = [
        "../secret.txt",
        r"..\secret.txt",
        "sub/../../secret.txt",
        "/etc/passwd",
        r"\Windows\win.ini",
        "C:/Windows/win.ini",
        "D:/secret.txt",
        "C:win.ini",
        r"\\server\share\file.txt",
        "src/main.py\x00.txt",
    ]
    for bad in attacks:
        res = api.get_file_url("proj", bad)
        assert res == {"ok": False, "error": "path_not_allowed"}, bad

    link_path = repo_root / "escape.txt"
    try:
        link_path.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks unavailable in this environment")
    assert api.get_file_url("proj", "escape.txt") == {"ok": False, "error": "path_not_allowed"}


def test_i18n_locale_allowlist(server):
    for code in ("en", "th"):
        status, body, headers = _get(server, f"/i18n/{code}.json", token=server.token)
        assert status == 200, code
        assert headers["Content-Type"].startswith("application/json")
        data = json.loads(body)
        assert data["meta"]["code"] == code
        assert "nav" in data and "wiring" in data

    for bad in ("xx.json", "../en.json", "en.txt", "..%2fen.json"):
        status, _, _ = _get(server, f"/i18n/{bad}", token=server.token)
        assert status == 404, bad
