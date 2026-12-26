"""Embedded Hub bridge tests: auth, allowlist, real undocy-mcp stdio, cleanup, selftest."""

from __future__ import annotations

import ctypes
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

import hub_app
import pytest
from undocy_hub.api import HubApi
from undocy_hub.hub_paths import HubRoot
from undocy_hub.mcp_client import (
    McpBridgeError,
    McpStdioBridge,
    find_embedded_hub_html,
    find_mcp_binary,
    is_allowed_app_tool,
)
from undocy_hub.server import make_server

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
UI_VIEWS = Path(__file__).resolve().parent.parent / "ui" / "views"


def _request(
    url: str,
    *,
    method: str = "GET",
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes, dict[str, str]]:
    data: bytes | None = None
    req_headers = dict(headers or {})
    if isinstance(body, dict):
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        process_query_limited_info = 0x1000
        still_active = 259
        handle = ctypes.windll.kernel32.OpenProcess(process_query_limited_info, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
            return bool(ok and exit_code.value == still_active)
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def test_tool_allowlist():
    for ok_name in (
        "undocy_app_hub_status",
        "undocy_app_studio_overview",
        "undocy_app_generate_badge",
        "undocy_app_save_prefs",
    ):
        assert is_allowed_app_tool(ok_name), ok_name

    for bad_name in (
        "",
        None,
        123,
        "undocy_export_report",
        "undocy_app_",
        "UNDOCY_APP_HUB_STATUS",
        "undocy_app_hub_status/../evil",
        "undocy_app_hub status",
        "initialize",
    ):
        assert not is_allowed_app_tool(bad_name), repr(bad_name)


def test_embedded_shell_and_bundle_security(tmp_path: Path):
    fake_hub = tmp_path / "hub"
    fake_hub.mkdir()
    bundle = tmp_path / "hub.html"
    bundle.write_text("<!doctype html><html><body>stub-bundle</body></html>", encoding="utf-8")

    api = HubApi(HubRoot(fake_hub, "cli", False), repo_root=REPO_ROOT)
    opened: list[str] = []
    server = make_server(
        api,
        port=0,
        embedded_hub_html=bundle,
        open_link_fn=lambda url: (opened.append(url) or True),
    )
    server.start()
    try:
        status, body, headers = _request(f"{server.base_url}/embedded?t={server.token}&lang=th")
        assert status == 200
        assert b"/embedded.js" in body
        csp = headers["Content-Security-Policy"]
        assert "default-src 'none'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "frame-ancestors 'self'" in csp

        # Bundle requires valid session token.
        st_no_tok, _, _ = _request(f"{server.base_url}/embedded-hub.html")
        assert st_no_tok == 403
        st_bad_tok, _, _ = _request(f"{server.base_url}/embedded-hub.html?t=wrong")
        assert st_bad_tok == 403

        st_ok, body_bundle, bundle_headers = _request(
            f"{server.base_url}/embedded-hub.html?t={server.token}"
        )
        assert st_ok == 200
        assert b"stub-bundle" in body_bundle
        assert "object-src 'none'" in bundle_headers["Content-Security-Policy"]
        assert "frame-ancestors 'self'" in bundle_headers["Content-Security-Policy"]

        # /api/mcp_tool rejects missing token, wrong token, bad origin, disallowed tool, missing bridge.
        st, _, _ = _request(
            f"{server.base_url}/api/mcp_tool",
            method="POST",
            body={"name": "undocy_app_hub_status", "arguments": {}},
        )
        assert st == 403

        st, _, _ = _request(
            f"{server.base_url}/api/mcp_tool?t=wrong",
            method="POST",
            body={"name": "undocy_app_hub_status", "arguments": {}},
        )
        assert st == 403

        st, _, _ = _request(
            f"{server.base_url}/api/mcp_tool?t={server.token}",
            method="POST",
            body={"name": "undocy_app_hub_status", "arguments": {}},
            headers={"Origin": "https://evil.example"},
        )
        assert st == 403

        st, _, _ = _request(
            f"{server.base_url}/api/mcp_tool?t={server.token}",
            method="POST",
            body={"name": "undocy_export_report", "arguments": {}},
        )
        assert st == 403

        st, _, _ = _request(
            f"{server.base_url}/api/mcp_tool?t={server.token}",
            method="POST",
            body={"name": "undocy_app_hub_status", "arguments": {}},
        )
        assert st == 503

        # Invalid JSON body rejected cleanly.
        st, _, _ = _request(
            f"{server.base_url}/api/mcp_tool?t={server.token}",
            method="POST",
            body=b"{not-json",
            headers={"Content-Type": "application/json"},
        )
        assert st == 400

        # /api/open_link strictly enforces https/http schemes only.
        for bad_url in (
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://example.com/\r\nbad",
            "",
        ):
            st, _, _ = _request(
                f"{server.base_url}/api/open_link?t={server.token}",
                method="POST",
                body={"url": bad_url},
            )
            assert st == 400, bad_url
        assert opened == []

        st, resp_body, _ = _request(
            f"{server.base_url}/api/open_link?t={server.token}",
            method="POST",
            body={"url": "https://github.com/xTanTHaix/Undocy"},
            headers={"Origin": server.base_url},
        )
        assert st == 200
        assert json.loads(resp_body)["ok"] is True
        assert opened == ["https://github.com/xTanTHaix/Undocy"]
    finally:
        server.stop()


def test_real_mcp_bridge_roundtrip_and_clean_stop(tmp_path: Path):
    mcp_bin = find_mcp_binary(REPO_ROOT)
    hub_html = find_embedded_hub_html(REPO_ROOT)
    if mcp_bin is None or hub_html is None:
        pytest.skip("undocy-mcp binary or mcp_app/dist/hub.html not built")

    temp_hub = tmp_path / "isolated-hub"
    temp_hub.mkdir()
    api = HubApi(HubRoot(temp_hub, "cli", False), repo_root=REPO_ROOT)
    bridge = McpStdioBridge(mcp_bin, temp_hub, hub_html, cwd=REPO_ROOT)
    server = make_server(api, port=0, mcp_bridge=bridge, embedded_hub_html=hub_html)
    server.start()
    child_pid: int | None = None
    try:
        assert server.embedded_available
        st, body, _ = _request(
            f"{server.base_url}/api/mcp_tool?t={server.token}",
            method="POST",
            body={"name": "undocy_app_hub_status", "arguments": {}},
            headers={"Origin": server.base_url},
        )
        assert st == 200
        payload = json.loads(body)
        assert payload["ok"] is True
        sc = payload["result"]["structuredContent"]
        assert sc["ok"] is True
        assert Path(sc["hub_root"]).resolve() == temp_hub.resolve()

        child_pid = bridge.pid
        assert child_pid is not None
        assert _pid_alive(child_pid)

        # Static Save persistence check via real undocy_app_save_prefs -> undocy_app_hub_status.
        st_save, save_body, _ = _request(
            f"{server.base_url}/api/mcp_tool?t={server.token}",
            method="POST",
            body={
                "name": "undocy_app_save_prefs",
                "arguments": {"last_state": {"last_view": "studio", "studio_tab": "files"}},
            },
        )
        assert st_save == 200
        assert json.loads(save_body)["ok"] is True
    finally:
        server.stop()

    assert not bridge.is_running
    if child_pid is not None:
        assert not _pid_alive(child_pid), f"zombie undocy-mcp pid={child_pid} survived server.stop()"

    # Verify ui_prefs.json persisted inside isolated hub across a fresh bridge restart.
    restarted = McpStdioBridge(mcp_bin, temp_hub, hub_html, cwd=REPO_ROOT)
    try:
        res = restarted.call_tool("undocy_app_hub_status", {})
        sc = res["structuredContent"]
        assert sc["ui_prefs"]["last_state"]["last_view"] == "studio"
        assert sc["ui_prefs"]["last_state"]["studio_tab"] == "files"
    finally:
        restarted.close()


def test_mcp_bridge_heavy_stderr_and_timeout(tmp_path: Path):
    """Regression test for BUG-PY-048 (Windows 4 KB stderr pipe deadlock) and call timeout."""
    server_script = tmp_path / "noisy_mcp.py"
    server_script.write_text(
        "import json, sys, time\n"
        "for raw in sys.stdin:\n"
        "    msg = json.loads(raw)\n"
        "    method = msg.get('method')\n"
        "    if method == 'initialize':\n"
        "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'protocolVersion': '2025-03-26'}}) + '\\n')\n"
        "        sys.stdout.flush()\n"
        "    elif method == 'tools/call':\n"
        "        name = msg['params']['name']\n"
        "        if name == 'undocy_app_slow':\n"
        "            time.sleep(5.0)\n"
        "            continue\n"
        "        for i in range(60):\n"
        "            sys.stderr.write('STDERR_PAD_' * 40 + f'{i}\\n')\n"
        "        sys.stderr.flush()\n"
        "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], 'result': {'structuredContent': {'ok': True, 'count': 60}}}) + '\\n')\n"
        "        sys.stdout.flush()\n",
        encoding="utf-8",
    )
    wrapper = tmp_path / "noisy_mcp.cmd" if sys.platform == "win32" else tmp_path / "noisy_mcp.sh"
    if sys.platform == "win32":
        wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{server_script}"\r\n', encoding="utf-8")
    else:
        wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{server_script}"\n', encoding="utf-8")
        wrapper.chmod(0o755)

    bridge = McpStdioBridge(wrapper, tmp_path, cwd=tmp_path, init_timeout_s=5.0, call_timeout_s=5.0)
    try:
        res = bridge.call_tool("undocy_app_noisy", {})
        assert res["structuredContent"]["ok"] is True
        with pytest.raises(McpBridgeError) as exc_info:
            bridge.call_tool("undocy_app_slow", {}, timeout_s=0.6)
        assert exc_info.value.code == "mcp_timeout"
    finally:
        bridge.close()
    assert not bridge.is_running


def test_selftest_remains_read_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    hub_dir = tmp_path / "ro-hub"
    hub_dir.mkdir()
    before = sorted(p.name for p in hub_dir.iterdir())
    rc = hub_app.main(["--selftest", "--hub", str(hub_dir)])
    after = sorted(p.name for p in hub_dir.iterdir())
    out = capsys.readouterr().out
    assert rc == 0
    assert "redaction" in out
    assert before == after == []


def test_legacy_views_use_shared_i18n():
    views = sorted(UI_VIEWS.glob("*.js"))
    assert len(views) == 9
    for view in views:
        text = view.read_text(encoding="utf-8")
        assert 'from "../i18n.js"' in text, f"{view.name} does not import shared i18n helper"
        assert "t(" in text, f"{view.name} never calls t()"
