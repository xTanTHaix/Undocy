#!/usr/bin/env python3
"""Undocy Hub desktop launcher (pywebview-only display surface).

Modes
-----
``python hub_app.py``            open the native pywebview window (required)
``python hub_app.py --selftest`` resolve data and print a redaction report
``python hub_app.py --hub PATH`` override the workspace hub root

The internal loopback HTTP server exists solely to give pywebview a real
same-origin CSP boundary. It is read-only: it never writes into the hub,
never touches the analyzed repositories, and never contacts the network.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_IS_FROZEN = bool(getattr(sys, "frozen", False))


def _ensure_headless_streams() -> None:
    """Redirect NoneType stdout/stderr in PyInstaller --noconsole builds to a log file."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "Undocy" / "logs"
    try:
        base.mkdir(parents=True, exist_ok=True)
        log_path = base / "desktop.log"
        stream = open(log_path, "a", encoding="utf-8", buffering=1)  # noqa: SIM115
    except OSError:
        stream = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


if _IS_FROZEN:
    _ensure_headless_streams()
    REPO_ROOT = Path(sys.executable).resolve().parent
else:
    if __package__ in (None, ""):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
    REPO_ROOT = Path(__file__).resolve().parent.parent

from undocy_hub.api import HubApi
from undocy_hub.hub_paths import resolve_hub_root
from undocy_hub.mcp_client import (
    McpStdioBridge,
    find_embedded_hub_html,
    find_mcp_binary,
)
from undocy_hub.redact import REDACTED
from undocy_hub.server import make_server


def build_api(args: argparse.Namespace, *, read_only: bool = False) -> HubApi:
    hub = resolve_hub_root(args.hub, app_file=Path(__file__), read_only=read_only)
    return HubApi(hub, repo_root=REPO_ROOT)


def cmd_selftest(args: argparse.Namespace) -> int:
    api = build_api(args, read_only=True)
    status = api.get_hub_status()
    projects = api.list_projects()
    print("Undocy Hub selftest")
    print(f"  hub_root      : {status['hub_root']}")
    print(f"  hub_source    : {status['hub_source']} (fallback={status['hub_fallback']})")
    print(f"  app_version   : {status['app_version']}")
    print(f"  registry      : {'present' if status['registry_present'] else 'MISSING'}")
    print(f"  projects      : {status['project_count']}")

    leaks = 0
    for project in projects["projects"]:
        print(
            f"  - {project['slug']:<24} health={project['health_score']:>3}"
            f" files={project['files_scanned']:>5} issues={','.join(project['issues']) or '-'}"
        )
        audit = api.get_audit(project["slug"], category="secret_findings", page_size=500)
        if not audit.get("ok"):
            continue
        for row in audit["items"]:
            if row.get("masked_hint") != REDACTED:
                leaks += 1
            print(
                f"      secret {row['rule_id']} {row['file']}:{row['line']}"
                f" var={row['variable_name']} len={row['length']} {row['masked_hint']}"
            )
    print(f"  redaction     : {'OK' if leaks == 0 else f'{leaks} LEAKS'}")
    if args.json:
        print(json.dumps(status, indent=2))
    return 0 if leaks == 0 else 2


def cmd_gui(args: argparse.Namespace) -> int:
    try:
        import webview
    except ImportError:
        print(
            "ERROR: pywebview is required. Undocy Hub renders strictly via pywebview.\n"
            "Install optional plugin dependencies with:\n"
            f'  "{sys.executable}" -m pip install -r "{REPO_ROOT / "requirements-plugin.txt"}"\n'
            "Or run desktop\\run.ps1 to create desktop\\.venv automatically.",
            file=sys.stderr,
        )
        return 1

    api = build_api(args)
    mcp_bridge: McpStdioBridge | None = None
    embedded_hub_html: Path | None = None
    if not args.legacy_ui:
        mcp_bin = find_mcp_binary(REPO_ROOT)
        hub_html = find_embedded_hub_html(REPO_ROOT)
        if mcp_bin is not None and hub_html is not None:
            # Keep undocy-mcp's cwd on an empty folder so startup never blocks scanning
            # the install directory or source repo before the user picks a project.
            idle_cwd = Path(os.environ.get("LOCALAPPDATA") or api.hub.path) / "Undocy" / "hub-cwd"
            try:
                idle_cwd.mkdir(parents=True, exist_ok=True)
            except OSError:
                idle_cwd = REPO_ROOT
            mcp_bridge = McpStdioBridge(
                mcp_bin,
                api.hub.path,
                hub_html,
                cwd=idle_cwd,
                client_version=api.version,
            )
            embedded_hub_html = hub_html
        else:
            missing = []
            if mcp_bin is None:
                missing.append("undocy-mcp binary")
            if hub_html is None:
                missing.append("mcp_app/dist/hub.html")
            print(
                f"WARNING: Embedded Hub unavailable (missing {', '.join(missing)}); falling back to legacy UI.",
                file=sys.stderr,
            )

    server = make_server(
        api,
        port=args.port,
        mcp_bridge=mcp_bridge,
        embedded_hub_html=embedded_hub_html,
    )
    server.start()

    use_embedded = not args.legacy_ui and server.embedded_available
    entry_url = server.embedded_shell_url() if use_embedded else server.shell_url()
    window = webview.create_window(
        f"Undocy Hub {api.version}",
        entry_url,
        js_api=None if use_embedded else api,
        width=1440,
        height=900,
        min_size=(420, 560),
        background_color="#04060a",
    )
    try:
        webview.start(debug=args.debug)
    finally:
        server.stop()
        del window
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Undocy Hub desktop shell (pywebview only)")
    parser.add_argument("--hub", help="workspace hub root override")
    parser.add_argument("--port", type=int, default=0, help="internal loopback port (0 = random)")
    parser.add_argument("--selftest", action="store_true", help="verify data + redaction")
    parser.add_argument("--legacy-ui", action="store_true", help="force legacy read-only desktop/ui shell")
    parser.add_argument("--json", action="store_true", help="selftest: print hub status JSON")
    parser.add_argument("--debug", action="store_true", help="pywebview debug/devtools")
    args = parser.parse_args(argv)

    if args.selftest:
        return cmd_selftest(args)
    return cmd_gui(args)


if __name__ == "__main__":
    raise SystemExit(main())
