"""Loopback-only HTTP surface for the Undocy Hub UI.

The server exists for two reasons:

1. ``pywebview`` can load the shell from ``http://127.0.0.1:<port>/`` so the
   browser gets a real origin instead of ``file://`` (this makes the embedded
   report viewer same-origin and lets CSP headers apply).
2. The same surface is usable from a normal browser and from headless tests.

Security posture
----------------
* binds ``127.0.0.1`` only, never ``0.0.0.0``
* random port + unguessable session token required on ``/api/*``
* GET/HEAD only except session-gated POST ``/api/mcp_tool`` and ``/api/open_link``
* every filesystem path is resolved and containment-checked
* report viewer assets get a relaxed CSP that still forbids remote loads
"""

from __future__ import annotations

import json
import logging
import mimetypes
import re
import secrets
import sys
import threading
import webbrowser
from collections.abc import Callable
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .api import HubApi, safe_call
from .mcp_client import McpBridgeError, McpStdioBridge, is_allowed_app_tool
from .reports import resolve_asset


def _resolve_resource_dir(name: str, source_path: Path) -> Path:
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for base in (exe_dir, Path(getattr(sys, "_MEIPASS", exe_dir))):
            candidate = base / name
            if candidate.is_dir():
                return candidate
    return source_path


UI_DIR = _resolve_resource_dir("ui", Path(__file__).resolve().parent.parent / "ui")
I18N_DIR = _resolve_resource_dir("i18n", Path(__file__).resolve().parent.parent.parent / "i18n")
ALLOWED_LOCALES = frozenset({"en", "th"})
_LOGGER = logging.getLogger(__name__)

SHELL_CSP = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "frame-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'self'"
)

# The generated report viewer is a single self-contained file with inline
# <style>/<script>; it must keep working but still cannot reach the network.
VIEWER_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'"
)

# The embedded MCP App (`mcp_app/dist/hub.html`) is a Vite single-file bundle
# that runs inline JS/CSS, WebGPU/Canvas, and optional srcdoc tools (DOCy Code Radar).
# External access is restricted to the user-initiated SoundCloud player origin
# declared in `crates/undocy-mcp/src/mcp_app.rs`.
EMBEDDED_APP_CSP = (
    "default-src 'none'; "
    "script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "frame-src 'self' blob: https://w.soundcloud.com; "
    "connect-src 'self' https://w.soundcloud.com; "
    "media-src 'self' data: blob: https://w.soundcloud.com; "
    "worker-src 'self' blob:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'self'"
)

_MAX_MCP_BODY_BYTES = 4 * 1024 * 1024
_MAX_OPEN_LINK_BODY_BYTES = 8192
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".md": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
}


_EMBED_CSS = (
    b"<style data-undocy-embed>"
    b".topbar,"
    b'.tab-bar [data-tab="health"],'
    b'.tab-bar [data-tab="quality"],'
    b'.tab-bar [data-tab="delta"],'
    b'.tab-bar [data-tab="contracts"],'
    b'.tab-bar [data-tab="states"]'
    b"{display:none!important;}"
    b"</style>"
)


_HTML_THEME_RE = re.compile(rb'(<html\b[^>]*\bdata-theme=")(?:dark|light)(")')


def _apply_embed_chrome(data: bytes, theme: str) -> bytes:
    """Hide redundant viewer chrome and align initial theme when embedded."""
    out = data
    if theme in {"dark", "light"}:
        # Target only the <html> attribute so CSS `[data-theme="light"]` selectors stay intact.
        out = _HTML_THEME_RE.sub(rb"\g<1>" + theme.encode("ascii") + rb"\g<2>", out, count=1)
    needle = b"</head>"
    if needle in out:
        return out.replace(needle, _EMBED_CSS + needle, 1)
    return _EMBED_CSS + out


class HubRequestHandler(BaseHTTPRequestHandler):
    server_version = "UndocyHub"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        return  # keep the console clean; the UI surfaces its own errors

    # ------------------------------------------------------------------ routing

    def do_HEAD(self) -> None:
        self._handle(send_body=False)

    def do_GET(self) -> None:
        self._handle(send_body=True)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        query = parse_qs(parsed.query)
        if path == "/api/mcp_tool":
            self._handle_mcp_tool(query)
        elif path == "/api/open_link":
            self._handle_open_link(query)
        else:
            self._send_json({"ok": False, "error": "method_not_allowed"}, HTTPStatus.METHOD_NOT_ALLOWED)

    def _handle(self, send_body: bool) -> None:
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        query = parse_qs(parsed.query)
        if path.startswith("/api/"):
            self._handle_api(path[len("/api/") :], query, send_body)
        elif path.startswith("/i18n/"):
            self._handle_i18n(path[len("/i18n/") :], send_body)
        elif path.startswith("/w/"):
            self._handle_viewer(path, query, send_body)
        elif path == "/embedded":
            self._handle_static("/embedded.html", send_body)
        elif path == "/embedded-hub.html":
            self._handle_embedded_hub(query, send_body)
        else:
            self._handle_static(path, send_body)

    # ------------------------------------------------------------- embedded mcp

    def _handle_embedded_hub(self, query: dict[str, list[str]], send_body: bool) -> None:
        if not self._token_ok(query):
            self._send_json({"ok": False, "error": "forbidden"}, HTTPStatus.FORBIDDEN, send_body)
            return
        bundle: Path | None = self.server.embedded_hub_html  # type: ignore[attr-defined]
        if bundle is None or not bundle.is_file():
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        self._send_file(bundle, EMBEDDED_APP_CSP, send_body, allow_scripts=True)

    def _handle_mcp_tool(self, query: dict[str, list[str]]) -> None:
        if not self._loopback_origin_ok():
            self._send_json({"ok": False, "error": "forbidden_origin"}, HTTPStatus.FORBIDDEN)
            return
        if not self._token_ok(query):
            self._send_json({"ok": False, "error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return
        payload = self._read_json_body(_MAX_MCP_BODY_BYTES)
        if payload is None:
            return
        name = payload.get("name")
        if not is_allowed_app_tool(name):
            self._send_json({"ok": False, "error": "tool_not_allowed"}, HTTPStatus.FORBIDDEN)
            return
        arguments = payload.get("arguments")
        if arguments is None:
            args: dict[str, Any] = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            self._send_json({"ok": False, "error": "bad_arguments"}, HTTPStatus.BAD_REQUEST)
            return
        bridge: McpStdioBridge | None = self.server.mcp_bridge  # type: ignore[attr-defined]
        if bridge is None:
            self._send_json({"ok": False, "error": "mcp_unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
            return
        try:
            result = bridge.call_tool(str(name), args)
        except McpBridgeError as exc:
            status = (
                HTTPStatus.GATEWAY_TIMEOUT
                if exc.code == "mcp_timeout"
                else HTTPStatus.FORBIDDEN
                if exc.code == "tool_not_allowed"
                else HTTPStatus.BAD_GATEWAY
            )
            self._send_json({"ok": False, "error": exc.code, "detail": exc.message}, status)
            return
        self._send_json({"ok": True, "result": result}, HTTPStatus.OK)

    def _handle_open_link(self, query: dict[str, list[str]]) -> None:
        if not self._loopback_origin_ok():
            self._send_json({"ok": False, "error": "forbidden_origin"}, HTTPStatus.FORBIDDEN)
            return
        if not self._token_ok(query):
            self._send_json({"ok": False, "error": "forbidden"}, HTTPStatus.FORBIDDEN)
            return
        payload = self._read_json_body(_MAX_OPEN_LINK_BODY_BYTES)
        if payload is None:
            return
        raw_url = payload.get("url")
        if not _is_allowed_external_url(raw_url):
            self._send_json({"ok": False, "error": "scheme_not_allowed"}, HTTPStatus.BAD_REQUEST)
            return
        opener: Callable[[str], bool] = self.server.open_link_fn  # type: ignore[attr-defined]
        try:
            opened = bool(opener(str(raw_url)))
        except Exception as exc:  # noqa: BLE001 - OS browser launcher may raise platform errors
            _LOGGER.warning("open_link failed: %s", exc)
            self._send_json({"ok": False, "error": "open_failed"}, HTTPStatus.BAD_GATEWAY)
            return
        self._send_json({"ok": opened}, HTTPStatus.OK if opened else HTTPStatus.BAD_GATEWAY)

    def _loopback_origin_ok(self) -> bool:
        server_port = int(self.server.server_address[1])
        raw_host = (self.headers.get("Host") or "").strip()
        if not raw_host:
            return False
        parsed_host = urlparse(f"http://{raw_host}")
        if parsed_host.hostname not in _LOOPBACK_HOSTS:
            return False
        host_port = parsed_host.port if parsed_host.port is not None else 80
        if host_port != server_port:
            return False
        raw_origin = (self.headers.get("Origin") or "").strip()
        if raw_origin:
            parsed_origin = urlparse(raw_origin)
            if parsed_origin.scheme != "http" or parsed_origin.hostname not in _LOOPBACK_HOSTS:
                return False
            origin_port = parsed_origin.port if parsed_origin.port is not None else 80
            if origin_port != server_port or parsed_origin.netloc.lower() != raw_host.lower():
                return False
        return True

    def _read_json_body(self, max_bytes: int) -> dict[str, Any] | None:
        raw_len = (self.headers.get("Content-Length") or "").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json({"ok": False, "error": "invalid_content_length"}, HTTPStatus.BAD_REQUEST)
            return None
        if length < 0:
            self._send_json({"ok": False, "error": "invalid_content_length"}, HTTPStatus.BAD_REQUEST)
            return None
        if length > max_bytes:
            self._send_json({"ok": False, "error": "payload_too_large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return None
        raw = self.rfile.read(length)
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json({"ok": False, "error": "invalid_json"}, HTTPStatus.BAD_REQUEST)
            return None
        if not isinstance(decoded, dict):
            self._send_json({"ok": False, "error": "invalid_json_object"}, HTTPStatus.BAD_REQUEST)
            return None
        return decoded

    # ---------------------------------------------------------------------- api

    def _handle_api(self, method: str, query: dict[str, list[str]], send_body: bool) -> None:
        if not self._token_ok(query):
            self._send_json({"ok": False, "error": "forbidden"}, HTTPStatus.FORBIDDEN, send_body)
            return
        params = _decode_params(query)
        api: HubApi = self.server.api  # type: ignore[attr-defined]
        payload = safe_call(api, method, params)
        self._send_json(payload, HTTPStatus.OK, send_body)

    def _token_ok(self, query: dict[str, list[str]]) -> bool:
        expected = self.server.token  # type: ignore[attr-defined]
        supplied = (query.get("t") or [""])[0]
        return bool(expected) and secrets.compare_digest(supplied, expected)

    # --------------------------------------------------------------------- i18n

    def _handle_i18n(self, name: str, send_body: bool) -> None:
        if not name.endswith(".json") or "/" in name or "\\" in name:
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        code = name[: -len(".json")]
        if code not in ALLOWED_LOCALES:
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        candidate = (I18N_DIR / f"{code}.json").resolve()
        try:
            inside = candidate.is_relative_to(I18N_DIR.resolve())
        except (OSError, ValueError):
            inside = False
        if not inside or not candidate.is_file():
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        self._send_file(candidate, SHELL_CSP, send_body, allow_scripts=False)

    # ------------------------------------------------------------------- viewer

    def _handle_viewer(self, path: str, query: dict[str, list[str]], send_body: bool) -> None:
        # /w/<slug>/reports/<rel_path>
        parts = path.strip("/").split("/")
        if len(parts) < 4 or parts[0] != "w" or parts[2] != "reports":
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        slug = parts[1]
        rel_path = "/".join(parts[3:])
        api: HubApi = self.server.api  # type: ignore[attr-defined]
        resolved = resolve_asset(api.hub.path, slug, rel_path)
        if resolved is None:
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        embed = (query.get("embed") or [""])[0] == "1"
        raw_theme = (query.get("theme") or [""])[0]
        theme = raw_theme if raw_theme in {"dark", "light"} else ""
        if embed and resolved.suffix.lower() == ".html":
            try:
                data = _apply_embed_chrome(resolved.read_bytes(), theme)
            except OSError:
                self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, send_body)
                return
            self._send_bytes(
                data,
                _CONTENT_TYPES[".html"],
                VIEWER_CSP,
                send_body,
                allow_scripts=True,
            )
            return
        self._send_file(resolved, VIEWER_CSP, send_body, allow_scripts=True)

    # ------------------------------------------------------------------- static

    def _handle_static(self, path: str, send_body: bool) -> None:
        rel = "index.html" if path in {"", "/"} else path.lstrip("/")
        if ".." in rel.replace("\\", "/").split("/"):
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        candidate = (UI_DIR / rel).resolve()
        try:
            inside = candidate.is_relative_to(UI_DIR.resolve())
        except (OSError, ValueError):
            inside = False
        if not inside or not candidate.is_file():
            self._send_error(HTTPStatus.NOT_FOUND, send_body)
            return
        self._send_file(candidate, SHELL_CSP, send_body, allow_scripts=False)

    # -------------------------------------------------------------------- output

    def _send_file(self, path: Path, csp: str, send_body: bool, allow_scripts: bool) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, send_body)
            return
        content_type = _CONTENT_TYPES.get(path.suffix.lower()) or mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self._send_bytes(data, content_type, csp, send_body, allow_scripts=allow_scripts)

    def _send_bytes(
        self,
        data: bytes,
        content_type: str,
        csp: str,
        send_body: bool,
        allow_scripts: bool,
    ) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        if not allow_scripts:
            self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.end_headers()
        if send_body:
            self.wfile.write(data)

    def _send_json(self, payload: Any, status: HTTPStatus, send_body: bool = True) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if send_body:
            self.wfile.write(data)

    def _send_error(self, status: HTTPStatus, send_body: bool = True) -> None:
        self._send_json({"ok": False, "error": status.name.lower()}, status, send_body)


def _decode_params(query: dict[str, list[str]]) -> dict[str, Any]:
    params: dict[str, Any] = {}
    list_keys = {"languages", "statuses"}
    bool_keys = {"runtime_only"}
    int_keys = {"limit", "page", "page_size", "depth", "line"}
    for key, values in query.items():
        if key == "t" or not values:
            continue
        value = values[0]
        if key in list_keys:
            params[key] = [item for item in value.split(",") if item]
        elif key in bool_keys:
            params[key] = value.lower() in {"1", "true", "yes"}
        elif key in int_keys:
            try:
                params[key] = int(value)
            except ValueError:
                continue
        else:
            params[key] = value
    return params


def _is_allowed_external_url(raw: object) -> bool:
    """Permit only plain ``http``/``https`` URLs with no control chars or whitespace."""
    if not isinstance(raw, str) or not raw:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return False
    parsed = urlparse(raw)
    return parsed.scheme in {"https", "http"} and bool(parsed.netloc)


def _default_open_link(url: str) -> bool:
    return webbrowser.open(url, new=2)


class HubServer:
    """Owns the background HTTP thread and optional ``undocy-mcp`` stdio bridge."""

    def __init__(
        self,
        api: HubApi,
        port: int = 0,
        *,
        mcp_bridge: McpStdioBridge | None = None,
        embedded_hub_html: Path | None = None,
        open_link_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self.token = secrets.token_urlsafe(24)
        self.mcp_bridge = mcp_bridge
        self.embedded_hub_html = embedded_hub_html.resolve() if embedded_hub_html is not None else None
        self.httpd = ThreadingHTTPServer(("127.0.0.1", port), HubRequestHandler)
        self.httpd.daemon_threads = True
        self.httpd.api = api  # type: ignore[attr-defined]
        self.httpd.token = self.token  # type: ignore[attr-defined]
        self.httpd.mcp_bridge = mcp_bridge  # type: ignore[attr-defined]
        self.httpd.embedded_hub_html = self.embedded_hub_html  # type: ignore[attr-defined]
        self.httpd.open_link_fn = open_link_fn or _default_open_link  # type: ignore[attr-defined]
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def embedded_available(self) -> bool:
        """Return True iff both the MCP bridge and built ``hub.html`` bundle exist."""
        return (
            self.mcp_bridge is not None
            and self.embedded_hub_html is not None
            and self.embedded_hub_html.is_file()
        )

    def shell_url(self) -> str:
        return f"{self.base_url}/?t={self.token}"

    def embedded_shell_url(self, *, locale: str = "en") -> str:
        safe_locale = locale if locale in ALLOWED_LOCALES else "en"
        return f"{self.base_url}/embedded?t={self.token}&lang={safe_locale}"

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self.httpd.serve_forever, name="undocy-hub-http", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        try:
            if self._thread is not None:
                try:
                    self.httpd.shutdown()
                except OSError as exc:
                    _LOGGER.debug("HTTP server shutdown error: %s", exc)
            try:
                self.httpd.server_close()
            except OSError as exc:
                _LOGGER.debug("HTTP server close error: %s", exc)
        finally:
            self._thread = None
            if self.mcp_bridge is not None:
                self.mcp_bridge.close()


def make_server(
    api: HubApi,
    port: int = 0,
    *,
    mcp_bridge: McpStdioBridge | None = None,
    embedded_hub_html: Path | None = None,
    open_link_fn: Callable[[str], bool] | None = None,
) -> HubServer:
    return HubServer(
        api,
        port=port,
        mcp_bridge=mcp_bridge,
        embedded_hub_html=embedded_hub_html,
        open_link_fn=open_link_fn,
    )


def handler_factory(api: HubApi) -> partial[HubRequestHandler]:
    """Exposed for tests that build a server manually."""
    return partial(HubRequestHandler)
