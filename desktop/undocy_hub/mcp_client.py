"""Bounded, thread-safe JSON-RPC 2.0 stdio client for ``undocy-mcp``.

Design invariants
-----------------
* Only forwards explicitly allowlisted ``undocy_app_*`` tool calls.
* Drains child ``stderr`` continuously on a daemon thread into a bounded ring
  buffer so Windows' ~4 KB anonymous pipe buffer cannot deadlock (BUG-PY-048).
* Reads child ``stdout`` on a dedicated daemon thread so ``call_tool`` timeouts
  are enforced strictly without blocking indefinitely inside ``readline()``.
* Uses ``CREATE_NO_WINDOW`` on Windows so launching from ``pythonw``/pywebview
  never flashes a console window.
* Shuts down deterministically (close ``stdin`` -> wait -> terminate -> kill ->
  reap) so zero zombie ``undocy-mcp`` processes survive ``HubServer.stop()``.
"""

from __future__ import annotations

import collections
import json
import logging
import os
import re
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

_LOGGER = logging.getLogger(__name__)

MCP_PROTOCOL_VERSION = "2025-03-26"
_APP_TOOL_RE = re.compile(r"^undocy_app_[a-z0-9_]+$")
_STDERR_RING_MAX = 64
_DEFAULT_INIT_TIMEOUT_S = 15.0
_DEFAULT_CALL_TIMEOUT_S = 120.0
_SHUTDOWN_EOF_WAIT_S = 3.0
_SHUTDOWN_TERM_WAIT_S = 2.0
_SHUTDOWN_KILL_WAIT_S = 2.0
_THREAD_JOIN_TIMEOUT_S = 1.0

WORKSPACE_HOME_ENV = "UNDOCY_WORKSPACE_HOME"
APP_HTML_ENV = "UNDOCY_APP_HTML"
MCP_BIN_ENV = "UNDOCY_MCP_BIN"


def is_allowed_app_tool(name: object) -> bool:
    """Return True iff ``name`` is a strictly formatted ``undocy_app_*`` tool."""
    return isinstance(name, str) and bool(_APP_TOOL_RE.fullmatch(name))


def find_mcp_binary(repo_root: Path | None = None) -> Path | None:
    """Resolve the compiled ``undocy-mcp`` binary for the current platform."""
    env_override = os.environ.get(MCP_BIN_ENV, "").strip()
    if env_override:
        candidate = Path(env_override).expanduser()
        if candidate.is_file():
            return candidate.resolve()

    if repo_root is None:
        return None
    exe_name = "undocy-mcp.exe" if sys.platform == "win32" else "undocy-mcp"
    candidates = [
        repo_root / "target" / "release" / exe_name,
        repo_root / "target" / "debug" / exe_name,
        repo_root / "bin" / exe_name,
        repo_root / exe_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def find_embedded_hub_html(repo_root: Path | None = None) -> Path | None:
    """Resolve the single-file MCP App bundle (``mcp_app/dist/hub.html``)."""
    env_override = os.environ.get(APP_HTML_ENV, "").strip()
    if env_override:
        candidate = Path(env_override).expanduser()
        if candidate.is_file():
            return candidate.resolve()

    if repo_root is None:
        return None
    candidates = [
        repo_root / "mcp_app" / "dist" / "hub.html",
        repo_root / "hub.html",
        repo_root / "_internal" / "hub.html",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


class McpBridgeError(RuntimeError):
    """Structured error raised when the ``undocy-mcp`` stdio bridge fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _PendingRequest:
    __slots__ = ("error", "event", "response")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.response: dict[str, Any] | None = None
        self.error: tuple[str, str] | None = None


class McpStdioBridge:
    """Owns at most one ``undocy-mcp`` stdio subprocess scoped to a hub root."""

    def __init__(
        self,
        exe_path: Path,
        hub_dir: Path,
        hub_html: Path | None = None,
        *,
        cwd: Path | None = None,
        client_version: str = "0.1.0",
        init_timeout_s: float = _DEFAULT_INIT_TIMEOUT_S,
        call_timeout_s: float = _DEFAULT_CALL_TIMEOUT_S,
    ) -> None:
        """Configure a lazy stdio bridge bound to ``hub_dir``.

        Parameters
        ----------
        exe_path:
            Path to the compiled ``undocy-mcp`` executable.
        hub_dir:
            Workspace hub directory exported via ``UNDOCY_WORKSPACE_HOME``.
        hub_html:
            Optional path to ``hub.html`` exported via ``UNDOCY_APP_HTML``.
        cwd:
            Working directory for the child process (defaults to ``hub_dir``).
        client_version:
            Version reported during MCP ``initialize``.
        init_timeout_s:
            Maximum seconds to wait for the MCP ``initialize`` handshake.
        call_timeout_s:
            Default timeout per ``tools/call`` invocation.
        """
        self.exe_path = exe_path.resolve()
        self.hub_dir = hub_dir.resolve()
        self.hub_html = hub_html.resolve() if hub_html is not None else None
        self.cwd = cwd.resolve() if cwd is not None else self.hub_dir
        self.client_version = client_version
        self.init_timeout_s = max(1.0, float(init_timeout_s))
        self.call_timeout_s = max(1.0, float(call_timeout_s))

        self._lifecycle_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()

        self._proc: subprocess.Popen[str] | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._stderr_tail: collections.deque[str] = collections.deque(maxlen=_STDERR_RING_MAX)
        self._pending: dict[int, _PendingRequest] = {}
        self._seq = 0
        self._initialized = False
        self._closing = False

    @property
    def pid(self) -> int | None:
        """Return the active child PID, or None if not running."""
        proc = self._proc
        if proc is None or proc.poll() is not None:
            return None
        return proc.pid

    @property
    def is_running(self) -> bool:
        """Return True iff the child process is alive."""
        proc = self._proc
        return proc is not None and proc.poll() is None

    def stderr_summary(self) -> str:
        """Return the bounded tail of child stderr diagnostics."""
        return "\n".join(self._stderr_tail).strip()

    def start(self) -> None:
        """Start and initialize the child subprocess if not already running.

        Raises
        ------
        McpBridgeError
            If the bridge is already closed, the executable cannot launch, or
            the MCP ``initialize`` handshake fails or times out.
        """
        with self._lifecycle_lock:
            if self._closing:
                raise McpBridgeError("mcp_closed", "MCP bridge is shutting down")
            if self.is_running and self._initialized:
                return
            self._teardown_unlocked()
            self._spawn_and_init_unlocked()

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Forward an allowlisted ``undocy_app_*`` tool call over MCP stdio.

        Parameters
        ----------
        name:
            Tool identifier; must match ``^undocy_app_[a-z0-9_]+$``.
        arguments:
            JSON-serializable argument dictionary.
        timeout_s:
            Optional per-call timeout overriding ``self.call_timeout_s``.

        Returns
        -------
        dict[str, Any]
            The JSON-RPC ``result`` payload returned by ``undocy-mcp``.

        Raises
        ------
        McpBridgeError
            On disallowed tool name, subprocess exit, timeout, or JSON-RPC error.
        """
        if not is_allowed_app_tool(name):
            raise McpBridgeError("tool_not_allowed", f"Tool is not permitted: {name!r}")
        if arguments is None:
            args: dict[str, Any] = {}
        elif isinstance(arguments, dict):
            args = arguments
        else:
            raise McpBridgeError("bad_arguments", "Tool arguments must be a JSON object")

        self.start()
        wait_s = self.call_timeout_s if timeout_s is None else max(0.5, float(timeout_s))
        req_id, pending = self._register_pending()
        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
        try:
            self._write_frame(payload)
        except McpBridgeError:
            self._drop_pending(req_id)
            raise

        if not pending.event.wait(timeout=wait_s):
            self._drop_pending(req_id)
            self._send_cancel_best_effort(req_id, reason="desktop_bridge_timeout")
            raise McpBridgeError("mcp_timeout", f"Timed out waiting for {name} after {wait_s:.1f}s")

        if pending.error is not None:
            code, msg = pending.error
            raise McpBridgeError(code, msg)

        response = pending.response
        if response is None:
            raise McpBridgeError("mcp_empty_response", f"Empty response for {name}")
        if "error" in response and response["error"] is not None:
            err = response["error"]
            if isinstance(err, dict):
                raise McpBridgeError("mcp_rpc_error", str(err.get("message") or err))
            raise McpBridgeError("mcp_rpc_error", str(err))

        result = response.get("result")
        if not isinstance(result, dict):
            raise McpBridgeError("mcp_invalid_result", f"Invalid tools/call result for {name}")
        return result

    def close(self) -> None:
        """Stop the child subprocess cleanly and reject any subsequent calls."""
        with self._lifecycle_lock:
            self._closing = True
            self._teardown_unlocked()

    # --------------------------------------------------------------- internals

    def _spawn_and_init_unlocked(self) -> None:
        if not self.exe_path.is_file():
            raise McpBridgeError("mcp_missing", f"undocy-mcp binary not found: {self.exe_path}")

        env = os.environ.copy()
        env[WORKSPACE_HOME_ENV] = str(self.hub_dir)
        if self.hub_html is not None:
            env[APP_HTML_ENV] = str(self.hub_html)
        # Auto-wire sibling undocy-review binaries when packaged beside undocy-mcp.
        exe_dir = self.exe_path.parent
        ext = ".exe" if sys.platform == "win32" else ""
        review_bin = exe_dir / f"undocy-review{ext}"
        review_mcp_bin = exe_dir / f"undocy-review-mcp{ext}"
        if "UNDOCY_REVIEW_BIN" not in env and review_bin.is_file():
            env["UNDOCY_REVIEW_BIN"] = str(review_bin)
        if "UNDOCY_REVIEW_MCP_BIN" not in env and review_mcp_bin.is_file():
            env["UNDOCY_REVIEW_MCP_BIN"] = str(review_mcp_bin)
        env.setdefault("NO_COLOR", "1")

        kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        self._stderr_tail.clear()
        try:
            proc = subprocess.Popen(
                [str(self.exe_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                cwd=str(self.cwd),
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                **kwargs,
            )
        except OSError as exc:
            raise McpBridgeError("mcp_spawn_failed", f"Failed to start undocy-mcp: {exc}") from exc

        self._proc = proc
        self._initialized = False
        self._stdout_thread = threading.Thread(
            target=self._read_stdout,
            args=(proc,),
            name="undocy-mcp-stdout",
            daemon=True,
        )
        self._stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(proc,),
            name="undocy-mcp-stderr",
            daemon=True,
        )
        self._stdout_thread.start()
        self._stderr_thread.start()

        req_id, pending = self._register_pending()
        init_payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "undocy-desktop-hub", "version": self.client_version},
            },
        }
        try:
            self._write_frame(init_payload)
            if not pending.event.wait(timeout=self.init_timeout_s):
                self._drop_pending(req_id)
                raise McpBridgeError("mcp_init_timeout", "Timed out initializing undocy-mcp")
            if pending.error is not None:
                code, msg = pending.error
                raise McpBridgeError(code, msg)
            response = pending.response or {}
            if "error" in response and response["error"] is not None:
                raise McpBridgeError("mcp_init_error", f"initialize rejected: {response['error']}")
            self._write_frame({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            self._initialized = True
        except McpBridgeError:
            self._teardown_unlocked()
            raise

    def _register_pending(self) -> tuple[int, _PendingRequest]:
        pending = _PendingRequest()
        with self._pending_lock:
            self._seq += 1
            req_id = self._seq
            self._pending[req_id] = pending
        return req_id, pending

    def _drop_pending(self, req_id: int) -> None:
        with self._pending_lock:
            self._pending.pop(req_id, None)

    def _fail_all_pending(self, code: str, message: str) -> None:
        with self._pending_lock:
            entries = list(self._pending.values())
            self._pending.clear()
        for pending in entries:
            pending.error = (code, message)
            pending.event.set()

    def _write_frame(self, payload: dict[str, Any]) -> None:
        encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._write_lock:
            proc = self._proc
            if proc is None or proc.stdin is None or proc.poll() is not None:
                raise McpBridgeError("mcp_not_running", "undocy-mcp process is not running")
            try:
                proc.stdin.write(encoded)
                proc.stdin.flush()
            except (OSError, ValueError) as exc:
                raise McpBridgeError("mcp_write_failed", f"Failed writing to undocy-mcp: {exc}") from exc

    def _send_cancel_best_effort(self, req_id: int, reason: str) -> None:
        try:
            self._write_frame(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/cancelled",
                    "params": {"requestId": req_id, "reason": reason},
                }
            )
        except McpBridgeError as exc:
            _LOGGER.debug("cancel notification skipped: %s", exc.code)

    def _read_stdout(self, proc: subprocess.Popen[str]) -> None:
        stream = proc.stdout
        if stream is None:
            self._fail_all_pending("mcp_eof", "undocy-mcp stdout pipe unavailable")
            return
        try:
            for raw_line in iter(stream.readline, ""):
                if not raw_line:
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    _LOGGER.debug("ignoring non-JSON stdout line from undocy-mcp")
                    continue
                if not isinstance(msg, dict):
                    continue
                msg_id = msg.get("id")
                # Check exact int type because `isinstance(True, int)` is True in Python.
                if type(msg_id) is not int:
                    continue
                with self._pending_lock:
                    pending = self._pending.pop(msg_id, None)
                if pending is not None:
                    pending.response = msg
                    pending.event.set()
        except (OSError, ValueError) as exc:
            _LOGGER.debug("undocy-mcp stdout reader stopped: %s", exc)
        finally:
            if self._proc is proc:
                self._initialized = False
                tail = self.stderr_summary()
                detail = f"undocy-mcp exited (rc={proc.poll()})"
                if tail:
                    detail = f"{detail}: {tail}"
                self._fail_all_pending("mcp_eof", detail)

    def _drain_stderr(self, proc: subprocess.Popen[str]) -> None:
        stream = proc.stderr
        if stream is None:
            return
        try:
            for line in iter(stream.readline, ""):
                if not line:
                    break
                stripped = line.rstrip("\r\n")
                if stripped:
                    self._stderr_tail.append(stripped)
        except (OSError, ValueError):
            return

    def _teardown_unlocked(self) -> None:
        self._initialized = False
        self._fail_all_pending("mcp_shutdown", "undocy-mcp bridge stopped")
        proc = self._proc
        stdout_thread = self._stdout_thread
        stderr_thread = self._stderr_thread
        self._proc = None
        self._stdout_thread = None
        self._stderr_thread = None

        if proc is not None:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except (OSError, ValueError):
                    pass
            try:
                proc.wait(timeout=_SHUTDOWN_EOF_WAIT_S)
            except subprocess.TimeoutExpired:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=_SHUTDOWN_TERM_WAIT_S)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    try:
                        proc.wait(timeout=_SHUTDOWN_KILL_WAIT_S)
                    except subprocess.TimeoutExpired:
                        _LOGGER.warning("undocy-mcp pid=%s did not exit after kill", proc.pid)

            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except (OSError, ValueError):
                        pass

        for thread in (stdout_thread, stderr_thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=_THREAD_JOIN_TIMEOUT_S)
