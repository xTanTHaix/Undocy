#!/usr/bin/env python3
"""Thin zero-dependency Python stdio launcher for the Undocy Pure-Rust MCP server.

Forwards stdin/stdout/stderr directly with zero stdout contamination, forwards
termination signals to the child server, and terminates cleanly on errors.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Final

REPO_ROOT: Final[Path] = Path(__file__).resolve().parent


def _log_err(message: str) -> None:
    """Write diagnostics exclusively to stderr so MCP JSON-RPC stdout stays pure."""
    sys.stderr.write(f"[undocy mcp_bridge] {message}\n")
    sys.stderr.flush()


def find_undocy_mcp_binary() -> list[str]:
    """Locate the compiled `undocy-mcp` binary, preferring release builds and `UNDOCY_MCP_BIN`."""
    override = os.environ.get("UNDOCY_MCP_BIN", "").strip()
    if override:
        override_path = Path(override).expanduser()
        if override_path.is_file():
            return [str(override_path)]
        raise FileNotFoundError(
            f"UNDOCY_MCP_BIN points to missing file: {override_path}"
        )

    is_win = os.name == "nt"
    exe_name = "undocy-mcp.exe" if is_win else "undocy-mcp"
    release_asset = (
        "undocy-mcp-windows-x86_64.exe" if is_win else "undocy-mcp-linux-x86_64"
    )
    platform_target = (
        REPO_ROOT / "target" / "release" / exe_name
        if is_win
        else REPO_ROOT / "target-linux" / "release" / exe_name
    )
    candidates = (
        REPO_ROOT / release_asset,
        REPO_ROOT / "bin" / exe_name,
        REPO_ROOT / "target" / "release" / exe_name,
        platform_target,
        REPO_ROOT / "target" / "debug" / exe_name,
        REPO_ROOT / "target-linux" / "debug" / exe_name,
    )
    for path in candidates:
        if path.is_file():
            return [str(path)]
    on_path = shutil.which("undocy-mcp")
    if on_path:
        return [on_path]
    raise FileNotFoundError(
        "undocy-mcp binary not found. Place the prebuilt binary next to mcp_bridge.py "
        f"(as '{release_asset}' or in 'bin/{exe_name}'), set UNDOCY_MCP_BIN, "
        "add 'undocy-mcp' to PATH, or build from source with: "
        "cargo build --release -p undocy-mcp"
    )


def _terminate_child(proc: subprocess.Popen[bytes]) -> None:
    """Gracefully terminate the child MCP process and escalate if it does not exit."""
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        return
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except OSError as exc:
            _log_err(f"failed to force-kill child process: {exc}")


def main() -> int:
    """Launch `undocy-mcp` with inherited stdio streams and forward OS signals."""
    try:
        cmd = find_undocy_mcp_binary()
    except FileNotFoundError as exc:
        _log_err(str(exc))
        return 1

    if len(sys.argv) > 1:
        cmd.extend(sys.argv[1:])

    try:
        # Preserve raw binary stdio so UTF-8 JSON-RPC bytes never suffer cp874/cp1252 recoding.
        proc: subprocess.Popen[bytes] = subprocess.Popen(
            cmd,
            stdin=sys.stdin.buffer if hasattr(sys.stdin, "buffer") else sys.stdin,
            stdout=sys.stdout.buffer if hasattr(sys.stdout, "buffer") else sys.stdout,
            stderr=sys.stderr.buffer if hasattr(sys.stderr, "buffer") else sys.stderr,
        )
    except OSError as exc:
        _log_err(f"failed to launch {cmd[0]}: {exc}")
        return 126

    interrupted = False

    def _handle_signal(signum: int, _frame: object) -> None:
        nonlocal interrupted
        interrupted = True
        if proc.poll() is None:
            try:
                proc.send_signal(signum)
            except (OSError, ValueError):
                _terminate_child(proc)

    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (OSError, ValueError):
                continue

    try:
        return_code = proc.wait()
    except KeyboardInterrupt:
        interrupted = True
        _terminate_child(proc)
        return_code = 130
    finally:
        if interrupted and proc.poll() is None:
            _terminate_child(proc)

    return int(return_code)


if __name__ == "__main__":
    raise SystemExit(main())