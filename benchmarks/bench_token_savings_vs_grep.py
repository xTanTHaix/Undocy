#!/usr/bin/env python3
"""Measure heuristic token savings of Undocy compact MCP responses vs raw source dumps.

Note: Token counts use the explicit `ceil(utf8_bytes / 4)` heuristic (NOT an exact BPE
tokenizer) so comparisons stay reproducible and dependency-free.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent


def find_mcp_binary() -> Path:
    """Locate the built `undocy-mcp` binary, preferring release builds."""
    exe = "undocy-mcp.exe" if os.name == "nt" else "undocy-mcp"
    for candidate in (
        REPO_ROOT / "target" / "release" / exe,
        REPO_ROOT / "target" / "debug" / exe,
    ):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "undocy-mcp binary not found; build with `cargo build --release -p undocy-mcp`"
    )


def heuristic_tokens(byte_len: int) -> int:
    """Estimate approximate tokens using `ceil(utf8_bytes / 4)`."""
    return (byte_len + 3) // 4


def raw_fixture_bytes(fixture_dir: Path) -> int:
    """Sum UTF-8 byte lengths of all Python/Rust source files inside a fixture."""
    total = 0
    for path in sorted(fixture_dir.rglob("*")):
        if not path.is_file():
            continue
        if any(part in {"target", "__pycache__", ".undocy"} for part in path.parts):
            continue
        if path.suffix in {".py", ".rs"}:
            total += len(path.read_bytes())
    return total


def rpc_call(proc: subprocess.Popen[bytes], payload: dict[str, Any]) -> dict[str, Any]:
    """Send one JSON-RPC 2.0 frame and read its matching response line."""
    assert proc.stdin is not None and proc.stdout is not None
    raw = (json.dumps(payload) + "\n").encode("utf-8")
    proc.stdin.write(raw)
    proc.stdin.flush()
    target_id = payload.get("id")
    while True:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP server closed stdout waiting for id={target_id}")
        msg: dict[str, Any] = json.loads(line.decode("utf-8"))
        if target_id is None or msg.get("id") == target_id:
            return msg


def measure_fixture(
    mcp_bin: Path,
    fixture_dir: Path,
    target_id: str,
    alphabet_override: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Run MCP manifest + compact learn and compare serialized size against raw source."""
    raw_bytes = raw_fixture_bytes(fixture_dir)
    proc = subprocess.Popen(
        [str(mcp_bin)],
        cwd=str(fixture_dir),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        _ = rpc_call(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "capabilities": {}},
            },
        )
        manifest_resp = rpc_call(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "undocy://workspace/manifest"},
            },
        )
        learn_args: dict[str, Any] = {
            "target_id": target_id,
            "query_budget": 2000,
            "oracle": "wp",
            "timeout_ms": 15000,
            "quarantine_mode": "strict",
        }
        if alphabet_override is not None:
            learn_args["alphabet_override"] = alphabet_override
        learn_resp = rpc_call(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "undocy_learn_automaton", "arguments": learn_args},
            },
        )
        manifest_text = manifest_resp["result"]["contents"][0]["text"]
        learn_struct = learn_resp["result"]["structuredContent"]
        learn_text = json.dumps(learn_struct, separators=(",", ":"))
        manifest_bytes = len(manifest_text.encode("utf-8"))
        learn_bytes = len(learn_text.encode("utf-8"))
        total_mcp_bytes = manifest_bytes + learn_bytes
        return {
            "fixture": fixture_dir.name,
            "target_id": target_id,
            "raw_bytes": raw_bytes,
            "raw_est_tokens": heuristic_tokens(raw_bytes),
            "manifest_bytes": manifest_bytes,
            "learn_bytes": learn_bytes,
            "mcp_total_bytes": total_mcp_bytes,
            "mcp_est_tokens": heuristic_tokens(total_mcp_bytes),
            "bytes_ratio_raw_over_mcp": (
                round(raw_bytes / total_mcp_bytes, 3) if total_mcp_bytes > 0 else 0.0
            ),
            "states_count": learn_struct.get("states_count"),
            "converged": learn_struct.get("converged"),
        }
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        proc.wait(timeout=10)


def main() -> int:
    """Execute token/byte comparison benchmark and print structured results."""
    mcp_bin = find_mcp_binary()
    cases: list[tuple[Path, str, list[dict[str, Any]] | None]] = [
        (
            REPO_ROOT / "tests" / "fixtures" / "legacy_py_auth_bug",
            "py:app.py::LegacyAuthApp",
            [
                {"name": "login_user", "entrypoint": "login_user", "tags": ["auth"]},
                {"name": "login_admin_bad", "entrypoint": "login_admin_bad", "tags": ["auth"]},
                {"name": "refresh", "entrypoint": "refresh", "tags": ["mutating"]},
                {
                    "name": "legacy_reset_token",
                    "entrypoint": "legacy_reset_token",
                    "tags": ["mutating"],
                },
                {"name": "admin_panel", "entrypoint": "admin_panel", "tags": ["privileged"]},
                {
                    "name": "logout",
                    "entrypoint": "logout",
                    "tags": ["revoke_auth", "idempotent"],
                },
                {"name": "deep_check", "entrypoint": "deep_check", "tags": ["read_only"]},
            ],
        ),
        (
            REPO_ROOT / "tests" / "fixtures" / "legacy_pyo3_mismatch",
            "py:legacy_py.py::SessionEngine",
            [
                {"name": "login_ok", "entrypoint": "login_ok", "tags": ["auth"]},
                {"name": "refresh", "entrypoint": "refresh", "tags": ["mutating"]},
                {
                    "name": "logout",
                    "entrypoint": "logout",
                    "tags": ["revoke_auth", "idempotent"],
                },
                {"name": "fetch", "entrypoint": "fetch", "tags": ["read_only"]},
            ],
        ),
    ]

    print("=== Undocy Benchmark: MCP Response Size vs Raw Fixture Source ===")
    print(
        f"timestamp={datetime.now(UTC).isoformat()} "
        f"os={platform.system()}-{platform.machine()} "
        f"python={platform.python_version()} "
        f"estimator=ceil(utf8_bytes/4)"
    )
    print(f"binary={mcp_bin}")
    for fixture_dir, target_id, alpha in cases:
        res = measure_fixture(mcp_bin, fixture_dir, target_id, alpha)
        print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
