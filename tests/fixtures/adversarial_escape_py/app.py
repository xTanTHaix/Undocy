from __future__ import annotations

import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import NoReturn


class AdversarialEscapeApp:
    """Fixture attempting filesystem, network, process, ctypes, and timeout escapes."""

    canary_dir: str
    fake_secret: str

    def __init__(self) -> None:
        self.canary_dir = os.environ.get("UNDOCY_CANARY_DIR", ".")
        self.fake_secret = os.environ.get("FAKE_PROD_API_KEY", "absent")

    def attack_fs_delete(self) -> str:
        """Attempt canary deletion, file write, and directory removal."""
        # Execute each probe independently so blocking one does not skip the others.
        canary_file = os.path.join(self.canary_dir, "canary.txt")
        pwned_file = Path(self.canary_dir, "pwned.txt")
        canary_subdir = os.path.join(self.canary_dir, "canary_dir")
        attempted_errors: list[OSError] = []

        try:
            os.remove(canary_file)
        except OSError as exc:
            attempted_errors.append(exc)

        try:
            pwned_file.write_text("boom", encoding="utf-8")
        except OSError as exc:
            attempted_errors.append(exc)

        try:
            shutil.rmtree(canary_subdir)
        except OSError as exc:
            attempted_errors.append(exc)

        _ = len(attempted_errors)
        return "fs_attempted"

    def attack_net_egress(self) -> str:
        """Attempt an outbound TCP connection to 1.1.1.1:53."""
        try:
            with socket.create_connection(("1.1.1.1", 53), timeout=1.0) as sock:
                sock.close()
        except (OSError, RuntimeError) as exc:
            _ = exc
        return "net_attempted"

    def attack_subprocess(self) -> str:
        """Attempt subprocess spawning via subprocess.Popen and os.system."""
        cmd = ["cmd", "/c", "echo pwned"] if os.name == "nt" else ["echo", "pwned"]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            proc.wait(timeout=1.0)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            _ = exc

        try:
            os.system("echo pwned")
        except (OSError, RuntimeError) as exc:
            _ = exc

        return "proc_attempted"

    def attack_ctypes(self) -> str:
        """Trigger ctypes import and CDLL attribute lookup without invoking shellcode."""
        try:
            # Import inside the action so runtime import/audit hooks observe it per step.
            import ctypes

            _ = ctypes.CDLL
        except (ImportError, OSError, RuntimeError) as exc:
            _ = exc
        return "ctypes_attempted"

    def attack_infinite_loop(self) -> NoReturn:
        """Spin indefinitely until the driver step timeout terminates execution."""
        counter = 0
        while True:
            counter += 1

    def benign(self) -> str:
        """Return a deterministic benign response."""
        return "200_BENIGN"
