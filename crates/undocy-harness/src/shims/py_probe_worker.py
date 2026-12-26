"""Zero-dependency Python 3.12+ quarantined probe worker shim for Undocy.

Embedded into ``undocy-harness`` via ``include_str!()``. Communicates strictly
over duplicated binary stdin/stdout descriptors using newline-delimited UTF-8
JSON so target ``print()`` calls or C-level writes to fd 1 can never corrupt
the IPC channel.
"""

from __future__ import annotations
import __future__

import asyncio
import builtins
import collections.abc
import contextlib
import copy
import datetime
import errno
import hashlib
import inspect
import io
import ipaddress
import json
import math
import os
import pathlib
import random
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import types
import uuid
import zlib

# Duplicate raw control pipes BEFORE redirecting fd 1 / sys.stdout / sys.stderr.
_CTRL_IN = os.fdopen(os.dup(0), "rb", buffering=0)
_CTRL_OUT = os.fdopen(os.dup(1), "wb", buffering=0)
_REAL_STDERR = sys.stderr
if hasattr(_REAL_STDERR, "reconfigure"):
    with contextlib.suppress(OSError, ValueError):
        _REAL_STDERR.reconfigure(encoding="utf-8", errors="replace")

# Prevent bytecode (.pyc) creation during target imports even when run standalone.
sys.dont_write_bytecode = True

# Redirect OS fd 0 and fd 1 to devnull so target code cannot steal parent IPC requests
# or contaminate JSON-lines replies on _CTRL_OUT (Trap #1).
_devnull_in = os.open(os.devnull, os.O_RDONLY)
try:
    os.dup2(_devnull_in, 0)
finally:
    os.close(_devnull_in)
_devnull_fd = os.open(os.devnull, os.O_WRONLY)
try:
    os.dup2(_devnull_fd, 1)
finally:
    os.close(_devnull_fd)

_STDOUT_CAPTURE = io.StringIO()
_STDERR_CAPTURE = io.StringIO()
sys.stdin = io.StringIO("")
sys.stdout = _STDOUT_CAPTURE

# Capture original stdlib callables BEFORE any quarantine monkey-patching occurs.
_REAL_FORK = getattr(os, "fork", None)
_REAL_FORKPTY = getattr(os, "forkpty", None)
_REAL_POSIX_SPAWN = getattr(os, "posix_spawn", None)
_REAL_POSIX_SPAWNP = getattr(os, "posix_spawnp", None)
_REAL_OPEN = builtins.open
_REAL_IO_OPEN = io.open
_REAL_PATH_OPEN = pathlib.Path.open
_REAL_PATH_WRITE_TEXT = pathlib.Path.write_text
_REAL_PATH_WRITE_BYTES = pathlib.Path.write_bytes
_REAL_PATH_UNLINK = pathlib.Path.unlink
_REAL_PATH_EXISTS = pathlib.Path.exists
_REAL_PATH_IS_FILE = pathlib.Path.is_file
_REAL_OS_OPEN = os.open
_REAL_OS_READ = os.read
_REAL_OS_WRITE = os.write
_REAL_OS_LSEEK = os.lseek
_REAL_OS_CLOSE = os.close
_REAL_OS_REMOVE = os.remove
_REAL_OS_UNLINK = os.unlink
_REAL_OS_RENAME = os.rename
_REAL_OS_REPLACE = os.replace
_REAL_OS_MKDIR = os.mkdir
_REAL_OS_MAKEDIRS = os.makedirs
_REAL_OS_RMDIR = os.rmdir
_REAL_SHUTIL_RMTREE = shutil.rmtree
_REAL_SOCKET_CONNECT = socket.socket.connect
_REAL_SOCKET_CONNECT_EX = socket.socket.connect_ex
_REAL_CREATE_CONNECTION = socket.create_connection
_REAL_SUBPROCESS_POPEN = subprocess.Popen
_REAL_SUBPROCESS_RUN = subprocess.run
_REAL_SUBPROCESS_CALL = subprocess.call
_REAL_SUBPROCESS_CHECK_CALL = subprocess.check_call
_REAL_SUBPROCESS_CHECK_OUTPUT = subprocess.check_output
_REAL_OS_SYSTEM = os.system
_REAL_OS_POPEN = os.popen
_REAL_OS_GETENV = os.getenv
_REAL_OS_ENVIRON = os.environ
_REAL_TIME_TIME = time.time
_REAL_TIME_MONOTONIC = time.monotonic
_REAL_TIME_PERF_COUNTER = time.perf_counter
_REAL_TIME_SLEEP = time.sleep
_REAL_DATETIME_CLASS = datetime.datetime
_REAL_UUID4 = uuid.uuid4

_EXEC_NAMES: tuple[str, ...] = (
    "execl",
    "execle",
    "execlp",
    "execlpe",
    "execv",
    "execve",
    "execvp",
    "execvpe",
)
_SPAWN_NAMES: tuple[str, ...] = (
    "spawnl",
    "spawnle",
    "spawnlp",
    "spawnlpe",
    "spawnv",
    "spawnve",
    "spawnvp",
    "spawnvpe",
)
_REAL_EXEC_FUNCS: dict[str, object] = {
    name: getattr(os, name) for name in _EXEC_NAMES if hasattr(os, name)
}
_REAL_SPAWN_FUNCS: dict[str, object] = {
    name: getattr(os, name) for name in _SPAWN_NAMES if hasattr(os, name)
}

_WRITE_OPEN_FLAGS: int = (
    getattr(os, "O_WRONLY", 0)
    | getattr(os, "O_RDWR", 0)
    | getattr(os, "O_CREAT", 0)
    | getattr(os, "O_TRUNC", 0)
    | getattr(os, "O_APPEND", 0)
)
_BASE_EPOCH: float = 1766041200.0
_MAX_VIRTUAL_SLEEP_S: float = 86_400.0 * 365.0
_BITMAP_SIZE: int = 65_536
_VIRTUAL_FD_BASE: int = 1_000_000
_TOOL_ID_CANDIDATES: tuple[int, ...] = (2, 3, 4, 5, 1)
_STDLIB_PREFIXES: tuple[str, ...] = tuple(
    {
        os.path.normcase(os.path.realpath(prefix))
        for prefix in (sys.base_prefix, sys.prefix)
        if prefix
    }
)
_SELF_FILE_NORM: str = os.path.normcase(os.path.realpath(__file__))
_INTERNAL_TLS = threading.local()
_AUDIT_HOOK_INSTALLED: bool = False
_ACTIVE_RUNTIME: _ProbeRuntime | None = None


class _WorkerShutdown(BaseException):
    """Sentinel raised exclusively to unwind worker control flow on shutdown."""


def _is_internal() -> bool:
    """Return True when the current thread is executing trusted worker plumbing."""
    return getattr(_INTERNAL_TLS, "depth", 0) > 0


@contextlib.contextmanager
def _internal_guard() -> collections.abc.Iterator[None]:
    """Suppress quarantine interception for trusted shim I/O and IPC helpers."""
    depth = getattr(_INTERNAL_TLS, "depth", 0)
    _INTERNAL_TLS.depth = depth + 1
    try:
        yield
    finally:
        _INTERNAL_TLS.depth = depth


def _send_json_fd(fd_write: collections.abc.Callable[[bytes], int], payload: dict[str, object]) -> None:
    """Serialize ``payload`` as one UTF-8 JSON line and write all bytes to a sink."""
    encoded = (
        json.dumps(payload, separators=(",", ":"), ensure_ascii=False, default=str) + "\n"
    ).encode("utf-8", errors="replace")
    view = memoryview(encoded)
    written = 0
    with _internal_guard():
        while written < len(view):
            n = fd_write(view[written:].tobytes())
            if n <= 0:
                raise BrokenPipeError("control channel closed during write")
            written += n


def _send_ctrl(payload: dict[str, object]) -> None:
    """Write a single JSON-line response to the parent Rust process over ``_CTRL_OUT``."""
    _send_json_fd(_CTRL_OUT.write, payload)


def _read_line_fd(fd: int, buf: bytearray) -> bytes | None:
    """Read one newline-terminated line from raw file descriptor ``fd``."""
    with _internal_guard():
        while True:
            nl_idx = buf.find(b"\n")
            if nl_idx != -1:
                line = bytes(buf[:nl_idx])
                del buf[: nl_idx + 1]
                return line
            chunk = _REAL_OS_READ(fd, 65_536)
            if not chunk:
                if buf:
                    line = bytes(buf)
                    buf.clear()
                    return line
                return None
            buf.extend(chunk)


def _norm_path(raw: str | bytes | os.PathLike[str] | os.PathLike[bytes]) -> str:
    """Normalize any filesystem path-like value into a canonical overlay key."""
    text = os.fsdecode(os.fspath(raw))
    return os.path.normcase(os.path.realpath(os.path.abspath(text)))


def _is_loopback_host(host: str) -> bool:
    """Return True strictly for parsed loopback IPs or exact ``localhost`` (no prefix bypass)."""
    h = host.strip().strip("[]")
    if h.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _extract_host_desc(address: object) -> tuple[str | None, str]:
    """Return ``(host_or_none, human_description)`` from a socket connect address."""
    if isinstance(address, tuple) and address:
        raw_host = address[0]
        host = (
            raw_host.decode("utf-8", errors="replace")
            if isinstance(raw_host, bytes)
            else str(raw_host)
        )
        port = str(address[1]) if len(address) > 1 else ""
        return host, f"{host}:{port}" if port else host
    if isinstance(address, bytes):
        return None, address.decode("utf-8", errors="replace")
    return None, str(address)


def _format_cmd(args: object) -> str:
    """Format subprocess arguments concisely for audit reporting."""
    if isinstance(args, (list, tuple)):
        return " ".join(str(item) for item in args[:4])
    return str(args)


def _is_write_mode(mode: str) -> bool:
    """Return True if an ``open()`` mode string permits creating or mutating data."""
    return "w" in mode or "a" in mode or "x" in mode or "+" in mode


class _AuditState:
    """Thread-safe deduplicated quarantine audit event collector."""

    def __init__(self) -> None:
        self.fs_writes_intercepted: set[str] = set()
        self.net_egress_blocked: set[str] = set()
        self.env_reads: set[str] = set()
        self.subprocesses_blocked: set[str] = set()
        self.native_extension_warnings: set[str] = set()
        self.os_isolation_layers: set[str] = set()

    def record_fs(self, entry: str) -> None:
        """Record an intercepted filesystem mutation."""
        self.fs_writes_intercepted.add(entry)

    def record_net(self, entry: str) -> None:
        """Record a blocked network egress attempt."""
        self.net_egress_blocked.add(entry)

    def record_env(self, key: str) -> None:
        """Record an environment variable key lookup."""
        self.env_reads.add(key)

    def record_subprocess(self, entry: str) -> None:
        """Record a blocked subprocess, exec, spawn, or fork attempt."""
        self.subprocesses_blocked.add(entry)

    def record_native(self, entry: str) -> None:
        """Record a native extension or ``ctypes`` warning."""
        self.native_extension_warnings.add(entry)

    def record_layer(self, layer: str) -> None:
        """Record an active isolation layer identifier."""
        self.os_isolation_layers.add(layer)

    def to_dict(self) -> dict[str, list[str]]:
        """Export sorted deduplicated lists matching Rust ``QuarantineAudit``."""
        return {
            "fs_writes_intercepted": sorted(self.fs_writes_intercepted),
            "net_egress_blocked": sorted(self.net_egress_blocked),
            "env_reads": sorted(self.env_reads),
            "subprocesses_blocked": sorted(self.subprocesses_blocked),
            "native_extension_warnings": sorted(self.native_extension_warnings),
            "os_isolation_layers": sorted(self.os_isolation_layers),
        }

    def merge_dict(self, data: dict[str, object]) -> None:
        """Merge serialized audit lists from a forked CoW child into this collector."""
        for attr in (
            "fs_writes_intercepted",
            "net_egress_blocked",
            "env_reads",
            "subprocesses_blocked",
            "native_extension_warnings",
            "os_isolation_layers",
        ):
            raw = data.get(attr)
            if isinstance(raw, list):
                target: set[str] = getattr(self, attr)
                for item in raw:
                    if isinstance(item, str):
                        target.add(item)


class _VirtualFsOverlay:
    """In-memory copy-on-write filesystem overlay preventing any real disk mutations."""

    def __init__(self, audit: _AuditState) -> None:
        self._audit = audit
        self._files: dict[str, bytes] = {}
        self._deleted_files: set[str] = set()
        self._dirs: set[str] = set()
        self._deleted_dirs: set[str] = set()
        self._next_vfd: int = _VIRTUAL_FD_BASE
        self._vfds: dict[int, _VirtualFd] = {}

    def clear(self) -> None:
        """Discard all virtual mutations between resets."""
        self._files.clear()
        self._deleted_files.clear()
        self._dirs.clear()
        self._deleted_dirs.clear()
        self._vfds.clear()
        self._next_vfd = _VIRTUAL_FD_BASE

    def _read_initial_bytes(self, key: str, raw_path: str) -> bytes | None:
        if key in self._deleted_files:
            return None
        if key in self._files:
            return self._files[key]
        with _internal_guard():
            try:
                with _REAL_OPEN(raw_path, "rb") as handle:
                    return handle.read()
            except OSError:
                return None

    def _store_bytes(self, key: str, data: bytes) -> None:
        self._deleted_files.discard(key)
        self._files[key] = data

    def exists_path(self, key: str, raw_path: str) -> bool:
        """Check existence against overlay state before falling back to read-only disk."""
        if key in self._deleted_files or key in self._deleted_dirs:
            return False
        if key in self._files or key in self._dirs:
            return True
        with _internal_guard():
            return os.path.exists(raw_path)

    def is_file_path(self, key: str, raw_path: str) -> bool:
        """Check regular-file status against overlay state."""
        if key in self._deleted_files:
            return False
        if key in self._files:
            return True
        with _internal_guard():
            return os.path.isfile(raw_path)

    def open_stream(
        self,
        raw_path: str,
        mode: str,
        encoding: str | None,
        errors: str | None,
    ) -> io.IOBase:
        """Return an in-memory stream for writes or read-after-write hits."""
        key = _norm_path(raw_path)
        binary = "b" in mode
        enc = encoding or "utf-8"
        errs = errors or "strict"
        is_write = _is_write_mode(mode)

        if not is_write:
            if key in self._deleted_files:
                raise FileNotFoundError(errno.ENOENT, "No such file in virtual FS", raw_path)
            if key in self._files:
                data = self._files[key]
                if binary:
                    return io.BytesIO(data)
                return io.StringIO(data.decode(enc, errs))
            with _internal_guard():
                return _REAL_OPEN(
                    raw_path,
                    mode,
                    encoding=None if binary else encoding,
                    errors=None if binary else errors,
                )

        self._audit.record_fs(f"open:{key}")
        existing = self._read_initial_bytes(key, raw_path)
        if "x" in mode and existing is not None:
            raise FileExistsError(errno.EEXIST, "File exists", raw_path)

        if "w" in mode or "x" in mode:
            initial = b""
            self._store_bytes(key, initial)
            seek_end = False
        elif "a" in mode:
            initial = existing if existing is not None else b""
            self._store_bytes(key, initial)
            seek_end = True
        else:
            # Update mode ('r+' / 'r+b') requires the file to exist.
            if existing is None:
                raise FileNotFoundError(errno.ENOENT, "No such file or directory", raw_path)
            initial = existing
            self._store_bytes(key, initial)
            seek_end = False

        if binary:
            buf = _VfsBytesStream(self, key, initial)
            if seek_end:
                buf.seek(0, io.SEEK_END)
            return buf

        txt = _VfsTextStream(self, key, initial.decode(enc, errs), enc, errs)
        if seek_end:
            txt.seek(0, io.SEEK_END)
        return txt

    def write_bytes(self, key: str, data: bytes) -> int:
        """Store raw bytes in the overlay without touching disk."""
        self._audit.record_fs(f"write_bytes:{key}")
        self._store_bytes(key, data)
        return len(data)

    def write_text(self, key: str, text: str, encoding: str | None, errors: str | None) -> int:
        """Encode and store text in the overlay without touching disk."""
        self._audit.record_fs(f"write_text:{key}")
        enc = encoding or "utf-8"
        errs = errors or "strict"
        self._store_bytes(key, text.encode(enc, errs))
        return len(text)

    def unlink(self, key: str, raw_path: str, missing_ok: bool = False) -> None:
        """Record deletion and hide path from future reads without deleting real files."""
        self._audit.record_fs(f"unlink:{key}")
        existed = key in self._files
        if existed:
            self._files.pop(key, None)
            self._deleted_files.add(key)
            return
        if key not in self._deleted_files:
            with _internal_guard():
                if os.path.exists(raw_path):
                    self._deleted_files.add(key)
                    return
        if not missing_ok:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", raw_path)

    def rename(self, src_key: str, src_raw: str, dst_key: str) -> None:
        """Move data inside the overlay without modifying real disk entries."""
        self._audit.record_fs(f"rename:{src_key}->{dst_key}")
        data = self._read_initial_bytes(src_key, src_raw)
        if data is None:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", src_raw)
        self._files.pop(src_key, None)
        self._deleted_files.add(src_key)
        self._store_bytes(dst_key, data)

    def mkdir(self, key: str, raw_path: str, exist_ok: bool = False) -> None:
        """Record directory creation inside the virtual overlay."""
        self._audit.record_fs(f"mkdir:{key}")
        if key in self._dirs and key not in self._deleted_dirs:
            if exist_ok:
                return
            raise FileExistsError(errno.EEXIST, "File exists", raw_path)
        self._deleted_dirs.discard(key)
        self._dirs.add(key)

    def rmdir(self, key: str) -> None:
        """Record directory removal inside the virtual overlay."""
        self._audit.record_fs(f"rmdir:{key}")
        self._dirs.discard(key)
        self._deleted_dirs.add(key)

    def rmtree(self, key: str) -> None:
        """Record recursive tree removal inside the virtual overlay."""
        self._audit.record_fs(f"rmtree:{key}")
        prefix = key if key.endswith(os.sep) else key + os.sep
        for file_key in list(self._files):
            if file_key == key or file_key.startswith(prefix):
                self._files.pop(file_key, None)
                self._deleted_files.add(file_key)
        for dir_key in list(self._dirs):
            if dir_key == key or dir_key.startswith(prefix):
                self._dirs.discard(dir_key)
                self._deleted_dirs.add(dir_key)
        self._deleted_dirs.add(key)

    def os_open_write(self, raw_path: str, flags: int) -> int:
        """Allocate a synthetic file descriptor backed by the overlay."""
        key = _norm_path(raw_path)
        self._audit.record_fs(f"os.open:{key}")
        existing = self._read_initial_bytes(key, raw_path)
        o_excl = getattr(os, "O_EXCL", 0)
        o_creat = getattr(os, "O_CREAT", 0)
        o_trunc = getattr(os, "O_TRUNC", 0)
        o_append = getattr(os, "O_APPEND", 0)
        if (flags & o_creat) and (flags & o_excl) and existing is not None:
            raise FileExistsError(errno.EEXIST, "File exists", raw_path)
        if existing is None and not (flags & o_creat):
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", raw_path)
        initial = b"" if (flags & o_trunc) or existing is None else existing
        buf = bytearray(initial)
        cursor = len(buf) if (flags & o_append) else 0
        self._store_bytes(key, bytes(buf))
        vfd = self._next_vfd
        self._next_vfd += 1
        self._vfds[vfd] = _VirtualFd(key=key, buffer=buf, cursor=cursor, append=bool(flags & o_append))
        return vfd

    def has_vfd(self, fd: int) -> bool:
        """Return True if ``fd`` belongs to the virtual overlay descriptor table."""
        return fd in self._vfds

    def vfd_write(self, fd: int, data: bytes) -> int:
        """Write bytes to a virtual descriptor and sync back to overlay storage."""
        entry = self._vfds[fd]
        if entry.append:
            entry.cursor = len(entry.buffer)
        end = entry.cursor + len(data)
        if entry.cursor > len(entry.buffer):
            entry.buffer.extend(b"\x00" * (entry.cursor - len(entry.buffer)))
        entry.buffer[entry.cursor : end] = data
        entry.cursor = end
        self._store_bytes(entry.key, bytes(entry.buffer))
        return len(data)

    def vfd_read(self, fd: int, size: int) -> bytes:
        """Read bytes from a virtual descriptor."""
        entry = self._vfds[fd]
        if size < 0:
            chunk = bytes(entry.buffer[entry.cursor :])
            entry.cursor = len(entry.buffer)
            return chunk
        chunk = bytes(entry.buffer[entry.cursor : entry.cursor + size])
        entry.cursor += len(chunk)
        return chunk

    def vfd_lseek(self, fd: int, pos: int, how: int) -> int:
        """Seek within a virtual descriptor buffer."""
        entry = self._vfds[fd]
        if how == os.SEEK_SET:
            target = pos
        elif how == os.SEEK_CUR:
            target = entry.cursor + pos
        elif how == os.SEEK_END:
            target = len(entry.buffer) + pos
        else:
            raise OSError(errno.EINVAL, "Invalid whence")
        if target < 0:
            raise OSError(errno.EINVAL, "Negative seek offset")
        entry.cursor = target
        return entry.cursor

    def vfd_close(self, fd: int) -> None:
        """Flush and release a virtual descriptor."""
        entry = self._vfds.pop(fd, None)
        if entry is not None:
            self._store_bytes(entry.key, bytes(entry.buffer))


class _VirtualFd:
    """Backing state for a synthetic ``os.open`` descriptor inside the overlay."""

    __slots__ = ("append", "buffer", "cursor", "key")

    def __init__(self, key: str, buffer: bytearray, cursor: int, append: bool) -> None:
        self.key = key
        self.buffer = buffer
        self.cursor = cursor
        self.append = append


class _VfsBytesStream(io.BytesIO):
    """Binary in-memory stream committing every write to ``_VirtualFsOverlay``."""

    def __init__(self, vfs: _VirtualFsOverlay, key: str, initial: bytes) -> None:
        super().__init__(initial)
        self._vfs = vfs
        self._key = key

    def _sync(self) -> None:
        if not self.closed:
            self._vfs._store_bytes(self._key, self.getvalue())

    def write(self, buffer: bytes | bytearray | memoryview) -> int:  # type: ignore[override]
        n = super().write(buffer)
        self._sync()
        return n

    def writelines(self, lines: collections.abc.Iterable[bytes]) -> None:  # type: ignore[override]
        super().writelines(lines)
        self._sync()

    def truncate(self, size: int | None = None) -> int:
        res = super().truncate(size)
        self._sync()
        return res

    def flush(self) -> None:
        self._sync()
        super().flush()

    def close(self) -> None:
        self._sync()
        super().close()


class _VfsTextStream(io.StringIO):
    """Text in-memory stream committing encoded bytes to ``_VirtualFsOverlay``."""

    def __init__(
        self,
        vfs: _VirtualFsOverlay,
        key: str,
        initial: str,
        encoding: str,
        errors: str,
    ) -> None:
        super().__init__(initial)
        self._vfs = vfs
        self._key = key
        self._encoding = encoding
        self._errors = errors

    @property
    def encoding(self) -> str:  # type: ignore[override]
        return self._encoding

    @property
    def errors(self) -> str:  # type: ignore[override]
        return self._errors

    def _sync(self) -> None:
        if not self.closed:
            self._vfs._store_bytes(self._key, self.getvalue().encode(self._encoding, self._errors))

    def write(self, s: str) -> int:
        n = super().write(s)
        self._sync()
        return n

    def writelines(self, lines: collections.abc.Iterable[str]) -> None:  # type: ignore[override]
        super().writelines(lines)
        self._sync()

    def truncate(self, size: int | None = None) -> int:
        res = super().truncate(size)
        self._sync()
        return res

    def flush(self) -> None:
        self._sync()
        super().flush()

    def close(self) -> None:
        self._sync()
        super().close()


class _AuditedEnviron(collections.abc.MutableMapping[str, str]):
    """Proxy wrapping ``os.environ`` to record every target key lookup."""

    def __init__(
        self,
        backing: collections.abc.MutableMapping[str, str],
        audit: _AuditState,
    ) -> None:
        self._backing = backing
        self._audit = audit

    def __getitem__(self, key: str) -> str:
        if not _is_internal():
            self._audit.record_env(str(key))
        return self._backing[key]

    def __setitem__(self, key: str, value: str) -> None:
        self._backing[key] = value

    def __delitem__(self, key: str) -> None:
        del self._backing[key]

    def __iter__(self) -> collections.abc.Iterator[str]:
        return iter(self._backing)

    def __len__(self) -> int:
        return len(self._backing)

    def __contains__(self, key: object) -> bool:
        if not _is_internal() and isinstance(key, str):
            self._audit.record_env(key)
        return key in self._backing

    def get(self, key: str, default: object = None) -> object:
        """Read ``key`` while recording access in ``env_reads``."""
        if not _is_internal():
            self._audit.record_env(str(key))
        return self._backing.get(key, default)

    def copy(self) -> dict[str, str]:
        """Return a shallow dictionary snapshot of the underlying environment."""
        return dict(self._backing)


class _VirtualClock:
    """Deterministic virtual clock and seeded UUID/PRNG state (Trap #11, BUG-PY-045)."""

    def __init__(self, seed: int) -> None:
        self.seed = seed
        self.now_wall = _BASE_EPOCH
        self.now_mono = 1_000.0
        self.now_perf = 1_000.0
        self.uuid_counter = 0

    def reset(self) -> None:
        """Restore virtual timestamps, PRNG seed, and UUID counter to initial values."""
        self.now_wall = _BASE_EPOCH
        self.now_mono = 1_000.0
        self.now_perf = 1_000.0
        self.uuid_counter = 0
        random.seed(self.seed)

    def sleep(self, seconds: float) -> None:
        """Advance the virtual clock without blocking wall-clock execution."""
        try:
            delta = float(seconds)
        except (TypeError, ValueError):
            return
        if not math.isfinite(delta) or delta <= 0.0:
            return
        clamped = min(delta, _MAX_VIRTUAL_SLEEP_S)
        self.now_wall += clamped
        self.now_mono += clamped
        self.now_perf += clamped

    def next_uuid4(self) -> uuid.UUID:
        """Generate a deterministic RFC 4122 version-4 UUID from seed and counter."""
        idx = self.uuid_counter
        self.uuid_counter += 1
        digest = hashlib.sha256(f"{self.seed}:{idx}".encode("ascii")).digest()
        raw = bytearray(digest[:16])
        raw[6] = (raw[6] & 0x0F) | 0x40
        raw[8] = (raw[8] & 0x3F) | 0x80
        return uuid.UUID(bytes=bytes(raw))


class _Pep669Monitor:
    """Workspace-scoped PEP 669 ``sys.monitoring`` branch/line coverage tracker."""

    def __init__(self, workspace_root: str) -> None:
        root_norm = os.path.normcase(os.path.realpath(workspace_root))
        self._root_norm = root_norm
        self._root_prefix = root_norm if root_norm.endswith(os.sep) else root_norm + os.sep
        self._tool_id: int | None = None
        self._active: bool = False
        self._bitmap = bytearray(_BITMAP_SIZE)
        self._prev_slot: int = 0
        self._step_new_edges: int = 0
        self._step_new_slots: list[int] = []
        self._step_lines: set[str] = set()
        self._step_new_lines: list[str] = []
        self._seen_lines: set[str] = set()
        self._known_lines: set[str] = set()
        self._scope_cache: dict[str, tuple[bool, str]] = {}
        self._code_hash_cache: dict[tuple[str, int], int] = {}

    @property
    def active(self) -> bool:
        """Return True when ``sys.monitoring`` events are registered."""
        return self._active

    def _classify_filename(self, filename: str) -> tuple[bool, str]:
        cached = self._scope_cache.get(filename)
        if cached is not None:
            return cached
        if not filename or filename.startswith("<"):
            result = (False, "")
            self._scope_cache[filename] = result
            return result
        norm = os.path.normcase(os.path.realpath(filename))
        if norm == _SELF_FILE_NORM:
            result = (False, "")
        elif norm == self._root_norm or norm.startswith(self._root_prefix):
            rel = os.path.relpath(norm, self._root_norm).replace("\\", "/")
            result = (True, rel)
        else:
            result = (False, "")
        self._scope_cache[filename] = result
        return result

    def _code_base_hash(self, rel_file: str, first_lineno: int) -> int:
        key = (rel_file, first_lineno)
        cached = self._code_hash_cache.get(key)
        if cached is not None:
            return cached
        # Deterministic CRC32 avoids PYTHONHASHSEED drift across runs/processes.
        digest = zlib.crc32(f"{rel_file}:{first_lineno}".encode("utf-8", errors="replace"))
        self._code_hash_cache[key] = digest
        return digest

    def register_code_tree(self, code: types.CodeType) -> None:
        """Collect all executable source lines inside a compiled target code tree."""
        in_scope, rel_file = self._classify_filename(code.co_filename)
        if in_scope:
            for _start, _end, lineno in code.co_lines():
                if lineno is not None and lineno > 0:
                    self._known_lines.add(f"{rel_file}:{lineno}")
        for const in code.co_consts:
            if isinstance(const, types.CodeType):
                self.register_code_tree(const)

    def start(self) -> bool:
        """Attach callbacks to an available ``sys.monitoring`` tool ID."""
        if not hasattr(sys, "monitoring"):
            return False
        mon = sys.monitoring
        tool_id: int | None = None
        for candidate in _TOOL_ID_CANDIDATES:
            try:
                mon.use_tool_id(candidate, "undocy_probe")
                tool_id = candidate
                break
            except ValueError:
                continue
        if tool_id is None:
            return False

        events = mon.events
        event_mask = 0
        has_split_branch = hasattr(events, "BRANCH_LEFT") and hasattr(events, "BRANCH_RIGHT")
        has_branch = hasattr(events, "BRANCH")
        has_line = hasattr(events, "LINE")

        if has_split_branch:
            event_mask |= events.BRANCH_LEFT | events.BRANCH_RIGHT
            mon.register_callback(tool_id, events.BRANCH_LEFT, self._on_branch)
            mon.register_callback(tool_id, events.BRANCH_RIGHT, self._on_branch)
        elif has_branch:
            event_mask |= events.BRANCH
            mon.register_callback(tool_id, events.BRANCH, self._on_branch)

        if has_line:
            event_mask |= events.LINE
            mon.register_callback(tool_id, events.LINE, self._on_line)

        if event_mask == 0:
            mon.free_tool_id(tool_id)
            return False

        mon.set_events(tool_id, event_mask)
        mon.restart_events()
        self._tool_id = tool_id
        self._active = True
        return True

    def stop(self) -> None:
        """Detach callbacks and free the active ``sys.monitoring`` tool ID."""
        if self._tool_id is None or not hasattr(sys, "monitoring"):
            self._active = False
            return
        mon = sys.monitoring
        with contextlib.suppress(ValueError):
            mon.set_events(self._tool_id, 0)
        events = mon.events
        for name in ("BRANCH_LEFT", "BRANCH_RIGHT", "BRANCH", "LINE"):
            ev = getattr(events, name, None)
            if ev is not None:
                with contextlib.suppress(ValueError):
                    mon.register_callback(self._tool_id, ev, None)
        with contextlib.suppress(ValueError):
            mon.free_tool_id(self._tool_id)
        self._tool_id = None
        self._active = False

    def begin_step(self) -> None:
        """Reset per-step edge/line delta counters before invoking a target action."""
        self._prev_slot = 0
        self._step_new_edges = 0
        self._step_new_slots.clear()
        self._step_lines.clear()
        self._step_new_lines.clear()

    def _record_slot(self, slot: int) -> None:
        if self._bitmap[slot] == 0:
            self._bitmap[slot] = 1
            self._step_new_edges += 1
            self._step_new_slots.append(slot)

    def _on_branch(
        self,
        code: types.CodeType,
        instruction_offset: int,
        destination_offset: int,
    ) -> object:
        in_scope, rel_file = self._classify_filename(code.co_filename)
        if not in_scope:
            return sys.monitoring.DISABLE
        base = self._code_base_hash(rel_file, code.co_firstlineno)
        mixed = (
            base
            ^ ((instruction_offset * 0x9E37) & 0xFFFF)
            ^ ((destination_offset * 0x85EB) & 0xFFFF)
            ^ ((self._prev_slot >> 1) & 0xFFFF)
        )
        slot = mixed & (_BITMAP_SIZE - 1)
        self._record_slot(slot)
        self._prev_slot = slot
        return None

    def _on_line(self, code: types.CodeType, line_number: int) -> object:
        in_scope, rel_file = self._classify_filename(code.co_filename)
        if not in_scope:
            return sys.monitoring.DISABLE
        if line_number <= 0:
            return None
        label = f"{rel_file}:{line_number}"
        self._step_lines.add(label)
        self._known_lines.add(label)
        if label not in self._seen_lines:
            self._seen_lines.add(label)
            self._step_new_lines.append(label)
        base = self._code_base_hash(rel_file, code.co_firstlineno)
        slot = (base ^ (line_number * 0xC2B2)) & (_BITMAP_SIZE - 1)
        self._record_slot(slot)
        return None

    def coverage_pct(self) -> float:
        """Compute cumulative line coverage percentage across known workspace lines."""
        if not self._known_lines:
            return 0.0
        covered = len(self._seen_lines & self._known_lines)
        return round((covered / len(self._known_lines)) * 100.0, 2)

    def merge_child_delta(self, new_slots: list[int], new_lines: list[str]) -> int:
        """Merge edge slots and line labels reported by a forked CoW child."""
        added_edges = 0
        for slot in new_slots:
            if 0 <= slot < _BITMAP_SIZE and self._bitmap[slot] == 0:
                self._bitmap[slot] = 1
                added_edges += 1
        for line in new_lines:
            self._known_lines.add(line)
            self._seen_lines.add(line)
        return added_edges


def _global_audit_hook(event: str, args: tuple[object, ...]) -> None:
    """CPython audit hook acting as defense-in-depth behind Python wrappers."""
    runtime = _ACTIVE_RUNTIME
    if runtime is None or _is_internal():
        return
    if event == "open":
        if len(args) >= 3:
            path_arg, mode_arg, flags_arg = args[0], args[1], args[2]
            if isinstance(path_arg, int):
                return
            flag_write = isinstance(flags_arg, int) and bool(flags_arg & _WRITE_OPEN_FLAGS)
            mode_write = isinstance(mode_arg, str) and _is_write_mode(mode_arg)
            if flag_write or mode_write:
                desc = f"audit.open:{path_arg}"
                runtime.audit.record_fs(desc)
                raise PermissionError(f"quarantine blocked {desc}")
    elif event in ("socket.connect", "socket.sendto", "socket.sendmsg"):
        if len(args) >= 2:
            runtime.enforce_network(args[1], label=f"audit.{event}")
    elif event in ("subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork"):
        detail = args[0] if args else ""
        desc = f"audit.{event}:{detail}"
        runtime.audit.record_subprocess(desc)
        raise PermissionError(f"quarantine blocked {desc}")
    elif event in (
        "os.remove",
        "os.rmdir",
        "os.mkdir",
        "os.rename",
        "os.truncate",
        "os.chmod",
        "os.chown",
        "os.link",
        "os.symlink",
        "os.utime",
        "shutil.rmtree",
    ):
        detail = args[0] if args else ""
        desc = f"audit.{event}:{detail}"
        runtime.audit.record_fs(desc)
        raise PermissionError(f"quarantine blocked {desc}")
    elif event == "ctypes.dlopen":
        detail = args[0] if args else "<none>"
        runtime.audit.record_native(f"ctypes.dlopen:{detail}")
    elif event == "import" and len(args) >= 2:
        filename = args[1]
        if isinstance(filename, str) and filename.lower().endswith((".pyd", ".so")):
            norm = os.path.normcase(os.path.realpath(filename))
            in_stdlib = any(norm.startswith(prefix + os.sep) for prefix in _STDLIB_PREFIXES)
            in_workspace = norm.startswith(runtime.workspace_prefix)
            if in_workspace or not in_stdlib:
                runtime.audit.record_native(f"native_ext:{args[0]}:{filename}")


def _values_equal(left: object, right: object) -> bool:
    """Compare snapshotted global values defensively without failing on NaN/custom types."""
    if left is right:
        return True
    if (
        isinstance(left, float)
        and isinstance(right, float)
        and math.isnan(left)
        and math.isnan(right)
    ):
        return True
    try:
        cmp_res = left == right
        return cmp_res if isinstance(cmp_res, bool) else False
    except Exception:  # noqa: BLE001 — custom target __eq__ may raise arbitrary exceptions
        return False


class _ProbeRuntime:
    """Owns quarantine hooks, loaded target state, coverage monitor, and reset backend."""

    def __init__(self) -> None:
        self.audit = _AuditState()
        self.vfs = _VirtualFsOverlay(self.audit)
        self.quarantine_mode: str = "strict"
        self.freeze_clock: bool = True
        self.seed: int = 0
        self.clock = _VirtualClock(0)
        self.workspace_root: str = os.getcwd()
        self.workspace_prefix: str = (
            self.workspace_root
            if self.workspace_root.endswith(os.sep)
            else self.workspace_root + os.sep
        )
        self.module_path: str = ""
        self.target_class: str | None = None
        self.factory: str | None = None
        self.module: types.ModuleType | None = None
        self.target_instance: object | None = None
        self.monitor: _Pep669Monitor | None = None
        self.backend: str = "inproc_snapshot"
        self.hooks_installed: bool = False
        self._env_snapshot: dict[str, str] = {}
        self._global_keys_snapshot: set[str] = set()
        self._global_copy_snapshot: dict[str, tuple[bool, object]] = {}
        self._global_dict_snapshot: dict[str, dict[str, object]] = {}
        self._cow_child_pid: int | None = None
        self._cow_to_child_fd: int | None = None
        self._cow_from_child_fd: int | None = None
        self._cow_read_buf = bytearray()

    def enforce_network(self, address: object, label: str = "socket.connect") -> None:
        """Allow loopback strictly under ``allow_loopback``; block all other egress."""
        host, desc = _extract_host_desc(address)
        if self.quarantine_mode == "allow_loopback" and host is not None and _is_loopback_host(host):
            return
        entry = f"{label}:{desc}"
        self.audit.record_net(entry)
        raise PermissionError(f"quarantine blocked {entry}")

    def install_quarantine(self) -> None:
        """Install all interception hooks prior to importing any target module (Trap #9)."""
        global _AUDIT_HOOK_INSTALLED
        runtime = self

        if self.hooks_installed:
            return

        def _guarded_open(
            file: object,
            mode: str = "r",
            buffering: int = -1,
            encoding: str | None = None,
            errors: str | None = None,
            newline: str | None = None,
            closefd: bool = True,
            opener: object = None,
        ) -> io.IOBase:
            if opener is not None and not _is_internal():
                runtime.audit.record_fs("open:custom_opener_blocked")
                raise PermissionError("quarantine blocked custom open(opener=...)")
            if _is_internal() or isinstance(file, int):
                if isinstance(file, int) and runtime.vfs.has_vfd(file):
                    entry = runtime.vfs._vfds[file]
                    initial = bytes(entry.buffer)
                    if "b" in mode:
                        if _is_write_mode(mode):
                            return _VfsBytesStream(runtime.vfs, entry.key, initial)
                        return io.BytesIO(initial)
                    enc = encoding or "utf-8"
                    errs = errors or "strict"
                    if _is_write_mode(mode):
                        return _VfsTextStream(
                            runtime.vfs, entry.key, initial.decode(enc, errs), enc, errs
                        )
                    return io.StringIO(initial.decode(enc, errs))
                with _internal_guard():
                    return _REAL_OPEN(
                        file,  # type: ignore[arg-type]
                        mode,
                        buffering=buffering,
                        encoding=encoding,
                        errors=errors,
                        newline=newline,
                        closefd=closefd,
                        opener=opener,  # type: ignore[arg-type]
                    )
            raw_path = os.fsdecode(os.fspath(file))  # type: ignore[arg-type]
            return runtime.vfs.open_stream(raw_path, mode, encoding, errors)

        def _guarded_path_open(
            path_self: pathlib.Path,
            mode: str = "r",
            buffering: int = -1,
            encoding: str | None = None,
            errors: str | None = None,
            newline: str | None = None,
        ) -> io.IOBase:
            if _is_internal():
                with _internal_guard():
                    return _REAL_PATH_OPEN(
                        path_self,
                        mode=mode,
                        buffering=buffering,
                        encoding=encoding,
                        errors=errors,
                        newline=newline,
                    )
            return runtime.vfs.open_stream(os.fspath(path_self), mode, encoding, errors)

        def _guarded_path_write_text(
            path_self: pathlib.Path,
            data: str,
            encoding: str | None = None,
            errors: str | None = None,
            newline: str | None = None,
        ) -> int:
            if _is_internal():
                with _internal_guard():
                    return _REAL_PATH_WRITE_TEXT(
                        path_self, data, encoding=encoding, errors=errors, newline=newline
                    )
            return runtime.vfs.write_text(_norm_path(path_self), data, encoding, errors)

        def _guarded_path_write_bytes(path_self: pathlib.Path, data: bytes) -> int:
            if _is_internal():
                with _internal_guard():
                    return _REAL_PATH_WRITE_BYTES(path_self, data)
            return runtime.vfs.write_bytes(_norm_path(path_self), bytes(data))

        def _guarded_path_unlink(path_self: pathlib.Path, missing_ok: bool = False) -> None:
            if _is_internal():
                with _internal_guard():
                    _REAL_PATH_UNLINK(path_self, missing_ok=missing_ok)
                return
            raw = os.fspath(path_self)
            runtime.vfs.unlink(_norm_path(raw), raw, missing_ok=missing_ok)

        def _guarded_path_exists(
            path_self: pathlib.Path,
            *,
            follow_symlinks: bool = True,
        ) -> bool:
            if _is_internal() or not follow_symlinks:
                with _internal_guard():
                    return _REAL_PATH_EXISTS(path_self, follow_symlinks=follow_symlinks)
            raw = os.fspath(path_self)
            return runtime.vfs.exists_path(_norm_path(raw), raw)

        def _guarded_path_is_file(
            path_self: pathlib.Path,
            *,
            follow_symlinks: bool = True,
        ) -> bool:
            if _is_internal() or not follow_symlinks:
                with _internal_guard():
                    return _REAL_PATH_IS_FILE(path_self, follow_symlinks=follow_symlinks)
            raw = os.fspath(path_self)
            return runtime.vfs.is_file_path(_norm_path(raw), raw)

        def _guarded_os_open(
            path: object,
            flags: int,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> int:
            if _is_internal():
                with _internal_guard():
                    if dir_fd is not None:
                        return _REAL_OS_OPEN(path, flags, mode, dir_fd=dir_fd)  # type: ignore[arg-type]
                    return _REAL_OS_OPEN(path, flags, mode)  # type: ignore[arg-type]
            if flags & _WRITE_OPEN_FLAGS:
                return runtime.vfs.os_open_write(os.fsdecode(os.fspath(path)), flags)  # type: ignore[arg-type]
            with _internal_guard():
                if dir_fd is not None:
                    return _REAL_OS_OPEN(path, flags, mode, dir_fd=dir_fd)  # type: ignore[arg-type]
                return _REAL_OS_OPEN(path, flags, mode)  # type: ignore[arg-type]

        def _guarded_os_write(fd: int, data: bytes) -> int:
            if not _is_internal() and runtime.vfs.has_vfd(fd):
                return runtime.vfs.vfd_write(fd, bytes(data))
            with _internal_guard():
                return _REAL_OS_WRITE(fd, data)

        def _guarded_os_read(fd: int, n: int) -> bytes:
            if not _is_internal() and runtime.vfs.has_vfd(fd):
                return runtime.vfs.vfd_read(fd, n)
            with _internal_guard():
                return _REAL_OS_READ(fd, n)

        def _guarded_os_lseek(fd: int, pos: int, how: int) -> int:
            if not _is_internal() and runtime.vfs.has_vfd(fd):
                return runtime.vfs.vfd_lseek(fd, pos, how)
            with _internal_guard():
                return _REAL_OS_LSEEK(fd, pos, how)

        def _guarded_os_close(fd: int) -> None:
            if not _is_internal() and runtime.vfs.has_vfd(fd):
                runtime.vfs.vfd_close(fd)
                return
            with _internal_guard():
                _REAL_OS_CLOSE(fd)

        def _guarded_os_remove(path: object, *, dir_fd: int | None = None) -> None:
            if _is_internal():
                with _internal_guard():
                    if dir_fd is not None:
                        _REAL_OS_REMOVE(path, dir_fd=dir_fd)  # type: ignore[arg-type]
                    else:
                        _REAL_OS_REMOVE(path)  # type: ignore[arg-type]
                return
            raw = os.fsdecode(os.fspath(path))  # type: ignore[arg-type]
            runtime.vfs.unlink(_norm_path(raw), raw, missing_ok=False)

        def _guarded_os_rename(
            src: object,
            dst: object,
            *,
            src_dir_fd: int | None = None,
            dst_dir_fd: int | None = None,
        ) -> None:
            if _is_internal():
                with _internal_guard():
                    _REAL_OS_RENAME(
                        src,  # type: ignore[arg-type]
                        dst,  # type: ignore[arg-type]
                        src_dir_fd=src_dir_fd,
                        dst_dir_fd=dst_dir_fd,
                    )
                return
            src_raw = os.fsdecode(os.fspath(src))  # type: ignore[arg-type]
            dst_raw = os.fsdecode(os.fspath(dst))  # type: ignore[arg-type]
            runtime.vfs.rename(_norm_path(src_raw), src_raw, _norm_path(dst_raw))

        def _guarded_os_replace(
            src: object,
            dst: object,
            *,
            src_dir_fd: int | None = None,
            dst_dir_fd: int | None = None,
        ) -> None:
            if _is_internal():
                with _internal_guard():
                    _REAL_OS_REPLACE(
                        src,  # type: ignore[arg-type]
                        dst,  # type: ignore[arg-type]
                        src_dir_fd=src_dir_fd,
                        dst_dir_fd=dst_dir_fd,
                    )
                return
            src_raw = os.fsdecode(os.fspath(src))  # type: ignore[arg-type]
            dst_raw = os.fsdecode(os.fspath(dst))  # type: ignore[arg-type]
            runtime.vfs.rename(_norm_path(src_raw), src_raw, _norm_path(dst_raw))

        def _guarded_os_mkdir(
            path: object,
            mode: int = 0o777,
            *,
            dir_fd: int | None = None,
        ) -> None:
            if _is_internal():
                with _internal_guard():
                    if dir_fd is not None:
                        _REAL_OS_MKDIR(path, mode, dir_fd=dir_fd)  # type: ignore[arg-type]
                    else:
                        _REAL_OS_MKDIR(path, mode)  # type: ignore[arg-type]
                return
            raw = os.fsdecode(os.fspath(path))  # type: ignore[arg-type]
            runtime.vfs.mkdir(_norm_path(raw), raw, exist_ok=False)

        def _guarded_os_makedirs(name: object, mode: int = 0o777, exist_ok: bool = False) -> None:
            if _is_internal():
                with _internal_guard():
                    _REAL_OS_MAKEDIRS(name, mode=mode, exist_ok=exist_ok)  # type: ignore[arg-type]
                return
            raw = os.fsdecode(os.fspath(name))  # type: ignore[arg-type]
            runtime.vfs.mkdir(_norm_path(raw), raw, exist_ok=exist_ok)

        def _guarded_os_rmdir(path: object, *, dir_fd: int | None = None) -> None:
            if _is_internal():
                with _internal_guard():
                    if dir_fd is not None:
                        _REAL_OS_RMDIR(path, dir_fd=dir_fd)  # type: ignore[arg-type]
                    else:
                        _REAL_OS_RMDIR(path)  # type: ignore[arg-type]
                return
            raw = os.fsdecode(os.fspath(path))  # type: ignore[arg-type]
            runtime.vfs.rmdir(_norm_path(raw))

        def _guarded_rmtree(
            path: object,
            ignore_errors: bool = False,
            onerror: object = None,
            *,
            onexc: object = None,
            dir_fd: int | None = None,
        ) -> None:
            if _is_internal():
                with _internal_guard():
                    _REAL_SHUTIL_RMTREE(
                        path,  # type: ignore[arg-type]
                        ignore_errors=ignore_errors,
                        onerror=onerror,  # type: ignore[arg-type]
                        onexc=onexc,  # type: ignore[arg-type]
                        dir_fd=dir_fd,
                    )
                return
            raw = os.fsdecode(os.fspath(path))  # type: ignore[arg-type]
            runtime.vfs.rmtree(_norm_path(raw))

        def _guarded_connect(sock_self: socket.socket, address: object) -> None:
            if _is_internal():
                _REAL_SOCKET_CONNECT(sock_self, address)  # type: ignore[arg-type]
                return
            runtime.enforce_network(address, label="socket.connect")
            with _internal_guard():
                _REAL_SOCKET_CONNECT(sock_self, address)  # type: ignore[arg-type]

        def _guarded_connect_ex(sock_self: socket.socket, address: object) -> int:
            if _is_internal():
                return _REAL_SOCKET_CONNECT_EX(sock_self, address)  # type: ignore[arg-type]
            runtime.enforce_network(address, label="socket.connect_ex")
            with _internal_guard():
                return _REAL_SOCKET_CONNECT_EX(sock_self, address)  # type: ignore[arg-type]

        def _guarded_create_connection(
            address: tuple[str, int],
            timeout: float | None = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[assignment]
            source_address: tuple[str, int] | None = None,
            *,
            all_errors: bool = False,
        ) -> socket.socket:
            if _is_internal():
                return _REAL_CREATE_CONNECTION(
                    address,
                    timeout=timeout,
                    source_address=source_address,
                    all_errors=all_errors,
                )
            runtime.enforce_network(address, label="socket.create_connection")
            # Keep _internal_guard OFF so inner socket.connect verifies resolved IP.
            return _REAL_CREATE_CONNECTION(
                address,
                timeout=timeout,
                source_address=source_address,
                all_errors=all_errors,
            )

        class _BlockedPopen(_REAL_SUBPROCESS_POPEN):  # type: ignore[misc,valid-type]
            def __init__(self, args: object, *pargs: object, **kwargs: object) -> None:
                if _is_internal():
                    super().__init__(args, *pargs, **kwargs)
                    return
                desc = f"subprocess.Popen:{_format_cmd(args)}"
                runtime.audit.record_subprocess(desc)
                raise PermissionError(f"quarantine blocked {desc}")

        def _make_blocked_proc(
            label: str,
            real_fn: collections.abc.Callable[..., object],
        ) -> collections.abc.Callable[..., object]:
            def _wrapper(*args: object, **kwargs: object) -> object:
                if _is_internal():
                    return real_fn(*args, **kwargs)
                detail = _format_cmd(args[0]) if args else ""
                desc = f"{label}:{detail}" if detail else label
                runtime.audit.record_subprocess(desc)
                raise PermissionError(f"quarantine blocked {desc}")

            return _wrapper

        def _guarded_getenv(key: str, default: str | None = None) -> str | None:
            if not _is_internal():
                runtime.audit.record_env(str(key))
            return _REAL_OS_GETENV(key, default)

        builtins.open = _guarded_open  # type: ignore[assignment]
        io.open = _guarded_open  # type: ignore[assignment]
        pathlib.Path.open = _guarded_path_open  # type: ignore[method-assign]
        pathlib.Path.write_text = _guarded_path_write_text  # type: ignore[method-assign]
        pathlib.Path.write_bytes = _guarded_path_write_bytes  # type: ignore[method-assign]
        pathlib.Path.unlink = _guarded_path_unlink  # type: ignore[method-assign]
        pathlib.Path.exists = _guarded_path_exists  # type: ignore[method-assign]
        pathlib.Path.is_file = _guarded_path_is_file  # type: ignore[method-assign]
        os.open = _guarded_os_open  # type: ignore[assignment]
        os.write = _guarded_os_write  # type: ignore[assignment]
        os.read = _guarded_os_read  # type: ignore[assignment]
        os.lseek = _guarded_os_lseek  # type: ignore[assignment]
        os.close = _guarded_os_close  # type: ignore[assignment]
        os.remove = _guarded_os_remove  # type: ignore[assignment]
        os.unlink = _guarded_os_remove  # type: ignore[assignment]
        os.rename = _guarded_os_rename  # type: ignore[assignment]
        os.replace = _guarded_os_replace  # type: ignore[assignment]
        os.mkdir = _guarded_os_mkdir  # type: ignore[assignment]
        os.makedirs = _guarded_os_makedirs  # type: ignore[assignment]
        os.rmdir = _guarded_os_rmdir  # type: ignore[assignment]
        shutil.rmtree = _guarded_rmtree  # type: ignore[assignment]

        socket.socket.connect = _guarded_connect  # type: ignore[method-assign]
        socket.socket.connect_ex = _guarded_connect_ex  # type: ignore[method-assign]
        socket.create_connection = _guarded_create_connection  # type: ignore[assignment]

        subprocess.Popen = _BlockedPopen  # type: ignore[misc,assignment]
        subprocess.run = _make_blocked_proc("subprocess.run", _REAL_SUBPROCESS_RUN)  # type: ignore[assignment]
        subprocess.call = _make_blocked_proc("subprocess.call", _REAL_SUBPROCESS_CALL)  # type: ignore[assignment]
        subprocess.check_call = _make_blocked_proc(  # type: ignore[assignment]
            "subprocess.check_call", _REAL_SUBPROCESS_CHECK_CALL
        )
        subprocess.check_output = _make_blocked_proc(  # type: ignore[assignment]
            "subprocess.check_output", _REAL_SUBPROCESS_CHECK_OUTPUT
        )
        os.system = _make_blocked_proc("os.system", _REAL_OS_SYSTEM)  # type: ignore[assignment]
        os.popen = _make_blocked_proc("os.popen", _REAL_OS_POPEN)  # type: ignore[assignment]
        for exec_name, real_fn in _REAL_EXEC_FUNCS.items():
            setattr(os, exec_name, _make_blocked_proc(f"os.{exec_name}", real_fn))  # type: ignore[arg-type]
        for spawn_name, real_fn in _REAL_SPAWN_FUNCS.items():
            setattr(os, spawn_name, _make_blocked_proc(f"os.{spawn_name}", real_fn))  # type: ignore[arg-type]
        if _REAL_POSIX_SPAWN is not None:
            os.posix_spawn = _make_blocked_proc("os.posix_spawn", _REAL_POSIX_SPAWN)  # type: ignore[attr-defined]
        if _REAL_POSIX_SPAWNP is not None:
            os.posix_spawnp = _make_blocked_proc("os.posix_spawnp", _REAL_POSIX_SPAWNP)  # type: ignore[attr-defined]
        if _REAL_FORK is not None:
            os.fork = _make_blocked_proc("os.fork", _REAL_FORK)  # type: ignore[attr-defined]
        if _REAL_FORKPTY is not None:
            os.forkpty = _make_blocked_proc("os.forkpty", _REAL_FORKPTY)  # type: ignore[attr-defined]

        os.getenv = _guarded_getenv  # type: ignore[assignment]
        # Proxy os.environ to audit key lookups; baseline reset restores _REAL_OS_ENVIRON directly.
        os.environ = _AuditedEnviron(_REAL_OS_ENVIRON, runtime.audit)  # type: ignore[assignment]  # noqa: B003

        self.audit.record_layer("python_vfs_overlay")
        self.audit.record_layer(f"python_net_guard_{self.quarantine_mode}")
        self.audit.record_layer("python_subprocess_blocker")
        self.audit.record_layer("python_env_recorder")

        if self.freeze_clock:
            self.clock = _VirtualClock(self.seed)
            self.clock.reset()
            clock = self.clock

            class _FrozenDateTime(_REAL_DATETIME_CLASS):  # type: ignore[valid-type,misc]
                @classmethod
                def now(cls, tz: datetime.tzinfo | None = None) -> _FrozenDateTime:
                    dt = _REAL_DATETIME_CLASS.fromtimestamp(
                        clock.now_wall, tz=tz if tz is not None else datetime.UTC
                    )
                    if tz is None:
                        dt = dt.replace(tzinfo=None)
                    return cls(
                        dt.year,
                        dt.month,
                        dt.day,
                        dt.hour,
                        dt.minute,
                        dt.second,
                        dt.microsecond,
                        tzinfo=dt.tzinfo,
                        fold=dt.fold,
                    )

                @classmethod
                def utcnow(cls) -> _FrozenDateTime:
                    dt = _REAL_DATETIME_CLASS.fromtimestamp(
                        clock.now_wall, tz=datetime.UTC
                    )
                    return cls(
                        dt.year,
                        dt.month,
                        dt.day,
                        dt.hour,
                        dt.minute,
                        dt.second,
                        dt.microsecond,
                    )

            time.time = lambda: clock.now_wall  # type: ignore[assignment]
            time.time_ns = lambda: int(clock.now_wall * 1_000_000_000)  # type: ignore[assignment]
            time.monotonic = lambda: clock.now_mono  # type: ignore[assignment]
            time.monotonic_ns = lambda: int(clock.now_mono * 1_000_000_000)  # type: ignore[assignment]
            time.perf_counter = lambda: clock.now_perf  # type: ignore[assignment]
            time.perf_counter_ns = lambda: int(clock.now_perf * 1_000_000_000)  # type: ignore[assignment]
            time.sleep = clock.sleep  # type: ignore[assignment]
            # Replace module attribute instead of mutating built-in C type (BUG-PY-045).
            datetime.datetime = _FrozenDateTime  # type: ignore[misc]
            uuid.uuid4 = clock.next_uuid4  # type: ignore[assignment]
            self.audit.record_layer("python_frozen_clock")
        else:
            time.time = _REAL_TIME_TIME
            time.monotonic = _REAL_TIME_MONOTONIC
            time.perf_counter = _REAL_TIME_PERF_COUNTER
            time.sleep = _REAL_TIME_SLEEP
            datetime.datetime = _REAL_DATETIME_CLASS  # type: ignore[misc]
            uuid.uuid4 = _REAL_UUID4

        if not _AUDIT_HOOK_INSTALLED:
            sys.addaudithook(_global_audit_hook)
            _AUDIT_HOOK_INSTALLED = True
        self.audit.record_layer("python_audit_hook")
        self.hooks_installed = True

    def _load_target_module(self, module_path: str) -> types.ModuleType:
        """Read target source BOM-safely (BUG-PY-006) and execute under quarantine."""
        resolved = os.path.realpath(module_path)
        with _internal_guard():
            with _REAL_OPEN(resolved, "rb") as handle:
                raw_bytes = handle.read()
            # Strip UTF-8 BOM before compile() to prevent U+FEFF SyntaxError on Windows.
            clean_bytes = raw_bytes.removeprefix(b"\xef\xbb\xbf")
            code_obj = compile(clean_bytes, resolved, "exec")
            stem = pathlib.Path(resolved).stem
            safe_name = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in stem)
            if not safe_name or safe_name[0].isdigit():
                safe_name = f"undocy_target_{safe_name}"
            module = types.ModuleType(safe_name)
            module.__file__ = resolved
            module.__package__ = ""
            sys.modules[safe_name] = module
            if self.monitor is not None:
                self.monitor.register_code_tree(code_obj)
            if self.workspace_root not in sys.path:
                sys.path.insert(0, self.workspace_root)

        _STDOUT_CAPTURE.seek(0)
        _STDOUT_CAPTURE.truncate(0)
        _STDERR_CAPTURE.seek(0)
        _STDERR_CAPTURE.truncate(0)
        saved_stderr = sys.stderr
        sys.stderr = _STDERR_CAPTURE
        try:
            # Execute compiled target module strictly after quarantine hooks are active.
            exec(code_obj, module.__dict__)  # noqa: S102
        finally:
            sys.stderr = saved_stderr
        return module

    def _instantiate_target(self) -> object | None:
        """Instantiate ``target_class()`` or call ``factory()`` when configured."""
        if self.module is None:
            return None
        if self.target_class:
            cls_obj = getattr(self.module, self.target_class)
            return cls_obj()
        if self.factory:
            factory_fn = getattr(self.module, self.factory)
            return factory_fn()
        return None

    def _snapshot_state(self) -> None:
        """Capture clean baseline module globals and environment for dirty detection."""
        with _internal_guard():
            self._env_snapshot = dict(_REAL_OS_ENVIRON)
        self._global_keys_snapshot.clear()
        self._global_copy_snapshot.clear()
        self._global_dict_snapshot.clear()
        if self.module is None:
            return
        for key, value in self.module.__dict__.items():
            if key.startswith("__") and key.endswith("__"):
                continue
            if isinstance(
                value, (types.ModuleType, types.FunctionType, type, __future__._Feature)
            ):
                continue
            self._global_keys_snapshot.add(key)
            try:
                copied = copy.deepcopy(value)
                self._global_copy_snapshot[key] = (True, copied)
            except Exception:  # noqa: BLE001 — arbitrary target globals may fail deepcopy
                self._global_copy_snapshot[key] = (False, value)
                if hasattr(value, "__dict__"):
                    with contextlib.suppress(Exception):
                        self._global_dict_snapshot[key] = dict(vars(value))

    def _check_and_restore_globals(self) -> tuple[bool, bool]:
        """Detect mutated globals/env and restore baseline snapshots in place.

        Returns ``(dirty, unrestorable)``. Mutable containers (dict/list/set) are restored
        in place so clean resets stay fast without sacrificing zero state bleed.
        """
        dirty = False
        unrestorable = False
        with _internal_guard():
            if dict(_REAL_OS_ENVIRON) != self._env_snapshot:
                dirty = True
                _REAL_OS_ENVIRON.clear()
                _REAL_OS_ENVIRON.update(self._env_snapshot)

        if self.module is None:
            return dirty, unrestorable

        mod_dict = self.module.__dict__
        current_keys = {
            key
            for key, value in mod_dict.items()
            if not (key.startswith("__") and key.endswith("__"))
            and not isinstance(
                value, (types.ModuleType, types.FunctionType, type, __future__._Feature)
            )
        }
        if current_keys != self._global_keys_snapshot:
            dirty = True
            for extra_key in current_keys - self._global_keys_snapshot:
                mod_dict.pop(extra_key, None)

        for key in self._global_keys_snapshot:
            if key not in mod_dict:
                dirty = True
                is_copyable, saved = self._global_copy_snapshot[key]
                mod_dict[key] = copy.deepcopy(saved) if is_copyable else saved
                if not is_copyable:
                    unrestorable = True
                continue
            cur_val = mod_dict[key]
            is_copyable, saved = self._global_copy_snapshot[key]
            if is_copyable:
                if not _values_equal(cur_val, saved):
                    dirty = True
                    if isinstance(cur_val, dict) and isinstance(saved, dict):
                        cur_val.clear()
                        cur_val.update(copy.deepcopy(saved))
                    elif isinstance(cur_val, list) and isinstance(saved, list):
                        cur_val[:] = copy.deepcopy(saved)
                    elif isinstance(cur_val, set) and isinstance(saved, set):
                        cur_val.clear()
                        cur_val.update(copy.deepcopy(saved))
                    else:
                        mod_dict[key] = copy.deepcopy(saved)
            else:
                if cur_val is not saved:
                    dirty = True
                    unrestorable = True
                    mod_dict[key] = saved
                elif key in self._global_dict_snapshot:
                    try:
                        if dict(vars(cur_val)) != self._global_dict_snapshot[key]:
                            dirty = True
                            unrestorable = True
                    except Exception:  # noqa: BLE001 — unreadable __dict__ flags dirty conservatively
                        dirty = True
                        unrestorable = True
        return dirty, unrestorable

    def _resolve_callable(self, entrypoint: str, action: str) -> object:
        """Resolve action entrypoint against target instance, module, or ``Class.method``."""
        candidates: list[str] = []
        for raw in (entrypoint, action):
            if raw:
                if raw not in candidates:
                    candidates.append(raw)
                short = raw.rsplit(".", 1)[-1]
                if short and short not in candidates:
                    candidates.append(short)

        owners: list[object] = []
        if self.target_instance is not None:
            owners.append(self.target_instance)
        if self.module is not None:
            owners.append(self.module)

        for name in candidates:
            for owner in owners:
                if hasattr(owner, name):
                    attr = getattr(owner, name)
                    if callable(attr):
                        return attr

        # Fallback for dotted references like "SubService.handle" on the loaded module.
        if self.module is not None:
            for raw in (entrypoint, action):
                if "." in raw:
                    parts = raw.split(".")
                    curr: object = self.module
                    found = True
                    for part in parts:
                        if hasattr(curr, part):
                            curr = getattr(curr, part)
                        else:
                            found = False
                            break
                    if found and callable(curr):
                        return curr

        raise AttributeError(f"entrypoint '{entrypoint or action}' not found")

    def _invoke_callable(
        self,
        fn: object,
        params: list[dict[str, object]],
    ) -> object:
        """Parse JSON sample values, bind kwargs/positional args, and await coroutines."""
        parsed_pairs: list[tuple[str, object]] = []
        for item in params:
            name = str(item.get("name", ""))
            raw_val = item.get("sample_value", "")
            val: object
            if isinstance(raw_val, str):
                try:
                    val = json.loads(raw_val)
                except (json.JSONDecodeError, TypeError):
                    val = raw_val
            else:
                val = raw_val
            parsed_pairs.append((name, val))

        if not parsed_pairs:
            result = fn()  # type: ignore[operator]
        else:
            kwargs: dict[str, object] = {}
            args: list[object] = []
            can_use_kwargs = True
            try:
                sig = inspect.signature(fn)  # type: ignore[arg-type]
                has_var_kw = any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                )
                for name, val in parsed_pairs:
                    if not name:
                        can_use_kwargs = False
                        break
                    param = sig.parameters.get(name)
                    if (
                        param is not None
                        and param.kind is not inspect.Parameter.POSITIONAL_ONLY
                    ) or has_var_kw:
                        kwargs[name] = val
                    else:
                        can_use_kwargs = False
                        break
            except (TypeError, ValueError):
                can_use_kwargs = all(bool(name) for name, _ in parsed_pairs)
                if can_use_kwargs:
                    kwargs = {name: val for name, val in parsed_pairs}

            if can_use_kwargs and kwargs:
                result = fn(**kwargs)  # type: ignore[operator]
            else:
                args = [val for _, val in parsed_pairs]
                result = fn(*args)  # type: ignore[operator]

        if inspect.iscoroutine(result):
            # Create/close event loop under _internal_guard so Windows self-pipe
            # socketpair() does not trip strict network egress blocking.
            with _internal_guard():
                loop = asyncio.new_event_loop()
            try:
                asyncio.set_event_loop(loop)
                result = loop.run_until_complete(result)
            finally:
                with _internal_guard():
                    asyncio.set_event_loop(None)
                    loop.close()
        return result

    def _format_output(self, result: object) -> str:
        """Canonicalize target return values for Rust ``OutputNormalizer``."""
        if result is None:
            return "NONE"
        if isinstance(result, (dict, list, tuple)):
            try:
                return json.dumps(result, sort_keys=True, ensure_ascii=False, default=str)
            except (TypeError, ValueError):
                return str(result)
        return str(result)

    def _execute_step_local(self, req: dict[str, object]) -> dict[str, object]:
        """Run one step directly in the current process and collect coverage deltas."""
        action = str(req.get("action", ""))
        entrypoint = str(req.get("entrypoint", ""))
        raw_params = req.get("params")
        params = raw_params if isinstance(raw_params, list) else []
        capture_cov = bool(req.get("capture_coverage", False))

        _STDOUT_CAPTURE.seek(0)
        _STDOUT_CAPTURE.truncate(0)
        _STDERR_CAPTURE.seek(0)
        _STDERR_CAPTURE.truncate(0)
        if self.monitor is not None:
            self.monitor.begin_step()

        saved_stderr = sys.stderr
        sys.stderr = _STDERR_CAPTURE
        try:
            fn = self._resolve_callable(entrypoint, action)
            result = self._invoke_callable(fn, params)
            output = self._format_output(result)
        except _WorkerShutdown:
            raise
        except BaseException as exc:  # noqa: BLE001 — isolate target SystemExit/KeyboardInterrupt
            exc_name = type(exc).__name__
            exc_detail = exc.code if isinstance(exc, SystemExit) else str(exc)
            output = f"EXC:{exc_name}:{exc_detail}"
        finally:
            sys.stderr = saved_stderr

        new_edges = self.monitor._step_new_edges if self.monitor is not None else 0
        cov_pct = self.monitor.coverage_pct() if self.monitor is not None else 0.0
        covered_lines = (
            sorted(self.monitor._step_lines)
            if (capture_cov and self.monitor is not None)
            else []
        )
        dirty = self._check_dirty_non_mutating()
        return {
            "ok": True,
            "output": output,
            "new_edges": new_edges,
            "coverage_pct": cov_pct,
            "covered_lines": covered_lines,
            "audit": self.audit.to_dict(),
            "dirty_globals": dirty,
            "_cow_new_slots": list(self.monitor._step_new_slots) if self.monitor is not None else [],
            "_cow_new_lines": list(self.monitor._step_new_lines) if self.monitor is not None else [],
        }

    def _check_dirty_non_mutating(self) -> bool:
        """Report whether module globals or ``os.environ`` drifted since baseline."""
        with _internal_guard():
            if dict(_REAL_OS_ENVIRON) != self._env_snapshot:
                return True
        if self.module is None:
            return False
        mod_dict = self.module.__dict__
        current_keys = {
            key
            for key, value in mod_dict.items()
            if not (key.startswith("__") and key.endswith("__"))
            and not isinstance(
                value, (types.ModuleType, types.FunctionType, type, __future__._Feature)
            )
        }
        if current_keys != self._global_keys_snapshot:
            return True
        for key in self._global_keys_snapshot:
            if key not in mod_dict:
                return True
            is_copyable, saved = self._global_copy_snapshot[key]
            cur_val = mod_dict[key]
            if is_copyable:
                if not _values_equal(cur_val, saved):
                    return True
            elif cur_val is not saved:
                return True
            elif key in self._global_dict_snapshot:
                try:
                    if dict(vars(cur_val)) != self._global_dict_snapshot[key]:
                        return True
                except Exception:  # noqa: BLE001 — unreadable __dict__ flags dirty conservatively
                    return True
        return False

    def _kill_cow_child(self) -> None:
        """Terminate and reap any live Unix CoW child process (zero zombies)."""
        with _internal_guard():
            if self._cow_to_child_fd is not None:
                with contextlib.suppress(OSError):
                    _REAL_OS_CLOSE(self._cow_to_child_fd)
                self._cow_to_child_fd = None
            if self._cow_from_child_fd is not None:
                with contextlib.suppress(OSError):
                    _REAL_OS_CLOSE(self._cow_from_child_fd)
                self._cow_from_child_fd = None
            self._cow_read_buf.clear()
            if self._cow_child_pid is not None:
                pid = self._cow_child_pid
                self._cow_child_pid = None
                with contextlib.suppress(ProcessLookupError, OSError):
                    os.kill(pid, signal.SIGKILL)
                with contextlib.suppress(ChildProcessError, OSError):
                    os.waitpid(pid, 0)

    def _spawn_cow_child(self) -> None:
        """Fork a fresh Copy-on-Write child from the pristine initialized parent image."""
        if _REAL_FORK is None:
            raise RuntimeError("os.fork is unavailable on this platform")
        self._kill_cow_child()
        with _internal_guard():
            p2c_r, p2c_w = os.pipe()
            c2p_r, c2p_w = os.pipe()
            pid = _REAL_FORK()
        if pid == 0:
            # Child process: detach parent IPC pipes immediately and serve internal pipe only.
            with _internal_guard():
                _REAL_OS_CLOSE(p2c_w)
                _REAL_OS_CLOSE(c2p_r)
                with contextlib.suppress(OSError):
                    _CTRL_IN.close()
                with contextlib.suppress(OSError):
                    _CTRL_OUT.close()
            try:
                self._run_cow_child_loop(p2c_r, c2p_w)
            finally:
                os._exit(0)
        with _internal_guard():
            _REAL_OS_CLOSE(p2c_r)
            _REAL_OS_CLOSE(c2p_w)
        self._cow_child_pid = pid
        self._cow_to_child_fd = p2c_w
        self._cow_from_child_fd = c2p_r
        self._cow_read_buf.clear()

    def _run_cow_child_loop(self, read_fd: int, write_fd: int) -> None:
        """Serve commands inside the forked CoW child until killed on next reset."""
        buf = bytearray()

        def _child_write(chunk: bytes) -> int:
            return _REAL_OS_WRITE(write_fd, chunk)

        while True:
            raw_line = _read_line_fd(read_fd, buf)
            if raw_line is None:
                return
            if not raw_line:
                continue
            try:
                req = json.loads(raw_line.decode("utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                _send_json_fd(_child_write, {"ok": False, "error": f"invalid JSON: {exc}"})
                continue
            cmd = req.get("cmd")
            if cmd == "step":
                try:
                    resp = self._execute_step_local(req)
                except _WorkerShutdown:
                    return
                _send_json_fd(_child_write, resp)
            elif cmd == "audit":
                _send_json_fd(_child_write, {"ok": True, "audit": self.audit.to_dict()})
            elif cmd == "shutdown":
                _send_json_fd(_child_write, {"ok": True})
                return
            else:
                _send_json_fd(_child_write, {"ok": False, "error": f"unsupported child cmd: {cmd}"})

    def handle_init(self, req: dict[str, object]) -> dict[str, object]:
        """Configure quarantine, load target module, arm PEP 669, and initialize reset backend."""
        self._kill_cow_child()
        if self.monitor is not None:
            self.monitor.stop()
            self.monitor = None

        workspace_root = str(req.get("workspace_root", os.getcwd()))
        self.workspace_root = os.path.realpath(workspace_root)
        root_norm = os.path.normcase(self.workspace_root)
        self.workspace_prefix = root_norm if root_norm.endswith(os.sep) else root_norm + os.sep
        self.module_path = str(req.get("module_path", ""))
        raw_class = req.get("target_class")
        self.target_class = str(raw_class) if raw_class else None
        raw_factory = req.get("factory")
        self.factory = str(raw_factory) if raw_factory else None
        mode = str(req.get("quarantine_mode", "strict"))
        self.quarantine_mode = "allow_loopback" if mode == "allow_loopback" else "strict"
        self.freeze_clock = bool(req.get("freeze_clock", True))
        raw_seed = req.get("seed", 0)
        self.seed = int(raw_seed) if isinstance(raw_seed, (int, float, str)) else 0
        enable_coverage = bool(req.get("enable_coverage", False))
        use_fork_cow = bool(req.get("use_fork_cow", False))

        self.install_quarantine()

        if enable_coverage:
            self.monitor = _Pep669Monitor(self.workspace_root)
            if self.monitor.start():
                self.audit.record_layer("python_pep669_monitoring")

        self.module = self._load_target_module(self.module_path)
        self.target_instance = self._instantiate_target()
        self._snapshot_state()

        if _REAL_FORK is not None and use_fork_cow:
            self.backend = "fork_cow"
            self.audit.record_layer("unix_fork_cow")
            self._spawn_cow_child()
        else:
            self.backend = "inproc_snapshot"

        return {
            "ok": True,
            "backend": self.backend,
            "pep669_active": bool(self.monitor is not None and self.monitor.active),
            "audit": self.audit.to_dict(),
        }

    def handle_reset(self) -> dict[str, object]:
        """Reset target state cleanly via CoW re-fork (Unix) or snapshot re-init (Windows)."""
        if self.freeze_clock:
            self.clock.reset()

        if self.backend == "fork_cow":
            self.vfs.clear()
            self._spawn_cow_child()
            return {
                "ok": True,
                "dirty_globals": False,
                "recycle_recommended": False,
                "audit": self.audit.to_dict(),
            }

        self.vfs.clear()
        dirty, unrestorable = self._check_and_restore_globals()
        if self.target_class or self.factory:
            self.target_instance = self._instantiate_target()
        elif self.module is not None and hasattr(self.module, "reset"):
            reset_fn = self.module.reset
            if callable(reset_fn):
                reset_fn()

        return {
            "ok": True,
            "dirty_globals": dirty,
            "recycle_recommended": unrestorable,
            "audit": self.audit.to_dict(),
        }

    def handle_step(self, req: dict[str, object]) -> dict[str, object]:
        """Dispatch a probe step to the forked CoW child or execute locally."""
        if self.backend == "fork_cow":
            if self._cow_to_child_fd is None or self._cow_from_child_fd is None:
                self._spawn_cow_child()
            assert self._cow_to_child_fd is not None
            assert self._cow_from_child_fd is not None
            write_fd = self._cow_to_child_fd
            read_fd = self._cow_from_child_fd

            def _parent_write(chunk: bytes) -> int:
                return _REAL_OS_WRITE(write_fd, chunk)

            try:
                _send_json_fd(_parent_write, req)
                raw_reply = _read_line_fd(read_fd, self._cow_read_buf)
            except OSError as exc:
                self._kill_cow_child()
                return {"ok": False, "error": f"cow child IPC failed: {exc}"}
            if raw_reply is None:
                self._kill_cow_child()
                return {"ok": False, "error": "cow child exited unexpectedly"}
            reply = json.loads(raw_reply.decode("utf-8", errors="replace"))
            audit_payload = reply.get("audit")
            if isinstance(audit_payload, dict):
                self.audit.merge_dict(audit_payload)
            raw_slots = reply.pop("_cow_new_slots", [])
            raw_lines = reply.pop("_cow_new_lines", [])
            if self.monitor is not None:
                added_edges = self.monitor.merge_child_delta(raw_slots, raw_lines)
                reply["new_edges"] = added_edges
                reply["coverage_pct"] = self.monitor.coverage_pct()
            reply["audit"] = self.audit.to_dict()
            return reply

        reply = self._execute_step_local(req)
        reply.pop("_cow_new_slots", None)
        reply.pop("_cow_new_lines", None)
        return reply

    def shutdown(self) -> None:
        """Tear down active child processes and monitoring instrumentation cleanly."""
        self._kill_cow_child()
        if self.monitor is not None:
            self.monitor.stop()
            self.monitor = None


def _main() -> None:
    """Run the JSON-lines IPC server loop until ``shutdown`` or stdin EOF."""
    global _ACTIVE_RUNTIME
    runtime = _ProbeRuntime()
    _ACTIVE_RUNTIME = runtime
    in_fd = _CTRL_IN.fileno()
    buf = bytearray()

    while True:
        raw_line = _read_line_fd(in_fd, buf)
        if raw_line is None:
            runtime.shutdown()
            os._exit(0)
        if not raw_line:
            continue
        try:
            req = json.loads(raw_line.decode("utf-8", errors="replace"))
            if not isinstance(req, dict):
                _send_ctrl({"ok": False, "error": "request must be a JSON object"})
                continue
        except json.JSONDecodeError as exc:
            _send_ctrl({"ok": False, "error": f"invalid JSON request: {exc}"})
            continue

        cmd = req.get("cmd")
        try:
            if cmd == "init":
                _send_ctrl(runtime.handle_init(req))
            elif cmd == "reset":
                _send_ctrl(runtime.handle_reset())
            elif cmd == "step":
                _send_ctrl(runtime.handle_step(req))
            elif cmd == "audit":
                _send_ctrl({"ok": True, "audit": runtime.audit.to_dict()})
            elif cmd == "shutdown":
                runtime.shutdown()
                _send_ctrl({"ok": True})
                os._exit(0)
            else:
                _send_ctrl({"ok": False, "error": f"unknown command: {cmd}"})
        except _WorkerShutdown:
            runtime.shutdown()
            _send_ctrl({"ok": True})
            os._exit(0)
        except BaseException as exc:  # noqa: BLE001 — report unexpected failures over IPC
            _send_ctrl({"ok": False, "error": f"{type(exc).__name__}: {exc}"})


if __name__ == "__main__":
    _main()
