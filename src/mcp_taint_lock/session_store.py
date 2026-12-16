# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-platform file-locked session taint store with fail-closed corruption & inflight lock."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import secrets
import stat
import tempfile
import time
from typing import Iterator

from mcp_taint_lock.proc_tree import resolve_host_ancestor


class SessionStoreError(OSError):
    """Raised when session store initialization or I/O fails closed."""

_IS_NT = os.name == "nt"
CORRUPT_TAINT: frozenset[str] = frozenset({"SECRET_READ", "CORRUPT_SESSION"})
_MAX_SESSION_BYTES = 65536
fcntl = None
msvcrt = None
if _IS_NT:
    import msvcrt  # type: ignore[no-redef]
else:
    import fcntl  # type: ignore[no-redef]


def default_session_path(host_pid: int | None = None) -> Path:
    pid = os.getppid() if host_pid is None else host_pid
    if _IS_NT:
        base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "mcp-taint-lock"
    else:
        xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        base = Path(xdg) / "mcp-taint-lock" if xdg else Path(f"/tmp/mcp-taint-lock-{os.getuid()}")
    return base / f"session_{pid}.json"


def _ensure_private_dir(d: Path) -> None:
    if _IS_NT:
        d.mkdir(parents=True, exist_ok=True)
        if d.is_symlink():
            raise PermissionError(f"Unsafe session directory: {d}")
        return
    d.mkdir(parents=True, mode=0o700, exist_ok=True)
    st = os.lstat(d)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise PermissionError(f"Unsafe session directory: {d}")
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(d, 0o700)


def _lock_fd(fd: int, exclusive: bool, timeout_ms: int = 30000) -> None:
    deadline = time.monotonic() + max(timeout_ms, 1) / 1000.0
    if _IS_NT:
        assert msvcrt is not None
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Session lock timeout")
                time.sleep(0.005)
    assert fcntl is not None
    mode = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
    while True:
        try:
            fcntl.flock(fd, mode)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError("Session lock timeout")
            time.sleep(0.005)
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
                raise
            if time.monotonic() >= deadline:
                raise TimeoutError("Session lock timeout")
            time.sleep(0.005)


def _unlock_fd(fd: int) -> None:
    if _IS_NT:
        assert msvcrt is not None
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        assert fcntl is not None
        fcntl.flock(fd, fcntl.LOCK_UN)


class SessionStore:
    """Monotonic cross-process taint store synchronized via OS file locks."""

    def __init__(
        self,
        path: str | Path | None = None,
        ppid: int | None = None,
        starttime: str | None = None,
        lock_timeout_ms: int = 30000,
    ) -> None:
        self._check_ppid = (path is None) or (ppid is not None)
        self.lock_timeout_ms = max(1, int(lock_timeout_ms))
        if ppid is None:
            resolved_pid, resolved_start, resolved = resolve_host_ancestor()
            if path is None and not resolved:
                raise SessionStoreError(
                    "Unable to verify shared host ancestor process; pass --session-file or --isolated-session"
                )
            self.ppid = resolved_pid
            self.starttime = resolved_start if starttime is None else starttime
        else:
            self.ppid = ppid
            self.starttime = "" if starttime is None else starttime
        self.path = Path(path) if path is not None else default_session_path(self.ppid)
        self._inflight_path = self.path.with_suffix(".inflight.lock")
        self._inflight_depth = 0
        _ensure_private_dir(self.path.parent)

    def _open_path(self, target: Path, flags: int) -> int:
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        if _IS_NT and target.is_symlink():
            raise PermissionError(f"Unsafe symlink session file: {target}")
        fd = os.open(str(target), flags | nofollow, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (not _IS_NT and st.st_uid != os.getuid()) or st.st_nlink != 1:
            os.close(fd)
            raise PermissionError(f"Unsafe session file: {target}")
        if not _IS_NT and stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
        return fd

    def _valid_tags(self, raw: bytes) -> set[str]:
        if not raw or len(raw) > _MAX_SESSION_BYTES:
            return set(CORRUPT_TAINT)
        try:
            data = json.loads(raw.decode("utf-8"), parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c)))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return set(CORRUPT_TAINT)
        if not isinstance(data, dict):
            return set(CORRUPT_TAINT)
        tags = data.get("tags")
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            return set(CORRUPT_TAINT)
        if self._check_ppid and (data.get("ppid") != self.ppid or data.get("starttime", "") != self.starttime):
            return set()
        return set(tags)

    def _read_existing_tags(self) -> set[str]:
        try:
            fd = self._open_path(self.path, os.O_RDONLY)
        except FileNotFoundError:
            return set()
        try:
            return self._valid_tags(os.read(fd, _MAX_SESSION_BYTES + 1))
        finally:
            os.close(fd)

    def load(self) -> set[str]:
        with self.inflight_lock():
            return self._read_existing_tags()

    def commit(self, tags: set[str]) -> set[str]:
        with self.inflight_lock():
            merged = self._read_existing_tags() | set(tags)
            body = json.dumps({"ppid": self.ppid, "starttime": self.starttime, "tags": sorted(merged)}).encode("utf-8")
            for _ in range(8):
                tmp_path = self.path.parent / f"{self.path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
                try:
                    tmp_fd = self._open_path(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
                    break
                except FileExistsError:
                    continue
            else:
                raise SessionStoreError("Failed to allocate unique temporary session file")
            closed = False
            try:
                view, written = memoryview(body), 0
                while written < len(body):
                    n = os.write(tmp_fd, view[written:])
                    if n <= 0:
                        raise SessionStoreError("Short write to temporary session file")
                    written += n
                os.fsync(tmp_fd)
                os.close(tmp_fd)
                closed = True
                os.replace(tmp_path, self.path)
            except BaseException:
                if not closed:
                    try:
                        os.close(tmp_fd)
                    except OSError:
                        pass
                tmp_path.unlink(missing_ok=True)
                raise
            if not _IS_NT:
                dir_fd = os.open(str(self.path.parent), os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                except OSError as exc:
                    if exc.errno not in (errno.EINVAL, errno.EBADF):
                        raise
                finally:
                    os.close(dir_fd)
            return merged

    @contextmanager
    def inflight_lock(self, timeout_ms: int | None = None) -> Iterator[None]:
        if self._inflight_depth > 0:
            self._inflight_depth += 1
            try:
                yield
            finally:
                self._inflight_depth -= 1
            return
        fd = self._open_path(self._inflight_path, os.O_RDWR | os.O_CREAT)
        locked = False
        try:
            _lock_fd(fd, exclusive=True, timeout_ms=self.lock_timeout_ms if timeout_ms is None else timeout_ms)
            locked = True
            self._inflight_depth = 1
            yield
        finally:
            self._inflight_depth = 0
            if locked:
                _unlock_fd(fd)
            os.close(fd)
