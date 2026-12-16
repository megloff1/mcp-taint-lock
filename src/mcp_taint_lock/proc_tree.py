# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-platform startup-cached ancestor host PID & starttime resolution."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import subprocess
import sys
from typing import Callable

from mcp_taint_lock.win_proc import nt_query_ppid, read_windows_proc

_UNCONDITIONAL_WRAPPERS: frozenset[str] = frozenset({
    "sh", "dash", "bash", "zsh", "env",
    "uv", "uvx", "npx", "npm", "cmd", "powershell", "pwsh",
})
_PY_WRAPPERS: frozenset[str] = frozenset({"python", "pythonw", "py"})
_RUNNER_MARKERS: tuple[str, ...] = ("npx", "uv", "pipx", "-m mcp_taint_lock")
_BOUNDARY_PREFIXES: tuple[str, ...] = (
    "tmux", "screen", "systemd", "launchd", "sshd", "login", "init",
    "explorer", "services", "wininit",
)


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    ppid: int
    comm: str
    starttime: str
    cmdline: str = ""


def _base_name(comm: str) -> str:
    return comm.strip().rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower().removesuffix(".exe")


def is_boundary_host(comm: str, cmdline: str = "") -> bool:
    raw = comm.strip()
    if raw.startswith("-") or cmdline.strip().startswith("-"):
        return True
    base = _base_name(raw)
    return any(base == p or base.startswith(p) for p in _BOUNDARY_PREFIXES)


def is_wrapper(comm: str, cmdline: str = "") -> bool:
    raw = comm.strip()
    if raw.startswith("-") or is_boundary_host(raw, cmdline):
        return False
    base = _base_name(raw)
    if base in _UNCONDITIONAL_WRAPPERS:
        return True
    if base in _PY_WRAPPERS or base.startswith("python3"):
        # Empty cmdline on Windows Toolhelp32: skip .venv\Scripts\python.exe trampoline stub
        return True if not cmdline.strip() else any(m in cmdline.lower() for m in _RUNNER_MARKERS)
    if base == "node":
        return any(m in cmdline.lower() for m in _RUNNER_MARKERS)
    return False


def parse_linux_stat(pid: int, raw: str, cmdline: str = "") -> ProcInfo | None:
    try:
        lpar, rpar = raw.index("("), raw.rindex(")")
        comm = raw[lpar + 1 : rpar]
        fields = raw[rpar + 2 :].split()
        return ProcInfo(pid=pid, ppid=int(fields[1]), comm=comm, starttime=fields[19], cmdline=cmdline)
    except (ValueError, IndexError):
        return None


def _read_linux(pid: int) -> ProcInfo | None:
    try:
        stat_txt = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        try:
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", "ignore").strip()
        except OSError:
            cmd = ""
        return parse_linux_stat(pid, stat_txt, cmdline=cmd)
    except OSError:
        return None


def parse_darwin_ps(pid: int, output: str) -> ProcInfo | None:
    parts = output.strip().split()
    if len(parts) < 7 or not parts[0].isdigit():
        return None
    rest = " ".join(parts[6:])
    return ProcInfo(pid=pid, ppid=int(parts[0]), comm=rest.split()[0], starttime=" ".join(parts[1:6]), cmdline=rest)


def _read_darwin(pid: int) -> ProcInfo | None:
    try:
        p = subprocess.run(["ps", "-o", "ppid=,lstart=,args=", "-p", str(pid)], capture_output=True, text=True, timeout=1.0, check=False)
        return parse_darwin_ps(pid, p.stdout) if p.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def read_proc_info(pid: int) -> ProcInfo | None:
    if os.name == "nt":
        row = read_windows_proc(pid)
        return ProcInfo(pid=pid, ppid=row[0], comm=row[1], starttime=row[2]) if row else None
    if sys.platform == "darwin":
        return _read_darwin(pid)
    return _read_linux(pid)


def resolve_host_ancestor(
    start_pid: int | None = None,
    max_hops: int = 8,
    reader: Callable[[int], ProcInfo | None] | None = None,
    dead_ppid_fn: Callable[[int], int | None] | None = None,
) -> tuple[int, str, bool]:
    """Walk up <= max_hops past transient wrappers without crossing into tmux/login/init."""
    read_fn = read_proc_info if reader is None else reader
    dead_fn = nt_query_ppid if dead_ppid_fn is None else dead_ppid_fn
    cur_pid = os.getppid() if start_pid is None else start_pid
    last = (cur_pid, "")
    found_host = False
    if cur_pid <= 1:
        return (*last, False)
    for _ in range(max_hops + 1):
        info = read_fn(cur_pid)
        if info is None:
            fallback_ppid = dead_fn(cur_pid)
            if fallback_ppid and fallback_ppid > 1 and fallback_ppid != cur_pid:
                cur_pid = fallback_ppid
                continue
            return (*last, False)
        last = (info.pid, info.starttime)
        if info.pid <= 1 or is_boundary_host(info.comm, info.cmdline):
            return (*last, found_host)
        if not is_wrapper(info.comm, info.cmdline):
            found_host = True
            return (*last, found_host)
        if info.ppid <= 1:
            return (*last, found_host)
        parent = read_fn(info.ppid)
        if parent is None:
            fallback_ppid = dead_fn(info.ppid)
            if fallback_ppid and fallback_ppid > 1 and fallback_ppid != info.ppid:
                cur_pid = fallback_ppid
                continue
            return (*last, False)
        if is_boundary_host(parent.comm, parent.cmdline):
            return (*last, found_host)
        cur_pid = info.ppid
    return (*last, False)


def reap_child(proc: subprocess.Popen[bytes], immediate_term: bool = False) -> None:
    if proc.stdin is not None:
        try:
            proc.stdin.close()
        except OSError:
            pass
    if not immediate_term:
        try:
            proc.wait(timeout=3)
            return
        except subprocess.TimeoutExpired:
            pass
    for action in ("terminate", "kill"):
        if proc.poll() is not None:
            return
        try:
            getattr(proc, action)()
        except OSError:
            pass
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
