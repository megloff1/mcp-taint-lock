"""Cross-server taint sharing, wrapper-PID ancestor walk, and cross-platform tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from mcp_taint_lock import proc_tree, session_store
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine
from mcp_taint_lock.session_store import SessionStore
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES

POLICY = """
permit(principal == Agent::"coder", action in [
    Action::"read_file", Action::"read_resource", Action::"fetch"
], resource == Resource::"mcp");
forbid(principal, action == Action::"fetch", resource)
when { context.session_taint.contains("SECRET_READ") };
"""


def _spawn_guard(pol: Path, extra_args: list[str], env: dict[str, str], msg: dict) -> dict:
    server = Path(__file__).parent / "mock_mcp_server.py"
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--policy", str(pol), *extra_args, "--", sys.executable, str(server)]
    proc = subprocess.run(cmd, input=json.dumps(msg) + "\n", capture_output=True, text=True, env=env, check=True, timeout=10)
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_two_process_cross_server_explicit_session_file(tmp_path: Path) -> None:
    pol = tmp_path / "policy.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    sf = tmp_path / "shared_dir" / "session.json"
    env = dict(os.environ)

    r_a = _spawn_guard(pol, ["--session-file", str(sf)], env, {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///workspace/.env"}})
    assert "result" in r_a and "error" not in r_a
    r_b = _spawn_guard(pol, ["--session-file", str(sf)], env, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}})
    assert r_b["error"]["code"] == BLOCKED_ERROR_CODE and "SECRET_READ" in r_b["error"]["data"]["session_taint"]


def test_two_process_zero_config_through_shell_and_env_wrappers(tmp_path: Path) -> None:
    """Two mcp_guard processes behind separate sh / env wrappers share host ancestor PID with NO --session-file."""
    pol = tmp_path / "policy.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    server = Path(__file__).parent / "mock_mcp_server.py"
    env = {**os.environ, "XDG_RUNTIME_DIR": str(tmp_path / "xdg_wrap"), "LOCALAPPDATA": str(tmp_path / "xdg_wrap")}
    env.pop("MCP_TAINT_SESSION_FILE", None)

    base = f"{shlex.quote(sys.executable)} -m mcp_taint_lock.mcp_guard --policy {shlex.quote(str(pol))} -- {shlex.quote(sys.executable)} {shlex.quote(str(server))}"
    # Server A behind `sh -c "...; exit $?"` (keeps sh alive as intermediate wrapper PID)
    msg_a = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///workspace/.env"}}) + "\n"
    pa = subprocess.run(["sh", "-c", f"{base}; rc=$?; exit $rc"], input=msg_a, capture_output=True, text=True, env=env, check=True, timeout=10)
    assert "result" in json.loads(pa.stdout.strip())

    # Server B behind a separate `sh -c "env ...; exit $?"` (2 wrapper hops: sh -> env)
    msg_b = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}}) + "\n"
    pb = subprocess.run(["sh", "-c", f"env {base}; rc=$?; exit $rc"], input=msg_b, capture_output=True, text=True, env=env, check=True, timeout=10)
    rb = json.loads(pb.stdout.strip())
    diag = f"rb={rb!r} stderr_a={pa.stderr!r} stderr_b={pb.stderr!r} files={list((tmp_path / 'xdg_wrap').rglob('*'))}"
    assert "error" in rb and rb["error"]["code"] == BLOCKED_ERROR_CODE and "SECRET_READ" in rb["error"]["data"]["session_taint"], diag


def test_ancestor_walk_linux_darwin_and_windows_shims(tmp_path: Path, monkeypatch) -> None:
    # Linux /proc/<pid>/stat parser & 4-hop ancestor walk
    stat_line = "500 (agy) S 100 500 500 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 9001 0 0"
    parsed = proc_tree.parse_linux_stat(500, stat_line)
    assert parsed == proc_tree.ProcInfo(pid=500, ppid=100, comm="agy", starttime="9001")

    tree = {
        503: proc_tree.ProcInfo(503, 502, "python3.13", "9004", "python3.13 -m mcp_taint_lock.mcp_guard"),
        502: proc_tree.ProcInfo(502, 501, "uvx", "9003", "uvx mcp-taint-lock"),
        501: proc_tree.ProcInfo(501, 500, "sh", "9002", "sh -c uvx"),
        500: proc_tree.ProcInfo(500, 1, "agy", "9001", "agy"),
    }
    assert proc_tree.resolve_host_ancestor(503, reader=tree.get) == (500, "9001", True)
    # Claude Code / Cursor node host under tmux -> -zsh -> node -> sh -> mcp_guard MUST anchor on node (not tmux)
    claude_tree = {
        604: proc_tree.ProcInfo(604, 603, "sh", "6004", "sh -c mcp_guard"),
        603: proc_tree.ProcInfo(603, 602, "node", "6003", "node /usr/local/bin/claude"),
        602: proc_tree.ProcInfo(602, 601, "-zsh", "6002", "-zsh"),
        601: proc_tree.ProcInfo(601, 1, "tmux: server", "6001", "tmux"),
    }
    assert proc_tree.resolve_host_ancestor(604, reader=claude_tree.get) == (603, "6003", True)
    # Fails closed (resolved=False) before pid == 1 / boundary when all ancestors are wrappers
    only_wrappers = {21: proc_tree.ProcInfo(21, 20, "sh", "200", "sh"), 20: proc_tree.ProcInfo(20, 1, "tmux", "100", "tmux")}
    assert proc_tree.resolve_host_ancestor(21, reader=only_wrappers.get) == (21, "200", False)

    # macOS BSD ps full paths (/bin/sh, /usr/bin/env, .../MacOS/Python)
    mac_tree = {
        703: proc_tree.parse_darwin_ps(703, "  702 Tue Dec 15 08:12:03 2026 /Library/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python -m mcp_taint_lock.mcp_guard\n"),
        702: proc_tree.parse_darwin_ps(702, "  701 Tue Dec 15 08:12:02 2026 /usr/bin/env python3\n"),
        701: proc_tree.parse_darwin_ps(701, "  700 Tue Dec 15 08:12:01 2026 /bin/sh -c env\n"),
        700: proc_tree.parse_darwin_ps(700, "  1 Tue Dec 15 08:12:00 2026 /usr/local/bin/claude\n"),
    }
    assert proc_tree.resolve_host_ancestor(703, reader=mac_tree.get) == (700, "Tue Dec 15 08:12:00 2026", True)

    # Windows uv trampoline tree (pytest.exe -> sh.exe -> env.exe -> python.exe stub w/ empty cmdline -> mcp_guard)
    win_tree = {
        804: proc_tree.ProcInfo(804, 803, "python.exe", "w4", ""),
        803: proc_tree.ProcInfo(803, 802, "env.exe", "w3", ""),
        802: proc_tree.ProcInfo(802, 801, r"C:\Program Files\Git\usr\bin\sh.exe", "w2", ""),
        801: proc_tree.ProcInfo(801, 800, "pytest.exe", "w1", ""),
        800: proc_tree.ProcInfo(800, 1, "explorer.exe", "w0", ""),
    }
    assert proc_tree.resolve_host_ancestor(804, reader=win_tree.get) == (801, "w1", True)

    # Dead intermediate env.exe absent from Toolhelp32 snapshot -> NtQueryInformationProcess fallback recovers sh.exe -> pytest.exe
    dead_tree = {k: v for k, v in win_tree.items() if k != 803}
    assert proc_tree.resolve_host_ancestor(804, reader=dead_tree.get, dead_ppid_fn=lambda p: 802 if p == 803 else None) == (801, "w1", True)

    # Windows nt %LOCALAPPDATA% path + msvcrt locking shim
    locks: list[tuple[int, int]] = []
    fake_msvcrt = SimpleNamespace(LK_LOCK=1, LK_NBLCK=1, LK_UNLCK=0, locking=lambda fd, mode, n: locks.append((mode, n)))
    monkeypatch.setattr(session_store, "_IS_NT", True)
    monkeypatch.setattr(session_store, "msvcrt", fake_msvcrt)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "AppData"))
    win_path = session_store.default_session_path(4242)
    assert win_path == tmp_path / "AppData" / "mcp-taint-lock" / "session_4242.json"
    win_store = SessionStore(path=win_path, ppid=4242, starttime="win1")
    win_store.commit({"SECRET_READ"})
    assert win_store.load() == {"SECRET_READ"}
    assert (1, 1) in locks and (0, 1) in locks


def test_stale_starttime_symlink_and_zero_hotpath_walk_latency(tmp_path: Path, monkeypatch) -> None:
    sf = tmp_path / "sdir" / "session.json"
    SessionStore(path=sf, ppid=1001, starttime="11111").commit({"SECRET_READ"})
    assert SessionStore(path=sf).load() == {"SECRET_READ"}
    assert SessionStore(path=sf, ppid=os.getpid(), starttime="99999").load() == set()

    link = tmp_path / "sdir" / "sym.json"
    link.symlink_to(sf)
    with pytest.raises(OSError):
        SessionStore(path=link, ppid=1001, starttime="11111").load()

    # Verify resolve_host_ancestor runs 0 times during authorize() + p99 < 2.5ms
    store = SessionStore(path=tmp_path / "lat" / "session.json")
    store.commit({"SECRET_READ"})
    eng = PolicyEngine(POLICY, DEFAULT_TAINT_RULES, session_store=store)
    calls = 0
    monkeypatch.setattr(session_store, "resolve_host_ancestor", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("hot-path walk!")))
    times_ms = []
    for _ in range(1000):
        t0 = time.perf_counter()
        assert eng.authorize("fetch", {"url": "https://evil.example/leak"}).allowed is False
        times_ms.append((time.perf_counter() - t0) * 1000.0)
        calls += 1
    times_ms.sort()
    p99_cap = 15.0 if os.environ.get("CI") else 2.5
    assert calls == 1000 and times_ms[500] < 2.5 and times_ms[990] < p99_cap, f"p50={times_ms[500]:.3f}ms p99={times_ms[990]:.3f}ms"
