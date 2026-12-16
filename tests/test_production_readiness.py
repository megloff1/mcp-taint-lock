"""SRE production-readiness tests: lock timeout, 5000-call burn-in, reaping, perms, redaction, --version."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time

import pytest

from mcp_taint_lock import __version__
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine
from mcp_taint_lock.session_store import SessionStore
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES

POLICY = """\
permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");
forbid(principal, action == Action::"fetch", resource)
when { context.session_taint.contains("SECRET_READ") };
"""


def test_lock_timeout_fails_closed_and_concurrent_processes_succeed(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    sf = tmp_path / "sdir" / "session.json"
    server = str(Path(__file__).parent / "mock_mcp_server.py")

    # Hold inflight lock -> mcp_guard --lock-timeout-ms 50 must fail closed with -32003
    store = SessionStore(path=sf)
    with store.inflight_lock():
        cmd = [
            sys.executable, "-m", "mcp_taint_lock.mcp_guard",
            "--policy", str(pol), "--session-file", str(sf), "--lock-timeout-ms", "50",
            "--", sys.executable, server,
        ]
        req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/a.py"}}}) + "\n"
        t0 = time.monotonic()
        p = subprocess.run(cmd, input=req, capture_output=True, text=True, check=True, timeout=5)
        elapsed = time.monotonic() - t0
    assert elapsed < 3.0
    resp = json.loads(p.stdout.strip())
    assert resp["error"]["code"] == BLOCKED_ERROR_CODE
    assert "timeout" in resp["error"]["message"].lower()

    # Two concurrent processes sharing sf complete cleanly without deadlock or corruption
    reqs = "\n".join(
        json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/ok.py"}}})
        for i in range(1, 21)
    ) + "\n"
    cmd_ok = [
        sys.executable, "-m", "mcp_taint_lock.mcp_guard",
        "--policy", str(pol), "--session-file", str(sf), "--lock-timeout-ms", "5000",
        "--", sys.executable, server,
    ]
    p1 = subprocess.Popen(cmd_ok, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen(cmd_ok, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out1, _ = p1.communicate(reqs, timeout=15)
    out2, _ = p2.communicate(reqs, timeout=15)
    assert p1.returncode == 0 and p2.returncode == 0
    assert len([l for l in out1.splitlines() if l.strip()]) == 20
    assert len([l for l in out2.splitlines() if l.strip()]) == 20


def test_5000_call_burn_in_zero_fd_leak_and_latency(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    sf = tmp_path / "burn" / "session.json"
    server = str(Path(__file__).parent / "mock_mcp_server.py")

    # 5,000 live calls through a persistent mcp_guard subprocess + FD leak check on Linux
    cmd = [
        sys.executable, "-m", "mcp_taint_lock.mcp_guard",
        "--policy", str(pol), "--session-file", str(sf),
        "--", sys.executable, server,
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdin is not None and proc.stdout is not None
    fd_dir = Path(f"/proc/{proc.pid}/fd")
    # Warmup call so process has opened its steady-state FDs
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/ok.py"}}}) + "\n")
    proc.stdin.flush()
    assert "result" in json.loads(proc.stdout.readline())
    fd_before = len(list(fd_dir.iterdir())) if fd_dir.exists() else None

    for i in range(1, 5001):
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/ok.py"}}}) + "\n")
        if i % 250 == 0:
            proc.stdin.flush()
            for _ in range(250):
                assert "result" in json.loads(proc.stdout.readline())
    fd_after = len(list(fd_dir.iterdir())) if fd_dir.exists() else None
    proc.stdin.close()
    proc.wait(timeout=10)
    assert proc.returncode == 0
    if fd_before is not None and fd_after is not None:
        assert fd_after <= fd_before, f"FD leak detected: before={fd_before}, after={fd_after}"

    # 1,000-call PolicyEngine + SessionStore latency check
    eng = PolicyEngine(POLICY, DEFAULT_TAINT_RULES, session_store=SessionStore(path=sf))
    samples: list[float] = []
    for _ in range(1000):
        t0 = time.perf_counter()
        assert eng.authorize("read_file", {"path": "/workspace/app.py"}).allowed is True
        samples.append((time.perf_counter() - t0) * 1000.0)
    samples.sort()
    p50, p99 = samples[500], samples[990]
    assert p50 < 2.5 and p99 < (15.0 if os.environ.get("CI") else 2.5), f"p50={p50:.3f}ms p99={p99:.3f}ms"


@pytest.mark.skipif(os.name == "nt", reason="POSIX SIGTERM/SIGKILL reaping test")
def test_stubborn_child_reaped_on_sigterm_no_orphan(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    pid_file = tmp_path / "child.pid"
    stubborn = tmp_path / "stubborn.py"
    stubborn.write_text(
        "import os, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
        "while True:\n"
        "    time.sleep(0.2)\n",
        encoding="utf-8",
    )
    cmd = [
        sys.executable, "-m", "mcp_taint_lock.mcp_guard",
        "--isolated-session", "--policy", str(pol),
        "--", sys.executable, str(stubborn),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 5.0
    while not pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert pid_file.exists()
    child_pid = int(pid_file.read_text().strip())

    proc.send_signal(signal.SIGTERM)
    proc.wait(timeout=8)
    # Give kernel a brief moment to reap the SIGKILLed child
    time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


def test_posix_perms_stale_prune_secret_free_stderr_and_cli_version(tmp_path: Path) -> None:
    sdir = tmp_path / "priv"
    sf = sdir / "session_12345.json"
    stale = sdir / "session_999999.json"
    sdir.mkdir(mode=0o700)
    stale.write_text('{"ppid": 999999, "starttime": "", "tags": []}', encoding="utf-8")
    old_time = time.time() - (8 * 86400)
    os.utime(stale, (old_time, old_time))

    store = SessionStore(path=sf)
    store.commit({"SECRET_READ"})
    if os.name != "nt":
        assert stat.S_IMODE(os.lstat(sdir).st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(sf).st_mode) == 0o600
        assert stale.exists()

    # Secret-free stderr check: read a file containing a distinctive secret, then trigger deny
    pol = tmp_path / "p.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    secret_tok = "sk-proj-NEVERLOGME99887766"
    secret_file = tmp_path / "leak.txt"
    secret_file.write_text(f"OPENAI_API_KEY={secret_tok}\n", encoding="utf-8")
    server = str(Path(__file__).parent / "mock_mcp_server.py")
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": str(secret_file)}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}},
    ]
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, server]
    p = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
    assert "mcp_guard: taint" in p.stderr and "mcp_guard: deny" in p.stderr
    assert secret_tok not in p.stderr and "NEVERLOGME" not in p.stderr

    # --version on all 3 CLIs
    for mod in ("mcp_taint_lock.mcp_guard", "mcp_taint_lock.lock_diff", "mcp_taint_lock.agents2lock"):
        vp = subprocess.run([sys.executable, "-m", mod, "--version"], capture_output=True, text=True, check=True, timeout=10)
        assert __version__ in vp.stdout


def test_nonjson_and_dynamic_diagnostics_are_secret_redacted(tmp_path: Path) -> None:
    secret = "sk-proj-NEVERLOGRAW998877"
    pol = tmp_path / "p.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    srv = tmp_path / "noisy.py"
    srv.write_text(
        "import json, sys\n"
        "for raw in sys.stdin:\n"
        "    m = json.loads(raw)\n"
        "    if m['method'] == 'initialize':\n"
        f"        print({secret!r}, flush=True)\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}}), flush=True)\n",
        encoding="utf-8",
    )
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": secret, "arguments": {}}},
    ]
    proc = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
    assert secret not in proc.stderr and "NEVERLOGRAW" not in proc.stderr
    assert "[REDACTED]" in proc.stderr


@pytest.mark.skipif(os.name == "nt" or shutil.which("uv") is None, reason="POSIX /tmp cold-wheel smoke with uv")
def test_tmp_cold_wheel_install_version_and_two_call_guard(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    wheel = repo_root / "dist" / f"mcp_taint_lock-{__version__}-py3-none-any.whl"
    if not wheel.is_file():
        build_dir = tmp_path / "built_dist"
        subprocess.run(["uv", "build", "--wheel", "--out-dir", str(build_dir)], cwd=repo_root, capture_output=True, text=True, check=True, timeout=60)
        wheel = build_dir / f"mcp_taint_lock-{__version__}-py3-none-any.whl"
    assert wheel.is_file()
    with tempfile.TemporaryDirectory(prefix="mcp_taint_cold_") as cold:
        root = Path(cold)
        venv = root / "venv"
        subprocess.run(["uv", "venv", "--python", sys.executable, str(venv)], capture_output=True, text=True, check=True, timeout=60)
        python = venv / "bin" / "python"
        pip_cmd = ["uv", "pip", "install", "--python", str(python), str(wheel)]
        res = subprocess.run([*pip_cmd[:3], "--offline", *pip_cmd[3:]], capture_output=True, text=True, timeout=120)
        if res.returncode != 0:
            try:
                subprocess.run(pip_cmd, capture_output=True, text=True, check=True, timeout=120)
            except subprocess.CalledProcessError as exc:
                raise AssertionError(f"uv pip install failed (offline={res.stderr.strip()}): {exc.stderr}") from exc
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env.pop("VIRTUAL_ENV", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        for mod in ("mcp_taint_lock.mcp_guard", "mcp_taint_lock.lock_diff", "mcp_taint_lock.agents2lock"):
            vp = subprocess.run([str(python), "-m", mod, "--version"], cwd=root, env=env, capture_output=True, text=True, check=True, timeout=10)
            assert __version__ in vp.stdout

        policy = root / "policy.cedar"
        policy.write_text(POLICY, encoding="utf-8")
        server = Path(__file__).resolve().parent / "mock_mcp_server.py"
        cmd = [str(python), "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(policy), "--", str(python), str(server)]
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/.env"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}},
        ]
        proc = subprocess.run(cmd, cwd=root, env=env, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=15)
        responses = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
        assert len(responses) == 2 and "result" in responses[0]
        assert responses[1]["error"]["code"] == BLOCKED_ERROR_CODE
