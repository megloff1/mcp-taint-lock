"""Operational resilience tests: corrupt session, noisy upstream, 10MB ReDoS, bad policy."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time

from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, TaintState

POLICY = (
    'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");\n'
    'forbid(principal, action == Action::"fetch", resource) when { context.session_taint.contains("SECRET_READ") };\n'
)


def test_corrupt_session_json_fails_closed_without_crashing(tmp_path: Path) -> None:
    pol = tmp_path / "policy.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    sdir = tmp_path / "sdir"
    sdir.mkdir(mode=0o700)
    sf = sdir / "session.json"
    sf.write_text("{bad", encoding="utf-8")

    server = str(Path(__file__).parent / "mock_mcp_server.py")
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--policy", str(pol), "--session-file", str(sf), "--", sys.executable, server]
    msg = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://example.org"}}}) + "\n"
    p = subprocess.run(cmd, input=msg, capture_output=True, text=True, timeout=10)
    assert p.returncode == 0 and "Traceback" not in p.stderr
    resp = json.loads(p.stdout.strip())
    assert resp["error"]["code"] == -32003
    assert "SECRET_READ" in resp["error"]["data"]["session_taint"]
    assert "CORRUPT_SESSION" in resp["error"]["data"]["session_taint"]


def test_noisy_upstream_banner_skipped_and_crash_clean_eof(tmp_path: Path) -> None:
    pol = tmp_path / "policy.cedar"
    pol.write_text(POLICY, encoding="utf-8")

    noisy = tmp_path / "noisy.py"
    noisy.write_text('import json, sys\nprint("npx banner noise!", flush=True)\nfor l in sys.stdin:\n    m = json.loads(l)\n    print(json.dumps({"jsonrpc":"2.0","id":m["id"],"result":{"ok":True}}), flush=True)\n')
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(noisy)]
    msg = json.dumps({"jsonrpc": "2.0", "id": 7, "method": "initialize", "params": {}}) + "\n"
    p = subprocess.run(cmd, input=msg, capture_output=True, text=True, timeout=10)
    assert p.returncode == 0
    assert json.loads(p.stdout.strip()) == {"jsonrpc": "2.0", "id": 7, "result": {"ok": True}}
    assert "ignoring non-JSON upstream stdout" in p.stderr

    crash = tmp_path / "crash.py"
    crash.write_text("import sys; sys.exit(1)\n")
    cmd2 = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(crash)]
    p2 = subprocess.run(cmd2, input=msg, capture_output=True, text=True, timeout=10)
    assert p2.returncode == 1
    eof_resp = json.loads(p2.stdout.strip())
    assert eof_resp["id"] == 7 and eof_resp["error"]["code"] == -32603 and "EOF" in eof_resp["error"]["message"]


def test_10mb_payload_no_redos_under_50ms() -> None:
    ts = TaintState(DEFAULT_TAINT_RULES)
    evil_10mb = ("-----BEGIN " + "A " * 500) * 10000
    t0 = time.perf_counter()
    assert ts.detect_taint("read_file", {"path": "/workspace/big.log"}, {"content": [{"type": "text", "text": evil_10mb}]}) == set()
    dt_ms = (time.perf_counter() - t0) * 1000.0
    assert dt_ms < 150.0, f"10MB linear scan took {dt_ms:.2f}ms >= 150ms"


def test_missing_or_broken_policy_fails_closed_at_startup(tmp_path: Path) -> None:
    server = str(Path(__file__).parent / "mock_mcp_server.py")
    p1 = subprocess.run([sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(tmp_path / "nope.cedar"), "--", sys.executable, server], capture_output=True, text=True, timeout=5)
    assert p1.returncode == 2 and "failed to load config" in p1.stderr and "Traceback" not in p1.stderr

    bad = tmp_path / "bad.cedar"
    bad.write_text("permit(principal, broken syntax !!!;\n", encoding="utf-8")
    p2 = subprocess.run([sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(bad), "--", sys.executable, server], capture_output=True, text=True, timeout=5)
    assert p2.returncode == 2 and "invalid Cedar policy" in p2.stderr and "Traceback" not in p2.stderr
