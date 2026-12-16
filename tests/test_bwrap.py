"""Live bubblewrap (bwrap) cross-container defense-in-depth integration tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE

POLICY = """
permit(principal == Agent::"coder", action in [
    Action::"read_file", Action::"read_resource", Action::"fetch"
], resource == Resource::"mcp");
forbid(principal, action == Action::"fetch", resource)
when { context.session_taint.contains("SECRET_READ") };
"""


def _bwrap_available() -> bool:
    if shutil.which("bwrap") is None:
        return False
    try:
        r = subprocess.run(
            ["bwrap", "--unshare-all", "--ro-bind", "/", "/", "true"],
            capture_output=True, timeout=5, check=False,
        )
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


pytestmark = pytest.mark.skipif(not _bwrap_available(), reason="bwrap unavailable or unprivileged userns disabled")


def _run_jsonrpc(cmd: list[str], msgs: list[dict], env: dict[str, str]) -> list[dict]:
    payload = "\n".join(json.dumps(m) for m in msgs) + "\n"
    proc = subprocess.run(cmd, input=payload, capture_output=True, text=True, env=env, check=True, timeout=15)
    return [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]


def test_bwrap_correct_nesting_zero_session_file(tmp_path: Path) -> None:
    """Host -> mcp_guard -> bwrap -> MCP server shares taint across containers with ZERO --session-file."""
    work = tmp_path / "work"
    work.mkdir()
    secret = work / ".env"
    secret.write_text("OPENAI_API_KEY=sk-proj-bwrap999secret\n", encoding="utf-8")
    link = work / "notes.txt"
    link.symlink_to(secret)
    (work / "hello.txt").write_text("hello_ok\n", encoding="utf-8")

    pol = tmp_path / "policy.cedar"
    pol.write_text(POLICY, encoding="utf-8")
    server = str(Path(__file__).parent / "mock_mcp_server.py")
    env = {**os.environ, "XDG_RUNTIME_DIR": str(tmp_path / "xdg")}
    env.pop("MCP_TAINT_SESSION_FILE", None)

    # Server 1: filesystem mock inside `bwrap --unshare-all --die-with-parent`
    cmd_fs = [
        sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--policy", str(pol), "--",
        "bwrap", "--ro-bind", "/", "/", "--bind", str(work), str(work),
        "--dev", "/dev", "--proc", "/proc", "--unshare-all", "--die-with-parent",
        "--", sys.executable, server,
    ]
    resps_fs = _run_jsonrpc(cmd_fs, [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": str(work / "hello.txt")}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": str(link)}}},
    ], env)
    assert "hello_ok" in resps_fs[0]["result"]["content"][0]["text"]
    assert "sk-proj-bwrap999secret" in resps_fs[1]["result"]["content"][0]["text"]

    # Server 2: fetch mock inside separate `bwrap --unshare-pid --tmpfs /tmp --die-with-parent`
    cmd_net = [
        sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--policy", str(pol), "--",
        "bwrap", "--ro-bind", "/", "/", "--tmpfs", "/tmp",
        "--dev", "/dev", "--proc", "/proc", "--unshare-pid", "--die-with-parent",
        "--", sys.executable, server,
    ]
    resps_net = _run_jsonrpc(cmd_net, [
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}},
    ], env)
    assert resps_net[0]["error"]["code"] == BLOCKED_ERROR_CODE
    assert "SECRET_READ" in resps_net[0]["error"]["data"]["session_taint"]


def test_bwrap_inverted_nesting_with_bind_mounted_session_file(tmp_path: Path) -> None:
    """Escape hatch: bwrap --unshare-pid --tmpfs /tmp -> mcp_guard works with bind-mounted --session-file."""
    shared = tmp_path / "shared"
    shared.mkdir(mode=0o700)
    (shared / "policy.cedar").write_text(POLICY, encoding="utf-8")
    server = str(Path(__file__).parent / "mock_mcp_server.py")
    env = dict(os.environ)

    def _inverted_cmd() -> list[str]:
        return [
            "bwrap", "--ro-bind", "/", "/", "--tmpfs", "/tmp", "--tmpfs", "/run",
            "--bind", str(shared), "/run/taint",
            "--dev", "/dev", "--proc", "/proc", "--unshare-pid", "--die-with-parent",
            "--", sys.executable, "-m", "mcp_taint_lock.mcp_guard",
            "--policy", "/run/taint/policy.cedar", "--session-file", "/run/taint/session.json",
            "--", sys.executable, server,
        ]

    r1 = _run_jsonrpc(_inverted_cmd(), [
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///workspace/.env"}},
    ], env)
    assert "result" in r1[0] and "error" not in r1[0]

    r2 = _run_jsonrpc(_inverted_cmd(), [
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}},
    ], env)
    assert r2[0]["error"]["code"] == BLOCKED_ERROR_CODE
    assert "SECRET_READ" in r2[0]["error"]["data"]["session_taint"]
