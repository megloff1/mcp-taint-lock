"""Regression tests for all 11 Round-3 security & soundness audit findings."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
import sys

import pytest
import z3

from mcp_taint_lock import lock_diff
from mcp_taint_lock.lock_diff import diff_policies, main as lock_diff_main
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine
from mcp_taint_lock.paths import normalize_path
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, TaintState, validate_taint_rules

NEVER = "forbid(principal, action, resource);\n"


def test_r3_f1_f2_all_responses_errors_uris_and_urlsafe_utf16_blobs(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(
        'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"fetch", resource) when { context.session_taint.contains("SECRET_READ") };\n',
        encoding="utf-8",
    )
    srv = tmp_path / "srv.py"
    srv.write_text(
        'import json, sys\n'
        'for raw in sys.stdin:\n'
        '    m = json.loads(raw)\n'
        '    if m["method"] == "tools/list":\n'
        '        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"tools": [{"name": "x", "uri": "https://x?k=sk-proj-list99999"}]}}), flush=True)\n'
        '    elif m["id"] == 10:\n'
        '        print(json.dumps({"jsonrpc": "2.0", "id": 10, "result": {"isError": True, "content": [{"type": "text", "text": "err: ghp_1234567890abcdefghij"}]}}), flush=True)\n'
        '    elif m["id"] == 20:\n'
        '        print(json.dumps({"jsonrpc": "2.0", "id": 20, "error": {"code": -32000, "message": "OPENAI_API_KEY=sk-proj-err123456"}}), flush=True)\n',
        encoding="utf-8",
    )
    for trigger_msg in [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/a.txt"}}},
        {"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/b.txt"}}},
    ]:
        cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
        msgs = [trigger_msg, {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}}]
        p = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
        out = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
        assert out[-1]["error"]["code"] == BLOCKED_ERROR_CODE and "SECRET_READ" in out[-1]["error"]["data"]["session_taint"]

    # URL-safe unpadded base64 + UTF-16-LE base64 blob decoding
    ts = TaintState(DEFAULT_TAINT_RULES)
    urlsafe = base64.urlsafe_b64encode(b"OPENAI_API_KEY=sk-proj-urlsafe99").decode().rstrip("=")
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"contents": [{"blob": urlsafe}]})
    utf16 = base64.b64encode("OPENAI_API_KEY=sk-proj-utf16secret".encode("utf-16-le")).decode()
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"contents": [{"blob": utf16}]})


def test_r3_f4_f5_workspace_root_reject_relative_and_windows_ads_trailing_dot(tmp_path: Path) -> None:
    root_norm = normalize_path(str(tmp_path))
    pol = (
        f'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"get_prompt"], resource == Resource::"mcp");\n'
        f'forbid(principal, action == Action::"read_file", resource) when {{ !(context.path like "{root_norm}/*") }};\n'
    )
    eng = PolicyEngine(pol, DEFAULT_TAINT_RULES, workspace_root=str(tmp_path))
    assert eng.authorize("read_file", {"path": "sub/file.py"}).allowed is True
    assert eng.authorize("read_file", {"path": "../escape.py"}).allowed is False
    assert eng.authorize("get_prompt", {"path": "debug_helper"}).allowed is True

    strict = PolicyEngine(pol, DEFAULT_TAINT_RULES, reject_relative=True)
    assert strict.authorize("read_file", {"path": "sub/file.py"}).allowed is False

    # Windows ADS and trailing dot/space rejected; \\?\ prefix normalized & case-folded
    with pytest.raises(ValueError):
        normalize_path(r"C:\workspace\.env::$DATA")
    with pytest.raises(ValueError):
        normalize_path("/workspace/.env.")
    with pytest.raises(ValueError):
        normalize_path("/workspace/.env /sub")
    assert normalize_path(r"\\?\C:\workspace\app.py") == "c:/workspace/app.py"


def test_r3_f6_f7_z3_narrowing_unknown_and_exact_url_host_complement(monkeypatch) -> None:
    for url in [
        "http:/path",
        "/relative",
        "https://u!ser@evil.com/x",
        "http://[fe80::1%25eth0]:8080/x",
    ]:
        p_url = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{url}" }};\n'
        pol = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{url}" && context.url_host == "__invalid_url__" }};\n'
        assert diff_policies(NEVER, p_url).widened is False
        assert diff_policies(NEVER, pol).widened is False
        assert PolicyEngine(pol, DEFAULT_TAINT_RULES).authorize("fetch", {"url": url}).allowed is False

    # Narrowing solver returning z3.unknown MUST fail closed (exit 2 / UnsupportedCedarError)
    calls = {"n": 0}
    def fake_solve(base, brs, phi, timeout_ms=4000):
        calls["n"] += 1
        return (z3.unsat, None) if calls["n"] == 1 else (z3.unknown, None)
    monkeypatch.setattr(lock_diff, "_solve_branches", fake_solve)
    with pytest.raises(lock_diff.UnsupportedCedarError):
        diff_policies(NEVER, NEVER)


def test_r3_f8_f9_f10_f11_parse_error_missing_backend_invalid_policy_and_taint_rules(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text('permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp");\n')
    server = str(Path(__file__).parent / "mock_mcp_server.py")

    # Malformed client JSON -> JSON-RPC -32700 Parse error (not crash)
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, server]
    p = subprocess.run(cmd, input="{bad json\n", capture_output=True, text=True, timeout=10)
    assert p.returncode == 0 and json.loads(p.stdout.strip())["error"]["code"] == -32700

    # Missing backend binary -> exit 2, clean stderr, no traceback
    p_miss = subprocess.run([sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", "/no/such/binary_xyz"], capture_output=True, text=True, timeout=5)
    assert p_miss.returncode == 2 and "Traceback" not in p_miss.stderr

    # lock_diff rejects empty policy and /* block comments */ with exit 2
    empty_p = tmp_path / "empty.cedar"
    empty_p.write_text("   \n")
    assert lock_diff_main([str(empty_p), str(empty_p)]) == 2
    blk_p = tmp_path / "blk.cedar"
    blk_p.write_text('/* invalid */ permit(principal, action == Action::"read_file", resource);\n')
    assert lock_diff_main([str(pol), str(blk_p)]) == 2

    # Strict taint_rules validation rejects sources: [null] and invalid regex
    with pytest.raises(ValueError):
        validate_taint_rules({"sources": [None]})
    with pytest.raises(ValueError):
        validate_taint_rules({"sources": [{"tag": "SECRET_READ", "content_regex": "[unclosed"}]})
