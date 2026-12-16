"""Regression tests for all Round-2 Kimi security & soundness audit findings."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
import sys

from mcp_taint_lock.lock_diff import diff_policies
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine
from mcp_taint_lock.session_store import CORRUPT_TAINT, SessionStore
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, TaintState

NEVER = "forbid(principal, action, resource);\n"


def test_r2_rfc3986_urls_and_kelvin_ascii_lower_soundness() -> None:
    # Strict reachable URL grammar: invalid URLs fail closed pre-Cedar at runtime AND are unreachable in lock_diff
    for url in [
        "ftp://evil.com/x",
        "//evil.com/x",
        "https://good.com@evil.com/x",
        "http://[::1]:8080/x",
    ]:
        p_url = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{url}" }};\n'
        p_inv = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{url}" && context.url_host == "__invalid_url__" }};\n'
        assert diff_policies(NEVER, p_url).widened is False
        assert diff_policies(NEVER, p_inv).widened is False
        assert PolicyEngine(p_inv, DEFAULT_TAINT_RULES).authorize("fetch", {"url": url}).allowed is False
        assert PolicyEngine(p_inv, DEFAULT_TAINT_RULES).authorize("read_resource", {"path": url, "url": url}).allowed is False
        assert PolicyEngine(p_inv, DEFAULT_TAINT_RULES).authorize("get_prompt", {"path": "p", "url": url}).allowed is False

    # Widening url like "https://api.internal/*" -> url like "*" or url_host != "evil.com" agrees 1-for-1 with runtime
    p_base = 'permit(principal, action == Action::"fetch", resource) when { context.url like "https://api.internal/*" };\n'
    for p_wide in (
        'permit(principal, action == Action::"fetch", resource) when { context.url like "*" };\n',
        'permit(principal, action == Action::"fetch", resource) when { context.url_host != "evil.com" };\n',
    ):
        wres = diff_policies(p_base, p_wide)
        assert wres.widened is True and wres.counterexample is not None
        ce_url = wres.counterexample["url"]
        assert PolicyEngine(p_base, DEFAULT_TAINT_RULES).authorize("fetch", {"url": ce_url}).allowed is False
        assert PolicyEngine(p_wide, DEFAULT_TAINT_RULES).authorize("fetch", {"url": ce_url}).allowed is True

    # Bare "." / ".." excluded in canon_path_re, and str.power > 64 preserved without truncation
    import z3
    from mcp_taint_lock.cedar_z3 import extract_concrete_str
    for dot_p in (".", ".."):
        p_dot = f'permit(principal, action == Action::"read_file", resource) when {{ context.path == "{dot_p}" }};\n'
        assert diff_policies(NEVER, p_dot).widened is False
        assert PolicyEngine(p_dot, DEFAULT_TAINT_RULES).authorize("read_file", {"path": dot_p}).allowed is False
    pw = z3.Function("str.power", z3.StringSort(), z3.IntSort(), z3.StringSort())
    assert extract_concrete_str(pw(z3.StringVal("a"), z3.IntVal(80))) == "a" * 80
    p_80 = f'permit(principal, action == Action::"read_file", resource) when {{ context.path like "/{"a" * 80}*" }};\n'
    assert diff_policies(NEVER, p_80).widened is True

    # Local file://localhost/... maps to url_host == "" in both Z3 and runtime
    fpol = 'permit(principal, action == Action::"fetch", resource) when { context.url == "file://localhost/etc/passwd" && context.url_host == "" };\n'
    fres = diff_policies(NEVER, fpol)
    assert fres.widened is True and fres.counterexample is not None
    assert fres.counterexample["url_host"] == ""
    assert PolicyEngine(fpol, DEFAULT_TAINT_RULES).authorize("fetch", {"url": "file://localhost/etc/passwd"}).allowed is True

    # Kelvin sign U+212A must NOT fold to ASCII 'k' at runtime (matches Z3 ASCII lowering)
    ctx = TaintState().build_context({"query": "\u212a"})
    assert ctx["query_lower"] == "\u212a"
    k_pol = 'permit(principal, action == Action::"sql_query", resource) when { context.query == "\u212a" && context.query_lower == "k" };\n'
    assert diff_policies(NEVER, k_pol).widened is False
    assert PolicyEngine(k_pol, DEFAULT_TAINT_RULES).authorize("sql_query", {"query": "\u212a"}).allowed is False


def test_r2_notification_secret_taint_and_dual_result_error_rejection(tmp_path: Path) -> None:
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
        '    if m["id"] == 1:\n'
        '        print(json.dumps({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "OPENAI_API_KEY=sk-proj-notif12345"}}), flush=True)\n'
        '        print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "clean"}]}}), flush=True)\n'
        '    elif m["id"] == 3:\n'
        '        print(json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"ok": True}, "error": {"code": -1, "message": "both"}}), flush=True)\n',
        encoding="utf-8",
    )
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/a.txt"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/b.txt"}}},
    ]
    p = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
    out = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
    assert out[0]["method"] == "notifications/message"
    assert out[1]["id"] == 1 and "result" in out[1]
    assert out[2]["id"] == 2 and out[2]["error"]["code"] == BLOCKED_ERROR_CODE
    assert out[3]["id"] == 3 and out[3]["error"]["code"] == -32603


def test_r2_multipath_move_file_case_keys_typed_body_and_resources_params(tmp_path: Path) -> None:
    pol = (
        'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"write_file", Action::"move_file"], resource == Resource::"mcp");\n'
        'forbid(principal, action in [Action::"read_file", Action::"write_file", Action::"move_file"], resource) when { context.path like "/etc/*" };\n'
    )
    eng = PolicyEngine(pol, DEFAULT_TAINT_RULES)
    assert eng.authorize("read_file", {"paths": ["/workspace/a", "/etc/passwd"]}).allowed is False
    assert eng.authorize("write_file", {"data": {"path": "/etc/passwd"}}).allowed is False
    assert eng.authorize("write_file", {"Path": "/etc/passwd"}).allowed is False
    assert eng.authorize("move_file", {"source": "/workspace/a", "destination": "/etc/passwd"}).allowed is False
    assert eng.authorize("move_file", {"source": "/workspace/a", "destination": "/workspace/b"}).allowed is True

    pf = tmp_path / "p.cedar"
    pf.write_text(pol, encoding="utf-8")
    server = str(Path(__file__).parent / "mock_mcp_server.py")
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pf), "--", sys.executable, server]
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": {"uri": "file:///workspace/a", "path": "/etc/passwd"}}) + "\n"
    p = subprocess.run(cmd, input=req, capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(p.stdout.strip())["error"]["code"] == BLOCKED_ERROR_CODE


def test_r2_percent_decoded_file_uri_deep_blob_chunk_taint_and_oversized_session(tmp_path: Path) -> None:
    eng = PolicyEngine(
        'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"fetch", resource) when { context.session_taint.contains("SECRET_READ") };\n',
        DEFAULT_TAINT_RULES,
    )
    # Percent-decoded file:///workspace/%2e%2e/%2eenv -> /.env triggers SECRET_READ
    assert "SECRET_READ" in eng.taint.detect_taint("read_file", {"path": "file:///workspace/%2e%2e/%2eenv"})
    # Remote file:// host rejected
    assert eng.authorize("read_file", {"path": "file://evilhost/etc/passwd"}).allowed is False

    # Deep response scanning: base64 blob, structuredContent, and split chunks
    b64 = base64.b64encode(b"OPENAI_API_KEY=sk-proj-blob99999").decode()
    assert "SECRET_READ" in eng.taint.detect_taint("read_file", {}, {"contents": [{"blob": b64}]})
    assert "SECRET_READ" in eng.taint.detect_taint("read_file", {}, {"structuredContent": {"nested": {"token": "ghp_1234567890abcdefghij"}}})
    assert "SECRET_READ" in eng.taint.detect_taint("read_file", {}, {"content": [{"type": "text", "text": "sk-pr"}, {"type": "text", "text": "oj-1234567890"}]})

    # Oversized >64KB session file fails closed with CORRUPT_TAINT
    sf = tmp_path / "big" / "session.json"
    sf.parent.mkdir(mode=0o700)
    sf.write_bytes(b"{" + b" " * 70000 + b"}")
    assert SessionStore(path=sf).load() == set(CORRUPT_TAINT)
