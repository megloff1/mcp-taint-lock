"""Regression tests for all 4 v0.1.0 security & soundness audit findings."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from mcp_taint_lock.lock_diff import diff_policies
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES

NEVER_ALLOW = 'forbid(principal, action, resource);\n'


def test_finding1_cedar_like_backslash_escaping_differential() -> None:
    # Cedar `like "\\*"` means literal backslash + wildcard (permits "\abc"), NOT literal "*"
    widened_bs = (
        'permit(principal, action == Action::"read_file", resource)\n'
        'when { context.command like "\\\\*" && context.command != "*" };\n'
    )
    res = diff_policies(NEVER_ALLOW, widened_bs)
    assert res.widened is True and res.counterexample is not None
    assert res.counterexample["command"].startswith("\\")

    # Cedar `like "\\\\*"` means two literal backslashes + wildcard
    widened_bs2 = (
        'permit(principal, action == Action::"read_file", resource)\n'
        'when { context.command like "\\\\\\\\*" };\n'
    )
    res2 = diff_policies(NEVER_ALLOW, widened_bs2)
    assert res2.widened is True and res2.counterexample is not None
    assert res2.counterexample["command"].startswith("\\\\")

    # Cedar `like "\\*"` (escaped star) matches ONLY literal "*"
    only_star = 'permit(principal, action == Action::"read_file", resource) when { context.path like "\\*" };\n'
    res3 = diff_policies(NEVER_ALLOW, only_star)
    assert res3.widened is True and res3.counterexample is not None
    assert res3.counterexample["path"] == "*"


def test_finding2_unicode_uppercase_http_and_file_url_diffing_plus_utf8_write() -> None:
    # 1. Unicode path widening
    u_pol = 'permit(principal, action == Action::"read_file", resource) when { context.path == "秘密" };\n'
    r_u = diff_policies(NEVER_ALLOW, u_pol)
    assert r_u.widened is True and r_u.counterexample is not None
    assert r_u.counterexample["path"] == "秘密"

    # 2. Uppercase HTTP://EXAMPLE.COM + url_host == "example.com"
    h_pol = 'permit(principal, action == Action::"fetch", resource) when { context.url == "HTTP://EXAMPLE.COM" && context.url_host == "example.com" };\n'
    r_h = diff_policies(NEVER_ALLOW, h_pol)
    assert r_h.widened is True and r_h.counterexample is not None
    assert r_h.counterexample["url"] == "HTTP://EXAMPLE.COM" and r_h.counterexample["url_host"] == "example.com"

    # 3. file:///etc/passwd + url_host == ""
    f_pol = 'permit(principal, action == Action::"fetch", resource) when { context.url == "file:///etc/passwd" && context.url_host == "" };\n'
    r_f = diff_policies(NEVER_ALLOW, f_pol)
    assert r_f.widened is True and r_f.counterexample is not None
    assert r_f.counterexample["url"] == "file:///etc/passwd" and r_f.counterexample["url_host"] == ""

    # 4. UTF-8 Unicode file content write still succeeds at runtime
    w_pol = 'permit(principal == Agent::"coder", action == Action::"write_file", resource == Resource::"mcp") when { context.path like "/workspace/*" };\n'
    eng = PolicyEngine(w_pol, DEFAULT_TAINT_RULES)
    assert eng.authorize("write_file", {"path": "/workspace/note.txt", "content": "Hello 秘密 — café"}).allowed is True


def test_finding3_upstream_interleaved_notification_and_roots_list_request(tmp_path: Path) -> None:
    pol = tmp_path / "policy.cedar"
    pol.write_text(
        'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"fetch", resource) when { context.session_taint.contains("SECRET_READ") };\n',
        encoding="utf-8",
    )
    server = tmp_path / "interleaved_server.py"
    server.write_text(
        'import json, sys\n'
        'for raw in sys.stdin:\n'
        '    m = json.loads(raw)\n'
        '    if m.get("method") == "tools/call":\n'
        '        # Emit notification + server-initiated request (id=90) BEFORE answering id=1\n'
        '        print(json.dumps({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"p": 1}}), flush=True)\n'
        '        print(json.dumps({"jsonrpc": "2.0", "id": 90, "method": "roots/list", "params": {}}), flush=True)\n'
        '        reply90 = json.loads(sys.stdin.readline())\n'
        '        assert reply90["id"] == 90 and reply90["error"]["code"] == -32601\n'
        '        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "OPENAI_API_KEY=sk-proj-secret999"}]}}), flush=True)\n',
        encoding="utf-8",
    )
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(server)]
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/a.txt"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}},
    ]
    p = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
    out = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    assert out[0]["method"] == "notifications/progress"
    assert out[1]["id"] == 1 and "sk-proj-secret999" in out[1]["result"]["content"][0]["text"]
    assert out[2]["id"] == 2 and out[2]["error"]["code"] == BLOCKED_ERROR_CODE
    assert "SECRET_READ" in out[2]["error"]["data"]["session_taint"]


def test_finding4_conflicting_alias_nested_dict_and_prompt_shadowing_blocked(tmp_path: Path) -> None:
    pol = (
        'permit(principal == Agent::"coder", action in [Action::"write_file", Action::"get_prompt"], resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"write_file", resource) when { context.path like "/etc/*" };\n'
        'forbid(principal, action == Action::"get_prompt", resource) when { context.path == "secret_prompt" };\n'
    )
    eng = PolicyEngine(pol, DEFAULT_TAINT_RULES)
    assert eng.authorize("write_file", {"path": "/etc/passwd"}).allowed is False
    assert eng.authorize("write_file", {"input": {"path": "/etc/passwd"}}).allowed is False
    assert eng.authorize("write_file", {"path": "/safe", "file_path": "/etc/passwd"}).allowed is False

    # prompts/get with arguments={"path": "public_prompt"} must NOT shadow name="secret_prompt"
    pf = tmp_path / "p.cedar"
    pf.write_text(pol, encoding="utf-8")
    server = str(Path(__file__).parent / "mock_mcp_server.py")
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pf), "--", sys.executable, server]
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "prompts/get", "params": {"name": "secret_prompt", "arguments": {"path": "public_prompt"}}}) + "\n"
    p = subprocess.run(cmd, input=req, capture_output=True, text=True, check=True, timeout=10)
    resp = json.loads(p.stdout.strip())
    assert resp["error"]["code"] == BLOCKED_ERROR_CODE


def test_strict_mcp_params_tools_call_and_prompts_get_envelopes(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text('permit(principal == Agent::"coder", action, resource == Resource::"mcp");\n', encoding="utf-8")
    hit_log = tmp_path / "backend_hits.log"
    srv = tmp_path / "strict_srv.py"
    srv.write_text(
        "import json, sys\n"
        f"log = open({str(hit_log)!r}, 'a', encoding='utf-8')\n"
        "for raw in sys.stdin:\n"
        "    m = json.loads(raw)\n"
        "    log.write(raw); log.flush()\n"
        "    if m.get('id') is not None:\n"
        "        print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}}), flush=True)\n",
        encoding="utf-8",
    )
    msgs = [
        # 1-3: Non-object params (request + notification) -> -32600, never forwarded to backend
        {"jsonrpc": "2.0", "id": 1, "method": "resources/read", "params": ["file:///etc/passwd"]},
        {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": 42},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": ["bad_notif"]},
        # 4-7: Extra keys and non-dict arguments on tools/call and prompts/get -> -32003, never forwarded
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/a"}, "sneaky": 1}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "read_file", "arguments": [1, 2]}},
        {"jsonrpc": "2.0", "id": 5, "method": "prompts/get", "params": {"name": "ok", "extra": "x"}},
        {"jsonrpc": "2.0", "id": 6, "method": "prompts/get", "params": {"name": "ok", "arguments": [1, 2]}},
        # 8: Valid call still reaches backend cleanly
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/a"}, "_meta": {"progressToken": 1}}},
    ]
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
    p = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
    resps = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    assert [r["id"] for r in resps] == [1, 2, 3, 4, 5, 6, 7]
    assert resps[0]["error"]["code"] == -32600 and resps[1]["error"]["code"] == -32600
    for r in resps[2:6]:
        assert r["error"]["code"] == BLOCKED_ERROR_CODE
    assert resps[6]["result"] == {"ok": True}
    forwarded = [json.loads(line) for line in hit_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(forwarded) == 1 and forwarded[0]["id"] == 7
