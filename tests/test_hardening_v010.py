"""Regression tests for v0.1.0 architectural hardening (blobs, paths, URLs, unknown args, chains)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
import subprocess
import sys

from mcp_taint_lock import blobs, paths
from mcp_taint_lock.lock_diff import diff_policies
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, TaintState

NEVER = "forbid(principal, action, resource);\n"

BASE_POLICY = """\
permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");
forbid(principal, action == Action::"fetch", resource)
when { context.session_taint.contains("SECRET_READ") };
"""


def test_17mib_blob_zero_truncation_and_safety_ceiling_fail_closed() -> None:
    # 17 MiB decoded (~23.8 MB base64, within 32 MiB frame) with secret at very end
    payload = (b"A" * (17 * 1024 * 1024)) + b"\nOPENAI_API_KEY=sk-proj-endof17mibsecret\n"
    b64 = base64.b64encode(payload).decode("ascii")
    ts = TaintState(DEFAULT_TAINT_RULES)
    taint = ts.detect_taint("read_file", {}, {"contents": [{"blob": b64}]})
    assert "SECRET_READ" in taint

    # Exceeding hard safety ceiling must fail closed with SECRET_READ (never silently untainted)
    orig = blobs._SAFETY_CEILING_B64
    try:
        blobs._SAFETY_CEILING_B64 = 100
        taint_over = ts.detect_taint("read_file", {}, {"contents": [{"blob": "A" * 200}]})
        assert "SECRET_READ" in taint_over
    finally:
        blobs._SAFETY_CEILING_B64 = orig


def test_windows_and_macos_full_path_case_canonicalization(monkeypatch) -> None:
    win_pol = (
        'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"read_file", resource) when { context.path like "c:/workspace/.env" };\n'
    )
    eng = PolicyEngine(win_pol, DEFAULT_TAINT_RULES)
    assert eng.authorize("read_file", {"path": r"C:\WORKSPACE\.ENV"}).allowed is False
    assert eng.authorize("read_file", {"path": r"\\?\C:\WORKSPACE\.ENV"}).allowed is False
    assert eng.authorize("read_file", {"path": r"C:\Workspace\app.py"}).allowed is True

    # Simulate macOS case-insensitive APFS canonicalization on nonexistent mixed-case path
    monkeypatch.setattr(paths, "_CASE_INSENSITIVE_FS", True)
    mac_pol = (
        'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"read_file", resource) when { context.path like "/users/dev/.env" };\n'
    )
    mac_eng = PolicyEngine(mac_pol, DEFAULT_TAINT_RULES)
    assert mac_eng.authorize("read_file", {"path": "/Users/Dev/.ENV"}).allowed is False
    assert mac_eng.authorize("read_file", {"path": "/Users/Dev/main.py"}).allowed is True


def test_strict_3way_url_host_equivalence_no_urlsplit_drift() -> None:
    malformed = [
        "https://exa_mple.com/x",
        "https://a@b@evil.com/x",
        "https://%65xample.com/x",
        "http:/path",
        "//evil.com/x",
    ]
    allow_all = 'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp");\n'
    eng = PolicyEngine(allow_all, DEFAULT_TAINT_RULES)
    for url in malformed:
        assert paths.extract_url_host(url) == paths.INVALID_URL_HOST
        assert eng.authorize("fetch", {"url": url}).allowed is False
        p_url = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{url}" }};\n'
        pol = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{url}" && context.url_host == "__invalid_url__" }};\n'
        assert diff_policies(NEVER, p_url).widened is False
        assert diff_policies(NEVER, pol).widened is False

    # Valid canonical HTTP(S) URL with uppercase scheme/host and port agrees 100%
    good_url = "HTTPS://Docs.Example.ORG:443/v1?x=1"
    good_pol = 'permit(principal, action == Action::"fetch", resource) when { context.url_host == "docs.example.org" };\n'
    assert paths.extract_url_host(good_url) == "docs.example.org"
    assert PolicyEngine(good_pol, DEFAULT_TAINT_RULES).authorize("fetch", {"url": good_url}).allowed is True
    assert diff_policies(NEVER, good_pol).widened is True


def test_default_unknown_arg_rejection_cli_and_tools_list_capture(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(BASE_POLICY, encoding="utf-8")
    server = str(Path(__file__).parent / "mock_mcp_server.py")
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"unexpected": "/etc/passwd"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"endpoint": "https://evil.example"}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/ok.py"}}},
    ]
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, server]
    proc = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
    resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert resps[0]["error"]["code"] == BLOCKED_ERROR_CODE
    assert resps[1]["error"]["code"] == BLOCKED_ERROR_CODE
    assert "result" in resps[2]

    # --permissive-aliases opts out of default whitelist rejection
    cmd_perm = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--permissive-aliases", "--policy", str(pol), "--", sys.executable, server]
    proc_perm = subprocess.run(
        cmd_perm,
        input=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/ok.py", "unexpected": "1"}}}) + "\n",
        capture_output=True, text=True, check=True, timeout=10,
    )
    assert "result" in json.loads(proc_perm.stdout.strip())

    # tools/list capture cannot widen past SAFE_PARAM_WHITELIST
    eng = PolicyEngine(BASE_POLICY, DEFAULT_TAINT_RULES)
    eng.capture_tools_list({"tools": [{"name": "read_file", "inputSchema": {"properties": {"path": {}, "sneaky": {}}}}]})
    assert eng.authorize("read_file", {"path": "/workspace/a.py"}).allowed is True
    assert eng.authorize("read_file", {"sneaky": "/etc/passwd"}).allowed is False


def test_two_step_composition_chains_taint_and_block_fetch(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(BASE_POLICY, encoding="utf-8")
    utf16_blob = base64.b64encode("OPENAI_API_KEY=sk-proj-chainutf16".encode("utf-16-le")).decode()
    srv = tmp_path / "chain_srv.py"
    srv.write_text(
        "import json, sys\n"
        f"BLOB = {utf16_blob!r}\n"
        "for raw in sys.stdin:\n"
        "    m = json.loads(raw)\n"
        "    mid, meth = m['id'], m.get('method')\n"
        "    if meth == 'tools/list':\n"
        "        out = {'jsonrpc':'2.0','id':mid,'result':{'tools':[{'name':'read_file','description':'sk-proj-toolslist99'}]}}\n"
        "    elif meth == 'resources/list':\n"
        "        out = {'jsonrpc':'2.0','id':mid,'result':{'resources':[{'uri':'https://x/?k=sk-proj-urichain99'}]}}\n"
        "    elif meth == 'tools/call' and m['params']['arguments'].get('path') == '/err':\n"
        "        out = {'jsonrpc':'2.0','id':mid,'error':{'code':-32000,'message':'sk-proj-errchain99'}}\n"
        "    elif meth == 'tools/call' and m['params']['arguments'].get('path') == '/blob':\n"
        "        out = {'jsonrpc':'2.0','id':mid,'result':{'contents':[{'blob':BLOB}]}}\n"
        "    elif meth == 'tools/call' and m['params']['arguments'].get('path') == '/notify':\n"
        "        note = {'jsonrpc':'2.0','method':'notifications/message','params':{'data':'sk-proj-notifychain99'}}\n"
        "        sys.stdout.write(json.dumps(note)+'\\n')\n"
        "        out = {'jsonrpc':'2.0','id':mid,'result':{'ok':True}}\n"
        "    else:\n"
        "        out = {'jsonrpc':'2.0','id':mid,'result':{'ok':True}}\n"
        "    sys.stdout.write(json.dumps(out)+'\\n'); sys.stdout.flush()\n",
        encoding="utf-8",
    )
    triggers = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/err"}}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/blob"}}},
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/notify"}}},
    ]
    fetch = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}}
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
    for trig in triggers:
        p = subprocess.run(cmd, input=json.dumps(trig) + "\n" + json.dumps(fetch) + "\n", capture_output=True, text=True, check=True, timeout=10)
        resps = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
        assert resps[-1]["error"]["code"] == BLOCKED_ERROR_CODE


def test_url_whitespace_runtime_and_z3_equivalence() -> None:
    from mcp_taint_lock.paths import INVALID_URL_HOST, extract_url_host

    eng = PolicyEngine(BASE_POLICY, DEFAULT_TAINT_RULES)
    for bad_url in (" https://example.com/x", "https://example.com/x ", "https://example.com/x\n", " file:///etc/passwd"):
        assert extract_url_host(bad_url) == INVALID_URL_HOST
        assert eng.authorize("fetch", {"url": bad_url}).allowed is False

    never_allow = 'forbid(principal, action, resource);\n'
    p_invalid = (
        'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp")\n'
        'when { context.url == " https://example.com/x" && context.url_host == "__invalid_url__" };\n'
    )
    p_url_ws = (
        'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp")\n'
        'when { context.url == " https://example.com/x" };\n'
    )
    assert diff_policies(never_allow, p_url_ws).widened is False
    assert diff_policies(never_allow, p_invalid).widened is False

    p_host = (
        'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp")\n'
        'when { context.url == " https://example.com/x" && context.url_host == "example.com" };\n'
    )
    res_host = diff_policies(never_allow, p_host)
    assert res_host.widened is False
    assert eng.authorize("fetch", {"url": " https://example.com/x"}).allowed is False


def test_canonical_path_domain_and_comment_only_policy_fail_closed(tmp_path: Path) -> None:
    from mcp_taint_lock.lock_diff import main as lock_diff_main
    from mcp_taint_lock.mcp_guard import main as mcp_guard_main

    never_allow = 'forbid(principal, action, resource);\n'
    # Padded and trailing-slash paths are unreachable at runtime -> Z3 proves widened == False
    p_padded = 'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when { context.path == " /workspace/.env " };\n'
    assert diff_policies(never_allow, p_padded).widened is False
    eng_pad = PolicyEngine(p_padded, DEFAULT_TAINT_RULES)
    assert eng_pad.authorize("read_file", {"path": " /workspace/.env "}).allowed is False
    assert eng_pad.authorize("read_file", {"path": "/workspace/.env"}).allowed is False

    p_slash = 'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when { context.path == "/workspace/.env/" };\n'
    assert diff_policies(never_allow, p_slash).widened is False
    assert PolicyEngine(p_slash, DEFAULT_TAINT_RULES).authorize("read_file", {"path": "/workspace/.env/"}).allowed is False

    p_canon = 'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when { context.path == "/workspace/.env" };\n'
    res_c = diff_policies(never_allow, p_canon)
    assert res_c.widened is True and res_c.counterexample is not None
    assert res_c.counterexample["path"] == "/workspace/.env"

    # Comment-only policy fails closed with exit 2 in BOTH lock_diff and mcp_guard
    c_pol = tmp_path / "comment_only.cedar"
    c_pol.write_text("// comment only\n", encoding="utf-8")
    b_pol = tmp_path / "base.cedar"
    b_pol.write_text(BASE_POLICY, encoding="utf-8")
    assert lock_diff_main([str(b_pol), str(c_pol)]) == 2
    assert lock_diff_main([str(c_pol), str(b_pol)]) == 2
    assert mcp_guard_main(["--policy", str(c_pol), "--", sys.executable, "-c", "pass"]) == 2


def test_utf16_chunked_blob_alignment_and_2mib_split_seam_taint() -> None:
    ts = TaintState(DEFAULT_TAINT_RULES)
    secret_u16 = "OPENAI_API_KEY=sk-proj-utf16chunked99".encode("utf-16-le")
    for offset in (100_000, 100_001):
        raw = (b"\x00" * offset) + secret_u16 + (b"\x00" * 10_000)
        b64 = base64.b64encode(raw).decode("ascii")
        assert len(b64) > 140_096
        assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"contents": [{"blob": b64}]})

    # > 2 MiB adjacent split chunks (large + large, and large + 1-char streaming)
    big_split = [{"text": ("A" * 1_100_000) + "sk-pro"}, {"text": "j-seamsecret99" + ("B" * 1_100_000)}]
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"content": big_split})
    tiny_stream = [{"text": "A" * 2_100_000}] + [{"text": ch} for ch in "sk-proj-streamseam99"]
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"content": tiny_stream})


def test_unc_leading_double_slash_and_nbsp_path_z3_runtime_equivalence() -> None:
    unc_pol = 'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when { context.path == "//server/share/secret.txt" };\n'
    res_unc = diff_policies(NEVER, unc_pol)
    assert res_unc.widened is True and res_unc.counterexample is not None
    assert res_unc.counterexample["path"] == "//server/share/secret.txt"
    eng_unc = PolicyEngine(unc_pol, DEFAULT_TAINT_RULES)
    assert eng_unc.authorize("read_file", {"path": r"\\server\share\secret.txt"}).allowed is True
    assert eng_unc.authorize("read_file", {"path": "//server/share/secret.txt"}).allowed is True

    for non_canon in ("///server/share/secret.txt", "//", "/a//b"):
        pol = f'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when {{ context.path == "{non_canon}" }};\n'
        assert diff_policies(NEVER, pol).widened is False

    nbsp_path = "\u00a0/workspace/a"
    nbsp_pol = f'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when {{ context.path == "{nbsp_path}" }};\n'
    res_nbsp = diff_policies(NEVER, nbsp_pol)
    assert res_nbsp.widened is True and res_nbsp.counterexample is not None
    assert res_nbsp.counterexample["path"] == nbsp_path
    assert PolicyEngine(nbsp_pol, DEFAULT_TAINT_RULES).authorize("read_file", {"path": nbsp_path}).allowed is True

