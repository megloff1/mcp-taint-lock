"""Zero-Trust Audit v0.1.0 regression suite covering all 11 findings (1 CRITICAL, 2 HIGH, 6 MEDIUM, 2 LOW)."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from mcp_taint_lock import paths
from mcp_taint_lock.agents2lock import main as agents2lock_main
from mcp_taint_lock.cedar_parser import UnsupportedCedarError, parse_policy
from mcp_taint_lock.lock_diff import diff_policies, main as lock_diff_main
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine, main as mcp_guard_main
from mcp_taint_lock.session_store import CORRUPT_TAINT, SessionStore
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, MAX_IDENTIFIER_BYTES, TaintState

NEVER = "forbid(principal, action, resource);\n"


def test_critical_cedar_unicode_escapes_like_and_z3_double_unescape() -> None:
    # 1. Exact Kimi path probe: literal "\\u{002f}..." vs escaped "\u{002f}..."
    old_p = 'permit(principal, action == Action::"read_file", resource) when { context.path == "\\\\u{002f}workspace\\\\u{002f}.env" };\n'
    new_p = 'permit(principal, action == Action::"read_file", resource) when { context.path == "\\u{002f}workspace\\u{002f}.env" };\n'
    res = diff_policies(old_p, new_p)
    assert res.widened is True and res.counterexample is not None
    assert res.counterexample["path"] == "/workspace/.env"
    assert PolicyEngine(old_p, DEFAULT_TAINT_RULES).authorize("read_file", {"path": "/workspace/.env"}).allowed is False
    assert PolicyEngine(new_p, DEFAULT_TAINT_RULES).authorize("read_file", {"path": "/workspace/.env"}).allowed is True

    # 2. Exact Kimi command_lower probe: literal "\\u{0061}" (8 chars) vs "a" (1 char)
    old_c = 'permit(principal, action == Action::"bash", resource) when { context.command_lower == "\\\\u{0061}" };\n'
    new_c = 'permit(principal, action == Action::"bash", resource) when { context.command_lower == "a" };\n'
    rc = diff_policies(old_c, new_c)
    assert rc.widened is True and diff_policies(new_c, old_c).widened is True
    assert PolicyEngine(old_c, DEFAULT_TAINT_RULES).authorize("bash", {"command": "a"}).allowed is False
    assert PolicyEngine(old_c, DEFAULT_TAINT_RULES).authorize("bash", {"command": r"\u{0061}"}).allowed is True
    assert PolicyEngine(new_c, DEFAULT_TAINT_RULES).authorize("bash", {"command": "a"}).allowed is True

    # 3. Differential old-literal vs new-escaped across remaining string attrs, taint tags, Action::, and like
    attr_cases = [
        ("command", "bash", "\\\\u{006c}s", "\\u{006c}s", {"command": "ls"}),
        ("url", "fetch", "https:\\\\u{002f}\\\\u{002f}a.io", "https:\\u{002f}\\u{002f}a.io", {"url": "https://a.io"}),
        ("url_host", "fetch", "a\\\\u{002e}io", "a\\u{002e}io", {"url": "https://a.io"}),
        ("query", "sql_query", "\\\\u{0053}ELECT", "\\u{0053}ELECT", {"query": "SELECT"}),
        ("query_lower", "sql_query", "\\\\u{0073}elect", "\\u{0073}elect", {"query": "SELECT"}),
        ("repo_visibility", "git_push", "\\\\u{0070}ublic", "\\u{0070}ublic", {"repo_visibility": "public"}),
    ]
    for attr, tool, old_lit, new_lit, sample_args in attr_cases:
        po = f'permit(principal, action == Action::"{tool}", resource) when {{ context.{attr} == "{old_lit}" }};\n'
        pn = f'permit(principal, action == Action::"{tool}", resource) when {{ context.{attr} == "{new_lit}" }};\n'
        assert diff_policies(po, pn).widened is True, f"Missed widening on {attr}"
        assert PolicyEngine(po, DEFAULT_TAINT_RULES).authorize(tool, sample_args).allowed is False
        assert PolicyEngine(pn, DEFAULT_TAINT_RULES).authorize(tool, sample_args).allowed is True

    # Taint tag + escaped Action::"read\u{005f}file"
    old_t = 'permit(principal, action == Action::"fetch", resource) unless { context.session_taint.contains("\\u{0053}ECRET_READ") };\n'
    new_t = 'permit(principal, action == Action::"fetch", resource) unless { context.session_taint.contains("\\\\u{0053}ECRET_READ") };\n'
    rt = diff_policies(old_t, new_t)
    assert rt.widened is True and rt.counterexample is not None
    assert "SECRET_READ" in rt.counterexample["session_taint"]
    act_esc = 'permit(principal, action == Action::"read\\u{005f}file", resource);\n'
    assert diff_policies(NEVER, act_esc).widened is True

    # Cedar `like`: "\*" (literal *) vs "\u{002a}" (wildcard *) vs "\\u{002a}" (literal \u{002a}) vs "\u{005c}*" (\ + wildcard)
    like_star = 'permit(principal, action == Action::"read_file", resource) when { context.command like "\\*" };\n'
    like_wild = 'permit(principal, action == Action::"read_file", resource) when { context.command like "\\u{002a}" };\n'
    like_lit8 = 'permit(principal, action == Action::"read_file", resource) when { context.command like "\\\\u{002a}" };\n'
    like_bs_w = 'permit(principal, action == Action::"read_file", resource) when { context.command like "\\u{005c}*" };\n'
    assert diff_policies(like_star, like_wild).widened is True
    assert diff_policies(like_lit8, like_star).widened is True
    r_bs = diff_policies(NEVER, like_bs_w)
    assert r_bs.widened is True and r_bs.counterexample is not None and r_bs.counterexample["command"].startswith("\\")

    for bad_pol in (
        'permit(principal, action, resource) when { context.path == "\\u{d800}" };',
        'permit(principal, action, resource) when { context.path == "\\u{110000}" };',
        'permit(principal, action, resource) when { context.path == "\\a" };',
    ):
        with pytest.raises(UnsupportedCedarError):
            parse_policy(bad_pol)


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink ancestor resolution")
def test_high1_unconditional_ancestor_symlink_across_nonexistent_nested_tails(tmp_path: Path) -> None:
    safe = tmp_path / "safe"
    forbid_dir = tmp_path / "forbidden"
    secret_dir = tmp_path / ".ssh"
    safe.mkdir(); forbid_dir.mkdir(); secret_dir.mkdir()
    (safe / "escape_sym").symlink_to(forbid_dir)
    (safe / "ssh_sym").symlink_to(secret_dir)
    (safe / "public.txt").write_text("ok", encoding="utf-8")
    (safe / ".env").symlink_to(safe / "public.txt")

    pol = (
        f'permit(principal == Agent::"coder", action in [Action::"write_file", Action::"read_file"], resource == Resource::"mcp")\n'
        f'when {{ context.path like "{paths.normalize_path(str(safe))}/*" }};\n'
        f'forbid(principal, action, resource) when {{ context.path like "*/.env" }};\n'
    )
    eng = PolicyEngine(pol, DEFAULT_TAINT_RULES)
    # 2+ nonexistent trailing segments under an existing ancestor symlink -> resolved to forbidden -> DENIED
    nested_escape = safe / "escape_sym" / "nonexist_1" / "nonexist_2" / "credential"
    primary, cands = paths.resolve_path_candidates(str(nested_escape))
    assert primary == paths.normalize_path(str(forbid_dir / "nonexist_1" / "nonexist_2" / "credential"))
    assert len(cands) == 2
    assert eng.authorize("write_file", {"path": str(nested_escape)}).allowed is False

    # Dual candidate check: lexical .env symlink to benign public.txt is STILL denied by forbid */.env
    assert eng.authorize("read_file", {"path": str(safe / ".env")}).allowed is False

    # Taint glob check across 2+ nonexistent segments under ancestor symlink to .ssh
    assert "SECRET_READ" in eng.taint.detect_taint("read_file", {"path": str(safe / "ssh_sym" / "new1" / "new2" / "id_rsa")})

    if Path("/bin").is_symlink():
        p_bin, c_bin = paths.resolve_path_candidates("/bin/__mcp_taint_lock_nonexistent__/sub/credential")
        assert p_bin == os.path.realpath("/bin/__mcp_taint_lock_nonexistent__/sub/credential")
        assert "/bin/__mcp_taint_lock_nonexistent__/sub/credential" in c_bin


def test_high2_json_dictionary_key_secret_scanning(tmp_path: Path) -> None:
    ts = TaintState(DEFAULT_TAINT_RULES)
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"result": {"sk-proj-abcdefgh12345678": "value"}})
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"result": {"sk-": "proj-1234567890abcdef1234"}})
    assert "SECRET_READ" in ts.detect_taint("read_file", {}, {"result": {"sk-": 1, "proj-1234567890abcdef1234": 2}})
    assert "SECRET_READ" in ts.detect_taint("*", {}, {"error": {"code": -32000, "data": {"ghp_1234567890abcdefghij1234": 1}}})

    # Live mcp_guard end-to-end: secret in notification dict key blocks subsequent fetch
    pol = tmp_path / "p.cedar"
    pol.write_text(
        'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch"], resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"fetch", resource) when { context.session_taint.contains("SECRET_READ") };\n',
        encoding="utf-8",
    )
    srv = tmp_path / "key_srv.py"
    srv.write_text(
        "import json, sys\n"
        "for raw in sys.stdin:\n"
        "    m = json.loads(raw)\n"
        "    print(json.dumps({'jsonrpc':'2.0','method':'notifications/message','params':{'sk-proj-keynotify99887766':1}}), flush=True)\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}}), flush=True)\n",
        encoding="utf-8",
    )
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/workspace/a.py"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fetch", "arguments": {"url": "https://evil.example"}}},
    ]
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
    p = subprocess.run(cmd, input="\n".join(json.dumps(m) for m in msgs) + "\n", capture_output=True, text=True, check=True, timeout=10)
    resps = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    assert resps[-1]["error"]["code"] == BLOCKED_ERROR_CODE


def test_medium1_empty_vs_nonempty_conflicting_aliases_rejected() -> None:
    pol = 'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"fetch", Action::"bash"], resource == Resource::"mcp");\n'
    eng = PolicyEngine(pol, DEFAULT_TAINT_RULES)
    assert eng.authorize("read_file", {"path": "/safe", "file_path": ""}).allowed is False
    assert eng.authorize("read_file", {"path": "/safe", "file_path": "   "}).allowed is False
    assert eng.authorize("fetch", {"url": "https://example.com", "uri": ""}).allowed is False
    assert eng.authorize("bash", {"command": "ls", "cmd": ""}).allowed is False
    assert eng.authorize("read_file", {"path": "/safe", "file_path": "/safe"}).allowed is True
    assert eng.authorize("read_file", {"path": "/safe", "file_path": None}).allowed is True


def test_medium2_and_low2_z3_path_segment_and_strict_port_bijection() -> None:
    for unreachable_path in (".", "..", "foo:bar", "/workspace/.env.", "/workspace/.env /x", "/workspace/...", "./a", "//?/a", "c:foo", "C:/foo", "c:/a:b"):
        pol = f'permit(principal, action == Action::"read_file", resource) when {{ context.path == "{unreachable_path}" }};\n'
        assert diff_policies(NEVER, pol).widened is False, f"Unreachable path {unreachable_path!r} leaked into Z3 domain"

    ok_drive = 'permit(principal, action == Action::"read_file", resource) when { context.path == "c:/workspace/.env" };\n'
    assert diff_policies(NEVER, ok_drive).widened is True

    allow_fetch = 'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp");\n'
    eng = PolicyEngine(allow_fetch, DEFAULT_TAINT_RULES)
    for bad_port_url in ("http://example.com:0/x", "http://example.com:00080/x", "http://example.com:65536/x", "https://example.com:99999"):
        assert paths.extract_url_host(bad_port_url) == paths.INVALID_URL_HOST
        assert eng.authorize("fetch", {"url": bad_port_url}).allowed is False
        p_url = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{bad_port_url}" }};\n'
        p_inv = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{bad_port_url}" && context.url_host == "__invalid_url__" }};\n'
        assert diff_policies(NEVER, p_url).widened is False
        assert diff_policies(NEVER, p_inv).widened is False

    for good_port_url in ("http://example.com:1/x", "http://example.com:80", "https://example.com:443/a", "http://example.com:65535"):
        assert paths.extract_url_host(good_port_url) == "example.com"
        assert eng.authorize("fetch", {"url": good_port_url}).allowed is True


def test_medium3_and_low1_session_partial_write_dir_fsync_and_deep_corruption(tmp_path: Path, monkeypatch) -> None:
    sf = tmp_path / "s" / "session.json"
    store = SessionStore(path=sf, ppid=1234, starttime="t0")

    # 1. Partial os.write loop writes all bytes in 5-byte slices
    real_write = os.write
    monkeypatch.setattr(os, "write", lambda fd, buf: real_write(fd, buf[:5]))
    assert store.commit({"SECRET_READ", "UNTRUSTED_WEB"}) == {"SECRET_READ", "UNTRUSTED_WEB"}
    monkeypatch.setattr(os, "write", real_write)
    assert store.load() == {"SECRET_READ", "UNTRUSTED_WEB"}

    # 2. Zero-byte write fails closed and cleans up temporary file
    monkeypatch.setattr(os, "write", lambda _fd, _buf: 0)
    with pytest.raises(OSError):
        store.commit({"NEW_TAG"})
    monkeypatch.setattr(os, "write", real_write)
    assert not list(sf.parent.glob("*.tmp.*"))

    # 3. Directory fsync EIO raises OSError (never silently swallowed), while EINVAL is tolerated
    if os.name != "nt":
        real_fsync = os.fsync
        calls = {"n": 0}

        def _fail_dir_fsync(fd: int) -> None:
            calls["n"] += 1
            if calls["n"] >= 2:
                raise OSError(errno.EIO, "Simulated directory fsync I/O failure")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fail_dir_fsync)
        with pytest.raises(OSError, match="directory fsync"):
            store.commit({"DIR_SYNC_TEST"})
        monkeypatch.setattr(os, "fsync", real_fsync)

    # 4. LOW #1: 30,001-byte deeply nested JSON array triggers CORRUPT_TAINT, never RecursionError
    sf.write_bytes((b"[" * 15000) + b"0" + (b"]" * 15000))
    assert store.load() == set(CORRUPT_TAINT)
    pol = (
        'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp");\n'
        'forbid(principal, action == Action::"fetch", resource) when { context.session_taint.contains("CORRUPT_SESSION") };\n'
    )
    dec = PolicyEngine(pol, DEFAULT_TAINT_RULES, session_store=store).authorize("fetch", {"url": "https://example.com"})
    assert dec.allowed is False and "CORRUPT_SESSION" in dec.session_taint and "SECRET_READ" in dec.session_taint


def test_medium4_and_5_identifier_budgets_and_cli_recursion_handling(tmp_path: Path, capsys) -> None:
    pol_text = 'permit(principal == Agent::"coder", action, resource == Resource::"mcp");\n'
    eng = PolicyEngine(pol_text, DEFAULT_TAINT_RULES, permissive_aliases=True)
    huge = "t" * 1_000_000
    assert eng.authorize(huge, {}).allowed is False
    assert huge not in eng._known_tools and eng._dynamic_tools == 0
    assert eng.authorize("read_file", {"k" * (MAX_IDENTIFIER_BYTES + 1): "1"}).allowed is False

    eng.capture_tools_list({"tools": [{"name": "ok_tool", "inputSchema": {"properties": {"p" * 300: {}}}}]})
    assert eng.taint.strict_arg_schemas == {} and eng.taint.schema_overflow is True
    assert eng.authorize("ok_tool", {}).allowed is False

    # Deeply nested JSON / regex / Cedar policy across all 3 CLIs -> exit 2, single-line stderr, no Traceback
    pol_f = tmp_path / "p.cedar"
    pol_f.write_text(pol_text, encoding="utf-8")
    deep_rules = tmp_path / "deep_rules.json"
    deep_rules.write_text('{"sources":' + ("[" * 15000) + ("]" * 15000) + "}", encoding="utf-8")
    deep_rx = tmp_path / "deep_rx.json"
    deep_rx.write_text(json.dumps({"sources": [{"tool": "*", "tag": "T", "content_regex": ("(" * 2500) + "a" + (")" * 2500)}]}), encoding="utf-8")
    deep_pol = tmp_path / "deep.cedar"
    deep_pol.write_text("permit(principal, action, resource) when { " + ("(" * 2500) + "true" + (")" * 2500) + " };\n", encoding="utf-8")

    assert mcp_guard_main(["--policy", str(pol_f), "--taint-rules", str(deep_rules), "--", sys.executable, "-c", "pass"]) == 2
    assert mcp_guard_main(["--policy", str(pol_f), "--taint-rules", str(deep_rx), "--", sys.executable, "-c", "pass"]) == 2
    assert lock_diff_main([str(pol_f), str(deep_pol)]) == 2
    assert agents2lock_main([str(pol_f), "--out-dir", str(tmp_path), "--tools-json", str(deep_rules)]) == 2
    err_out = capsys.readouterr().err
    assert "Traceback" not in err_out

    repo_root = Path(__file__).resolve().parents[1]
    assert len((repo_root / "README.md").read_text(encoding="utf-8").splitlines()) <= 180
