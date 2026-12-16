"""Zero-Trust Audit Round 2 v0.1.0 regression suite covering all 9 findings (H1-H4, M1-M3, L1-L2)."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import unicodedata

import pytest

from mcp_taint_lock import paths, proc_tree
from mcp_taint_lock.cedar_parser import UnsupportedCedarError
from mcp_taint_lock.jsonrpc import PARSE_ERROR_CODE, parse_bounded_json, write_json_line
from mcp_taint_lock.lock_diff import diff_policies, main as lock_diff_main
from mcp_taint_lock.mcp_guard import BLOCKED_ERROR_CODE, PolicyEngine
from mcp_taint_lock.redaction import _drain_redacted_stderr, redact_secrets
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, TaintState, validate_taint_rules

NEVER = "forbid(principal, action, resource);\n"


def test_h1_get_prompt_symbolic_domain_vs_filesystem_canon_path() -> None:
    # All 5 Kimi get_prompt counterexamples MUST return widened == True and PolicyEngine allowed == True
    for prompt_name in ("./secret", "dir\\secret", "/../secret", "secret/", "secret."):
        cedar_lit = prompt_name.replace("\\", "\\\\")
        pol = f'permit(principal == Agent::"coder", action == Action::"get_prompt", resource == Resource::"mcp") when {{ context.path == "{cedar_lit}" }};\n'
        res = diff_policies(NEVER, pol)
        assert res.widened is True and res.counterexample is not None, f"False negative on get_prompt {prompt_name!r}"
        assert res.counterexample["tool"] == "get_prompt" and res.counterexample["path"] == prompt_name
        assert PolicyEngine(pol, DEFAULT_TAINT_RULES).authorize("get_prompt", {"path": prompt_name}).allowed is True

    # Trimmed whitespace/NUL prompt names remain unreachable in both Z3 and runtime
    for unreachable_prompt in (" secret ", "secret\t", "\nsecret", "sec\\u{0000}ret"):
        pol_u = f'permit(principal, action == Action::"get_prompt", resource) when {{ context.path == "{unreachable_prompt}" }};\n'
        assert diff_policies(NEVER, pol_u).widened is False
    assert PolicyEngine('permit(principal, action == Action::"get_prompt", resource);\n', DEFAULT_TAINT_RULES).authorize(
        "get_prompt", {"path": "sec\x00ret"}
    ).allowed is False

    # Filesystem tools STILL enforce canon_path_re (widened == False on non-canonical paths)
    for fs_bad in ("/../secret", "secret/", "./secret", "dir\\\\secret", "secret."):
        pol_fs = f'permit(principal, action == Action::"read_file", resource) when {{ context.path == "{fs_bad}" }};\n'
        assert diff_policies(NEVER, pol_fs).widened is False


def test_h2_ascii_only_drive_letter_predicate() -> None:
    for caseless_drive in ("中:/secret", "中:\\secret", "한:/workspace/.env"):
        with pytest.raises(ValueError, match="colon"):
            paths.normalize_path(caseless_drive)
    for non_ascii_drive in ("中:/secret", "中:\\secret", "한:/workspace/.env", "Ä:/bar", "Ω:/baz", "É:/x", "Д:\\x"):
        with pytest.raises(ValueError, match=r"colon|case-foldable"):
            paths.normalize_path(non_ascii_drive)
        cedar_p = non_ascii_drive.replace("\\", "\\\\")
        pol = f'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp") when {{ context.path == "{cedar_p}" }};\n'
        assert PolicyEngine(pol, DEFAULT_TAINT_RULES).authorize("read_file", {"path": non_ascii_drive}).allowed is False
        assert diff_policies(NEVER, pol).widened is False


def test_h3_post_percent_decode_whitespace_and_nul_rejected_on_file_uri() -> None:
    allow_read = 'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp");\n'
    eng = PolicyEngine(allow_read, DEFAULT_TAINT_RULES)
    for bad_uri, z3_decoded in (
        ("file:////server/share/a%09", "//server/share/a\\t"),
        ("file:///workspace/a%20", "/workspace/a "),
        ("file:///workspace/a%0a", "/workspace/a\\n"),
        ("file:///workspace/a%0d", "/workspace/a\\r"),
        ("file:///workspace/a%00", "/workspace/a\\0"),
        ("\\\\?\\ /workspace/a", " /workspace/a"),
    ):
        with pytest.raises(ValueError):
            paths.normalize_path(bad_uri)
        assert eng.authorize("read_file", {"path": bad_uri}).allowed is False
        pol = f'permit(principal, action == Action::"read_file", resource) when {{ context.path == "{z3_decoded}" }};\n'
        assert diff_policies(NEVER, pol).widened is False


def test_h4_redaction_and_taint_detection_complete_catalog_parity() -> None:
    ts = TaintState(DEFAULT_TAINT_RULES)
    samples = [
        "sk-ant-api03-abcdefgh1234567890",
        "sk-generic1234567890abcdefghij",
        "sk-proj-1234567890abcdef",
        "ghp_1234567890abcdefghij1234",
        "gho_1234567890abcdefghij1234",
        "ghu_1234567890abcdefghij1234",
        "ghs_1234567890abcdefghij1234",
        "ghr_1234567890abcdefghij1234",
        "github_pat_1234567890abcdefghij1234",
        "AKIA1234567890ABCDEF",
        "ASIA1234567890ABCDEF",
        "xoxb-1234567890-abcdef",
        "xoxp-987654",
        "AIza" + ("A1b2_" * 7),
        "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEI...",
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "ANTHROPIC_API_KEY=supersecretvalue123",
        "OPENAI_API_KEY=supersecretvalue123",
        'github_token: "tok_val_998877"',
        "password=my_db_pass_99",
    ]
    for sample in samples:
        redacted = redact_secrets(sample)
        assert redacted != sample and "[REDACTED]" in redacted, f"Not redacted: {sample!r}"
        taint = ts.detect_taint("read_file", {}, {"content": [{"type": "text", "text": sample}]})
        assert "SECRET_READ" in taint, f"Redacted credential missed by detect_taint: {sample!r}"


def test_m1_strict_nested_optional_repeat_and_quantified_branch_redos_rejection() -> None:
    validate_taint_rules(DEFAULT_TAINT_RULES)
    for unsafe_rx in (
        r"(a?a?)*b",
        r"(a?)+",
        r"(a{0,1}){2,10}",
        r"(a+)+$",
        r"(a|aa)+$",
        r"(a|ab)*",
        r"a{1,1025}",
        r"a{2000}",
    ):
        with pytest.raises(ValueError, match="ReDoS"):
            validate_taint_rules({"sources": [{"tag": "SECRET_READ", "content_regex": unsafe_rx}]})

    # Safe non-nested secret regexes validate cleanly
    for safe_rx in (r"gh[pousr]_[A-Za-z0-9_]{20,}", r"A(?:KIA|SIA)[0-9A-Z]{16}", r"(?:foo|bar)_[0-9]{4,32}"):
        validate_taint_rules({"sources": [{"tag": "SECRET_READ", "content_regex": safe_rx}]})


def test_m2_concurrent_redacted_backend_stderr_drain_and_256kib_no_deadlock(tmp_path: Path) -> None:
    pol = tmp_path / "p.cedar"
    pol.write_text('permit(principal == Agent::"coder", action, resource == Resource::"mcp");\n', encoding="utf-8")
    srv = tmp_path / "stderr_flood_srv.py"
    ant_tok = "sk-ant-api03-NEVERLEAKSTDERR123456"
    aws_val = "wJalrXUtnFEMI_SUPERSECRET_STDERR"
    srv.write_text(
        "import json, sys\n"
        # Write > 320 KiB un-newlined flood + boundary-straddling secrets at 65530!
        f"sys.stderr.write(('X' * 65530) + {ant_tok!r} + ('Y' * 265000) + ' AWS_SECRET_ACCESS_KEY={aws_val}\\n')\n"
        "sys.stderr.flush()\n"
        "for raw in sys.stdin:\n"
        "    m = json.loads(raw)\n"
        "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'ok':True}})+'\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
    p = subprocess.run(cmd, input=req, capture_output=True, text=True, check=True, timeout=10)
    assert json.loads(p.stdout.strip())["result"] == {"ok": True}
    assert aws_val not in p.stderr and "NEVERLEAKSTDERR" not in p.stderr
    assert "AWS_SECRET_ACCESS_KEY=[REDACTED]" in p.stderr and "[REDACTED]" in p.stderr


def test_m3_apfs_unicode_nfc_canonicalization_and_lock_diff_consistency(tmp_path: Path) -> None:
    nfc_path = "/workspace/\ud55c.txt"
    nfd_path = "/workspace/\u1112\u1161\u11ab.txt"
    assert nfc_path != nfd_path and unicodedata.normalize("NFC", nfd_path) == nfc_path
    assert paths.normalize_path(nfd_path) == nfc_path
    assert paths.normalize_path(nfc_path) == nfc_path

    pol = (
        'permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp");\n'
        f'forbid(principal, action == Action::"read_file", resource) when {{ context.path == "{nfc_path}" }};\n'
    )
    eng = PolicyEngine(pol, DEFAULT_TAINT_RULES)
    assert eng.authorize("read_file", {"path": nfc_path}).allowed is False
    assert eng.authorize("read_file", {"path": nfd_path}).allowed is False

    # lock_diff rejects non-NFC policy text AND escaped-NFD path literals with UnsupportedCedarError (exit 2)
    nfd_pol_raw = f'permit(principal, action == Action::"read_file", resource) when {{ context.path == "{nfd_path}" }};\n'
    nfd_pol_esc = 'permit(principal, action == Action::"read_file", resource) when { context.path == "/workspace/\\u{1112}\\u{1161}\\u{11ab}.txt" };\n'
    for bad_nfd_pol in (nfd_pol_raw, nfd_pol_esc):
        with pytest.raises(UnsupportedCedarError, match="Non-NFC"):
            diff_policies(NEVER, bad_nfd_pol)
    p_old, p_new = tmp_path / "old.cedar", tmp_path / "new.cedar"
    p_old.write_text(NEVER, encoding="utf-8")
    p_new.write_text(nfd_pol_raw, encoding="utf-8")
    assert lock_diff_main([str(p_old), str(p_new)]) == 2


def test_l1_and_l2_strict_rfc8259_nan_infinity_rejection_and_readme_bounds(tmp_path: Path) -> None:
    for non_std in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValueError, match="Non-standard JSON constant"):
            parse_bounded_json(f'{{"x": {non_std}}}')
    with pytest.raises(ValueError):
        write_json_line(io.BytesIO(), {"x": float("nan")})

    pol = tmp_path / "p.cedar"
    pol.write_text('permit(principal == Agent::"coder", action, resource == Resource::"mcp");\n', encoding="utf-8")
    srv = tmp_path / "nan_srv.py"
    srv.write_text(
        "import json, sys\n"
        "for raw in sys.stdin:\n"
        "    m = json.loads(raw)\n"
        "    sys.stdout.write('{\"jsonrpc\":\"2.0\",\"id\":' + str(m['id']) + ',\"result\":{\"v\":NaN}}\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )
    cmd = [sys.executable, "-m", "mcp_taint_lock.mcp_guard", "--isolated-session", "--policy", str(pol), "--", sys.executable, str(srv)]
    inp = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"x":Infinity}}\n'
        '{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}\n'
    )
    p = subprocess.run(cmd, input=inp, capture_output=True, text=True, check=True, timeout=10)
    resps = [json.loads(line) for line in p.stdout.splitlines() if line.strip()]
    assert resps[0]["error"]["code"] == PARSE_ERROR_CODE
    assert resps[1]["id"] == 2 and resps[1]["error"]["code"] == -32603

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    assert len(readme.splitlines()) <= 180
    assert "NFC" in readme and "no per-match execution timeout" in readme


def test_hardgate_high1_singular_path_and_url_aliases_reject_non_strings() -> None:
    pol = (
        'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"move_file", Action::"fetch"], resource == Resource::"mcp");\n'
        'forbid(principal, action, resource) when { context.path like "*secret*" };\n'
    )
    eng = PolicyEngine(pol, DEFAULT_TAINT_RULES)
    assert eng.authorize("read_file", {"path": ["/workspace/ok", "secret"]}).allowed is False
    assert eng.authorize("move_file", {"source": ["/workspace/a", "/workspace/secret"], "destination": "/workspace/b"}).allowed is False
    assert eng.authorize("move_file", {"source": "/workspace/a", "destination": ["/workspace/b", "/workspace/secret"]}).allowed is False
    for key in (*paths.SINGLE_PATH_KEYS, *paths.SRC_PATH_KEYS, *paths.DST_PATH_KEYS):
        for bad_val in (["/workspace/ok"], [], ("/workspace/ok",), {"p": "/workspace/ok"}, 123, True):
            assert eng.authorize("read_file", {key: bad_val}).allowed is False, f"{key}={bad_val!r} was not rejected"
    for url_key in ("url", "uri", "href"):
        for bad_u in (["https://example.com"], [], 42, True):
            assert eng.authorize("fetch", {url_key: bad_u}).allowed is False
    assert eng.authorize("read_file", {"paths": ["/workspace/a", "/workspace/b"]}).allowed is True
    assert eng.authorize("read_file", {"paths": ["/workspace/a", "/workspace/secret"]}).allowed is False
    assert eng.authorize("read_file", {"paths": [123]}).allowed is False


def test_hardgate_high2_streaming_stderr_redactor_zero_tail_leak_across_64kib_seams() -> None:
    def _run_stream(payload: str) -> str:
        out = io.StringIO()
        _drain_redacted_stderr(io.BytesIO(payload.encode("utf-8")), out)
        return out.getvalue()

    tok_600 = "sk-ant-" + ("a" * 571) + "NEVERLEAKTAIL123456789"
    assert len(tok_600) == 600
    for offset in (65000, *range(65450, 65541)):
        res = _run_stream(("X" * offset) + tok_600 + " AFTER_OK\n")
        assert "NEVERLEAKTAIL" not in res and "sk-ant-" not in res and "[REDACTED] AFTER_OK\n" in res

    for n_pad in (24971, 99971):
        res_big = _run_stream(("X" * 65000) + "sk-ant-" + ("b" * n_pad) + "NEVERLEAKTAIL123456789 END_BIG\n")
        assert "NEVERLEAKTAIL" not in res_big and "sk-ant-" not in res_big and "[REDACTED] END_BIG\n" in res_big

    kv_secret = "AWS_SECRET_ACCESS_KEY=" + ("W" * 700) + "NEVERLEAKAWS999"
    for offset in (65000, *range(65450, 65541, 5)):
        r_kv = _run_stream(("." * offset) + kv_secret + " TAIL_KV\n")
        assert "NEVERLEAKAWS" not in r_kv and "AWS_SECRET_ACCESS_KEY=[REDACTED] TAIL_KV\n" in r_kv
    r_q = _run_stream(("." * 65000) + 'OPENAI_API_KEY="' + ("Q" * 24000) + 'NEVERLEAKQUOTED999" TAIL_Q\n')
    assert "NEVERLEAKQUOTED" not in r_q and "OPENAI_API_KEY=[REDACTED] TAIL_Q\n" in r_q

    for body_kb in (4, 30):
        pem = "-----BEGIN RSA PRIVATE KEY-----\n" + ("MIIBPEMSECRETBODY99\n" * (body_kb * 50)) + "-----END RSA PRIVATE KEY-----"
        r_pem = _run_stream(("Z" * 65000) + pem + " AFTER_PEM\n")
        assert "MIIBPEMSECRETBODY99" not in r_pem and "END RSA PRIVATE KEY" not in r_pem
        assert "[REDACTED] AFTER_PEM\n" in r_pem


def test_hardgate_high3_wrapper_adjacent_to_boundary_fails_closed() -> None:
    tmux_wrappers = {
        101: proc_tree.ProcInfo(101, 50, "sh", "t101", "sh -c mcp_guard"),
        202: proc_tree.ProcInfo(202, 50, "sh", "t202", "sh -c mcp_guard"),
        50: proc_tree.ProcInfo(50, 1, "tmux", "t50", "tmux"),
    }
    assert proc_tree.resolve_host_ancestor(101, reader=tmux_wrappers.get) == (101, "t101", False)
    assert proc_tree.resolve_host_ancestor(202, reader=tmux_wrappers.get) == (202, "t202", False)
    assert proc_tree.resolve_host_ancestor(50, reader=tmux_wrappers.get) == (50, "t50", False)

    init_wrapper = {101: proc_tree.ProcInfo(101, 1, "sh", "t101", "sh")}
    assert proc_tree.resolve_host_ancestor(101, reader=init_wrapper.get) == (101, "t101", False)

    py_under_tmux = {
        101: proc_tree.ProcInfo(101, 50, "python", "t101", "python -m pytest"),
        50: proc_tree.ProcInfo(50, 1, "tmux", "t50", "tmux"),
    }
    assert proc_tree.resolve_host_ancestor(101, reader=py_under_tmux.get) == (101, "t101", True)


def test_hardgate_low1_control_and_unicode_whitespace_rejected_in_url_tails() -> None:
    allow_fetch = 'permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp");\n'
    eng = PolicyEngine(allow_fetch, DEFAULT_TAINT_RULES)
    bad_chars = ["\x01", "\x0b", "\x0c", "\x1f", "\x7f", "\u0085", "\u00a0", "\u1680", "\u2000", "\u200a", "\u2028", "\u2029", "\u202f", "\u205f", "\u3000"]
    for ch in bad_chars:
        u = f"https://example.com/a{ch}"
        cedar_u = f"https://example.com/a\\u{{{ord(ch):04x}}}"
        assert paths.extract_url_host(u) == paths.INVALID_URL_HOST
        assert eng.authorize("fetch", {"url": u}).allowed is False
        p_url = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{cedar_u}" }};\n'
        p_inv = f'permit(principal, action == Action::"fetch", resource) when {{ context.url == "{cedar_u}" && context.url_host == "__invalid_url__" }};\n'
        assert diff_policies(NEVER, p_url).widened is False
        assert diff_policies(NEVER, p_inv).widened is False

