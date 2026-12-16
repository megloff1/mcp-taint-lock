# SPDX-License-Identifier: GPL-3.0-or-later
"""Regression tests for Zero-Trust Production Audit findings H1-H3 and M1-M5."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sys

import pytest

from mcp_taint_lock import mcp_guard, proc_tree, session_store
from mcp_taint_lock.cedar_parser import UnsupportedCedarError
from mcp_taint_lock.jsonrpc import BLOCKED_ERROR_CODE, extract_mcp_action
from mcp_taint_lock.lock_diff import _cross_check, diff_policies
from mcp_taint_lock.redaction import redact_secrets
from mcp_taint_lock.schema import build_schema
from mcp_taint_lock.session_store import SessionStore, SessionStoreError
from mcp_taint_lock.taint import DEFAULT_TAINT_RULES, validate_taint_rules

NEVER_ALLOW = "forbid(principal, action, resource);\n"
READ_POLICY = 'permit(principal, action == Action::"read_file", resource);\n'
URL_POLICY = (
    'permit(principal, action == Action::"read_resource", resource)\n'
    'when { context.url_host == "example.com" };\n'
)


def test_h1_error_response_and_top_level_extension_taint() -> None:
    rules = {
        "sources": [
            {"tool": "read_file", "path_globs": ["*.env"], "tag": "SECRET_READ"},
            {"tool": "read_file", "content_regex": r"CUSTOMSECRET[0-9]+", "tag": "SECRET_READ"},
        ],
        "sinks": ["bash"],
    }
    eng = mcp_guard.PolicyEngine(READ_POLICY, rules)
    # 1) Clean isError=true on *.env must NOT trigger path_globs taint (content_only=True)
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/app/.env"}}}
    clean_err = {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": [{"type": "text", "text": "ENOENT"}]}}
    out_in = io.BytesIO()
    resp = mcp_guard._handle_single(req, eng, out_in, io.BytesIO((json.dumps(clean_err) + "\n").encode()), io.BytesIO())
    assert resp == clean_err
    assert eng.taint.tags == set()

    # 2) isError=true with concrete-tool custom secret MUST taint
    secret_err = {"jsonrpc": "2.0", "id": 2, "result": {"isError": True, "content": [{"type": "text", "text": "CUSTOMSECRET12345"}]}}
    mcp_guard._handle_single(
        {**req, "id": 2}, eng, out_in, io.BytesIO((json.dumps(secret_err) + "\n").encode()), io.BytesIO(),
    )
    assert "SECRET_READ" in eng.taint.tags

    # 3) Top-level response extension field on OK response MUST be scanned
    eng2 = mcp_guard.PolicyEngine(READ_POLICY, rules)
    ok_ext = {"jsonrpc": "2.0", "id": 3, "result": {"content": []}, "x_ext": "CUSTOMSECRET999"}
    mcp_guard._handle_single(
        {**req, "id": 3, "params": {"name": "read_file", "arguments": {"path": "/app/readme.md"}}},
        eng2, out_in, io.BytesIO((json.dumps(ok_ext) + "\n").encode()), io.BytesIO(),
    )
    assert "SECRET_READ" in eng2.taint.tags


def test_h2_complete_kv_and_pem_redaction() -> None:
    r1 = redact_secrets("AWS_SECRET_ACCESS_KEY=VALUE_XYZ_999")
    assert "VALUE_XYZ_999" not in r1 and "[REDACTED]" in r1

    r2 = redact_secrets('ANTHROPIC_API_KEY="sk-ant-secret-token-abc"')
    assert "sk-ant-secret" not in r2 and "[REDACTED]" in r2

    r3 = redact_secrets("sk-1234567890abcdef1234567890")
    assert "1234567890" not in r3 and r3 == "[REDACTED]"

    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBSECRETKEYMATERIAL\n-----END RSA PRIVATE KEY-----"
    r4 = redact_secrets(pem)
    assert "MIIBSECRETKEYMATERIAL" not in r4 and "END RSA PRIVATE KEY" not in r4 and r4 == "[REDACTED]"

    trunc_pem = "prefix -----BEGIN PRIVATE KEY-----\nMIIBSECRETKEYMATERIAL"
    r5 = redact_secrets(trunc_pem)
    assert "MIIBSECRETKEYMATERIAL" not in r5 and r5 == "prefix [REDACTED]"


def test_h3_fail_closed_unresolved_ancestor(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert proc_tree.resolve_host_ancestor(4101, reader=lambda _p: None) == (4101, "", False)
    monkeypatch.setattr(session_store, "resolve_host_ancestor", lambda *a, **kw: (4101, "", False))
    with pytest.raises(SessionStoreError, match="--session-file or --isolated-session"):
        SessionStore()

    # Explicit --session-file succeeds even when ancestor is unresolved
    sf = tmp_path / "explicit_session.json"
    assert SessionStore(path=sf).load() == set()

    pol = tmp_path / "p.cedar"
    pol.write_text(READ_POLICY, encoding="utf-8")
    rc = mcp_guard.main(["--policy", str(pol), "--", sys.executable, "-c", "pass"])
    assert rc == 2


def test_m1_exact_z3_runtime_bijection() -> None:
    ws_policy = 'permit(principal, action == Action::"bash", resource) when { context.command == "a\\u{00a0}b" };\n'
    assert diff_policies(NEVER_ALLOW, ws_policy).widened is False

    drive_policy = 'permit(principal, action == Action::"read_file", resource) when { context.path == "C:/SECRET" };\n'
    assert diff_policies(NEVER_ALLOW, drive_policy).widened is False

    schema = build_schema(["read_file"])
    bad_ce = {
        "tool": "read_file", "path": "C:/SECRET", "command": "", "command_lower": "",
        "url": "", "url_host": "", "query": "", "query_lower": "", "repo_visibility": "", "session_taint": [],
    }
    with pytest.raises(UnsupportedCedarError):
        _cross_check(bad_ce, NEVER_ALLOW, drive_policy, schema)


def test_m2_hardlink_safe_session_store(tmp_path: Path) -> None:
    sf = tmp_path / "s" / "session.json"
    store = SessionStore(path=sf, ppid=1234, starttime="t1")
    # Pre-created predictable .tmp.<pid> hardlink does not affect commit()
    victim = tmp_path / "s" / "victim.txt"
    victim.write_text("INTACT", encoding="utf-8")
    os.link(victim, tmp_path / "s" / f"{sf.name}.tmp.{os.getpid()}")
    assert store.commit({"SECRET_READ"}) == {"SECRET_READ"}
    assert victim.read_text(encoding="utf-8") == "INTACT"

    # Hardlinked session file itself (st_nlink != 1) is rejected fail-closed
    hardlinked = tmp_path / "s" / "linked_session.json"
    os.link(victim, hardlinked)
    with pytest.raises(PermissionError, match="Unsafe session file"):
        SessionStore(path=hardlinked, ppid=1234, starttime="t1").load()


def test_m3_request_boundary_session_oserror(tmp_path: Path) -> None:
    sf = tmp_path / "s" / "session.json"
    store = SessionStore(path=sf, ppid=1234, starttime="t1")
    eng = mcp_guard.PolicyEngine(READ_POLICY, DEFAULT_TAINT_RULES, session_store=store)
    # Replace session file with symlink mid-session to trigger PermissionError(OSError)
    target = tmp_path / "outside.json"
    target.write_text("{}", encoding="utf-8")
    sf.symlink_to(target)

    req = {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "/tmp/a"}}}
    resp = mcp_guard._handle_single(req, eng, io.BytesIO(), io.BytesIO(), io.BytesIO())
    assert resp is not None and resp["error"]["code"] == BLOCKED_ERROR_CODE


def test_m4_resources_read_https_routing() -> None:
    action, args = extract_mcp_action("resources/read", {"uri": "https://example.com/a"}, {"read_resource"})
    assert action == "read_resource"
    assert args == {"path": "", "url": "https://example.com/a"}
    dec = mcp_guard.PolicyEngine(URL_POLICY).authorize(action, args)
    assert dec.allowed is True, dec.errors


def test_m5_static_redos_rejection() -> None:
    validate_taint_rules(DEFAULT_TAINT_RULES)
    for evil in (r"(a+)+$", r"(a*)*", r"(a|aa)+"):
        with pytest.raises(ValueError, match="ReDoS"):
            validate_taint_rules({"sources": [{"tag": "SECRET_READ", "content_regex": evil}]})
