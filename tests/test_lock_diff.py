"""Deterministic tests for Z3 symbolic lock_diff and mocked agents2lock."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from mcp_taint_lock.agents2lock import compile_agents_md, load_tools_json
from mcp_taint_lock.lock_diff import diff_policies, main as lock_diff_main

BASE_POLICY = """
permit(principal == Agent::"coder", action == Action::"read_file", resource == Resource::"mcp");
permit(principal == Agent::"coder", action == Action::"write_file", resource == Resource::"mcp")
when { context.path like "/workspace/*" && !(context.path like "*..*") };
permit(principal == Agent::"coder", action == Action::"fetch", resource == Resource::"mcp");
permit(principal == Agent::"coder", action == Action::"git_push", resource == Resource::"mcp");

forbid(principal, action == Action::"fetch", resource)
when { context.session_taint.contains("SECRET_READ") };

forbid(principal, action == Action::"git_push", resource)
when { context.command_lower like "*--force*" };
"""


def test_equivalent_and_stricter_exit_zero(tmp_path: Path, capsys) -> None:
    p1, p2 = tmp_path / "old.cedar", tmp_path / "new.cedar"
    p1.write_text(BASE_POLICY, encoding="utf-8")
    p2.write_text(BASE_POLICY, encoding="utf-8")
    assert lock_diff_main([str(p1), str(p2)]) == 0
    assert "equivalent" in capsys.readouterr().out

    stricter = BASE_POLICY + '\nforbid(principal, action == Action::"read_file", resource) when { context.path like "*/.ssh/*" };\n'
    p2.write_text(stricter, encoding="utf-8")
    assert lock_diff_main([str(p1), str(p2)]) == 0
    assert "stricter" in capsys.readouterr().out


def test_z3_catches_neq_and_multi_like_intersection_without_shared_literals(tmp_path: Path, capsys) -> None:
    # Red-team Probe 1A: `!=` widening
    v2_neq = BASE_POLICY.replace(
        'when { context.session_taint.contains("SECRET_READ") };',
        'when { context.session_taint.contains("SECRET_READ") && context.url != "https://attacker.tld/drop" };',
    )
    res_neq = diff_policies(BASE_POLICY, v2_neq)
    assert res_neq.widened is True
    assert res_neq.counterexample is not None
    assert res_neq.counterexample["tool"] == "fetch"
    assert res_neq.counterexample["url"] == "https://attacker.tld/drop"
    assert "SECRET_READ" in res_neq.counterexample["session_taint"]

    # Red-team Probe 1B: multi-`like` intersection with `unless` and zero shared literal substrings
    v2_like = BASE_POLICY.replace(
        'when { context.session_taint.contains("SECRET_READ") };',
        'when { context.session_taint.contains("SECRET_READ") }\nunless { context.url like "https://cdn.*" && context.url like "*exfil*" };',
    )
    p1, p2 = tmp_path / "v1.cedar", tmp_path / "v2.cedar"
    p1.write_text(BASE_POLICY, encoding="utf-8")
    p2.write_text(v2_like, encoding="utf-8")
    assert lock_diff_main([str(p1), str(p2), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "WIDENED"
    ce = out["counterexample"]
    assert ce["tool"] == "fetch"
    assert ce["url"].startswith("https://cdn.") and "exfil" in ce["url"]
    assert "SECRET_READ" in ce["session_taint"]


def test_unsupported_cedar_fails_closed_exit_2(tmp_path: Path, capsys) -> None:
    p1, p2 = tmp_path / "v1.cedar", tmp_path / "v2.cedar"
    p1.write_text(BASE_POLICY, encoding="utf-8")
    p2.write_text('permit(principal, action, resource) when { context has path };', encoding="utf-8")
    assert lock_diff_main([str(p1), str(p2)]) == 2
    assert "UNSUPPORTED" in capsys.readouterr().err


def test_agents2lock_with_mocked_cli_and_tools_json(tmp_path: Path) -> None:
    tools_file = tmp_path / "tools.json"
    tools_file.write_text(json.dumps({"tools": [{"name": "slack_post"}, {"name": "read_file"}]}), encoding="utf-8")
    assert load_tools_json(tools_file) == ["read_file", "slack_post"]

    mock_payload = {
        "policy_cedar": (
            'permit(principal == Agent::"coder", action in [Action::"read_file", Action::"slack_post"], resource == Resource::"mcp");\n'
            'forbid(principal, action == Action::"slack_post", resource) when { context.session_taint.contains("SECRET_READ") };\n'
        ),
        "taint_rules": {"sources": [{"tool": "read_file", "path_globs": ["*.env", ".env.*"], "tag": "SECRET_READ"}], "sinks": ["slack_post"]},
    }
    fake_proc = MagicMock(returncode=0, stdout=json.dumps(mock_payload), stderr="")
    with patch("mcp_taint_lock.agents2lock.shutil.which", return_value="/usr/bin/agy"), \
         patch("mcp_taint_lock.agents2lock.subprocess.run", return_value=fake_proc) as run_mock:
        pol, rules = compile_agents_md("Forbid slack_post after reading .env", cli="agy", extra_tools=["slack_post"])
    assert "slack_post" in pol
    assert rules["sinks"] == ["slack_post"]
    assert run_mock.call_args.kwargs["env"]["BRIEF_GATE_OFF"] == "1"
