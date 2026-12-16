# SPDX-License-Identifier: GPL-3.0-or-later
"""Z3 SMT symbolic privilege-escalation diff for Cedar policies."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any
import unicodedata

import cedarpy
import z3

from mcp_taint_lock import __version__
from mcp_taint_lock.cedar_z3 import (
    UnsupportedCedarError,
    build_coupling_branches,
    collect_referenced_attrs,
    collect_taint_tags,
    compile_allow,
    extract_concrete_str,
    parse_policy,
)
from mcp_taint_lock.paths import ASCII_WS, INVALID_URL_HOST, ascii_lower, extract_url_host, normalize_path
from mcp_taint_lock.redaction import eprint
from mcp_taint_lock.schema import (
    CONTEXT_STRING_ATTRS,
    DEFAULT_TOOLS,
    build_schema,
    extract_tools,
    make_request,
    validate_policy,
)


@dataclass
class DiffResult:
    widened: bool
    narrowed: bool
    counterexample: dict | None = None
    checked_tools: int = 0


def _extract_model(model: z3.ModelRef, tool: str, str_vars: dict, taint_vars: dict) -> dict:
    vals = {
        attr: extract_concrete_str(model.eval(str_vars[attr], model_completion=True))
        for attr in ("path", "command", "url", "query", "repo_visibility")
    }
    taint_list = sorted(tag for tag, var in taint_vars.items() if z3.is_true(model.eval(var, model_completion=True)))
    return {
        "tool": tool,
        "path": vals["path"],
        "command": vals["command"],
        "command_lower": ascii_lower(vals["command"]),
        "url": vals["url"],
        "url_host": extract_url_host(vals["url"]),
        "query": vals["query"],
        "query_lower": ascii_lower(vals["query"]),
        "repo_visibility": ascii_lower(vals["repo_visibility"]),
        "session_taint": taint_list,
    }


def _check_expr_nfc(node: Any) -> None:
    op = node[0]
    if op == "not":
        _check_expr_nfc(node[1])
    elif op in ("and", "or"):
        _check_expr_nfc(node[1]); _check_expr_nfc(node[2])
    elif op in ("==", "!=") and node[1] == "path":
        if unicodedata.normalize("NFC", node[2]) != node[2]:
            raise UnsupportedCedarError("Non-NFC Unicode path literal unsupported in lock_diff")
    elif op == "like" and node[1] == "path":
        for el in node[2]:
            if el is not None and unicodedata.normalize("NFC", el) != el:
                raise UnsupportedCedarError("Non-NFC Unicode path literal unsupported in lock_diff")


def _check_stmts_nfc(stmts: list[Any]) -> None:
    for st in stmts:
        if st.actions == {"get_prompt"}:
            continue
        for expr in (*st.whens, *st.unlesses):
            _check_expr_nfc(expr)


def _cross_check(ce: dict, old_policy: str, new_policy: str, schema: dict, tool: str | None = None) -> None:
    act = ce["tool"] if tool is None else tool
    ctx = {attr: ce[attr] for attr in CONTEXT_STRING_ATTRS}
    if act == "get_prompt":
        if "\x00" in ctx["path"] or ctx["path"] != ctx["path"].strip(ASCII_WS):
            raise UnsupportedCedarError(f"Non-canonical Z3 prompt model: {ctx['path']!r}")
        canon_path = ctx["path"]
    else:
        if unicodedata.normalize("NFC", ctx["path"]) != ctx["path"]:
            raise UnsupportedCedarError("Non-NFC Unicode path literal unsupported in lock_diff")
        try:
            canon_path = normalize_path(ctx["path"])
        except ValueError as exc:
            raise UnsupportedCedarError(f"Non-canonical Z3 path model: {ctx['path']!r}") from exc
        if canon_path in (".", ".."):
            raise UnsupportedCedarError(f"Non-canonical relative dot Z3 path model: {ctx['path']!r}")
    url_host = extract_url_host(ctx["url"])
    if (
        canon_path != ctx["path"]
        or ctx["command"] != " ".join(ctx["command"].split())
        or ctx["command_lower"] != ascii_lower(ctx["command"])
        or ctx["query"] != " ".join(ctx["query"].split())
        or ctx["query_lower"] != ascii_lower(ctx["query"])
        or url_host == INVALID_URL_HOST
        or ctx["url_host"] != url_host
        or ctx["repo_visibility"] != ascii_lower(ctx["repo_visibility"].strip(ASCII_WS))
    ):
        raise UnsupportedCedarError(f"Non-canonical Z3 context model: {ctx!r}")
    ctx["session_taint"] = ce["session_taint"]
    req = make_request(ce["tool"], ctx)
    old_res = cedarpy.is_authorized(req, old_policy, [], schema=schema)
    new_res = cedarpy.is_authorized(req, new_policy, [], schema=schema)
    old_ok = bool(old_res.allowed) and not old_res.diagnostics.errors
    new_ok = bool(new_res.allowed) and not new_res.diagnostics.errors
    if old_ok or not new_ok:
        raise UnsupportedCedarError(f"Z3/cedarpy divergence on {ce!r}: old={old_ok}, new={new_ok}")


def _solve_branches(base: list[Any], branches: list[Any], phi: Any, timeout_ms: int = 4000) -> tuple[Any, z3.ModelRef | None]:
    saw_unknown = False
    for br in branches:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        s.add(*base, br, phi)
        st = s.check()
        if st == z3.sat:
            return z3.sat, s.model()
        if st == z3.unknown:
            saw_unknown = True
    return (z3.unknown, None) if saw_unknown else (z3.unsat, None)


def diff_policies(old_policy: str, new_policy: str) -> DiffResult:
    """Symbolically prove equivalence/strictness or emit a cedarpy-verified counterexample."""
    for label, text in (("old_policy", old_policy), ("new_policy", new_policy)):
        if errs := validate_policy(text):
            raise UnsupportedCedarError(f"Invalid {label}: {errs[0]}")
    old_stmts = parse_policy(old_policy)
    new_stmts = parse_policy(new_policy)
    if not old_stmts or not new_stmts:
        raise UnsupportedCedarError("Policy contains no statements")
    _check_stmts_nfc(old_stmts)
    _check_stmts_nfc(new_stmts)

    combined = old_policy + "\n" + new_policy
    tools = sorted(set(DEFAULT_TOOLS) | extract_tools(combined) | {"__other_tool__"})
    taint_tags = sorted(collect_taint_tags(old_stmts) | collect_taint_tags(new_stmts))
    schema = build_schema(tools)

    str_vars = {attr: z3.String(attr) for attr in (*CONTEXT_STRING_ATTRS, "_url_host_raw")}
    taint_vars = {tag: z3.Bool(f"taint_{tag}") for tag in taint_tags}

    narrowed = False
    for tool in tools:
        ref = collect_referenced_attrs(old_stmts, tool) | collect_referenced_attrs(new_stmts, tool)
        base, url_brs = build_coupling_branches(str_vars, ref, tool=tool)
        old_allow = compile_allow(old_stmts, tool, str_vars, taint_vars)
        new_allow = compile_allow(new_stmts, tool, str_vars, taint_vars)

        st, model = _solve_branches(base, url_brs, z3.And(new_allow, z3.Not(old_allow)))
        if st == z3.unknown:
            raise UnsupportedCedarError(f"Z3 returned unknown while checking widening for tool {tool!r}")
        if st == z3.sat and model is not None:
            ce = _extract_model(model, tool, str_vars, taint_vars)
            _cross_check(ce, old_policy, new_policy, schema, tool=tool)
            return DiffResult(widened=True, narrowed=narrowed, counterexample=ce, checked_tools=len(tools))

        if not narrowed:
            nst, _ = _solve_branches(base, url_brs, z3.And(old_allow, z3.Not(new_allow)))
            if nst == z3.unknown:
                raise UnsupportedCedarError(f"Z3 returned unknown while checking narrowing for tool {tool!r}")
            if nst == z3.sat:
                narrowed = True

    return DiffResult(widened=False, narrowed=narrowed, counterexample=None, checked_tools=len(tools))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Z3 SMT symbolic privilege-escalation diff for Cedar policies")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("old_policy", help="Path to baseline policy.cedar")
    parser.add_argument("new_policy", help="Path to candidate policy.cedar")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = parser.parse_args(argv)
    try:
        old_text = Path(args.old_policy).read_text(encoding="utf-8")
        new_text = Path(args.new_policy).read_text(encoding="utf-8")
        res = diff_policies(old_text, new_text)
    except (OSError, UnsupportedCedarError, RecursionError) as exc:
        eprint(f"UNSUPPORTED: {' '.join(str(exc).split())}")
        return 2

    if res.widened and res.counterexample is not None:
        ce = res.counterexample
        if args.as_json:
            print(json.dumps({"status": "WIDENED", "counterexample": ce, "checked_tools": res.checked_tools}))
        else:
            print(
                f"WIDENED: (tool={ce['tool']!r}, path={ce['path']!r}, command={ce['command']!r}, "
                f"url={ce['url']!r}, url_host={ce['url_host']!r}, session_taint={ce['session_taint']!r})"
            )
        return 1

    status = "stricter" if res.narrowed else "equivalent"
    if args.as_json:
        print(json.dumps({"status": status.upper(), "checked_tools": res.checked_tools}))
    else:
        print(f"OK: {status} (Z3-proved across {res.checked_tools} tools)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
