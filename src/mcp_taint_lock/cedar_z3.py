# SPDX-License-Identifier: GPL-3.0-or-later
"""Z3 SMT compiler with exact Cedar like-escaping and 3-way canonical URL host coupling."""

from __future__ import annotations

from typing import Any

import z3

from mcp_taint_lock.cedar_parser import Statement, UnsupportedCedarError, parse_policy
from mcp_taint_lock.paths import ASCII_WS
from mcp_taint_lock.schema import CONTEXT_STRING_ATTRS

__all__ = [
    "Statement", "UnsupportedCedarError", "build_coupling_branches",
    "collect_referenced_attrs", "collect_taint_tags", "compile_allow", "extract_concrete_str", "parse_policy",
]
_LOWER_ALIAS = {"command_lower": "command", "query_lower": "query", "url_host": "_url_host_raw"}


def _z3_str(s: str) -> Any:
    """Encode a Python str as an exact Z3 StringVal without double-unescaping '\\u{...}'."""
    return z3.StringVal(s.replace("\\", "\\u{5c}"))


def _z3_re(s: str) -> Any:
    return z3.Re(_z3_str(s))


def _ci_char(ch: str) -> Any:
    return z3.Union(_z3_re(ch), _z3_re(ch.upper())) if "a" <= ch <= "z" else _z3_re(ch)


def _like_to_re(elems: tuple[str | None, ...], case_insensitive: bool = False) -> Any:
    any_re = z3.Full(z3.ReSort(z3.StringSort()))
    parts: list[Any] = []
    for el in elems:
        if el is None:
            parts.append(any_re)
        elif el:
            parts.extend([_ci_char(c) for c in el] if case_insensitive else [_z3_re(el)])
    if not parts:
        return _z3_re("")
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def _lit_to_ci_re(lit: str) -> Any:
    if not lit:
        return _z3_re("")
    parts = [_ci_char(c) for c in lit]
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def _collect_expr_attrs(node: Any, out: set[str]) -> None:
    if node[0] == "not":
        _collect_expr_attrs(node[1], out)
    elif node[0] in ("and", "or"):
        _collect_expr_attrs(node[1], out)
        _collect_expr_attrs(node[2], out)
    elif node[0] in ("==", "!=", "like"):
        out.add(node[1])


def _collect_expr_taints(node: Any, out: set[str]) -> None:
    if node[0] == "not":
        _collect_expr_taints(node[1], out)
    elif node[0] in ("and", "or"):
        _collect_expr_taints(node[1], out)
        _collect_expr_taints(node[2], out)
    elif node[0] == "taint":
        out.add(node[1])


def collect_taint_tags(stmts: list[Statement]) -> set[str]:
    out: set[str] = set()
    for st in stmts:
        for expr in (*st.whens, *st.unlesses):
            _collect_expr_taints(expr, out)
    return out


def collect_referenced_attrs(stmts: list[Statement], tool: str) -> set[str]:
    out: set[str] = set()
    for st in stmts:
        if st.actions is not None and tool not in st.actions:
            continue
        for expr in (*st.whens, *st.unlesses):
            _collect_expr_attrs(expr, out)
    return out


def _eval_expr(node: Any, str_vars: dict[str, Any], taint_vars: dict[str, Any]) -> Any:
    op = node[0]
    if op == "bool":
        return z3.BoolVal(node[1])
    if op == "not":
        return z3.Not(_eval_expr(node[1], str_vars, taint_vars))
    if op == "and":
        return z3.And(_eval_expr(node[1], str_vars, taint_vars), _eval_expr(node[2], str_vars, taint_vars))
    if op == "or":
        return z3.Or(_eval_expr(node[1], str_vars, taint_vars), _eval_expr(node[2], str_vars, taint_vars))
    if op == "taint":
        return taint_vars[node[1]]

    attr, val = node[1], node[2]
    if attr in _LOWER_ALIAS:
        base_var = str_vars[_LOWER_ALIAS[attr]]
        if op == "like":
            has_upper = any(el is not None and any("A" <= c <= "Z" for c in el) for el in val)
            return z3.BoolVal(False) if has_upper else z3.InRe(base_var, _like_to_re(val, case_insensitive=True))
        has_upper = any("A" <= c <= "Z" for c in val)
        if op == "==":
            return z3.BoolVal(False) if has_upper else z3.InRe(base_var, _lit_to_ci_re(val))
        if op == "!=":
            return z3.BoolVal(True) if has_upper else z3.Not(z3.InRe(base_var, _lit_to_ci_re(val)))

    if op == "==":
        return str_vars[attr] == _z3_str(val)
    if op == "!=":
        return str_vars[attr] != _z3_str(val)
    if op == "like":
        return z3.InRe(str_vars[attr], _like_to_re(val))
    raise UnsupportedCedarError(f"Unsupported AST op: {op!r}")


def compile_allow(stmts: list[Statement], tool: str, str_vars: dict[str, Any], taint_vars: dict[str, Any]) -> Any:
    permits, forbids = [], []
    for st in stmts:
        if st.actions is not None and tool not in stmts_actions(st):
            continue
        clauses = [_eval_expr(e, str_vars, taint_vars) for e in st.whens]
        clauses += [z3.Not(_eval_expr(e, str_vars, taint_vars)) for e in st.unlesses]
        cond = z3.And(*clauses) if clauses else z3.BoolVal(True)
        (permits if st.effect == "permit" else forbids).append(cond)
    permit_expr = z3.Or(*permits) if permits else z3.BoolVal(False)
    forbid_expr = z3.Or(*forbids) if forbids else z3.BoolVal(False)
    return z3.And(permit_expr, z3.Not(forbid_expr))


def stmts_actions(st: Statement) -> set[str]:
    return st.actions or set()


def _url_branches(url: Any, host_raw: Any, ws_ch: Any) -> list[Any]:
    """Exact reachable URL host grammar matching paths.extract_url_host() 1-for-1 (strict port 1..65535)."""
    alpha = z3.Union(z3.Range("a", "z"), z3.Range("A", "Z"))
    d09, d19 = z3.Range("0", "9"), z3.Range("1", "9")
    host_re = z3.Plus(z3.Union(alpha, d09, _z3_re("."), _z3_re("-")))
    http_sch_re = z3.Union(_lit_to_ci_re("http://"), _lit_to_ci_re("https://"))
    port_num = z3.Union(
        z3.Concat(d19, z3.Loop(d09, 0, 3)),
        z3.Concat(z3.Range("1", "5"), z3.Loop(d09, 4, 4)),
        z3.Concat(_z3_re("6"), z3.Range("0", "4"), z3.Loop(d09, 3, 3)),
        z3.Concat(_z3_re("65"), z3.Range("0", "4"), z3.Loop(d09, 2, 2)),
        z3.Concat(_z3_re("655"), z3.Range("0", "2"), d09),
        z3.Concat(_z3_re("6553"), z3.Range("0", "5")),
    )
    port_re = z3.Union(_z3_re(""), z3.Concat(_z3_re(":"), port_num))
    tail_ok = z3.Star(z3.Diff(z3.AllChar(z3.ReSort(z3.StringSort())), ws_ch))
    tail_re = z3.Union(_z3_re(""), z3.Concat(z3.Union(_z3_re("/"), _z3_re("?"), _z3_re("#")), tail_ok))
    file_re = z3.Concat(_lit_to_ci_re("file://"), z3.Option(_lit_to_ci_re("localhost")), _z3_re("/"), tail_ok)
    case1_re = z3.Union(_z3_re(""), file_re)

    sch_v, port_v, tail_v = z3.String("_s"), z3.String("_p"), z3.String("_t")
    branch_no_host = z3.And(host_raw == _z3_str(""), z3.InRe(url, case1_re))
    branch_http = z3.And(
        z3.InRe(sch_v, http_sch_re),
        z3.InRe(host_raw, host_re),
        z3.InRe(port_v, port_re),
        z3.InRe(tail_v, tail_re),
        url == z3.Concat(sch_v, host_raw, port_v, tail_v),
    )
    return [branch_no_host, branch_http]


def build_coupling_branches(
    str_vars: dict[str, Any], referenced: set[str], tool: str = "",
) -> tuple[list[Any], list[Any]]:
    """Return (base_constraints, url_branches) for exact branch-split SMT solving."""
    any_re = z3.Full(z3.ReSort(z3.StringSort()))
    all_ch = z3.AllChar(z3.ReSort(z3.StringSort()))
    uni_ws_ch = z3.Union(
        _z3_re("\x85"), _z3_re("\xa0"), _z3_re("\u1680"), z3.Range("\u2000", "\u200a"),
        z3.Range("\u2028", "\u2029"), _z3_re("\u202f"), _z3_re("\u205f"), _z3_re("\u3000"),
    )
    url_bad_ch = z3.Union(z3.Range("\x00", "\x20"), _z3_re("\x7f"), uni_ws_ch)
    py_ws_ch = z3.Union(z3.Range("\x09", "\x0d"), z3.Range("\x1c", "\x20"), uni_ws_ch)
    non_sp = z3.Plus(z3.Diff(all_ch, py_ws_ch))
    norm_ws = z3.Union(_z3_re(""), z3.Concat(non_sp, z3.Star(z3.Concat(_z3_re(" "), non_sp))))
    path_ws_ch = z3.Union(*(_z3_re(c) for c in ASCII_WS))
    path_non_ws = z3.Diff(all_ch, path_ws_ch)
    trimmed_re = z3.Union(path_non_ws, z3.Concat(path_non_ws, any_re, path_non_ws))
    no_nul_ch = z3.Diff(all_ch, _z3_re("\x00"))
    prompt_non_ws = z3.Diff(no_nul_ch, path_ws_ch)
    prompt_path_re = z3.Union(_z3_re(""), prompt_non_ws, z3.Concat(prompt_non_ws, z3.Star(no_nul_ch), prompt_non_ws))
    upper_ch = z3.Range("A", "Z")
    no_upper_ch = z3.Diff(all_ch, upper_ch)
    vis_non_ws = z3.Diff(no_upper_ch, path_ws_ch)
    canon_vis_re = z3.Union(_z3_re(""), vis_non_ws, z3.Concat(vis_non_ws, z3.Star(no_upper_ch), vis_non_ws))
    non_slash = z3.Diff(all_ch, _z3_re("/"))
    bad_dot_seg = z3.Union(
        z3.Concat(z3.Diff(non_slash, _z3_re(".")), _z3_re(".")),
        z3.Concat(non_slash, non_slash, z3.Star(non_slash), _z3_re(".")),
    )
    bad_seg_re = z3.Union(bad_dot_seg, z3.Concat(z3.Star(non_slash), _z3_re(" ")))
    seg_left = z3.Union(_z3_re(""), z3.Concat(any_re, _z3_re("/")))
    seg_right = z3.Union(_z3_re(""), z3.Concat(_z3_re("/"), any_re))
    valid_drive_colon = z3.Concat(
        z3.Range("a", "z"), _z3_re(":/"), z3.Star(z3.Diff(all_ch, z3.Union(_z3_re(":"), upper_ch))),
    )
    bad_path_re = z3.Union(
        _z3_re("."),
        _z3_re(".."),
        z3.Concat(any_re, _z3_re("\x00"), any_re),
        z3.Concat(any_re, _z3_re("\\"), any_re),
        z3.Concat(_z3_re("//?/"), any_re),
        z3.Concat(all_ch, any_re, _z3_re("//"), any_re),
        z3.Concat(_z3_re("./"), any_re),
        z3.Concat(any_re, _z3_re("/./"), any_re),
        z3.Concat(any_re, _z3_re("/../"), any_re),
        z3.Concat(any_re, _z3_re("/.")),
        z3.Concat(any_re, _z3_re("/..")),
        z3.Diff(z3.Concat(z3.Plus(all_ch), _z3_re("/")), z3.Concat(z3.Range("a", "z"), _z3_re(":/"))),
        z3.Diff(z3.Concat(any_re, _z3_re(":"), any_re), valid_drive_colon),
        z3.Concat(seg_left, bad_seg_re, seg_right),
    )
    canon_path_re = z3.Union(_z3_re(""), z3.Diff(trimmed_re, bad_path_re))
    active_raw = {_LOWER_ALIAS.get(a, a) for a in referenced}
    if "url_host" in referenced:
        active_raw.add("url")
    base: list[Any] = []
    for attr in CONTEXT_STRING_ATTRS:
        if attr in _LOWER_ALIAS:
            continue
        var = str_vars[attr]
        if attr not in active_raw:
            base.append(var == _z3_str(""))
        elif attr in ("command", "query"):
            base.append(z3.InRe(var, norm_ws))
        elif attr == "path":
            base.append(z3.InRe(var, prompt_path_re if tool == "get_prompt" else canon_path_re))
        elif attr == "repo_visibility":
            base.append(z3.InRe(var, canon_vis_re))
    if "url" in referenced or "url_host" in referenced:
        url_brs = _url_branches(str_vars["url"], str_vars["_url_host_raw"], url_bad_ch)
    else:
        url_brs = [z3.BoolVal(True)]
    return base, url_brs


def _decode_z3_escapes(raw: str) -> str:
    out, i = [], 0
    while i < len(raw):
        if raw[i : i + 3] == "\\u{" and "}" in raw[i + 3 :]:
            end = raw.index("}", i + 3)
            out.append(chr(int(raw[i + 3 : end], 16)))
            i = end + 1
        else:
            out.append(raw[i])
            i += 1
    return "".join(out)


def extract_concrete_str(expr: z3.ExprRef) -> str:
    val = z3.simplify(expr)
    if z3.is_string_value(val):
        return _decode_z3_escapes(val.as_string())
    decl = val.decl().name()
    if decl == "str.++":
        return "".join(extract_concrete_str(arg) for arg in val.children())
    if decl == "str.power" and len(val.children()) == 2:
        count = val.children()[1].as_long() if z3.is_int_value(val.children()[1]) else 1
        return extract_concrete_str(val.children()[0]) * max(0, min(count, 4096))
    raise UnsupportedCedarError(f"Non-concrete Z3 string model term: {val}")
