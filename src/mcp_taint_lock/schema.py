# SPDX-License-Identifier: GPL-3.0-or-later
"""Strict Cedar schema definition and policy validation for MCP tool calls."""

from __future__ import annotations

import re
from typing import Iterable

import cedarpy

DEFAULT_TOOLS: tuple[str, ...] = (
    "read_file",
    "read_resource",
    "get_prompt",
    "write_file",
    "edit_file",
    "fetch",
    "http_post",
    "bash",
    "git_push",
    "sql_query",
    "github_comment",
)

CONTEXT_STRING_ATTRS: tuple[str, ...] = (
    "path",
    "command",
    "command_lower",
    "url",
    "url_host",
    "query",
    "query_lower",
    "repo_visibility",
)

_ACTION_RE = re.compile(r'Action::("(?:\\.|[^"\\])*")')
_TAINT_RE = re.compile(r'session_taint\.contains\(("(?:\\.|[^"\\])*")\)')
_COMMENT_RE = re.compile(r"//[^\n]*")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_SIMPLE_ESC = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'", "0": "\x00"}
_CEDAR_REQ_ESC = str.maketrans({"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t", "\x00": "\\0"})


def decode_cedar_escape(tok: str, i: int, end: int, *, allow_star: bool = False) -> tuple[str, int, bool]:
    """Decode Cedar escape starting at tok[i] == '\\'. Returns (char, next_i, is_wildcard)."""
    if i + 1 >= end:
        raise ValueError(f"Truncated Cedar escape in {tok!r}")
    nxt = tok[i + 1]
    if allow_star and nxt == "*":
        return "*", i + 2, False
    if nxt in _SIMPLE_ESC:
        return _SIMPLE_ESC[nxt], i + 2, False
    if nxt == "u" and i + 2 < end and tok[i + 2] == "{":
        close = tok.find("}", i + 3, end)
        if close != -1:
            hx = tok[i + 3 : close]
            if 1 <= len(hx) <= 6 and all(c in _HEX_CHARS for c in hx):
                cp = int(hx, 16)
                if cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                    ch = chr(cp)
                    return ch, close + 1, (allow_star and ch == "*")
    raise ValueError(f"Invalid Cedar string escape near {tok[i : min(end, i + 12)]!r}")


def unescape_cedar_str(tok: str) -> str:
    """Unquote a Cedar string literal token '\"...\"' following Cedar escape rules."""
    if len(tok) < 2 or tok[0] != '"' or tok[-1] != '"':
        raise ValueError(f"Expected Cedar string literal, got {tok!r}")
    out, i, end = [], 1, len(tok) - 1
    while i < end:
        if tok[i] == "\\":
            ch, i, _ = decode_cedar_escape(tok, i, end, allow_star=False)
            out.append(ch)
        else:
            out.append(tok[i])
            i += 1
    return "".join(out)


def _extract_unquoted(rx: re.Pattern[str], policy_text: str) -> set[str]:
    out: set[str] = set()
    for m in rx.finditer(policy_text):
        try:
            out.add(unescape_cedar_str(m.group(1)))
        except ValueError:
            pass
    return out


def extract_tools(policy_text: str) -> set[str]:
    """Return all Action::"<tool>" names referenced in a Cedar policy."""
    return _extract_unquoted(_ACTION_RE, policy_text)


def extract_taint_tags(policy_text: str) -> set[str]:
    """Return all session_taint tags referenced in a Cedar policy."""
    return _extract_unquoted(_TAINT_RE, policy_text)


def build_schema(tools: Iterable[str] = ()) -> dict:
    """Build a strict Cedar JSON schema for MCP tool authorization."""
    all_tools = sorted(set(DEFAULT_TOOLS) | {t for t in tools if t})
    attrs = {name: {"type": "String"} for name in CONTEXT_STRING_ATTRS}
    attrs["session_taint"] = {"type": "Set", "element": {"type": "String"}}
    action_def = {
        "appliesTo": {
            "principalTypes": ["Agent"],
            "resourceTypes": ["Resource"],
            "context": {"type": "Record", "attributes": attrs},
        }
    }
    return {
        "": {
            "entityTypes": {"Agent": {}, "Resource": {}},
            "actions": {tool: action_def for tool in all_tools},
        }
    }


def make_request(tool: str, context: dict, principal: str = "coder") -> dict:
    """Construct a Cedar authorization request dictionary."""
    return {
        "principal": f'Agent::"{principal.translate(_CEDAR_REQ_ESC)}"',
        "action": f'Action::"{tool.translate(_CEDAR_REQ_ESC)}"',
        "resource": 'Resource::"mcp"',
        "context": context,
    }


MAX_POLICY_BYTES = 1_048_576
MAX_POLICY_DEPTH = 64
MAX_STMT_OPERATORS = 512


def _check_policy_bounds(policy_text: str) -> str | None:
    if len(policy_text.encode("utf-8")) > MAX_POLICY_BYTES:
        return f"Cedar policy exceeds {MAX_POLICY_BYTES} bytes"
    depth, ops, i, n = 0, 0, 0, len(policy_text)
    while i < n:
        ch = policy_text[i]
        if ch == "/" and i + 1 < n and policy_text[i + 1] == "/":
            nl = policy_text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == '"':
            i += 1
            while i < n and policy_text[i] != '"':
                i += 2 if policy_text[i] == "\\" else 1
            i += 1
            continue
        if ch in "({[":
            depth += 1
            if depth > MAX_POLICY_DEPTH:
                return f"Cedar policy nesting depth exceeds {MAX_POLICY_DEPTH}"
        elif ch in ")}]":
            depth = max(0, depth - 1)
        elif ch == ";":
            ops = 0
        elif ch in "!&|":
            ops += 1
            if ops > MAX_STMT_OPERATORS:
                return f"Cedar statement operator count exceeds {MAX_STMT_OPERATORS}"
        i += 1
    return None


def validate_policy(policy_text: str, extra_tools: Iterable[str] = ()) -> list[str]:
    """Validate policy syntax and schema conformance via cedarpy. Returns errors."""
    if not _COMMENT_RE.sub("", policy_text).strip():
        return ["Policy text is empty or contains only comments"]
    if bound_err := _check_policy_bounds(policy_text):
        return [bound_err]
    tools = set(DEFAULT_TOOLS) | extract_tools(policy_text) | set(extra_tools)
    schema = build_schema(tools)
    probe_tool = sorted(tools)[0]
    ctx = {attr: "" for attr in CONTEXT_STRING_ATTRS}
    ctx["session_taint"] = []
    req = make_request(probe_tool, ctx)
    try:
        res = cedarpy.is_authorized(req, policy_text, [], schema=schema)
    except Exception as exc:
        return [str(exc)]
    return [str(err) for err in res.diagnostics.errors]
