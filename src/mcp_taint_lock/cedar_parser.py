# SPDX-License-Identifier: GPL-3.0-or-later
"""Strict recursive-descent parser for the mcp-taint-lock Cedar policy fragment."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

from mcp_taint_lock.schema import CONTEXT_STRING_ATTRS, decode_cedar_escape, unescape_cedar_str


class UnsupportedCedarError(ValueError):
    """Raised when a Cedar policy uses a construct outside the Z3-encoded fragment."""


_TOKEN_RE = re.compile(
    r'\s*(?://[^\n]*|"(?:\\.|[^"\\])*"|==|!=|&&|\|\||::|[(){}\[\],;!.@]|[A-Za-z_]\w*)',
    re.DOTALL,
)


@dataclass
class Statement:
    effect: str  # "permit" | "forbid"
    actions: set[str] | None  # None means wildcard action
    whens: list[Any]
    unlesses: list[Any]


def _tokenize(text: str) -> list[str]:
    tokens, pos, n = [], 0, len(text)
    while pos < n:
        while pos < n and text[pos].isspace():
            pos += 1
        if pos >= n:
            break
        m = _TOKEN_RE.match(text, pos)
        if not m:
            raise UnsupportedCedarError(f"Unexpected syntax near: {text[pos:pos + 24]!r}")
        tok = m.group(0).strip()
        pos = m.end()
        if tok and not tok.startswith("//") and not tok.startswith("/*"):
            tokens.append(tok)
    return tokens


def _unquote(tok: str) -> str:
    try:
        return unescape_cedar_str(tok)
    except ValueError as exc:
        raise UnsupportedCedarError(str(exc)) from exc


def _unquote_like(tok: str) -> tuple[str | None, ...]:
    if len(tok) < 2 or tok[0] != '"' or tok[-1] != '"':
        raise UnsupportedCedarError(f"Expected string literal after like, got {tok!r}")
    elems: list[str | None] = []
    buf: list[str] = []
    i, end = 1, len(tok) - 1
    while i < end:
        if tok[i] == "*":
            if buf:
                elems.append("".join(buf))
                buf = []
            elems.append(None)
            i += 1
        elif tok[i] == "\\":
            try:
                ch, i, is_wild = decode_cedar_escape(tok, i, end, allow_star=True)
            except ValueError as exc:
                raise UnsupportedCedarError(str(exc)) from exc
            if is_wild:
                if buf:
                    elems.append("".join(buf))
                    buf = []
                elems.append(None)
            else:
                buf.append(ch)
        else:
            buf.append(tok[i])
            i += 1
    if buf:
        elems.append("".join(buf))
    return tuple(elems)


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.toks, self.i = tokens, 0

    def peek(self) -> str | None:
        return self.toks[self.i] if self.i < len(self.toks) else None

    def eat(self, expected: str | None = None) -> str:
        tok = self.peek()
        if tok is None:
            raise UnsupportedCedarError(f"Unexpected EOF (expected {expected!r})")
        if expected is not None and tok != expected:
            raise UnsupportedCedarError(f"Expected {expected!r}, got {tok!r}")
        self.i += 1
        return tok

    def parse_all(self) -> list[Statement]:
        stmts: list[Statement] = []
        while self.peek() is not None:
            while self.peek() == "@":
                self.eat("@"); self.eat(); self.eat("("); self.eat(); self.eat(")")
            stmts.append(self._parse_stmt())
        return stmts

    def _entity(self, kind: str) -> str:
        self.eat(kind); self.eat("::")
        return _unquote(self.eat())

    def _parse_stmt(self) -> Statement:
        eff = self.eat()
        if eff not in ("permit", "forbid"):
            raise UnsupportedCedarError(f"Expected permit/forbid, got {eff!r}")
        self.eat("("); self.eat("principal")
        if self.peek() == "==":
            self.eat("==")
            if self._entity("Agent") != "coder":
                raise UnsupportedCedarError('Only Agent::"coder" principal is supported')
        self.eat(","); self.eat("action")
        actions: set[str] | None = None
        if self.peek() == "==":
            self.eat("==")
            actions = {self._entity("Action")}
        elif self.peek() == "in":
            self.eat("in")
            actions = set()
            if self.peek() == "[":
                self.eat("[")
                while self.peek() != "]":
                    actions.add(self._entity("Action"))
                    if self.peek() == ",":
                        self.eat(",")
                self.eat("]")
            else:
                actions.add(self._entity("Action"))
        self.eat(","); self.eat("resource")
        if self.peek() == "==":
            self.eat("==")
            if self._entity("Resource") != "mcp":
                raise UnsupportedCedarError('Only Resource::"mcp" is supported')
        self.eat(")")
        whens, unlesses = [], []
        while self.peek() in ("when", "unless"):
            clause = self.eat(); self.eat("{")
            expr = self._or()
            self.eat("}")
            (whens if clause == "when" else unlesses).append(expr)
        self.eat(";")
        return Statement(eff, actions, whens, unlesses)

    def _or(self) -> Any:
        left = self._and()
        while self.peek() == "||":
            self.eat("||"); left = ("or", left, self._and())
        return left

    def _and(self) -> Any:
        left = self._not()
        while self.peek() == "&&":
            self.eat("&&"); left = ("and", left, self._not())
        return left

    def _not(self) -> Any:
        if self.peek() == "!":
            self.eat("!"); return ("not", self._not())
        if self.peek() == "(":
            self.eat("("); expr = self._or(); self.eat(")"); return expr
        return self._atom()

    def _atom(self) -> Any:
        tok = self.peek()
        if tok in ("true", "false"):
            return ("bool", self.eat() == "true")
        if tok != "context":
            raise UnsupportedCedarError(f"Unsupported expression starting with {tok!r}")
        self.eat("context"); self.eat(".")
        attr = self.eat()
        if attr == "session_taint":
            self.eat("."); self.eat("contains"); self.eat("(")
            tag = _unquote(self.eat())
            self.eat(")")
            return ("taint", tag)
        if attr not in CONTEXT_STRING_ATTRS:
            raise UnsupportedCedarError(f"Unsupported context attribute: {attr!r}")
        op = self.eat()
        if op not in ("==", "!=", "like"):
            raise UnsupportedCedarError(f"Unsupported operator {op!r} on context.{attr}")
        tok_val = self.eat()
        if op == "like":
            return (op, attr, _unquote_like(tok_val))
        return (op, attr, _unquote(tok_val))


def parse_policy(policy_text: str) -> list[Statement]:
    try:
        return _Parser(_tokenize(policy_text)).parse_all()
    except RecursionError as exc:
        raise UnsupportedCedarError("Cedar expression nesting depth exceeded") from exc
