# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared secret matching and redacted stderr diagnostics."""

from __future__ import annotations

import codecs
import re
import sys
from typing import Any

_KV_NAMES = (
    r"AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|GITHUB_TOKEN"
    r"|API_KEY|SECRET_KEY|ACCESS_KEY|PRIVATE_KEY|SECRET|PASSWORD|TOKEN"
)
_KV_VAL = r"""(?:"[^"\n]*"|'[^'\n]*'|[A-Za-z0-9+/=._~-]+)"""
SECRET_TOKEN_PATTERN = (
    r"sk-ant-[A-Za-z0-9_-]{16,}"
    r"|sk-proj-[A-Za-z0-9_-]{8,}"
    r"|sk-[A-Za-z0-9_-]{20,}"
    r"|A(?:KIA|SIA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9_]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[baprs]-[A-Za-z0-9-]+"
    r"|AIza[0-9A-Za-z_-]{35}"
)
DEFAULT_SECRET_CONTENT_PATTERN = (
    r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----"
    rf"|{SECRET_TOKEN_PATTERN}"
    rf"|(?i:\b(?:{_KV_NAMES})\b)\s*[=:]\s*{_KV_VAL}"
)
_SECRET_RE = re.compile(DEFAULT_SECRET_CONTENT_PATTERN)
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----")
_PEM_REDACT_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----|.*)",
    re.DOTALL,
)
_KV_REDACT_RE = re.compile(rf"(\b(?:{_KV_NAMES})\b\s*[=:]\s*){_KV_VAL}", re.IGNORECASE)
_KV_HEAD_RE = re.compile(rf"(\b(?:{_KV_NAMES})\b\s*[=:]\s*)([\"']?)", re.IGNORECASE)
_PARTIAL_KV_TAIL_RE = re.compile(rf"\b(?:{_KV_NAMES})\b\s*(?:[=:]\s*(?:\"[^\"\n]*|'[^'\n]*)?)?\Z", re.IGNORECASE)
_TOKEN_REDACT_RE = re.compile(SECRET_TOKEN_PATTERN)
_TOKEN_TAIL_CHARS_RE = re.compile(r"\A[A-Za-z0-9+/=._~-]+")
_MAX_STREAM_CARRY = 16384
_TAIL_HOLD = 64
_ASCII_LOW = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_SECRET_HINTS = (
    "PRIVATE KEY", "sk-ant-", "sk-proj-", "sk-", "AKIA", "ASIA",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xox", "AIza",
)
_KV_HINTS_LOWER = ("key", "secret", "password", "token")


def has_secret_hint(t: str) -> bool:
    if any(h in t for h in _SECRET_HINTS):
        return True
    return ("=" in t or ":" in t) and any(k in t.translate(_ASCII_LOW) for k in _KV_HINTS_LOWER)


def redact_secrets(value: Any) -> str:
    text = _PEM_REDACT_RE.sub("[REDACTED]", str(value))
    text = _KV_REDACT_RE.sub(r"\1[REDACTED]", text)
    return _TOKEN_REDACT_RE.sub("[REDACTED]", text)


def eprint(value: Any) -> None:
    print(redact_secrets(value), file=sys.stderr, flush=True)


class StreamingRedactor:
    """Bounded-memory (<= 16 KiB carry) streaming secret redactor with zero tail leakage."""

    def __init__(self) -> None:
        self._carry = ""
        self._mode: str | None = None  # None | "token" | "pem" | "dquote" | "squote"

    def feed(self, chunk: str) -> str:
        out: list[str] = []
        while chunk:
            if self._mode == "token":
                if m := _TOKEN_TAIL_CHARS_RE.match(chunk):
                    chunk = chunk[m.end() :]
                    if not chunk:
                        return "".join(out)
                self._mode = None
            elif self._mode in ("dquote", "squote"):
                q = '"' if self._mode == "dquote" else "'"
                qi, ni = chunk.find(q), chunk.find("\n")
                if qi == -1 and ni == -1:
                    return "".join(out)
                if qi != -1 and (ni == -1 or qi < ni):
                    chunk = chunk[qi + 1 :]
                else:
                    chunk = chunk[ni:]
                self._mode = None
                if not chunk:
                    return "".join(out)
            elif self._mode == "pem":
                sbuf = self._carry + chunk
                if m_end := _PEM_END_RE.search(sbuf):
                    self._mode, self._carry, chunk = None, "", sbuf[m_end.end() :]
                    if not chunk:
                        return "".join(out)
                else:
                    self._carry = sbuf[-_TAIL_HOLD:]
                    return "".join(out)

            buf, chunk, self._carry = self._carry + chunk, "", ""
            pos, unclosed_pem = 0, None
            while m_b := _PEM_BEGIN_RE.search(buf, pos):
                m_e = _PEM_END_RE.search(buf, m_b.end())
                if m_e is None:
                    unclosed_pem = m_b.start()
                    break
                pos = m_e.end()
            if unclosed_pem is not None:
                if unclosed_pem > 0:
                    out.append(redact_secrets(buf[:unclosed_pem]))
                rem = buf[unclosed_pem:]
                if len(rem) <= _MAX_STREAM_CARRY:
                    self._carry = rem
                else:
                    out.append("[REDACTED]")
                    self._mode, self._carry = "pem", rem[-_TAIL_HOLD:]
                return "".join(out)

            spans = [(m.start(), m.end()) for rx in (_KV_REDACT_RE, _TOKEN_REDACT_RE, _PEM_REDACT_RE) for m in rx.finditer(buf)]
            if mp := _PARTIAL_KV_TAIL_RE.search(buf):
                spans.append((mp.start(), mp.end()))
            touching = [s for s, e in spans if e == len(buf)]
            if touching:
                start = min(touching)
                if start > 0:
                    out.append(redact_secrets(buf[:start]))
                rem = buf[start:]
                if len(rem) <= _MAX_STREAM_CARRY:
                    self._carry = rem
                elif mkv := _KV_HEAD_RE.match(rem):
                    out.append(mkv.group(1) + "[REDACTED]")
                    q = mkv.group(2)
                    self._mode = "dquote" if q == '"' else ("squote" if q == "'" else "token")
                else:
                    out.append("[REDACTED]")
                    self._mode = "token"
                return "".join(out)

            if buf.endswith("\n"):
                out.append(redact_secrets(buf))
                return "".join(out)
            if len(buf) <= _TAIL_HOLD:
                self._carry = buf
                return "".join(out)
            cut = len(buf) - _TAIL_HOLD
            while cut > 0 and len(buf) - cut < _MAX_STREAM_CARRY and (buf[cut - 1].isalnum() or buf[cut - 1] in "_-"):
                cut -= 1
            crossing = [s for s, e in spans if s < cut < e]
            if crossing:
                cut = min(crossing)
            if cut > 0:
                out.append(redact_secrets(buf[:cut]))
            self._carry = buf[cut:]
        return "".join(out)

    def finish(self) -> str:
        if self._mode is not None:
            self._mode, self._carry = None, ""
            return ""
        rem, self._carry = self._carry, ""
        return redact_secrets(rem) if rem else ""


def _drain_redacted_stderr(src: Any, dst: Any) -> None:
    dec = codecs.getincrementaldecoder("utf-8")(errors="replace")
    redactor = StreamingRedactor()
    try:
        while raw := src.readline(65536):
            chunk = dec.decode(raw, final=False) if isinstance(raw, (bytes, bytearray)) else raw
            if out := redactor.feed(chunk):
                try:
                    dst.write(out)
                    dst.flush()
                except (OSError, ValueError):
                    pass
        if tail := redactor.finish() + redact_secrets(dec.decode(b"", final=True)):
            try:
                dst.write(tail)
                dst.flush()
            except (OSError, ValueError):
                pass
    except (OSError, ValueError):
        pass
