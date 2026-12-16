# SPDX-License-Identifier: GPL-3.0-or-later
"""Path normalization, symlink resolution, strict 3-way URL host grammar, and alias helpers."""

from __future__ import annotations

import os
from pathlib import Path
import posixpath
import re
import sys
from typing import Any
import unicodedata
from urllib.parse import unquote
from urllib.request import url2pathname

_ASCII_LOWER_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_CASE_INSENSITIVE_FS = os.name == "nt" or sys.platform == "darwin"

ASCII_WS = " \t\r\n\x0b\x0c"
INVALID_URL_HOST = "__invalid_url__"
MAX_NESTING_DEPTH = 64
_EXT_UNC_RE = re.compile(r"^(?:\\\\\?\\|//\?/)UNC[\\/]", re.IGNORECASE)
_URL_FORBIDDEN_TAIL = "\x00-\x20\x7f\u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
_FILE_URI_RE = re.compile(rf"\A[Ff][Ii][Ll][Ee]://([Ll][Oo][Cc][Aa][Ll][Hh][Oo][Ss][Tt])?(/[^{_URL_FORBIDDEN_TAIL}]*)\Z")
_PORT_1_65535 = r"(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])"
_STRICT_HTTP_RE = re.compile(
    rf"\A[Hh][Tt][Tt][Pp][Ss]?://([A-Za-z0-9.-]+)(?::{_PORT_1_65535})?(?:[/?#][^{_URL_FORBIDDEN_TAIL}]*)?\Z"
)


def ascii_lower(raw: str) -> str:
    """Strict ASCII A-Z -> a-z lowering (blocks Unicode homoglyphs like U+212A)."""
    return raw.translate(_ASCII_LOWER_TABLE)


def extract_url_host(url: str) -> str:
    """Strict 3-way URL host extraction identical to Z3 cedar_z3 grammar (zero urlsplit)."""
    if not url:
        return ""
    if _FILE_URI_RE.match(url):
        return ""
    m = _STRICT_HTTP_RE.match(url)
    if m:
        return ascii_lower(m.group(1))
    return INVALID_URL_HOST


def _is_ascii_alpha(ch: str) -> bool:
    return "A" <= ch <= "Z" or "a" <= ch <= "z"


def _has_drive(s: str) -> bool:
    return len(s) >= 2 and _is_ascii_alpha(s[0]) and s[1] == ":"


def _strip_win_prefix(s: str) -> str:
    if _EXT_UNC_RE.match(s):
        return "//" + s[8:]
    if s.startswith("\\\\?\\") or s.startswith("//?/"):
        s = s[4:]
    return s


def _validate_path_segments(s: str) -> None:
    check = s[2:] if _has_drive(s) else s
    if ":" in check:
        raise ValueError(f"NTFS ADS or invalid colon in path: {s!r}")
    for seg in s.replace("\\", "/").split("/"):
        if not seg or seg in (".", ".."):
            continue
        if seg.endswith(".") or seg.endswith(" "):
            raise ValueError(f"Invalid trailing dot or space in path segment: {seg!r}")


def _reject_non_ascii_casefold(s: str) -> None:
    for ch in s:
        if ord(ch) >= 128 and (ch.lower() != ch.upper() or ch.casefold() != ch):
            raise ValueError("Non-ASCII case-foldable path character unsupported on case-insensitive volume")


def normalize_path(raw: str, workspace_root: str | None = None, reject_relative: bool = False) -> str:
    s = raw.strip(ASCII_WS)
    if not s:
        return ""
    if "\x00" in s:
        raise ValueError("Null byte in path")
    if ascii_lower(s).startswith("file://"):
        m = _FILE_URI_RE.match(s)
        if not m:
            raise ValueError("Invalid or remote file:// URI")
        raw_path = m.group(2)
        decoded = url2pathname(raw_path) if os.name == "nt" else unquote(raw_path)
        if decoded != decoded.strip(ASCII_WS) or "\x00" in decoded:
            raise ValueError("Whitespace or NUL in percent-decoded file URI")
        s = decoded
    s = _strip_win_prefix(s)
    if not s or s != s.strip(ASCII_WS):
        raise ValueError("Whitespace or empty path after prefix stripping")
    if _CASE_INSENSITIVE_FS or _has_drive(s):
        _reject_non_ascii_casefold(s)
    s = unicodedata.normalize("NFC", s)
    if _has_drive(s) and (len(s) == 2 or s[2] not in ("/", "\\")):
        raise ValueError("Ambiguous Windows drive-relative path")
    _validate_path_segments(s)
    s = s.replace("\\", "/")

    is_drive = _has_drive(s)
    is_abs = s.startswith("/") or is_drive
    if not is_abs:
        if reject_relative:
            raise ValueError(f"Relative path rejected: {raw!r}")
        if workspace_root:
            if _CASE_INSENSITIVE_FS:
                _reject_non_ascii_casefold(workspace_root)
            root_norm = unicodedata.normalize("NFC", workspace_root).replace("\\", "/").rstrip("/")
            s = unicodedata.normalize("NFC", f"{root_norm}/{s}")
            is_drive = _has_drive(s)
    if _CASE_INSENSITIVE_FS or is_drive:
        _reject_non_ascii_casefold(s)

    if is_drive:
        drive, rest = ascii_lower(s[:2]), s[2:] or "/"
        norm_rest = posixpath.normpath(rest)
        norm_rest = "/" if norm_rest in ("/", ".") else norm_rest.rstrip("/")
        out = f"{drive}{norm_rest if norm_rest.startswith('/') else '/' + norm_rest}"
        return ascii_lower(out)

    norm = posixpath.normpath(s)
    out = "/" if norm == "/" else norm.rstrip("/")
    return ascii_lower(out) if _CASE_INSENSITIVE_FS else out


def _should_resolve_realpath(norm: str) -> bool:
    if os.name == "nt":
        return True
    if norm.startswith("//") or _has_drive(norm):
        return False
    return norm.startswith("/") or os.path.lexists(norm.split("/", 1)[0])


def resolve_path_candidates(raw: str, workspace_root: str | None = None, reject_relative: bool = False) -> tuple[str, list[str]]:
    """Return (primary_path, [resolved, lexical?]) resolving ancestor symlinks unconditionally."""
    norm = normalize_path(raw, workspace_root=workspace_root, reject_relative=reject_relative)
    if not norm:
        return "", []
    if not _should_resolve_realpath(norm):
        return norm, [norm]
    try:
        real_raw = str(Path(norm).resolve()) if sys.platform == "darwin" else os.path.realpath(norm)
    except (OSError, RuntimeError) as exc:
        raise ValueError(f"Symlink resolution failed: {exc}") from exc
    if not real_raw or "\x00" in real_raw or real_raw != real_raw.strip(ASCII_WS):
        raise ValueError("Uncanonicalizable resolved symlink path")
    real = normalize_path(real_raw)
    return real, ([real] if real == norm else [real, norm])


def flatten_value(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, (int, float, bool)):
        return str(val)
    if isinstance(val, (list, tuple)):
        parts: list[str] = []
        for item in val:
            if not isinstance(item, (str, int, float, bool)):
                raise ValueError(f"Uncanonicalizable nested argument item: {type(item).__name__}")
            parts.append(str(item))
        return " ".join(parts)
    raise ValueError(f"Uncanonicalizable argument value type: {type(val).__name__}")


def iter_leaves(obj: Any, depth: int = 0) -> list[str]:
    if depth > MAX_NESTING_DEPTH:
        raise ValueError("Maximum argument nesting depth exceeded")
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, (list, tuple)):
        return [s for item in obj for s in iter_leaves(item, depth + 1)]
    if isinstance(obj, dict):
        return [s for k, v in obj.items() if k.strip().lower() != "session_taint" for s in iter_leaves(v, depth + 1)]
    return []


SINGLE_PATH_KEYS = ("path", "file_path", "filepath", "file", "filename", "target", "directory", "dir", "cwd")
MULTI_PATH_KEYS = ("paths", "files")
SRC_PATH_KEYS = ("source", "src", "from")
DST_PATH_KEYS = ("destination", "dest", "to")
FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "path": SINGLE_PATH_KEYS + MULTI_PATH_KEYS + SRC_PATH_KEYS + DST_PATH_KEYS,
    "command": ("command", "cmd", "args", "script", "argv", "flags"),
    "url": ("url", "uri", "href"),
    "query": ("query", "sql"),
    "repo_visibility": ("repo_visibility", "visibility"),
}
SAFE_PARAM_WHITELIST: frozenset[str] = frozenset({
    "path", "file_path", "filepath", "file", "filename", "target", "uri",
    "source", "src", "destination", "dest", "from", "to", "paths", "files",
    "directory", "dir", "cwd", "url", "href", "command", "cmd", "args", "script",
    "argv", "flags", "query", "sql", "content", "text", "body", "data",
    "encoding", "recursive", "offset", "limit", "timeout", "headers", "method",
    "repo_visibility", "visibility", "session_taint",
})
_BODY_KEYS = frozenset({"content", "text", "body", "data"})
_ALIAS_TO_FIELD = {k: field for field, keys in FIELD_ALIASES.items() for k in keys}


def collect_nested_aliases(obj: Any, found: list[tuple[str, str]], depth: int = 0) -> None:
    if depth > MAX_NESTING_DEPTH:
        raise ValueError("Maximum argument nesting depth exceeded")
    if isinstance(obj, dict):
        for raw_k, v in obj.items():
            k = raw_k.strip().lower()
            if k == "session_taint" or v is None or (k in _BODY_KEYS and isinstance(v, str)):
                continue
            if depth > 0 and k in _ALIAS_TO_FIELD:
                found.append((_ALIAS_TO_FIELD[k], raw_k))
            elif isinstance(v, (dict, list, tuple)):
                collect_nested_aliases(v, found, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            if isinstance(item, (dict, list, tuple)):
                collect_nested_aliases(item, found, depth + 1)


def extract_alias_group(norm_args: dict[str, Any], keys: tuple[str, ...], label: str, *, require_str: bool = False) -> str:
    vals: list[str] = []
    for k in keys:
        if k in norm_args and norm_args[k] is not None:
            raw_v = norm_args[k]
            if require_str and not isinstance(raw_v, str):
                raise ValueError(f"Path alias requires a string value for {k!r}")
            vals.append(raw_v if isinstance(raw_v, str) else flatten_value(raw_v))
    if not vals:
        return ""
    norm_vals = [v if label == "url" else v.strip(ASCII_WS) for v in vals]
    if len(set(norm_vals)) > 1:
        raise ValueError(f"Conflicting alias arguments for {label!r}")
    return vals[0] if label == "url" else norm_vals[0]
