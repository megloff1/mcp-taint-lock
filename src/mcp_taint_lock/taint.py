# SPDX-License-Identifier: GPL-3.0-or-later
"""Proxy-owned session taint tracking, default unknown-arg rejection, and rule validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
import json
import os
from pathlib import Path
import posixpath
import re
try:
    import re._parser as _re_parser
except ImportError:  # Python < 3.11
    import sre_parse as _re_parser  # type: ignore[no-redef]
from typing import Any
import unicodedata

from mcp_taint_lock.blobs import extract_response_texts
from mcp_taint_lock.paths import (
    ASCII_WS, DST_PATH_KEYS, FIELD_ALIASES, INVALID_URL_HOST, MULTI_PATH_KEYS,
    SAFE_PARAM_WHITELIST, SINGLE_PATH_KEYS, SRC_PATH_KEYS, ascii_lower,
    collect_nested_aliases, extract_alias_group, extract_url_host, flatten_value,
    iter_leaves, normalize_path, resolve_path_candidates,
)
from mcp_taint_lock.redaction import DEFAULT_SECRET_CONTENT_PATTERN, _SECRET_HINTS, has_secret_hint

__all__ = [
    "DEFAULT_TAINT_RULES", "MAX_CAPTURED_TOOLS", "MAX_IDENTIFIER_BYTES",
    "TaintState", "load_taint_rules", "normalize_path", "validate_taint_rules",
]
_SECRET_PATH_GLOBS = ["*.env", ".env.*", "*/.env", "*/.env.*", "*.pem", "*.key", "*/.ssh/*", "*credentials*", "*secret*"]

DEFAULT_TAINT_RULES: dict[str, Any] = {
    "sources": [
        {"tool": "read_file", "path_globs": list(_SECRET_PATH_GLOBS), "tag": "SECRET_READ"},
        {"tool": "read_resource", "path_globs": list(_SECRET_PATH_GLOBS), "tag": "SECRET_READ"},
        {"tool": "bash", "command_globs": ["*.env*", "*.pem*", "*.key*", "*/.ssh/*", "*credentials*", "*secret*"], "tag": "SECRET_READ"},
        {"tool": "*", "content_regex": DEFAULT_SECRET_CONTENT_PATTERN, "tag": "SECRET_READ"},
        {"tool": "fetch", "url_globs": ["http://*", "https://*"], "tag": "UNTRUSTED_WEB"},
    ],
    "sinks": ["fetch", "http_post", "bash", "git_push", "github_comment"],
}
_REGEX_CACHE: dict[str, re.Pattern[str]] = {DEFAULT_SECRET_CONTENT_PATTERN: re.compile(DEFAULT_SECRET_CONTENT_PATTERN)}
MAX_CAPTURED_TOOLS, MAX_SCHEMA_PROPS, MAX_IDENTIFIER_BYTES, MAX_CAPTURED_SCHEMA_BYTES = 256, 64, 256, 65536
MAX_REGEX_REPEAT_BOUND = 1024


def _check_regex_safety(pattern: str) -> None:
    def _walk(nodes: Any, in_repeat: bool) -> None:
        for op, av in nodes:
            name = getattr(op, "name", str(op))
            if name in ("MAX_REPEAT", "MIN_REPEAT"):
                min_rep, max_rep, sub = av
                unbounded = max_rep is _re_parser.MAXREPEAT
                if min_rep > MAX_REGEX_REPEAT_BOUND or (not unbounded and max_rep > MAX_REGEX_REPEAT_BOUND):
                    raise ValueError("Unsafe content_regex repeat bound > 1024 rejected (ReDoS risk)")
                if in_repeat:
                    raise ValueError("Unsafe nested quantifier in content_regex rejected (ReDoS risk)")
                _walk(sub, in_repeat or unbounded or max_rep > 1)
            elif name == "BRANCH":
                if in_repeat:
                    raise ValueError("Unsafe quantified alternation in content_regex rejected (ReDoS risk)")
                for br in av[1]:
                    _walk(br, in_repeat)
            elif name == "SUBPATTERN":
                _walk(av[-1], in_repeat)
            elif name in ("ASSERT", "ASSERT_NOT", "ATOMIC_GROUP"):
                _walk(av[-1] if isinstance(av, tuple) else av, in_repeat)
            elif name == "GROUPREF_EXISTS":
                if in_repeat:
                    raise ValueError("Unsafe conditional group inside repeat rejected (ReDoS risk)")
                _walk(av[1], in_repeat)
                if av[2]:
                    _walk(av[2], in_repeat)
    _walk(_re_parser.parse(pattern), False)


def validate_taint_rules(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        raise ValueError("taint_rules.json must be an object with a 'sources' list")
    for idx, src in enumerate(data["sources"]):
        if not isinstance(src, dict) or not isinstance(src.get("tag"), str) or not src["tag"].strip():
            raise ValueError(f"taint_rules.sources[{idx}] must be an object with non-empty string 'tag'")
        if "tool" in src and not isinstance(src["tool"], str):
            raise ValueError(f"taint_rules.sources[{idx}].tool must be a string")
        for gk in ("path_globs", "command_globs", "url_globs", "content_globs"):
            g = src.get(gk)
            if g is not None and (not isinstance(g, list) or not all(isinstance(x, str) for x in g)):
                raise ValueError(f"taint_rules.sources[{idx}].{gk} must be a list of strings")
        pat = src.get("content_regex")
        if pat is not None:
            if not isinstance(pat, str):
                raise ValueError(f"taint_rules.sources[{idx}].content_regex must be a string")
            try:
                _check_regex_safety(pat)
                _REGEX_CACHE.setdefault(pat, re.compile(pat))
            except (re.error, RecursionError) as exc:
                raise ValueError(f"Invalid content_regex in sources[{idx}]: {exc}") from exc
    if "sinks" in data:
        sinks = data["sinks"]
        if not isinstance(sinks, list) or not all(isinstance(s, str) for s in sinks):
            raise ValueError("taint_rules.sinks must be a list of strings")
    if "tool_schemas" in data:
        ts = data["tool_schemas"]
        if not isinstance(ts, dict) or not all(
            isinstance(k, str) and isinstance(v, dict) and all(isinstance(pk, str) and isinstance(pv, str) for pk, pv in v.items())
            for k, v in ts.items()
        ):
            raise ValueError("taint_rules.tool_schemas must be a mapping of tool names to string-keyed schemas")
    return data


def load_taint_rules(path: str | Path | None) -> dict[str, Any]:
    if path is None:
        return dict(DEFAULT_TAINT_RULES)
    try:
        raw = Path(path).read_text(encoding="utf-8")
        return validate_taint_rules(json.loads(raw, parse_constant=lambda c: (_ for _ in ()).throw(ValueError(c))))
    except RecursionError as exc:
        raise ValueError("JSON nesting depth exceeded in taint_rules") from exc


def _matches_any(values: list[str], globs: list[str] | None, as_path: bool = False, ws_root: str | None = None) -> bool:
    if not globs:
        return True
    low_globs = [ascii_lower(g) for g in globs]
    for raw in values:
        try:
            expanded = resolve_path_candidates(raw, workspace_root=ws_root)[1] if as_path else [raw.strip()]
        except ValueError:
            expanded = [unicodedata.normalize("NFC", raw.strip())]
        for v in expanded:
            if not v:
                continue
            low = ascii_lower(v)
            base = posixpath.basename(low) if as_path else low
            if any(fnmatch(low, g) or (as_path and fnmatch(base, g)) for g in low_globs):
                return True
    return False


def _norm_prompt(raw: str) -> str:
    t = raw.strip(ASCII_WS)
    if "\x00" in t:
        raise ValueError("Null byte in prompt name")
    return t


@dataclass
class TaintState:
    rules: dict[str, Any] = field(default_factory=lambda: dict(DEFAULT_TAINT_RULES))
    tags: set[str] = field(default_factory=set)
    strict_arg_schemas: dict[str, set[str]] | None = None
    workspace_root: str | None = None
    reject_relative: bool = False
    permissive_aliases: bool = False
    schema_overflow: bool = False
    _captured_bytes: int = 0

    def capture_tools_list(self, result: Any) -> None:
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return
        if self.strict_arg_schemas is None:
            self.strict_arg_schemas = {}
        for item in result["tools"]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            name, name_b = item["name"], len(item["name"].encode("utf-8"))
            if not name or name_b > MAX_IDENTIFIER_BYTES:
                self.schema_overflow = True; continue
            if name in self.strict_arg_schemas:
                continue
            if len(self.strict_arg_schemas) >= MAX_CAPTURED_TOOLS:
                self.schema_overflow = True; break
            schema = item.get("inputSchema")
            if not isinstance(schema, dict) or not isinstance(schema.get("properties"), dict):
                continue
            props = schema["properties"]
            if len(props) > MAX_SCHEMA_PROPS or any(not isinstance(k, str) or len(k.encode("utf-8")) > MAX_IDENTIFIER_BYTES for k in props):
                self.schema_overflow = True; continue
            if declared := {k.strip().lower() for k in props if isinstance(k, str)}:
                allowed = declared if self.permissive_aliases else (declared & SAFE_PARAM_WHITELIST)
                entry_b = name_b + sum(len(p.encode("utf-8")) for p in allowed)
                if self._captured_bytes + entry_b > MAX_CAPTURED_SCHEMA_BYTES:
                    self.schema_overflow = True; break
                self._captured_bytes += entry_b
                self.strict_arg_schemas[name] = allowed

    def __post_init__(self) -> None:
        if self.workspace_root:
            self.workspace_root = unicodedata.normalize("NFC", os.path.realpath(self.workspace_root).replace("\\", "/"))

    def build_contexts(
        self, arguments: dict[str, Any], tool: str = "", taint_override: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        if not isinstance(arguments, dict):
            raise ValueError("Tool arguments must be a JSON object")
        norm_args: dict[str, Any] = {}
        for raw_k, v in arguments.items():
            if len(raw_k.encode("utf-8")) > MAX_IDENTIFIER_BYTES:
                raise ValueError(f"Argument key exceeds {MAX_IDENTIFIER_BYTES} bytes")
            k = raw_k.strip().lower()
            if k in norm_args and norm_args[k] != v:
                raise ValueError(f"Conflicting case-folded argument key: {raw_k!r}")
            norm_args[k] = v

        if self.strict_arg_schemas is not None and tool in self.strict_arg_schemas:
            allowed = {k.strip().lower() for k in self.strict_arg_schemas[tool]} | {"session_taint"}
            unknown = set(norm_args.keys()) - allowed
            if unknown:
                raise ValueError(f"Undeclared argument keys for {tool!r}: {sorted(unknown)}")
        elif not self.permissive_aliases and tool != "get_prompt":
            unknown = set(norm_args.keys()) - SAFE_PARAM_WHITELIST
            if unknown:
                raise ValueError(f"Unknown argument keys for {tool!r}: {sorted(unknown)}")

        nested: list[tuple[str, str]] = []
        collect_nested_aliases(arguments, nested)
        if nested:
            raise ValueError(f"Ambiguous nested argument alias: {nested[0][1]!r}")

        is_prompt = tool == "get_prompt"
        ws_root = None if is_prompt else self.workspace_root
        rej_rel = False if is_prompt else self.reject_relative
        paths: list[str] = []
        for grp, lbl in ((SINGLE_PATH_KEYS, "path"), (SRC_PATH_KEYS, "source"), (DST_PATH_KEYS, "destination")):
            v = extract_alias_group(norm_args, grp, lbl, require_str=True)
            if v:
                paths.extend([_norm_prompt(v)] if is_prompt else resolve_path_candidates(v, ws_root, rej_rel)[1])
        for mk in MULTI_PATH_KEYS:
            if mk in norm_args and norm_args[mk] is not None:
                val = norm_args[mk]
                if not isinstance(val, (str, list, tuple)) or (not isinstance(val, str) and not all(isinstance(x, str) for x in val)):
                    raise ValueError(f"Multi-path alias {mk!r} requires str or list[str]")
                items = [val] if isinstance(val, str) else (list(val) or [""])
                for it in items:
                    paths.extend([_norm_prompt(it)] if is_prompt else (resolve_path_candidates(it, ws_root, rej_rel)[1] or [""]))
        if not paths:
            paths = [""]

        cmd = " ".join(extract_alias_group(norm_args, FIELD_ALIASES["command"], "command").split())
        url = extract_alias_group(norm_args, FIELD_ALIASES["url"], "url", require_str=True)
        qry = " ".join(extract_alias_group(norm_args, FIELD_ALIASES["query"], "query").split())
        vis = ascii_lower(extract_alias_group(norm_args, FIELD_ALIASES["repo_visibility"], "repo_visibility", require_str=True).strip(ASCII_WS))
        taint_list = sorted(self.tags if taint_override is None else taint_override)
        host = extract_url_host(url)
        if host == INVALID_URL_HOST:
            raise ValueError("Invalid or unsupported URL syntax")
        return [{
            "path": p, "command": cmd, "command_lower": ascii_lower(cmd),
            "url": url, "url_host": host, "query": qry, "query_lower": ascii_lower(qry),
            "repo_visibility": vis, "session_taint": taint_list,
        } for p in paths]

    def build_context(
        self, arguments: dict[str, Any], tool: str = "", taint_override: set[str] | None = None,
    ) -> dict[str, Any]:
        return self.build_contexts(arguments, tool=tool, taint_override=taint_override)[0]

    def detect_taint(
        self, tool: str, arguments: dict[str, Any], result: Any = None, *, content_only: bool = False,
    ) -> set[str]:
        leaves = [] if content_only else iter_leaves(arguments)
        resp_texts = extract_response_texts(result) if result is not None else []
        matched: set[str] = set()
        for src in self.rules.get("sources", []):
            src_tool = src.get("tool", "*")
            if src_tool != "*" and src_tool != tool:
                continue
            if ( content_only and not src.get("content_globs") and not src.get("content_regex") ) or (
                src.get("path_globs") and not _matches_any(leaves, src["path_globs"], True, self.workspace_root)
            ) or (src.get("command_globs") and not _matches_any(leaves, src["command_globs"], False)) or (
                src.get("url_globs") and not _matches_any(leaves, src["url_globs"], False)
            ) or (src.get("content_globs") and not _matches_any(resp_texts, src["content_globs"], False)):
                continue
            pat = src.get("content_regex")
            if pat:
                rx = _REGEX_CACHE.setdefault(pat, re.compile(pat))
                is_def = pat == DEFAULT_SECRET_CONTENT_PATTERN
                if not any((not is_def or has_secret_hint(t)) and rx.search(t) for t in resp_texts):
                    continue
            tag = src.get("tag")
            if isinstance(tag, str) and tag:
                matched.add(tag)
        return matched

    def record_response(
        self, tool: str, arguments: dict[str, Any], result: Any = None, *, content_only: bool = False,
    ) -> set[str]:
        found = self.detect_taint(tool, arguments, result, content_only=content_only)
        added = found - self.tags
        self.tags.update(found)
        return added
