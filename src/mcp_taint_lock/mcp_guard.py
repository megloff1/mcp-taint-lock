# SPDX-License-Identifier: GPL-3.0-or-later
"""Zero-LLM-runtime JSON-RPC 2.0 STDIO MCP authorization & taint proxy."""

from __future__ import annotations

import argparse
from contextlib import nullcontext
from dataclasses import dataclass
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
from typing import Any

import cedarpy

from mcp_taint_lock import __version__
from mcp_taint_lock.jsonrpc import (
    BLOCKED_ERROR_CODE, INVALID_REQUEST_CODE, MAX_BATCH_ITEMS, MAX_FRAME_BYTES, PARSE_ERROR_CODE,
    UpstreamReader, UpstreamTimeoutError,
    err_response, extract_mcp_action, is_ok_response, parse_bounded_json, read_bounded_line, read_server_json, write_json_line,
)
from mcp_taint_lock.proc_tree import reap_child
from mcp_taint_lock.redaction import _drain_redacted_stderr, eprint
from mcp_taint_lock.schema import build_schema, extract_tools, make_request, validate_policy
from mcp_taint_lock.session_store import SessionStore
from mcp_taint_lock.taint import MAX_CAPTURED_TOOLS, MAX_IDENTIFIER_BYTES, TaintState, load_taint_rules

MAX_DYNAMIC_TOOLS = MAX_CAPTURED_TOOLS


@dataclass
class AuthDecision:
    allowed: bool; reasons: list[str]; errors: list[str]; session_taint: list[str]


class PolicyEngine:
    """Deterministic Cedar + cross-process provisional/committed session-taint evaluator."""

    def __init__(
        self, policy_text: str, taint_rules: dict[str, Any] | None = None,
        strict_arg_schemas: dict[str, set[str]] | None = None, session_store: SessionStore | None = None,
        workspace_root: str | None = None, reject_relative: bool = False, permissive_aliases: bool = False,
    ) -> None:
        self.policy_text, self.session_store = policy_text, session_store
        self.taint = TaintState(
            rules=taint_rules or load_taint_rules(None), strict_arg_schemas=strict_arg_schemas,
            workspace_root=workspace_root, reject_relative=reject_relative, permissive_aliases=permissive_aliases,
        )
        self.policy_tools = extract_tools(policy_text)
        extra = set(self.policy_tools) | {s for s in self.taint.rules.get("sinks", []) if isinstance(s, str)}
        extra |= {s["tool"] for s in self.taint.rules.get("sources", []) if isinstance(s.get("tool"), str) and s["tool"] != "*"}
        self._known_tools, self._dynamic_tools, self.schema = extra, 0, build_schema(extra)

    def capture_tools_list(self, result: Any) -> None:
        self.taint.capture_tools_list(result)

    def authorize(self, tool: str, arguments: dict[str, Any] | None = None) -> AuthDecision:
        args = {} if arguments is None else arguments
        if not tool or len(tool.encode("utf-8")) > MAX_IDENTIFIER_BYTES:
            return AuthDecision(False, [], [f"Tool name exceeds {MAX_IDENTIFIER_BYTES} bytes or is empty"], sorted(self.taint.tags))
        if self.taint.schema_overflow and self.taint.strict_arg_schemas is not None and tool not in self.taint.strict_arg_schemas:
            return AuthDecision(False, [], ["Tool omitted due to schema capture limit"], sorted(self.taint.tags))
        if tool not in self._known_tools:
            if self._dynamic_tools >= MAX_DYNAMIC_TOOLS:
                return AuthDecision(False, [], [f"Dynamic tool limit ({MAX_DYNAMIC_TOOLS}) exceeded"], sorted(self.taint.tags))
            self._dynamic_tools += 1
            self._known_tools.add(tool); self.schema = build_schema(self._known_tools)
        if self.session_store is not None:
            self.taint.tags.update(self.session_store.load())
        try:
            provisional = self.taint.tags | self.taint.detect_taint(tool, args)
            ctxs = self.taint.build_contexts(args, tool=tool, taint_override=provisional)
        except ValueError as exc:
            return AuthDecision(False, [], [str(exc)], sorted(self.taint.tags))

        all_reasons: list[str] = []
        for ctx in ctxs:
            res = cedarpy.is_authorized(make_request(tool, ctx), self.policy_text, [], schema=self.schema)
            errors = [str(e) for e in res.diagnostics.errors]
            reasons = [str(r) for r in res.diagnostics.reasons]
            if not res.allowed or errors:
                return AuthDecision(False, reasons, errors, list(ctx["session_taint"]))
            all_reasons.extend(reasons)
        return AuthDecision(True, all_reasons, [], list(ctxs[0]["session_taint"]))

    def record_response(
        self, tool: str, arguments: dict[str, Any] | None, result: Any = None, *, content_only: bool = False,
    ) -> set[str]:
        added = self.taint.record_response(tool, arguments or {}, result, content_only=content_only)
        if added and self.session_store is not None:
            self.taint.tags = self.session_store.commit(self.taint.tags)
        return added


def _handle_single(
    msg: Any, engine: PolicyEngine, server_in: Any, server_out: Any, client_out: Any,
    upstream_timeout_ms: int | None = None,
) -> dict[str, Any] | None:
    if not isinstance(msg, dict):
        return err_response(None, INVALID_REQUEST_CODE, "Invalid JSON-RPC request object")
    has_id = "id" in msg and msg["id"] is not None
    raw_params = msg.get("params")
    if raw_params is not None and not isinstance(raw_params, dict):
        return None if not has_id else err_response(msg["id"], INVALID_REQUEST_CODE, "Invalid Request: MCP params must be an object")
    params = {} if raw_params is None else raw_params
    try:
        hit = extract_mcp_action(msg.get("method"), params, engine.policy_tools)
    except (ValueError, RecursionError) as exc:
        return None if not has_id else err_response(msg["id"], BLOCKED_ERROR_CODE, str(exc))

    try:
        lock_ctx: Any = engine.session_store.inflight_lock() if engine.session_store is not None else nullcontext()
        with lock_ctx:
            if hit is not None:
                dec = engine.authorize(hit[0], hit[1])
                if not dec.allowed:
                    eprint(f"mcp_guard: deny action={hit[0]!r} taint={dec.session_taint}")
                    return None if not has_id else err_response(
                        msg["id"], BLOCKED_ERROR_CODE, f"Blocked by mcp_guard policy: action '{hit[0]}' denied",
                        {"tool": hit[0], "session_taint": dec.session_taint, "reasons": dec.reasons, "errors": dec.errors},
                    )
            try:
                write_json_line(server_in, msg)
            except OSError:
                return None if not has_id else err_response(msg["id"], -32603, "Upstream server closed connection (EOF)")
            if not has_id:
                return None
            resp = read_server_json(server_out, server_in, client_out, msg["id"], engine, timeout_ms=upstream_timeout_ms)
            tool_name = hit[0] if hit is not None else "*"
            if hit is not None and is_ok_response(resp):
                added = engine.record_response(tool_name, hit[1], resp)
                action_label = tool_name
            else:
                added = engine.record_response(tool_name, {}, resp, content_only=True)
                action_label = hit[0] if hit is not None else str(msg.get("method") or "*")
            if added:
                eprint(f"mcp_guard: taint action={action_label!r} added={sorted(added)}")
            if msg.get("method") == "tools/list" and is_ok_response(resp):
                engine.capture_tools_list(resp["result"])
            return resp
    except UpstreamTimeoutError:
        raise
    except TimeoutError:
        action_label = hit[0] if hit is not None else str(msg.get("method") or "*")
        eprint(f"mcp_guard: deny action={action_label!r} reason='lock_timeout'")
        return None if not has_id else err_response(
            msg["id"], BLOCKED_ERROR_CODE, "Blocked by mcp_guard: session lock timeout",
        )
    except OSError as exc:
        action_label = hit[0] if hit is not None else str(msg.get("method") or "*")
        eprint(f"mcp_guard: deny action={action_label!r} reason='session_io_error' detail={exc}")
        return None if not has_id else err_response(
            msg["id"], BLOCKED_ERROR_CODE, "Blocked by mcp_guard: session store I/O error",
        )
    except RecursionError:
        return None if not has_id else err_response(msg["id"], INVALID_REQUEST_CODE, "JSON nesting depth exceeded")


def proxy_streams(
    engine: PolicyEngine, client_in: Any, client_out: Any, server_in: Any, server_out: Any,
    upstream_timeout_ms: int | None = None, on_timeout: Any = None,
) -> None:
    reader = UpstreamReader(server_out) if upstream_timeout_ms is not None else server_out
    while True:
        try:
            raw_line = read_bounded_line(client_in)
        except (ValueError, UnicodeDecodeError) as exc:
            write_json_line(client_out, err_response(None, PARSE_ERROR_CODE, f"Parse error: {exc}"))
            continue
        if raw_line is None:
            break
        if not (line := raw_line.strip()):
            continue
        try:
            payload = parse_bounded_json(line)
        except (ValueError, RecursionError) as exc:
            write_json_line(client_out, err_response(None, PARSE_ERROR_CODE, f"Invalid JSON: {exc}"))
            continue
        try:
            if isinstance(payload, list):
                if not payload:
                    resp: Any = err_response(None, INVALID_REQUEST_CODE, "Empty JSON-RPC batch")
                elif len(payload) > MAX_BATCH_ITEMS:
                    resp = err_response(None, INVALID_REQUEST_CODE, f"JSON-RPC batch exceeds {MAX_BATCH_ITEMS} items")
                else:
                    resp, total = [], 2
                    for item in payload:
                        r = _handle_single(item, engine, server_in, reader, client_out, upstream_timeout_ms)
                        if r is not None:
                            total += len(json.dumps(r, allow_nan=False).encode("utf-8")) + 1
                            if total > MAX_FRAME_BYTES:
                                resp = err_response(None, -32603, "Batch response exceeds maximum frame size")
                                break
                            resp.append(r)
            else:
                resp = _handle_single(payload, engine, server_in, reader, client_out, upstream_timeout_ms)
        except UpstreamTimeoutError:
            req_id = payload.get("id") if isinstance(payload, dict) else None
            write_json_line(client_out, err_response(req_id, -32603, "Upstream response timed out"))
            if on_timeout is not None:
                on_timeout()
            break
        if resp:
            try:
                write_json_line(client_out, resp)
            except ValueError:
                req_id = payload.get("id") if isinstance(payload, dict) else None
                write_json_line(client_out, err_response(req_id, -32603, "Serialized response exceeded MAX_FRAME_BYTES"))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Stateful taint + Cedar MCP STDIO proxy")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("--policy", required=True)
    p.add_argument("--taint-rules", default=None)
    p.add_argument("--session-file", default=None)
    p.add_argument("--isolated-session", action="store_true")
    p.add_argument("--workspace-root", default=None)
    p.add_argument("--reject-relative-paths", action="store_true")
    p.add_argument("--permissive-aliases", action="store_true")
    p.add_argument("--lock-timeout-ms", type=int, default=30000)
    p.add_argument("--upstream-timeout-ms", type=int, default=120000)
    p.add_argument("command", nargs=argparse.REMAINDER)
    args = p.parse_args(argv)
    if not args.command or args.command[0] != "--" or len(args.command) < 2:
        eprint("mcp_guard: backend MCP server command is required after '--'")
        return 2
    cmd = list(args.command[1:])
    try:
        policy_text, rules = Path(args.policy).read_text(encoding="utf-8"), load_taint_rules(args.taint_rules)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        eprint(f"mcp_guard: failed to load config: {' '.join(str(exc).split())}")
        return 2
    if errs := validate_policy(policy_text):
        eprint(f"mcp_guard: invalid Cedar policy: {' '.join(errs[0].split())}")
        return 2
    try:
        store = None if args.isolated_session else SessionStore(
            path=args.session_file or os.environ.get("MCP_TAINT_SESSION_FILE") or None,
            lock_timeout_ms=args.lock_timeout_ms,
        )
    except OSError as exc:
        eprint(f"mcp_guard: failed to initialize session store: {exc}")
        return 2
    engine = PolicyEngine(
        policy_text, rules, session_store=store, workspace_root=args.workspace_root,
        reject_relative=args.reject_relative_paths, permissive_aliases=args.permissive_aliases,
    )
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as exc:
        eprint(f"mcp_guard: failed to start backend '{cmd[0]}': {exc}")
        return 2
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    err_thread = threading.Thread(target=_drain_redacted_stderr, args=(proc.stderr, sys.stderr), daemon=True)
    err_thread.start()

    signaled = False

    def _on_signal(signum: int, _frame: Any) -> None:
        nonlocal signaled
        signaled = True
        raise SystemExit(128 + signum)

    prev_sigterm = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    prev_sigint = signal.getsignal(signal.SIGINT)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    try:
        proxy_streams(
            engine, sys.stdin.buffer, sys.stdout.buffer, proc.stdin, proc.stdout,
            upstream_timeout_ms=args.upstream_timeout_ms,
            on_timeout=lambda: reap_child(proc, immediate_term=True),
        )
    except SystemExit:
        reap_child(proc, immediate_term=True)
        raise
    finally:
        if hasattr(signal, "SIGTERM") and prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        signal.signal(signal.SIGINT, prev_sigint)
        reap_child(proc, immediate_term=signaled)
        err_thread.join(timeout=1.0)
        try:
            proc.stderr.close()
        except OSError:
            pass
    return proc.returncode or 0


if __name__ == "__main__":
    raise SystemExit(main())
