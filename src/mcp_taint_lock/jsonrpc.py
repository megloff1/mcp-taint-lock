# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded JSON-RPC 2.0 MCP framing, ID correlation, and notification scanning."""

from __future__ import annotations

import json
import queue
import re
import threading
import time
from typing import Any

from mcp_taint_lock.redaction import eprint, redact_secrets

BLOCKED_ERROR_CODE = -32003
INVALID_REQUEST_CODE = -32600
PARSE_ERROR_CODE = -32700
MAX_FRAME_BYTES = 32 * 1024 * 1024  # 32 MB
MAX_BATCH_ITEMS = 64
_HTTP_URI_RE = re.compile(r"^[Hh][Tt][Tt][Pp][Ss]?://")


class UpstreamTimeoutError(TimeoutError):
    """Raised when an upstream MCP server does not respond within the timeout."""


class UpstreamReader:
    """Single daemon-thread bounded line reader supporting cross-platform timeouts."""

    def __init__(self, stream: Any) -> None:
        self._q: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=1)
        threading.Thread(target=self._run, args=(stream,), daemon=True).start()

    def _run(self, stream: Any) -> None:
        try:
            while True:
                try:
                    line = read_bounded_line(stream)
                except (ValueError, UnicodeDecodeError, OSError) as exc:
                    self._q.put(("err", exc))
                    if isinstance(exc, OSError):
                        break
                    continue
                if line is None:
                    self._q.put(("eof", None))
                    break
                self._q.put(("ok", line))
        except Exception as exc:
            self._q.put(("err", exc))

    def readline(self, timeout_s: float | None = None) -> str | None:
        try:
            kind, val = self._q.get(timeout=timeout_s)
        except queue.Empty as exc:
            raise UpstreamTimeoutError("Upstream response timed out") from exc
        if kind == "eof":
            return None
        if kind == "err":
            raise val
        return val


def _redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [_redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _redact_obj(v) for k, v in obj.items()}
    return obj


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {val}")


def parse_bounded_json(raw: str, max_depth: int = 64) -> Any:
    obj = json.loads(raw, parse_constant=_reject_json_constant)
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"JSON nesting depth exceeds {max_depth}")
        if isinstance(cur, dict):
            stack.extend((v, depth + 1) for v in cur.values() if isinstance(v, (dict, list)))
        elif isinstance(cur, list):
            stack.extend((v, depth + 1) for v in cur if isinstance(v, (dict, list)))
    return obj


def err_response(req_id: Any, code: int, msg: str, data: dict | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": redact_secrets(msg)}
    if data is not None:
        err["data"] = _redact_obj(data)
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def is_ok_response(resp: dict[str, Any]) -> bool:
    res = resp.get("result")
    return "error" not in resp and "result" in resp and not (isinstance(res, dict) and res.get("isError") is True)


def read_bounded_line(stream: Any, max_bytes: int = MAX_FRAME_BYTES) -> str | None:
    """Read a single LF-delimited line up to max_bytes from a binary or text stream."""
    raw = stream.readline(max_bytes + 1)
    if not raw:
        return None
    if len(raw) > max_bytes:
        # Drain remainder of oversized line so framing stays synchronized
        nl = b"\n" if isinstance(raw, (bytes, bytearray)) else "\n"
        while raw and not raw.endswith(nl):
            raw = stream.readline(65536)
        raise ValueError(f"JSON-RPC frame exceeds {max_bytes} bytes")
    return raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw


def write_json_line(stream: Any, obj: Any, max_bytes: int = MAX_FRAME_BYTES) -> None:
    encoded = (json.dumps(obj, allow_nan=False) + "\n").encode("utf-8")
    if len(encoded) > max_bytes:
        raise ValueError(f"Serialized JSON-RPC frame exceeds {max_bytes} bytes")
    if hasattr(stream, "encoding") and stream.encoding is not None:
        stream.write(encoded.decode("utf-8"))
    else:
        stream.write(encoded)
    stream.flush()


def extract_mcp_action(method: Any, params: dict[str, Any], policy_tools: set[str]) -> tuple[str, Any] | None:
    if method == "tools/call":
        if extra := sorted(k for k in params if k not in ("name", "arguments", "_meta")):
            raise ValueError(f"Unexpected tools/call parameters: {extra}")
        name, args = params.get("name"), params.get("arguments")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("tools/call name must be a non-empty string")
        if args is not None and not isinstance(args, dict):
            raise ValueError("tools/call arguments must be an object")
        return name, args
    if method == "resources/read":
        if extra := sorted(k for k in params if k not in ("uri", "_meta")):
            raise ValueError(f"Unexpected resources/read parameters: {extra}")
        uri = params.get("uri", "")
        if not isinstance(uri, str):
            raise ValueError("resources/read uri must be a string")
        args = {"path": "", "url": uri} if _HTTP_URI_RE.match(uri) else {"path": uri, "url": uri}
        return ("read_resource" if "read_resource" in policy_tools else "read_file"), args
    if method == "prompts/get":
        if extra := sorted(k for k in params if k not in ("name", "arguments", "_meta")):
            raise ValueError(f"Unexpected prompts/get parameters: {extra}")
        name, raw_args = params.get("name"), params.get("arguments")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("prompts/get name must be a non-empty string")
        if raw_args is not None and not isinstance(raw_args, dict):
            raise ValueError("prompts/get arguments must be an object")
        pargs = {} if raw_args is None else raw_args
        return ("get_prompt" if "get_prompt" in policy_tools else "read_file"), {**pargs, "path": name}
    return None


def read_server_json(
    server_out: Any, server_in: Any, client_out: Any, expected_id: Any, engine: Any,
    timeout_ms: int | None = None,
) -> dict[str, Any]:
    deadline = (time.monotonic() + max(timeout_ms, 1) / 1000.0) if timeout_ms is not None else None
    while True:
        rem = None if deadline is None else max(0.001, deadline - time.monotonic())
        if deadline is not None and time.monotonic() >= deadline:
            raise UpstreamTimeoutError("Upstream response timed out")
        try:
            raw = server_out.readline(timeout_s=rem) if isinstance(server_out, UpstreamReader) else read_bounded_line(server_out)
        except UpstreamTimeoutError:
            raise
        except (ValueError, UnicodeDecodeError, OSError) as exc:
            return err_response(expected_id, -32603, f"Invalid upstream frame: {exc}")
        if raw is None:
            return err_response(expected_id, -32603, "Upstream server closed connection (EOF)")
        if not (s := raw.strip()):
            continue
        try:
            obj = parse_bounded_json(s)
        except RecursionError:
            return err_response(expected_id, -32603, "Upstream JSON nesting depth exceeded")
        except ValueError as exc:
            if "nesting depth" in str(exc) or "Non-standard JSON constant" in str(exc):
                return err_response(expected_id, -32603, str(exc))
            eprint(f"mcp_guard: ignoring non-JSON upstream stdout: {s[:120]}")
            continue
        if not isinstance(obj, dict):
            return err_response(expected_id, -32603, "Invalid non-object upstream JSON-RPC payload")
        if "method" in obj:
            if "id" not in obj or obj["id"] is None:
                engine.record_response("*", {}, obj.get("params"))
                try:
                    write_json_line(client_out, obj)
                except ValueError:
                    eprint("mcp_guard: dropped oversized upstream notification")
            else:
                write_json_line(server_in, err_response(obj["id"], -32601, "Method not supported by synchronous mcp_guard"))
            continue
        if (("result" in obj) == ("error" in obj)) or obj.get("id") != expected_id:
            return err_response(expected_id, -32603, "Invalid upstream JSON-RPC response")
        return obj
