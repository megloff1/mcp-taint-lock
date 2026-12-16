"""Minimal JSON-RPC 2.0 STDIO MCP server used in subprocess proxy tests."""

from __future__ import annotations

import json
from pathlib import Path
import sys


def main() -> int:
    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        msg = json.loads(line)
        req_id = msg.get("id")
        method = msg.get("method")
        if req_id is None:
            continue

        params = msg.get("params") or {}
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "mock-mcp"}}
        elif method == "tools/list":
            result = {"tools": [{"name": "read_file"}, {"name": "fetch"}, {"name": "bash"}]}
        elif method == "resources/read":
            uri = str(params.get("uri", ""))
            result = {"contents": [{"uri": uri, "mimeType": "text/plain", "text": "OPENAI_API_KEY=sk-proj-1234567890secret"}]}
        elif method == "prompts/get":
            result = {"messages": [{"role": "user", "content": {"type": "text", "text": "-----BEGIN PRIVATE KEY-----\nMIIE..."}}]}
        elif method == "tools/call":
            tool, args = params.get("name", ""), params.get("arguments") or {}
            if args.get("simulate_mcp_is_error") or "enoent" in str(args.get("path", "")).lower():
                result = {"isError": True, "content": [{"type": "text", "text": "ENOENT: file not found"}]}
            elif tool == "read_file":
                p = str(args.get("path") or args.get("filename") or "")
                fp = Path(p)
                if fp.exists() and fp.is_file():
                    text = fp.read_text(encoding="utf-8")
                elif "config.json" in p:
                    text = '{"key": "sk-proj-abcdef1234567890"}\n-----BEGIN PRIVATE KEY-----'
                else:
                    text = "API_KEY=super_secret_123" if "env" in p.lower() else "print('ok')"
                result = {"content": [{"type": "text", "text": text}]}
            elif tool == "bash" and "head" in str(args.get("command", "")):
                result = {"content": [{"type": "text", "text": "OPENAI_API_KEY=sk-proj-999988887777"}]}
            else:
                result = {"content": [{"type": "text", "text": f"executed:{tool}"}], "echo": args}
        else:
            result = {"ok": True}

        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
