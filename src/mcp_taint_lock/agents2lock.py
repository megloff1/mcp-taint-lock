# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile Markdown AGENTS.md rules into validated policy.cedar + taint_rules.json."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Iterable

from mcp_taint_lock import __version__
from mcp_taint_lock.redaction import eprint
from mcp_taint_lock.schema import DEFAULT_TOOLS, validate_policy
from mcp_taint_lock.taint import validate_taint_rules

_PROMPT_TEMPLATE = """Compile the following AGENTS.md security rules into a JSON object with EXACTLY two keys:
1. "policy_cedar": a valid Cedar policy string using:
   - principal == Agent::"coder", resource == Resource::"mcp"
   - actions from: [{tools_list}]
   - context attributes: path (String), command (String), command_lower (String), url (String), url_host (String), query (String), query_lower (String), repo_visibility (String), session_taint (Set<String>).
   - ONLY use Cedar constructs: permit/forbid, action == / action in [...], when/unless, &&, ||, !, ==, !=, like, context.session_taint.contains("...").
   - Use context.command_lower and context.query_lower with lowercase patterns for case-insensitive shell/SQL rules.
   - NEVER invent unrequested localhost* or 127.0.0.1* URL wildcard exceptions. If AGENTS.md explicitly exempts a host, use exact `context.url_host == "localhost"` (NEVER `context.url like "http://localhost*"`).
2. "taint_rules": a JSON object with "sources" (list of {{tool, path_globs/url_globs/command_globs, tag}}) and "sinks" (list of tool names). Always include ".env.*" alongside "*.env" and "*/.env*" for secret sources, and add a "bash" source matching "*.env*" for single-call shell collapse protection.

Output ONLY raw JSON (no markdown fences, no commentary).

AGENTS.md:
{agents_md}
"""


def load_tools_json(path: str | Path | None) -> list[str]:
    """Extract tool names from an MCP tools/list JSON file."""
    if path is None:
        return []
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("tools", []) if isinstance(data, dict) else data
    if not isinstance(items, list):
        raise ValueError("tools JSON must be a list or an object with a 'tools' list")
    names: list[str] = []
    for item in items:
        if isinstance(item, str):
            names.append(item)
        elif isinstance(item, dict) and isinstance(item.get("name"), str):
            names.append(item["name"])
    return sorted(set(names))


def _extract_json_blob(raw: str) -> dict:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("LLM output did not contain a JSON object")
    return json.loads(cleaned[start : end + 1])


def _compile_via_cli(agents_md: str, cli: str, tools: Iterable[str]) -> tuple[str, dict]:
    if cli not in ("agy", "kimi"):
        raise ValueError(f"Unsupported CLI: {cli} (allowed: agy, kimi)")
    exe = shutil.which(cli)
    if not exe:
        raise RuntimeError(f"CLI '{cli}' not found on PATH")
    all_tools = sorted(set(DEFAULT_TOOLS) | set(tools))
    tools_list = ", ".join(f'Action::"{t}"' for t in all_tools)
    prompt = _PROMPT_TEMPLATE.format(agents_md=agents_md, tools_list=tools_list)
    env = dict(os.environ)
    env["BRIEF_GATE_OFF"] = "1"
    cmd = (
        [exe, "-p", prompt, "--output-format", "text", "--disable-slash-commands"]
        if cli == "agy"
        else [exe, "-p", prompt, "--output-format", "text"]
    )
    with tempfile.TemporaryDirectory(prefix="agents2lock_") as tmpdir:
        proc = subprocess.run(cmd, cwd=tmpdir, env=env, capture_output=True, text=True, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"{cli} failed ({proc.returncode}): {proc.stderr.strip()}")
    payload = _extract_json_blob(proc.stdout)
    return str(payload["policy_cedar"]), dict(payload["taint_rules"])


def compile_agents_md(
    agents_md: str,
    cli: str = "auto",
    extra_tools: Iterable[str] = (),
) -> tuple[str, dict]:
    """Compile AGENTS.md into schema-validated (policy_cedar, taint_rules)."""
    chosen = cli if cli in ("agy", "kimi") else ("agy" if shutil.which("agy") else "kimi")
    extra = list(extra_tools)
    policy_text, taint_rules = _compile_via_cli(agents_md, chosen, extra)

    errors = validate_policy(policy_text, extra_tools=extra)
    if errors:
        raise ValueError(f"Compiled Cedar policy failed schema validation: {errors}")
    validate_taint_rules(taint_rules)
    return policy_text, taint_rules


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compile AGENTS.md into Cedar policy + taint_rules.json")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("agents_md", help="Path to AGENTS.md")
    parser.add_argument("--out-dir", default=".", help="Output directory for policy.cedar and taint_rules.json")
    parser.add_argument("--cli", choices=["auto", "agy", "kimi"], default="auto")
    parser.add_argument("--tools-json", default=None, help="Optional MCP tools/list JSON file")
    args = parser.parse_args(argv)
    try:
        extra_tools = load_tools_json(args.tools_json)
        md_text = Path(args.agents_md).read_text(encoding="utf-8")
        policy_text, taint_rules = compile_agents_md(md_text, cli=args.cli, extra_tools=extra_tools)
        out = Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "policy.cedar").write_text(policy_text, encoding="utf-8")
        (out / "taint_rules.json").write_text(json.dumps(taint_rules, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
        eprint(f"agents2lock: {' '.join(str(exc).split())}")
        return 2
    print(f"Wrote {out / 'policy.cedar'} and {out / 'taint_rules.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
