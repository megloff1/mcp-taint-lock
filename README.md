# mcp-taint-lock (`v0.1.0`)

Zero-LLM-runtime stateful taint-tracking + Cedar authorization proxy and Z3 SMT symbolic diff CLI for Model Context Protocol (MCP) tool calls, resources, and prompts. Licensed under **GPL-3.0-or-later**.

> **Security & Warranty Notice:** `mcp-taint-lock` is an experimental defense-in-depth proxy provided strictly **"AS IS"** without warranty of any kind (GPL-3.0-or-later, Sections 15–16). It filters STDIO MCP protocol traffic only—it is **not** a complete sandbox, does not guard built-in non-MCP host tools, and must not be relied upon as a sole security boundary for untrusted code or high-risk credentials.

## Tools

1. **`agents2lock`** (`agents2lock [--version] [--out-dir <dir>] [--cli {auto,agy,kimi}] [--tools-json <path>] <AGENTS.md>`) — Compiles a Markdown policy (`AGENTS.md`, `--out-dir` default `.`, `--cli` default `auto`, optional `--tools-json` from MCP `tools/list`) via local LLM CLI (`agy`/`kimi`, isolated `mktemp -d`) into a schema-validated `policy.cedar` + `taint_rules.json` lockfile (`exit 0` written, `exit 2` CLI/IO/validation failure).
2. **`lock_diff`** (`lock_diff [--version] [--json] <old.cedar> <new.cedar>`) — Z3 SMT symbolic policy diffing over the supported Cedar fragment (`Allow(new) ∧ ¬Allow(old)`, including full Cedar `\u{...}` string/pattern escapes) with derived-field coupling (`command`/`command_lower`, `query`/`query_lower`, `url`/`url_host`), tool-aware symbolic `path` domains (canonical NFC filesystem paths on file/resource tools vs trimmed NUL-free prompt-identity names on `get_prompt`), and runtime-canonicalized `cedarpy` cross-checking (`exit 0` equivalent/stricter, `exit 1` widened, `exit 2` unsupported/invalid or non-NFC policy).
3. **`mcp_guard`** (`mcp_guard [--version] --policy <path> [--taint-rules <path>] [--session-file <path>] [--isolated-session] [--workspace-root <dir>] [--reject-relative-paths] [--permissive-aliases] [--lock-timeout-ms 30000] [--upstream-timeout-ms 120000] -- <cmd> [args...]`) — Fast JSON-RPC 2.0 STDIO MCP proxy (`0` LLM calls at runtime; `< 1 ms` p99 in-process policy/taint engine evaluation, `< 2.5 ms` p99 sequential local STDIO proxy overhead with cross-server file locking; forwards backend exit code or `0`, `exit 2` on missing `-- <cmd>`, invalid policy/taint rules, unverified host ancestry, or backend spawn failure). Enforces Cedar + stateful taint (using `--taint-rules` or built-in defaults) across `tools/call`, `resources/read`, and `prompts/get` with unconditional ancestor `os.path.realpath` symlink resolution + Unicode NFC canonicalization (authorizing both lexical and resolved candidates), concurrent streaming child `stderr` secret redaction across chunk boundaries (`<= 64 KiB` reads, `<= 16 KiB` carry), JSON dictionary-key and value secret scanning, provisional single-call tainting, `--upstream-timeout-ms` hung-call protection, and non-poisoning `result.isError` handling.
   - **Strict JSON-RPC 2.0 & MCP method envelopes:** Strict RFC 8259 framing (`NaN`/`Infinity` and nesting `> 64` rejected with `-32700`), bounded batches (`1..64` items; empty/oversized batch or non-object request -> `-32600`), and non-object `params` -> `-32600` (notifications dropped); `tools/call` and `prompts/get` reject top-level `params` keys outside `("name", "arguments", "_meta")`, empty/non-string `name`, and non-dict `arguments` (`-32003`, notifications dropped); `resources/read` rejects keys outside `("uri", "_meta")` and non-string `uri` (`-32003`); upstream EOF/timeout/framing errors return `-32603` and server-initiated requests return `-32601`.
   - **Fail-closed alias typing & argument whitelist:** Singular, `source`, and `destination` path aliases, URL aliases (`url`/`uri`/`href`), and `repo_visibility` aliases reject non-string values (`-32003`; multi-path `paths`/`files` require `str` or `list[str]`; conflicting or nested aliases fail closed with `-32003`). Unknown tool argument keys outside the built-in whitelist (and undeclared keys in captured `tools/list` schemas, intersected with the whitelist by default; `get_prompt` prompt args exempted) fail closed (`-32003`) unless `--permissive-aliases` is set.

## Platform Support

- **Linux, macOS (`darwin`), and Windows (`nt`):** Host-verified cross-server taint sharing walks up to 8 hops past transient wrappers (`sh`, `bash`, `dash`, `zsh`, `env`, `uv`, `uvx`, `npx`, `npm`, `cmd.exe`, `powershell.exe`, `pwsh.exe`, and `uv`/`npx`/`pipx` Python/Node trampolines) once at startup (0 ms hot-path cost) without crossing `node`/`claude`/IDE hosts or multiplexer/service/init boundaries (`tmux`, `screen`, `systemd`, `launchd`, `sshd`, login shells, PID 1); wrappers directly beneath such a boundary without a verified host ancestor fail closed at startup (`exit 2`) unless `--session-file` (`MCP_TAINT_SESSION_FILE`) or `--isolated-session` is passed.
- **Runtime dependencies:** Strictly `cedarpy` and `z3-solver` (prebuilt wheels for Linux, macOS, and Windows on Python 3.11–3.13).

## Multi-Server MCP Host Setup (`uvx`)

Sibling `mcp_guard` processes share session taint per verified host ancestor PID (failing closed at startup if process-table inspection cannot verify ancestry; override with `--session-file <path>` / `MCP_TAINT_SESSION_FILE`, opt out with `--isolated-session`, and anchor relative paths with `--workspace-root <dir>` or `--reject-relative-paths`).

### Claude Code (`.mcp.json`) / Cursor (`.cursor/mcp.json`) / Kimi (`.mcp.json`)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "uvx",
      "args": ["--from", "mcp-taint-lock", "mcp_guard", "--policy", "./policy.cedar", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    },
    "fetch": {
      "command": "uvx",
      "args": ["--from", "mcp-taint-lock", "mcp_guard", "--policy", "./policy.cedar", "--", "uvx", "mcp-server-fetch"]
    }
  }
}
```

### Antigravity (`agy` — `.agents/mcp_config.json`)

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "uvx",
      "args": ["--from", "mcp-taint-lock", "mcp_guard", "--policy", "./policy.cedar", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
    },
    "github": {
      "command": "uvx",
      "args": ["--from", "mcp-taint-lock", "mcp_guard", "--policy", "./policy.cedar", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

## Stacking with `bubblewrap` (`bwrap`)

For defense-in-depth on Linux, nest `bwrap` **inside** `mcp_guard` (`Host Client -> mcp_guard -> bwrap -> MCP Server`):

- **`bwrap` (kernel containment):** Enforces mount/network/PID namespaces (`--unshare-all` on local file servers; workspace-hiding `--tmpfs` + `--share-net` on network servers).
- **`mcp_guard` (host-side taint + Cedar):** Runs **outside** `bwrap` so it preserves true host ancestor-PID discovery, shared `flock` session taint across containers, and matching host `realpath` symlink resolution.

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcp_guard",
      "args": [
        "--policy", "./policy.cedar", "--",
        "bwrap", "--ro-bind", "/usr", "/usr", "--ro-bind", "/lib", "/lib",
        "--bind", "/workspace", "/workspace", "--dev", "/dev", "--proc", "/proc",
        "--unshare-all", "--die-with-parent", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
      ]
    }
  }
}
```

> **Warning:** Never place `mcp_guard` *inside* `bwrap --unshare-pid --tmpfs /tmp` unless you bind-mount a shared host directory (e.g. `--bind /run/user/$UID/mcp-taint /run/taint`) and pass `--session-file` / `MCP_TAINT_SESSION_FILE`, because PID and `/tmp` unsharing hides the host PID (`ppid == 1`) and isolates taint state.

## Limitations & Trade-offs

- **MCP-only boundary:** Guards MCP JSON-RPC traffic (`tools/call`, `resources/read`, `prompts/get`), not built-in native IDE/CLI file or shell tools that bypass MCP.
- **Synchronous half-duplex STDIO transport:** The timeout reader buffers at most 1 pre-read frame (`<= 32 MiB`) in userspace before backpressuring the OS pipe buffer; idle server notifications wait until the next client request, and `--upstream-timeout-ms` (default `120000` ms) bounds hung upstream calls.
- **Strict ASCII URL host & port grammar:** Non-empty `url` arguments are validated against an exact custom grammar shared 1-for-1 between runtime and Z3 (`http(s)://` with `[A-Za-z0-9.-]+` host and optional port `1..65535` without leading zeros, or local `file:///...` / `file://localhost/...`; no userinfo, IPv6 literals, percent-encoded hosts, ASCII control/space characters `\x00-\x20`/`\x7f`, or Unicode whitespace in URL tails) rather than full RFC 3986 parsing; any non-matching URL fails closed (`-32003`).
- **Pattern-based response secret detection & static regex safety:** Response tainting applies static AST-validated `content_regex` rules (rejecting nested quantifiers including `?`/`{0,1}`, quantified alternations, and finite repeat bounds `> 1024`) and glob rules (`taint_rules.json`) across dictionary keys, string values, and base64 `blob` payloads in normal, error, discovery, and notification envelopes (matching the `redact_secrets` credential catalog by default). Python's stdlib `re` engine has no per-match execution timeout, and pattern rules do not detect arbitrary unstructured plaintext passwords without matching rules.
- **Point-in-time userspace `realpath` & Unicode NFC canonicalization:** `mcp_guard` normalizes lexical and `realpath`-resolved filesystem paths to Unicode NFC (colliding NFD/NFC forms such as APFS Hangul/decomposed filenames) and checks both candidates against Cedar and taint globs (`lock_diff` requires NFC path literals and exits `2` on non-NFC policies), while `get_prompt` evaluates trimmed NUL-free prompt identifiers without filesystem normalization. Userspace `realpath` across STDIO pipes remains point-in-time; pair with `bwrap` read-only mounts against local symlink TOCTOU races.
- **Monotonic session taint:** Once `SECRET_READ` is stamped in a session, tainted sinks remain blocked until a new host session starts (intentional fail-closed anti-exfiltration trade-off).
- **`z3-solver` wheel footprint (~50 MB):** Included for Z3-checked SMT policy diffing over the supported Cedar fragment with zero external binary dependencies.
- **GPL-3.0-or-later IPC boundary:** `mcp_guard` runs as an independent STDIO proxy process communicating over standard JSON-RPC pipes; proprietary MCP hosts and servers remain separate programs across the IPC pipe boundary.

## Quickstart

```bash
uv sync
uv build --clear
uv run pytest -v
```
