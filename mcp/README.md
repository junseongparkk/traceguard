<!--
SPDX-FileCopyrightText: 2026 Junseong Park

SPDX-License-Identifier: MIT
-->

# traceguard-agent-mcp

<!-- mcp-name: io.github.junseongparkk/traceguard-agent -->

A minimal [Model Context Protocol](https://modelcontextprotocol.io) (MCP) server over stdio that exposes four functions already present in [TraceGuard](https://github.com/junseongparkk/traceguard) (`traceguard-agent` 0.2.x) as MCP tools. It adds no analysis of its own: every tool is a thin, argument-checked call into the installed `traceguard` library, and everything runs offline.

## Tools

| MCP tool | Calls in `traceguard-agent` | Returns |
|---|---|---|
| `verify_receipt(receipt_path)` | `traceguard.receipt.ReceiptLedger.load(path).verify()` | `{"ok": bool, "message": str}` |
| `analyze_traces(captures)` | `traceguard.replay.load_records` + `traceguard.replay.analyze` | `{"totals": {...}, "findings": int}` |
| `render_trace_report(captures, out_path, title=...)` | `traceguard.replay.load_records` + `traceguard.replay.render_report_html` | `{"out_path": str, "bytes": int}` |
| `run_guard_demo(out_dir)` | `traceguard.demo.run_demo(out_dir, quiet=True)` | `{"out_dir", "index_html", "before_replay", "after_replay", "after_receipt"}` |

- **`verify_receipt`** checks the SHA-256 hash chain of a receipt ledger written by TraceGuard (`receipt.jsonl`). `message` is the verifier's own text (`OK: N entries, chain intact`, or the first broken position). If the file does not exist or cannot be read as a JSONL ledger, the tool returns `ok: false` with the reason; the `traceguard verify` CLI instead treats a missing file as an empty ledger and prints `OK: 0 entries`, which would be misleading inside an assistant workflow, so the wrapper reports it as not ok.
- **`analyze_traces`** reads one or more captured Sentry envelope files (JSONL, as written by `traceguard`'s capture transport) and returns `totals` exactly as `traceguard.replay.analyze` computes it (`traces`, `spans`, `model_calls`, `tool_calls`, token counts, `allow`/`hold`/`deny`, `errors`, `cost_usd`), plus the number of findings. This is the same summary the `traceguard replay` command prints.
- **`render_trace_report`** renders the same self-contained HTML replay report as `traceguard replay --out` and writes it to `out_path` (creating parent directories). `title` is optional and defaults to `TraceGuard trace replay`. `bytes` is the UTF-8 size of the written HTML.
- **`run_guard_demo`** runs the same offline before/after demo as `traceguard demo --out`: the replay model, no DSN, nothing sent to Sentry. It writes `index.html`, `before/replay.html`, `after/replay.html`, `after/receipt.jsonl`, `benchmark.json`, `benchmark.md` and `summary.json` under `out_dir` and returns their locations. Progress output is sent to stderr so it cannot corrupt the stdio protocol stream.

## Run

```bash
uvx traceguard-agent-mcp          # or: pip install traceguard-agent-mcp && traceguard-agent-mcp
```

A client configuration for stdio looks like:

```json
{
  "mcpServers": {
    "traceguard": {
      "command": "uvx",
      "args": ["traceguard-agent-mcp"]
    }
  }
}
```

`traceguard-agent-mcp --help` prints usage, `--version` prints the wrapper version, and `--root DIR` sets the allowed path root described below. Python 3.11 or newer is required (the MCP Python SDK used here requires 3.11+; `traceguard-agent` itself supports 3.10+).

## Paths stay inside one root

Every path argument a tool reads or writes must resolve inside a single allowed root: the working directory the server was started in, or the directory named by `--root` / the `TRACEGUARD_MCP_ROOT` environment variable. Relative paths are resolved against that root. Absolute paths outside the root, `..` traversal, and symlinks that resolve outside the root are rejected with a tool error before any file is read or written. For a server launched by an MCP client, the root is therefore that client's working directory for the server unless you pass `--root`.

## What this package is not

- It is not a hosted or networked service. It makes no network requests of its own and never sends traces to Sentry; `run_guard_demo` runs with the offline replay model and `live=False`.
- It does not add new checks, findings, models or reports. The tools call existing TraceGuard functions and return their results.
- It is not a replacement for the `traceguard` CLI. `approve`, `decline` and `resume` are not exposed.
- `traceguard-agent-mcp` is a separate distribution from `traceguard-agent` (import name `traceguard`) and depends on `traceguard-agent>=0.2.0,<0.4`.
- The `analyze_traces` and `render_trace_report` tools read the given files into memory; very large capture files are limited only by the host's memory.

## Development

The package uses a `src/` layout and `mcp` 2.x (`MCPServer`). From this directory:

```bash
pip install -e ".[dev]"
python -m pytest -q
```

The tests cover the path sandbox, tool schemas, direct execution against the real `traceguard` functions, and an end-to-end MCP handshake over stdio (`initialize`, `tools/list`, and one call of each tool).

## License

MIT. The full license text is in the `LICENSE` file of the package.
