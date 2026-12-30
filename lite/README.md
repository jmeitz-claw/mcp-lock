# MCPLock Lite

Lock what your MCP servers' tools look like today, then catch silent changes and hidden instructions later.

Free and MIT licensed. Runs locally on your computer with Python 3.9+ and no dependencies. No account, no telemetry.

## Quickstart

```bash
pip install mcp-lock-cli
mcp-lock demo
mcp-lock lock --snapshot tools.json -o mcp-lock.json
mcp-lock verify --snapshot tools-now.json --lock mcp-lock.json
mcp-lock scan tools-now.json
```

## What's included

- `mcp-lock lock` writes `mcp-lock.json` from a snapshot, a stdio server (with `--allow-exec`) or an `mcpServers` config.
- `mcp-lock verify` compares the current state with the lockfile; `mcp-lock diff A B` compares two snapshots.
- `mcp-lock scan` looks for tool poisoning.
- Terminal and JSON output (`--json`), exit codes for scripting.
- `mcp-lock demo` locks a mock server, mutates it and shows all three mutations caught.

## Upgrade

The paid edition adds the MCP server, CI checks with PR comments and SARIF, the GitHub Actions template, drift history and Obsidian incident notes: [MCPLock on Gumroad](https://meitzcraft7.gumroad.com/l/mjtrsw).

Source and docs: [https://github.com/jmeitz-claw/mcp-lock](https://github.com/jmeitz-claw/mcp-lock)

## 1.0.1 changes
- --strict (verify, diff; paid also ci-check): also fail with exit 1 when a tool was added or a description changed.
- A description change that newly adds instructions aimed at the model, requests for secrets or files, or hidden content (zero-width/bidi characters, HTML comments, base64) is CRITICAL. Plain rewording stays a WARNING unless --strict is used.
- Any flip of readOnlyHint or destructiveHint is CRITICAL; a removed outputSchema is BREAKING.
- Duplicate tool names are reported (ML-P010), and definitions hidden by a duplicate name are still scanned. Tool names that are Unicode lookalikes of each other are CRITICAL (ML-P011).
- New: approvals file `.mcplock-approvals.json` and an `approve` subcommand (`approve --tool NAME --snapshot FILE [--reason TEXT] [--expires YYYY-MM-DD] [--allow-critical]`). Entries record the tool name and the SHA-256 of the approved new definition. With `--strict`, verify/diff (paid also ci-check), along with `--approvals FILE`) skip an approved change only when that hash matches exactly and the entry has not expired. CRITICAL findings, including hidden instructions, also need `allow_critical: true`. A stale, expired, malformed or tampered (content_sha256 mismatch) approval is not applied and is reported. Without `--strict`, approvals change nothing.
- Performance: scanning a large snapshot no longer copies the tool-name set once per tool, and duplicate-name tracking no longer scans a list per tool, so lock/verify/diff scale linearly with the tool count.
- Compatibility: 1.0.0 lockfiles load unchanged. Verifying one adds an INFO `lockfile_integrity_missing` entry (exit code unchanged). `--strict` can pass where it failed before only when an approval matches.
- New: lockfiles written by `lock` carry a `content_sha256` of their canonical content. verify/diff (paid also ci-check) report WARNING `lockfile_tampered` when it does not match (edited by hand or tampered with); `--strict` makes that CRITICAL (exit 1). Lockfiles from 1.0.0 without the hash still load, with an INFO note. The hash detects edits, it is not a signature: someone who edits the lockfile and recomputes the hash is not caught by it.
- New: poisoned text inside the lockfile's own tool definitions is reported as a finding.
- New: `--explain` on verify/diff (paid also ci-check) prints a word-level diff of each changed description (`[-old-] {+new+}`) and the guard categories that matched; output is escaped for the terminal and for Markdown.
- Changed: the lookalike tool-name check uses a documented confusables table (Latin, Cyrillic, Greek) after NFKC normalization, so fullwidth and compatibility letters are folded too.
- Bad input (non-UTF-8, deeply nested JSON or schemas) gives a clean error instead of a traceback.

## 1.0.1 feature guide

- **`--strict`** (verify, diff; paid also ci-check): also exits 1 when a tool was added or a description changed, and when the lockfile's integrity hash does not match.
- **Lockfile integrity hash:** `lock` writes `content_sha256`, a SHA-256 of the lockfile's canonical content. verify, diff and (in the paid edition) ci-check report WARNING `lockfile_tampered` when it no longer matches (the lockfile was edited by hand or tampered with); `--strict` makes that CRITICAL (exit 1). Lockfiles from 1.0.0 have no hash: they still load, with an INFO note. The hash detects edits; it is not a signature, so someone who edits the lockfile and recomputes the hash is not caught. Poisoned text inside the lockfile's own tool definitions is reported as a finding.
- **`--explain`** (verify, diff; paid also ci-check): prints a word-level diff of each changed description (`[-old-] {+new+}`) and the guard categories that matched. The output is escaped for both the terminal and Markdown.
- **Lookalike tool names:** a new tool whose name is a Unicode lookalike of a locked tool is CRITICAL (ML-P011). The check uses a small documented confusables table covering Latin, Cyrillic and Greek, applied after NFKC normalization, so fullwidth and compatibility letters are folded too. Ordinary non-English names are not flagged.
- **Approvals:** `mcp-lock approve --tool NAME --snapshot FILE [--reason TEXT] [--expires YYYY-MM-DD] [--allow-critical]` records an approved change in `.mcplock-approvals.json` (or `--approvals FILE`). Each entry stores the tool name and the SHA-256 of the approved new definition. Under `--strict`, an approved change is skipped only when that hash matches exactly and the entry has not expired. CRITICAL findings, including hidden instructions, also need `allow_critical: true`. Stale, expired, malformed or tampered approvals are not applied and are reported. Without `--strict`, approvals change nothing.
- **`mcp-lock discover [--home DIR] [--project DIR] [--json]`:** read-only. Finds MCP server configs for Claude Desktop, Claude Code, Cursor, VS Code (including Insiders) and Windsurf in the standard per-OS locations, plus project-local `.cursor/mcp.json` and `.vscode/mcp.json`. It lists the servers in each config. Environment values, headers, URL credentials and secret command-line arguments are redacted. Missing configs are skipped, and malformed configs are reported without a traceback. `discover --lock --allow-exec [--out-dir DIR]` captures and locks the discovered servers, writing one fleet lockfile per config; `--allow-exec` is required because this launches the configured stdio servers.
- **Compatibility:** 1.0.0 lockfiles load unchanged. JSON reports only add fields, and exit codes are unchanged except under `--strict`, as documented above.
