# Changelog

## 1.0.1 - 2026-12-30 (local review build, not published)
- Fixed: changing only the stated character encoding in an existing file-reading description (for example, 'as text' to 'as UTF-8 text') no longer raises a CRITICAL file access request.
- --strict (verify, diff; paid also ci-check): also fail with exit 1 when a tool was added or a description changed.
- A description change that newly adds instructions aimed at the model, requests for secrets or files, or hidden content (zero-width/bidi characters, HTML comments, base64) is CRITICAL. Plain rewording stays a WARNING unless --strict is used.
- Any flip of readOnlyHint or destructiveHint is CRITICAL; a removed outputSchema is BREAKING.
- Duplicate tool names are reported (ML-P010), and definitions hidden by a duplicate name are still scanned. Tool names that are Unicode lookalikes of each other are CRITICAL (ML-P011).
- New: approvals file `.mcplock-approvals.json` and an `approve` subcommand (`approve --tool NAME --snapshot FILE [--reason TEXT] [--expires YYYY-MM-DD] [--allow-critical]`). Entries record the tool name and the SHA-256 of the approved new definition. With `--strict`, verify/diff/ci-check (and `--approvals FILE`) skip an approved change only when that hash matches exactly and the entry has not expired. CRITICAL findings, including hidden instructions, also need `allow_critical: true`. A stale, expired, malformed or tampered (content_sha256 mismatch) approval is not applied and is reported. Without `--strict`, approvals change nothing.
- Performance: scanning a large snapshot no longer copies the tool-name set once per tool, and duplicate-name tracking no longer scans a list per tool, so lock/verify/diff scale linearly with the tool count.
- Compatibility: 1.0.0 lockfiles load unchanged. Verifying one adds an INFO `lockfile_integrity_missing` entry (exit code unchanged). `--strict` can pass where it failed before only when an approval matches.
- New: lockfiles written by `lock` carry a `content_sha256` of their canonical content. verify/diff/ci-check report WARNING `lockfile_tampered` when it does not match (edited by hand or tampered with); `--strict` makes that CRITICAL (exit 1). Lockfiles from 1.0.0 without the hash still load, with an INFO note. The hash detects edits, it is not a signature: someone who edits the lockfile and recomputes the hash is not caught by it.
- New: poisoned text inside the lockfile's own tool definitions is reported as a finding.
- New: `--explain` on verify/diff (paid also ci-check) prints a word-level diff of each changed description (`[-old-] {+new+}`) and the guard categories that matched; output is escaped for the terminal and for Markdown.
- Changed: the lookalike tool-name check uses a documented confusables table (Latin, Cyrillic, Greek) after NFKC normalization, so fullwidth and compatibility letters are folded too.
- Bad input (non-UTF-8, deeply nested JSON or schemas) gives a clean error instead of a traceback.


## 1.0.0 - 2026-12-27

Initial release.

- New: `mcp-lock discover` (read-only) finds Claude Desktop, Claude Code, Cursor, VS Code and Windsurf MCP configs, including project `.cursor/mcp.json` and `.vscode/mcp.json`, lists their servers with env, headers and secrets redacted, handles missing or malformed configs cleanly, and can lock them with `discover --lock --allow-exec`.
