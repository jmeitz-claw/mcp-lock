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
