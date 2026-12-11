# Connections: the systems this workspace can reach

Framework-owned (proto-update replaces this file). Read it when you add, use or verify a row in `proto/connections.md`.

`proto/connections.md` registers the systems reachable from this workspace: task trackers, knowledge bases, file shares, APIs, servers.

- **Mechanism** is one of: `mcp` (MCP server) · `script` (code calling an API) · `cli` (an authenticated command-line tool) · `export` (a dump pipeline) · `local` (a folder in this repo) · `not yet connected`.
- **Verified** is the date the connection was last confirmed working. Stamp it whenever you rely on a row; a row without a recent date is a claim, not a fact.
- Record where a credential lives (an env var name, a config file path, a password-manager entry), never the credential itself.
