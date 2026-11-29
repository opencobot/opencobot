# mcp_server/ — OpenCobot MCP server

MCP (Model Context Protocol) interface. Exposes OpenCobot tools to
MCP-compatible clients. See [ARCHITECTURE.md §2](../ARCHITECTURE.md).

## Run

Stdio transport, JSON-RPC 2.0, line-delimited JSON (a JSON array on one
line is treated as a batch). Run it as a module, or via the
``opencobot-mcp`` console script after ``pip install .``:

```bash
python -m mcp_server.server --state-dir ~/.opencobot
# state dir default: $OPENCOBOT_STATE or ~/.opencobot
```

The old path ``mcp-server/server.py`` still works via a thin
compatibility shim that imports this package.

Nothing is printed to stdout except JSON-RPC responses; diagnostics go
to stderr.

## Methods

| Method | Result |
| ------ | ------ |
| `initialize` | `{protocolVersion: "2024-11-05", capabilities: {tools: {}}, serverInfo: {name: "opencobot", version: "0.1.0"}}` |
| `ping` | `{}` |
| `tools/list` | `{tools: [{name, description, inputSchema}]}` from the tool registry |
| `tools/call` | `{content: [{type: "text", text: "<result JSON>"}], isError: bool}` |
| `notifications/initialized` | no reply (any `notifications/*` gets no reply) |

Unknown methods return JSON-RPC error `-32601`; malformed JSON returns
`-32700`.

## How `tools/call` works

Each call issues a short-lived (600s) capability token scoped to the
working directory (plus any paths named in `arguments`), for that one
tool only, then runs it through the runtime with the policy engine.
Level 3+ tools need an explicit approval; without one the call returns
`isError: true` with a `needs approval` message and nothing executes.

> **Standalone-mode note:** this server uses the policy engine
> in-process (`policy.engine.PolicyEngine`), backed by the shared
> state dir and audit log. That is weaker isolation than the
> separate `policyd` process the daemon/CLI path uses, and if the
> real policy engine is not installed the server fails loudly
> instead of running a weaker copy (R-009: the old
> `cli/_fallback.py` was deleted). When `policyd` (or the daemon)
> is running, the daemon path should be preferred; a future version
> of this server will route `tools/call` through the daemon socket
> instead.

## Example client config

Claude Desktop (`claude_desktop_config.json` — adjust the paths to
your checkout). After `pip install .`, use the console script:

```json
{
  "mcpServers": {
    "opencobot": {
      "command": "opencobot-mcp",
      "args": ["--state-dir", "/home/you/.opencobot"],
      "env": {}
    }
  }
}
```

From a checkout without installing, run `python -m mcp_server.server`
from the repo root instead (or the compat shim
`mcp-server/server.py`).

MCP Inspector:

```bash
npx @modelcontextprotocol/inspector python3 -m mcp_server.server --state-dir ~/.opencobot
```

## Smoke test (manual)

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_dir","arguments":{"path":"/tmp"}}}' \
  | python -m mcp_server.server --state-dir /tmp/oc-test-state
```
