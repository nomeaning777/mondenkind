# Relaying MCP servers

ProxyBox can stand between an environment and a remote MCP server (Streamable HTTP). The
environment talks to ProxyBox over plain HTTP on the isolated network; ProxyBox checks
every tool call against the policy, shows the environment only the tools it may use, adds
the credentials the policy holds for the server, and passes the rest through.

## Defining a server and lending its tools

```toml
[mcp_servers.context7]
url = "https://mcp.context7.com/mcp"
description = "library docs"

[permission_sets.context7]
mcp = [
  { server = "context7", tools = ["resolve-library-id", "get-library-docs"] },
]
secrets = ["context7-key"]
inject = [
  { secret = "context7-key", domain = "mcp.context7.com", header = "CONTEXT7_API_KEY" },
]

[users.alice]
permission_sets = ["context7"]

[users.alice.secrets.context7-key]
file = "/etc/mondenkind/secrets/alice/context7-key"
```

- `mcp_servers.<name>` declares a server by the name sets use; `url` is its endpoint.
- A set's `mcp` entries name a server and the tools allowed; omit `tools` for every tool.
  Several grants add up, as for HTTP: a tool is allowed when any grant allows it.
- Authentication is injection on the server's host, exactly as for intercepted HTTP: the
  set carries the secret, the principal using the set supplies its own, and ProxyBox puts
  it on the requests it makes to the server. The environment never sees it. A server that
  needs an OAuth flow is not supported yet.
- A server of your own can do without a secret: a `jwt` entry injects a token ProxyBox
  signs, saying which environment calls and whose it is, and the server checks it with
  ProxyBox's public key (`docs/jwt.md`).
- The `http` and `domains` of a set do not apply here: the environment never connects to
  the server, ProxyBox does.

Environments can also ask for a server with `mondenkind request --mcp context7` (every
tool) or `--mcp context7:resolve-library-id,get-library-docs`.

## Using a server from an environment

```sh
mondenkind mcp list                 # name, URL to register, tools, description
mondenkind mcp url context7         # just the URL
claude mcp add --transport http context7 "$(mondenkind mcp url context7)"
```

The URL is `<environment API>/v1/mcp/<name>`, plain HTTP, no token and no CA involved: the
environment is known by its address, as for the rest of the API.

## What ProxyBox does with the messages

- `tools/call`: the tool's name is checked; a refused call is answered with a JSON-RPC
  error (code `-32001`, "tool X of Y is not allowed") and never reaches the server.
- `tools/list`: the server's answer is trimmed to the tools allowed, whether it comes as
  JSON or as an event stream (events are rewritten one by one; everything else in the
  stream is kept).
- Everything else, `initialize`, notifications, resources, prompts, the server's own event
  stream (`GET`) and session termination (`DELETE`), is passed through, with
  `Mcp-Session-Id` and `MCP-Protocol-Version` in both directions.
- Every tool call, allowed or refused, is logged at `info` with the environment, the
  server, the tool and the grant: this is the access log. Nothing is kept in the store.
- One JSON-RPC message per request; batches (removed from the protocol in 2025-06-18) are
  refused with `422`.
