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
  Google's Workspace servers are built in (`google-gmail`, `google-calendar` and the others,
  with the `builtin:google-*` sets; [builtin-sets.md](builtin-sets.md)): sets name them
  without declaring them, and no definitions file may declare a server under their names.
- A set's `mcp` entries name a server and the tools allowed; omit `tools` for every tool.
  Several grants add up, as for HTTP: a tool is allowed when any grant allows it.
- Authentication is injection on the server's host, exactly as for intercepted HTTP: the
  set carries the secret, the principal using the set supplies its own, and ProxyBox puts
  it on the requests it makes to the server. The environment never sees it. A server that
  needs an OAuth flow is not supported yet.
- One credential for several principals, people and an agent that is a group of its own
  say: keep it in a group, attach the set there, and have the others draw on the group
  (`additional_groups`, [secrets.md](secrets.md#one-secret-for-several-principals)).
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
mondenkind mcp setup                # register every server with the agents here
mondenkind mcp setup context7 --into claude --into codex
```

The URL is `<environment API>/v1/mcp/<name>`, plain HTTP, no token and no CA involved: the
environment is known by its address, as for the rest of the API.

`mondenkind mcp setup` registers the servers, under their names, with the agents in use on
the machine, or with the ones `--into` names:

| Agent    | Taken to be in use when | How it is told                                 |
| -------- | ----------------------- | ---------------------------------------------- |
| `claude` | `claude` is on `PATH`   | `claude mcp add --transport http --scope user` |
| `codex`  | `codex` is on `PATH`    | `codex mcp add <name> --url <url>`             |
| `cursor` | `~/.cursor` exists      | `mcpServers` in `~/.cursor/mcp.json`           |
| `hermes` | `~/.hermes` exists      | `mcp_servers` in `~/.hermes/config.yaml`       |

What an agent has under a server's name already decides what happens to it:

- an entry with the same URL is left as it is, and nothing is written;
- an entry of ProxyBox's at another URL (ProxyBox has moved) gets the new one; in the two
  files what else the entry says is kept;
- an entry that is something else, a server of your own under the same name, is kept and
  reported; `--replace` takes the name over.

The rest of the two files stays as it was written. A `mcp_servers` that Hermes's file
writes on one line is not edited, and the command says so. Nothing is removed: a server no
longer relayed stays registered and ProxyBox refuses it, saying what to ask for. Run the
command again when another server has been approved; agents see what was registered when
they start (Hermes: `/reload-mcp`; Cursor may ask to approve a server, `cursor-agent mcp
enable <name>`).

## What ProxyBox does with the messages

- `tools/call`: the tool's name is checked; a refused call is answered with a JSON-RPC
  error (code `-32001`, "tool X of Y is not allowed") and never reaches the server.
- `tools/list`: the server's answer is trimmed to the tools allowed, whether it comes as
  JSON or as an event stream (events are rewritten one by one; everything else in the
  stream is kept).
- Everything else, `initialize`, notifications, resources, prompts, the server's own event
  stream (`GET`) and session termination (`DELETE`), is passed through, with
  `Mcp-Session-Id` and `MCP-Protocol-Version` in both directions.
- `Mcp-Method` and `Mcp-Name` are made by ProxyBox from the message it read, whatever the
  client sent: the server hears of the tool, resource or prompt ProxyBox checked. A server
  of protocol version 2026-07-28 checks them against the body, and refuses a request that
  lacks one it wants (`-32020`). `Mcp-Method` goes with every request, and says its
  `method`. `Mcp-Name` goes with these, and says:

  | Method                                      | `Mcp-Name`      |
  | ------------------------------------------- | --------------- |
  | `tools/call`, `prompts/get`                 | `params.name`   |
  | `resources/read`                            | `params.uri`    |
  | `tasks/get`, `tasks/update`, `tasks/cancel` | `params.taskId` |

  The last three are of the Tasks extension. A name that is not plain ASCII is
  Base64-encoded, as the specification says (`=?base64?...?=`). Servers of earlier versions
  get the headers too, and ignore them as they do any header they do not know.
- The `Mcp-Param-*` headers, the arguments a tool marks with `x-mcp-header` (2026-07-28),
  are passed on as the client sent them; the server checks them against the arguments. One
  named like a header ProxyBox puts a credential into for the server's host is not: what
  goes there is ProxyBox's to write.
- A server that takes `POST` alone, as a stateless server of 2026-07-28 does, answers
  `GET` and `DELETE` with `405`; that answer reaches the client as it is, `Allow` included.
- `input_required` (2026-07-28) needs nothing of ProxyBox: the answer and the same call
  sent again with `requestState` and `inputResponses` pass through, and the call is checked
  again.
- Every tool call, allowed or refused, is logged at `info` with the environment, the
  server, the tool and the grant: this is the access log. Nothing is kept in the store.
- One JSON-RPC message per request; batches (removed from the protocol in 2025-06-18) are
  refused with `422`.
