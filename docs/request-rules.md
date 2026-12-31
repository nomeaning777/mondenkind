# Request rules: what AI services fetch on their own side

Some AI services fetch pages, or call MCP servers, from their own servers when a request asks
them to: the Claude API's `web_fetch` tool, OpenAI's `web_search` when it searches the live
web. Those fetches never go through ProxyBox. An environment that reaches the service can read
through it a site no grant lets it reach, and can send out what it holds the same way.

A **request rule** has ProxyBox look into the requests to such a service's hosts and refuse
what would have the service reach out by itself. It comes on top of the grants: a request is
allowed by them first, as ever, and the rule only refuses more. Without a rule nothing
changes.

## Writing one

```toml
# definitions.toml
[[request_rules]]
name = "openai"
hosts = ["api.openai.com", "chatgpt.com", "*.chatgpt.com", "auth.openai.com"]
inspect = "builtin:openai"
mode = "observe" # off, observe or enforce
owners = ["user:alice"] # left out: every environment
max_body = "32MiB" # left out: 32 MiB

[[request_rules]]
name = "anthropic"
hosts = ["api.anthropic.com", "platform.claude.com"]
inspect = "builtin:anthropic"
mode = "enforce"
```

- `name` is the rule's, in the logs and the answers. Two rules may not share one.
- `hosts` are written as `domains` takes them: exact names, `*.` for a name and those below
  it, `regex:`.
- `inspect` is one of ProxyBox's built-in inspectors: `builtin:openai` or
  `builtin:anthropic`. Each knows its service's API: the methods and paths its clients use,
  and where in a request's body tools and content by URL are given
  ([What is judged](#what-is-judged)).
- `mode` is to be written:
  - `off` keeps the rule in the definitions and applies nothing;
  - `observe` looks into the requests as `enforce` would, and notes what it would refuse
    ([Observing](#observing));
  - `enforce` refuses it.
- `owners` are the environments' owners the rule is for, `user:<name>` or `group:<name>`, as
  the definitions declare them. A rule for `group:infra` is for the environments that group
  owns, not those of its members. Left out, the rule is for every environment.
- `max_body` is the most of a request's body that is read, in bytes or with `B`, `KiB`,
  `MiB` or `GiB` (`"32MiB"`, `"512 KiB"`): from 64 KiB to 256 MiB. It holds for the body as
  sent and once decompressed.

Every rule that applies to a request applies to it, in the order written; one that enforces
and refuses it refuses it. `definitions.applied` on the audit trail lists the rules and their
modes, so it says when a rule began to enforce ([audit.md](audit.md)).

## What a rule changes about connections

A connection from an environment a rule is for to one of its hosts is looked into, whatever
grants it: `domains`, which otherwise tunnels it untouched, as much as `http`. ProxyBox ends
the environment's TLS with its own certificate, as it does for any host it looks into, and
so handles the conversation and the credentials in it ([glossary.md](glossary.md)). That
holds when the rule observes too.

Where a connection cannot be looked into, a rule that enforces refuses it, and one that only
observes lets it through unseen and notes it:

- a connection by address rather than by name, which takes no certificate for the name;
- raw TCP to the host, as a `tcp` grant lets through (on 443 too, where no HTTP grant
  covers the host): a `tcp` grant does not get past a request rule;
- interception not configured, which only tests run without.

A tunnel already open to a host is cut when a rule comes to apply to it, as soon as the
definitions are applied: every one a rule that enforces now applies to, and every one a rule
now applies to that no rule applied to when it was made. The client connects again and is
decided under the rules from then on. A tunnel that an observing rule let through unseen
stays until the rule enforces. A connection whose rules change while it is being made is
refused with `503`, for the client to connect again.

A connection switched to another protocol (WebSocket, SPDY) on a declared upstream that
relays upgrades (`upgrade = true`) is unseen from then on, as a tunnel is, and is cut the
same way once a rule comes to apply to its host.

## What is judged

1. **A switch of protocols** (WebSocket) is refused with `426 Upgrade Required`, observing
   too: nothing inside a WebSocket is looked into, and Codex, which uses one by default, goes
   on over HTTPS for the rest of its session after this answer, without trying again.
2. **The method and the path.** Each inspector lists the requests its service's clients make;
   any other is refused, as are the features it refuses by their paths (below). A path
   missing from the list stops a client that needs it until ProxyBox lists it.
3. **The body**, of the requests the inspector lists as judged: `POST`s for inference, read
   as JSON, once decompressed (`gzip` and `zstd`). Refused are:
   - a tool whose type the inspector does not list: a new kind of tool is refused until it
     is added;
   - the tools and options that have the service reach out (the tables below);
   - images, documents, audio and files given by URL, which the service would fetch;
   - references to what the service keeps and the body does not show, whose tools cannot be
     seen: stored prompts, conversations, earlier responses, items given by their id alone,
     containers by id.

   Tools declared in the conversation are judged where the APIs put them: OpenAI's input
   items (`additional_tools`, the output of a tool search, a `configuration_update`), Claude's
   `tool_addition` blocks and the `tool_changes` of a compaction. What is said in the
   conversation is not judged: the arguments of tool calls, their results as text, messages.
   Only the places the APIs give to tools and content by URL are read, and the rest is
   skipped unread.

A body that cannot be judged is refused when the rule enforces:

- one compressed otherwise (`415`);
- one that does not decompress, is not UTF-8, or is not JSON (`400`), the text the parser
  skips included;
- one with a key twice in an object ProxyBox reads (`400`): JSON leaves it to each parser
  which of the two values counts, and ProxyBox would judge one while the service acts on the
  other;
- one over `max_body` (`413`, told by `Content-Length` before anything is read, or as it is
  read).

### `builtin:openai`

| Host              | What is let through                                                                                                                                                                                         |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `api.openai.com`  | Responses (`/v1/responses`, its `compact` and `input_tokens`, and reading, deleting and cancelling one), Chat Completions, embeddings, the models, Codex's search (`/v1/alpha/search`)                      |
| `chatgpt.com`     | what Codex signed in with ChatGPT uses: `/backend-api/codex/responses`, its models, search and images, the files it uploads, its usage, settings, plugins and analytics (`/backend-api/wham/...` and so on) |
| `ab.chatgpt.com`  | Codex's metrics and feature flags                                                                                                                                                                           |
| `auth.openai.com` | signing in and refreshing the tokens                                                                                                                                                                        |

Refused by their paths: voice (`/v1/realtime`, `/backend-api/codex/realtime`), Codex's Apps
(`/backend-api/ps/mcp`, `ps/apps`, `connectors`), remote control (`/backend-api/wham/remote`)
and Codex Cloud (every path of `codex-cloud-backend.chatgpt.com`). Each runs on OpenAI's
side, or takes requests from elsewhere, where ProxyBox does not see what it reaches.

| Tool                                                                                                                                                                     | Judged                                                                                                                     |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| `function`, `custom`, `local_shell`, `apply_patch`, `computer`, `computer_use_preview`, `tool_search`, `file_search`, `clock`, `programmatic_tool_calling`, `video_read` | let through                                                                                                                |
| `namespace`                                                                                                                                                              | its tools, each as here                                                                                                    |
| `web_search`                                                                                                                                                             | let through with `external_web_access = false`, which searches OpenAI's cache alone; left out, it is true                  |
| `web_search_preview`, `mcp`                                                                                                                                              | refused                                                                                                                    |
| `code_interpreter`, `shell`                                                                                                                                              | let through in a container made for the request whose `network_policy` is left out or `disabled`, or (`shell`) run locally |
| `image_generation`                                                                                                                                                       | let through, its mask given as data                                                                                        |

An input item without a type is a message when it has a role and content; any other is an
item OpenAI keeps, given by its id, and refused as an `item_reference` is. Items with a type
go through with their ids, as Codex sends them.

Chat Completions takes functions and custom tools alone, and refuses `web_search_options`
and the models that search the web by themselves (a `search` in the name). Codex's search
is let through with `external_web_access = false` in its settings.

### `builtin:anthropic`

| Host                  | What is let through                                                                                                                                                               |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `api.anthropic.com`   | Messages and their token counts, the models, and what Claude Code asks for around them: its settings and flags, usage, telemetry, the sign-in's profile, the MCP servers it lists |
| `platform.claude.com` | refreshing the sign-in's tokens                                                                                                                                                   |

Refused by their paths: Claude Code's Remote Control and cloud sessions
(`/v1/environments`, `/v1/sessions`, `/v1/code`, the session ingress and their file uploads)
and voice (`/api/ws`).

| Tool                                                                                                                                                                                                                                                                                                           | Judged      |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `custom` (a tool the client runs); the versions ProxyBox knows of `bash`, `text_editor`, `computer`, `browser_toolset`, `memory`, `wait`, `code_execution` (run by Anthropic, without network) and `tool_search_tool`; `advisor_20260301`; `web_search_20250305`, `web_search_20260209`, `web_search_20260318` | let through |
| `web_fetch_*`, `mcp_toolset`                                                                                                                                                                                                                                                                                   | refused     |

`mcp_servers` with a server in it is refused, as are images and documents whose `source` is
a URL, a `thread` that goes on from one Anthropic keeps, and a `container` given by its id. A
container given by its skills alone is a new one, and goes through.

## Observing

A rule that observes refuses nothing. What it would refuse is noted, and so is what it let
through unseen: a body over `max_body`, a body no turn was free for
([Bodies in memory](#bodies-in-memory)), a connection by address or over raw TCP.

- ProxyBox's log has a line for each, `observed by a request rule`, with the rule, the
  environment, the host, the method and path, the kinds of tools, the body's size and why.
- The audit trail counts them: `request_rule.observed`, with the rule as the subject and the
  host and why in `detail`, per hour ([audit.md](audit.md)).

The environment's own log (`mondenkind env-log`) has none of it: nothing was refused. A switch
of protocols is still refused with `426`, and is there.

The body is never kept, nor anything said in it. A tool's type, a model and a coding are
written as they are only when they are names as the APIs give them: 1 to 64 letters, digits,
`_`, `-` and `.`; any other is written as a fixed text in its place (`(a type ProxyBox does
not show)` for a tool's type). Why a body could not be read is said in ProxyBox's own words,
with the line and column, and never with what is there. The same holds for the answers and
`mondenkind env-log`.

Starting with `observe` and the `owners` of a few people's environments shows what `enforce`
would break before it does.

## Enforcing

A refusal says why, and what to do about it, in the answer and in `mondenkind env-log`, under
the host: the reason starts with the rule (`request rule openai: web_search reaches the live
web: external_web_access is not false`), the example is the method and path, and the advice
starts with "not a matter of permission", since no permission request changes it. A request
whose body a rule judges is in `mondenkind env-log` as allowed once the body passed; one the
rule refuses is there as refused alone.

| Answer | When                                                                                                                              |
| ------ | --------------------------------------------------------------------------------------------------------------------------------- |
| `403`  | a path not listed, a feature refused by its path, a body that reaches out                                                         |
| `413`  | a body over `max_body`                                                                                                            |
| `415`  | a body compressed otherwise than with gzip or zstd                                                                                |
| `400`  | a body that does not decompress, is not UTF-8 or not JSON, or has a key twice in an object read                                   |
| `426`  | a switch of protocols, observing too                                                                                              |
| `503`  | no turn came in time to read the body ([Bodies in memory](#bodies-in-memory)), or the rules changed while the connection was made |

## Bodies in memory

A body that is judged is read whole, and kept in memory until the connection to the service
has sent it. So many are read at once and no more, shared by the forward proxy and the
transparent listeners: 32 bodies of 1 MiB or less, and one larger at a time. A body that does
not say its length takes the turn of a large one. A body holds its turn as long as it is in
memory: until it is sent, and until it is judged, even when the client has gone away
meanwhile.

A compressed body takes its turn by the length it came with. Decompressed, it is not kept
whole, but what reading it takes grows with it: a zstd frame's window, up to 32 MiB, and the
tools it declares. One that took a small turn takes the large one's turn as well while it is
judged, as a large body would: once more than 1 MiB comes of decompressing it, or, in zstd,
before a frame whose window is over 1 MiB is decoded. At most 16 such bodies, half the small
turns, wait for the large turn at a time, so that the others are left to bodies that need no
more; one beyond them is as one whose turn did not come.

A request a rule that enforces is to judge waits up to 60 seconds for its turns, all of them
together, however many rules judge it, and is refused with `503` when they do not come: a long
conversation, or one with many images, may wait, and while large ones keep coming some fail.
One that rules only observe goes on unjudged when no turn is free, and is noted.

## The clients

- **Codex** goes on over HTTPS after the `426`. Its web search, `web_search = "cached"` by
  default, sends `external_web_access = false` and goes through; full access makes it live,
  and the whole request is refused, not the search alone. Apps, Codex Cloud, remote control
  and voice stop.
- **Claude Code** fetches pages itself (WebFetch), from the environment, where the grants
  decide on them. Its web search is the API's `web_search_*`, which goes through. Remote
  Control, cloud sessions and voice stop.
- A client that calls the API directly is held to the same: the rule is in ProxyBox, not in
  the client's settings, which the environment can change.

The lists were taken from Codex 0.179 and Claude Code 2.1.354. A client that comes to need a
path or a tool not listed is refused until ProxyBox lists it.

## What a rule does not stop

- Claude's web search cannot be held to a cache: what a search finds may be new content from
  a site no grant reaches.
- OpenAI's cache has pages of sites no grant reaches, and they are read.
- What is searched for, and what is written in a request, goes to the service.
- A service no rule names, and fetches through another service (a CI, say), are not
  stopped.
- A way of asking the service to reach out that it adds later goes unseen until the
  inspector knows it; a new tool type is refused until listed, a new field is not.
- What the service gives back encrypted (a compaction, encrypted reasoning) goes back to it
  unread.
- A `tcp` grant by address, of an address the service's hosts resolve to, is decided by the
  address, and no rule names addresses.
