# Built-in permission sets

ProxyBox brings permission sets of its own for what every deployment needs alike:
toolchains, package registries, distributions' mirrors, GitHub, VSCode, Claude Code, Codex,
PagerDuty and Google Workspace. They live in [`sets/builtin.toml`](../sets/builtin.toml), compiled into ProxyBox,
and definitions name them with the prefix `builtin:`. `mondenkind-proxybox builtin` prints
them as this ProxyBox has them.

| Set                          | What it lets through                                                   |
| ---------------------------- | ---------------------------------------------------------------------- |
| `builtin:rust`               | rustup and the toolchains, crates.io's index and crates (fetches only) |
| `builtin:node`               | Node.js downloads, npm, yarn, pnpm (fetches only)                      |
| `builtin:python`             | PyPI, uv and the Python builds it installs (fetches only)              |
| `builtin:go`                 | Go downloads, the module proxy, the checksum database                  |
| `builtin:ruby`               | Ruby sources, RubyGems (fetches only)                                  |
| `builtin:node-toolchain`     | Node.js itself, without the npm registry                               |
| `builtin:python-toolchain`   | uv and the Python builds it installs, without PyPI                     |
| `builtin:go-toolchain`       | Go's downloads, without the module proxy                               |
| `builtin:ruby-toolchain`     | Ruby's sources, without RubyGems                                       |
| `builtin:takumi-guard-npm`   | npm packages through Takumi Guard; of npm's registry, the tarballs     |
| `builtin:takumi-guard-pypi`  | PyPI packages through Takumi Guard; of PyPI, the files                 |
| `builtin:takumi-guard-go`    | Go modules through Takumi Guard; of Go's proxy, the archives           |
| `builtin:takumi-guard-token` | the owner's Takumi Guard token, put into the requests to Guard         |
| `builtin:bazel`              | the Bazel Central Registry, its mirror, Bazel's releases               |
| `builtin:mise`               | mise and the versions of the tools it installs                         |
| `builtin:dprint`             | dprint's plugins                                                       |
| `builtin:debian`             | Debian's package mirrors                                               |
| `builtin:ubuntu`             | Ubuntu's package mirrors                                               |
| `builtin:github-read`        | GitHub without a token: clones, archives, raw files, the public API    |
| `builtin:github-ssh`         | SSH to GitHub                                                          |
| `builtin:github`             | GitHub with the owner's token, put into the requests by ProxyBox       |
| `builtin:github-enterprise`  | a GitHub Enterprise Server with the owner's token (needs `host`)       |
| `builtin:vscode`             | VSCode's server and extensions, for an environment it connects to      |
| `builtin:claude-code`        | Claude Code logged in to inside: Anthropic's API, login and updates    |
| `builtin:codex`              | Codex logged in to inside: OpenAI's API and login                      |
| `builtin:pagerduty`          | PagerDuty's REST API with the owner's token, put in by ProxyBox        |
| `builtin:slack`              | Slack's Web API with the owner's token, put in by ProxyBox             |
| `builtin:google-apis`        | Workspace's REST APIs, as the person signed in to Google               |
| `builtin:google-gmail`       | Gmail through Google's MCP server, as the person signed in             |
| `builtin:google-calendar`    | Google Calendar through Google's MCP server                            |
| `builtin:google-drive`       | Google Drive through Google's MCP server                               |
| `builtin:google-docs`        | Google Docs through Google's MCP server                                |
| `builtin:google-sheets`      | Google Sheets through Google's MCP server                              |
| `builtin:google-slides`      | Google Slides through Google's MCP server                              |
| `builtin:google-chat`        | Google Chat through Google's MCP server                                |
| `builtin:google-tasks`       | Google Tasks through Google's MCP server                               |
| `builtin:google-people`      | Google People (contacts, the directory) through Google's MCP server    |

## Naming them

Wherever a definitions file names a set:

```toml
[users.alice]
requestable_permission_sets = ["builtin:rust", "builtin:node", "dev"]

[permission_sets.dev]
description = "developing the service: Rust, Go, GitHub reads, apt"
includes = [
  "builtin:rust",
  "builtin:go",
  "builtin:github-read",
  "builtin:debian",
]
```

Only the sets named are taken in, with the built-in ones they include themselves (a
language's set includes its toolchain's), and they appear under these names in
`mondenkind status`, in requests and in Slack. No set of the definitions' own may start with `builtin:`. The same
goes for `permission_sets`, `selectable_permission_sets` and an environment's choice.

A set that includes built-in ones can say more, and less: entries of its own are added, and
its `max_request_duration` decides. The built-in sets' limits are defaults: a set may make
them shorter, longer, or `"unlimited"`, which allows approvals without expiry (one that names
none has the shortest of theirs). The built-in sets keep their own limit, so the choice is the
deployment's:

```toml
# reading GitHub, approved once and kept
[permission_sets.github-read]
description = "GitHub, read only"
includes = ["builtin:github-read"]
max_request_duration = "unlimited"
```

Between the definitions' own sets a limit stays a ceiling: a set may not outlast one of them
that it includes, `"unlimited"` included. Fetch-only sets carry little out, but not nothing: a
path in a URL to a repository of someone's own can reach its traffic statistics, so which sets
go without expiry is a decision, not a default.

A set in the owner's `selectable_permission_sets` is not held to its limit: the owner could
choose it for the environment for good, so a request for it may be approved without expiry.

## Parameters

What differs from one deployment to another is a parameter, written `${name}` in the set and
given by the set that includes it:

```toml
# GitHub with alice's secret named github-app rather than the default github
[permission_sets.github]
includes = [{ set = "builtin:github", with = { token = "github-app" } }]

# a GitHub Enterprise Server: its host, and the token as the secret github-enterprise
[permission_sets.ghe]
includes = [
  { set = "builtin:github-enterprise", with = { host = "ghe.example.com" } },
]
```

- **A secret** parameter names the secret, which is the owner's (or group's) of that name, as
  for any set; it has a default name, so `with` is needed only to name another.
- **A domain** parameter is a plain host name, never a pattern: `*.example.com` or `regex:...`
  are refused, so that a parameter cannot open more than one host. It has no default; a set
  with one is named only through `includes` with `with`.
- The same built-in set may be included more than once with different values, one GitHub
  Enterprise Server per set.

## Packages through Takumi Guard

[Takumi Guard](https://shisho.dev/docs/t/guard/) is a proxy in front of the public registries
that refuses the packages known to be malicious. What resolves a dependency (names, versions,
metadata) it answers itself; for each file it lets through, it sends the client on to the
public registry. `builtin:takumi-guard-npm`, `-pypi` and `-go` open just that: Guard's host,
and at the public registry the paths of those files, as Guard's
[account of what it forwards](https://shisho.dev/docs/t/guard/architecture/registry-forwarding/)
lists them.

```toml
[permission_sets.dev]
description = "Node.js and Go, with their packages through Takumi Guard"
includes = [
  "builtin:node-toolchain", # Node.js itself
  "builtin:takumi-guard-npm", # its packages
  "builtin:go-toolchain",
  "builtin:takumi-guard-go",
]

[users.alice]
permission_sets = ["dev"]
# the registries themselves, when someone approves
requestable_permission_sets = ["builtin:node", "builtin:go"]
```

- **Guard is the only way to resolve a dependency.** The public registry answers nothing
  about names and versions, so a tool that was not pointed at Guard is refused by ProxyBox
  (`403`) and installs nothing around it. That holds without the language's own set only:
  `builtin:node` opens the registry whole, and beside it Guard is merely what the tools use
  first. Left requestable, the language's set is the way out a person approves, for when
  Guard is down or refuses wrongly.
- **The sets point the tools at Guard.** Their `env` has `NPM_CONFIG_REGISTRY` and
  `pnpm_config_registry` (npm, and pnpm, which reads one or the other by its version),
  `YARN_NPM_REGISTRY_SERVER` (yarn from 2 on), `COREPACK_NPM_REGISTRY`, `PIP_INDEX_URL`,
  `UV_DEFAULT_INDEX` and `GOPROXY`. A project's own configuration naming the public registry
  either loses to these variables or is refused there.
- **What Guard does not see**: a file whose address is already known is fetched from the
  public registry without a question to Guard, since that is where Guard sends the clients
  too. A lock file written without Guard may hold such addresses, and some tools use them as
  they are (npm does not: it asks the registry it is configured with). Dependencies fetched
  from git are no registry's matter either.
- Guard serves RubyGems and Packagist as well; there are no sets for those yet.

### With a token

Guard works without an account, and then counts requests by address: 2,000 a minute, which
every environment behind one ProxyBox shares. With a token it counts by the token, and tells
the token's owner when a package they installed is found malicious afterwards.

`builtin:takumi-guard-token` has ProxyBox put the owner's secret `takumi-guard` into every
request to Guard. It opens nothing itself, so it goes beside the sets above:

```toml
[permission_sets.dev]
includes = [
  "builtin:node-toolchain",
  "builtin:takumi-guard-npm",
  "builtin:takumi-guard-token",
]
```

```sh
mondenkind user secret put takumi-guard < token.txt   # a tg_anon_... or tg_org_... token
```

- The token is that of whoever the set is bound to: each user's own, or one kept in a group
  the users draw on (`additional_groups`, [secrets.md](secrets.md)).
- The environment never has it, and a token of its own in a request to Guard is replaced.
- Until the secret is stored, requests to Guard fail (`502`), as with any secret that cannot
  be read: give the set to principals that have one.
- `{ set = "builtin:takumi-guard-token", with = { token = "guard-org" } }` names another
  secret.

## PagerDuty

`builtin:pagerduty` opens PagerDuty's REST API, `api.pagerduty.com` and
`api.eu.pagerduty.com`, and has ProxyBox put the owner's secret `pagerduty` into the requests
that carry the placeholder, as `Authorization: Bearer <token>`. Tools get the placeholder as
`PAGERDUTY_TOKEN`:

```toml
[users.alice]
permission_sets = ["builtin:pagerduty"] # alice's sign-in, as alice

[groups.sre]
permission_sets = ["builtin:pagerduty"] # sre's App, as the App
```

- Whose token it is follows from who keeps the secret, as for `builtin:github`: a user's
  `pagerduty` is their sign-in (`mondenkind user pagerduty login`), a group's is a
  `pagerduty-app`, whose own tokens go in, for all of its scopes.
- A tool written for an API key sends `Authorization: Token token=<key>`; with the
  placeholder as the key, the header is replaced whole, and the tool works unchanged.
- `{ set = "builtin:pagerduty", with = { token = "pagerduty-oncall" } }` names another
  secret. A set of one's own narrows an App's scopes, which this one does not
  ([secrets.md](secrets.md#pagerduty)).
- The Events API (`events.pagerduty.com`) is not in it: it takes a routing key, not a token.

## Slack

`builtin:slack` opens Slack's Web API (`slack.com`, `/api/**`), and on `files.slack.com`
fetching the files people shared and their thumbnails (`/files-pri/**`, `/files-tmb/**`) and
uploading (`/upload/v1/**`). It has ProxyBox put the owner's secret `slack` into the requests
to the Web API and the fetches of files that carry the placeholder, as `Authorization: Bearer
<token>`. The token goes there alone, whatever another set opens on the two hosts; uploads go
without it. Tools get the placeholder as `SLACK_TOKEN`:

```toml
[users.alice]
permission_sets = ["builtin:slack"] # alice's sign-in, as alice
```

- A user's `slack` is most often their sign-in (`mondenkind user slack login`), whose user
  token acts as them; any token stored as an `opaque` secret under the name, a bot's say,
  goes in the same way.
- Slack takes a token in a form's `token` field too, but only the header is looked at for
  the placeholder: tools are to send `Authorization: Bearer $SLACK_TOKEN`.
- `{ set = "builtin:slack", with = { token = "slack-work" } }` names another secret.
  [secrets.md](secrets.md#slack-as-a-person-signing-in) has the sign-in, and how to have a
  bot's token and a person's in one environment.

## Google as the person signed in

The `builtin:google-*` sets put the owner's Google sign-in (`google-user`, made by
`mondenkind user google login`) into requests: `builtin:google-apis` into Workspace's REST
APIs, for people's tools, and each of the others into one of Google's Workspace MCP servers,
for agents. The sign-in is the owner's secret named `google`; `token` names another.
[secrets.md](secrets.md#google-as-a-person-signing-in) has the sign-in, which sets to give
agents, and how they meet GCP's pinned credentials.

## What they may hold

Built-in sets hold what is the same everywhere: hosts, methods and paths, raw TCP, secrets by
name and where they are injected, `env` and `gitconfig`, and MCP servers that are the same for
every ProxyBox, Google's Workspace servers, declared in the same file (`[mcp_servers]`). They
hold no other MCP servers, no GCP roles and no audiences (`jwt`), whose definitions differ per
deployment, and they include no set but built-in ones. A test checks every built-in set
against these rules.

A built-in MCP server is taken into the definitions when a set names it: a built-in set, or a
set of the definitions' own that lends fewer of its tools. Its name (`google-gmail`, and so
on) is the built-in's: a definitions file may not declare a server under it.

## Updates

Built-in sets follow ProxyBox's version, and are read when the definitions are applied: by
`run --apply` at start (compose), or by the `kubernetes` sidecar (KubeVirt), so a new image
brings what changed upstream without an edit of the definitions. That can let a set through
to more than before. Every application of the definitions logs what each set gained or lost:

```
INFO permission set changed set=builtin:rust added=["http mirror.example.org GET,HEAD"] removed=[] builtin=true
```

A deployment that wants a set fixed copies it from `mondenkind-proxybox builtin` into its own
definitions under a name of its own.
