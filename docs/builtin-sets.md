# Built-in permission sets

ProxyBox brings permission sets of its own for what every deployment needs alike:
toolchains, package registries, distributions' mirrors and GitHub. They live in
[`sets/builtin.toml`](../sets/builtin.toml), compiled into ProxyBox, and definitions name them
with the prefix `builtin:`. `mondenkind-proxybox builtin` prints them as this ProxyBox has
them.

| Set                         | What it lets through                                                   |
| --------------------------- | ---------------------------------------------------------------------- |
| `builtin:rust`              | rustup and the toolchains, crates.io's index and crates (fetches only) |
| `builtin:node`              | Node.js downloads, npm, yarn, pnpm (fetches only)                      |
| `builtin:python`            | PyPI, uv and the Python builds it installs (fetches only)              |
| `builtin:go`                | Go downloads, the module proxy, the checksum database                  |
| `builtin:ruby`              | Ruby sources, RubyGems (fetches only)                                  |
| `builtin:bazel`             | the Bazel Central Registry, its mirror, Bazel's releases               |
| `builtin:mise`              | mise and the versions of the tools it installs                         |
| `builtin:dprint`            | dprint's plugins                                                       |
| `builtin:debian`            | Debian's package mirrors                                               |
| `builtin:ubuntu`            | Ubuntu's package mirrors                                               |
| `builtin:github-read`       | GitHub without a token: clones, archives, raw files, the public API    |
| `builtin:github-ssh`        | SSH to GitHub                                                          |
| `builtin:github`            | GitHub with the owner's token, put into the requests by ProxyBox       |
| `builtin:github-enterprise` | a GitHub Enterprise Server with the owner's token (needs `host`)       |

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

Only the sets named are taken in, and they appear under these names in `mondenkind status`,
in requests and in Slack. No set of the definitions' own may start with `builtin:`. The same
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

## What they may hold

Built-in sets hold what is the same everywhere: hosts, methods and paths, raw TCP, secrets by
name and where they are injected, `env` and `gitconfig`. They hold no MCP servers, GCP roles or
audiences (`jwt`), whose definitions differ per deployment, and they include no set but
built-in ones. A test checks every built-in set against these rules.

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
