# mondenkind - Network Gateway for Agents

mondenkind provides network isolation, mainly for LLM agents.

mondenkind provides:

- DNS
- HTTP(S) proxy
  - Transparent mode and proxy mode
  - Auth secret injection
- Identity server to identify agents and their callers
- Audit trail of decisions, definitions, secrets used and tokens issued ([docs/audit.md](docs/audit.md))
  - Signed tokens (JWT) that tell internal services which environment calls ([docs/jwt.md](docs/jwt.md))
- Secret provider for LLM agents
  - Gives secrets directly to agents when injection is not possible.
    We recommend auth secret injection whenever possible.
- Centralized MCP authorization proxy
- Request rules: the requests to AI services' APIs looked into, refusing those that would have
  the service fetch pages or call servers on its own side ([docs/request-rules.md](docs/request-rules.md))
- SSH logins signed with keys the agents never hold ([docs/ssh.md](docs/ssh.md))
- A user at a Warpgate bastion for each environment, with the roles its permission sets
  give and a key of ProxyBox's own ([docs/warpgate.md](docs/warpgate.md))
- Inbound access to isolated environments (SSH or other methods)
- Connections from one environment to another, such as agents calling agents, where the
  one opens a port and the other's permission sets reach it ([docs/environments.md](docs/environments.md))
- Egresses: an environment's connections to the internet, all or the ones that choose it, go
  out through a Tailscale exit node, or fail ([docs/egress.md](docs/egress.md))
- Upstreams: hosts on private networks the operator declares by name, such as the API server
  of the cluster ProxyBox runs in, reached at a fixed address and verified with their own
  certificates ([docs/upstreams.md](docs/upstreams.md))
- Local environments: a container on a person's own machine with ProxyBox beside it, for
  working with an agent there, with Docker alone: `mondenkind local`
  ([docs/local.md](docs/local.md))
- Cloud SQL through its connectors, with IAM database authentication: the instances a
  permission set names, for now at the addresses ProxyBox learns from the Admin API, a way
  that may change without the definitions changing ([docs/cloudsql.md](docs/cloudsql.md))

# Architecture

The words below, and the rest of the vocabulary, are defined in [docs/glossary.md](docs/glossary.md).
Whether a new integration belongs in ProxyBox, or in a service of its own that ProxyBox only
authenticates to, is decided by [docs/scope.md](docs/scope.md).

- "ProxyBox" is the main component of mondenkind. It runs as a VM or a container.
- An "Isolated Environment" is where agents run. Humans may also use it.
  It MUST NOT have direct internet access. It can reach only ProxyBox.

## PermissionSet

- PermissionSet defines accessable resources to environment.
- A set can include other sets (`includes = ["builtin:rust", "builtin:go"]`) and add entries of its own.
- ProxyBox brings sets for toolchains, registries, GitHub and Google Workspace, named `builtin:<name>` ([docs/builtin-sets.md](docs/builtin-sets.md)).

Examples

- NodeJs development premissionset: allow access to npm / inject npm secret
- GitHub readonly permissionset: Only allow GET/HEAD access to github.com / inject github token
- Github permissionset:
  - mondenkind support generate short-time token for Agent.

## Environment

- Environment belongs to a user or a group.
- It uses its owner's sets and secrets, and those of the groups it or its owner draws on
  (`additional_groups`). A credential shared by people and an agent is kept once, in such a
  group ([docs/secrets.md](docs/secrets.md#one-secret-for-several-principals)).

## DNS

- Provides DNS to isolated environments.
- Resolves only pre-defined domains. Users/Agents can request access to
  additional domains through the API.
- Checks DNS responses and rejects private IP ranges.
- Works together with the transparent HTTP(S) proxy.
  - The proxy-mode HTTP(S) proxy also uses this component to resolve names.

## User Permission Request

If environements requests any permission, requests are sent by messaging client.
Support messagenger is Slack ([docs/slack.md](docs/slack.md)) / Matrix, in end-to-end
encrypted rooms ([docs/matrix.md](docs/matrix.md)); one of them at a time.

## Environment Client

Cli to support use mondenkind.
This supports followings:

- Setup environment (Install CA / set environment variables)
- Install related skills.
- Request permission.
- Retrive secret.

# Use-Cases

## Development Agent

For example, set up a development agent environment like the following:

- Allow access to the Codex API and the Claude API
- For GitHub, allow access only to specific repositories via a GitHub App token. POST requests to other repositories are not allowed (including creating PRs against external repositories)
- Allow Rust toolchain downloads and access to crates.io
- Allow access to the context7 MCP (credentials are held by the proxy)
- The agent can request additional internet access as needed

# Releases

Each release publishes the ProxyBox image at `ghcr.io/nomeaning777/mondenkind` and attaches
the CLI, for Linux and for macOS (`mondenkind-<system>-<architecture>`), to its GitHub Release.
How releases are made: [docs/release.md](docs/release.md).
