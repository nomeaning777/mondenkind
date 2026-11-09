# Secrets

A secret is a credential a user or group owns and lends to its environments: a GitHub token,
a cloud key. ProxyBox never stores a secret's value. The definitions say where the value is
read from, and ProxyBox reads it only when an environment that holds a grant asks for it.

## Defining secrets

Secrets belong to a principal and are declared in the definitions file:

```toml
[users.alice.secrets.github-token]
kind = "github-token" # opaque (the default) or github-token
file = "/etc/mondenkind/secrets/alice/github-token"
env = "GITHUB_TOKEN" # optional; the kind's convention when omitted
description = "personal access token, repo scope"

[groups.infra.secrets.aws-key]
file = "/etc/mondenkind/secrets/infra/aws-key"
env = "AWS_SECRET_ACCESS_KEY"
```

- `kind` says what the secret is, which decides how it is used: the environment variable
  it is usually handed over in and what a scope means for it. `opaque` has no convention;
  `github-token` and `github-app` default to `GITHUB_TOKEN`.
- `file` is read when the secret is used; surrounding whitespace is ignored. Put the file
  where only ProxyBox can read it (a Docker secret, a mount from a secret manager, a file
  owned by ProxyBox's user). Rotating a secret is replacing the file.
- `env` names the variable `mondenkind secret env` exports the value in.

Secrets have the same name rules as other identifiers: lowercase letters, digits and `-`.

## Lending them through permission sets

A permission set names the secrets it carries. The set is a template: it says the _name_,
and the principal the set is bound to supplies its own secret of that name.

```toml
[permission_sets.github]
domains = ["github.com", "api.github.com"]
secrets = ["github-token"]

[users.alice]
requestable_permission_sets = [
  "github",
] # alice's environments get alice's token

[groups.infra]
permission_sets = ["github"] # infra's environments get infra's token
```

Every principal that uses a set must declare the secrets the set names; applying
definitions where that is not the case fails with `UndeclaredSecret`.

A secret can be limited to a scope the kind understands, for secrets whose value is derived
on demand (a GitHub App minting a token for some repositories, for example):

```toml
secrets = [{ name = "github-app", scope = { repositories = "nomeaning777/*" } }]
```

Scopes are carried and shown as written; what they mean is up to the kind. `opaque` and
`github-token` are plain values and take no scope; `github-app` derives tokens and does.

## GitHub Apps

A `github-app` secret is a GitHub App's private key plus where the App is installed. From
it ProxyBox mints installation tokens on demand: short-lived (an hour, GitHub's term),
narrowed to repositories and permissions, cached until shortly before they expire, and
never written anywhere.

```toml
[users.alice.secrets.github-app]
kind = "github-app"
file = "/etc/mondenkind/secrets/alice/github-app.pem" # the App's private key
app_id = 123456
installations = [
  { id = 987654321, repositories = [
    "nomeaning777/*",
  ], permissions = { contents = "write", pull_requests = "write" } },
  { id = 123123123, repositories = [
    "acme/tot",
  ], permissions = { contents = "read" } },
]
default = "nomeaning777" # optional: the account for requests that name none
# host = "ghe.example.com" # a GitHub Enterprise Server's App; github.com otherwise
```

- An installation is the App in one account (a user or an organization); its
  `repositories` are `owner/name` or `owner/*`, all in that account, and its `permissions`
  are the widest the App may be used with there. Tokens are deny-by-default: they carry
  these permissions, or less.
- A scope narrows: `repositories` (comma separated, same forms) picks repositories, and
  so the installation; `permissions.<name>` lowers a level (`read` < `write` < `admin`).
  A scope that reaches outside the definition is refused when the definitions are applied
  or the request is made.

```toml
[permission_sets.github]
http = [
  { domain = "api.github.com", methods = ["GET", "POST"], paths = [
    "/repos/nomeaning777/*/**",
  ] },
]
secrets = [{ name = "github-app", scope = { "permissions.contents" = "read" } }]
inject = [
  { secret = "github-app", domain = "api.github.com", header = "Authorization", format = "Bearer {value}" },
]
```

Which installation a token is for:

- When injected, the account the request names decides: `/repos/{owner}/…`,
  `/orgs/{org}/…` and `/users/{user}/…` on `api.github.com` and `uploads.github.com`,
  `/{owner}/{repo}…` on `github.com`, `raw.githubusercontent.com` and
  `codeload.github.com`. A request that names no account (GraphQL, `/rate_limit`), or one
  that names an account the App is not installed in, falls back to the account a
  placeholder names (below), else to `default`, else gets no token at all. The fallback
  opens nothing: any installation's token reads the public resources of any account, and
  GitHub refuses it the rest. So public repositories stay readable, with an authenticated
  rate limit, while writes reach only where the App is installed.
- When handed out with `secret get`, the grant's scope must name repositories of one
  account, or the App must have a `default`; otherwise the request is refused with a
  message asking for `--scope repositories=…`.

### GitHub Enterprise Server

An App of a GitHub Enterprise Server names the server with `host`. Tokens are then minted
at `https://<host>/api/v3`, and requests are located by the server's own layout: the API
under `/api/v3/…` and `/api/uploads/…`, raw content under `/raw/…`, archives under
`/_codeload/…`, all on the one host; or, with subdomain isolation, on `api.<host>`,
`uploads.<host>`, `raw.<host>` and `codeload.<host>`. Both are known. Where the tokens go is
decided by the `inject` rules alone, as for any secret: point them at the server's hosts.

Since API and git share the one host, one `inject` rule serves both when the format is the
one git takes, which the API accepts as well:

```toml
[permission_sets.ghe]
domains = ["ghe.example.com"]
secrets = ["ghe-app"]
inject = [
  { secret = "ghe-app", domain = "ghe.example.com", header = "Authorization", format = "Basic {basic:x-access-token}" },
]
```

For `gh`, the kind's default variable is `GH_ENTERPRISE_TOKEN` rather than `GITHUB_TOKEN`
(what `gh` reads for hosts other than github.com), so `mondenkind secret env` exports the
placeholder as `GH_ENTERPRISE_TOKEN='mondenkind-injected'`; `gh` also needs `GH_HOST=<host>`,
or a repository whose remote is on the server.

The environment never needs the key, and with injection it never sees a token. Tools that
insist on having one, `gh` among them, get a placeholder: `mondenkind secret env` exports
`GITHUB_TOKEN='mondenkind-injected'` for an injected secret, and ProxyBox replaces it in the
request, whether the client sent it as `Bearer` or as `token`, the way `gh` does. To steer
requests that name no account, append the account: `GH_TOKEN=mondenkind-injected:acme`.
When no token applies, the placeholder is removed and the request goes on without
credentials, rather than carrying `mondenkind-injected` to GitHub as a bad one.

## Injecting them into requests

A set can have ProxyBox put a secret into the requests itself, so that the environment never
sees the value. The set names the secret, the hosts, the header and the format:

```toml
[permission_sets.github]
http = [
  { domain = "api.github.com", methods = ["GET", "POST"], paths = [
    "/repos/nomeaning777/*/**",
    "/user",
  ] },
  { domain = "github.com", paths = ["/nomeaning777/*.git/**"] },
]
secrets = ["github-token"]
inject = [
  { secret = "github-token", domain = "api.github.com", header = "Authorization", format = "Bearer {value}" },
  { secret = "github-token", domain = "github.com", header = "Authorization", format = "Basic {basic:x-access-token}" },
]

[permission_sets.context7]
domains = ["mcp.context7.com"]
secrets = ["context7-key"]
inject = [
  { secret = "context7-key", domain = "mcp.context7.com", header = "CONTEXT7_API_KEY" },
]
```

- `secret` is one of the set's `secrets`; the bound principal's secret of that name is used.
- `domain` takes the same forms as elsewhere (`*.`, `regex:`).
- `format` is text around exactly one placeholder: `{value}` (the default) for the value as
  it is, or `{basic:<user>}` for the Base64 of `<user>:<value>` that HTTP Basic
  authentication takes. The GitHub lines above cover the REST API and git over HTTPS.
- `paths` limits an injection to requests for those paths (`*` one segment, `**` any
  number), and on those paths it wins over an injection of the same header without paths.
  That is how two tokens share a host and a header: Slack's app token goes to
  `apps.connections.open`, its bot token everywhere else.

  ```toml
  inject = [
    { secret = "slack-bot", domain = "slack.com", header = "Authorization", format = "Bearer {value}" },
    { secret = "slack-app", domain = "slack.com", header = "Authorization", format = "Bearer {value}", paths = [
      "/api/apps.connections.open",
    ] },
  ]
  ```

Injection never widens access: a request gets the header only when some grant allows it.
And it takes looking inside the connection: a host that some grant injects into is
intercepted, even when another grant allows it whole, so tools in the environment must
trust ProxyBox's CA for those hosts: `mondenkind ca install`, then
`eval "$(mondenkind ca env)"` ([sandbox.md](sandbox.md) shows how the compose sandbox does
it at start). A header the client set itself is replaced. When two grants put different
secrets into the same header of the same host, the environment owner's secret wins, then
the first by name, and ProxyBox warns.

Injection also serves relayed MCP servers: the requests ProxyBox makes to a server's host
get the same headers ([mcp.md](mcp.md)).

`mondenkind secret list` shows where each secret is injected, as `-> api.github.com
Authorization`. For an injected secret, `secret env` exports the placeholder
`mondenkind-injected` rather than the value, so that tools which insist on a token have one
while the value stays in ProxyBox; `secret get` still returns the value itself.

If the value cannot be read when a request comes in, the request fails with `502` and the
reason, rather than reaching the origin without credentials.

## Using them from an environment

```sh
mondenkind secret list                 # every secret the environment may read, with its source
mondenkind secret get github-token     # the value
eval "$(mondenkind secret env)"        # export lines for every secret that has an env name
mondenkind secret env --dotenv > ~/.hermes/.env   # NAME='value' lines for a .env file
```

The API behind this is `GET /v1/secrets` and `GET /v1/secrets/{name}`.

A secret is identified by its owner and name, as `user:alice/github-token`. A bare name is
resolved for the environment: the owner's secret of that name if the owner has one,
otherwise the only principal's that does. When two groups of the environment both provide
the name, the bare name is refused as ambiguous (`409 ambiguous_secret`) and the answer
lists the full names to choose from.

An environment can also ask for a secret directly, without a set:

```sh
mondenkind request --secret github-token --reason "push the release" --for 2h --wait
mondenkind request --secret github-app --scope repositories=nomeaning777/tot --reason "..."
```

A bare name is resolved the same way at request time; the approver sees the full name.

## What ProxyBox records

Every value handed out is recorded in the store (`secret_events`: environment, secret,
time), and logged at `info`. Injections are not recorded in the store, since the value
does not leave ProxyBox; each allowed request of an intercepted host is logged at `info`
with the secrets injected (`injected="user:alice/github-token"`). Values themselves never
appear in logs; the type that carries them prints as `Secret(redacted)`.

## Limits worth knowing

- A value handed out stays with the environment after the grant expires; expiry stops
  further reads, not use. Short-lived derived tokens are the answer to that, and the reason
  the design keeps value resolution inside ProxyBox.
- Intercepted connections speak HTTP/2 or HTTP/1.1, as the client prefers, and the origin is
  spoken to over HTTP/2 where it agrees in ALPN, so gRPC and its trailers pass; plain HTTP on
  port 80 stays HTTP/1.1.
- The environment API is plain HTTP on the isolated network; anything with the
  environment's address can read its secrets, as it can use its network grants.
