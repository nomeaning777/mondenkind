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
  it is usually handed over in and, later, how it is injected into requests. `opaque` has
  no convention; `github-token` defaults to `GITHUB_TOKEN`.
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

Scopes are carried and shown as written; what they mean is up to the kind. Kinds that derive
values are not implemented yet; `opaque` and `github-token` are plain values.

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

Injection never widens access: a request gets the header only when some grant allows it.
And it takes looking inside the connection: a host that some grant injects into is
intercepted, even when another grant allows it whole, so tools in the environment must
trust ProxyBox's CA for those hosts: `mondenkind ca install`, then
`eval "$(mondenkind ca env)"` ([sandbox.md](sandbox.md) shows how the compose sandbox does
it at start). A header the client set itself is replaced. When two grants put different
secrets into the same header of the same host, the environment owner's secret wins, then
the first by name, and ProxyBox warns.

`mondenkind secret list` shows where each secret is injected, as `-> api.github.com
Authorization`. A secret that is injected is still readable with `secret get`; a set that
should only inject can be paired with a user who keeps the value where only ProxyBox reads
it, which is the case anyway.

If the value cannot be read when a request comes in, the request fails with `502` and the
reason, rather than reaching the origin without credentials.

## Using them from an environment

```sh
mondenkind secret list                 # every secret the environment may read, with its source
mondenkind secret get github-token     # the value
eval "$(mondenkind secret env)"        # export lines for every secret that has an env name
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
- Injection speaks HTTP/1.1 to the origin and offers only that to the client; HTTP/2 is
  not negotiated on intercepted hosts.
- The environment API is plain HTTP on the isolated network; anything with the
  environment's address can read its secrets, as it can use its network grants.
