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
time), and logged at `info`. Values themselves never appear in logs; the type that carries
them prints as `Secret(redacted)`.

## Limits worth knowing

- A value handed out stays with the environment after the grant expires; expiry stops
  further reads, not use. Short-lived derived tokens are the answer to that, and the reason
  the design keeps value resolution inside ProxyBox.
- Injecting secrets into requests, so that the environment never sees them, needs ProxyBox
  to terminate TLS; that comes with TLS interception.
- The environment API is plain HTTP on the isolated network; anything with the
  environment's address can read its secrets, as it can use its network grants.
