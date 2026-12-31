# The audit trail

ProxyBox keeps a trail of what was decided, applied, handed out and used, in its store.

| Kind                    | What                                                                                              | Says                                                                                                                                                  |
| ----------------------- | ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `request.submitted`     | an environment asked for access                                                                   | the request, the environment                                                                                                                          |
| `request.approved`      | a request was approved                                                                            | who (`actor`), through what (`via`), until when (`detail`)                                                                                            |
| `request.denied`        | a request was denied                                                                              | who, through what, the reason                                                                                                                         |
| `request.revoked`       | an approval was taken back                                                                        | who, through what                                                                                                                                     |
| `request.expired`       | a request or an approval ran out                                                                  |                                                                                                                                                       |
| `request.released`      | an environment gave back an approval of its own                                                   | through what (`environment`)                                                                                                                          |
| `definitions.applied`   | the definitions were replaced                                                                     | who and through what, how many sets, principals and environments, what each kept set gained or lost, the request rules and their modes                |
| `secret.read`           | an environment read a secret's value over its API                                                 | the secret                                                                                                                                            |
| `secret.stored`         | a person stored a secret, or gave a temporary secret's value                                      | who, through what, the secret; for a temporary secret the request (`detail.request`), where it goes and until when                                    |
| `secret.deleted`        | a secret was removed, or a temporary secret's value deleted                                       | the secret, who if a person did; for a temporary secret the request and why (`detail.reason`: `expired`, `revoked`, `released` or `environment-gone`) |
| `secret.injected`       | ProxyBox put a secret into an environment's request                                               | the secret, the host (`detail.host`); counted                                                                                                         |
| `ssh.signed`            | ProxyBox signed a login with an SSH key it holds                                                  | the key (a secret, or `warpgate:<user>`), where to (`detail.to`: `login@host:port`); counted                                                          |
| `token.issued`          | ProxyBox issued a token                                                                           | `jwt:<audience>` or `gcp:<role>`, where it went (`detail.to`: `api` or the host); counted                                                             |
| `access.allowed`        | an environment's attempt went through                                                             | the host (with the port for raw TCP), MCP server, or egress a connection was allowed through (`egress:<name>`); what it was (`detail.what`); counted  |
| `access.refused`        | ProxyBox said no                                                                                  | as above, and why (`detail.reason`); counted                                                                                                          |
| `access.failed`         | allowed, but it did not work                                                                      | as above, and why; counted                                                                                                                            |
| `request_rule.observed` | a request rule that observes would have refused, or could not look into, what an environment sent | the rule, the host (`detail.host`), why (`detail.reason`); counted ([request-rules.md](request-rules.md#observing))                                   |

A counted event is one row per environment, subject, detail and hour, with `count` and the
first and last time in that hour (`at`, `last_at`): a secret sent to two hosts is two rows, a
thousand requests to one host one. `detail.what` is `dns`, `connect`, `http` or `mcp`;
`upgrade` for a connection to an upstream that switched to WebSocket or SPDY/3.1
(`docs/upstreams.md`); or `secret`, `gcp`, `jwt` for a refusal of those, and `ssh` for a login
at a Warpgate bastion that was not signed (`docs/warpgate.md`). The attempts are what
`mondenkind env-log` shows an environment, counted: the env-log keeps a day in memory with an
example of each, the trail keeps the counts for its retention. A signed login also says
whether the client proved which server it is with (`detail.server_proved`, `docs/ssh.md`).

No value of a secret or token is ever on the trail, nor the paths and methods of requests,
which may carry something private.

## Who and through what

`via` is one of `environment`, `slack`, `matrix`, `tailnet`, `admin-api`, `admin-operator`,
`startup` and `system` (expiry). Over Slack, Matrix and the tailnet, `actor` is the person
those services say acted. Over the admin API it depends on the token:

- **A person's own token** (`admin-api`): the actor is that person. A `by` naming someone else
  is refused, and `by` may be left out.
- **The operator's token** (`admin-operator`): the actor is the `by` of the call, which the
  token's holders may set to anyone. `apply` and the `kubernetes` sidecar use this token.

People get tokens of their own in `proxybox.toml`, each in a file the operator makes and gives
them (32 characters at least, such as `openssl rand -base64 32`):

```toml
[api.admin_users]
alice = "/etc/mondenkind/secrets/admin-alice"
```

```sh
curl -X POST -H "Authorization: Bearer $(cat admin-alice)" -H 'content-type: application/json' \
  http://127.0.0.1:9090/v1/requests/<id>/approve -d '{"expires_in":"2h"}'
```

They are in the configuration rather than the definitions, which the admin API replaces:
whoever applies definitions could otherwise give themselves a token.

## Reading it

```sh
mondenkind-proxybox audit --since 24h                  # one JSON object per line, oldest first
mondenkind-proxybox audit --since 7d --environment dev
```

It asks the running ProxyBox over the admin API with the operator's token
(`docs/kubevirt.md`), which answers `GET /v1/audit?since=24h&environment=dev` with a JSON array.
Each event has `at`, `kind`, `count`, and where they apply `environment`, `actor`, `via`,
`subject`, `detail` and `last_at`. JSON lines suit `jq`, and a model asked to look over the
trail.

## Keeping it

```toml
[audit]
retention = "180d" # the default
```

Once a day ProxyBox forgets the trail's events and the secrets read that were last seen before
that. Requests keep their own history, which their records need.

Counted events wait in memory for up to a minute before they are written; reading the trail
writes them first. A ProxyBox that stops abruptly loses that minute's counts.
