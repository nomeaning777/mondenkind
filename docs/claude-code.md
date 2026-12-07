# Claude Code in an environment

Claude Code runs inside an environment with its credential held by ProxyBox: the
environment has a placeholder, ProxyBox puts the real value into Claude Code's requests to
`api.anthropic.com`, and nothing else in the environment ever sees it.

## Two ways in

- **An Anthropic API key**: the `claude-code-api` set. Claude Code sends the key as
  `x-api-key`; the set injects the `anthropic-key` secret there and gives the environment
  `ANTHROPIC_API_KEY=mondenkind-injected`.
- **A Claude subscription**: the `claude-code` set. `claude setup-token`, run once on your
  own device, prints a long-lived token meant for places where Claude Code cannot sign in
  interactively; Claude Code reads it from `CLAUDE_CODE_OAUTH_TOKEN` and sends it as
  `Authorization: Bearer`. Save it to a file for ProxyBox as the `claude-token` secret; the
  set injects it and gives the environment the placeholder.

```toml
[permission_sets.claude-code]
http = [
  { domain = "api.anthropic.com", methods = ["GET", "HEAD", "POST"], paths = [
    "/v1/**",
    "/api/**",
  ] },
]
secrets = ["claude-token"]
inject = [
  { secret = "claude-token", domain = "api.anthropic.com", header = "Authorization", format = "Bearer {value}" },
]
env = { CLAUDE_CODE_OAUTH_TOKEN = "mondenkind-injected" }

[users.alice.secrets.claude-token]
file = "/etc/mondenkind/secrets/claude-token"
```

Both sets are in [examples/compose/definitions.toml](../examples/compose/definitions.toml) and
the KubeVirt example. The sign-in's own hosts are not needed: with the token there is no
sign-in. Two refusals are by design and harmless: Claude Code's telemetry host (Datadog) and
its look-up of the MCP registry (`/mcp-registry/...` on the API host), which the sets leave
out.

## What the subscription's token is for

A subscription's authentication is for Claude Code itself, not for other programs that call
the API. Two things keep it so:

- The injection applies on the placeholder only (`when`, the default, [secrets.md](secrets.md)):
  a request is given the token only when its `Authorization` header carries
  `mondenkind-injected`, which is what Claude Code sends from the variable. A request with
  no credential goes on without one, and a request bringing a credential of its own, in
  `Authorization` or `x-api-key`, is refused: the host is used with the token ProxyBox adds
  and nothing else, so neither can another account be used through the grant, nor the
  subscription be acquired by accident.
- Hold the `claude-code` set in an environment that runs Claude Code and nothing else. The
  placeholder is no secret, so this is a matter of intent, not protection: a program told
  to send `Bearer mondenkind-injected` would get the token too.

The secret belongs to one user and is not meant to be lent through a group: that would be
sharing an account.

## Installing and running

Claude Code comes from npm (`npm install -g @anthropic-ai/claude-code`, which the `node` set
allows) or from its native installer, whose hosts the `claude-code-install` set allows:

```sh
mondenkind request --set claude-code-install --reason "install Claude Code" --wait
curl -fsSL https://claude.ai/install.sh | bash
```

Then, with one of the two sets held:

```sh
eval "$(mondenkind env)"        # CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY, as placeholders
claude -p "say hello"
```

On a VM `mondenkind setup` has every bash and zsh load the variables (`mondenkind watch`
keeps them), so they are there already; so does every systemd service of the user's, when it
starts (`EnvironmentFile=-/run/mondenkind/%U/env`, in a drop-in setup writes for all of them),
and anything else takes them with `mondenkind env --dotenv`. Without the variable Claude Code stops at "Not logged in" before calling the API,
and `/login` cannot complete, since the sign-in hosts are not allowed: no token ever comes
to exist inside the environment, which is the point. With any other value in the variable,
ProxyBox refuses the requests as bringing a credential of their own.
When a request is refused, `mondenkind env-log` names the host and the set.
