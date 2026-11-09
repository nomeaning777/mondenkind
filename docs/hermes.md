# Hermes Agent in an environment

[Hermes Agent](https://github.com/NousResearch/hermes-agent) can run inside an environment
and talk to people over Slack, with none of its credentials in the environment. Slack is
reached over Socket Mode, so the environment only connects out; ProxyBox puts the Slack
tokens and the model's key into the requests, and the environment holds placeholders.
Discord and Matrix come later: Matrix is header-based like Slack; Discord carries its token
inside the websocket, which takes a relay of its own.

## 1. The Slack app and the tokens

Create the app from [`hermes-slack-app-manifest.yaml`](hermes-slack-app-manifest.yaml)
(**Create New App** → **From a manifest**): the scopes, events, Socket Mode and the Messages
tab that Hermes's own guide
([Slack](https://hermes-agent.nousresearch.com/docs/user-guide/messaging/slack)) walks
through, without slash commands. Then, on **Basic Information** → **App-Level Tokens**,
generate a token with `connections:write` (`xapp-…`), and on **Install App** install it and
copy the bot token (`xoxb-…`). Keep both tokens in files only ProxyBox reads, next to the
model endpoint's key.

## 2. The permission sets

Two sets, one for the installer and one for the running gateway
([examples/compose/definitions.toml](../examples/compose/definitions.toml) and the KubeVirt
example carry them):

```toml
[permission_sets.hermes-install]
description = "Hermes Agent's installer: its release channel, uv, Python, Node.js, npm and PyPI"
domains = [
  "hermes-agent.nousresearch.com",
  "hermes-assets.nousresearch.com",
  "github.com",
  "*.github.com",
  "*.githubusercontent.com",
  "releases.astral.sh",
  "pypi.org",
  "files.pythonhosted.org",
  "nodejs.org",
  "*.npmjs.org",
  "cdn.playwright.dev",
]

[permission_sets.hermes]
description = "Hermes Agent on Slack, with an OpenAI-compatible model"
domains = ["slack.com", "*.slack.com", "llm.example.com"]
secrets = ["slack-bot", "slack-app", "llm-key"]
inject = [
  { secret = "slack-bot", domain = "slack.com", header = "Authorization", format = "Bearer {value}" },
  { secret = "slack-app", domain = "slack.com", header = "Authorization", format = "Bearer {value}", paths = [
    "/api/apps.connections.open",
  ] },
  { secret = "llm-key", domain = "llm.example.com", header = "Authorization", format = "Bearer {value}" },
]

[users.alice.secrets.slack-bot]
file = "/etc/mondenkind/secrets/slack-bot"
env = "SLACK_BOT_TOKEN"

[users.alice.secrets.slack-app]
file = "/etc/mondenkind/secrets/slack-app"
env = "SLACK_APP_TOKEN"

[users.alice.secrets.llm-key]
file = "/etc/mondenkind/secrets/llm-key"
env = "OPENAI_API_KEY"
```

How the pieces fit:

- Both Slack tokens go to `slack.com` in `Authorization`, so they are told apart by path:
  the app token opens the socket (`apps.connections.open`), the bot token does everything
  else. An injection with `paths` wins the header there ([secrets.md](secrets.md)).
- `*.slack.com` passes whole, without interception: the Socket Mode websocket
  (`wss-primary.slack.com`) carries a ticket from `apps.connections.open`, not a token, and
  file uploads go to signed URLs on `files.slack.com`.
- `llm.example.com` stands for an OpenAI-compatible endpoint; its key goes in
  `Authorization: Bearer`. A host on the tailnet works too, when ProxyBox has a node
  (`[tailscale]`, [tailscale.md](tailscale.md)): a name under the tailnet's split DNS is
  resolved and connected from the node, and the ACL must let the node's tag reach the host.
- The `env` names are the variables Hermes reads from `~/.hermes/.env`. The environment
  gets `mondenkind-injected` in each, which ProxyBox replaces.

## 3. In the environment

On a VM, `mondenkind setup` has put the CA, the redirection and the environment variables in
place ([kubevirt.md](kubevirt.md)); the compose sandbox has them from its start-up. Then,
as the user Hermes will run as:

```sh
mondenkind request --set hermes-install --reason "install Hermes" --wait   # if not granted
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash -s -- --non-interactive
mondenkind secret env --dotenv > ~/.hermes/.env
```

The installer downloads its own Python, Node.js and tools; Node.js needs `libatomic1`
(Debian and Ubuntu), which the sandbox image carries. Point the model at the endpoint in
`~/.hermes/config.yaml`, where `base_url` makes Hermes call it directly with
`OPENAI_API_KEY`. The file the installer writes already has these keys under `model:`;
change them in place (a second `base_url` is a formatting error) and check with
`hermes config check`:

```yaml
model:
  default: "<model name>"
  provider: "custom"
  base_url: "https://llm.example.com/v1"
```

Try it, then run the gateway:

```sh
~/.hermes/bin/hermes chat -q "say hello"
~/.hermes/bin/hermes gateway run              # or `hermes gateway install` for a service
```

When something is refused, `mondenkind env-log` names the host and the set to ask for.
