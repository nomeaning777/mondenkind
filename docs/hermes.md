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
description = "Hermes Agent's installer: its release channel, uv, Python, Node.js, npm, PyPI and a browser, fetched"
max_request_duration = "2h"
http = [
  { domain = "hermes-agent.nousresearch.com", methods = [
    "GET",
    "HEAD",
  ], paths = ["/install.sh"] },
  { domain = "hermes-assets.nousresearch.com", methods = ["GET", "HEAD"] },
  # git over smart HTTP: the refs by GET, the pack by POST; releases looked up and downloaded
  { domain = "github.com", methods = ["GET", "HEAD"], paths = [
    "/NousResearch/hermes-agent.git/info/refs",
    "/NousResearch/hermes-agent/releases/**",
    "/*/*/releases/download/**",
  ] },
  { domain = "github.com", methods = ["POST"], paths = [
    "/NousResearch/hermes-agent.git/git-upload-pack",
  ] },
  { domain = "api.github.com", methods = ["GET", "HEAD"], paths = [
    "/repos/NousResearch/hermes-agent/releases/**",
    "/repos/NousResearch/hermes-agent/commits/**", # `hermes update` compares versions
  ] },
  { domain = "*.githubusercontent.com", methods = [
    "GET",
    "HEAD",
  ] }, # release assets, raw files
  { domain = "releases.astral.sh", methods = [
    "GET",
    "HEAD",
  ] }, # uv's own download site, a fallback
  { domain = "pypi.org", methods = ["GET", "HEAD"], paths = ["/simple/**"] },
  { domain = "files.pythonhosted.org", methods = ["GET", "HEAD"], paths = [
    "/packages/**",
  ] },
  { domain = "registry.npmjs.org", methods = ["GET", "HEAD"] },
  { domain = "nodejs.org", methods = ["GET", "HEAD"], paths = ["/dist/**"] },
  { domain = "cdn.playwright.dev", methods = ["GET", "HEAD"] },
  { domain = "storage.googleapis.com", methods = ["GET", "HEAD"], paths = [
    "/chrome-for-testing-public/**",
  ] },
]

[permission_sets.hermes]
description = "Hermes Agent on Slack, with an OpenAI-compatible model"
http = [
  # Slack's Web API: the methods Hermes calls, and nothing else on the host
  { domain = "slack.com", methods = ["GET", "POST"], paths = [
    "/api/apps.connections.open",
    "/api/auth.test",
    "/api/chat.postMessage",
    "/api/chat.update",
    "/api/chat.delete",
    "/api/chat.postEphemeral",
    "/api/chat.startStream",
    "/api/chat.appendStream",
    "/api/chat.stopStream",
    "/api/conversations.info",
    "/api/conversations.open",
    "/api/conversations.replies",
    "/api/conversations.history",
    "/api/users.info",
    "/api/users.conversations",
    "/api/reactions.add",
    "/api/reactions.remove",
    "/api/files.info",
    "/api/files.getUploadURLExternal",
    "/api/files.completeUploadExternal",
    "/api/agents.sessions.setStatus",
    "/api/agents.sessions.rename",
    "/api/assistant.threads.setStatus",
    "/api/assistant.threads.setTitle",
    "/api/assistant.threads.setSuggestedPrompts",
  ] },
  # attachments people send are fetched from here with the bot token; uploads go to signed URLs
  { domain = "files.slack.com", methods = ["GET"], paths = ["/files-pri/**"] },
  { domain = "files.slack.com", methods = ["POST"], paths = ["/upload/v1/**"] },
  # Hermes's catalogue of models (names, context sizes, prices), read at start; the first
  # host redirects to the second
  { domain = "hermes-agent.nousresearch.com", methods = ["GET"], paths = [
    "/docs/api/model-catalog.json",
  ] },
  { domain = "nousresearch.github.io", methods = ["GET"], paths = [
    "/hermes-agent/docs/api/model-catalog.json",
  ] },
  # the model: its list, and completions
  { domain = "llm.example.com", methods = ["GET"], paths = ["/v1/models"] },
  { domain = "llm.example.com", methods = ["POST"], paths = [
    "/v1/chat/completions",
  ] },
]
domains = ["wss-primary.slack.com"] # Socket Mode's websocket
secrets = ["slack-bot", "slack-app", "llm-key"]
inject = [
  { secret = "slack-bot", domain = "slack.com", header = "Authorization", format = "Bearer {value}" },
  { secret = "slack-bot", domain = "files.slack.com", header = "Authorization", format = "Bearer {value}" },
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

- The sets are `http` rules rather than whole-host `domains`, so that what leaves the
  environment is what Hermes needs and no more: the installer's hosts allow fetches only
  (`GET`, plus git's one `POST` for the pack), Slack allows the API methods Hermes calls,
  the model allows its list and completions. `hermes-install` is meant to be requested for
  the install (and `hermes update`), not held; `hermes` is what runs.
- Both Slack tokens go to `slack.com` in `Authorization`, so they are told apart by path:
  the app token opens the socket (`apps.connections.open`), the bot token does everything
  else. An injection with `paths` wins the header there ([secrets.md](secrets.md)). The bot
  token also goes to `files.slack.com`, where attachments people send are fetched from.
- Only the Socket Mode websocket (`wss-primary.slack.com`) passes whole: it carries a ticket
  from `apps.connections.open`, not a token.
- `llm.example.com` stands for an OpenAI-compatible endpoint; its key goes in
  `Authorization: Bearer`. A host on the tailnet works too, when Hermes's environment has a
  node of its own (`[tailscale]`, and `tailnet = { hostname = "hermes" }` in its definition,
  [tailscale.md](tailscale.md#names-on-the-tailnet)): a name under the tailnet's split DNS
  is resolved and connected from that node, and the ACL must let the environments' tag reach
  the host. Without a node of its own, the environment reaches nothing on the tailnet.
- The set's `env` is what Hermes reads from `~/.hermes/.env`: placeholders for the three
  tokens, which ProxyBox replaces in the requests, and the model's URL.

## 3. In the environment

On a VM, `mondenkind setup` has put the CA, the redirection and the environment variables in
place ([kubevirt.md](kubevirt.md)); the compose sandbox has them from its start-up. Then,
as the user Hermes will run as:

```sh
mondenkind request --set hermes-install --reason "install Hermes" --wait   # if not granted
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash -s -- --non-interactive
mondenkind env --dotenv --into ~/.hermes/.env
```

`--into` keeps the variables in a block of the file between two marker lines, and replaces
that block alone: what Hermes and you write elsewhere in `.env` stays, so the command is safe
to run again when the sets change. It says so when the file sets one of the variables
outside the block too; readers keep the last line.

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
  api_key: "mondenkind-injected" # the placeholder; a custom endpoint ignores OPENAI_API_KEY
```

The placeholder matters: ProxyBox puts the key only into requests that carry it, and for a
custom endpoint Hermes sends a key of its own making (`no-key-required`) unless `api_key`
says otherwise.

Try it, then run the gateway:

```sh
~/.hermes/bin/hermes chat -q "say hello"
~/.hermes/bin/hermes gateway run              # or `hermes gateway install` for a service
```

When something is refused, `mondenkind env-log` names the host and the set to ask for.
Two refusals are by design: Hermes's optional browser driver wants X11 libraries the sandbox
image does not have, and at run time Hermes checks GitHub for a newer version, which only
`hermes-install` allows; ask for it when updating.
