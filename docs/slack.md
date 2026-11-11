# Approving requests from Slack

ProxyBox can send permission requests to their approver as a Slack direct message with
buttons, and apply the approver's decision right away. Nothing needs to be reachable
from the Internet: ProxyBox connects out to Slack over Socket Mode.

## 1. Create the Slack app

1. Open https://api.slack.com/apps and choose **Create New App** → **From a manifest**.
2. Pick the workspace and paste [`slack-app-manifest.yaml`](slack-app-manifest.yaml).
3. On **Basic Information** → **App-Level Tokens**, click **Generate Token and Scopes**,
   add the scope `connections:write`, and generate. Copy the token: it starts with `xapp-`
   and is shown only once.
4. On **Install App**, install it to the workspace and copy the **Bot User OAuth Token**,
   which starts with `xoxb-`.

## 2. Store the tokens

Write each token to its own file, readable only by the user ProxyBox runs as:

```sh
umask 077
printf '%s\n' 'xoxb-...' > /etc/mondenkind/slack-bot-token
printf '%s\n' 'xapp-...' > /etc/mondenkind/slack-app-token
```

## 3. Configure ProxyBox

In the configuration file:

```toml
[slack]
bot_token_file = "/etc/mondenkind/slack-bot-token"
app_token_file = "/etc/mondenkind/slack-app-token"
```

In the definitions file, which is applied to a running ProxyBox with
`mondenkind-proxybox apply <file>` (or at start-up with `run --apply <file>`):

```toml
[users.alice]
requestable_permission_sets = ["prod"]
slack = "U0123ABCDE" # alice's Slack member ID
```

A user's Slack member ID is on their profile: open the profile, click **⋯** (More), then
**Copy member ID**. The ID serves two purposes: requests from the environments alice owns
are sent to this account, and clicks from this account count as alice's decisions. Two
users cannot share an ID.

Run `mondenkind-proxybox --config ... check` to validate the configuration; it also checks
that both token files are readable.

## 4. What approvers see

When an environment submits a request, each of its approvers receives a direct message
from the app: the owner, or every member of the owning group who has a `slack` id. The
message carries the environment, what is asked for, the reason, and buttons; the first
decision settles the request and every copy is updated to say so.

- **Approve for …** grants exactly what was requested. The button is omitted when the
  policy could not accept it, for example when the requested duration exceeds the
  permission set's `max_request_duration`. A set the environment's owner may choose for it
  (`selectable_permission_sets`) has no limit there.
- **Approve with expiry…** opens a dialog asking how long the grants should last, such as
  `1h 30m` or `2d`. Leave it empty for grants that never expire, where the policy allows.
- **Deny…** opens a dialog for an optional reason, which the requester can read.

After a decision the message is rewritten with the outcome. Decisions made elsewhere, such
as over the admin API, or a request expiring undecided, update the message too.

If a decision is refused, for example because the expiry is longer than allowed or the
request was already decided, the reason appears in the dialog or as a message only the
approver sees. Nothing changes in that case.

## Troubleshooting

- `apps.connections.open failed: invalid_auth` at start-up: the app-level token is wrong,
  or lacks `connections:write`.
- `conversations.open failed: ...` when a request is submitted: the bot token is wrong,
  lacks `im:write`, or the Slack ID in `users.<name>.slack` is not a member of the
  workspace.
- `none of the approvers has a contact on the channel`: neither the environment's owner
  nor any member of its owning group has a `slack` id in the definitions. The request still
  exists and can be decided over the admin API.
- Buttons do nothing: check that Socket Mode and Interactivity are enabled for the app
  (both are in the manifest), and that the log shows `Socket Mode connected`.
