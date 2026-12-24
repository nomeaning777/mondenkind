# Approving requests from Slack

ProxyBox can send permission requests to their approver as a Slack direct message with
buttons, and apply the approver's decision right away. A group's requests can go to a
channel instead, where they are posted once for all of its members. Nothing needs to be
reachable from the Internet: ProxyBox connects out to Slack over Socket Mode.

This app only sends approvals. For environments to call Slack's API as a person, people sign
in through another app, whose user tokens ProxyBox keeps
([secrets.md](secrets.md#slack-as-a-person-signing-in)).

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

A group may name a channel for the requests of the environments it owns:

```toml
[groups.infra]
members = ["alice", "bob"]
slack_channel = "C0123ABCDE" # requests from infra's environments are posted here
```

- The value is the channel's ID and not its name: `C`, or `G` for a private channel made
  before March 2021, then capital letters and digits. It is the last part of the channel's
  link (`https://example.slack.com/archives/C0123ABCDE`), and the channel's details show
  it at the bottom. A name such as `#infra` or a member ID is refused when the definitions
  are applied.
- Invite the app to the channel, public or private, by typing `/invite @mondenkind`
  there. Until then Slack refuses the post, and the members get direct messages instead
  ([in a channel](#in-a-channel)).
- `slack_channel` says where the requests are read, and nothing about who decides them:
  that is still the group's members, each known by their own `slack`. Several groups may
  name the same channel.

Run `mondenkind-proxybox --config ... check` to validate the configuration; it also checks
that both token files are readable.

## 4. What approvers see

When an environment submits a request, each of its approvers receives a direct message
from the app: the owner, or every member of the owning group who has a `slack` id. A
group that names a `slack_channel` gets one post there instead
([in a channel](#in-a-channel)). The message carries the environment, what is asked for,
the reason, and buttons; the first decision settles the request and every copy is updated
to say so.

- **Approve for …** grants exactly what was requested. The button is omitted when the
  policy could not accept it, for example when the requested duration exceeds the
  permission set's `max_request_duration`. A set the environment's owner may choose for it
  (`selectable_permission_sets`) has no limit there. It reads **Approve as requested**
  when the time asked for is too long to name on a button.
- **Approve with expiry…** opens a dialog asking how long the grants should last, such as
  `1h 30m` or `2d`. Leave it empty for grants that never expire, where the policy allows.
- **Deny…** opens a dialog for an optional reason of at most 300 characters, which the
  requester can read.

A request that declares a temporary secret (`docs/secrets.md`) is approved by giving the
secret's value, and the value is never given in Slack. Its message has no button that
approves: it shows the command to run on the approver's own device,
`mondenkind user secret fill <id>`, and keeps **Deny…**. What it asks for says where the
value would be sent (`sent to` the host, in the header) or that the environment reads it,
for the approver to look at before giving the value. Once the value is given, the message
says the request is approved, as any other; given back by the environment, it says so.

Slack has no button that revokes an approval, for any request. The approver revokes it from
their own device with `mondenkind user request revoke <id>`, and
`mondenkind user request list --state approved` shows the ids (`docs/tailscale.md`, "Deciding
requests"). The user API and the admin API revoke it as well.

After a decision the message is rewritten with the outcome. Decisions made elsewhere, such
as over the admin API, or a request expiring undecided, update the message too. So does the
end of an approval before it expires: revoked, or given back by the environment once its work
is done (`mondenkind requests release`), which the message shows as "Given back by the
environment".

If a decision is refused, for example because the expiry is longer than allowed or the
request was already decided, the reason appears in the dialog or as a message only the
approver sees. Nothing changes in that case.

Whatever a request says is shown as text. Most of it is written by the environment that
asks, the reason and what it asks for, and none of it can mention a person or a channel,
or show a link under another label.

### How long a request may be

An approver decides on what the message shows, so a request is taken only when the message
shows all of it. Where `[slack]` is configured, a request that would not fit is refused
when it is made: `mondenkind request` ends with `invalid_request` and says what is too
long, nothing is recorded and nobody is asked. Without `[slack]` nothing is measured.

Lengths are counted in bytes of the text as the message shows it. A Japanese character
takes three bytes in a reason. In what is asked for, a character that is not printable
ASCII is written as `\u{…}` and takes six bytes or more, eight for a Japanese one.

- **What is asked for** has about 6000 bytes: two parts of 3000, and a line is never
  split between them. Some dozens of items fit, 58 when each takes a line of 100 bytes.
  One item may take 3000 bytes at most. A request with more is refused with `only the
  first 58 of 59 items fit`; the rest goes into a request of its own.
- **The reason** has 2991 bytes, about 990 Japanese characters. A longer one is refused
  with `the reason takes 3200 bytes as an approver is shown it, and at most 2991 fit`.
- **The reason of a denial** is held to 300 characters by the dialog. One given over the
  admin API or the tailnet has no limit: the message shows its first 1500 bytes and an
  ellipsis, and the requester reads all of it.

A request that was taken before these limits, or while `[slack]` was not configured, may
still be too long. Its message shows what fits, says what is left out and the request's
id, and offers **Deny…** only: what cannot be read whole cannot be approved in Slack.

### In a channel

When the group that owns the environment names a `slack_channel`, the request is posted
there once, and no member gets a direct message. A request from an environment a user owns
goes to that user as before, also when the environment draws on such a group
(`additional_groups`).

- **Who decides.** The buttons work for the group's members, each known by the `slack` id
  they click with. Anyone else in the channel who tries is told so, in a message only they
  see or in the dialog, and nothing changes: a user who is not a member is `not one of its
  approvers`, and an account that is no user's `slack` is `not a known user`.
- **Who reads.** Everyone in the channel reads the request: the environment, what it asks
  for and why, and afterwards who decided and the reason of a denial. Choose the channel
  with that in mind.
- **Who is notified.** Slack tells people about a post in a channel as each of them has
  set it for that channel. A member who wants to hear of every request sets the channel's
  notifications to all new posts.
- **When the post fails.** If the post to the channel fails, for instance because the app
  is not in the channel or the channel is archived, the members are sent direct messages
  as if the group named no channel, and the log says why.

## Troubleshooting

- `apps.connections.open failed: invalid_auth` at start-up: the app-level token is wrong,
  or lacks `connections:write`.
- `conversations.open failed: ...` when a request is submitted: the bot token is wrong,
  lacks `im:write`, or the Slack ID in `users.<name>.slack` is not a member of the
  workspace.
- `none of the approvers has a contact on the channel`: neither the environment's owner
  nor any member of its owning group has a `slack` id in the definitions, and the group
  names no `slack_channel`. The request still exists and can be decided over the admin API.
- `could not post the request where the group's requests go; posting to its members
  instead`: the post to the group's `slack_channel` failed, for the reason the line gives.
  `not_in_channel`: invite the app to the channel. `channel_not_found`: the ID is wrong, or
  the channel is private and the app is not in it. `is_archived`: the channel is archived.
- `chat.postMessage failed: invalid_blocks (...)` or `chat.update failed: ...`: Slack did
  not take a message. What Slack said about it follows in the parentheses, such as which
  block is too long. ProxyBox keeps its messages within Slack's limits as documented, so
  this is worth reporting with the line.
- Someone clicks a button in a channel and is told they are `not a known user`: their
  Slack member ID is no user's `slack` in the definitions.
- Buttons do nothing: check that Socket Mode and Interactivity are enabled for the app
  (both are in the manifest), and that the log shows `Socket Mode connected`.
