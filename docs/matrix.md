# Approving requests from Matrix

ProxyBox can send permission requests to their approvers over Matrix, in end-to-end
encrypted rooms: a direct chat with each approver, or a room a group names, where a request
is posted once for all of its members. Approvers decide by reacting to the request or by
replying to it, and the decision applies right away. Nothing needs to be reachable from the
Internet: ProxyBox's bot connects out to the homeserver.

Matrix takes the place of Slack: a configuration with both `[slack]` and `[matrix]` is
refused. Matrix has no buttons and no dialogs, so the bot uses reactions and replies instead.

## 1. Create the bot's account

Register an account for the bot on the homeserver, such as `@mondenkind:example.org`, with a
password, and use it for the bot alone. The bot signs its own device with the account's
cross-signing keys, so that clients do not warn that its messages come from an unverified
device. The keys come from one of two places:

- **The account's recovery (recommended).** Log in to the account once with a client such as
  Element, and turn on recovery there (in Element, **Settings** → **Encryption**). This sets
  up cross-signing and keeps its keys on the homeserver, encrypted with the recovery key the
  client shows you. Give the bot that key ([step 2](#2-store-the-password-and-the-recovery-key)).
  The bot takes the keys from the homeserver with it each time it connects, so it signs a
  new device too, after `state_dir` is lost. You may log out of the client afterwards.
- **The bot's own.** Do not log in to the account with any other client. When the bot first
  logs in, it sets up cross-signing itself and keeps the keys in `state_dir` alone. If
  `state_dir` is lost, the bot cannot sign its new device.

Each time it connects, the bot says in the log whether its device is cross-signed:
`the bot's device is cross-signed`, `the bot's device is not cross-signed`, or, when its
store cannot tell, `could not tell whether the bot's device is cross-signed`. On an account
whose cross-signing was set up from another client, a bot without the recovery key cannot
sign its device. It still works then, but clients may warn about its messages.

A homeserver whose logins go through the Matrix Authentication Service (MAS) works as well,
as long as MAS accepts passwords (`passwords.enabled`, which is its default) and the login
endpoints are routed to it, as MAS's setup does. Register the account in MAS
(`mas-cli manage register-user`).

### When the recovery key is used

The bot uses the recovery key when it connects: when ProxyBox starts, and when it connects
again after logging in or its first sync failed, but not after a sync fails while it is
connected. It reads the key's file only when ProxyBox starts. After the recovery key is
replaced from a client, or when the log says that the key could not be used because the
homeserver could not be reached, put the right key in the file and restart ProxyBox.

### The key backup

The bot never sets up recovery or a key backup for the account; that is done from a client,
so that the recovery key is shown only to a person, who keeps it outside `state_dir`. Where
the account has a key backup, as turning on recovery in Element makes one, the bot stores its
room keys there once it has the recovery key: those of every room it is in, the keys that
open approvers' replies as well as the bot's own posts. They are encrypted for the recovery
key, so whoever holds it can read those rooms' messages since the bot joined, on a new device
as well.

The backup stays on for the bot as long as it keeps its `state_dir`, also when
`recovery_key_file` is taken out of the configuration. To stop it, either turn the key
backup off from a client, or take `recovery_key_file` out and give the bot a new
`state_dir`. A new `state_dir` alone is not enough: with the key still given, the bot turns
the backup on again the next time it connects.

## 2. Store the password and the recovery key

Write the password to a file readable only by the user ProxyBox runs as. The password is
the whole content of the file, without the line break at its end. The recovery key, if you
give the bot one, goes into a file of its own the same way, with its spaces as the client
shows it. A passphrase set up in place of a recovery key works too.

```sh
umask 077
printf '%s\n' '...' > /etc/mondenkind/matrix-password
printf '%s\n' 'EsTc ...' > /etc/mondenkind/matrix-recovery-key
```

The recovery key opens everything the account keeps encrypted on the homeserver. Neither
it nor what it opens is logged.

## 3. Configure ProxyBox

In the configuration file:

```toml
[matrix]
homeserver = "https://matrix.example.org"
user = "@mondenkind:example.org"
password_file = "/etc/mondenkind/matrix-password"
state_dir = "/var/lib/mondenkind/matrix"
recovery_key_file = "/etc/mondenkind/matrix-recovery-key" # optional
```

- `homeserver` is the https address where the homeserver's client API is: what a client is
  given when it signs in, such as `https://matrix.example.org`, and not the server name
  after the `:` of a user id when the two differ. It is an https address, since the
  password is sent there.
- `state_dir` holds the bot's session (`session.json`) and its store: its device's keys,
  the room keys it shares, and the account's cross-signing keys. ProxyBox creates it,
  readable by its own user alone (0700), when it does not exist. If it is lost, the bot
  logs in again as a new device. With a recovery key, it signs that device as before.
  Without one, **back `state_dir` up as you would the password**: the cross-signing keys
  the bot set up are kept nowhere else, and the new device cannot be signed.
- `recovery_key_file` is optional: the file holding the account's recovery key. Leave it
  out for an account whose cross-signing the bot sets up itself.
- In a container, `state_dir` must be on a volume, as the state database is. The compose
  example keeps `/var/lib/mondenkind` on one, so a directory below it, as above, is kept.

In the definitions file, which is applied to a running ProxyBox with
`mondenkind-proxybox apply <file>` (or at start-up with `run --apply <file>`):

```toml
[users.alice]
requestable_permission_sets = ["prod"]
matrix = "@alice:example.org" # alice's Matrix user id
```

The id serves two purposes: requests from the environments alice owns are sent to this
account in a direct chat, and reactions and replies from this account count as alice's
decisions. Two users cannot share an id. A value that is not a user id is refused when
the definitions are applied.

A group may name a room for the requests of the environments it owns:

```toml
[groups.infra]
members = ["alice", "bob"]
matrix_room = "!abcdefg:example.org" # requests from infra's environments are posted here
```

- The value is the room's id, which starts with `!`, and not an alias such as
  `#infra:example.org`, which can later be pointed at another room. In Element, the id is
  under the room's **Settings** → **Advanced**. An alias is refused when the definitions
  are applied.
- Invite the bot to the room. It joins the rooms the definitions name, and ignores
  invitations to any other room. If it was invited before the definitions named the room,
  it joins when it first posts there.
- The room must be encrypted. The bot does not post to a room that is not; the members get
  direct messages instead ([in a room](#in-a-room)).
- `matrix_room` says where the requests are read, and nothing about who decides them: that
  is still the group's members, each known by their own `matrix` id. Several groups may
  name the same room.

Run `mondenkind-proxybox --config ... check` to validate the configuration; it also checks
that the password file, and the recovery key file if one is named, are readable, and
refuses `[slack]` and `[matrix]` together.

If logging in or syncing fails, ProxyBox keeps serving the proxies and the APIs, and the bot
tries again later, with longer pauses up to 5 minutes. Requests submitted meanwhile are not
posted, and the log says why. They can still be decided over the admin API.

## 4. What approvers see

When an environment submits a request, each of its approvers receives it in a direct chat
with the bot: the owner, or every member of the owning group who has a `matrix` id. The
bot creates an encrypted direct chat the first time and invites the approver; accept the
invitation. The invitation is what notifies you of that first request, which can be read
once you accept it, on the devices you had when it was posted. Later requests notify you as
any message in a direct chat does. A request for one person is posted only in a direct chat
nobody else is in or invited to: if somebody else joins it, the bot makes a new one. A
group that names a `matrix_room` gets one post there instead ([in a room](#in-a-room)).

The message shows the environment, when the request was made, the time it asks for and the
longest time allowed, what it asks for, and the reason. Times are in UTC. Under the message
the bot reacts with ✅ and ❌; tap either to add your own.

| What you do                     | What it does                                                 |
| ------------------------------- | ------------------------------------------------------------ |
| React ✅                        | Approves for the time the request asks                       |
| React ❌                        | Denies, without a reason                                     |
| Reply `approve`                 | Approves for the time the request asks                       |
| Reply `approve 1h 30m`          | Approves for that long, written as in `1h 30m` or `2d`       |
| Reply `approve forever`         | Approves without expiry, where the policy allows it          |
| Reply `deny` or `deny <reason>` | Denies, with a reason of at most 300 characters if one given |

- The bot leaves out its ✅ when the policy could not accept approving for the time asked,
  for example when it is longer than the permission set's `max_request_duration`. A reply
  with a shorter time still works.
- A reply may be an ordinary reply to the request or a message in its thread, and is read
  when it is text: a file sent as a reply is not a command, whatever its name. The first
  word may be in any case. A reply that starts with anything else is conversation, and the
  bot leaves it alone.
- Reactions and replies to a request are taken in the order they were made in the room. A
  ❌ followed by a ✅ denies the request, and the ✅ is ignored.
- Only ✅ and ❌ decide, with or without the variation selector some clients add. Other
  reactions are ignored.
- The reason of a denial can be read by the requester.

After a decision, the message is edited to show the outcome, and the bot takes its own ✅
and ❌ back. Decisions made elsewhere, such as over the admin API, or a request expiring
undecided, edit the message too. So does the end of an approval before it expires: revoked,
or given back by the environment once its work is done (`mondenkind requests release`), which
the message shows as "Given back by the environment". An edit does not notify anyone again. Taking your reaction
back does not undo a decision. A reaction to a request that was already decided changes
nothing and is not answered. A reply with a command to such a request is answered that it
is no longer pending.

If a decision is refused, the bot answers with a notice that replies to the request and
mentions the person who acted, saying why: `not a known user`, `not one of its approvers`,
the policy's reason (such as an expiry longer than allowed), or what is wrong with the time
or the reason written. Nothing changes in that case. Everyone in the room can read the
notice.

A reply the bot cannot decrypt is answered with a request to react instead. Nothing of
its content is logged.

Reactions and replies made while ProxyBox was stopped are handled when it starts again,
under the same rules and in the order they were made, however much was said in the room
meanwhile ([limits](#limits)).

A request that declares a temporary secret (`docs/secrets.md`) is approved by giving the
secret's value, and the value is never given in Matrix. The bot does not react with ✅
under it, and an approval by reaction or reply is refused. The message shows the command
to run on your own device, `mondenkind user secret fill <id>`, and ❌ and `deny` still
work. What it asks for says where the value would be sent (`sent to` the host, in the
header) or that the environment reads it, so that you can check this before giving the
value.

Matrix has no way to revoke an approval. Revoke it from your own device with
`mondenkind user request revoke <id>`; `mondenkind user request list --state approved` shows
the ids (`docs/tailscale.md`, "Deciding requests"). The user API and the admin API revoke it
as well.

Whatever a request says is shown as text. Most of it is written by the environment that
asks: the reason and what it asks for. All of it is HTML-escaped, and the message mentions
nobody, so nothing a request says notifies anyone or turns into markup. Values are shown in
code spans, in printable ASCII, and the reason is quoted line by line, so it cannot pass for
a line of the message. Nothing a request says becomes a link of its own, or a link under
other words. A client may still turn an address written in the reason into a link of its
own making, as it does in any message; such a link stays inside the quoted reason.

### Limits

The bot follows each room through the homeserver's sync. When a room had more events than a
sync brings (100), the bot fetches the rest before it handles anything the sync brought, so
a decision is taken however much was said after it. If fetching them fails, the bot handles
none of what that sync brought, keeps it, and fetches the rest again after a pause that
grows while it fails, up to 5 minutes. It syncs on only once all of it has been fetched and
passed on to be handled, so a later decision is never taken before an earlier one;
meanwhile no newer reaction or reply is taken, in any room.

The bot's store records where a sync ended as soon as the sync arrives, before the bot has
handled what it brought. If ProxyBox stops in between, for example when it is killed, the
reactions and replies it had not handled yet are not brought again, and their requests stay
pending. React or reply again then.

### Who decides

The person who decides is the sender of the reaction or reply, as the homeserver reports
it, just as with Slack. End-to-end encryption keeps what requests say from the homeserver;
it is not used to tell who decided. A decision from a device nobody has verified counts
like any other.

### How long a request may be

An approver decides on what the message shows, so a request is taken only when the message
shows all of it. Where `[matrix]` is configured, a request that would not fit is refused
when it is made: `mondenkind request` ends with `invalid_request` and says what is too long,
nothing is recorded and nobody is asked.

A message carries its text twice, as plain text and as HTML, and its length is counted in
bytes of both, as they are sent. What a request asks for and its reason share 16,000 bytes.
Everything else in the message has room of its own. In the reason, an ASCII character takes
2 bytes, `<`, `>` and `&` take more (`&lt;` in the HTML), and a Japanese character takes 6.
So a reason may have about 7,900 ASCII characters, or 2,600 Japanese ones. A request that
does not fit is refused with, for example, `it takes 17002 bytes as an approver is shown it,
and at most 16000 fit; the reason takes 16002 of them: shorten it`. When what it asks for is
the longer part, the message says to ask for part of it in a request of its own.

This limit comes from the size of a Matrix event, 65,536 bytes. The longest event is the
edit made after a decision, which carries the text twice more and is encrypted, so it is
written in base64. At the limit, an encrypted edit takes about 60,000 bytes.

A request that was taken before this limit, or while `[matrix]` was not configured, may be
too long. Its message shows what fits, says what is left out and the request's id, and
offers only ❌ and `deny`: what cannot be read whole cannot be approved in Matrix. An
approval by reaction or reply is answered that it cannot be, also after a restart; a
request whose time is merely longer than allowed is not such a request, and is approved for
a shorter time as usual.

### In a room

When the group that owns the environment names a `matrix_room`, the request is posted there
once, and no member gets a direct message. A request from an environment a user owns goes to
that user as before, also when the environment draws on such a group (`additional_groups`).

- **Who decides.** Reactions and replies count for the group's members, each known by their
  `matrix` id. Anyone else in the room who tries is answered, and nothing changes: a user who
  is not a member is `not one of its approvers`, and an account that is no user's `matrix` id
  is `not a known user`.
- **Who reads.** Everyone in the room reads the request: the environment, what it asks for
  and why, and afterwards who decided and the reason of a denial, as well as the bot's
  notices. Choose the room with that in mind.
- **Who is notified.** Matrix notifies each member about posts in a room according to that
  member's settings for the room.
- **When the post fails.** If the post to the room fails, for instance because the bot is
  not in the room or the room is not encrypted, the members are sent direct messages as if
  the group named no room, and the log says why.

## Troubleshooting

- `Matrix: not connected; ...` in the log: the bot could not log in or sync, for the reason
  the line gives. `M_FORBIDDEN` at login: the user or the password is wrong. The bot tries
  again by itself.
- `the session saved here is ...'s on ..., and the configuration names ...` at start-up:
  `state_dir` holds the session of another account, or of another homeserver, than
  `[matrix]` names. ProxyBox does not start rather than log in as somebody else or send
  that session's token elsewhere. Give the bot a `state_dir` of its own, or remove this one
  to log in afresh.
- `the homeserver no longer knows the bot's session`: the session was logged out or its
  token revoked. Stop ProxyBox, remove `state_dir`, and start it again to log in afresh.
- `the bot's device is not cross-signed`: cross-signing was set up for the account from
  another client, and the bot has no recovery key that opens what it needs, or signing the
  device failed. The bot works, but clients may warn about its messages. Give it the
  account's recovery key (`recovery_key_file`), as in step 1; if a line before says why the
  key could not be used, see `the recovery key could not be used` below.
- `could not tell whether the bot's device is cross-signed`: the bot's store could not be
  read, for the reason the line gives, or it has no record of the bot's device. Nothing is
  said of the device either way; it is told again when the bot next connects.
- `the recovery key could not be used`: the bot could not open the account's secret storage
  with its key, for the reason the line gives (`why`), which holds nothing of the key.
  `it is not written as a recovery key`: it is mistyped or cut short; copy it again from
  where it was kept. `it is not the key, or the passphrase, ...`: it is another account's,
  or one that was replaced. `the account has no secret storage`: turn recovery on from a
  client, or leave `recovery_key_file` out to let the bot set cross-signing up itself, as it
  then does. Other reasons, such as the homeserver not answering, are given as the Matrix
  library reports them. Whether the device was signed all the same is said in a line after it. Put
  the right key in the file and restart ProxyBox.
- `the recovery key opened the account's secret storage, and the cross-signing keys are not
  in it`: the key is right, and recovery was set up without the keys. Turn it on again from
  a client that has them, such as the one that set cross-signing up, and restart ProxyBox.
- `none of the approvers has a contact on the channel`: neither the environment's owner nor
  any member of its owning group has a `matrix` id in the definitions, and the group names
  no `matrix_room`. The request still exists and can be decided over the admin API.
- `could not post the request where the group's requests go; posting to its members
  instead`: the post to the group's `matrix_room` failed, for the reason the line gives.
  `the bot is not in room ...`: invite the bot. `room ... is not encrypted`: turn on
  encryption in the room's settings, or name an encrypted room.
- `invited to a room the definitions do not name; ignoring`: the bot was invited to a room
  no group names in `matrix_room`. It joins once the definitions name the room and a request
  is posted there.
- An approver reacts and nothing happens: check that the reaction is to the request's
  message and is ✅ or ❌, and that the approver's `matrix` id is in the definitions. Look
  for `decided from Matrix` or `decision from Matrix refused` in the log.
