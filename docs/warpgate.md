# Warpgate: a bastion user for every environment

[Warpgate](https://github.com/warp-tech/warpgate) is a bastion: it takes SSH logins, decides
by its users' roles which targets each may reach, and records the sessions. With a
`[warpgate]` section ProxyBox keeps a user there for every environment that holds one of
Warpgate's roles, gives that user exactly the roles the environment's permission sets say,
and signs the environment's logins with a key that is in ProxyBox's memory and nowhere else.
Nobody makes a user or registers a key by hand, and an approval that ends takes the role
with it, and the sessions that were open under it.

```
ProxyBox ──users, their roles, their keys (admin API)──▶ Warpgate
environment ──ssh db-1.warpgate──▶ Warpgate ──▶ db-1      (ProxyBox signs the login; the session is Warpgate's)
```

[ssh.md](ssh.md) is the other way to a bastion, and to any SSH server: a person makes a key,
registers it at the server, and a set says where it logs in. The two work side by side.

## Roles in the definitions

```toml
[permission_sets.staging-hosts]
description = "the staging hosts, through the bastion"
warpgate = ["staging"]

[permission_sets.db-admin]
description = "the databases, as an administrator"
warpgate = ["DB Admins"]

[users.alice]
permission_sets = ["staging-hosts"]
requestable_permission_sets = ["db-admin"]
```

- `warpgate` lists roles by the names Warpgate has them under, letter for letter: capitals
  and spaces are part of a name, unlike mondenkind's identifiers. ProxyBox makes no roles and
  no targets. An administrator of Warpgate does, and says there which targets a role reaches.
- A set that is granted gives its roles for as long as it is granted. One that was asked for
  and approved gives them until the approval ends: Warpgate is given that end with the role,
  to the second, and ends the role itself.
- A role comes with a set and is not asked for by itself: `mondenkind request --set db-admin`.
- A role also opens the way to the bastion: the environment may look its name up and connect
  to the port it takes SSH logins on, as with a [`tcp`](tcp.md) rule. Nothing else of that
  host comes with a role.
- A role that Warpgate has none called as breaks nothing. The environment holds it, it lets
  in to nothing, and `mondenkind ssh warpgate` and ProxyBox's log say so until Warpgate has
  such a role or the set names one it has.

## In the environment

```console
$ mondenkind ssh warpgate
warpgate at warpgate.example.com:2222
  user    mk.user.alice.dev
  role    "DB Admins" until 2026-11-20T12:00:00Z
  role    "staging"
  login   ssh -p 2222 'mk.user.alice.dev:<target>'@warpgate.example.com
  target  app-1: ssh app-1.warpgate  (by "staging")
  target  db-1: ssh db-1.warpgate  (the primary; by "DB Admins", "staging")
  target  db-2: ssh db-2.warpgate  (by "DB Admins" until 2026-11-20T12:00:00Z)
  key     ssh-ed25519 AAAAC3... mk.user.alice.dev
$ ssh db-1.warpgate
```

- `user` is the environment's user at Warpgate, and `role` each role its sets give now, with
  its end where it has one.
- `target` is a server a role reaches over SSH, as ProxyBox last read it at Warpgate: what
  Warpgate's administrators say of it, the roles that reach it, and the command that logs in
  to it. Which account the login ends up in on the target is Warpgate's to say.
- `key` is the public half of the key the logins are signed with. In its place a `problem`
  line says why no login is signed at the moment (see below).

`mondenkind ssh` shows the same after the keys of [ssh.md](ssh.md). `mondenkind --json ssh
warpgate` prints what ProxyBox answers (`GET /v1/warpgate`), with the `login` of every target.

`mondenkind watch` serves the agent that answers for the key, and keeps the bastion in
`~/.config/mondenkind/ssh_config` for as long as the environment holds a role: the agent to
ask, the bastion's host keys and nothing else to know it by, and its port. `ssh` tries
nothing there but a key the agent has, so it asks for no password.

### Names for the targets

A login at Warpgate names its target in the user name (`mk.user.alice.dev:db-1`). That is
long to write, and `scp` parts what it is given at the `:`. So the watcher also keeps a name
for each target in `ssh_config`, what Warpgate calls the target and `.warpgate`:

```console
$ ssh db-1.warpgate
$ scp report.csv db-1.warpgate:/tmp/
```

`sftp`, `rsync`, git over SSH and Ansible's default connection are led to the bastion by
the name in the same way. A few things to know:

- **No user before the name.** `ssh root@db-1.warpgate` puts that user in the place of the
  login, and Warpgate lets nobody in under it. A git remote is written without one too:
  `ssh://repo-1.warpgate/srv/git/tool.git`, not `git@repo-1.warpgate:...`.
- **A name is typed as it is written**, capitals included: `ssh DB-1.warpgate` for a target
  called `DB-1`.
- **A target has a name where what it is called is a plain word**: letters and digits of
  ASCII, `-`, `_` and `.`, beginning with a letter or a digit. One that is called otherwise,
  `staging db` or `ホスト` say, has none and is logged in to under its login, which
  `mondenkind ssh warpgate` prints in quotes. A target whose name has a character that not
  every OpenSSH takes in a login (a quote, `$`, `%`, `\`, `;`, `&`, `|`, `<`, `(`, `{` and
  the like) has no command at all: ask Warpgate's administrator to call it otherwise.
- **The names follow the watcher.** It looks whenever what the environment holds changes, and
  every 30 seconds besides unless `--interval` says otherwise, so a target that a role was
  given a moment ago has its name within that time, and the bastion itself is known to `ssh`
  then too. Until then `mondenkind ssh warpgate` prints the command under the login. Where no
  watcher runs (`mondenkind ssh agent` alone), there are no names.
- A server of a set's `ssh` rule that happens to be called like such a name keeps the name;
  the target is then logged in to under its login.

### When no login is signed

Logins are signed only while the environment's user holds at Warpgate what its sets give
now. After a change, an approval say, that takes a moment; a `problem` line says what is in
the way otherwise, and whether to wait or whom to tell:

- ProxyBox has yet to see to the user, which usually takes seconds.
- ProxyBox gets no answer from Warpgate, or could not read or change the user when it last
  tried. It tries again every 30 seconds.
- ProxyBox keeps no users at this Warpgate as things are: its token is not taken, the
  release is too old, or the token may not do all it takes. Whoever runs ProxyBox has to put
  that right.
- Warpgate has a user of that name that ProxyBox did not make and could not remove, or does
  not keep the user as one that logs in with a key alone.

The particulars (which release, what the token lacks, what Warpgate answered) are in
ProxyBox's log, and are not told to environments.

What `ssh` itself says:

- `Permission denied (publickey)`: no login is signed at the moment, or Warpgate lets the
  user in to no such target. `mondenkind ssh warpgate` says which.
- `agent refused operation`: ProxyBox did not sign that login. `mondenkind env-log` says why
  and what to do, under `ssh` and `warpgate:<user>`: a login under another user's name, a
  client that does not say which server it talks to, a user that is not settled yet.

## What ProxyBox keeps at Warpgate

**One user for each environment and owner**, named `<prefix>.<user|group>.<owner>.<environment>`:
`mk.user.alice.dev`, `mk.group.infra.builder-1`. Its description says whose it is.

- **Made when the environment first holds a role.** It holds exactly the roles the sets give,
  and not the ones Warpgate gives every new user by default unless a set names them. It is
  let in over SSH by a key alone, and has one key, ProxyBox's.
- **Left with nothing when the environment holds no role**: no role and no key, but kept, so
  that the next approval does not make another user.
- **Removed when the environment is gone**: taken out of the definitions, or another owner's
  now. Warpgate ends its sessions at once; the sessions and their recordings stay listed
  there under its name.
- **Put back when changed by hand.** A user that was renamed, let in over SSH by something
  else than a key, or given another key or role is made what it is to be again. One that
  cannot be kept under its name is left with nothing.
- **Not put back: a credential of another kind.** ProxyBox keeps a user's keys and what a
  login over SSH needs, and nothing else of how the user logs in. A password, a one-time
  password or a single sign-on identity that an administrator gives one of these users
  stays. Over SSH it lets nothing in. But what a login needs by the other ways Warpgate
  serves (its web interface, HTTP and database targets and the like) ProxyBox leaves as
  Warpgate has it, which is any one credential unless somebody said otherwise: whoever
  knows such a password logs in there as the environment's user, and reaches what its
  roles reach by those ways. Where Warpgate lets users manage their own credentials, as it
  does unless that is turned off, they can also add a key of their own there. ProxyBox
  takes that key away in its next round, within 30 seconds; a session opened with it
  meanwhile stays open. So give these users no credentials. Whoever may edit users at
  Warpgate (`users_edit`) can do as much to any user there.

**The key** is ed25519, made in ProxyBox's memory for each user and written nowhere: not to
a disk, not into the store, so into no backup either. A ProxyBox that starts makes new keys
and replaces the ones Warpgate has, which takes its first round: seconds.

**When.** ProxyBox goes over its users every 30 seconds, and at once when what the policy
gives changes: definitions applied, a request approved, an approval revoked. A round that is
under way then is gone through first, and the next begins as it ends. With a Warpgate that
answers promptly, a role given or taken is there within a second or so. ProxyBox waits up
to 15 seconds for each answer and goes over its users one after the other, so a Warpgate
that is slow makes that as much longer. Warpgate (0.30.2 and later) ends the sessions open
under a role as soon as the user holds no role that reaches their target.

A round takes from a user what the sets did not give when the round began, whatever was
decided since, and gives it only what the sets still give when the round comes to it. So a
role that is revoked and approved again right after may be taken and given anew, which ends
the sessions open under it.

**While Warpgate is away**, or does not take ProxyBox's token, nothing is changed there.
Environments whose users hold what their sets give go on logging in. One whose sets changed
gets no login signed until its user has been seen to. A role that was to be taken stays in
force at Warpgate for as long, with the sessions open under it; a role given for a time
still ends at its end, which Warpgate keeps.

**Names under the prefix are ProxyBox's.** When it goes over its users, ProxyBox removes
every other user whose name begins with `<prefix>.`, whoever made it. So:

- Make no users under the prefix at Warpgate, and rename none to such a name.
- Give every ProxyBox that shares a Warpgate a prefix of its own (`user_prefix`). Two under
  one prefix remove each other's users.
- A ProxyBox that lost its store no longer knows its users: it removes them and makes them
  anew. Their sessions stay on record under the names.

Not removed are the user ProxyBox's token belongs to, and users Warpgate refuses to remove,
which the log names. ProxyBox touches nothing else at Warpgate: no role, no target, and no
user but its own and those under the prefix. Its own are the users it made, whatever they
are called by now: one that was renamed, out of the prefix too, is put back under its name,
or removed when its environment is gone. ProxyBox knows a user it made by the id Warpgate
gave it, and until it has noted that id, a moment unless ProxyBox stopped in between, by the
mark at the end of the user's description (`[...]`). Write that mark into no other user's
description.

Giving one of these users an admin role takes it out of ProxyBox's hands: Warpgate refuses
a token that lacks those rights every change to such a user. What the user holds there
then stays as it is. ProxyBox signs its logins only while that is what the sets give, and
its log says what was refused.

## Setting up Warpgate

1. **Release 0.30.4 or later.** At an older one ProxyBox keeps no users and says so: before
   0.30.2 a session stays open when its role is taken away, and before 0.30.4 a token of
   limited rights can give an administrator a password.
2. **A token for ProxyBox.** Make an admin role that holds `users_create`, `users_edit`,
   `users_delete` and `access_roles_assign` and nothing else, and a user that holds it.
   Signed in as that user, make an API token: Warpgate's tokens are made by the user they
   are for. Every token has an end. Put a new one into `token_file` before then and restart
   ProxyBox, which reads the file when it starts. A token that may do more is used, and the
   log says what it holds beyond the four.
3. **Roles and targets**, as Warpgate's administrator sees fit. ProxyBox asks which targets
   a role reaches, to tell the environments, and keeps of the answer their names, what is
   said of them, and that they are SSH targets: no address and no credential of a target.
4. **The host keys**, for `[warpgate.ssh]` below: `ssh-keyscan -p 2222 warpgate.example.com`.
   Warpgate's API does not tell them.
5. **Its login protection**, which needs a decision.

### Login protection

Warpgate counts the logins that fail by the address they come from, and blocks an address
that has too many: five within fifteen minutes on a new installation. From a blocked
address it takes no API token either.

Where `[warpgate.ssh] host` is a public name, every environment's logins reach Warpgate from
ProxyBox's address. Where ProxyBox's own calls come from that address too, one environment
that fails five logins stops every environment's logins and ProxyBox's keeping of the users,
the taking of roles included, for as long as the block lasts.

Where `host` is a name on the tailnet, each environment's logins come from its own tailnet
node, and an environment without one does not reach the bastion at all
([tailscale.md](tailscale.md#names-on-the-tailnet)). A block then stops that environment's
logins alone, and never ProxyBox's calls, which do not come from an environment's node.
That holds where Warpgate sees the tailnet's addresses: on a device of the tailnet itself,
or behind a subnet router that leaves the source as it is
(`tailscale set --snat-subnet-routes=false`, with a route back to the tailnet). Behind a
subnet router as Tailscale sets one up, every connection over the tailnet reaches Warpgate
from the router's address: the environments' logins, and ProxyBox's calls with
`via_tailnet`, are at one address again.

And a block lasts for as long as logins go on being tried. Warpgate refuses a login from a
blocked address and counts it all the same: each one, while five lie within the last
fifteen minutes, begins the block anew and doubles its length, from half an hour at first
to a day at most. ProxyBox goes on signing meanwhile for the users that hold what their sets
give. It cannot tell a block from a token past its end, and were it to stop signing over
that, a token that runs out would stop every environment's logins at once. So an
environment that keeps trying keeps the block in place. It is over when the logins have
stopped for as long as it lasts, or when an administrator lifts it.

Warpgate also locks a user that too many logins failed for: ten under one name within an
hour lock that user for an hour, from whatever address they came. Administrators are exempt
from that, and the users ProxyBox keeps are not. Whoever reaches the bastion's SSH port can
lock an environment's user so, by its name. The user's own logins are then refused
(`Permission denied`), and ProxyBox, which is told nothing of it, shows a key and no
problem. An administrator unlocks the user at Warpgate, which lists the users it locked.

ProxyBox keeps its own machinery from causing such logins: the key is listed only while
logins are signed with it, the agent tells an OpenSSH client of the keys for the server it
is with and of no others, and `ssh` tries nothing at the bastion but a key the agent has.
What remains is what somebody in an environment does on purpose, or by mistake: a login
under another name, a password typed at the bastion with another client. A login to a
target that no role of the user's reaches is refused and not counted: Warpgate took the key.

The choices, at Warpgate:

- **Turn the protection off or raise its limits** (`login_protection_enabled` and the limits
  beside it, among Warpgate's parameters). An installation that had more than one user when
  the protection came to it was left with it off, so look before deciding. Without it
  nothing at the bastion stands in the way of guessing passwords, from the environments or
  from anywhere else that reaches it: weigh that against who logs in there with a password.
- **Keep it, and keep the two apart**: have ProxyBox's calls to `url` reach Warpgate from
  another address than the environments' logins do. A block then stops the logins and
  leaves the keeping of users, and so the taking of roles, at work. The logins come from the
  environments' own tailnet nodes where `[warpgate.ssh] host` is a name on the tailnet, and
  from the host's network otherwise; the calls come from ProxyBox's node with
  `via_tailnet = true`, and from the host's network without it. Both over the host's network
  puts them at one address; over the tailnet they are apart, unless a subnet router puts
  them all at its own.
- **Keep it as it is**, and lift a block by hand when it happens (Warpgate lists the
  addresses it blocks). ProxyBox's log says that the token is not taken, and why that may be.

## Configuring ProxyBox

```toml
[warpgate]
url = "https://warpgate.example.com:8888"
token_file = "/etc/mondenkind/secrets/warpgate-token"
ca_file = "/etc/mondenkind/warpgate-ca.pem" # optional
user_prefix = "mk" # the default
via_tailnet = false # the default

[warpgate.ssh]
host = "warpgate.example.com"
port = 2222 # the default
host_keys = ["ssh-ed25519 AAAA..."]
any_client = false # the default
```

- `url` is Warpgate's web interface, where its API is: an `https://` address and nothing
  after it, no path and no user. ProxyBox calls it from the host's network, unless
  `via_tailnet` says otherwise.
- `token_file` holds the token of step 2 above, and nothing else.
- `ca_file` holds the certificates (PEM) to know Warpgate by, in place of the authorities
  the system knows, which are then not read at all: the certificate Warpgate made for
  itself, or that of whoever signed its own. Either way the name in `url` has to be one the
  certificate is for, and the one Warpgate makes for itself is for `localhost` and
  `warpgate.local`.
- `user_prefix` is what the users' names begin with: lowercase letters, digits and `-`, 32
  characters at most, no dot.
- `via_tailnet = true` calls `url` from ProxyBox's own tailnet node instead
  ([tailscale.md](tailscale.md)), for a Warpgate that the tailnet reaches and the host's
  network does not. The node resolves the name on the tailnet: a MagicDNS name such as
  `warpgate.tail1234.ts.net`, a name under the tailnet's split DNS, or a tailnet address.
  It needs `[tailscale]`, and the tailnet's ACL has to let ProxyBox's tag reach the port in
  `url`. Nothing else changes: the certificate is checked as above, for the name in `url`,
  and never is the host's network tried in the node's stead. The startup log says
  `Warpgate is called from the tailnet node`. The environments' logins never come from
  that node: where the bastion's `host` is a name on the tailnet too, they come from the
  environments' own nodes (see the login protection above).
- `[warpgate.ssh]` says where environments log in, and has to be there with `[warpgate]`.
  `host` is the server's exact name as the environments are to reach it, which need not be
  the name in `url`. It is reached as any host is: at a public address, or, where the name
  is a private one, over the tailnet from the environment's own node, so that an
  environment without a node does not reach the bastion ([tailscale.md](tailscale.md)).
- `host_keys` are what the environments know the bastion by, and what a login is tied to.
- `any_client = true` also signs for clients that do not prove which server they talk to:
  paramiko, Go's `x/crypto/ssh`, an OpenSSH before 8.9 ([ssh.md](ssh.md#what-is-checked)).

`mondenkind-proxybox --config proxybox.toml check` says what is wrong with the section and
its files, and asks Warpgate nothing.

ProxyBox starts whatever Warpgate answers, and whether or not it answers: a gateway that
refused to start over a token past its end would take every environment's network with it.
How Warpgate stands is asked before every round, and the log says it when it changes:

- `Warpgate answers, and users are kept there`
- an error ending in `no users are kept there`: the release is older than 0.30.4, the token
  is not taken, or the token lacks one of the four rights, which are named
- a warning that Warpgate `gave no answer to go by`: not reached, a certificate nobody
  vouched for, an answer that is not Warpgate's

Without a `[warpgate]` section, sets may still name roles: ProxyBox warns of it when it
starts, and the roles do nothing.

## What is checked

When the agent asks for a signature with the key, ProxyBox signs only where all of this
holds:

- **Whose key.** The key is the one ProxyBox holds for this environment's own user.
- **Which server.** The client's proof of the server it is with is one that `host_keys`
  bears out. A client without a proof is signed for only with `any_client`.
- **Which login.** The login is one of this environment's user: `<user>:<target>`, or
  `<user>#<target>` for a target with a `#` in its name. Which target it may be is
  Warpgate's to decide, by the roles.
- **Settled.** The user holds at Warpgate what the sets give at that moment, as the last
  round left it. A key is good for nothing while a round changes what its user holds.
- **Not forwarded.** Nothing is signed for a connection the agent was forwarded on
  (`ssh -A`), which is what the environment's own agent reports of it. That does not keep
  out every way of lending a signature: see the limits below.

## On record

- **At Warpgate**: the sessions and their recordings, under the user's name, which says the
  environment and its owner.
- **On ProxyBox's audit trail** ([audit.md](audit.md)): `ssh.signed` for every login signed,
  with the key (`warpgate:<user>`) and where to (`<login>@<host>:<port>`); `access.refused`
  with `what: ssh` for one that was not.
- **In the environment's log** (`mondenkind env-log`): the same, with what to do about a
  login that was not signed.
- **In ProxyBox's log**: every change it makes at Warpgate, and what is wrong with a user,
  said when it begins and when it is over.

## Limits worth knowing

- SSH alone. What else Warpgate serves (HTTP and databases, say) is not told to
  environments, and their users have no credential that it takes, unless somebody gives
  them one: see what is not put back, above.
- ProxyBox does not read or record the session. That is Warpgate's work.
- Whoever holds a role reaches the port Warpgate takes SSH logins on, with any client and
  any user name: see the login protection above.
- A key file that the account's own `~/.ssh/config` names for every host is offered at the
  bastion too, and so is one given with `-i`; where no login is signed, Warpgate counts that
  as a login that failed. OpenSSH has nothing by which the watcher's file could take such a
  line back, so keep it away from the bastion in the line itself:
  `Host * !*.warpgate !warpgate.example.com`.
- Two approvals for one role are one role at Warpgate, until the later end.
- When ProxyBox puts a user back under its name, or back to a key alone, it saves the user
  whole, with the settings Warpgate 0.30.4 has for a user: its name, its description, what
  a login needs by each way, its rate limit and the addresses it may log in from. A setting
  that a later release adds may be cleared by that until ProxyBox knows of it: look at one
  of these users after an update that brings such a setting.
- Tried with Warpgate 0.30.4 and OpenSSH 9.6.

Whoever can run commands in the environment can log in to whatever its roles reach, for as
long as it holds them. What the key cannot do is leave: it is in no file, it signs nothing
but this environment's own logins at this bastion, and it is gone when ProxyBox stops.

A signature can be lent, though. ProxyBox checks which server a login is with, and has no
way to know where the client of that login is. So whoever runs commands in an environment
can have a machine elsewhere open the session with the bastion, and have the environment's
agent sign for it, over any connection the environment may open to that machine. That
reaches what the environment itself reaches and no more, for as long as it holds the roles,
and each such login is asked of ProxyBox and is on its audit trail. But the session then
runs between that machine and Warpgate, and not through ProxyBox. Where that matters, have
the bastion's SSH port take connections from ProxyBox alone (its address, or over the
tailnet the environments' tag, by the tailnet's ACL), or tell Warpgate which addresses these
users may log in from (`allowed_ip_ranges` of a user, which ProxyBox neither sets nor
changes).

## Troubleshooting

- `Warpgate does not take the token` in ProxyBox's log: the token in `token_file` is
  mistyped, taken away or past its end, or Warpgate has blocked ProxyBox's address after
  failed logins. The two cannot be told apart from ProxyBox: look at the addresses Warpgate
  blocks.
- `the token lacks users_delete`: the admin role of the token's user has to hold all four
  rights.
- `Warpgate is 0.29.1, and users are kept only at 0.30.4 or later`: update Warpgate.
- `Warpgate was asked which release it is and gave no answer to go by`: `url` is not
  reached from ProxyBox, or its certificate is not vouched for: by `ca_file` where there is
  one, by the system's authorities otherwise, and for the very name in `url`. With
  `via_tailnet`, the words `from the tailnet node` in it say that the node could not
  connect: the name is none the tailnet knows, or the ACL does not let ProxyBox's tag reach
  the port.
- An environment's `ssh` asks whether to trust the host, or cannot resolve
  `<target>.warpgate`: `mondenkind watch` is not running, has yet to look, or `~/.ssh/config`
  does not include its file (`mondenkind setup`).
- An environment's `ssh` cannot reach the bastion, and `mondenkind env-log` says the name
  `lives on the tailnet, and this environment has no node there`: the bastion's `host` is a
  name on the tailnet, which only an environment with a node of its own reaches
  (`tailnet = { hostname = ... }` in its definition, [tailscale.md](tailscale.md)). With a
  node that is not up, it says so, and the login works once the node has joined.
- `Permission denied (publickey)` although `mondenkind ssh warpgate` shows a key: a user name
  was put before the name, no role of the environment reaches that target, or Warpgate has
  locked the user after logins that failed under its name (see the login protection).
- A user under the prefix that an administrator made is gone: names under the prefix are
  ProxyBox's.
