# Secrets

A secret is a credential a user or group owns and lends to its environments: a GitHub token,
a cloud key. A value comes from one of these places:

- **A file the definitions name** (`file = ...`), which the administrator provides, read only
  when used. ProxyBox never keeps such a value.
- **What its owner stored** through ProxyBox's user API, sealed with a key of ProxyBox's
  ([Secrets their owners store](#secrets-their-owners-store)). Nobody else, the administrator
  included, has to be asked.
- **What its owner gave for a request**: a temporary secret an environment declared, kept
  sealed while the request is in force and deleted when it ends
  ([Temporary secrets](#temporary-secrets)).
- **What the operator's machine supplies** (`supplied = true`): a program beside ProxyBox that
  holds the admin token gives the value when a request needs it, and ProxyBox keeps it in
  memory alone, for as long as it was told
  ([Supplied secrets](#supplied-secrets)).
- **Tokens ProxyBox asks for**: a Kubernetes service account's (`kind =
  "kubernetes-service-account"`), made by the API server of the cluster ProxyBox runs in
  when a request needs one (`docs/upstreams.md`, "Service account tokens").

Either way ProxyBox reads the value only when an environment that holds a grant uses it.

There are two ways a value is used. ProxyBox **puts it into requests** by itself
([Injection](#injection)), and the environment never sees it: every secret can be used so.
Or the value is **handed out** to the environment (`mondenkind secret get` and `exec`, a
set's variables), which only a secret marked `readable` allows. A secret is not readable
unless it says so.

## Defining secrets

Secrets belong to a principal and are declared in the definitions file:

```toml
[users.alice.secrets.github-token]
kind = "github-token" # opaque (the default) or github-token
file = "/etc/mondenkind/secrets/alice/github-token"
description = "personal access token, repo scope"

[groups.infra.secrets.aws-key]
file = "/etc/mondenkind/secrets/infra/aws-key"
readable = true # handed out to the environments that hold it; left out, it is only injected
```

- `kind` says what the secret is, which decides how it is used: what a scope means for it,
  and how ProxyBox derives or injects it. `opaque` is a plain value.
- `file` is read when the secret is used; surrounding whitespace is ignored. Put the file
  where only ProxyBox can read it (a Docker secret, a mount from a secret manager, a file
  owned by ProxyBox's user). Rotating a secret is replacing the file.
- `readable = true` lets environments that hold the secret read its value. Without it the
  value is only ever put into requests, and reading it is refused (`secret_not_readable`).
  A set that gives such a secret as a variable (`env`, `exec_env`) is refused when the
  definitions are applied, since the variable could never be filled. A `github-oauth-app`,
  a `google-oauth-client`, a `pagerduty-app`, a `slack-oauth-app`, a
  `kubernetes-service-account` and a sign-in are never readable.

A secret says what the value is. How tools in an environment see it (which variable, or a
placeholder for a value ProxyBox injects) is the permission set's business: see
[Environment variables and git configuration](#environment-variables-and-git-configuration).

Secrets have the same name rules as other identifiers: lowercase letters, digits and `-`.

### Supplied secrets

`supplied = true`, in place of `file`, declares a secret whose value a program of the operator's
gives when it is needed. [`mondenkind local`](local.md) uses it for the output of commands on the
user's machine, such as `gh auth token`:

```toml
[users.local.secrets.github]
kind = "github-token"
supplied = true
```

When a request needs the secret, ProxyBox lists it as wanted on the admin API and holds the request
until it is answered for, 20 seconds at most. The program asks with `GET /v1/supplies` (with
`Prefer: wait=30`, the answer comes as soon as something is wanted) and answers with `PUT
/v1/supplies/{owner}/{name}`: `{"value": "...", "good_for": "5m"}`, or `{"failed": "why"}`,
which the request's 502 repeats. ProxyBox uses the value for as long as `good_for` says and
never writes it down. Applying definitions has it forget every value, and fail the requests that
wait for one, as the new definitions may send the secret elsewhere: a program whose values change
with the definitions stops answering before it applies them, and starts again after.

## Secrets their owners store

People store their own secrets, and their groups', from their own devices on the tailnet,
where ProxyBox's user API knows them by the device:

```sh
export MONDENKIND_USER_API=http://mondenkind.example-tailnet.ts.net   # ProxyBox on the tailnet
mondenkind user secret put github --kind github-token < token.txt     # user:<you>/github
mondenkind user secret put deploy --owner group:infra --value-file key.txt
mondenkind user secret put npm-token --readable < token.txt          # environments may read it
mondenkind user secret conceal npm-token                             # ... and no longer may
mondenkind user secret put app --kind github-app --config app.json --value-file app.pem
mondenkind user secret list                                          # names, kinds, never values
mondenkind user secret rm github
```

- **Who**: a person keeps their own secrets (`user:<them>`) and those of the groups they are a
  member of. Environments cannot store secrets, and Slack is never asked for one.
- **What**: the owner chooses the name, the kind and the value; for a GitHub App, a JSON file
  with `app_id`, `installations` and the rest, as a definitions file has them, and the private
  key as the value. The value is read from standard input or a file, never from the command
  line. It is never given back: the list shows names, kinds, and who stored them when.
- **Readable or not**: a secret is stored for ProxyBox to put into requests, and no
  environment reads its value, unless it is stored with `--readable`. That can be said only
  when a value is stored. Afterwards it can only be taken away (`conceal`), and nothing
  gives it back but storing a new value: nobody who gets at the user API later can make a
  value that was kept from the environments readable. The list shows which are readable.
- **Names beginning with `temporary-`** are temporary secrets', and cannot be stored, made
  (`ssh-key create`) or signed in under ([Temporary secrets](#temporary-secrets)).
- **Names the definitions use** stay theirs: a name the definitions declare for that owner
  cannot be stored. The others may be used by any set, so a built-in set that names a secret
  (`builtin:github` names `github`) works with a secret its owner stored, without a line of
  the definitions.
- **Not there yet**: a set may name a secret its owner has not stored, or has removed. The
  definitions apply; using the secret says it is missing, and how to store it. A request it
  would be put into also says to sign in again if it was a sign-in.
- **Signing in to GitHub** stores a secret too, a `github-user`, which cannot be stored by
  hand ([GitHub as a person](#github-as-a-person-signing-in)); so does signing in to
  PagerDuty, a `pagerduty-user` ([PagerDuty](#pagerduty)), and to Slack, a `slack-user`
  ([Slack as a person](#slack-as-a-person-signing-in)).
- **On the audit trail**: `secret.stored`, `secret.concealed` and `secret.deleted`, with the
  person (`docs/audit.md`).

ProxyBox seals each value with AES-256-GCM under a key of its own, bound to the secret's
owner and name, so that a sealed value moved to another secret does not open:

```toml
# proxybox.toml
[secrets]
key_file = "/etc/mondenkind/secrets/secrets.key" # 32 bytes, base64; made there when missing
```

Keep the key apart from the state database (a Kubernetes Secret mounted beside the others,
say): a backup of the database alone then holds nothing readable. ProxyBox warns when the two
are in one directory. Whoever can read the key and the database can read every secret, a
cluster's administrators among them; that is as true of Kubernetes Secrets themselves.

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

A principal that uses a set need not hold the secrets the set names: the definitions apply
all the same, and using one that is missing says so ("Not there yet" in
[Secrets their owners store](#secrets-their-owners-store)).

A secret can be limited to a scope the kind understands, for secrets whose value is derived
on demand (a GitHub App minting a token for some repositories, for example):

```toml
secrets = [{ name = "github-app", scope = { repositories = "nomeaning777/*" } }]
```

Scopes are carried and shown as written; what they mean is up to the kind. `opaque` and
`github-token` are plain values and take no scope; `github-app`, `github-user` and
`pagerduty-app` derive tokens and do. A `github-oauth-app` is lent by no set
([GitHub as a person](#github-as-a-person-signing-in)).

### One secret for several principals

A set binds its secrets to whoever holds it, so two principals holding one set use two
secrets. To have several use the same one, the key of a shared MCP server say, used by
people and by an agent that is a group of its own, keep it in a group and have the others
draw on that group:

```toml
[groups.notes] # the key, and the set that lends it
permission_sets = ["notes"]
members = ["carol"] # who keeps the key

[groups.notes.secrets.notes-key]
file = "/etc/mondenkind/secrets/notes/notes-key"

[groups.agent-a] # an agent: credentials of its own, and the people who approve for it
members = ["alice"]
additional_groups = ["notes"]

[users.alice]
additional_groups = ["notes"]
```

- `additional_groups` of a user or a group names groups whose sets and secrets every
  environment of theirs uses too: the environments they own, and those that name the group
  among their own `additional_groups`. It is what an environment's `additional_groups`
  says, said once for the principal. Nothing has to be written on the environments, and
  with KubeVirt neither an annotation nor a claim on the namespace (`docs/kubevirt.md`).
- The sets stay bound to the group drawn on: its secret is used (`group:notes/notes-key`),
  not one of that name the drawing principal may have. By its bare name the environment
  owner's comes first, as with any group ([below](#using-them-from-an-environment)).
- It nests: a group drawn on may draw on others, and they come along. A group that leads
  back to itself is refused when the definitions are applied.
- Only resources are lent. The members of `notes` keep its secrets and approve for the
  environments `notes` owns; they decide nothing for alice's or the agent's. Drawing on
  `notes` gives no say over its secrets: only its members store or replace them. Requests
  from an environment go to its owner as ever, also for a set `notes` makes requestable.
  What `notes` may choose for environments of its own (`selectable_permission_sets`) is not
  passed on.
- Only groups are drawn on. What a user has, a sign-in to GitHub for one, is used by that
  user's environments alone.
- Every environment of the principal gets it. For one environment alone, name the group in
  that environment's `additional_groups` instead.

Drawing on a group opens all of it, as naming it on an environment does: what its sets
lend, and any other secret of the group, which the environment may ask for by name and its
own owner approves ([below](#using-them-from-an-environment)). So keep in such a group only
what everyone who draws on it may have; a `readable` secret there can be read in each of
their environments. `mondenkind status` lists the groups an environment uses, and tokens
name them (`groups`, `docs/jwt.md`).

## GitHub Apps

A `github-app` secret is a GitHub App's private key plus where the App is installed. From
it ProxyBox mints installation tokens on demand: short-lived (an hour, GitHub's term),
narrowed to repositories and permissions, cached until shortly before they expire, and
never written anywhere.

```toml
[users.alice.secrets.github-app]
kind = "github-app"
file = "/etc/mondenkind/secrets/alice/github-app.pem" # the App's private key
app_id = 123456
installations = [
  { id = 987654321, repositories = [
    "nomeaning777/*",
  ], permissions = { contents = "write", pull_requests = "write" } },
  { id = 123123123, repositories = [
    "acme/tot",
  ], permissions = { contents = "read" } },
]
default = "nomeaning777" # optional: the account for requests that name none
# host = "ghe.example.com" # a GitHub Enterprise Server's App; github.com otherwise
```

- An installation is the App in one account (a user or an organization); its
  `repositories` are `owner/name` or `owner/*`, all in that account, and its `permissions`
  are the widest the App may be used with there. Tokens are deny-by-default: they carry
  these permissions, or less.
- A scope narrows: `repositories` (comma separated, same forms) picks repositories, and
  so the installation; `permissions.<name>` lowers a level (`read` < `write` < `admin`).
  A scope that reaches outside the definition is refused when the definitions are applied
  or the request is made.

What a token may do is so narrowed three times, each within the one before:

1. the installation on GitHub: the repositories chosen when the App was installed, and the
   App's permissions. GitHub refuses tokens anything beyond them.
2. the secret's `installations`: the most ProxyBox uses each installation for, written once
   by whoever defines the secret.
3. the scope: what one set or one request lends, within the secret's `installations`.

On GitHub's side the last two are one thing: the repositories and permissions a token is
asked for. Without a scope, a token is asked for what the installation's entry says.

```toml
[permission_sets.github]
http = [
  { domain = "api.github.com", methods = ["GET", "POST"], paths = [
    "/repos/nomeaning777/*/**",
  ] },
]
secrets = [{ name = "github-app", scope = { "permissions.contents" = "read" } }]
inject = [
  { secret = "github-app", domain = "api.github.com", header = "Authorization", format = "Bearer {value}" },
]
```

Which installation a token is for:

- When the scope names repositories, their installation, for every request whatever it is
  about: the one token goes into all of them, and GitHub refuses it what lies outside the
  scope. Public repositories of other accounts stay readable with it.
- Otherwise, when injected, the account the request names decides: `/repos/{owner}/…`,
  `/orgs/{org}/…` and `/users/{user}/…` on `api.github.com` and `uploads.github.com`,
  `/{owner}/{repo}…` on `github.com`, `raw.githubusercontent.com` and
  `codeload.github.com`. A request that names no account (GraphQL, `/rate_limit`), or one
  that names an account the App is not installed in, falls back to the account a
  placeholder names (below), else to `default`, else gets no token at all. The fallback
  opens nothing: any installation's token reads the public resources of any account, and
  GitHub refuses it the rest. So public repositories stay readable, with an authenticated
  rate limit, while writes reach only where the App is installed.
- When handed out with `secret get` (the secret being `readable`), the grant's scope must
  name repositories of one
  account, or the App must have a `default`; otherwise the request is refused with a
  message asking for `--scope repositories=…`.

### GitHub Enterprise Server

An App of a GitHub Enterprise Server names the server with `host`. Tokens are then minted
at `https://<host>/api/v3`, and requests are located by the server's own layout: the API
under `/api/v3/…` and `/api/uploads/…`, raw content under `/raw/…`, archives under
`/_codeload/…`, all on the one host; or, with subdomain isolation, on `api.<host>`,
`uploads.<host>`, `raw.<host>` and `codeload.<host>`. Both are known. Where the tokens go is
decided by the `inject` rules alone, as for any secret: point them at the server's hosts.

Since API and git share the one host, one `inject` rule serves both when the format is the
one git takes, which the API accepts as well:

```toml
[permission_sets.ghe]
domains = ["ghe.example.com"]
secrets = ["ghe-app"]
inject = [
  { secret = "ghe-app", domain = "ghe.example.com", header = "Authorization", format = "Basic {basic:x-access-token}", when = "always" },
]
```

`gh` reads `GH_ENTERPRISE_TOKEN` for hosts other than github.com and wants `GH_HOST=<host>`
(or a repository whose remote is on the server), so the set declares them:
`env = { GH_ENTERPRISE_TOKEN = "mondenkind-injected", GH_HOST = "ghe.example.com" }`.

The environment never needs the key, and with injection it never sees a token. Tools that
insist on having one, `gh` among them, get a placeholder from the set's `env`
(`GH_TOKEN = "mondenkind-injected"`), and ProxyBox replaces it in the request, whether the
client sent it as `Bearer` or as `token`, the way `gh` does. To steer an App's requests
that name no account, when its scope names no repositories, append the account:
`GH_TOKEN = "mondenkind-injected:acme"`. When no token
applies, the placeholder is removed and the request goes on without credentials, rather
than carrying `mondenkind-injected` to GitHub as a bad one; a credential of the client's own
that the token was to replace (`when = "always"`) is removed the same way, and does not go
on in the token's place. What follows the colon is the account only where no
injection of that header answers to it as a name ([below](#injecting-them-into-requests)):
a name comes first.

## GitHub as a person: signing in

A `github-app` acts as the App: what its tokens do on GitHub is done by the App, in the
accounts it is installed in. To act as a person instead, with their name on the pull
requests and what they may do, people sign in to GitHub through a GitHub App, and ProxyBox
mints tokens acting as them, narrowed to repositories and permissions as the sets say. Two
kinds of secret take part:

- `github-oauth-app`: the App as something people sign in through. Its value is the App's
  client secret; it says its client ID and, for a GitHub Enterprise Server, its `host`. Any
  principal may keep one, a group for its members say. No set lends it.
- `github-user`: a person's sign-in. Signing in makes it, as the person's own secret; it is
  never stored by hand nor declared in the definitions. It holds the refresh token GitHub
  gave, sealed like any stored value, and which App on which GitHub it came through.

### The App

On GitHub, in the settings of the user or organization that owns the App (Developer
settings, GitHub Apps):

- turn on **Enable Device Flow**;
- leave **Expire user authorization tokens** on, as it is by default: ProxyBox keeps only
  sign-ins it can renew, and refuses the others;
- give it the permissions people's tokens may ever need, and no more: no token acting as a
  person goes beyond them;
- install it in the accounts whose repositories people work on;
- generate a client secret.

Then keep it, as yourself or for a group of yours:

```sh
echo '{ "client_id": "Iv23liExample" }' > login.json # with "host": "ghe.example.com" for a server
mondenkind user secret put github-login --owner group:infra \
  --kind github-oauth-app --config login.json --value-file client-secret.txt
```

or in the definitions:

```toml
[groups.infra.secrets.github-login]
kind = "github-oauth-app"
file = "/etc/mondenkind/secrets/infra/github-login" # the client secret
client_id = "Iv23liExample"
# host = "ghe.example.com"
```

One App can serve both ways, as two secrets: a `github-app` with its private key, and a
`github-oauth-app` with its client secret.

### Signing in

```sh
mondenkind user github login --app group:infra/github-login
# mondenkind: open https://github.com/login/device and enter WDJB-MJHT (good until ...)
# signed in as alice-gh; stored user:alice/github
```

- Anyone signs in through an App they keep or a group of theirs keeps. The code is entered
  on GitHub, in the person's own browser.
- The sign-in is stored as `user:<them>/github`, the name `builtin:github` uses; `--name`
  picks another. A name that holds another kind of secret is left alone: sign in under
  another name, or remove that secret first.
- `mondenkind user secret list` shows it as a `github-user`, with who signed in on which
  GitHub (`alice-gh on github.com`).
- Signing in again replaces the sign-in and ends the one before on GitHub
  ([below](#ending-a-sign-in)); the answer says how that went.
- The refresh token lasts six months, and is renewed with the user token, every eight hours
  or so while the sign-in is in use, so one in use does not lapse. One left unused for six
  months, or revoked on GitHub, says so when used, and asks to sign in again.
- On the audit trail as any stored secret: `secret.stored`.

### The tokens

With a set naming the sign-in, `builtin:github` for one, the person's environments get a
token acting as them, put into the requests as any secret is: the one token into every
request, whatever the request is about, and GitHub refuses it what lies outside.

- Without a scope, it is the sign-in's own user token, good in every account the App is
  installed in.
- A scope has GitHub narrow it (its scoped token API) to **one account**, a user or an
  organization, and there to the scope's **repositories and permissions**, the keys of
  `github-app`: `repositories` (`owner/name` or `owner/*`, comma separated, all in one
  account here) and `permissions.<name>` (`read`, `write`, `admin`).
- The account is the repositories': GitHub narrows within one account at a time. A scope of
  permissions alone names none, and is refused when the definitions are applied, at sign-in
  and when requested; with `repositories = "acme/*"` it narrows all of acme.

What a token can do is at most what all of these allow at once: the App's permissions, the
accounts and repositories it is installed in, what the person may do on GitHub, and the
scope. The App's permissions are the ceiling. When people should get less than the App has,
say so in the sets' scopes, or give signing in an App of its own.

```toml
[permission_sets.tot]
domains = ["github.com", "api.github.com"]
secrets = [
  { name = "github", scope = { repositories = "acme/tot", "permissions.contents" = "write", "permissions.pull_requests" = "write" } },
]
inject = [
  { secret = "github", domain = "api.github.com", header = "Authorization", format = "Bearer {value}" },
  { secret = "github", domain = "github.com", header = "Authorization", format = "Basic {basic:x-access-token}", when = "always" },
]
env = { GH_TOKEN = "mondenkind-injected" }
```

To give each environment of a person repositories of its own, write such a set for each and
let the person choose among them per environment: list them in their
`selectable_permission_sets`, and name one in an environment's `permission_sets`, or in its
VM's `mondenkind/permission-sets` annotation (`docs/kubevirt.md`). The same goes for a
`github-app`. Such a set writes its `inject` rules itself rather than including
`builtin:github`, whose `github` comes without a scope: a set lends a secret with one scope.

A sign-in is never handed out: `secret get` refuses it, whatever the scope. Its tokens are
only put into requests, by the sets that inject it.

Tokens are cached until shortly before they expire, which is at most the eight hours of the
user token they are made from, and never written anywhere. Only the App the person signed
in through is ever sent their tokens, and only while its secret is still that App, the same
client ID on the same GitHub. An App secret removed, or replaced by another App's, stops the
sign-ins made through it from being used, and nothing of theirs goes to the other App. They
work again once that App is back under the name, or after signing in again.

For one GitHub, give an environment either a `github-app` or a `github-user`, not both: they
go into the same header of the same hosts, and only one of them would be used.

### Ending a sign-in

`mondenkind user secret rm github` forgets the sign-in and ends it on GitHub:

```
forgot user:alice/github; the sign-in is ended on GitHub
```

GitHub has no way to revoke a refresh token itself. ProxyBox uses it up instead, by
renewing it once, which ends it and every user token made from it so far. Then it revokes
the token that renewal gave, and those it had cached, with the App's client secret, and
drops the new refresh token unstored. Nothing ProxyBox ever wrote down works any more,
backups of its database included. The answer says how it went:

- `ended`: no token of the sign-in works.
- `lapsing`: the refresh token is used up, but a user token could not be revoked, most often
  because the App's secret was removed first. It lapses within eight hours.
- `alive`: the refresh token could not be used up (GitHub did not answer, say) and may still
  work. The answer points to the page where the person can revoke the App on GitHub,
  `https://github.com/settings/apps/authorizations`.

So remove sign-ins before the App they were made through. A sign-in replaced by signing in
again is ended the same way. People can also revoke the App on GitHub themselves, which ends
every sign-in of theirs made through it.

## PagerDuty

A PagerDuty Scoped OAuth App gives two kinds of token with one client ID and one client
secret: the App's own, which acts as the App in the account that registered it, and a
person's, who signs in through the App and whose token acts as them. ProxyBox gets both and
puts them into requests to PagerDuty's REST API; the environment sees neither. Two kinds of
secret take part:

- `pagerduty-app`: the App. Its value is the client secret; it says the client ID, the
  account, and the permissions the App was given. A set that lends it gets the App's own
  tokens. People sign in through it as well, when it says where PagerDuty sends them back
  (`redirect_uri`).
- `pagerduty-user`: a person's sign-in. Signing in makes it, as the person's own secret; it
  is never stored by hand nor declared in the definitions. It holds the refresh token
  PagerDuty gave, sealed like any stored value, and which App of which account it came
  through.

Neither is ever handed out: `secret get` and `secret exec` refuse them, and neither can be
`readable`. Their tokens only go into requests. The Events API (`events.pagerduty.com`),
which takes a routing key rather than a token, is not covered; a routing key is an `opaque`
secret.

### The App

On PagerDuty, as an administrator of the account (Integrations, App Registration):

1. Register a new App with OAuth 2.0, and choose Scoped OAuth for its authorization.
2. Give it the permission scopes its tokens may ever need, and no more (`incidents.read`,
   `services.read`, …): no token of the App, the App's own or a person's, goes beyond
   them.
3. For people to sign in, add a redirect URL: `http://127.0.0.1:<port>/<path>` (or
   `http://localhost:…`), where the person's CLI waits on that port, such as
   `http://127.0.0.1:8765/callback`. PagerDuty takes back only the exact URL, port included,
   so pick a port that is free on people's machines. An `https://` URL works as well; the
   address the browser is sent to is then pasted, within the 30 seconds PagerDuty's code
   lasts.
4. Copy the client ID and the client secret.

Then keep it, as yourself or for a group:

```sh
cat > app.json <<'EOF'
{
  "client_id": "90b153bf-cfeb-4837-8b6a-864b7ff85656",
  "subdomain": "acme",
  "scopes": ["incidents.read", "services.read"],
  "redirect_uri": "http://127.0.0.1:8765/callback"
}
EOF
mondenkind user secret put pagerduty --owner group:sre \
  --kind pagerduty-app --config app.json --value-file client-secret.txt
```

or in the definitions:

```toml
[groups.sre.secrets.pagerduty]
kind = "pagerduty-app"
file = "/etc/mondenkind/secrets/sre/pagerduty" # the client secret
client_id = "90b153bf-cfeb-4837-8b6a-864b7ff85656"
subdomain = "acme" # of acme.pagerduty.com
region = "us" # us (the default) or eu
scopes = ["incidents.read", "services.read"] # the App's permission scopes
redirect_uri = "http://127.0.0.1:8765/callback" # optional: for people to sign in
```

- `subdomain` and `scopes` are needed. `scopes` lists the App's permission scopes as
  PagerDuty names them; it is the most any token asks for. `openid` and
  `as_account-<region>.<subdomain>` are ProxyBox's to ask for, and are refused there.
- `region` is where the account lives: `us`, or `eu` for an account in PagerDuty's EU
  service region.
- Without `redirect_uri` nobody signs in through the App; its own tokens work all the same.

### The App's own tokens

A set that lends a `pagerduty-app` puts the App's token into the requests, as the App, in
the account it belongs to. ProxyBox asks PagerDuty for it with the client credentials grant,
for the App's account (`as_account-us.acme`) and the App's `scopes`, or fewer where the set's
scope says:

```toml
[permission_sets.incidents]
domains = ["api.pagerduty.com"]
secrets = [{ name = "pagerduty", scope = { scopes = "incidents.read" } }]
inject = [
  { secret = "pagerduty", domain = "api.pagerduty.com", header = "Authorization", format = "Bearer {value}" },
]
```

- `scopes` in a scope lists permission scopes, comma separated, all among the App's. One
  that is not is refused when the definitions are applied or the request is made.
- PagerDuty answers a scope it does not grant by leaving it out, without an error. So
  ProxyBox uses a token only when PagerDuty's answer holds the App's account and every scope
  asked for; otherwise the request fails (`502`), saying what was left out. A scope left out
  most often means the App was not given it on PagerDuty; the account left out, that the
  App's `subdomain` or `region` is not the App's.
- A token is kept in memory alone, for the secret and the scopes asked for, until five
  minutes before it expires (PagerDuty's tokens last a day), and made once for requests that
  need it at the same time. An App stored again, or whose client ID, account or region
  changes, does not get the tokens made before.

### Signing in

```sh
mondenkind user pagerduty login --app group:sre/pagerduty
# mondenkind: sign in in the browser; if none opens, open
#   https://identity.pagerduty.com/oauth/authorize?...
# signed in as alice@example.com on acme; stored user:alice/pagerduty
```

- Anyone signs in through an App they keep or a group of theirs keeps, if the App has a
  `redirect_uri`, in their own browser. Signing in goes through no Slack approval; what an
  environment gets of it is decided by the sets, as for any secret.
- Where the App's redirect URL is this machine's loopback, the CLI waits on its port. One
  that another program holds is said, and the sign-in ends; stop that program, or use
  `--no-browser`. With `--no-browser`, or an `https://` redirect URL, the address the
  browser is sent to is pasted instead: quickly, as PagerDuty's code lasts 30 seconds.
- The sign-in asks for the App's `scopes`, and `openid` to know who signs in. `--scope`
  asks for fewer (given more than once), each among the App's: one that is not is refused
  before PagerDuty is asked. `--readonly` asks only for those that read (`….read`). What
  PagerDuty does not allow is said, and the sign-in is kept without it.
- Who signed in is read from the ID token PagerDuty gives with the tokens, over TLS, from
  PagerDuty itself: it must be PagerDuty's (its `iss` is
  `https://app.pagerduty.com/global/oauth/anonymous`, as PagerDuty's discovery document
  says), for the App's client ID, of the App's account (`subdomain`), in the App's region. A
  sign-in to another account, or one PagerDuty gives no ID token or no refresh token for, is
  not stored.
- The sign-in is stored as `user:<them>/pagerduty`, the name `builtin:pagerduty` uses;
  `--name` picks another. A name that holds another kind of secret is left alone. Signing in
  again under the name replaces the sign-in; one person may keep several, through one App
  or several. `mondenkind user secret list` shows who signed in on which account
  (`alice@example.com on acme`).
- A sign-in waits for its code ten minutes at most, and a person has three at most waiting
  at once.

The refresh token never passes through the CLI: ProxyBox trades the code for tokens itself,
with the client secret and the PKCE verifier it kept.

With a set naming the sign-in, the person's environments get an access token acting as them.
It is kept in memory alone and renewed from the refresh token once less than five minutes of
it remain; PagerDuty gives a new refresh token with it, which takes the stored one's place.
Each time it stores a new refresh token, ProxyBox's log says so at `info` (`refresh token
renewed`), with the secret and who signed in, never the token. A sign-in takes no scope: it
does what the person allowed, at most the App's scopes, and the sets' `http` narrows the
requests.

Nothing renews a sign-in in the background: PagerDuty ends one left unused for 30 days, or a
year after signing in, and every sign-in through an App whose tokens are revoked (Revoke All
Tokens). PagerDuty does not say which of these ended it. The next request that needs a new
access token fails (`502`), saying that PagerDuty no longer accepts the sign-in, which was
revoked or has expired, and giving the command that signs in again as before: through the
same App, for the scopes PagerDuty allowed, and with `--name` where the sign-in is stored
under a name other than `pagerduty`:

```sh
mondenkind user pagerduty login --app group:sre/pagerduty --scope incidents.read
```

Where PagerDuty allowed the sign-in no scope, the command has `--scope <scope>` for the
person to fill in.

Only the App the person signed in through is ever sent their tokens, and only while its
secret is still that App: the same client ID, account and region. An App secret removed, or
replaced by another App's, stops the sign-ins made through it from being used. A request
with one says so, and to sign in again through an App of the person's choosing
(`--app <owner/name>`).

### When PagerDuty refuses a token

PagerDuty has no way to revoke a token but the App's **Revoke All Tokens**, after which a
kept token would be refused until it expired, a day later. So when PagerDuty answers a
request with `401`, the token ProxyBox put in is dropped, and the next request gets a new
one. The `401` goes back to the environment as it came, and the request is not sent again.
A secret's token is dropped once a minute at most, so that a token PagerDuty keeps refusing
is not made anew on every request.

Revoke All Tokens ends the sign-ins through the App too. While ProxyBox still keeps an
access token for one, requests with it get PagerDuty's `401` as above. Once that token is
dropped, the next request has ProxyBox try the refresh token; PagerDuty refuses it, and that
request fails, saying to sign in again.

### Ending a sign-in

`mondenkind user secret rm pagerduty` forgets the refresh token and the token ProxyBox kept:

```
forgot user:alice/pagerduty and the tokens ProxyBox kept of it; PagerDuty has no way to revoke a token, ...
```

PagerDuty cannot revoke a token, so nothing ends on PagerDuty: the answer's `sign_in.state`
is `lapsing`. The access tokens PagerDuty already gave lapse within a day. To end them now,
use Revoke All Tokens in the App's settings on PagerDuty, which ends every token of the App,
everyone's. The refresh token never left ProxyBox, so the one forgotten is nowhere else.

Sets that name the sign-in still name it. Requests it would be put into fail (`502`), saying
that neither the definitions nor its owner hold the secret, and that the owner signs in again
if it was a sign-in, or otherwise stores one. Once the secret is gone, ProxyBox no longer
knows what kind it was, so the same is said of any secret removed or never stored.

### Putting them into requests

`builtin:pagerduty` puts the owner's `pagerduty` secret into requests to
`api.pagerduty.com` and `api.eu.pagerduty.com`, and gives tools the placeholder,
`PAGERDUTY_TOKEN=mondenkind-injected`. A user who keeps the name has their sign-in used, a
group that keeps it the App's own token ([builtin-sets.md](builtin-sets.md)).

- Tools written for API keys send `Authorization: Token token=<key>`. Given the placeholder
  as the key, they work: the placeholder is found wherever it stands in the header, and the
  header is replaced whole with `Bearer <token>`.
- One token serves both regions' hosts: either is PagerDuty's, and a host ProxyBox injects
  into takes no credential of the environment's own, so no other account's credential can be
  used there.
- `identity.pagerduty.com`, where tokens are made, is ProxyBox's to call; environments are
  not given it.
- To use both in one environment, a person's sign-in and a group's App, write the sets
  yourself, and have one of the two answer to a name (`placeholder =
  "mondenkind-injected:user"`, [below](#injecting-them-into-requests)).

## Google as a person: signing in

People sign in to Google, and their environments use Google's APIs and Workspace's MCP
servers as them, through a Google OAuth client, the way a GitHub sign-in goes through an App.
Two kinds of secret take part:

- `google-oauth-client`: the client people sign in through. Its value is the client secret;
  it says its `client_id`. Any principal may keep one, a group for its members say. No set
  lends it, and it is never readable.
- `google-user`: a person's sign-in. Signing in makes it, as the person's own secret; it is
  never stored by hand nor declared in the definitions. It holds the refresh token Google
  gave, sealed like any stored value, the client it came through, who signed in (Google's
  `sub` and the address) and the scopes they allowed.

### Agents and Google's MCP servers

Google's Workspace AI Tools Addendum, in force from 1 February 2027, has AI agents, and the
tools they run, reach Workspace data through Google's MCP servers and not around them; an
agent that calls the REST APIs directly is held to a lower quota. That binds agents, not
ProxyBox: environments are used by people too, and ProxyBox puts a sign-in wherever the sets
say, REST and MCP alike. Which sets an agent holds is the deployment's choice. Give agents
the MCP sets (`builtin:google-gmail` and the others, [below](#sets-for-it)), and keep
`builtin:google-apis` for people's tools.

### The client

In the Google Auth Platform of a Cloud project:

- create a client of type **Desktop app**: the person's CLI takes Google's redirect on
  127.0.0.1;
- turn on **Use this client for an AI-powered agent**. Workspace's MCP servers refuse the
  tokens of a client without it (`invalid token`); it grants nothing more;
- choose its audience:
  - one person with a personal Gmail account: user type **Personal**, the client kept as
    `user:<them>`. It needs no verification, and is not held to the seven days a sign-in
    lasts in an External app that is still in Testing;
  - the people of a Google Workspace organization: user type **Internal**, made by an
    administrator in the organization's project, kept by a group (or in the definitions)
    its members draw on.

  Several personal Gmail accounts on one client is not what this is made for.
- use the Cloud project for mondenkind alone. Google keeps one grant for a person and a
  project, whichever of the project's clients they signed in through, and ending one
  sign-in ends it whole, the tokens of every client of the project
  ([below](#ending-a-google-sign-in)). Another tool signing in through a client of the same
  project would lose its sign-ins with it.

Then keep it, as yourself or for a group of yours:

```sh
echo '{ "client_id": "1234-xxxx.apps.googleusercontent.com" }' > client.json
mondenkind user secret put google-login --kind google-oauth-client \
  --config client.json --value-file client-secret.txt
```

or in the definitions:

```toml
[groups.staff.secrets.google-login]
kind = "google-oauth-client"
file = "/etc/mondenkind/secrets/staff/google-login" # the client secret
client_id = "1234-xxxx.apps.googleusercontent.com"
```

A client ID must be in the form Google gives a Desktop app's,
`<project number>-<letters>.apps.googleusercontent.com`. One that is not is refused, and the
error does not repeat it, in case it is the client secret pasted in the wrong place.

### Signing in

```sh
mondenkind user google login --client group:staff/google-login --server gmail --server calendar
# the browser opens Google's sign-in; once the person consents:
# signed in as alice@example.com; stored user:alice/google
```

- Anyone signs in through a client they keep or a group of theirs keeps. The CLI waits on
  127.0.0.1 for Google to send the browser back and hands ProxyBox the code, which ProxyBox
  trades for tokens with the client secret and PKCE. The refresh token never passes through
  the CLI. A code is taken once, from whoever started the sign-in, with the sign-in's
  `state`.
- `--server <product>` asks for what that Workspace MCP server needs, as Google's guides list
  it: `gmail`, `calendar`, `drive`, `docs`, `sheets`, `slides`, `chat`, `tasks`, `people`.
  `--scope gmail.send` asks for one scope (short for
  `https://www.googleapis.com/auth/gmail.send`; a scope written out works too), and may be
  given more than once. `--readonly` asks only for scopes that read, and refuses a `--scope`
  not known to only read. `openid` and `email` are always asked for besides, to know who
  signed in.
- What the sign-in may do is what the person allowed on the consent screen. A scope left out
  there is not stored, and the CLI says which ones were left out.
- `--no-browser`, for a machine without one: the CLI prints the address to sign in at, binds
  nothing, and reads back the address the browser ends up at, which does not load.
- The sign-in is stored as `user:<them>/google`, the name the built-in sets use; `--name`
  picks another. A name that holds another kind of secret is left alone.
- `mondenkind user secret list` shows it as a `google-user`, with who and what:
  `alice@example.com (gmail.readonly, calendar.events.readonly, …)`.
- One sign-in per Google account and Cloud project, Google keeping one grant for the two: the
  same account through a client of the same project under a second name is refused. Use the
  one kept, or remove it first. ProxyBox knows a client's project by the number its client
  ID starts with (`1234-….apps.googleusercontent.com` is of project 1234).
- A sign-in waits ten minutes for its code, three at a time per person. Google's errors are
  said as Google gave them.
- On the audit trail as any stored secret: `secret.stored`.

### Its tokens

- When a request needs one, ProxyBox makes an access token from the refresh token. It lasts
  an hour and is kept in memory alone, until shortly before it expires.
- It goes into requests where the sets say, as any secret does: into REST APIs through the
  intercepting proxy, into MCP servers through the relay. A sign-in takes no scope; a set
  narrows what it lets through with its `http` (methods and paths) or its `mcp` tools.
- Tools that insist on a token get the placeholder, `mondenkind-injected`, which ProxyBox
  replaces.
- A sign-in is never handed out: `secret get` refuses it.
- Its tokens are made and sent only while the client signed in through is still that client.
  A client secret removed, or replaced by another client's, stops the sign-ins made through
  it.
- A sign-in the person revoked, or that lapsed, says so when it is used, and asks to sign in
  again with `mondenkind user google login`.

### Sets for it

`builtin:google-apis` puts the sign-in into Workspace's REST APIs, for people's tools:
`gmail`, `docs`, `sheets`, `slides`, `chat`, `people` and `tasks.googleapis.com`, and on
`www.googleapis.com`, which Cloud Storage shares, only Drive, Calendar, Gmail and Tasks
(`/drive/**`, `/upload/drive/**`, `/batch/drive/**`, `/calendar/**`, `/batch/calendar/**`,
`/gmail/**`, `/upload/gmail/**`, `/tasks/**`). Tools send `Authorization: Bearer
mondenkind-injected`.

`builtin:google-gmail`, `-calendar`, `-drive`, `-docs`, `-sheets`, `-slides`, `-chat`,
`-tasks` and `-people` each lend one of Google's MCP servers, `google-<product>`, with every
tool, and put the sign-in into it. A set of the definitions names the same server to lend
fewer tools:

```toml
[permission_sets.mail-read]
mcp = [{ server = "google-gmail", tools = ["search_threads", "get_thread"] }]
secrets = ["google"]
inject = [
  { secret = "google", domain = "gmailmcp.googleapis.com", header = "Authorization", format = "Bearer {value}" },
]
```

`token` names another sign-in: `{ set = "builtin:google-gmail", with = { token = "google-work" } }`.

Google's servers ask the person to confirm heavy operations (sending, sharing, deleting)
through MCP's form elicitation. For an MCP host that does not support elicitation, Google
serves `/mcp/v1self` beside `/mcp/v1`, with only the tools that do without it; People's
server uses no elicitation and has none. Declare it as a server of your own, under a name of
your own:

```toml
[mcp_servers.gmail-self]
url = "https://gmailmcp.googleapis.com/mcp/v1self"
```

### With GCP's pinned credentials

Where `gcp_hosts` pins Google's credentials ([gcp.md](gcp.md#pinned-credentials)), a request
whose `Authorization` ProxyBox fills with a `google-user`, chosen over every other secret
and token that wanted the header, is not held to the pinning: what goes to Google is then
ProxyBox's own credential, not one brought in from elsewhere. That does not hold on
`sts.googleapis.com`, `oauth2.googleapis.com` and `iamcredentials.googleapis.com`, where
Google's credentials are made from others.

### Ending a Google sign-in

`mondenkind user secret rm google` forgets the sign-in, revokes its refresh token at Google
and drops the access token kept for it:

```
forgot user:alice/google; the sign-in is ended on Google
```

- Google's revocation ends the whole grant of the account and the Cloud project: every token
  of every client of the project. That is why one sign-in is kept per account and project,
  and why it is done while no sign-in through a client of the project is trading its code:
  none of the same grant is stored only to be ended with it.
- Signing in again under the name ends the sign-in stored there. One through a client of the
  same project shares the new one's grant: it is ended when the new one starts, before the
  browser goes to Google, and forgotten here however that went; should the new sign-in go no
  further, there is none. One of another grant (another project, or another account stored
  under the name meanwhile) is ended once the new one is stored, unless a sign-in of its
  grant is kept by then. The CLI says which, and how it went: both, when one was ended at
  the start and another once the new one was stored.
- How it went is one of two. `ended`: Google revoked it, or had already. `alive`: it could
  not be revoked (Google did not answer, say) and may still work; the answer points to
  `https://myaccount.google.com/permissions`, where the person can remove the project's
  access themselves.

So remove sign-ins before the client they were made through.

## Slack as a person: signing in

People sign in to Slack through a Slack app, and their environments call Slack's Web API as
them, with the user token (`xoxp-…`) Slack gives the app for them. The app is not the one
that sends approvals ([slack.md](slack.md)), whose bot token is ProxyBox's own: it is one
whose only use is for people to sign in through. Two kinds of secret take part:

- `slack-oauth-app`: the app. Its value is the client secret; it says the `client_id`, the
  user scopes people sign in for, and the redirect URL. Any principal may keep one, a group
  for its members say. No set lends it, and it is never readable.
- `slack-user`: a person's sign-in. Signing in makes it, as the person's own secret; it is
  never stored by hand nor declared in the definitions. It holds the user token Slack gave,
  or, where the app has token rotation on, the refresh token, sealed like any stored value;
  and the app it came through, who signed in (their user ID, and the workspace or
  organization) and the scopes they allowed.

Neither is ever handed out: `secret get` and `secret exec` refuse them. A bot token
(`xoxb-…`), or a user token got some other way, is stored as an `opaque` secret.

### The app

On https://api.slack.com/apps, **Create New App** (from scratch), in the workspace people
are to sign in to:

1. On **OAuth & Permissions**, add a redirect URL, which ProxyBox requires to be an
   `https://` address, such as `https://example.com/slack/callback`. Nothing has to answer
   there: Slack sends the browser to it with a code, and the person pastes the address the
   browser ended up at. ProxyBox's sign-in is the app's own, with the client secret, and
   uses no PKCE.
2. Under **User Token Scopes**, add the scopes people's tokens may ever need (`search:read`,
   `channels:history`, `chat:write`, …). No bot scope is needed: a sign-in asks for none.
3. For people of other workspaces to sign in, turn on public distribution under **Manage
   Distribution**; within one workspace it is not needed. A workspace that approves apps has
   an admin approve it first.
4. Copy the client ID and the client secret from **Basic Information**.

Token rotation (**OAuth & Permissions** → **Advanced token security via token rotation**)
may be on or off; [its tokens](#a-slack-sign-ins-tokens) says what changes. Slack does not
let it be turned off again.

Then keep it, as yourself or for a group:

```sh
cat > app.json <<'EOF'
{
  "client_id": "33336676.569200954261",
  "scopes": ["search:read", "channels:history", "users:read"],
  "redirect_uri": "https://example.com/slack/callback"
}
EOF
mondenkind user secret put slack-login --owner group:staff \
  --kind slack-oauth-app --config app.json --value-file client-secret.txt
```

or in the definitions:

```toml
[groups.staff.secrets.slack-login]
kind = "slack-oauth-app"
file = "/etc/mondenkind/secrets/staff/slack-login" # the client secret
client_id = "33336676.569200954261"
scopes = ["search:read", "channels:history", "users:read"] # user scopes
redirect_uri = "https://example.com/slack/callback"
team = "T0123ABCDE" # optional: sign-ins to this workspace (T…) or organization (E…) alone
```

- `client_id`, `scopes` and `redirect_uri` are needed. `scopes` lists user scopes as Slack
  names them: a sign-in is kept with no more than these ([below](#signing-in-to-slack)).
  `redirect_uri` is one of the app's redirect URLs on Slack, exactly.
- With `team`, Slack's page opens on that workspace or organization, and a sign-in to any
  other is not kept: its token is revoked.

### Signing in to Slack

```sh
mondenkind user slack login --app group:staff/slack-login
# mondenkind: open this address in a browser and sign in:
#   https://slack.com/oauth/v2/authorize?...
# Slack then sends the browser to https://example.com/slack/callback?…, which may not load; that is expected.
# Paste that address here (Slack's code lasts 10 minutes):
https://example.com/slack/callback?code=...&state=...
# signed in as U0123ABCDE on Acme; stored user:alice/slack
```

- Anyone signs in through an app they keep or a group of theirs keeps, in their own browser,
  which the CLI opens; `--no-browser` only prints the address. Signing in goes through no
  approval; what an environment gets of it is decided by the sets, as for any secret.
- The CLI hands ProxyBox the code in the pasted address, and ProxyBox trades it for the token
  with the client secret (`oauth.v2.access`). No token passes through the CLI. A code is
  taken once, from whoever started the sign-in, with the sign-in's `state`.
- The sign-in asks for the app's `scopes`, as user scopes. `--scope` asks for fewer (given
  more than once), each among the app's: one that is not is refused before Slack is asked.
  What Slack did not give is said, and the sign-in is kept without it.
- Slack's user token keeps every scope the person allowed the app before, and adds those
  asked for now: `--scope` asks for no less than was allowed then, and takes nothing away.
  What Slack gives besides, among the app's `scopes`, is kept, and the CLI says so, with
  what the sign-in may do:

  ```
  mondenkind: Slack gave files:read besides, which the person allowed the app before and Slack keeps; the sign-in may do search:read, files:read
  ```
- A sign-in Slack gives a scope the app's `scopes` do not list, one allowed before the app's
  definition dropped it say, is not kept: a sign-in is kept with no more than the app's
  `scopes`. The failure names the scopes, and the way out: add them to the app's `scopes`,
  or end the person's authorization of the app and sign in again. How to end it depends on
  token rotation:
  - Without it, the token Slack gave is revoked, which usually ends that authorization, so
    signing in again is enough. Where a secret of the person's holds that very token, it is
    not revoked, and the failure names that secret. When it is a sign-in, removing it first
    (`mondenkind user secret rm`) revokes the token. When it is a value stored by hand,
    removing it revokes nothing: the person removes the app from their account on Slack, as
    with token rotation, and the failure says so.
  - With it, revoking a token ends that token alone, and the authorization keeps the scopes
    allowed before. The person removes the app from their account on Slack, then signs in
    again. That ends every token of theirs the app has, other sign-ins of theirs through it
    among them, which are to be signed in again too.

  When the token Slack gave cannot be revoked (Slack did not answer, say), the failure says
  so: it may still work, held by nobody, until the app is removed from the person's account
  on Slack. The same is said of any sign-in not kept.
- A sign-in Slack gives without saying its scopes is not kept either, and its token is
  revoked: it could not be held to the app's.
- The app's `scopes` are checked when signing in, and only then. Narrowing them later does
  not reach the sign-ins stored before, which keep what they had until they are removed or
  signed in again.
- The sign-in is stored as `user:<them>/slack`, the name `builtin:slack` uses; `--name` picks
  another. A name that holds another kind of secret is left alone. Signing in again under
  the name replaces the sign-in, which is then ended ([below](#ending-a-slack-sign-in)).
  `mondenkind user secret list` shows who signed in where (`U0123ABCDE on Acme`).
- A sign-in waits ten minutes for its code, three at a time per person.
- Slack's errors are said by the names Slack's documents give them (`access_denied` when
  the person cancelled, `invalid_code`), and nothing else of Slack's answers: an answer may
  hold what was sent to Slack, the client secret or a token. An error of another name, or an
  HTTP error, is said without what came with it (`Slack answered 502`). So are the errors
  requests get when a token cannot be made, and ProxyBox's log.
- On the audit trail as any stored secret: `secret.stored`.

### A Slack sign-in's tokens

- Without token rotation, the user token Slack gave is stored, and lasts until it is
  revoked. It goes into requests as it is; the app is not needed for that, and removing or
  replacing the app does not stop the sign-ins made through it. A token Slack no longer
  takes is answered by Slack (`{"ok": false, "error": "token_revoked"}`), passed back as it
  came: sign in again.
- With token rotation, the refresh token is stored. When a request needs one, ProxyBox makes
  a user token from it, which lasts twelve hours and is kept in memory alone, until five
  minutes before it expires. Slack's refresh tokens serve once: the new one Slack gives with
  each user token takes the stored one's place (`refresh token renewed` in ProxyBox's log, at
  `info`).
  - Tokens are made, and the one kept goes into requests, only while the app signed in
    through is still that app: one removed, or replaced by another app's, stops the sign-ins
    made through it at once, and a token made while it went is not used.
  - A sign-in Slack no longer accepts fails the request (`502`), saying to sign in again,
    and how (`mondenkind user slack login --app group:staff/slack-login`).
  - A refresh token Slack answers `invalid_auth` is not said to have ended: Slack answers a
    request from an address it does not take that way as well. The failure names
    `invalid_auth`, and how to sign in again should the sign-in have ended.
- A sign-in takes no scope: it does what the person allowed, at most the app's scopes when
  they signed in, and the sets' `http` narrows the requests.
- The token acts as the person: what they may read and post in Slack, the environment may,
  within the scopes. Lend the sign-in only to environments that are to.

### Ending a Slack sign-in

`mondenkind user secret rm slack` forgets the sign-in and revokes its user token at Slack
(`auth.revoke`):

```
forgot user:alice/slack; the sign-in is ended on Slack
```

- Slack may give a person the same user token again when they sign in again through the
  app. A token another secret of the person's holds, a sign-in kept under another name or a
  value stored by hand, is not revoked: the answer says which secret still serves. When it
  is a sign-in, removing that one too revokes the token. Removing a value stored by hand
  revokes nothing, so the answer names the value before any sign-in that holds the token
  too, and says to remove the app from the person's account on Slack:

  ```
  forgot user:alice/slack; the sign-in is not ended on Slack: user:alice/token holds the same user token, and still serves: it is no sign-in, and removing it revokes nothing; to end the token, remove the app from the person's account on Slack
  ```
- Without token rotation, revoking a token usually ends the person's authorization of the
  app, as Slack's documents say, and with it every token of it. So removing a sign-in when
  another of the same authorization (the same person, through the same app, in the same
  workspace) is kept with a token of its own revokes it all the same, and says that the
  other may stop working:

  ```
  forgot user:alice/slack; the sign-in is ended on Slack; revoking it usually ends the person's authorization of the app, which user:alice/slack-old is of too: should that one stop working, sign in again
  ```
- A sign-in replaced, by signing in again under the name or by `mondenkind user secret put`
  over it, is ended once what replaces it is stored, and the CLI says how that went. Two
  are not ended:
  - One whose very token is held by what replaces it.
  - One without token rotation, replaced by a sign-in of its authorization that has none
    either: revoking it would end that one too. It goes when that one is ended, and the CLI
    says so.

  A sign-in with token rotation replacing one without does not spare it, as when the app
  gets token rotation on and everyone signs in again: ending the new one later revokes only
  the user token it keeps. The token replaced is revoked, and the CLI says to sign in again
  should the new sign-in stop working: Slack's documents do not say whether it does. Another
  sign-in kept of its authorization does not spare it either: it is revoked, and the CLI
  says that the other may stop working, as when a sign-in is removed. A sign-in not kept (to
  another workspace than the app's `team`, say) has its token revoked on the same terms.
- With token rotation, the refresh token is forgotten, and so is the user token ProxyBox
  kept, which is revoked; one made before it lapses within twelve hours. Revoking one token
  of an app with token rotation ends that token alone:

  ```
  forgot user:alice/slack; the sign-in is forgotten: the refresh token, which never left ProxyBox, is forgotten, and the user token ProxyBox kept is revoked, and one Slack made before it lapses within 12 hours
  ```
- When Slack does not revoke the token, or cannot be reached, it is said: the token may still
  work until the person removes the app from their account on Slack. `invalid_auth` is one
  of these, which Slack answers a token from an address it does not take as well as one
  that works no more.

### Putting it into requests

`builtin:slack` puts the owner's `slack` secret into requests to `slack.com` under `/api/**`
(the Web API) and, fetching (`GET`, `HEAD`), to `files.slack.com` under `/files-pri/**` and
`/files-tmb/**` (files people shared, and their thumbnails), as `Authorization: Bearer
<token>`, and gives tools the placeholder, `SLACK_TOKEN=mondenkind-injected`
([builtin-sets.md](builtin-sets.md#slack)). A user who keeps the name has their sign-in used;
a group or user that stored an `opaque` token under it, that token.

- The token goes there alone, whatever another set opens on the two hosts: a request
  elsewhere on them that carries the placeholder is refused.
- Uploads (`POST` to `files.slack.com/upload/v1/**`, the address `files.getUploadURLExternal`
  gives) go through without the token, which Slack does not need there: one that carries the
  placeholder is refused.
- Tools send the placeholder as `Authorization: Bearer $SLACK_TOKEN`. Slack takes the token
  in a form's `token` field as well, but ProxyBox looks for the placeholder only in headers:
  sent there, it reaches Slack as it is, and Slack refuses it.
- To use both in one environment, a person's sign-in and a bot's token, write the sets
  yourself, and have one of the two answer to a name (`placeholder =
  "mondenkind-injected:user"`, [below](#injecting-them-into-requests)).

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
  { secret = "github-token", domain = "github.com", header = "Authorization", format = "Basic {basic:x-access-token}", when = "always" },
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
- `when` says which requests get it. `placeholder`, the default, follows the client: only a
  request whose header carries `mondenkind-injected` in the clear (`Bearer
  mondenkind-injected`, `token mondenkind-injected`, or by itself) is given the secret; a
  request without the header goes on without one.
  `always` adds or replaces the header on every request, for clients that cannot send one,
  such as git. The default keeps a credential from becoming ambient: a request made for
  other reasons does not acquire one. That matters most for credentials whose use is
  restricted, such as a subscription's ([claude-code.md](claude-code.md)).
- A host ProxyBox injects into is used with those credentials and no others: a request that
  brings a credential of its own is refused (`403`, and the env-log says to send the
  placeholder), unless an `always` injection replaces that header anyway. That covers the
  injected headers, where every value must be the placeholder, and the usual credential
  headers (`Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`,
  `X-Access-Token`, `X-Goog-Api-Key`, `X-Amz-Security-Token`), which are refused whatever they
  say. Otherwise the environment could use the host under another account, which the grant
  was not given for, and carry data out that way. Credentials in query strings or request
  bodies are not looked for.
- HTTP Basic is not looked into. Its credential is a user name and a password, of which a
  placeholder would be one and say nothing of the other, and the colon between them is the
  colon before a name. So a Basic credential is the client's own, whatever is in it, the
  placeholder included: replaced where an `always` injection fills that header, and refused
  where the secret waits to be asked for (`a credential in HTTP Basic`). A tool that can
  only send Basic (git, pip, `curl -u`) is served by an injection with `when = "always"`, as
  in the GitHub lines above; one that can send anything sends `Authorization: Bearer
  mondenkind-injected`.
- A request that asks with the placeholder where ProxyBox has nothing to put is refused as
  well (`403`), so that the placeholder does not go on to the origin as a credential. The
  env-log says which it was: `no credential for this method or path`, with the requests the
  header is filled for on that host; `no credential answers this placeholder`, with the
  ones that are answered; or that the placeholder is in a header ProxyBox does not fill
  there, with the ones it does. Where a set the environment may ask for has the credential,
  the env-log names the set. A request without the header goes on as it is.
- A header asks for one thing. What it carries is read over every value of it and every
  placeholder in each: placeholders that differ, or the placeholder beside a value without
  one, are answered by nothing, an `always` injection included (`a header that does not ask
  for one thing`). So a second value, or a second placeholder, does not turn a request that
  would be refused into one that is given something else.
- The same holds on a host ProxyBox looks into without holding any credential for it: a
  placeholder in one of the credential headers above is refused there too (`placeholder
  where ProxyBox holds no credential`). A placeholder passes unseen only where ProxyBox
  does not look: on a connection to a host allowed whole that nothing is injected into, and
  inside HTTP Basic. It is no secret, and the origin will refuse it.
- `paths` limits an injection to requests for those paths (`*` one segment, `**` any
  number, text around one `*` such as `*.git`), and on those paths it wins over an injection
  of the same header without paths.
  That is how two tokens share a host and a header: Slack's app token goes to
  `apps.connections.open`, its bot token everywhere else.

  ```toml
  inject = [
    { secret = "slack-bot", domain = "slack.com", header = "Authorization", format = "Bearer {value}" },
    { secret = "slack-app", domain = "slack.com", header = "Authorization", format = "Bearer {value}", paths = [
      "/api/apps.connections.open",
    ] },
  ]
  ```

- `methods` limits an injection to requests of those methods, written as in `http` rules: in
  any case, and `GET` does not take `HEAD` with it. That is how a token that only reads and
  one that writes share a host and a header:

  ```toml
  inject = [
    { secret = "tracker-read", domain = "api.tracker.example", header = "Authorization", format = "Bearer {value}", methods = [
      "GET",
      "HEAD",
    ] },
    { secret = "tracker-write", domain = "api.tracker.example", header = "Authorization", format = "Bearer {value}", methods = [
      "POST",
      "PATCH",
    ] },
  ]
  ```

  A request of a method neither is for gets nothing: it goes on without credentials when it
  brings none, and is refused when it asks for one. The two may as well sit in sets of their
  own, the one that writes in a set that is asked for and approved.
- Where several injections would fill one header of one request, the narrowest is used: one
  limited to paths before one for every path, and of two alike in that, one limited to
  methods before one for every method. So a token for everything can stand beside one for
  `POST`, and one for `POST` under `/admin/**` beside both. Where one is limited to paths
  alone and another to methods alone, the paths decide; write both limits on one of them
  rather than lean on that.
- `placeholder` has an injection answer to a name: `mondenkind-injected:<name>`, the name of
  letters, digits, `.`, `_` and `-`. That is how a request chooses among credentials that
  neither methods nor paths tell apart, a bot's token and a person's:

  ```toml
  [permission_sets.slack]
  secrets = ["slack-bot", "slack"]
  inject = [
    { secret = "slack-bot", domain = "slack.com", header = "Authorization", format = "Bearer {value}" },
    { secret = "slack", domain = "slack.com", header = "Authorization", format = "Bearer {value}", placeholder = "mondenkind-injected:user" },
  ]
  env = { SLACK_BOT_TOKEN = "mondenkind-injected", SLACK_USER_TOKEN = "mondenkind-injected:user" }
  ```

  Asked for by name, a credential is that one or none:

  | The header carries           | What goes to the origin                                        |
  | ---------------------------- | -------------------------------------------------------------- |
  | nothing                      | what an `always` injection puts in, else nothing               |
  | `mondenkind-injected`        | the secret of an injection without a name; refused without one |
  | `mondenkind-injected:<name>` | the secret of the injection of that name; refused without one  |
  | anything else                | what an `always` injection puts in its place; refused without  |

  So an injection without a name does not answer to a name, and neither does one for every
  request: a request that asks for the person's token is not sent on with the bot's because
  the environment does not hold the other, or misspelt it. The header is replaced whole,
  whatever else it holds beside the placeholder, and only injections the environment holds
  can be asked for. An injection with a name applies when asked and so takes no
  `when = "always"`; limits to `methods` and `paths` hold for it as for any. With a secret
  of GitHub's and no name of its own, an injection still reads a name that nothing answers
  to as the account ([above](#github-apps)). The MCP relay, whose requests are
  ProxyBox's own, says no name and gets none of these. A name is asked for in the clear, as
  the placeholder is: a tool that can only send HTTP Basic cannot ask by name, and where an
  `always` injection fills the header it is given that one, whatever its Basic credential
  holds.

Injection never widens access: a request gets the header only when some grant allows it.
And it takes looking inside the connection: a host that some grant injects into is
intercepted, even when another grant allows it whole, so tools in the environment must
trust ProxyBox's CA for those hosts: `mondenkind ca install`, then
`eval "$(mondenkind ca env)"` ([sandbox.md](sandbox.md) shows how the compose sandbox does
it at start). When two grants put different secrets into the same header of the same
request and neither is the narrower, the environment owner's secret wins, then the first by
name, and ProxyBox warns.

Injection also serves relayed MCP servers: the requests ProxyBox makes to a server's host
get the same headers ([mcp.md](mcp.md)).

`mondenkind secret list` shows where each secret is injected, as `-> api.github.com
Authorization`, with the methods and paths an injection is limited to (`-> api.tracker.example
Authorization GET,HEAD`) and the placeholder to send for one that answers to a name (`->
slack.com Authorization as mondenkind-injected:user`), and whether it is handed out at all
(`readable` or `not handed out`). A
secret that is not readable is only injected: `secret get` refuses it, and what tools
should be told instead is the placeholder in the set's `env`, below.

If the value cannot be read when a request comes in, the request fails with `502` and the
reason, rather than reaching the origin without credentials.

## Environment variables and git configuration

A set says how the environments holding it should see what it allows: the variables to set,
and git configuration to have. Values are literals, or one of the set's secrets:

```toml
[permission_sets.github]
secrets = ["github-token"]
inject = [
  { secret = "github-token", domain = "api.github.com", header = "Authorization", format = "Bearer {value}" },
]
env = { GH_TOKEN = "mondenkind-injected" } # a placeholder: the token itself never arrives
gitconfig = { "url.https://github.com/.insteadOf" = "git@github.com:" } # SSH remotes over HTTPS

[permission_sets.aws]
secrets = ["aws-key"]
env = { AWS_REGION = "ap-northeast-1" }
exec_env = { AWS_SECRET_ACCESS_KEY = { secret = "aws-key" } } # for `secret exec` alone
```

- `env` is a table of variable names. A string is the value; `{ secret = "name" }` is the
  value of the set's secret of that name, read when `mondenkind env` runs (and recorded, as
  any read).
- `exec_env` is written as `env` is, but its variables go only to a command run with
  `mondenkind secret exec --env NAME` ([below](#using-them-from-an-environment)), which
  names each. `mondenkind env`, `mondenkind watch` and the files it keeps never have them.
  Prefer it for a secret's value: one in `env` is in every process the shell starts.
- `gitconfig` is a table of `section.key` or `section.subsection.key` entries, as `git
  config` names them.
- A set that `includes` others has their entries too; its own win where they meet, and two
  included sets disagreeing on one entry is an error.

In the environment:

```sh
eval "$(mondenkind env)"               # ProxyBox's API and CA, then the sets': export lines
mondenkind env --dotenv                    # NAME='value' lines for a .env file
mondenkind env --dotenv --into ~/.hermes/.env   # kept in a block of the file; other lines stay
mondenkind gitconfig > ~/.config/mondenkind/gitconfig   # the sets' entries, in git's format
```

`mondenkind setup` has `~/.gitconfig` include that file, and runs `mondenkind watch` as
the user, which keeps both current: the variables in `/run/mondenkind/<uid>/env.sh`, which
every bash and zsh loads at start and again at a prompt after they changed, and in
`/run/mondenkind/<uid>/env` for systemd services (`EnvironmentFile=-/run/mondenkind/%U/env`,
which setup gives every service of the user's; read when the service starts), and the git
configuration, which git reads at every run. Both files are the user's alone (mode 0600,
on tmpfs). It asks with the `ETag` of the last answer and
reads a secret again only when that changed (a secret kept in a file counts, through a
keyed hash ProxyBox puts in the tag) or a token is about to expire, so the reads ProxyBox
records stay those that matter. `mondenkind request --wait` refreshes the files itself on
an approval. The API behind them is `GET /v1/env` and `GET /v1/gitconfig`.

## Using them from an environment

```sh
mondenkind secret list                 # every secret the environment may use, with its source
mondenkind secret get npm-token        # the value, of a readable secret
mondenkind secret exec --env NPM_TOKEN=npm-token -- npm publish   # a command, with the value
mondenkind secret exec --env AWS_SECRET_ACCESS_KEY -- aws s3 ls   # a variable of exec_env
```

`secret exec` runs the command after `--` with variables added to the environment it
inherits, and prints no value: the value reaches that command alone, not the shell, nor the
output an agent reads. Each `--env` gives one variable: `NAME=SECRET` a secret's value, named
as for `get`; `NAME` alone a variable the sets the environment holds declare in `exec_env`.
Every secret is read before the command starts, and recorded as `get`'s reads are; if one
cannot be read, nothing runs. The command takes the CLI's place, so its exit status and
signals are its own; one that cannot be started gives 127 (not found) or 126.

Only readable secrets are handed out, by `get` and `exec` alike. For one that is not,
ProxyBox answers `403` (`secret_not_readable`), and `mondenkind env-log` says where it is
injected instead.

The API behind this is `GET /v1/secrets`, `GET /v1/secrets/{name}` and `GET /v1/exec-env`.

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
Such an approval lends the secret while its owner is still one of the environment's
principals. Once the group is taken from the environment or from its owner, the approval
stays on record and lends nothing; and no approval follows an environment's name to another
owner (`docs/glossary.md`, "Permission request").

## Temporary secrets

An environment sometimes needs a credential nobody has lent it: an agent working on a Pulumi
stack needs a Pulumi token. It declares a **temporary secret** in a request, and the owner
gives the value, which approves the request:

```sh
# in the environment
mondenkind request --temporary-secret temporary-pulumi \
  --inject 'domain=api.pulumi.com,header=Authorization,format=token {value}' \
  --domain api.pulumi.com \
  --reason "pulumi up on stack dev needs a Pulumi token" --for 2h --wait

export PULUMI_ACCESS_TOKEN=mondenkind-injected # once approved; ProxyBox puts the real one in
pulumi up
```

```sh
# on the owner's device, on the tailnet (the user API)
mondenkind user secret fill <request-id> < token.txt
```

### What is declared

- **The name**, which begins with `temporary-`. That prefix is kept for temporary secrets:
  no definitions file declares such a secret, no set names one, `mondenkind user secret put`
  stores none, and `mondenkind request --secret` asks for none. So a temporary secret is never
  another secret, and no set or other request takes it to another environment.
- **How it is used**: put into requests (`--inject domain=HOST,header=NAME[,format=TEXT]`,
  repeatable), so that the environment never sees the value; read by the environment
  (`--readable`, for `mondenkind secret get` and `exec`); or both. The format says what the
  header carries, `{value}` standing for the secret, and is the value alone when left out.
  The kind is always `opaque`.
- **How long** (`--for`), which is needed. It is at most the shorter of two limits:
  `temporary_secret_max_duration` for the secret, and `default_max_duration` for the domains
  asked for beside it, where that is set. A declaration for longer is refused when it is made,
  even though `fill --for` could have shortened it.

  ```toml
  # proxybox.toml
  [requests]
  temporary_secret_max_duration = "24h" # the default
  default_max_duration = "2h" # with this, a declaration with a domain lasts 2h at most
  ```

- **What else the request asks for**: domains and HTTP access (`--domain`, `--read`) and
  nothing more, since giving the value approves the whole request. An injection widens no
  access, as a set's does not: the host is reached by a grant of its own, which is why the
  example asks for `--domain api.pulumi.com` too.

A declaration is refused when it is made, and nobody is asked, if:

- the name does not begin with `temporary-`, or another request of the same owner has it,
  still pending or approved and not expired. The name is the owner's once, and an approval
  keeps it until it expires even while its environment is gone, since the environment may
  come back to the approval;
- it says neither `--inject` nor `--readable`;
- `--for` is missing or longer than the limits above;
- it injects into a host not named in full (`*.` and `regex:` are refused), or into a header
  of a host that the environment already has a value put into, by a set or by a declaration
  it waits on;
- the request declares two temporary secrets, or asks for anything but domains and HTTP
  access beside one;
- ProxyBox has no `[secrets] key_file` to seal the value with.

### Giving the value

The value is given with `mondenkind user secret fill <request-id>`, from standard input or
`--value-file`, never from the command line, and never through Slack. Whoever approves for
the environment gives it: the owner, or a member of the group that owns it. One write seals
and stores the value and approves the request. The name is checked again then: a value is not
given while another request of the owner's, approved and not expired, has the name.

Before it reads the value, `fill` shows what the request declares: the environment, the
secret, where the value is sent (`SENT TO:` the host and the header, in bold on a terminal)
or that the environment reads it (`READ BY:`), the reason, how long, and what else the
request asks for. `--for` makes it last less than asked, never longer; it counts from when
the value is given. A value is given once: a wrong one is taken back by revoking the request,
and the environment declares again. A declaration nobody fills expires after
`pending_timeout`, as any request does.

Nothing else approves such a request. The user API's and the admin API's `approve` answer
`409 value_required` with the command to run, and Slack shows no button that approves it,
only the command and **Deny…** (`docs/slack.md`).

### Whose it is, and where it is used

The secret is the environment owner's (`user:alice/temporary-pulumi`), and the declaring
environment's alone: another environment, of the same owner too, neither uses it nor gets it
by asking. In the declaring environment it is used as any other secret: `secret list` shows
it as `temporary`, with the time it ends; ProxyBox puts it into requests as declared; and
`secret get` and `exec` hand it out only where it was declared readable
(`secret_not_readable` otherwise).

### When it is gone

ProxyBox keeps the value while the request is in force, and deletes it when the request
stops being so:

| What happens                                                                     | When the value goes                                                                  |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| The request expires                                                              | The grant ends at once; the value goes at ProxyBox's next sweep (every 30s) or start |
| The request is revoked (`mondenkind user request revoke`, the user or admin API) | In the same write                                                                    |
| The owner removes it (`mondenkind user secret rm temporary-pulumi`)              | The request is revoked, in the same write                                            |
| The environment gives it back (`mondenkind secret release temporary-pulumi`)     | In the same write; the request is `released`                                         |
| The environment is gone, or is another owner's                                   | When the definitions are applied; the approval stays on record                       |

Giving the request back by its id (`mondenkind requests release <id>`) deletes the value the
same way.

Deleting the row and overwriting where it was are two steps. The store has SQLite overwrite
what it deletes (`PRAGMA secure_delete`), but it writes ahead to a log (WAL): until the next
checkpoint, which SQLite makes on its own as the log grows, the database file may still hold
the page as it was before the deletion. The value there is sealed, as everywhere in the store.
The audit trail has `secret.stored` and `secret.deleted`, with the request and why
(`docs/audit.md`).

### Upgrading a ProxyBox from before temporary secrets

Names beginning with `temporary-` are temporary secrets' from schema 29 on. A store written by
an earlier version that uses one is not upgraded: ProxyBox does not start, and says where each
is: a secret the definitions declare, a secret a permission set names (by name, or in full
among its permissions), a secret an owner stored, or a request for such a secret that is
pending or in force.

The store is then left at schema 28, whichever version wrote it: the upgrades before that one
are made, and a version older than the one that uses schema 28 no longer opens it. With the
version that uses schema 28, the last before temporary secrets, rename the secrets (and the
sets and variables that name them), and revoke or deny the requests; then start the new
version. To be spared that step, look for such names with the version in use before
upgrading.

### Before giving a value

- **Where it goes is the environment's choice.** An injection sends the value to the host the
  environment named, and a host the agent controls would get the value as surely as if the
  value were read: a declaration that injects is, at worst, as strong as one that reads.
  Look at the host `fill` shows before giving the value. Since `*.` and `regex:` are refused,
  the host shown is the only one it goes to.
- **The reason is the environment's words.** It is shown as text, and may say anything. Give a
  token that does no more than the work needs, and is short-lived.
- **What was read may stay.** A value the environment read can outlive the request, as any
  value handed out can. Deleting it guarantees that ProxyBox hands it out no more and keeps it
  no longer, not that the environment has forgotten it. Injection, where it will do, leaves
  nothing to forget; the agent skill says to prefer it.

## What ProxyBox records

Every value handed out is recorded in the store (`secret_events`: environment, secret,
time), and logged at `info`. Injections are not recorded in the store, since the value
does not leave ProxyBox; each allowed request of an intercepted host is logged at `info`
with the secrets injected (`injected="user:alice/github-token"`). Values themselves never
appear in logs; the type that carries them prints as `Secret(redacted)`.

## Limits worth knowing

- A value handed out stays with the environment after the grant expires; expiry stops
  further reads, not use, and a temporary secret declared readable is no exception.
  Short-lived derived tokens are the answer to that, and the reason the design keeps value
  resolution inside ProxyBox.
- Intercepted connections speak HTTP/2 or HTTP/1.1, as the client prefers. The origin is
  spoken to over HTTP/1.1, whatever the client speaks; only gRPC calls (`content-type:
  application/grpc`) go on over HTTP/2, where the origin agrees in ALPN, so that their
  trailers pass. Plain HTTP on port 80 stays HTTP/1.1. HTTP/2 towards every origin that
  offers it was tried and taken back: the HTTP/2 library ends a connection whose peer sends
  what it takes for waste, such as the DATA frames without data that Google's frontends pad
  compressed answers with, and downloads were cut.
- The environment API is plain HTTP on the isolated network; anything with the
  environment's address can read its secrets, as it can use its network grants.
