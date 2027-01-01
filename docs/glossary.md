# Glossary

The words the configuration, the CLI and the code use, and what they stand for. The other
guides go into each; this page is for reading them without guessing.

**ProxyBox** — The gateway itself: the `mondenkind-proxybox` process. It is the only way out
of an environment: its DNS, its HTTP(S) proxy and transparent listeners, its raw TCP relay,
its MCP relay. It holds the policy and decides on every attempt.

**Environment** (`IsolatedEnvironment`) — One sandbox, VM or container behind ProxyBox, known
by its addresses on the isolated network (`addresses`), or, with KubeVirt, by its VM. It
belongs to one **owner**, a user or a group, and may draw on **additional groups**: the ones
it names itself, and the ones its owner and they name in turn. An
environment holds what its principals' permission sets grant, plus the sets chosen for it
alone, plus what its requests have been approved for. Its name is an `EnvironmentId`. It may
**open** ports to other environments (`serve`), which reach them under its name where their
sets say so (`docs/environments.md`).

**Principal** — Whoever a permission set is bound to and a secret belongs to: a **user**
(`user:alice`, a person, reached over Slack or Matrix or identified by a tailnet login) or a
**group** (`group:infra`: sets and secrets kept in one place, with **members**, the users who
keep its secrets and any of whom approves for the environments it owns). A group is also how
an agent with credentials of its own is told from the people who answer for it. An
environment's principals are its owner and the groups it draws on.

**Additional groups** (`additional_groups`) — Groups whose sets and secrets are used besides
the owner's. An environment names them for itself; a user or a group names them for every
environment it is a principal of, and what a group so named names in turn comes along. This
lends resources and nothing else: the sets stay bound to the group, so its secrets are used;
its members do not approve for these environments; and those who draw on it do not get to
keep its secrets. A credential shared by people and an agent is kept once, in a group they
draw on (`docs/secrets.md`).

**Permission** — One thing an environment may do: resolve and reach a host (`domains`), make
some requests to a host (`http`: methods and path patterns, intercepted and checked), reach
a host, by name or by its address, on raw TCP ports (`tcp`), call tools of a relayed MCP
server (`mcp`), hold a GCP role (`gcp`), use Google's hosts with pinned credentials
(`gcp_hosts`), be named in tokens for an audience (`jwt`), reach the ports other environments
open (`environments`: every environment of an owner, or one of them; carried by sets alone,
never asked for by itself),
hold a role at a Warpgate bastion (`warpgate`, carried by sets alone too), go out through an
egress (`egress`, carried by sets alone too), connect to a Cloud SQL instance through its
connectors (`cloudsql`, `docs/cloudsql.md`), or use a principal's secret (`secrets`).

**Permission set** (`PermissionSet`) — A named template of permissions, secrets, environment
variables (`env`), git configuration (`gitconfig`) and a request limit
(`max_request_duration`, a span or `"unlimited"`), written in the definitions. It belongs to nobody until it is
**bound** to a principal, which turns its secrets into that principal's. A set may
**include** others (`includes`) and so be composed. ProxyBox brings **built-in sets** of its
own, named `builtin:rust` and the like (`docs/builtin-sets.md`), some with parameters
(`with = { host = ... }`). Sets are **granted** to a principal
(`permission_sets`, always in force to all its environments), **requestable**
(`requestable_permission_sets`, asked for from inside and approved for a time), or
**selectable** (`selectable_permission_sets`): **chosen** for one environment of the
principal's own, in its definition (`permission_sets`) or its VM's annotation
(`mondenkind/permission-sets`), and bound to the owner there alone; a selectable set may
also be requested, and approved without expiry.

**Grant** — A permission in force for an environment, with its **provenance**: static, from
a granted set through a principal or a set chosen for the environment; or approved, from a
permission request, until it expires. Decisions are allow-only: a thing is allowed when any grant covers it, refused
otherwise, and nothing denies. What a grant allows may still be held to checks on top of it,
which only refuse: the pinning of Google's credentials, and request rules.

**Permission request** (`mondenkind request`) — What an environment asks for when a grant is
missing: requestable sets, single permissions, secrets, GCP roles, MCP tools, for a
duration. The **approver** (the owner, or any member of the owning group) decides over an
**approval channel**, Slack or Matrix, whichever is configured (`docs/slack.md`,
`docs/matrix.md`), or over the admin API. Approval grants at once; expiry, denial and
revocation end it, and so does the environment **giving it back** once the work it was for
is done (`mondenkind requests release <id>`), which takes an approval in force and nothing
else. An approved set grants only while a principal of the
environment still offers it, as requestable or selectable; an approved secret is lent only
while its owner is still one of the environment's principals. A request is the
environment's under the owner it had when the request was made: an environment that stops
and comes back under its name has its approvals again, while one of that name with another
owner has none of them. They are kept on record, and neither shown to the new one, nor
decided for it, nor in force there. Who approved does not matter afterwards: a group
approves through a member, and the approval holds when that member has left. An approval
recorded before ProxyBox kept the owner (schema 24) does not say whose the environment was,
and holds while the user who gave it still approves for the environment.

**Definitions** — The TOML file an administrator writes: permission sets, users, groups,
their secrets and contacts, MCP servers and, outside Kubernetes, the environments. Applying
it replaces the **store**'s copy whole; the store (SQLite) is the source of truth and also
keeps requests, the address book and the records of secrets handed out.

**Secret** — A credential a principal owns and lends through sets. Its **kind** says what it
is: `opaque` (a plain value), `github-token`, `github-app` (installation tokens minted on
demand, narrowed by a **scope**), `github-oauth-app` (a GitHub App people sign in through,
lent by no set), `github-user` (a person's **sign-in**, tokens acting as them minted from
it, narrowed the same way), `google-oauth-client` (a Google OAuth client people sign in
through, lent by no set), `google-user` (a person's sign-in to Google, access tokens acting as
them made from it), `pagerduty-app` (a PagerDuty Scoped OAuth App: its own tokens, narrowed by
a scope to some of its permissions, and people sign in through it), `pagerduty-user` (a
person's sign-in to PagerDuty), `slack-oauth-app` (a Slack app people sign in through, lent by
no set) and `slack-user` (a person's sign-in to Slack, their user token). Its value is in a
file the definitions name, read only when used, or **stored by its owner** through the user
API (`mondenkind user secret put`), sealed with ProxyBox's key. A secret is **injected**: put
into requests to named hosts and headers by ProxyBox, so that the environment never sees it
and tools get a **placeholder** (`mondenkind-injected`) instead. Only a secret marked
**readable** is also **handed out** (`mondenkind secret get`, or to one command with
`mondenkind secret exec`; recorded). An owner says so when storing a value, and can
afterwards only take it back.

**Temporary secret** (`mondenkind request --temporary-secret`) — A secret an environment
declares in a request, under a name beginning with `temporary-`, saying where ProxyBox puts
it into requests (`--inject`), that the environment reads it (`--readable`), or both, and for
how long. It is the owner's and the declaring environment's alone. The owner's giving its
value (`mondenkind user secret fill`) is what approves the request, and nothing else does;
ProxyBox keeps the value sealed while the request is in force and deletes it when the request
expires, is revoked, is given back by the environment (`mondenkind secret release`, or
`mondenkind requests release` with the request's id), or its environment is gone
(`docs/secrets.md`).

**Sign-in** (`mondenkind user github login`, `mondenkind user google login`) — A person
signing in to GitHub through a `github-oauth-app`, entering a code on GitHub, or to Google
through a `google-oauth-client`, consenting in their browser. ProxyBox keeps the refresh
token as the person's `github-user` or `google-user` secret, makes tokens acting as them from
it, and ends it on GitHub or Google when it is removed or replaced (`docs/secrets.md`). A
sign-in to PagerDuty (`mondenkind user pagerduty login`) goes through a `pagerduty-app` in
the person's browser, and is kept as their `pagerduty-user`; PagerDuty cannot revoke a
token, so removing it forgets what ProxyBox kept, and the tokens already given lapse within
a day. A sign-in to Slack (`mondenkind user slack login`) goes through a `slack-oauth-app` in
the person's browser, and is kept as their `slack-user`: the user token Slack gave, or with
token rotation the refresh token; removing it revokes the token on Slack.

**Injection** — A rule of a set: this secret, on these hosts, in this header, in this
format, optionally only on these paths. Hosts a secret is injected into are **intercepted**.

**Interception** — ProxyBox opening a TLS connection to look at the requests inside, with a
certificate from its own **CA**, which the environment trusts (`mondenkind ca install`).
Hosts allowed only in part (`http`), hosts with injection, Google's pinned hosts and the
hosts of request rules are intercepted; other hosts allowed whole (`domains`) are tunnelled
untouched.

**Request rule** (`[[request_rules]]`) — A check of the definitions on top of the grants, for
the environments of some owners and some hosts: one of ProxyBox's built-in inspectors
(`builtin:openai`, `builtin:anthropic`) looks into the requests and refuses those that would
have an AI service fetch pages or call servers on its own side, which ProxyBox would not see.
It **observes** (notes what it would refuse and lets it through) or **enforces** (refuses
it); it never allows anything (`docs/request-rules.md`).

**Access mode** — How a connection to a host is handled: refused, tunnelled whole, or
intercepted, as the grants decide.

**Environment API** — Plain HTTP on the isolated network (`/v1/...`), where the environment
is known by its address: status, requests (asking, and giving back), secrets, variables, git
configuration, MCP relay, skills, the CLI itself. The **user API** is the same program's face
to people, on ProxyBox's tailnet node; the **admin API** stays on the pod's loopback and takes
the token ProxyBox keeps in its state (`admin.token`).

**CLI** (`mondenkind`) — What environments run: `status`, `env-log`, `request`, `env`,
`gitconfig`, `secret`, `mcp`, `gcp`, `jwt`, `ssh`, `skill`, `ca`, `relay`, `watch`, `setup`. `mondenkind setup`
makes a machine an environment from one bootstrap line. People run `mondenkind user` from
their own devices, on the user API: the secrets they keep, the values of temporary secrets
they give, signing in to GitHub, Google, PagerDuty and Slack, and revoking approvals.

**Audit trail** — What ProxyBox keeps in its store of decisions (who, through what),
definitions applied (what each set gained or lost), secrets read and put into requests, and
tokens issued, the frequent ones counted per hour; kept 180 days by default and read with
`mondenkind-proxybox audit` (`docs/audit.md`).

**Env-log** — ProxyBox's per-environment record of what it refused, what was allowed but
failed and what went through, coalesced, with what to do about each (`mondenkind env-log`).

**Address book** — The addresses in a reserved range (`198.18.0.0/16`) that ProxyBox answers
DNS with for hosts granted over raw TCP, for private names and for other environments, so
that the environment's connections to them can be led to ProxyBox and decided there.

**Environments' domain** (`[dns] environment_domain`, `env.mondenkind.internal`) — Where
environments have names for one another: `<environment>.<domain>`. Only ProxyBox's DNS
answers there, to environments whose sets reach the one named, and a connection to the name
is led into that environment, to an address its definition says. A name under the domain is
never a host: no grant for hosts covers one.

**Upstream** (`[upstreams.<name>]`) — A host on a private network that the operator declares
under a name of ProxyBox's own: at a fixed address that is never resolved, verified with
certificates of its own alone, and always looked into. The cluster's own Kubernetes API
server is the case it is made for (`docs/upstreams.md`).

**Private names** — Names under the tailnet's split-DNS suffixes. They resolve to private
addresses, which environments never get: ProxyBox connects to them on an environment's
behalf from the environment's own tailnet node, and an environment without one does not
reach them at all.

**Tailnet node** — A presence on a Tailscale network (`[tailscale]`). ProxyBox's own node is
where the user API is served and where ProxyBox's own calls go from. An environment's node,
for each environment whose definition asks for one, is its name on the tailnet, the way
approvers reach it (`forward`), and its one way to private names.

**Egress** (`[tailscale.egress.<name>]`) — A way out to the internet through one of the
tailnet's exit nodes, named by its MagicDNS name, with a node of ProxyBox's own that uses it
(the **egress node**). An environment goes out through one when its definition names it
(`egress`, `mondenkind/egress`) or a connection chooses it (the proxy user name
`egress-<name>`, the egress's own port, `mondenkind egress exec`), while a set of its gives
it; while it is not up, those connections fail rather than go out directly
(`docs/egress.md`).

**Relay** — Two things: ProxyBox relaying an **MCP server** to environments
(`/v1/mcp/<name>`, tools checked, credentials injected); and `mondenkind relay`, the
process in an environment that leads redirected raw TCP connections to ProxyBox where the
network cannot.

**Skill** — Instructions for an agent (Agent Skills format) that ProxyBox hands out and
`mondenkind skill install` places where Claude Code, Codex or Hermes look.

**GCP role** — A claim in the OIDC tokens ProxyBox issues for a GCP workload identity pool;
a set grants roles, and the pool maps each to what it may do. **Pinning** keeps Google's
hosts usable only with credentials derived from those tokens.

**Issuer** — ProxyBox as a signer of tokens (`[issuer]`): one name (`iss`) and one key, for
the tokens of GCP roles and for those of audiences.

**Audience** (`jwt`) — A program inside with authentication of its own, as the tokens made
for it name it (`aud`). A set holding an audience lets an environment have tokens that say
who it is (`sub`, `owner`, `groups`) and what the sets add (`claims`); ProxyBox puts them
into requests like secrets, and the program checks them with the issuer's public key.

**Bastion** (`[warpgate]`) — A Warpgate server that takes the environments' SSH logins,
decides by its **roles** which **targets** each reaches, and records the sessions. ProxyBox
keeps a user there for every environment that holds one of its roles (`warpgate` in a set),
with exactly those roles and a key that is in ProxyBox's memory alone, and the environment
logs in as that user (`mondenkind ssh warpgate`, `docs/warpgate.md`).
