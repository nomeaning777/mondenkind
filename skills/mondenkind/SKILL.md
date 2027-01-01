---
name: mondenkind
description: Network access from inside a mondenkind environment. Use when a host does not resolve, a request gets 403 or CONNECT fails, a token or MCP server is needed, a tool rejects the certificate issuer, an SSH login needs a key or goes through a bastion, or another environment (another agent's, say) is to be reached or served. Explains how to see what ProxyBox refused and what to ask for (`mondenkind env-log`), ask the owner for more with `mondenkind request` and give it back when the work is done, use secrets and MCP servers through ProxyBox, and trust its CA.
---

# Network access in a mondenkind environment

You are working in an environment whose network goes through a gateway called ProxyBox. Only
the hosts your environment has been granted are reachable. Everything else fails like this:

- DNS: the name does not resolve (`SERVFAIL`, `REFUSED`, `ENOTFOUND`, `Could not resolve host`).
- HTTPS through the proxy: `CONNECT tunnel failed, response 403`, or a `403 Forbidden`
  from a request that never reached the site (npm reports `E403`).
- Connecting to an IP address directly: the connection opens and closes at once, or hangs
  until it times out, unless that address and port were granted. A granted one may hang too:
  it is then reached through `CONNECT` (below). Use host names wherever there is one.

When that happens, do not retry blindly and do not look for a way around the proxy. Ask for
access with the `mondenkind` command:

1. See what ProxyBox did with your attempts, and what to do about it:

   ```sh
   mondenkind env-log
   ```

   Newest first: what was refused, what was allowed but failed, and what went through,
   each with a line saying what to do. `ask: mondenkind request ...` names the set or the
   host to ask for; `asked already` means a request covering it is pending, so do not ask
   again; `granted now` means try again; anything else is advice about a failure that no
   permission fixes (a mistyped name, a host that does not answer). An attempt that does
   not appear never reached ProxyBox: the tool is not using the proxy or its DNS; check
   `eval "$(mondenkind env)"`.

2. See what you have and what you may ask for:

   ```sh
   mondenkind status
   ```

   `granted` lists permission sets you already hold. `requestable` lists sets you may ask
   for, with a description and the longest approval allowed.

3. Ask for the smallest thing that unblocks you, say why, and wait for the decision:

   ```sh
   mondenkind request --set nodejs --reason "npm install for the build" --for 2h --wait
   ```

   Use `--set NAME` for a requestable set. If no set covers the host, ask to read it:
   `--read docs.example.com` for one host, `--read '*.example.com'` for a host and
   everything below it. That allows `GET` and `HEAD` only, which is enough to fetch pages,
   packages and files, and is much easier for the owner to approve. Ask for the host whole,
   `--domain api.example.com`, only when you must send something (`POST`, `PUT`, an
   upload, a push) or the tool cannot trust ProxyBox's CA; say which in the reason. If you
   hold `--read` and a write is refused, `env-log` says to ask for `--domain`. For
   something other than HTTP(S), such as SSH or a database, ask for the host and port:
   `--tcp db.example.com:5432` (`--tcp host:22,6000-6010` for several). A server you were
   given only as an address and a port (a CTF challenge, `nc 203.0.113.5 1337`) is asked for
   the same way, `--tcp 203.0.113.5:1337`; say in the reason where the address comes from,
   since it tells the owner nothing by itself. An address on a private network (`10.x.x.x`,
   `172.16.x.x` to `172.31.x.x`, `192.168.x.x`) cannot be asked for: only a permission set
   the administrator wrote grants one, so ask for such a set where `env-log` names one, and
   otherwise tell the user. `env-log` shows a connection only when it reached ProxyBox. One
   to an address that hangs and does not appear there tells nothing about the grant: make it
   once through `CONNECT` (below), which ProxyBox answers and logs either way. When `env-log`
   shows an address but it was a name you connected to, ask for the name and the port instead.
   Several `--set`, `--read`, `--domain` and `--tcp` may be combined in one request.
   Pick a duration (`--for`) that covers the task; the owner may shorten it.

   The reason is read by a person. Say what you are doing and why the access is needed,
   in a few sentences. The owner must be shown the whole request in one message, so one
   that is too long is refused at once (`too long to be shown to its approvers`) and
   nobody is asked. The message says what is too long: shorten the reason, or ask for
   fewer items and put the rest in a second request.

4. Act on the exit status of `mondenkind request --wait`:

   | exit | meaning                                | what to do                                                                                            |
   | ---- | -------------------------------------- | ----------------------------------------------------------------------------------------------------- |
   | 0    | approved                               | retry the command that failed; a variable the grant adds needs `eval "$(mondenkind env)"` first       |
   | 3    | denied or revoked by the owner         | read the reason in the output, do not ask again for the same thing; find another way or tell the user |
   | 3    | given back by this environment         | it was given back from here (step 5), not refused; ask again if it is still needed                    |
   | 4    | expired undecided                      | nobody answered in time; tell the user                                                                |
   | 5    | still pending when `--timeout` ran out | the request is still open; check later with `mondenkind requests`                                     |
   | 1    | error                                  | read the message; `not_requestable` means that set is not available to this environment               |

   `mondenkind requests` lists your requests; `mondenkind requests <id>` shows one.

5. When the task is done, give back what was approved for it instead of leaving it until it
   expires:

   ```sh
   mondenkind requests                  # find the id of the request
   mondenkind requests release <id>     # give it back
   ```

   What it grants stops at once, so give it back only when nothing still running needs it;
   if you turn out to need it after all, ask again. Only an approved request that has not
   expired can be given back: for any other the error says what the request is (pending,
   denied, expired, revoked, given back already).

Credentials work the same way. Never ask the user to paste a token; check what the
environment already holds and ask for the rest:

```sh
mondenkind secret list                    # what you may use
eval "$(mondenkind env)"                  # the variables your grants say to set (GH_TOKEN='...' and the like)
mondenkind secret exec --env NPM_TOKEN=npm-token -- npm publish   # a value for one command
mondenkind secret get npm-token           # the value itself, for a tool that must be handed it
```

Most secrets are not handed out at all (`secret list` says `not handed out`): ProxyBox puts
them into your requests by itself, and `secret get` and `secret exec` refuse them. Give
tools that insist on a token the placeholder `mondenkind-injected`, as `mondenkind env`
already does where a set says so. Do not ask the owner for the value.

Prefer `secret exec` to `secret get`: the value goes into that command's environment alone,
never into your output. `--env NAME` without a secret takes a variable your sets declare for
such commands (`exec_env`); the error lists the ones there are.

MCP servers may be available through ProxyBox as well; `mondenkind mcp list` names them,
the tools you may call on each, and the URL to register. `mondenkind mcp setup` registers
them with the agents on this machine (Claude Code, Codex, Cursor, Hermes); run it again
after a server has been approved, and note that a running agent sees new servers only once
it restarts or reloads them. A tool that is not allowed answers with a JSON-RPC error; ask
for it with `mondenkind request --mcp <name>:<tool>` if you need it.

Requests to an AI service's API (OpenAI's, the Claude API, ChatGPT's backend) may be held to a
**request rule**, which refuses what would have the service fetch pages or call servers on its
own side: `env-log` says `request rule <name>: ...`, and the advice starts with `not a matter
of permission`. Do not ask for access: no permission changes it. Do what the advice says:
fetch pages from the environment rather than with the service's own fetch tool, give images
and files as data rather than by URL, keep OpenAI's web search to its cache
(`external_web_access = false`; Codex's `web_search = "cached"`), and call MCP servers through
`mondenkind mcp` rather than have the service call them. A `426` to a WebSocket means to send
the requests over HTTPS, which Codex does by itself. When what you need is refused as a feature
(Codex's Apps, cloud tasks, remote control, voice), tell the user.

GCP works through workload identity federation, by **roles**: `mondenkind gcp roles` lists the
roles you hold; `mondenkind gcp adc --role <role> --impersonate <service account>` writes the
ADC file that Google's libraries read with no setting, and `gcloud auth login --cred-file=<that
file>` makes gcloud use it too (then `kubectl` against GKE, through gcloud). For a second role
at the same time, write another file with `--out` and point `GOOGLE_APPLICATION_CREDENTIALS` at
it for the commands that need it. A role you do not hold is asked for like anything else:
`mondenkind request --set <set>` or `--gcp <role>`; `env-log` names the set. GKE clusters must
be reached by their DNS endpoint (`gcloud container clusters get-credentials --dns-endpoint`),
never by address. On Google's hosts only credentials from your roles work: a token or key from
anywhere else, another Google login, or an anonymous write is refused with a 403 that
`env-log` explains; use `mondenkind gcp adc` rather than bringing credentials in.

Cloud SQL is reached through the Cloud SQL Auth Proxy (or a connector) with that ADC file,
logging in as the role's service account: `GOOGLE_APPLICATION_CREDENTIALS=<file>
cloud-sql-proxy --auto-iam-authn --port 3306 <project:region:instance>`, then connect to
`127.0.0.1:3306` with the service account's name up to the `@` as the user and no password.
Which instances you reach is granted by sets (`cloudsql`); ask with `mondenkind request
--cloudsql <project:region:instance>` or for the set `env-log` names. What you may do in the
database is the role's: to write where you read, ask for the set with the writing role, and
run a second proxy on another port with its ADC file.

Internal services that check who calls (an MCP server of the organisation, say) take
**tokens ProxyBox signs**: `mondenkind jwt` lists the audiences you hold and where ProxyBox
puts the token itself; there, send the placeholder (`Authorization: Bearer
mondenkind-injected`) and never a token of your own. `mondenkind jwt token --audience <name>`
prints one for a tool that must be handed it. Ask for an audience you lack with `mondenkind
request --jwt <audience>` or for the set `env-log` names.

A secret that ProxyBox puts into your requests itself is exported as the placeholder
`mondenkind-injected`; keep it, tools work with it. Send it as a token is sent
(`Authorization: Bearer $TOKEN`): inside HTTP Basic (`curl -u "x:$TOKEN"`) ProxyBox does not
read it, and `env-log` says so. Such a credential may be for some methods
or paths only, which `mondenkind secret list` shows (`-> api.example.com Authorization
GET,HEAD`): a request it is not for is refused when it sends the placeholder, and `env-log`
says for which requests there is one. That is no reason to send a token of your own; tell the
user if the request needs a credential. A variable may hold the placeholder with a name after
it (`mondenkind-injected:user`): it asks for one particular credential, so pass it on as it is
and do not swap it for the plain one. Where nothing answers a placeholder the request is
refused, and `env-log` says what is answered there, or which permission set to ask for. A
`502` saying that neither the definitions nor its owner hold a secret means the owner it
names (`user:<name>`, or the members of `group:<name>`) has not stored it, or has removed it
(by ending a sign-in, say): signing in again or storing it is for that owner to do, not you;
tell the user which owner it is. If a GitHub request that names no repository (GraphQL) must
go to a particular account, set `GH_TOKEN=mondenkind-injected:<account>` for that command.

A GitHub Enterprise Server, a company's own GitHub at a host other than github.com, takes a token
that only the user can provide: when its host does not resolve or is refused, do not ask for the
host with `--read` or `--domain`; tell the user. In an environment of `mondenkind local`, they
add `github_enterprise = "<host>"` to `~/.config/mondenkind/local.toml` on their machine and run
`mondenkind local up`; elsewhere, whoever runs ProxyBox grants `builtin:github-enterprise` for
the host. Then `git` reaches it over HTTPS, and `gh` in its repositories. `gh api` may go to the
server wherever it is run, in a repository of github.com's too: give it `--hostname github.com`
or `--hostname <host>` to say which.

PagerDuty's REST API (`builtin:pagerduty`): ProxyBox puts the owner's token into requests to
`api.pagerduty.com` and `api.eu.pagerduty.com`, and `mondenkind env` sets
`PAGERDUTY_TOKEN=mondenkind-injected`. Use it as the API key: `Authorization: Token
token=$PAGERDUTY_TOKEN`, which tools written for API keys send, or `Authorization: Bearer
$PAGERDUTY_TOKEN`. A `502` that says to sign in again, as when PagerDuty no longer accepts
the sign-in or the user ended it, is for the user to do on their own device (`mondenkind user
pagerduty login`), not you; tell them. A `401` from PagerDuty is passed
on as it came: try once more a little later, as ProxyBox gets a new token for the next
request. The Events API (`events.pagerduty.com`) takes a routing key, not this token.

Slack's Web API (`builtin:slack`): ProxyBox puts the owner's token, most often their own user
token from signing in, into requests to `slack.com/api/` and into fetches of shared files and
their thumbnails from `files.slack.com`, and `mondenkind env` sets
`SLACK_TOKEN=mondenkind-injected`. Send it as `Authorization: Bearer $SLACK_TOKEN`, never in a
form's `token` field, where ProxyBox does not replace it. Upload to the address
`files.getUploadURLExternal` gives without it: an upload that carries it is refused. Whatever is
done with it is done as that person in Slack: post only what the task asks for. A `502` that
says to sign in again is for the user to do on their own device (`mondenkind user slack
login`), not you; tell them. An answer `{"ok": false, "error": "token_revoked"}` (or
`invalid_auth`) means the same.

A set you request may carry secrets (the listing names them); you can also ask for one
directly with `--secret NAME`, where a bare name means the environment owner's. When two
groups provide a secret of the same name, use the full name shown by `secret list`, such as
`group:infra/aws-key`. Treat values as secrets: do not print them, write them to files,
or put them in commands that end up in logs.

When the task needs a credential nobody has lent you (a Pulumi token, an API key for a
service the user works with), do not ask the user to paste it into the conversation, and do
not ask for a secret by a name you make up. Declare a **temporary secret** and let the owner
give the value through ProxyBox:

```sh
mondenkind request --temporary-secret temporary-pulumi \
  --inject 'domain=api.pulumi.com,header=Authorization,format=token {value}' \
  --domain api.pulumi.com \
  --reason "pulumi up on stack dev needs a Pulumi token" --for 2h --wait
export PULUMI_ACCESS_TOKEN=mondenkind-injected   # once approved
```

- The name begins with `temporary-` and is yours to choose. `--for` is needed, and is a day
  at most unless ProxyBox is set up otherwise.
- **Prefer `--inject`**: ProxyBox puts the value into requests to that host and header, and
  you never see it; give tools the placeholder `mondenkind-injected` in its place. Name the
  host in full (no `*.` or `regex:`), and find the header and format the tool sends (Pulumi:
  `Authorization: token <token>`).
- Injection reaches nothing by itself: ask for the host in the same request, with `--domain`
  or `--read`. Those are all a request with a temporary secret may ask for beside it.
- Use `--readable` (then `mondenkind secret exec --env NAME=temporary-... -- <command>`) only
  when no request can carry it, as for a tool that signs with it or a database password: a
  value you read may stay after the request ends.
- The owner approves by giving the value, on their own device; `--wait` returns once they
  have. Then `mondenkind secret list` shows it as `temporary`, with the time it ends.
- When the work is done, give it back: `mondenkind secret release temporary-pulumi`, or
  `mondenkind requests release <id>` with the request's id. It is gone at the end of `--for`
  anyway.

Keep requests specific: one task's worth of access, not everything you might ever need, and
give each back when its task is done (step 5). Approvals expire; if a host stops working
after a while, check `mondenkind requests` and ask again if needed.

Some hosts are allowed only in part (certain methods and paths), and some get a credential
that ProxyBox adds to your requests itself. Those connections carry a certificate from
ProxyBox's own CA. If a tool reports an unknown certificate issuer, run
`mondenkind ca install` and `eval "$(mondenkind ca env)"`. Java tools take the trust store
it writes, `java-cacerts` (`-Djavax.net.ssl.trustStore=<path> -Djavax.net.ssl.trustStorePassword=changeit`);
Bazel is pointed at it already. A `403` from such a host names the
method and path that are not allowed; it is not a reason to try another way in. Chromium
trusts the CA once `ca install` has run with `certutil` available; Firefox-based browsers
(Camoufox included) need `{"policies": {"Certificates": {"Install": ["<path of ca.crt>"]}}}`
as `distribution/policies.json` next to their binary.

Raw TCP (a `tcp` grant, for SSH, databases and the like) usually just works: connect by
name, and the environment's network carries the connection to ProxyBox, which checks the
host and the port. Where it does not, go through the proxy's `CONNECT`:
`ALL_PROXY=http://<proxybox>:3128` for tools that speak it, or
`ssh -o ProxyCommand='nc -X connect -x <proxybox>:3128 %h %p' <host>`. Connect as the grant
has it: by name, or by address where it is the address that was granted. A port the grant does
not name is refused with a message saying so. Of a granted address, port 80 carries plain HTTP
alone and port 443 works only through `CONNECT`.

Other environments, another agent's say, are reached by name as well. `mondenkind status`
lists them under `reaches`, each with the ports open to you there
(`researcher.env.mondenkind.internal :9900`), and under `serves` the name and ports by which
others reach you. Connect to the name and the port; an address is refused. This access comes
with permission sets alone: when `env-log` names a set, ask for it with `mondenkind request
--set`; when it names none, tell the user, since another environment cannot be asked for by
itself. What you serve to others must listen on the address `serves` shows, not on
`localhost` alone, and must give that name, not `localhost`, wherever it tells callers its
own URL. The other side sees the connection come from ProxyBox and is not told who you are.

SSH with a key ProxyBox holds: `mondenkind ssh` lists such keys and the servers and login
names each may log in to. Just run `ssh <user>@<host>` (or `scp`, `rsync`, Ansible); an
agent answers for the key, which is never in this environment, so do not look for a key
file or make one. `agent refused operation` means ProxyBox did not sign that login:
`mondenkind env-log` says why (another login name, a server no set names, or a client
other than OpenSSH where the set does not allow one).

A bastion (Warpgate): where `mondenkind ssh` ends with a part that begins `warpgate at`
(`mondenkind ssh warpgate` prints it alone), ProxyBox keeps a user for this environment at a
bastion, and your permission sets give it roles there. Each `target` line is a server you
may log in to, with the command that does: usually `ssh <target>.warpgate`, a name that
`scp`, `rsync` and git take too. Run the command as printed and put no user before the name
(`root@...` is refused): which account you get on the target is the bastion's choice. A
`problem` line in place of `key` says why no login is signed now, and whether to wait or to
tell the user. `Permission denied (publickey)` means the same, or that no role of yours
reaches that target. Read `mondenkind ssh warpgate` rather than trying again: the bastion
counts failed logins and shuts the whole gateway out after a few. A role you lack comes with
a permission set (`mondenkind status`, then `mondenkind request --set`), never by itself;
after an approval its targets and their names can take half a minute to appear.

Egresses: `mondenkind egress` lists the ways out through Tailscale exit nodes (a country, a
cloud region) your environment may use, and whether each is up. When the user asks for a
command to go out from one of them, run it with `mondenkind egress exec <name> -- <command>`;
it sets the proxy variables for that command alone. `mondenkind status` marks the egress the
whole environment goes out through, if it has one. A `502` that says an egress is not up is
no matter of permission, and nothing goes out another way meanwhile: wait or tell the user.
An egress you lack comes with a permission set: `env-log` names it.

HTTP(S) needs no proxy variables: ports 80 and 443 are led to ProxyBox. A tool that must
reach HTTPS on another port, or an environment without that redirect, goes through the
forward proxy: `HTTPS_PROXY=http://<proxybox>:3128` for that one command, or
`eval "$(mondenkind env --proxy)"` for the shell.

If `mondenkind` cannot find ProxyBox, set `MONDENKIND_API=http://<proxybox>:8080` with the
gateway's name or address.
