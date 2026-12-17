# Trying mondenkind with an isolated sandbox

`examples/compose` runs ProxyBox next to one isolated environment, the sandbox, on a
Docker network with no way out. ProxyBox is the sandbox's default gateway and its only
name server; connections to ports 80 and 443 are redirected into ProxyBox's transparent
proxy, which lets through only what the policy allows, every other TCP connection into its
raw TCP listener (`docs/tcp.md`), which does the same, and nothing is forwarded past them.

```
host ──(admin sidecar, loopback)──┐
                                  ▼
           isolated 10.90.0.0/24 ┌─────────┐ egress
sandbox 10.90.0.10 ─────────────►│ proxybox │──────► Internet
  default route, dns, API        └─────────┘
                         tcp/443 ─► :3443 (TLS, by server name)
                         tcp/80  ─► :3080 (HTTP, by Host)
                         other tcp ─► :3940 (raw TCP, by address)
```

Two one-shot services set this up with `NET_ADMIN` so that the images that keep running
need no privileges: `netfilter` adds the redirect rules in ProxyBox's network namespace,
`sandbox-route` sets the default route in the sandbox's. The sandbox has no proxy
variables; tools just connect. (`eval "$(mondenkind env --proxy)"` would point the tools
that read them at the forward proxy on port 3128 instead; that is for environments without
the redirects, or for a port other than 80 and 443.)

## Start it

```sh
cd examples/compose
docker compose up --build -d
docker compose logs proxybox
```

`proxybox.toml` says how ProxyBox runs; `definitions.toml` says what it enforces: the sandbox
belongs to `alice`, who holds `web` (`*.example.com`), `github-api` (a read-only corner of
the GitHub API) and `demo-secret`, and may request `github` and ProxyBox's built-in sets
(`builtin:rust`, `builtin:node`, `builtin:python`, `builtin:go`, `builtin:debian`,
`builtin:github-read`, ...: fetch-only rules for each toolchain and registry;
[builtin-sets.md](builtin-sets.md)).
ProxyBox starts with `run --apply /etc/mondenkind/definitions.toml`, which writes the file's
definitions into its store before serving. To change them while it runs, edit the file and
apply it over the admin API:

```sh
docker compose exec proxybox mondenkind-proxybox apply /etc/mondenkind/definitions.toml
```

## Use the sandbox

```sh
docker compose exec sandbox bash
```

Inside, names outside the policy are refused by DNS first. A client that brings its own
address for such a name gets no further: the transparent proxy checks the server name (or
the Host header) and cuts the connection off with a TLS alert, or a 403 for plain HTTP:

```sh
dig +short www.example.com        # answers
dig example.org                   # status: SERVFAIL (ProxyBox answers REFUSED; Docker's
                                  # embedded DNS, which forwards to it, reports SERVFAIL)
curl -sI https://www.example.com  # HTTP/1.1 200 OK
curl -sI https://example.org      # curl: (6) Could not resolve host: example.org
curl -sI --resolve example.org:443:93.184.216.34 https://example.org
                                  # curl: (35) ... tlsv1 alert access denied
curl -sI --resolve example.org:80:93.184.216.34 http://example.org
                                  # HTTP/1.1 403 Forbidden
curl -sI https://93.184.216.34    # alert unrecognized name: no server name, no access
curl -s https://www.example.com:8443/  # closed at once: raw TCP, which takes a tcp grant
```

The sandbox cannot bypass ProxyBox: everything it sends leaves through ProxyBox, which
forwards nothing and only answers what is redirected to it, and ProxyBox is the only name
server it knows.

### Hosts allowed in part

`github-api` allows `GET` on a few paths of `api.github.com` and nothing else there. Such
connections are intercepted: ProxyBox ends the TLS connection with a certificate from its
own CA, checks each request, and forwards the allowed ones over its own connection:

```sh
curl -s https://api.github.com/zen           # a koan
curl -s -X POST https://api.github.com/zen   # 403: POST /zen on api.github.com is not allowed
curl -s https://api.github.com/user          # 403: GET /user ...
```

A rule's `paths` are patterns matched segment by segment: a segment is text as it is, `*`
for any one segment, `**` for any number of them, or text around one `*` (`*.zip`, `v*`):

```toml
http = [
  { domain = "api.github.com", methods = ["GET"], paths = [
    "/repos/nomeaning777/*/issues/**",
    "/zen",
  ] },
  { domain = "proxy.golang.org", methods = ["GET", "HEAD"], paths = [
    "/**/@v/*.zip",
  ] }, # archives alone
]
```

Paths are compared as the client sent them. One with a `.` or `..` segment, percent-encoded
or not (`/repos/nomeaning777/../other`, `%2e%2e`, `..%2f`), is answered `400` and not
forwarded, whatever the grants: an origin resolves such segments, so what it would serve is
not the path that was checked. Clients resolve them before sending, so none comes from a
tool used as it is meant to be.

For connections to be intercepted, the sandbox trusts ProxyBox's CA. It runs `mondenkind ca install --system` when it
starts (see `compose.yaml`): the CA goes into the system store, and `/etc/mondenkind/ca.crt`
and `ca-bundle.crt` (the system roots plus the CA) are written for tools that keep their
own roots, which `compose.yaml` points at them with `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`
and the like. `mondenkind ca env` prints those variables for any other shell. Java's trust
store, `java-cacerts` (JKS, password `changeit`), holds the same, and Bazel is pointed at it
in its `bazelrc` (`/etc/bazel.bazelrc` as root, `~/.bazelrc` otherwise). Hosts allowed
whole, such as `www.example.com`, are tunnelled untouched and show their own certificates.

Browsers keep their own roots:

- **Chromium** reads the user's NSS database, `~/.pki/nssdb`. `mondenkind ca install` adds
  the CA there when `certutil` (package `libnss3-tools`) is installed; by hand that is
  `certutil -A -d sql:$HOME/.pki/nssdb -n mondenkind-proxybox -t C,, -i /etc/mondenkind/ca.crt`.
- **Firefox**, and browsers built from it such as Camoufox, take enterprise policies: a
  `distribution/policies.json` next to the binary (`/usr/lib/firefox-esr/distribution/` on
  Debian; the directory `camoufox.pkgman.launch_path()` names for Camoufox) holding
  `{"policies": {"Certificates": {"Install": ["/etc/mondenkind/ca.crt"]}}}`. A persistent
  profile also takes the CA through `certutil -d sql:<profile>`. The preference
  `security.enterprise_roots.enabled` does nothing on Linux.

Both were checked in this sandbox with headless Chromium, Camoufox and Firefox ESR against
intercepted, refused, tunnelled and injected hosts.

### Raw TCP

`github-ssh` grants port 22 of `github.com`, which is not HTTP: once requested and approved
(below), the name resolves to an address of ProxyBox's own, the netfilter rule leads the
connection to ProxyBox, and ProxyBox checks the port and passes the bytes through
(`docs/tcp.md`):

```sh
dig +short github.com            # 198.18.0.1
ssh -T git@github.com            # Hi ...! You've successfully authenticated ... (with a key)
git ls-remote git://github.com/octocat/Hello-World.git
                                 # fails: port 9418 is not granted; ProxyBox's log says so
```

Port 443 of the same name is HTTP(S) still, decided by the `github` set rather than this one.

A server that has no name, as a CTF's challenges often have none, is asked for and connected
to by its address ([tcp.md](tcp.md#a-server-without-a-name)):

```sh
mondenkind request --tcp 203.0.113.5:1337 --reason "the CTF's pwn 100" --for 2h --wait
nc 203.0.113.5 1337
```

## Ask for more

The sandbox has the `mondenkind` command, which finds ProxyBox through `MONDENKIND_API`
(set by `compose.yaml`) and talks to the environment API:

```sh
mondenkind env-log
mondenkind status
mondenkind request --set builtin:node --set github --reason "npm install and git clone" --for 2h --wait
```

`env-log` shows what became of the environment's attempts in the last hour (`--since 24h`
for longer): what ProxyBox refused, what was allowed but failed, and what went through,
newest first, each with what to do about it: the set or host to ask for, a pending request
that already covers it, "granted now", or advice for a failure no permission fixes. It is
`GET /v1/log` on the environment API, kept in memory for a day; a 403 from the proxy points
at it. `--wait` returns once the request is decided: exit status 0 when approved, 3 when
denied.
[agent-skill.md](agent-skill.md) tells an agent the same in its own terms.

Once the work is done, the sandbox gives the approval back rather than keeping it until it
expires:

```sh
mondenkind requests                    # the requests, with their ids and states
mondenkind requests release <id>       # gave back request <id>, which asked for ...
```

That is `POST /v1/requests/{id}/release` on the environment API. What the request grants
stops applying at once, the value of a temporary secret it declares is deleted, and the
request is `released`. Only the environment's own requests are given back: another
environment's, and one that does not exist, are `404 unknown_request`. Only an approval in
force is: a request that is pending, denied, expired, revoked or given back already, or
approved but past its expiry, is `409 not_in_force`, and the message says which.

## Secrets

alice also holds `demo-secret`, a set that lends the sandbox her `demo-token` (a sample
value from `demo-secrets/`, declared `readable`). The sandbox can list and read what it holds:

```sh
mondenkind secret list            # ... from set:demo-secret  -> httpbin.org Authorization
mondenkind secret get demo-token
eval "$(mondenkind env)"          # ... export DEMO_TOKEN='...', as the set's `env` says
```

The set also has ProxyBox put the token into requests to `httpbin.org`, which echoes its
headers back, so the injection can be seen without a real credential:

```sh
curl -s https://httpbin.org/headers | jq .headers.Authorization   # "Bearer demo-..."
```

[secrets.md](secrets.md) explains how secrets are defined, handed out and injected.

## Decide

Without Slack, decide from the host through the `admin` sidecar, which shares ProxyBox's
network namespace and so reaches the admin API on its loopback, and reads the API's token from
the state volume as ProxyBox's user (`admin.token`, which ProxyBox makes there). The sandbox
can do neither.

```sh
docker compose run --rm admin http://127.0.0.1:9090/v1/requests?state=pending
docker compose run --rm admin http://127.0.0.1:9090/v1/requests/<id>/approve \
  -d '{"by":"alice","expires_in":"2h"}'
```

Back in the sandbox, the waiting `mondenkind request` returns, and `npm view express
version` works, transparently.

With Slack, follow [slack.md](slack.md) to create the app, put the tokens in
`examples/compose/secrets/slack-bot-token` and `slack-app-token`, set your member ID in
`definitions.toml` (`users.alice.slack`), and start with both files:

```sh
docker compose -f compose.yaml -f compose.slack.yaml up --build -d
```

Requests then arrive as a direct message with approve and deny buttons.

With Matrix instead, follow [matrix.md](matrix.md) to create the bot's account, put its
password in `examples/compose/secrets/matrix-password`, set the homeserver and the bot's
user id in `proxybox.matrix.toml` and your own Matrix id in `definitions.toml`
(`users.alice.matrix`), and start with both files:

```sh
docker compose -f compose.yaml -f compose.matrix.yaml up --build -d
```

Requests then arrive in an encrypted direct chat with the bot; react with ✅ or ❌, or reply
`approve` or `deny`.

## If the first HTTPS connection to a host hangs

`compose.yaml` sets the MTU of ProxyBox's egress network to 1280 (`EGRESS_MTU` to change
it). With a larger MTU than the uplink allows, the first TLS handshake to a host after the
kernel's path-MTU cache expires can stall: the client hello is sent too large, dropped,
and retransmitted in pieces, and some edges (GitHub's among them) then never answer. The
handshake succeeds on the next attempt, which makes the failure look random. If
`curl -v` from the sandbox shows `CONNECT tunnel established` and then nothing, lower
`EGRESS_MTU` to your uplink's MTU.

## Stop it

```sh
docker compose down
```

Requests live in the `state` volume, so they survive `docker compose restart`;
`docker compose down -v` removes them. Set `RUST_LOG=debug` in the environment before
`docker compose up` to see every tunnel ProxyBox opens.
