# Trying mondenkind with an isolated sandbox

`examples/compose` runs ProxyBox next to one isolated environment, the sandbox, on a
Docker network with no way out. Everything the sandbox does on the network goes through
ProxyBox, which lets through only what the policy allows.

```
host ──(admin sidecar, loopback)──┐
                                  ▼
           isolated 10.90.0.0/24 ┌─────────┐ egress
sandbox 10.90.0.10 ─────────────►│ proxybox │──────► Internet
  dns, HTTP_PROXY, API           └─────────┘
```

## Start it

```sh
cd examples/compose
docker compose up --build -d
docker compose logs proxybox
```

`proxybox.toml` says how ProxyBox runs; `definitions.toml` says what it enforces: the sandbox
belongs to `alice`, who holds `web` (`*.example.com`) and may request `nodejs` and `github`.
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

Inside, names outside the policy are refused by DNS, and the proxy answers 403:

```sh
dig +short www.example.com        # answers
dig example.org                   # status: SERVFAIL (ProxyBox answers REFUSED; Docker's
                                  # embedded DNS, which forwards to it, reports SERVFAIL)
curl -sI https://www.example.com  # HTTP/1.1 200 OK
curl -sI https://example.org      # HTTP/1.1 403 Forbidden
curl -sI https://93.184.216.34    # 403: IP literals are never allowed
```

The sandbox cannot bypass the proxy: it has no route to the Internet, and ProxyBox is the
only name server it knows.

## Ask for more

The sandbox has the `mondenkind` command, which finds ProxyBox through `MONDENKIND_API`
(set by `compose.yaml`) and talks to the environment API:

```sh
mondenkind status
mondenkind request --set nodejs --set github --reason "npm install and git clone" --for 2h --wait
```

`--wait` returns once the request is decided: exit status 0 when approved, 3 when denied.
[agent-skill.md](agent-skill.md) tells an agent the same in its own terms.

## Decide

Without Slack, decide from the host through the `admin` sidecar, which shares ProxyBox's
network namespace and so reaches the admin API on its loopback. The sandbox cannot.

```sh
docker compose run --rm admin http://127.0.0.1:9090/v1/requests?state=pending
docker compose run --rm admin http://127.0.0.1:9090/v1/requests/<id>/approve \
  -d '{"by":"alice","expires_in":"2h"}'
```

Back in the sandbox, the waiting `mondenkind request` returns, and `npm view express
version` works, through the proxy.

With Slack, follow [slack.md](slack.md) to create the app, put the tokens in
`examples/compose/secrets/slack-bot-token` and `slack-app-token`, set your member ID in
`definitions.toml` (`users.alice.slack`), and start with both files:

```sh
docker compose -f compose.yaml -f compose.slack.yaml up --build -d
```

Requests then arrive as a direct message with approve and deny buttons.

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
