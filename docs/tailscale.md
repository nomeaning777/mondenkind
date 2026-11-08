# ProxyBox on a tailnet

With a `[tailscale]` section, ProxyBox joins your Tailscale network as a device of its own
and serves the **user API** there: the API for people, as opposed to the environment API
(for sandboxes, identified by address) and the admin API (for the operator, on loopback).
Who is calling is never claimed; it is read off the tailnet: the connection's source
address names a device, the coordination server says whose device it is, and the
definitions map that login to a user.

```toml
[tailscale]
tailnet = "tail1234.ts.net"
oauth_client_id = "k0123456CNTRL"
oauth_client_secret_file = "/etc/mondenkind/tailscale-oauth-secret"
tag = "tag:mondenkind"
environment_tag = "tag:mondenkind-env" # optional: the environments' nodes, `tag` otherwise
hostname = "mondenkind" # the node: http://mondenkind.tail1234.ts.net/
key_dir = "/var/lib/mondenkind/tailnet" # node keys live here; nodes come back as themselves
```

```toml
[users.alice]
tailscale = "alice@example.com" # the login shown in the Tailscale admin console
```

## Setting up Tailscale

1. **Tags.** Declare the tags in the ACL's `tagOwners`. With a separate `environment_tag`,
   make `tag` one of its owners, so that a credential for `tag` may mint keys for it too:

   ```jsonc
   "tagOwners": {
     "tag:mondenkind":     ["autogroup:admin"],
     "tag:mondenkind-env": ["autogroup:admin", "tag:mondenkind"],
   },
   ```

2. **OAuth client.** In the admin console, create an OAuth client with the scopes
   `auth_keys` (to mint the keys nodes join with) and `devices:core:read` (to see whose
   device a connection comes from), and give it exactly `tag`, nothing more. A key must
   carry the credential's tags exactly, or tags those own: a credential holding both tags
   can mint for neither alone, and Tailscale answers 400 "requested tags are invalid or not
   permitted". Put the secret in `oauth_client_secret_file`, mode 0600. ProxyBox never
   prints it.
3. **Access.** Let people reach the nodes: rules such as
   `{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:mondenkind:80"]}` for
   the user API and `["tag:mondenkind-env:22"]` for the environments' SSH.

ProxyBox's node is ephemeral, like every node ProxyBox makes: nothing is left behind once it
is gone. Its keys in `key_dir` bring it back as the same device after a restart; after a
long outage (the tailnet forgets an offline ephemeral device in about a quarter of an hour)
it is a new device with the same name, which is all people and the ACL refer to.

## Direct connections

Peers connect to a Tailscale node directly when they can reach one of the endpoints it
announces, and through a relay (DERP) otherwise. A node inside a pod announces only the pod's
own addresses, which nothing outside the cluster can reach, and the pod's outbound NAT gives
every connection a different source port, so the usual hole punching fails too: every
connection to it is relayed, and `scp` to an environment crawls.

The fix is the one tailscaled has in `TS_DEBUG_PRETENDPOINT`: bind a fixed UDP port and tell
peers an address that leads to it. ProxyBox's tailscale-rs is patched for this (a fork,
`nomeaning777/tailscale-rs`, 0.7.1 plus two commits), and the configuration names the ports
and the addresses:

```toml
[tailscale]
udp_ports = "41700-41709" # one per node; ProxyBox's own node takes the first
advertise_hosts = [
  "203.0.113.5",
] # optional: a public address a port mapping forwards
```

`mondenkind-proxybox run --advertise-host <address>` adds an address at run time, for a
deployment that knows the host's address only then. Each node announces every advertised
host at its own port. The deployment must lead those ports to the pod: `hostPort` entries for
the whole range in Kubernetes (`examples/kubevirt`), a port mapping on the router for a
public address. Pick ports the host does not use itself: a host port on 41641, tailscaled's
own default, would steal the host's Tailscale traffic. The range bounds the number of nodes:
an environment that finds no free port gets none and is logged. Without `udp_ports` nothing
changes: ephemeral ports, relayed connections.

Announce only addresses peers can really reach from outside: the host's LAN address, a public
address with its port mapping. Never a tailnet address: on a cluster whose nodes talk to each
other over Tailscale, Kubernetes knows the nodes by their tailnet addresses (the Downward
API's `status.hostIP` is one), and announcing one sends peers down their own tunnel to the
host and back into the pod, a path that misleads their path selection rather than helping it.

A node with static endpoints stops announcing its own interface addresses: in a pod those
are pod addresses, which peers that accept the cluster's subnet routes could reach by a
roundabout path through the host's own tunnel, a path that misleads their path selection
more than it helps. The fork also answers disco pings that arrive over a relay, which
tailscale-rs (0.7.1 included) did not; without that, a peer with no direct path could never confirm the
node was there, and `tailscale ping` from it timed out even though relayed traffic flowed.

Check with `tailscale ping <node>` from your device: `pong from … via DERP` is relayed, a
direct endpoint means it worked.

## Environment nodes

An environment can have a node of its own, so that it has a name on the tailnet:

```toml
[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32"]
tailnet = { hostname = "dev", forward = [{ port = 22, to = "10.0.0.5:22" }] }
```

The hostname is a DNS label (`a-z`, `0-9`, `-`), unique among environments and not
ProxyBox's own. The node is ephemeral and tagged `environment_tag` (or `tag`), and its keys
live in `key_dir` like ProxyBox's own. Nodes follow the definitions: ProxyBox brings them up
at start, and after `apply` or `PUT /v1/definitions` an environment that gained a node gets
one, one that lost it or changed its hostname leaves the tailnet for good. An environment
whose node fails to join is logged and goes without; the rest are not affected.

The environment API, the user API and `mondenkind status` show the node under `tailnet`,
with its addresses once it is up.

### Ports into the environment

Each `forward` opens a port on the node that leads to an address inside the environment:
`ssh dev.tail1234.ts.net` reaches the sandbox's port 22 above. The target must lie within
the environment's `addresses`; a node never leads anywhere else. Who gets through is decided
the way the user API decides who is calling: the connection's tailnet address names a
device, the device's owner is looked up, and only the environment's approvers (its owner,
or the members of the owning group) are let in, from their own devices. Everyone else,
tagged devices included, has the connection closed on them, and the log says why.

The ACL still has to allow the traffic: a rule such as
`{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:mondenkind-env:22"]}` lets
members reach port 22 of every environment node; ProxyBox then narrows it to the approvers.

## Who you are

Only a person's own device counts. Tagged devices (servers, CI runners, agent hosts) are
nobody to Tailscale and to ProxyBox, so a sandbox or an agent on a tagged machine cannot
act as its owner. Ask the node who it thinks you are:

```sh
curl http://mondenkind.tail1234.ts.net/v1/me
# {"user":"alice","login":"alice@example.com","device":"alices-laptop"}
```

A device nobody owns, a tagged device, or a login no user carries is answered with 403 and
the code `unknown_person`.

## Deciding requests

The user API shows a person the environments they approve for (the ones they own, and
those owned by a group they are a member of) and the requests made from them. Decisions
are made as the person the tailnet says is calling; there is no `by` to fill in, and a body
that carries one is rejected.

```sh
curl http://mondenkind.tail1234.ts.net/v1/environments
curl 'http://mondenkind.tail1234.ts.net/v1/requests?state=pending'
curl -X POST -H 'content-type: application/json' -d '{"expires_in": "1h"}' \
  http://mondenkind.tail1234.ts.net/v1/requests/<id>/approve
curl -X POST -H 'content-type: application/json' -d '{"reason": "not today"}' \
  http://mondenkind.tail1234.ts.net/v1/requests/<id>/deny
curl -X POST http://mondenkind.tail1234.ts.net/v1/requests/<id>/revoke
```

A request from anyone else's environment is answered with 404 `unknown_request`, as if it
did not exist. The limits are the ones Slack and the operator API apply: an approval may
not outlast the permission set's `max_request_duration`, and only pending requests are
decided.
