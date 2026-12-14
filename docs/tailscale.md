# ProxyBox on a tailnet

With a `[tailscale]` section, ProxyBox joins your Tailscale network as a device of its own
and serves the **user API** there: the API for people, as opposed to the environment API
(for sandboxes, identified by address) and the admin API (for the operator, on loopback).
Who is calling is never claimed; it is read off the tailnet: the connection's source
address names a device, the node that took the connection asks its tailnet whose device it
is, and the definitions map that login to a user.

```toml
[tailscale]
tailnet = "tail1234.ts.net"
oauth_client_id = "k0123456CNTRL"
oauth_client_secret_file = "/etc/mondenkind/tailscale-oauth-secret"
tag = "tag:mondenkind"
environment_tag = "tag:mondenkind-env" # optional: the environments' nodes, `tag` otherwise
environment_extra_tags = ["tag:team-a"] # optional: tags an environment may add
hostname = "mondenkind" # the node: http://mondenkind.tail1234.ts.net/
key_dir = "/var/lib/mondenkind/tailnet" # node keys live here; nodes come back as themselves
```

## The tailnet daemon

The nodes are run by Tailscale's own code: `mondenkind-tailnetd`, a Go program on
[tsnet](https://pkg.go.dev/tailscale.com/tsnet) that ProxyBox starts as its child and talks
to over three Unix sockets in `socket_dir` (`/run/mondenkind/tailnet` by default): the
control socket (HTTP with JSON: join and leave nodes, listen, who is at an address, which
names the tailnet's DNS owns), the dial socket (one connection per outgoing connection) and
ProxyBox's inbound socket (one connection per connection a node accepted). The policy stays
in ProxyBox: it mints the auth keys, assigns the ports and decides who may connect; the
daemon only has to be Tailscale.

If the daemon exits, ProxyBox starts it again, joins the nodes again (their keys are in
`key_dir`, one directory per node, so they come back as the same devices) and listens again.
Meanwhile the tailnet is out of reach and connections through it break; everything else
goes on. The daemon exits with ProxyBox. `daemon = "/path/to/mondenkind-tailnetd"` names
the binary when it is not on PATH, and `daemon_verbose = true` forwards tsnet's own logging
at debug level.

```toml
[users.alice]
tailscale = "alice@example.com" # the login shown in the Tailscale admin console
```

## Setting up Tailscale

1. **Tags.** Declare the tags in the ACL's `tagOwners`. With a separate `environment_tag`,
   make `tag` one of its owners, so that a credential for `tag` may mint keys for it too,
   and the same for every tag of `environment_extra_tags`
   ([Tags of an environment's own](#tags-of-an-environments-own)):

   ```jsonc
   "tagOwners": {
     "tag:mondenkind":     ["autogroup:admin"],
     "tag:mondenkind-env": ["autogroup:admin", "tag:mondenkind"],
     "tag:team-a":         ["autogroup:admin", "tag:mondenkind"],
   },
   ```

   Without `environment_tag`, an environment's node with tags of its own carries `tag` and
   those together, which is not the OAuth client's tags exactly. Every tag of its key must
   then be owned by `tag`, `tag` itself included, and a tag does not own itself unless
   `tagOwners` says so:

   ```jsonc
   "tagOwners": {
     "tag:mondenkind": ["autogroup:admin", "tag:mondenkind"],
     "tag:team-a":     ["autogroup:admin", "tag:mondenkind"],
   },
   ```

2. **OAuth client.** In the admin console, create an OAuth client with the scope
   `auth_keys` (to mint the keys nodes join with), and give it exactly `tag`, nothing more. A key must
   carry the credential's tags exactly, or tags those own: a credential holding both tags
   can mint for neither alone, and Tailscale answers 400 "requested tags are invalid or not
   permitted". Put the secret in `oauth_client_secret_file`, mode 0600. ProxyBox never
   prints it.
3. **Access.** Let people reach the nodes: rules such as
   `{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:mondenkind:80"]}` for
   the user API and `["tag:mondenkind-env:22"]` for the environments' SSH. What the
   environments are to reach on the tailnet, let `tag:mondenkind-env` reach
   ([Names on the tailnet](#names-on-the-tailnet)).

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

The fix is to bind a fixed UDP port per node and tell peers an address that leads to it
(tsnet's static endpoints); the configuration names the ports and the addresses:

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
The nodes announce their own interface addresses too, as every Tailscale node does; in a pod
those are pod addresses, which peers try and give up on.

Check with `tailscale ping <node>` from your device: `pong from … via DERP` is relayed, a
direct endpoint means it worked.

### Packet size

A node sends packets of up to 1340 bytes: its tunnel's MTU of 1280, plus 60 bytes of
WireGuard, UDP and IP headers. A link on the way that carries less (a tunnel the host's uplink
goes through, say) drops them, and only direct connections suffer: relayed ones travel over
TCP, which is sized for the path. The sign is a connection that works until something large is
sent. The TLS handshake completes and a small request is answered, but a request of more than
about a kilobyte (a GitHub token request with its JWT) never arrives, and the other end closes
after a while: `connection closed before message completed` from the proxy, and in the log a
`dial ended` with bytes sent and nothing beyond the handshake received. Lower `mtu` until it
works:

```toml
[tailscale]
mtu = 1100 # the tunnel's MTU; Tailscale's default, 1280, when unset
```

## Names on the tailnet

Hosts that live only on the tailnet, behind a subnet router say, are not in the public DNS,
and ProxyBox's upstream cannot resolve them. The tailnet's split DNS can (admin console, DNS,
"Add nameserver" with "Restrict to domain"), and every node has those settings: names under
a split DNS suffix live on the tailnet, and are ProxyBox's private names. Nothing is
configured here; ProxyBox's node reads the suffixes from the tailnet every half minute, and
the startup log lists them.

An environment reaches such names from its own node ([Environment nodes](#environment-nodes))
and in no other way. It is answered for them from `[tcp] addresses` (see `docs/tcp.md`),
never with the real, private address, and ProxyBox connects on its behalf from its node,
which resolves the name over the tailnet and reaches the host through the subnet router,
HTTP(S) and raw TCP alike. The tailnet's ACL sees the environment's node, and so does the
host, unless a subnet router on the way puts its own address in the node's place
(Tailscale's default for subnet routers).

An environment that cannot connect to the tailnet reaches nothing there:

- One whose definition gives it no node is refused such names, whatever its grants say: its
  lookups are answered `REFUSED`, whatever they ask, and its connections `403`. Its log says
  that no permission would help.
- One whose node is not up (joining, failed to join, or without a UDP port) has its
  connections to such names fail until the node is up; its lookups are answered as ever.

Neither goes by ProxyBox's node instead, and such a name is never resolved through the
public DNS either, where it may stand for another host.

The policy applies as always: a name nobody granted is refused before anything is resolved,
and nothing is said of the tailnet then. The tailnet's ACL must let the environments' tag
(`environment_tag`, or `tag` without one) reach both the DNS servers (UDP 53) and the hosts
they name, and the subnet router's routes must be approved.

ProxyBox's own node is ProxyBox's alone: the user API is on it, and ProxyBox's own calls go
from it, the token requests to a GitHub Enterprise Server whose name lives on the tailnet,
and the calls to a Warpgate's API where `[warpgate]` says `via_tailnet = true`, whatever the
name in `url`: a MagicDNS name, a split DNS one, or a tailnet address
([warpgate.md](warpgate.md#configuring-proxybox)). No environment's connection goes from it,
so that with a separate `environment_tag` the ACL can give ProxyBox's tag what ProxyBox
needs, and the environments' tag what the environments may reach, and no more.

## Environment nodes

An environment can have a node of its own, so that it has a name on the tailnet and reaches
what lives there ([Names on the tailnet](#names-on-the-tailnet)); an environment without
one reaches nothing on the tailnet:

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
one, one that lost it or changed its hostname leaves the tailnet for good, and one whose
tags changed leaves and joins again ([below](#tags-of-an-environments-own)). An environment
whose node fails to join is logged and goes without; the rest are not affected. With
`udp_ports`, every node takes a port of the range, so the range bounds how many environments
are on the tailnet. `forward` may be left out: a node with no ports open still carries the
environment's connections to the tailnet.

The environment API, the user API and `mondenkind status` show the node under `tailnet`,
with the tags its definition gives it, and its addresses once it is up under that hostname
carrying those tags.

### Tags of an environment's own

Every environment's node carries `environment_tag`, so the ACL's rules for that tag hold
for all of them. For an environment that is to reach more than the others, or be reached by
more people, `tags` gives its node tags of its own besides, and the ACL says what those
add. Tags only add: the rules for `environment_tag` still hold for the node, so a tag of
its own cannot keep out anyone they let in.

```toml
[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32"]
tailnet = { hostname = "dev", tags = ["tag:team-a", "tag:db-reader"] }
```

Tags are read in lower case, as Tailscale reads them in the ACL: `tag:Team-A` is
`tag:team-a`. Only tags listed in `[tailscale] environment_extra_tags` may be given, and
never `tag`, which would make the node ProxyBox's to the ACL. Definitions that give a node
any other are refused when applied (`apply`, `PUT /v1/definitions`, `run --apply`), and a
node whose tag is no longer listed when ProxyBox starts does not come up. The Kubernetes
sidecar takes tags from a VM's `mondenkind/tailnet-tags` annotation in the same way, and
leaves out the ones the list does not have ([kubevirt.md](kubevirt.md#environments)).

A node's tags are those of the key it joined with, and ProxyBox's OAuth client has `tag`
alone: each tag of `environment_extra_tags` needs `tag` among its owners in `tagOwners`,
and so does `tag` itself when there is no `environment_tag`
([Setting up Tailscale](#setting-up-tailscale)). Without it Tailscale refuses to mint the
key (400, the requested tags being invalid or not permitted), and that environment's node does
not come up, which the log says; the other environments are not affected.

Changing a node's tags takes a new device, as changing its hostname does: the node leaves
the tailnet and joins again with a key for the new tags, so its addresses change and the
connections through it break. The same happens when the tags changed while ProxyBox was
down: a node that comes back carrying other tags than its definition gives it is logged
out and joins again. Changing only `forward` keeps the node. This is for the
environments' nodes alone: ProxyBox's own node and the egress nodes come back with their
keys as the devices they are, carrying the tags they joined with.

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

## Egresses

ProxyBox can also send environments' connections to the internet through the tailnet's exit
nodes, each from a node of its own (`[tailscale.egress.<name>]`, tagged `egress_tag`):
for a whole environment, whose definition names the egress, or for the connections that
choose it. Such connections go out through the exit node or fail; they never go out directly
instead. [egress.md](egress.md) is the guide.

## Who you are

Only a person's own device counts. Tagged devices (servers, CI runners, agent hosts) are
nobody to Tailscale and to ProxyBox, so a sandbox or an agent on a tagged machine cannot
act as its owner. The node that took the connection answers from what the coordination
server told it about its peers (Tailscale's `whois`), so no API call is made and a device
the ACL hides from that node is nobody to it. Ask the node who it thinks you are:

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

`mondenkind user request` lists the same requests and revokes approvals from the person's
own device, on the same user API (`--api`, or `MONDENKIND_USER_API`):

```sh
export MONDENKIND_USER_API=http://mondenkind.tail1234.ts.net
mondenkind user request list --state approved   # id, environment, state, what it asks for
mondenkind user request revoke <id>             # request <id> from environment dev is revoked by alice
```

What the request grants stops applying at once, and the value of a temporary secret it
declares is deleted. Only an approved request can be revoked: one in any other state is
refused, and the CLI says which state it is in. A request from anyone else's environment is
refused as unknown, as above. A refusal exits with a non-zero status. Approving and denying
are not in the CLI; they are done in Slack or Matrix, or with the calls above.
