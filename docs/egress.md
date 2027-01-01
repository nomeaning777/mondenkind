# Egresses: going out through a Tailscale exit node

An **egress** is a way out to the internet through one of your tailnet's exit nodes: a
device in Japan, say, or a VM at a cloud provider that runs Tailscale as an exit node. With
one, a site sees the exit node's address, not ProxyBox's. There are two ways to use it:

- **An environment goes out through it, all of it.** Its definition names the egress, and
  every connection it makes to the internet goes out there: through the proxy, by the
  transparent listeners, over raw TCP alike. Nothing changes inside the environment.
- **Some connections go out through it.** A connection through the forward proxy chooses
  the egress, by the user name of its proxy credentials or by the egress's own port, and
  `mondenkind egress exec` does that for one command.

Either way it goes out there or not at all: when the egress is not up, the connection fails,
and nothing goes out directly instead. A permission set must give the egress to the
environment, always or once a request for the set is approved.

The exit node is not mondenkind's to make: it is a device of your tailnet that already
offers to be an exit node, and mondenkind only uses it.

## How it works

Each egress has a tailnet node of its own, run by ProxyBox's tailnet daemon like the
others (`docs/tailscale.md`): `<hostname>-egress-<name>`, `mondenkind-egress-jp` for the
egress `jp` of a ProxyBox whose node is `mondenkind`. That node uses the exit node, and is
an **egress node**: what it connects to, it reaches through the exit node and in no other
way. The environments never touch the tailnet; ProxyBox decides on each connection as
always, and when the connection is to go out through an egress, ProxyBox has the egress
node make it.

```mermaid
flowchart LR
  VM[environment] -->|DNS, proxy, redirected 80/443, raw TCP| PB[ProxyBox<br/>decides]
  PB -->|no egress| NET[the internet]
  PB -->|egress jp| EJ[mondenkind-egress-jp] --> XJ[exit node jp-exit] --> NET2[the internet]
```

On the way:

- **The name is resolved through the exit node.** Tailscale sends the lookups of a node
  that uses an exit node to the exit node's own resolver, so a CDN or a site that decides by
  where it is asked from answers as it would the exit node.
- **Every address must be public.** An answer with an address on a private network is
  refused, and nothing is dialed: through the exit node, such an address would be the exit
  node's own network, a home router's say. The egress node itself dials public addresses
  alone, and the tailnet's ACL is the third guard (below).
- **The egress node dials by address, through the exit node alone.** tsnet, Tailscale's
  library the daemon is built on, would connect over the host's network whenever the
  tailnet has no route to an address: before the exit node is chosen, after its routes
  are withdrawn, after it is gone. An egress node never does: while its exit node is not
  up, its connections and lookups fail.

What does not change:

- **Names on the tailnet** (under its split DNS suffixes) are reached from the
  environment's own tailnet node as before (`docs/tailscale.md`), whatever its egress.
- **Other environments** are reached as before (`docs/environments.md`).
- **An address on a private network** that a `tcp` rule of the definitions names
  (`docs/tcp.md`) is reached over the host's network as before: it is ProxyBox's network,
  not the internet.
- **A Cloud SQL instance's private address** (`docs/cloudsql.md`), one the Admin API says
  is `PRIVATE`, is reached over the host's network as before, whatever its range: it is the
  instance's VPC, not the internet. Its public address, one it says is `PRIMARY`, goes out
  through the egress, as raw TCP to a host does, at the address ProxyBox learnt for it.
- **ProxyBox's own calls** go out as before, over the host's network: the tokens of GitHub
  Apps, Google's, PagerDuty's and Slack's tokens, the calls to Warpgate's API, and the MCP
  servers ProxyBox relays.
- **The environment's own lookups** go to ProxyBox's DNS and on to its usual upstream, not
  through the egress: an egress chooses where connections come from, and does not hide the
  names an environment looks up. The address a connection goes to is resolved again when it
  is made, at the egress.

The exit node sees every connection come from the egress node, not from the environment.
Which environment made it is in ProxyBox's log, in the environment's own (`mondenkind
env-log`, an entry for `egress:jp`) and on the audit trail (`docs/audit.md`). The trail's
`access.allowed` for `egress:jp` is the number of connections, by environment and hour, that
were allowed to go out through the egress, counted when each was allowed, as for a host: a
tunnel once it is connected, a connection that is looked into before its first request. It
is not the number that got anything through: one whose requests then failed is counted too,
and its failures as `access.failed`.

## Configuring ProxyBox

```toml
[tailscale]
# ... as in docs/tailscale.md
egress_tag = "tag:mondenkind-egress" # optional: the egress nodes' tag; `tag` otherwise

[tailscale.egress.jp]
exit_node = "jp-exit" # the exit node's MagicDNS name
exit_node_tag = "tag:exit" # optional: only a device with this tag is taken for it

[tailscale.egress.vultr-sgp]
exit_node = "vultr-sgp"
# optional: a forward proxy whose connections all go out here
proxy_listen = ["0.0.0.0:3129"]
```

- The name of an egress (`jp`) is what the definitions and the clients use: `a-z`, `0-9`
  and `-`. Its node's name, `<hostname>-egress-<name>`, must fit in a DNS label, 63
  characters.
- `exit_node` is the device's MagicDNS name, as `tailscale set --exit-node` takes it: its
  first label (`jp-exit`) or the whole name (`jp-exit.tail1234.ts.net`). The egress node
  takes the device of that name that offers to be an exit node and whose exit routes are
  approved, and looks again every five seconds: when the name passes to another device
  (the old one deleted, a new one joining under the name), it follows the name. Name the
  device by its MagicDNS name, not its OS host name, which several devices may share.
- `exit_node_tag` keeps the name from being taken by just any device: only one that carries
  the tag is the exit node. Only the tag's owners in the ACL can give a device the tag, so a
  device somebody joins under the same name does not become the exit node.
- `proxy_listen` opens a forward proxy whose every connection goes out through the egress,
  for clients that cannot choose it otherwise
  ([Choosing an egress for a connection](#choosing-an-egress-for-a-connection)). An address
  is one egress's, and not `[http] listen`'s.
- `egress_tag` is the tag the egress nodes are registered with. Give them one of their own,
  so that the ACL lets them, and nothing else of ProxyBox's, out to the internet.

Egress nodes are ephemeral, like every node ProxyBox makes, and keep their keys in `key_dir`.
They join when ProxyBox starts; one that cannot join (the coordination server or the API
does not answer, say) is logged and tried again every half minute, and meanwhile its
connections fail. With `udp_ports`, each egress node takes a fixed port, after ProxyBox's
own node and before the environments' nodes, so the range must have room for them
(`docs/tailscale.md`, "Direct connections"): an egress carries all of an environment's
traffic, and a relayed one is slow.

Run the tailnet daemon of ProxyBox's own release, as the image ships them, and keep
`[tailscale] daemon`, where it is set, pointing at that one. A daemon from before egresses
takes an egress node for an ordinary one, which would connect over the host's network.
ProxyBox sees that from the daemon's answer when the node joins, and sends nothing through
such a node; still, do not replace the daemon's binary while ProxyBox runs.

`mondenkind-proxybox check` checks the section. At start, ProxyBox logs the egresses whose
nodes are up and those that are not, and warns of egresses the definitions name that the
configuration does not declare.

## Setting up Tailscale

1. **The exit node.** On the device, `tailscale set --advertise-exit-node`, and approve its
   exit routes in the admin console (or with `autoApprovers`). Tag it if you name a tag in
   `exit_node_tag`.
2. **The tag.** Declare `egress_tag` in `tagOwners`, with `tag` among its owners, so that
   ProxyBox's OAuth client may mint keys for it, as for `environment_tag`:

   ```jsonc
   "tagOwners": {
     "tag:mondenkind":        ["autogroup:admin"],
     "tag:mondenkind-egress": ["autogroup:admin", "tag:mondenkind"],
     "tag:exit":              ["autogroup:admin"],
   },
   ```
3. **Access.** Let the egress tag out to the internet through exit nodes, and nowhere else:

   ```jsonc
   { "action": "accept", "src": ["tag:mondenkind-egress"], "dst": ["autogroup:internet:*"] },
   ```

   Nothing else needs to reach the egress nodes, and they need nothing else on the tailnet.
   `autogroup:internet` is only the internet through an exit node, never a device of the
   tailnet or the exit node's own network: the third guard after ProxyBox's and the egress
   node's.

If the tailnet's DNS settings name global nameservers with "Use with exit node", Tailscale
sends the egress nodes' lookups to those instead of the exit node's resolver.

## Giving environments an egress

A permission set gives egresses, by their names in the configuration:

```toml
# definitions.toml
[permission_sets.egress-jp]
description = "go out through Japan"
egress = ["jp"]

[permission_sets.egress-vultr]
egress = ["vultr-sgp"]
max_request_duration = "8h"

[users.alice]
permission_sets = ["egress-jp"] # always
requestable_permission_sets = ["egress-vultr"] # once a request is approved
```

An egress reaches no host by itself: which hosts an environment reaches is for its other
permissions to say, whichever way it goes out. Like a role at Warpgate, an egress comes only
with its set; `mondenkind request --set egress-vultr` asks for it, and a request for the
egress alone is refused.

To have an environment go out through an egress, all of it, name the egress in its
definition, or, for a KubeVirt VM, in its annotation:

```toml
[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32"]
egress = "jp"
```

```yaml
metadata:
  annotations:
    mondenkind/egress: "jp"
```

The egress takes effect while a set of the environment's gives it. When none does (the set
was never given, or the approval that gave it ended), the environment's connections to the
internet are refused, not let out directly. The environment's log says which egress was
refused, for which host, and which set to ask for.

## Choosing an egress for a connection

A connection through the forward proxy may choose an egress, whether or not the
environment's definition names one; its choice comes first. A set of the environment's must
give that egress too. There are two ways to choose:

- **The proxy user name**, `egress-<name>`, with a password, any one:

  ```sh
  HTTPS_PROXY=http://egress-jp:mondenkind@proxybox:3128 curl https://example.com/
  ```

  Clients that send credentials to the proxy before they are asked choose this way: curl,
  Go's `net/http`, Python's requests, Node's undici. Leave the password in: requests and
  undici send no credentials for a URL without one, and the connection would then go out
  as if nothing were chosen. The name is only a choice: the environment is still known by
  its address, and the credentials go no further than the proxy.
- **The egress's own port** (`proxy_listen`): every connection to it chooses the egress, and
  one whose credentials name another egress is refused. Clients that send credentials only
  once a proxy asks for them, browsers among them, choose this way.

```sh
mondenkind egress exec jp -- curl https://example.com/
```

runs a command with `HTTP_PROXY` and `HTTPS_PROXY` (and their lower-case forms) choosing the
egress by the user name, at its own port where it has one, and `NO_PROXY` leaving ProxyBox
out. Nothing else
changes: a program that ignores those variables goes out as the environment does.
`mondenkind egress` lists the egresses the environment may go out through and how each
stands; `mondenkind status` shows them too, with the environment's own marked.

The transparent listeners and raw TCP take no choice: what they carry goes out through the
environment's own egress, if it has one, and directly otherwise.

## When an egress is not up

An egress is not up while its node is not on the tailnet, or while its exit node is not
there for it: no device of that name, none with the tag, one that does not offer to be an
exit node or whose routes are not approved, or one that is offline. Its connections fail
with `502 Bad Gateway`, and nothing goes out another way; the environment's log says the
egress and why, and that it is not a matter of permission:

```text
4s ago  failed   connect  egress:jp  egress jp is not up: jp-exit is offline
        e.g. www.example.com:443
        -> not a matter of permission: nothing goes out another way while it is down; try again later, or tell the user
```

An egress no set gives is refused, and the log names the set to ask for:

```text
9s ago  refused  connect  egress:vultr-sgp  not granted
        e.g. www.example.com:443
        -> ask: mondenkind request --set egress-vultr
```

`mondenkind egress` and `mondenkind status` show the same, and so do the environment API and
the user API (`egresses` of an environment). ProxyBox looks at every egress every five
seconds and logs when one comes up or goes down. An egress comes back by itself once its exit
node does.

| What the environment sees                                              | Why                                                                                       |
| ---------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `403`, `egress jp is not granted to this environment`                  | No set of the environment's gives the egress.                                             |
| `502`, `egress jp is not up`                                           | The egress node is not on the tailnet, or the exit node is gone, offline or not approved. |
| `502`, `egress jp is not configured on this ProxyBox`                  | The definitions or the client name an egress the configuration does not declare.          |
| `502`, `name resolution failed` (log: `resolves to a private address`) | The exit node's resolver answered with an address that is not public.                     |
| `400`, `"…" is not the name of an egress`                              | The proxy user name names no egress.                                                      |

## Not covered

- Making or removing exit nodes (a VM at a cloud provider, say): they are the tailnet's.
- Mullvad's exit nodes.
- Choosing an egress by host ("this domain always goes out through jp"), a PAC file, and
  proxies on the tailnet other than exit nodes.
