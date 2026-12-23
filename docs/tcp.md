# Raw TCP

HTTP(S) carries the name of the host it is for, and ProxyBox decides on that name: in the
DNS, at the proxy, and inside the connection where a grant is limited. Anything else over
TCP, such as SSH, a database or a message queue, carries no name and nothing ProxyBox can
read. The `tcp` permission kind grants such connections by host _and port_, and passes the
bytes through untouched.

## Granting it

```toml
[permission_sets.database]
description = "the staging database"
tcp = [{ domain = "db.example.net", ports = [5432, "6000-6010"] }]
```

- `domain` takes the same forms as elsewhere: exact, `*.suffix`, `regex:...`; or an IPv4
  address, for a server that has no name ([below](#a-server-without-a-name)).
- `ports` are numbers or `"first-last"` ranges; 0 is refused. The CLI writes them as
  `--tcp db.example.net:5432` or `--tcp host:22,6000-6010`, which may be requested like any
  other permission and shows up as `tcp db.example.net:5432,6000-6010`.

Ports 80 and 443 are not special in a `tcp` rule, but HTTP(S) grants come first there: a
connection to 443 is decided by the `domains`/`http` grants wherever one covers the host
(intercepted or tunnelled as they say), and only a host no such grant covers falls back to a
`tcp` grant for 443, as a plain tunnel. Plain HTTP on port 80 is forwarded by the proxy and
takes an HTTP grant.

A `tcp` grant also lets the DNS answer the name: a connection cannot be made without that.

### A server without a name

Some servers are given as an address and a port and nothing else: the challenges of a CTF,
say, which are announced as `nc 203.0.113.5 1337`. The address is written where the name
would be, in a set and in a request alike:

```toml
[permission_sets.ctf]
description = "this weekend's challenges"
tcp = [{ domain = "203.0.113.5", ports = [1337, "9000-9010"] }]
```

```sh
mondenkind request --tcp 203.0.113.5:1337 --reason "the CTF's pwn 100" --for 6h --wait
nc 203.0.113.5 1337
```

`203.0.113.5` stands for the server's own address, here and in the examples: write the one
you were given. It is from a range kept for documentation, which is not on the internet, so
that definitions and requests that name it unchanged are refused.

Such a request is approved, runs out, is revoked and given back as any other.

- The grant is for that one address, on those ports. Addresses and names do not stand for
  one another: a grant for names covers no address, not even `regex:.*`, and one for an
  address covers no name that resolves to it.
- Only an IPv4 address that is public, or on a private network (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`), is taken, and one on a private network in the
  definitions alone ([below](#a-server-on-a-private-network)). Loopback, a link-local
  address (a cloud's metadata service among them), carrier-grade NAT (a tailnet's),
  ProxyBox's own range and any other that is not on the internet is refused in the
  definitions and in requests. There are no ranges of addresses: each is named.
- Some addresses are in a public range and still not the internet's, where a network uses
  such a range as its own. A grant for one changes nothing: an environment's address (in
  its `addresses`) is not reached by address at all, a Cloud SQL instance's in its VPC, once
  ProxyBox has learnt it ([cloudsql.md](cloudsql.md)), takes a `cloudsql` grant, and one
  that ProxyBox handed out for a name stands for that name.
- Prefer the name where there is one. An address says little to whoever approves, and
  ProxyBox does not follow the server when it moves.
- Ports 443 and 80 of an address are led to the transparent HTTP(S) proxy, like those of any
  other. On 80 plain HTTP works (`curl http://203.0.113.5/`), and nothing else does. On 443
  nothing does, since TLS to an address carries no name to tell the server by. The forward
  proxy takes both ports as raw TCP: `curl -p -x http://proxybox:3128 ...`,
  `nc -X connect -x proxybox:3128 203.0.113.5 443`.

### A server on a private network

A server on the network ProxyBox runs in, such as a tool the environments are to reach at
`192.168.10.5:8888`, is granted by its address in the definitions, as a server on the
internet is:

```toml
[permission_sets.build-cache]
description = "the build cache on the office network"
tcp = [{ domain = "192.168.10.5", ports = [8888] }]

[users.alice]
permission_sets = ["build-cache"]
```

- The definitions alone grant such an address, since the administrator writes them. A
  request for one by itself (`mondenkind request --tcp 192.168.10.5:8888`) is refused, and
  an approval of one that ProxyBox took up to 0.5.0 grants nothing. A set that names one
  may be made requestable (`requestable_permission_sets`): it is then asked for and approved
  as any set, and grants what the administrator wrote in it.
- ProxyBox connects to it over its own network, as to a declared upstream
  ([upstreams.md](upstreams.md)), and never through an egress ([egress.md](egress.md)),
  where it would be the exit node's network.
- A name never leads to a private network: one that resolves to a private address is refused
  at the DNS and at the proxy, whatever is granted. The address is what is granted.
- The rest is as for an address on the internet: the grant is for that one address, on those
  ports, connected to by the address; plain HTTP on port 80, and on 443 the forward proxy
  alone. An environment's own address, ProxyBox's range (`[tcp] addresses`) and a Cloud SQL
  instance's address in its VPC are not reached by it, whatever is granted (above).
- Where ProxyBox is not the environment's gateway, `mondenkind setup` leads connections to
  the address, on the ports granted, to the relay ([below](#reaching-the-host)). In an
  environment of `mondenkind local`, the rules lead a few ports of every address to ProxyBox,
  and no other ([below](#reaching-the-host)): on 8888, the server is reached through the
  forward proxy, as `nc -X connect -x <ProxyBox>:3128 192.168.10.5 8888`.

### Upgrading a ProxyBox from before addresses

Up to 0.5.0 an address in a `tcp` rule was taken and did nothing. Look through the definitions
for such rules before upgrading:

- One with an address that is neither public nor on a private network is now an error. The
  definitions are refused when they are next applied, and a ProxyBox that applies them as it
  starts (`run --apply`, as in `examples/compose`) does not start until the rule is taken out.
- One with a public address, or one on a private network, takes effect at once, without being
  applied again: a set in the store grants the address from the first start on, and so does
  a request for a public one that was approved and has not run out. A request for an address
  on a private network grants nothing.

### Upgrading a ProxyBox that refused private networks

Up to 0.7.0 an address on a private network was refused in a `tcp` rule of the definitions, as
in a request. Definitions that 0.6.0 or 0.7.0 applied name none, and with them nothing in force
changes on upgrading: such an address is reached once a set names it.

The store may still hold definitions that 0.5.0 or an earlier version applied, where the store
was carried over without applying the definitions since. 0.6.0 and 0.7.0 kept a set of those
that names an address on a private network, and refused connections to it; from this version
on, that address is reached at the first start. Before upgrading such a ProxyBox, apply the
definitions once more with the version it runs (`mondenkind-proxybox apply`): a rule naming
an address on a private network is refused then, and once it is applied, the store holds
what the file says. An approval of such an address asked for by itself grants nothing,
whichever version took it.

The environment's network has to lead such connections to ProxyBox too
([below](#reaching-the-host)).

### Other environments

Another environment is no host and takes no `tcp` grant. It is reached under a name of
ProxyBox's own, by the same ways as below, where its own definition and the other's sets say
so: [environments.md](environments.md).

## Reaching the host

A `tcp` grant is used in one of two ways, and ProxyBox decides both the same way.

**Through the forward proxy.** Tools that speak HTTP `CONNECT` set `ALL_PROXY` (or their own
option) to ProxyBox's port 3128 and ask for `host:port`; SSH takes
`-o ProxyCommand='nc -X connect -x proxybox:3128 %h %p'`. ProxyBox allows the tunnel when a
`tcp` grant covers the host and the port, and refuses otherwise with a 403 whose body says
`port 22 of db.example.net is not granted; raw TCP takes a tcp grant for the host and port`.
Connections are asked for by name, or by an address that a grant names; any other address
is refused.

**Transparently.** Most tools do not know about proxies, so the name has to travel in the
address. ProxyBox's DNS answers a name granted over raw TCP not with its real address, which
the environment could not reach anyway, but with one of its own, from `[tcp] addresses`
(198.18.0.0/16 by default, the range RFC 2544 reserves for benchmarking, where nothing real
lives). Each name gets one address, the same across restarts (they are kept in the store) and
for every environment. The environment's network leads connections to that range back to
ProxyBox, which knows the name each address stands for, and decides as above for the port
the client used. `AAAA` queries for such names are answered empty, so that clients use the
IPv4 address.

How the connections get back depends on the network:

- When ProxyBox is the environment's gateway, as in `examples/compose`, a netfilter rule in
  ProxyBox's network namespace redirects the range into `[tcp] transparent_listen` (port
  3940 in the example), where ProxyBox reads the original destination off the socket.
- When it is not, as in `examples/kubevirt`, where VMs and ProxyBox are peers on the pod
  network, the environment runs `mondenkind relay`: a small service of the CLI listening on
  port 3940, to which the VM's own nftables rules redirect the range (`redirect` in the
  `output` and `prerouting` chains, after the rules for ports 80 and 443). The relay reads
  each connection's original destination and asks ProxyBox's forward proxy for it with
  `CONNECT address:port`; ProxyBox takes the address as the name it stands for. Allowed, the
  bytes flow; refused, the relay closes the connection and logs ProxyBox's reason
  (`journalctl -u mondenkind-relay`).

A server granted by its address is connected to at that address, so there is nothing for the
DNS to answer, and the network has to lead connections to other addresses than the range's to
ProxyBox as well:

- When ProxyBox is the gateway, the netfilter rule redirects every TCP connection that is not
  for the isolated network itself, after the rules for ports 80 and 443. A rule written for
  the range alone (`-d 198.18.0.0/16`) is to be widened as `examples/compose` has it.
- When it is not, `mondenkind setup` writes a rule that leads connections to every public
  address to the relay, and leaves private networks (containers' in the environment, say)
  alone. A machine set up by an earlier version gets it when it next boots, or from
  `mondenkind setup`; the relay is restarted then, once, and the connections it carries end
  with it. The addresses on private networks that the definitions grant the environment, or
  let it ask for through a set, are led to the relay too, on the ports the sets name alone:
  ProxyBox lists them in `GET /v1/setup`, as they are when setup runs. An address a set came
  to name since is led there once the machine boots again, or `mondenkind setup` runs;
  until then, it is reached on the three ports below as any address is, and on its other ports
  through the forward proxy. ProxyBox may be at a public address itself, and its name may come
  to resolve to another: the rules leave the relay's own connections alone by the mark they
  carry (`SO_MARK` `0x3940`, for which the service has `CAP_NET_ADMIN`), and the relay passes
  other connections to ProxyBox's address straight on. Other rules of the machine's are to
  leave that mark as it is: a connection of the relay's that loses it, to an address of
  ProxyBox's that the rules were not written with, is led back to the relay, and each opens
  another until the relay runs out of files.
- In an environment of `mondenkind local`, ProxyBox's rules lead the range to it, and of the
  other addresses the three ports below alone: on its other ports, a server granted by its
  address, public or on a private network, is reached through the forward proxy, on port 3128
  of ProxyBox's address on the environment's network
  (`nc -X connect -x <ProxyBox>:3128 192.168.10.5 8888`, or a tool's own proxy option).

Three ports of every address are led to ProxyBox wherever the rules above are, whether the
address is led there otherwise or not: 80 and 443, to the transparent HTTP(S) proxy where
ProxyBox listens for them, and Cloud SQL's port (3307), as raw TCP, where ProxyBox carries
connections to Cloud SQL ([cloudsql.md](cloudsql.md)) and always in `mondenkind local`. On
them, a server granted by its address is reached as [above](#a-server-without-a-name) says:
plain HTTP on 80, the bytes as they are on 3307, and on 443 nothing but through the forward
proxy. On any other port, an address that the rules do not lead to ProxyBox is reached
through the forward proxy alone.

Where the rules lead a connection to ProxyBox, one to an address that no grant names is
refused there: the client sees it open and close at once, and `mondenkind env-log` has the
address and the port, and what to do about them. On the other ports than those three, some
connections are not led there, and ProxyBox neither sees nor logs them: in an environment that
runs the relay, one to an address on a private network, or to a port of one, that ProxyBox did
not list when setup ran; and in one of `mondenkind local`, one to any address outside the
range. Such a connection goes where the environment's own network takes it, which lets it
reach nothing: it times out or is refused there. Through the forward proxy
(`CONNECT address:port`), every connection reaches ProxyBox, which decides on it and logs it.

Either way the environment just connects, with no proxy settings:

```sh
dig +short db.example.net        # 198.18.0.1
psql -h db.example.net           # connects, through ProxyBox
ssh -T git@github.com            # with tcp = [{ domain = "github.com", ports = [22] }]
```

A host granted both over HTTP(S) and raw TCP resolves to a ProxyBox address too; its ports 80
and 443 are redirected into the transparent HTTP(S) proxy like anyone else's, which reads the
name from the connection, so nothing changes for HTTP(S).

## Limits worth knowing

- The redirect and the relay are a convenience, not the boundary: a root who removes them
  reaches nothing, since the network lets the environment reach only ProxyBox.
- UDP is not carried. Neither is anything to an address or a port that no grant names:
  there is no way to tell what it is. The one exception, for now, is Cloud SQL's server side
  proxy, at an address the Admin API was seen giving for an instance
  ([cloudsql.md](cloudsql.md)).
- Nothing inside a raw TCP connection is checked or logged; the grant is for the host and the
  port. Secrets are not injected, since there is no request to put them into.
- IPv4 only: the addresses handed out and those granted are IPv4, and so is what the
  transparent listener and the relay read off their sockets.
- The addresses are ProxyBox-wide: every environment resolving a name gets the same address.
  An address says _what_, never _who_; the policy is checked for the connecting environment on
  every connection.
- An upstream's name (`docs/upstreams.md`) is answered from the same range, but reached over
  HTTPS on port 443 alone, looked into: a `tcp` grant does not reach it.
- A name that lives on the tailnet is reached from the environment's own tailnet node, and
  an environment without one reaches none, however it is granted: its lookups of such a
  name are refused, and so are connections to an address it learnt elsewhere
  ([tailscale.md](tailscale.md#names-on-the-tailnet)).
