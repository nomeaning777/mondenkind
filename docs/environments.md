# From one environment to another

An environment reaches ProxyBox and nothing else, so not another environment either. Where
one is to serve the others, an agent that takes tasks from other agents (A2A, say), an MCP
server of one's own, the database of a test, ProxyBox carries the connection. Two things say
that it may:

- the environment that is reached **opens** the port to the others, in its own definition;
- the environment that connects holds a permission set that **reaches** the other one.

Either alone does nothing. The bytes pass as they are, as for raw TCP to a host outside
([tcp.md](tcp.md)).

```
writer ──▶ researcher.env.mondenkind.internal:9900 ──▶ ProxyBox ──▶ 10.0.0.11:9900 (researcher)
           a name only ProxyBox knows                   decides      the address its definition says
```

## Opening ports

```toml
[environments.researcher]
owner = "group:research"
addresses = ["10.0.0.11/32"]
serve = [{ port = 9900, to = "10.0.0.11:9900" }]
```

- `port` is the port the others connect to, under the environment's name; `to` is where it
  leads inside. The two ports may differ (`{ port = 80, to = "10.0.0.11:8080" }`).
- `to` lies within the environment's own `addresses`. Anything else is refused when the
  definitions are applied: ProxyBox connects from its own network, where much else could be
  reached.
- With KubeVirt the VM says it in an annotation, `mondenkind/serve: "9900"` (or
  `"9900, 80:8080"`), and the sidecar fills in the VM's address
  ([kubevirt.md](kubevirt.md)).
- Opening a port lets nobody in by itself. It says what may be reached; who reaches it is
  for the sets to say.
- The program inside has to listen on that address. One that listens on `127.0.0.1` alone is
  not reached, and the env-log of whoever tries says so.

## Reaching them

```toml
[permission_sets.ask-research]
description = "the research group's agents"
# every environment of the group's
environments = [{ owner = "group:research", ports = [9900] }]

[permission_sets.ask-researcher]
# one of them
environments = [
  { owner = "group:research", environment = "researcher", ports = [9900] },
]
```

- `owner` is always said: `user:<name>` or `group:<name>`, one the definitions declare. An
  environment is reached while it is that owner's. With KubeVirt an environment's name is a
  label on a VM, and of two VMs carrying one name the first by namespace has it; a name alone
  could so come to stand for somebody else's VM, and what was meant for the one would go to
  the other. Under another owner the name is not what was granted, and nothing reaches it.
- `owner` is who the environment belongs to, not a group it merely draws on
  (`additional_groups`).
- Without `environment`, every environment of the owner's is reached, those made later too.
  With it, that one.
- `ports` are numbers or `"first-last"` ranges, as for `tcp`. A set reaches the ones it
  names, among those the environment opens.

Who holds such a set is said as for any set, by owner or by environment:

|                 | every environment of an owner              | one environment                                               |
| --------------- | ------------------------------------------ | ------------------------------------------------------------- |
| who connects    | the set is the owner's (`permission_sets`) | chosen for it, among the owner's `selectable_permission_sets` |
| what is reached | `owner` alone                              | `owner` and `environment`                                     |

```toml
# every environment of group hermes reaches group research's
[groups.hermes]
permission_sets = ["ask-research"]

[users.alice]
selectable_permission_sets = ["ask-researcher"]

# of alice's environments, this one alone reaches `researcher`
[environments.writer]
owner = "user:alice"
addresses = ["10.0.0.2/32"]
permission_sets = ["ask-researcher"]
```

A set in `requestable_permission_sets` is asked for from inside and approved for a time, like
any other. The access itself is **not asked for by itself**: `mondenkind request` has no
flag for it, and the API refuses it. Whoever approves a request answers for the environment
that asks, not for the one it would get into; which environments reach whose is written in
the definitions.

## Names

An environment is `<its name>.env.mondenkind.internal` to the others. The domain is
ProxyBox's to choose:

```toml
[dns]
environment_domain = "env.mondenkind.internal" # the default; two labels or more
```

- ProxyBox's DNS answers the name from the address book ([tcp.md](tcp.md)), to environments
  whose sets reach the environment as it is now: there, and its owner's. To anyone else the
  name is `REFUSED`, as it is while the environment is stopped.
- Names under the domain are ProxyBox's alone. None is asked of the resolvers, and no
  `domains`, `http` or `tcp` grant covers one, however wide it is written: a set that allows
  every host allows no environment. The domain also comes before the tailnet's own names
  ([tailscale.md](tailscale.md)), should a suffix there cover it.
- Nothing else is under the domain: `a.b.env.mondenkind.internal` and the domain itself are
  refused.

`mondenkind status` says both sides of it:

```
serves: researcher.env.mondenkind.internal (to other environments)
  :9900 -> 10.0.0.11:9900
reaches:
  archive.env.mondenkind.internal    opens none of the ports granted (group:research)
  librarian.env.mondenkind.internal  :9900 (group:research)
```

The first is what the others connect to, shown where the environment opens anything. The
second is every environment a set of this one reaches now, each with the ports open to it
there.

## How a connection gets there

By the ways raw TCP takes ([tcp.md](tcp.md)), and decided the same on each:

- **Transparently.** The name resolves to an address from the book, and the environment's
  network leads the connection to ProxyBox: the redirect where ProxyBox is the gateway,
  `mondenkind relay` where it is not. Nothing is set up for it beyond what `tcp` needs.
- **Through the forward proxy.** `CONNECT researcher.env.mondenkind.internal:9900`, or a
  plain `http://researcher.env.mondenkind.internal:9900/` request to the proxy, which an HTTP
  client with proxy variables sends by itself.

Every port the environment opens is reached alike, 80 and 443 too: nothing is intercepted,
and no rule for hosts applies. The environment's real address is no way in; connections by
address are refused as ever.

## What is decided, and what is said

A connection is led into the other environment when all of this holds, at that moment:

1. a set the connecting environment holds reaches the other one: its owner is the one the
   set says, and its name too where the set names one;
2. that set has the port;
3. the other environment opens the port.

Otherwise it is refused, and `mondenkind env-log` in the environment that tried says which:

| The log says                                    | What it means                                                           | What to do                                                  |
| ----------------------------------------------- | ----------------------------------------------------------------------- | ----------------------------------------------------------- |
| `not granted`                                   | no set held reaches that environment                                    | ask for the set the log names; without one, tell the user   |
| `port is not granted`                           | a set reaches it, on other ports                                        | the same                                                    |
| `the environment does not open this port`       | granted, and the other side has not opened it (`serve`)                 | not a matter of permission; tell the user                   |
| `the environment is not there now`              | a set names it, and it is stopped or its name is another owner's by now | try again later, or tell the user                           |
| `the environment did not accept the connection` | allowed, and nothing answered inside                                    | check that the program listens there, not on loopback alone |
| `no environment's name`                         | the name is under the domain and stands for nothing                     | check the name                                              |

An environment that is not there is not told from one that is not granted, except to an
environment whose set names it: what exists is nobody else's business.

ProxyBox's own log has a line for every connection it led into an environment
(`allowed: into another environment`, with both environments, the port, where it went and
the set), and for every refusal. The attempts are counted on the audit trail like any other
([audit.md](audit.md)).

## What the other side sees

The connection arrives from ProxyBox, and nothing says which environment it is from. A port
an environment opens is open to every environment whose set reaches it, and to those alone;
tell them apart inside the conversation if you must:

- with a token ProxyBox signs ([jwt.md](jwt.md)). The caller takes one for an audience a
  set of its own gives it (`mondenkind jwt token --audience research-agents`) and sends it
  as its client would send any bearer token; the server checks it with ProxyBox's public
  keys, read from the environment API (`/.well-known/jwks.json`), and finds the caller's
  environment and owner in it. ProxyBox does not put tokens into these connections itself,
  since it looks into none of them;
- or with whatever the two programs agree on.

## Agents that talk to each other

For two agents speaking a protocol over HTTP, A2A for one:

- The agent that is called listens on its environment's address, on a port the environment
  opens, and gives **its name** as its own URL wherever the protocol has it say where it is
  (an A2A agent says so in its Agent Card): `http://researcher.env.mondenkind.internal:9900/`.
  Callers take the address from there, and `localhost` or the VM's own address would lead
  them nowhere. The name is in `mondenkind status`, and for a program in
  `mondenkind status --json` as `.serve.name`.
- The agent that calls is given that URL. Its environment holds a set that reaches the
  other.
- Calls back, such as push notifications from the called agent to the caller, are
  connections the other way: the caller opens a port too, and the called agent's
  environment holds a set that reaches it.
- Streamed answers pass as they come; nothing is buffered on the way.

Samples tend to do the first point the other way. The hello world agent of the A2A Python SDK
listens on `127.0.0.1` and puts `127.0.0.1` in its card: started as it is, callers are told
that the environment did not accept the connection. With the address to listen on and the URL
in the card changed, its client gets the card, a plain answer and a streamed one through
ProxyBox, each piece of the stream as the agent sends it.

## Limits worth knowing

- TCP only, and IPv4 for the name: the addresses of the book are IPv4. Where the connection
  is led inside may be an IPv6 address.
- Nothing inside is checked or logged, and no secret or token is injected. A plain HTTP
  request sent to the proxy is forwarded as a proxy forwards one; everything else passes byte
  for byte.
- ProxyBox decides what passes through it. Whether environments can reach one another
  around it is the network's business: the KubeVirt example's policy lets a VM reach ProxyBox
  alone, while containers put on one Docker network reach one another directly.
- With KubeVirt, the policy on the VMs must let ProxyBox in on the ports they open; the
  example's lets it in on every port.
- An environment whose name is 64 characters long, the longest there is, has no name for the
  others: a DNS label holds 63.
