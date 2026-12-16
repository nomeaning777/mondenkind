# Upstreams: hosts on private networks

ProxyBox keeps environments off private networks: its DNS refuses an answer with a private
address in it, and it connects to public addresses alone. An **upstream** is the exception
the operator declares in `proxybox.toml`, one host at a time: a host at a private address,
under a name of ProxyBox's own, known by certificates of its own. What it is made for is the
API server of the Kubernetes cluster ProxyBox runs in
([The cluster's own API server](#the-clusters-own-api-server)), but nothing in it is
Kubernetes's.

## Declaring one

```toml
# proxybox.toml
[upstreams.kubernetes]
name = "kubernetes.mondenkind.internal" # what environments reach it as
in_cluster = true # the API server of the cluster ProxyBox runs in

[upstreams.grafana]
name = "grafana.internal.example"
address = "10.0.0.9:443" # where it is: an address, never a name
ca_file = "/etc/mondenkind/grafana-ca.pem" # the certificates it is known by, and no others
server_name = "grafana.svc" # optional: the name its certificate is for
```

- `name` is what the environments use. The DNS answers it with an address from
  `[tcp] addresses` (`docs/tcp.md`), never with the host's own, and answers nothing else of
  it: no IPv6 address, no other record. No resolver is asked about it. It may not be under
  the environments' domain, nor be another upstream's.
- `address` is where ProxyBox connects, and it is never resolved: no answer of a resolver,
  whoever controls it, sends the connection to another private address.
- `ca_file` holds the certificates (PEM) the host's certificate is verified with. They are
  the only ones: the system's authorities do not verify the host, and these verify no other
  host, nor another upstream.
- `server_name` is the name sent in SNI and that the host's certificate must be for, when
  it is not `name`. A name, or an address.
- `in_cluster = true`, in place of `address`, is the cluster ProxyBox's pod is in: the
  address of `KUBERNETES_SERVICE_HOST` and `KUBERNETES_SERVICE_PORT`, the service account's
  `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`, and `kubernetes.default.svc` for
  the name. `ca_file` and `server_name` may still be given.

`mondenkind-proxybox check` checks the sections and reads what they name: the certificates,
and for `in_cluster` the pod's variables, so it is run where ProxyBox runs (`kubectl exec`
into the pod). At start the log lists the upstreams, each with its address.

## Granting it

An upstream's name is granted as any host's: with `domains`, or with `http` rules. A name no
grant covers is refused, at the DNS and at the proxy, as any other.

```toml
# definitions.toml
[permission_sets.kubernetes]
description = "the cluster's API, as the environment's service account"
domains = ["kubernetes.mondenkind.internal"]
```

Whatever the grant, the connections are looked into: ProxyBox ends the environment's TLS
with its own certificate, and speaks TLS of its own to the host. The environment never sees
the host's certificate, nor its address. So:

- It is reached over HTTPS, on port 443, and by name: through the forward proxy
  (`CONNECT kubernetes.mondenkind.internal:443`) or the transparent listener (port 443 led
  to ProxyBox, as `mondenkind setup` does). Plain HTTP is refused, and so is any other port:
  no `tcp` grant reaches an upstream.
- `http` rules narrow its methods and paths as they do any host's. For an API with access
  control of its own, as Kubernetes has, they are a convenience, not the boundary
  ([Whose job is what](#whose-job-is-what)).
- Secrets are put into its requests as into any host's (`inject`).

## The cluster's own API server

With `in_cluster = true` above, an environment that holds the set reaches the API server as
`https://kubernetes.mondenkind.internal`, through ProxyBox, with ProxyBox's certificate: a
VM set up by `mondenkind setup` trusts it already. The API server sees ProxyBox's pod
connect; who a request is from is the token in it.

## Whose job is what

**ProxyBox's**, and nothing configured changes it:

- no private address but a declared upstream's is reached, and an upstream's address is
  the one the configuration says, never one a resolver gave;
- an upstream's certificates verify that upstream and nothing else, and the system's do not
  verify it;
- the environment sees ProxyBox's certificate for the name, never the host's, nor the host's
  address.
