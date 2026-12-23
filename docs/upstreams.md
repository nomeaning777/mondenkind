# Upstreams: hosts on private networks

ProxyBox keeps environments off private networks: its DNS refuses an answer with a private
address in it, and it connects to public addresses alone. There are two exceptions, each made
one host at a time. The administrator may name an address on a private network in a `tcp` rule
of the definitions; it is then reached on the ports the rule names, as a server on the
internet granted by its address is ([tcp.md](tcp.md#a-server-on-a-private-network)). An
**upstream** is the other, which the operator declares in `proxybox.toml`: a host at a private
address, under a name of ProxyBox's own, known by certificates of its own. What it is made for
is the API server of the Kubernetes cluster ProxyBox runs in
([The cluster's own API server](#the-clusters-own-api-server)), but nothing in it is
Kubernetes's.

## Declaring one

```toml
# proxybox.toml
[upstreams.kubernetes]
name = "kubernetes.mondenkind.internal" # what environments reach it as
in_cluster = true # the API server of the cluster ProxyBox runs in
upgrade = true # kubectl exec, attach and port-forward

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
- `upgrade = true` relays requests that switch the connection to WebSocket or SPDY/3.1
  ([Streams, exec and port-forward](#streams-exec-and-port-forward)). Left out, the
  `Upgrade` header is taken out of requests to the host, as for any host ProxyBox looks into,
  and the host answers them as ordinary ones.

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

A grant of the name that injects nothing, as the one under [Granting it](#granting-it), lets
requests go on as the environment sent them, as on any host ProxyBox puts nothing into.
Without an `Authorization` header the API server takes a request for `system:anonymous`, or
answers `401` where it lets no anonymous request in; with a credential of the environment's
own, for whoever that credential is. So an environment that is not to use the API at all is
not granted the name: the grant is what lets it reach the API server, with whatever it
brings.

### Service account tokens

A secret of kind `kubernetes-service-account` is a service account of that cluster.
ProxyBox asks the API server for its tokens (a TokenRequest), as ProxyBox's own service
account, and puts them into requests; the environment never sees one.

```toml
# definitions.toml
[users.alice.secrets.kube]
kind = "kubernetes-service-account"
namespace = "agents"
service_account = "alice"

[users.bob.secrets.kube]
kind = "kubernetes-service-account"
namespace = "agents"
service_account = "bob"

[permission_sets.kubernetes]
description = "the cluster's API, as the owner's service account"
domains = ["kubernetes.mondenkind.internal"]
secrets = ["kube"]
inject = [
  { secret = "kube", domain = "kubernetes.mondenkind.internal", header = "Authorization", format = "Bearer {value}" },
]
```

- `namespace` and `service_account` name the account. There is no `file`: ProxyBox makes
  every value.
- A set's `secrets` are the bound principal's, so the one set above gives alice's
  environments alice's account and bob's environments bob's.
- Only the definitions declare one. An owner cannot store one through the user API
  (`mondenkind user secret put` refuses the kind), and a VM's annotations choose permission
  sets, never secrets: no environment picks whose account it acts as.
- It is never readable, and no set's variable can be one.
- A token is asked for to last an hour (the API server may make it last longer), for the
  API server's own audience, bound to nothing. ProxyBox keeps it for the account and asks
  for the next when four fifths of its life have gone, as the kubelet does for pods.
- The environment asks for it as for any injected secret, with the placeholder
  (`Authorization: Bearer mondenkind-injected`; see `docs/secrets.md`, "Injecting them into
  requests"). A request that brings a token of its own is refused, and one that brings none
  goes on without.
- An environment that holds the set while its owner has declared no `kube` secret reaches
  nothing with it. The set says to put in a secret that is not there, so a request is
  answered `502` and not sent (`403` when it brings a token of its own), and the env-log says
  the secret is missing.
- When the API server refuses ProxyBox the token, the request is answered `502` and not
  sent; the env-log names the secret, and ProxyBox's log has the API server's words
  (usually that ProxyBox's account may not `create` `serviceaccounts/token` for that one).

ProxyBox's pod needs nothing more for this than its service account, which it has: it reads
the token and the CA from the pod, as for any client of the API. Which accounts it may ask
for is the RBAC's to say ([Whose job is what](#whose-job-is-what)).

### kubectl in an environment

kubectl needs the server, and the placeholder for a token:

```sh
kubectl config set-cluster mondenkind --server=https://kubernetes.mondenkind.internal
kubectl config set-credentials mondenkind --token=mondenkind-injected
kubectl config set-context mondenkind --cluster=mondenkind --user=mondenkind --namespace=agents
kubectl config use-context mondenkind
```

No `certificate-authority` is given: kubectl then trusts the system's store, which `mondenkind
setup` put ProxyBox's CA in. kubectl reaches ProxyBox as any HTTPS client does there (port 443
led to ProxyBox, or `HTTPS_PROXY`).

### Streams, exec and port-forward

- **`kubectl get`, `apply` and the like** are ordinary requests. kubectl speaks HTTP/2 to
  ProxyBox, and ProxyBox HTTP/1.1 to the API server, a pooled connection for each request in
  flight.
- **`kubectl logs -f` and `--watch`** are answers that go on for as long as the API server
  sends: ProxyBox passes each part on as it comes, and gives up on none, over HTTP/2 or
  HTTP/1.1. Nothing on its way has a time limit; a watch ends when the API server ends it,
  as its own timeout says, and kubectl starts another.
- **`kubectl exec`, `attach`, `cp` and `port-forward`** ask to switch the connection to
  WebSocket (`v5.channel.k8s.io`) or SPDY/3.1, over HTTP/1.1. With `upgrade = true` the
  request is decided as any other, by its method and path against the set's `http` rules,
  and gets the service account's token. ProxyBox sends it on a connection of its own to the
  API server, and once the API server agrees, joins that connection to kubectl's and relays
  the bytes both ways, unseen, until either side closes. When one side has closed, the other
  gets 30 seconds to finish. The env-log notes each switch (`upgrade`, on the API server's
  name), and the audit trail counts it (`access.allowed`, `detail.what` = `upgrade`). An
  env-log with such an entry is read by a CLI of this ProxyBox's, which `mondenkind setup
  --refresh` brings; an older one does not know the entry.
  WebSocket and SPDY/3.1 are the only protocols relayed; a request that asks for another
  (`h2c`, say) goes on as an ordinary one, without the `Upgrade` header.

## Whose job is what

**ProxyBox's**, and nothing configured changes it:

- no private address is reached but a declared upstream's and one that a `tcp` rule of the
  definitions names, and an upstream's address is the one the configuration says, never one
  a resolver gave;
- an upstream's certificates verify that upstream and nothing else, and the system's do not
  verify it;
- the environment sees ProxyBox's certificate for the name, never the host's, nor the host's
  address;
- a service account's tokens go into requests alone: no environment reads one, no variable
  holds one, and neither log has one;
- what goes over a connection after a switch of protocols is not looked into: the request
  that asked for it is the last thing decided, so `upgrade = true` is for a host whose own
  access control covers what is done over it, as the API server's covers `exec`.

**The RBAC author's**: what the cluster lets each account do is the boundary, and ProxyBox
neither sees it nor checks it. The `http` rules of a set only narrow it.

- **Which accounts ProxyBox may mint tokens for.** ProxyBox asks for whichever account the
  definitions name, so its role decides which it gets. Give it `create` on
  `serviceaccounts/token` with `resourceNames` listing those accounts, in their namespaces
  alone. Without `resourceNames`, whoever writes the definitions can have ProxyBox act as any
  account of the namespace, and a ClusterRole without them, as any account of the cluster.
- **The mondenkind namespace.** ProxyBox's Secrets, its ConfigMap (the definitions), its
  state volume and its pod are all there: an account that reads those Secrets, writes that
  ConfigMap, or may `exec` into the pod or change its Deployment, takes ProxyBox over. Give
  no environment's account anything in it.
- **Workloads in claimed namespaces.** A VM labelled `mondenkind/environment` in a namespace
  a principal claims (`kubernetes_namespaces`) becomes that principal's environment, with its
  sets and its secrets, the service account among them. An account that may create
  VirtualMachines or VirtualMachineInstances there can make one, and act as the principal.
  Give that to no environment unless it may be the principal.
- **Pods that are not behind ProxyBox.** A pod an account creates is on the pod network,
  with no ProxyBox in its way, and may run as any service account of its namespace
  (`serviceAccountName`). An account's `automountServiceAccountToken: false` does not stop
  that: a pod that says `automountServiceAccountToken: true` gets the account's token all
  the same, since the pod's setting wins over the account's. A NetworkPolicy closes a pod's
  traffic only where the cluster's network plugin enforces NetworkPolicies, and is not to be
  counted on for a pod on the host's network (`hostNetwork: true`): most plugins take its
  traffic for the node's, and let it by. So an account that creates pods, Deployments, Jobs
  and the like in a namespace can act as every account of that namespace, and reach what the
  pod network reaches, or with `hostNetwork` what the node reaches. Keep the namespaces such
  accounts write to free of accounts worth more, close their pods' traffic with a
  NetworkPolicy, and refuse the host's network and files there with Pod Security Admission
  (`baseline` or `restricted`). `examples/kubevirt/kubernetes-api.yaml` does all three.
