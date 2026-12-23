# ProxyBox on Kubernetes, with KubeVirt environments

`examples/kubevirt` runs ProxyBox as a Deployment and makes KubeVirt VMs its environments.
The VMs stay on the pod network, as they are (masquerade binding); what keeps them in is a
NetworkPolicy on their virt-launcher pods that lets them reach ProxyBox and nothing else, and
lets nothing but ProxyBox reach them. A sidecar in ProxyBox's pod watches the VMs and keeps the
environments in step with them. Nothing in the cluster needs a capability or root for this:
both containers drop them all, and the pod's `net.ipv4.ip_unprivileged_port_start` sysctl is
what lets ProxyBox bind port 53.

```
               dev-env                               mondenkind
┌───────────────────────────────┐        ┌──────────────────────────────┐
│ VM ── virt-launcher pod       │ policy │ proxybox pod   ─────────────────► Internet
│  dns, 80/443 → 10.43.0.53  ───┼───────►│  :53 :3080 :3443 :3128 :8080 │
│  raw tcp → relay :3940 → 3128 │        │                              │
│  ssh :22                    ◄─┼────────┼─ forward from the env node   │
└───────────────────────────────┘        │  tailnet: mondenkind, dev     ◄── you
                                         └──────────────────────────────┘
```

Each VM knows one address, ProxyBox's Service (fixed at `10.43.0.53` in the example): it is
the VM's only name server, where its ports 80 and 443 are led, the forward proxy and the
environment API. People get in through the environment's tailnet node (`docs/tailscale.md`),
whose port 22 is forwarded to the VM; and the VM's connections to what lives on the tailnet
go from that node, a VM without one reaching nothing there.

The tailnet nodes bind fixed UDP ports that the pod opens on its host (`hostPort`) and
announce the host's LAN address (`advertise_hosts`, with the pod pinned to that node by
`nodeSelector`), so that people's devices connect to them directly rather than through
Tailscale's relays; see "Direct connections" in `docs/tailscale.md`. The example opens ten
ports: ProxyBox's node and nine environments.

## What you need

- A cluster with a NetworkPolicy controller. k3s has one unless it was started with
  `--disable-network-policy`; the policy is the boundary, so check.
- KubeVirt, and VMs on the pod network with masquerade binding (the default). Check with
  `kubectl get vmi -A -o jsonpath='{.items[*].spec.domain.devices.interfaces}'`.
- Nodes that reach `ghcr.io`, where the ProxyBox image is, or a registry of your own with it.
- A Tailscale tag, OAuth client and ACL as in `docs/tailscale.md`, for the way in.
- A VM image with cloud-init, curl, nftables and sshd; Ubuntu's cloud images have them.
  The `mondenkind` CLI is not needed in the image: the VM fetches it from ProxyBox.

## ProxyBox

1. **Image.** `proxybox.yaml` pulls `ghcr.io/nomeaning777/mondenkind:latest`, which each
   release publishes (`docs/release.md`). Name a version there instead (`:0.1.0`) to upgrade
   when you choose rather than when the pod is next pulled. For a build that is not released,
   build the `runtime` target, push it to a registry the cluster pulls from and name it in
   both containers:

   ```sh
   docker build --target runtime -t registry.example.net/mondenkind:dev .
   docker push registry.example.net/mondenkind:dev
   ```

2. **Settings.** `proxybox.toml` is ProxyBox's configuration: set `[tailscale]` to your
   tailnet, OAuth client id and tags. `definitions.toml` is what it enforces: users with their
   Tailscale logins, permission sets, and the environment below. If `10.43.0.53` is taken in
   your service CIDR, pick another address and replace it everywhere:
   `grep -rn 10.43.0.53 examples/kubevirt`.

3. **Apply, then the secret.** The Deployment waits for the Secret before it starts; the
   secret files never enter the repository:

   ```sh
   kubectl apply -k examples/kubevirt
   kubectl -n mondenkind create secret generic proxybox-secrets \
     --from-file=tailscale-oauth-secret=/path/to/oauth-client-secret
     # plus --from-file=github-app.pem=... and --from-file=gcp-issuer.p8=... as docs/secrets.md
     # and docs/gcp.md say, when those are used (the latter is the [issuer] key, docs/jwt.md)
   kubectl -n mondenkind rollout status deploy/proxybox
   kubectl -n mondenkind logs deploy/proxybox
   ```

   With `[slack]` in `proxybox.toml`, add `--from-file=slack-bot-token=...` and
   `--from-file=slack-app-token=...`; secrets with `file = "/etc/mondenkind/secrets/<name>"`
   in the definitions go in the same way.

The admin API stays on the pod's loopback and takes a token, which ProxyBox makes on its first
start in the state volume (`/var/lib/mondenkind/admin.token`, mode 0600; `[api]
admin_token_file` says otherwise). The sidecar mounts that volume read-only to read it, and so
does `mondenkind-proxybox apply` run with `kubectl exec`; by hand it is
`Authorization: Bearer $(cat /var/lib/mondenkind/admin.token)`. Whoever holds the token decides
for anyone, so `kubectl exec` into the pod remains the operator's credential. To change it,
delete the file and restart the pod. People can have tokens of their own (`[api.admin_users]`), whose
decisions the audit trail names them for (`docs/audit.md`).

## Environments

A VM is an environment when it carries the label `mondenkind/environment` and lives in a
namespace that a user or groups claim in `definitions.toml`:

```toml
[users.alice]
kubernetes_namespaces = ["dev-env"]
[groups.infra]
kubernetes_namespaces = ["dev-env"]
```

Claiming a namespace is trusting whoever may make VMs there: Kubernetes does not say who
made a VM, so a VM's annotations are believed within what the claims allow. That is why a
namespace may be claimed by one user and any number of groups, but not by two users: one
could have a VM pass as the other's and use their secrets. Two people get two namespaces.

The sidecar makes the environment: named by the label's value, at the address of the VM's
virt-launcher pod, owned and shaped as its annotations say, within what the file allows:

- `mondenkind/owner: "group:infra"` names the owner, one of the principals claiming the
  namespace. When exactly one principal claims it, the annotation may be left out and that
  principal owns the VM. A VM cannot name anyone else: the file is the operator's, and a
  namespace is opened to a principal there. What was approved for an environment is its
  under that owner: a VM that stops and starts again has its approvals back, while a VM
  that takes the name with another owner, or whose owner is changed, has none of them and
  asks again.
- `mondenkind/additional-groups: "infra"` (comma separated, `group:` may prefix each) adds
  groups claiming the namespace, whose resources the environment may use too. Groups the
  owner draws on in the file (`additional_groups` of the user or the group,
  [docs/secrets.md](secrets.md#one-secret-for-several-principals)) take neither the
  annotation nor a claim: every VM of that owner uses them. An annotation still takes the
  claim, so when a group moves from the VMs' annotations into the file, take it off the
  annotations before taking the namespace off the group.
- `mondenkind/permission-sets: "tot, builtin:github-read"` (comma separated) chooses sets
  for this environment alone, among its owner's `selectable_permission_sets`, bound to the
  owner. One the owner may not choose is left out, and said so in the sidecar's log; the
  environment is made all the same. Two VMs of one person can so reach different
  repositories, each with a set that lends `github` scoped to its own (as `tot` in
  [docs/secrets.md](secrets.md#the-tokens)):

  ```toml
  [users.alice]
  kubernetes_namespaces = ["dev-env"]
  selectable_permission_sets = ["tot", "web"]
  ```
- `mondenkind/forward: "22"` asks for a tailnet node and opens its port 22 to the VM's
  (`"22, 2222:8080"` opens two); `mondenkind/hostname` names the node, which is otherwise
  named after the environment, and asks for one by itself, with no port open. The node is
  also the VM's one way to what lives on the tailnet (a GitHub Enterprise Server behind a
  subnet router, say): a VM without one reaches nothing there
  ([tailscale.md](tailscale.md#names-on-the-tailnet)).
- `mondenkind/tailnet-tags: "team-a, db-reader"` (comma separated, `tag:` may prefix each,
  read in lower case as Tailscale reads tags)
  gives the VM's tailnet node Tailscale tags besides `environment_tag`, so that the ACL can
  let this VM reach more than the others ([tailscale.md](tailscale.md#tags-of-an-environments-own)),
  and asks for a node by itself. Whoever may make VMs in the namespace names them, so only
  tags listed in `[tailscale] environment_extra_tags` of `proxybox.toml` are given, and never
  `tag`; any other is left out and said so in the sidecar's log, and the VM gets its node
  all the same. Changing the tags puts the node on the tailnet anew, with new addresses.
- `mondenkind/egress: "jp"` has every connection of the VM's to the internet go out through
  the egress `jp`, a Tailscale exit node ([egress.md](egress.md)), while a set of its
  owner's gives it; otherwise they fail, and none goes out directly.
- `mondenkind/serve: "9900"` opens the VM's port 9900 to other environments, under the
  name `<environment>.env.mondenkind.internal` (`"9900, 80:8080"` opens two, the second
  leading to 8080 in the VM). Which environments reach it is for their permission sets to say
  (`environments`), and ProxyBox carries the connections: VMs still reach nothing but
  ProxyBox ([environments.md](environments.md)). The policy must let ProxyBox in on those
  ports; the example's lets it in on every port.

A VM whose annotations name a principal the namespace is not open to, or none where it
must, is left out and said so in the sidecar's log. The NetworkPolicy selects on the label,
which KubeVirt copies onto the virt-launcher pod.

`environment.yaml` has, for the namespace the VMs live in, `dev-env`: the NetworkPolicy, a
Role that lets the sidecar read the namespace's VMs and nothing else, and a sample VM. An
existing VM needs only the label, the annotations and two lines of cloud-init: the SSH keys,
and the bootstrap, which fetches the `mondenkind` CLI from ProxyBox and runs `mondenkind setup`:

```yaml
runcmd:
  - curl -fsS --retry 60 --retry-connrefused --retry-delay 5 http://10.43.0.53:8080/v1/bootstrap | sh -s -- --user ubuntu
```

`setup` asks ProxyBox what the machine needs to know (`GET /v1/setup`: its listeners as the
machine reaches them, the raw TCP range, the git hosts to rewrite) and does the rest, as root
and idempotently:

- **Names** are not its business: `networkData` takes the address and route from KubeVirt's
  DHCP but not its name servers; ProxyBox is the only one the VM knows, and it answers only
  for names the policy allows.
- **The CLI** at `/usr/local/bin/mondenkind` is kept at ProxyBox's version (`GET
  /v1/cli/linux/<arch>`: the build that matches it, static, for any libc).
- **The CA** goes into `/etc/mondenkind` and the system store: hosts allowed only in part,
  hosts a secret is injected into, and Google's hosts with pinned credentials are intercepted
  with certificates from it. Java gets the system roots plus the CA as a trust store of its
  own, `/etc/mondenkind/java-cacerts` (JKS, password `changeit`), and `/etc/bazel.bazelrc`
  points Bazel, which runs on a JDK of its own, at it; another JVM tool takes it with
  `-Djavax.net.ssl.trustStore=/etc/mondenkind/java-cacerts`.
- **`/etc/environment`** gets `MONDENKIND_API` (the CLI cannot find ProxyBox as the default
  gateway here), the trust variables for tools with roots of their own (Node, Deno, pip,
  gcloud, Python requests), and `GIT_TERMINAL_PROMPT=0`. No proxy variables: ports 80 and
  443 are redirected, so tools just connect, all of them the same way. Where the redirect
  cannot be put in place (no `nft`, `--skip redirect`), the proxy variables are written
  instead, and a later run that can redirect removes them.
- **The sets' variables** (`GH_TOKEN=mondenkind-injected` and the like) come from
  `mondenkind watch`, a service running as the user (`mondenkind-watch`). It asks ProxyBox
  whether they changed, and ProxyBox holds the question until definitions are applied, a
  request is approved, revoked or released, or 30 seconds have passed; the watcher keeps them
  in `/run/mondenkind/<uid>/env.sh`, a file of the user's alone, reading a secret again only
  when it changed or a token is about to expire. bash and zsh load the file when a shell
  starts (tmux windows included) and, at each prompt, again when it changed: what an approval
  adds is there at the next prompt, and what ends is unset. The hook is
  `/etc/mondenkind/shell.sh`, sourced from `/etc/profile.d/mondenkind.sh`, `/etc/bash.bashrc`
  and `/etc/zsh/zshrc`; it reads two small files and asks ProxyBox nothing. Where no watcher
  runs (another user, `--skip watch`), a login shell asks ProxyBox itself, as before. Every
  service of the user's own systemd (`systemctl --user`, such as the gateway
  `hermes gateway install` makes) has them too, as they were when it started: restart it after
  an approval. They come from `/run/mondenkind/<uid>/env`, which a drop-in for all the user's
  services, `~/.config/systemd/user/service.d/mondenkind.conf`, names:

  ```ini
  [Service]
  EnvironmentFile=-/run/mondenkind/%U/env
  ```

  At boot the user's systemd starts once the watcher has written the file, so that services
  started with it (a user with linger) have the variables; when ProxyBox has not answered in
  15 seconds it starts all the same, and those services have none.

  A variable in the file wins over the unit's own `Environment=` of the same name.
  `SSH_AUTH_SOCK` is one of them even where no set declares it: every service gets the
  watcher's SSH agent in place of the one the user's systemd had (gpg-agent's, say). A
  service that is not to have the variables gets a link to `/dev/null` of the same name in
  its own drop-in directory, which leaves the unit's own `EnvironmentFile=` as it is:

  ```sh
  mkdir -p ~/.config/systemd/user/<unit>.service.d
  ln -s /dev/null ~/.config/systemd/user/<unit>.service.d/mondenkind.conf
  systemctl --user daemon-reload && systemctl --user restart <unit>
  ```

  The drop-in brings the sets' variables only. Those of `/etc/environment` (`MONDENKIND_API`,
  the trust variables) reach the user's services where the distribution's user manager reads
  that file, as Ubuntu's does through `/usr/lib/environment.d/99-environment.conf`.
  `--skip user-services` leaves the drop-in out.
- **Ports 80 and 443.** A small nftables table (`/etc/mondenkind/redirect.nft`, the
  `mondenkind-redirect` service) leads them to ProxyBox's transparent proxy, from the VM and
  from containers inside it, so that tools need no proxy settings. This is a convenience, not
  the boundary: a root who removes it reaches nothing, because the policy drops everything that
  is not bound for ProxyBox. ProxyBox never trusts the address a connection was bound for; it
  resolves the server name (or the Host header) itself, which is why DNAT from another host
  works. Local destinations are left alone.
- **Time.** ProxyBox answers NTP on port 123 (`[ntp]`) with its own clock, which the node
  keeps, and setup points the VM's clock keeper at it: chrony (Ubuntu from 25.10 on) gets
  `/etc/chrony/sources.d/mondenkind.sources`, and the distribution's pools, out of reach, are
  emptied with their contents kept beside them (`.mondenkind-saved`) until ProxyBox serves no
  NTP; systemd-timesyncd gets `/etc/systemd/timesyncd.conf.d/mondenkind.conf`. Keeping time
  then carries nothing of the VM's out, and its log is spared the refused attempts.
- **Raw TCP.** Hosts granted with `tcp` resolve to addresses in `198.18.0.0/16`, which the
  same table redirects to port 3940 of the VM, where `mondenkind relay` (the
  `mondenkind-relay` service) reads each connection's original destination and asks ProxyBox's
  forward proxy for it; ProxyBox knows the name the address stands for and decides on it and
  the port. Connections to any public address go the same way, on every port but 80 and 443,
  so that a server granted by its address (`tcp` again) is reached, and any other is refused
  by ProxyBox, which notes it for `mondenkind env-log`. Private addresses are left alone on
  those ports, but for those that the definitions grant the VM, or let it ask for, by their
  addresses, which go to the relay on the ports granted, and for Cloud SQL's port, which goes
  there at any address where ProxyBox carries Cloud SQL.
  `docs/tcp.md` has the whole picture.
- **git** has what the permission sets declare (`gitconfig`, such as SSH remotes rewritten
  to HTTPS, since HTTPS is what passes through ProxyBox and gets the tokens): the user's
  `~/.gitconfig` includes `~/.config/mondenkind/gitconfig`, written now and kept current by
  `mondenkind watch`; git reads it at every run.
- **The skills** go into the user's `~/.claude/skills`, `~/.agents/skills` and
  `~/.hermes/skills` (`docs/agent-skill.md`).
- **At every boot** the `mondenkind-setup` service runs `mondenkind setup --refresh`, so the
  CLI, the CA and the skills follow ProxyBox. The CLI is compared with ProxyBox's build by
  SHA-256, not by version, and a replaced CLI runs the rest of the setup itself. `--skip <step>` leaves a step out (`cli`, `ca`,
  `env`, `redirect`, `relay`, `time`, `git`, `ssh`, `watch`, `user-services`, `skills`, `boot`);
  `mondenkind setup --json` says what was done.
- **SSH.** `ssh_authorized_keys` is whoever may log in once the forward lets them through.

The user data is a Secret in the VM's namespace (key `userdata`) that the VM names in
`cloudInitNoCloud.secretRef`, kept with the other objects; nothing in it is secret.

## The cluster's API from the VMs

`kubernetes-api.yaml` lets alice's VMs use the cluster's API as the service account `alice`
of the namespace `agents`, through ProxyBox. Three things in the configuration go with it,
all commented out in the example:

- `[upstreams.kubernetes]` in `proxybox.toml` declares the API server;
- the `kubernetes` set and the `kube` secret in `definitions.toml` grant the API server's
  name and say whose account the VMs act as;
- `"kubernetes"` goes into alice's `permission_sets`, or into her
  `requestable_permission_sets` to have her VMs ask for it. Until one of them names it, her
  VMs are refused the name.

ProxyBox asks the API server for the account's tokens and puts them into the requests, so
the VM never holds one. The objects in the file are what keep it in bounds: ProxyBox may mint
tokens of `alice` alone, `alice` is given nothing in `mondenkind` or in `dev-env`, and the
pods it makes in `agents` may not use the host's network or files (Pod Security Admission,
`baseline`) and have their traffic closed by a NetworkPolicy, where the network plugin
enforces it. What that leaves open, and kubectl's configuration in the VM, are in
`docs/upstreams.md`.

## How the sidecar keeps up

`mondenkind-proxybox kubernetes`, the second container of the pod, reads `definitions.toml`,
lists the labelled VMs of every claimed namespace, adds an environment for each and applies
the whole over the admin API on the pod's loopback. Then it watches the VMs' instances (VMIs).
A VMI that gets an address, moves to another or is deleted, as when its VM starts, migrates or
stops, changes the definitions half a second after the watch reports it, however much else the
VMs report meanwhile. For these changes, the sidecar tries again two seconds later when
ProxyBox does not answer or answers with an HTTP 5xx, with the VMs as they are by then, and
sends definitions only when they differ from those ProxyBox last took or refused, so what the
definitions do not use (a VMI's conditions, what the guest agent says) costs it nothing; what
is left out, and why, is logged whenever it changes, whether ProxyBox is sent anything or not.
The sidecar watches the definitions too, in the
ConfigMap `proxybox-config` (`definitions_config_map` in `proxybox.toml`), and reads them
again every `resync` (a minute by default) and whenever they change there. So changing
permission sets or users is `kubectl apply -k examples/kubevirt`, and they apply within a
moment; nobody runs `apply` by hand, and ProxyBox starts with `run` alone. The sidecar reads
the ConfigMap itself, through the cluster's API, with a Role of `proxybox.yaml` that lets it
read that ConfigMap and nothing else: the file mounted from it follows only when the kubelet
refreshes it, up to a minute or so later. Without `definitions_config_map` the sidecar reads
the file and looks at it every two seconds, and a change waits for that refresh.

What the VMs keep in files from the sets (their variables, git's configuration and the SSH
configuration, below) follows as soon as the definitions are applied: `mondenkind watch` in
each VM has its question wait at ProxyBox until something changes.

A VM that cannot be an environment is left out and said so in the sidecar's log, while the
others are applied: its name is one the file defines or another VM carries, its namespace is
claimed by nobody, its node's name is taken, or its forward annotation is malformed. A VM
without an address yet is simply not there until it has one. The file is the operator's: an
environment written in it stays as written, and a VM of the same name is left out.

```sh
kubectl -n mondenkind logs deploy/proxybox -c kubernetes
# the definitions the sidecar would apply right now, from a machine with a kubeconfig whose
# namespace is mondenkind (where the ConfigMap is read from):
mondenkind-proxybox --config proxybox.toml kubernetes --print
```

Without the sidecar, environments are written into `definitions.toml` by hand, with the
virt-launcher pod's address (`kubectl -n dev-env get vmi <vm> -o
jsonpath='{.status.interfaces[0].ipAddress}'`), and applied with `kubectl exec deploy/proxybox -- mondenkind-proxybox apply /etc/mondenkind/definitions.toml`; the address changes when the
VM is restarted or migrated. Changes to `proxybox.toml` need `kubectl -n mondenkind rollout
restart deploy/proxybox` either way.

## Checking

From inside the VM (`virtctl console`, or SSH as below), as in `docs/sandbox.md`:

```sh
dig +short www.example.com          # answers
dig example.org                     # REFUSED
curl -sI https://www.example.com    # HTTP/1.1 200 OK, through the transparent proxy
curl -sI https://example.org        # Could not resolve host
curl -s http://10.43.0.53:8080/v1/environment   # how ProxyBox sees this VM, with its node
```

Claude Code signed in with a Claude subscription needs just the `claude-code` set of
`definitions.toml` (`api.anthropic.com` and `platform.claude.com`); `claude` prints the
sign-in URL, which you open on your own device, and takes the code back. The credentials
then live in the VM's `~/.claude`.

GitHub goes through the `github` set: the VM holds no token, ProxyBox puts the GitHub App's
into each request (`docs/secrets.md`), and GitHub decides what it may do: read any public
repository, write where the App is installed. Create the App's key as a second entry of the
Secret (`--from-file=github-app.pem=/path/to/key.pem`) and fill in `app_id`, the
installation and its account in `definitions.toml`. In the VM, `gh` works as is
(`GH_TOKEN` is the placeholder the `github` set's `env` declares), `git clone
https://github.com/...` and `git push` need no credentials, and SSH remotes are rewritten to
HTTPS by the set's `gitconfig`. Commits are the VM's own `user.name`
and `user.email`; pushes arrive as the App.

From your own device on the tailnet, once ProxyBox has brought the environment's node up:

```sh
ssh ubuntu@dev.tail1234.ts.net      # port 22 of the node leads to the VM, approvers only
curl http://mondenkind.tail1234.ts.net/v1/me
```

### When something is off

- **SSH does not connect.** Once the policy is on, the VM's port 22 is reached only through
  the environment's node; a direct `ssh <pod ip>` from another VM or a node is dropped by
  design. From a device on the tailnet, `tailscale status` should list the node (`dev`), and
  ProxyBox's log says what became of each connection: `forwarded`, or `refused` with the
  reason (an unknown device, a tagged one, or no approver). Nothing in the log means the
  connection never reached the node: the ACL, or the node is not up because the environment's
  address in the definitions is not the VM's.
- **cloud-init.** Open the serial console with `virtctl -n dev-env console <vm>` and look
  at `cloud-init status --long`, `sudo cloud-init schema --system` (complaints about the user
  data), `journalctl -u cloud-final` for the bootstrap's output, `systemctl status
  mondenkind-redirect mondenkind-setup mondenkind-relay ssh`, and whose `authorized_keys` got
  the key (`ls /home/*/.ssh`). `/var/lib/cloud/instance/user-data.txt` is the user data the VM
  actually received; `sudo mondenkind setup --user ubuntu` runs the setup again by hand and
  says what it did.
- **An unknown address in ProxyBox's log** that is a node's rather than a pod's (the `.1`
  of a node's pod subnet, say) means something rewrites the source on the way between nodes.
  When the nodes talk to each other over Tailscale, with the pod subnets advertised as
  routes, this is Tailscale's subnet-route SNAT: `tailscale set --snat-subnet-routes=false`
  on every node keeps the pod addresses, which the policy and the definitions both name.
  Traffic from tailnet devices to services keeps working, since kube-proxy masquerades
  sources from outside the cluster itself. A `masqueradeAll` kube-proxy has the same effect;
  leave that off too.
