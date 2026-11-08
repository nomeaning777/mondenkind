# ProxyBox on Kubernetes, with KubeVirt environments

`examples/kubevirt` runs ProxyBox as a Deployment and makes KubeVirt VMs its environments.
The VMs stay on the pod network, as they are (masquerade binding); what keeps them in is a
NetworkPolicy on their virt-launcher pods that lets them reach ProxyBox and nothing else, and
lets nothing but ProxyBox reach them. Nothing in the cluster needs NET_ADMIN or root for this.

```
               dev-env                               mondenkind
┌───────────────────────────────┐        ┌──────────────────────────────┐
│ VM ── virt-launcher pod       │ policy │ proxybox pod   ─────────────────► Internet
│  dns, 80/443 → 10.43.0.53  ───┼───────►│  :53 :3080 :3443 :3128 :8080 │
│  ssh :22                    ◄─┼────────┼─ forward from the env node   │
└───────────────────────────────┘        │  tailnet: mondenkind, dev     ◄── you
                                         └──────────────────────────────┘
```

Each VM knows one address, ProxyBox's Service (fixed at `10.43.0.53` in the example): it is
the VM's only name server, where its ports 80 and 443 are led, the forward proxy and the
environment API. People get in through the environment's tailnet node (`docs/tailscale.md`),
whose port 22 is forwarded to the VM.

## What you need

- A cluster with a NetworkPolicy controller. k3s has one unless it was started with
  `--disable-network-policy`; the policy is the boundary, so check.
- KubeVirt, and VMs on the pod network with masquerade binding (the default). Check with
  `kubectl get vmi -A -o jsonpath='{.items[*].spec.domain.devices.interfaces}'`.
- A registry the cluster pulls from, for the ProxyBox image.
- A Tailscale tag, OAuth client and ACL as in `docs/tailscale.md`, for the way in.
- A VM image with cloud-init, curl, nftables and sshd; Ubuntu's cloud images have them.

## ProxyBox

1. **Image.** Build the `runtime` target and push it under the name `proxybox.yaml` uses:

   ```sh
   docker build --target runtime -t harbor.hoge.cc/nomeaning/mondenkind:latest .
   docker push harbor.hoge.cc/nomeaning/mondenkind:latest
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
   kubectl -n mondenkind rollout status deploy/proxybox
   kubectl -n mondenkind logs deploy/proxybox
   ```

   With `[slack]` in `proxybox.toml`, add `--from-file=slack-bot-token=...` and
   `--from-file=slack-app-token=...`; secrets with `file = "/etc/mondenkind/secrets/<name>"`
   in the definitions go in the same way.

The admin API stays on the pod's loopback: `kubectl exec` into the pod is the operator's
credential, as the console is on a single host.

## Environments

A VM is an environment when its virt-launcher pod carries the label
`mondenkind/environment` (KubeVirt copies the VM template's labels onto the pod) and its
address is in the definitions. `environment.yaml` has the NetworkPolicy for the namespace the
VMs live in, `dev-env`, and a sample VM; an existing VM needs only the label and the cloud-init
pieces. The pieces, all pointed at ProxyBox's Service address:

- **Names.** `networkData` takes the address and route from KubeVirt's DHCP but not its name
  servers; ProxyBox is the only one the VM knows, and it answers only for names the policy
  allows.
- **Ports 80 and 443.** A small nftables table leads them to ProxyBox's transparent proxy,
  from the VM and from containers inside it, so that tools need no proxy settings. This is a
  convenience, not the boundary: a root who removes it reaches nothing, because the policy
  drops everything that is not bound for ProxyBox. ProxyBox never trusts the address a
  connection was bound for; it resolves the server name (or the Host header) itself, which is
  why DNAT from another host works. Local destinations are left alone.
- **The CA.** A small service fetches ProxyBox's CA at boot, retrying until ProxyBox
  answers, and adds it to the system store; hosts allowed only in part, and hosts a secret is
  injected into, are intercepted with certificates from it. `/etc/environment` names it for
  tools with roots of their own (Node, Deno, Python requests) and sets `MONDENKIND_API`, since
  the CLI cannot find ProxyBox as the default gateway here.
- **SSH.** `ssh_authorized_keys` is whoever may log in once the forward lets them through.

Together these are more than the 2048 bytes KubeVirt accepts as inline user data, so the
user data is a Secret in the VM's namespace (key `userdata`) that the VM names in
`cloudInitNoCloud.secretRef`; the short network data stays inline. Nothing in that Secret
is secret.

```sh
kubectl apply -f examples/kubevirt/environment.yaml
```

### The environment's address

ProxyBox tells environments apart by address, and a VM's traffic comes from its virt-launcher
pod. Put that address into `definitions.toml`, both as the environment's `addresses` and as
the target of the forward, and apply:

```sh
kubectl -n dev-env get vmi mondenkind-dev -o jsonpath='{.status.interfaces[0].ipAddress}'
# edit examples/kubevirt/definitions.toml
kubectl apply -k examples/kubevirt      # refreshes the file in the pod, within about a minute
kubectl -n mondenkind exec deploy/proxybox -- \
  mondenkind-proxybox apply /etc/mondenkind/definitions.toml
```

The address changes when the VM is restarted or migrated, and then this is done again; a
sidecar that follows the VMs and applies the definitions itself is the planned next step.
(Changes to `proxybox.toml` need `kubectl -n mondenkind rollout restart deploy/proxybox`
instead.)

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
(`GH_TOKEN` is the placeholder), `git clone https://github.com/...` and `git push` need no
credentials, and SSH remotes are rewritten to HTTPS. Commits are the VM's own `user.name`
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
  data), `systemctl status mondenkind-redirect mondenkind-ca ssh`, and whose
  `authorized_keys` got the key (`ls /home/*/.ssh`). `/var/lib/cloud/instance/user-data.txt`
  is the user data the VM actually received.
- **An unknown address in ProxyBox's log** that is a node's rather than a pod's (the `.1`
  of a node's pod subnet, say) means something rewrites the source on the way between nodes.
  When the nodes talk to each other over Tailscale, with the pod subnets advertised as
  routes, this is Tailscale's subnet-route SNAT: `tailscale set --snat-subnet-routes=false`
  on every node keeps the pod addresses, which the policy and the definitions both name.
  Traffic from tailnet devices to services keeps working, since kube-proxy masquerades
  sources from outside the cluster itself. A `masqueradeAll` kube-proxy has the same effect;
  leave that off too.
