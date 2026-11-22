# SSH with keys ProxyBox holds

An environment logs in to an SSH server without ever having the key. ProxyBox makes the
key, keeps it sealed, and shows only its public half. The environment's SSH client asks an
agent for a signature, the agent asks ProxyBox, and ProxyBox signs only a login that a
permission set allows: to that server, under one of those login names.

Meant for a bastion such as Warpgate, where the login name also picks the target
(`alice:db-1`). ProxyBox does not relay or record the session; that is the bastion's work.

At a Warpgate, ProxyBox can do more than hold a key that somebody registered: keep a user
there for every environment, with the roles its permission sets give, and make the key
itself ([warpgate.md](warpgate.md)). This page is the way that works with any SSH server.

## Making a key

A person makes it, from their own device on the tailnet:

```console
$ mondenkind user ssh-key create warpgate-key
ssh-ed25519 AAAAC3... user:alice/warpgate-key
```

Register the printed line at the server (`authorized_keys`, or the user's public keys in
Warpgate). `mondenkind user ssh-key list` prints it again. The private half cannot be read,
replaced or exported; deleting the secret ends the key.

## Saying where it logs in

```toml
[permission_sets.warpgate]
description = "the bastion, as alice"
secrets = ["warpgate-key"]
ssh = [
  { secret = "warpgate-key", host = "warpgate.example.com", port = 2222, host_keys = [
    "ssh-ed25519 AAAA...",
  ], users = ["alice:*"] },
]
```

- `host` is one server, by its exact name; `port` is 22 when left out.
- `host_keys` are the server's public host keys, as `ssh-keyscan -p 2222 warpgate.example.com`
  prints them after the name: ssh-ed25519, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384 or
  ssh-rsa.
- `users` are the login names allowed; `*` stands for any run of characters.
- `any_client = true` also signs for clients that do not prove which server they talk to
  (see below).

The rule also lets the name resolve and the port be reached, as a [`tcp`](tcp.md) rule
would. The set is granted or requested like any other.

## In the environment

`mondenkind watch` serves the agent at `/run/mondenkind/<uid>/ssh-agent.sock` and keeps two
files in `~/.config/mondenkind`:

- `ssh_config`: for each server, the agent to ask, the host keys to know it by, and the port
  where the server has one alone. Only those host keys are trusted for it: the system's
  `ssh_known_hosts`, DNS records and keys the server offers later are not consulted. `mondenkind setup` has `~/.ssh/config` include it.
- `ssh_known_hosts`: the host keys from the sets.

So `ssh alice:db-1@warpgate.example.com` just works, and so do `scp`, `rsync`, git over SSH
and Ansible's default connection. `mondenkind ssh` lists the keys and where each logs in.

An SSH client offers a server every key its agent tells it of, and to the server a key that
is not for it is a login that failed. So the agent tells a client that says which server it
is with, as OpenSSH 8.9 and later do, of the keys that log in to that server and of no
others. A client that does not say is told of every key.

The shells' hook sets `SSH_AUTH_SOCK` to the agent where nothing else set it, and the
variables file for systemd services has it too: for clients that read only that variable.
Where `mondenkind watch` does not run, `mondenkind ssh agent --socket PATH` serves the agent
alone.

When ProxyBox does not sign, the SSH client only says `agent refused operation`. Why is in
`mondenkind env-log`, with what to ask for. A server that no key of the environment logs in
to is offered none by OpenSSH, so nothing is asked of ProxyBox and nothing is in the log:
`mondenkind ssh` says where the keys log in.

## What is checked

- **Which server.** OpenSSH 8.9 and later tell the agent which server the session is with,
  with the server's own signature as proof. ProxyBox verifies the proof against `host_keys`.
- **Which login name.** Read from the login being signed, and matched against `users`.
- **Only logins.** Nothing else is signed with the key, and a signature holds for that one
  session only.

paramiko, Go's `x/crypto/ssh` and libssh2 do not pass the server's proof along. They are
refused unless the rule says `any_client = true`; then only the login name is checked.
Use it for a key registered at that one server, which no other server would accept anyway.

An agent forwarded onwards (`ssh -A` from the environment) is not signed for: the key is
not lent to the machine logged in to. This rests on what the environment's own agent
reports, so it guards against the remote machine, not against the environment itself.

## What is not guaranteed

Whoever can run commands in the environment can log in wherever the set allows, for as
long as the environment holds the set. What the key cannot do is leave: it cannot be copied
out, used from elsewhere, or used after the set is taken away.
