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
hostname = "mondenkind" # the node: http://mondenkind.tail1234.ts.net/
key_dir = "/var/lib/mondenkind/tailnet" # node keys live here; nodes come back as themselves
```

```toml
[users.alice]
tailscale = "alice@example.com" # the login shown in the Tailscale admin console
```

## Setting up Tailscale

1. **Tag.** Declare the tag in the ACL's `tagOwners`, for example
   `"tag:mondenkind": ["autogroup:admin"]`. Every node ProxyBox creates carries it.
2. **OAuth client.** In the admin console, create an OAuth client with the scopes
   `auth_keys` (to mint the keys nodes join with) and `devices:core:read` (to see whose
   device a connection comes from), and allow it the tag. Put the secret in
   `oauth_client_secret_file`, mode 0600. ProxyBox never prints it.
3. **Access.** Let people reach the node: an ACL rule such as
   `{"action": "accept", "src": ["autogroup:member"], "dst": ["tag:mondenkind:80"]}`.

ProxyBox's node is ephemeral, like every node ProxyBox makes: nothing is left behind once it
is gone. Its keys in `key_dir` bring it back as the same device after a restart; after a
long outage (the tailnet forgets an offline ephemeral device in about a quarter of an hour)
it is a new device with the same name, which is all people and the ACL refer to.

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
