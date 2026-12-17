# Cloud SQL through its connectors

An environment can connect to a Cloud SQL instance with the Cloud SQL Auth Proxy or a
language connector, logging in with IAM database authentication: no password anywhere, and
which database user it logs in as is the GCP role it holds ([gcp.md](gcp.md)). ProxyBox holds
no credential for any of it. It lets the connector's connection through to the instances a
permission set grants, and nowhere else.

```
connector ──GET  sqladmin.googleapis.com/…/instances/main/connectSettings──▶ ProxyBox ──▶ Google
          ◀── region, ipAddresses: 34.84.1.2 ─────────────────────────────── (watched: 34.84.1.2 is proj:asia-northeast1:main)
connector ──POST …/instances/main:generateEphemeralCert (login token)───▶ ProxyBox ──▶ Google
connector ──TLS to 34.84.1.2:3307 ──────────────────────────────────────▶ ProxyBox ──▶ 34.84.1.2:3307
                                                         (granted proj:asia-northeast1:main? then the bytes pass)
```

A connector asks the Admin API for the instance's settings and for a client certificate, then
speaks TLS to the server side proxy on port 3307 of the address the settings name. That
address is an address, not a name, so the usual rule, that connections are asked for by name,
cannot decide it. ProxyBox learns the addresses instead, from Google's own answer, which it
reads where Google's credentials are pinned, and lets a connection to port 3307 of such an
address through for an environment granted the instance there.

## A provisional way

Learning the addresses from what the connectors ask is the way for now, and may be replaced
([Ways it may change](#ways-it-may-change)). What is written and asked for does not depend
on it: `cloudsql = [...]` in a permission set, `mondenkind request --cloudsql`, and
`cloudsql:…` in `mondenkind env-log` stay as they are when the way changes, and no
definition is to be rewritten.

A `tcp` grant of the instance's address is not the way, now or later: ProxyBox would not
follow the address when it changes, and an approver could not tell from an address what is
asked for.

## Granting it

```toml
[permission_sets.db-reader]
description = "the main database, read only"
gcp_hosts = ["*.googleapis.com"]
gcp = ["db-reader"]
cloudsql = ["proj:asia-northeast1:main"]

[permission_sets.db-writer]
description = "the main database, read and write"
gcp_hosts = ["*.googleapis.com"]
gcp = ["db-writer"]
cloudsql = ["proj:asia-northeast1:main"]

[users.alice]
permission_sets = ["db-reader"]
requestable_permission_sets = ["db-writer"]
```

- `cloudsql` names instances by their connection names, `project:region:instance`, as the
  connectors are given them; a domain-scoped project keeps its domain
  (`example.com:proj:us-central1:main`). Exact names only.
- The grant opens port 3307 of the instance's addresses and nothing more. What the
  environment may do inside is the database user's, and which user it logs in as is the GCP
  role's: the grant is the same in both sets above, the role is what tells reading from
  writing. A role asked for and approved for a while is a user for a while.
- `sqladmin.googleapis.com` must be granted with `gcp_hosts`: that is where ProxyBox reads the
  settings, and holds the connector to this environment's own credentials (below).
- An instance is asked for like anything else: `mondenkind request --cloudsql
  proj:asia-northeast1:main`, or the set that grants it. `mondenkind env-log` says which.

## What keeps reading apart from writing

What tells reading from writing is which role's tokens the environment holds: it logs in as
the database user of a token it has, and as no other.

- The environment holds the tokens of the roles its sets give it: in the example, the
  reading role's always, and the writing role's while a request for it is approved. After
  the approval ends, a Google token of the role stays good at Google until it runs out,
  within the hour, and logs in for as long; and one of ProxyBox's own tokens handed out for
  the role before the end can still be exchanged for one until it runs out
  (`token_lifetime`, ten minutes by default; [gcp.md](gcp.md#what-the-tokens-say)). A
  database session already connected is not ended when the approval or a token runs out:
  ProxyBox decides on a connection when it is made, and passes its bytes from then on.
- ProxyBox checks the login token of a certificate it sees asked for, as `--auto-iam-authn`
  asks for one: it must be one of this environment's own ([What ProxyBox
  watches](#what-proxybox-watches)). A client that logs in with IAM by hand sends its token as
  the password, inside the TLS connection, where ProxyBox does not look: the check does not
  cover it, and the login is that token's user.
- It takes that the environment is given no other credential of the database or of Google:
  a built-in user's password, another account's token or key. ProxyBox does not see the login
  inside the connection, and such a credential logs in as its own user, whatever the role.
- It takes `gcp_hosts` for the Admin API. Granted with `domains`, the Admin API is a tunnel
  ProxyBox does not look into: this environment's connectors teach it no address, and their
  certificates' login tokens are not checked. A connection is let through all the same to an
  address another environment's connector taught.

## What ProxyBox watches

On the Admin API (`/sql/v1beta4/projects/…` and `/v1/projects/…`), with the credentials
pinned as on every Google host ([gcp.md](gcp.md#pinned-credentials)):

- **`GET …/instances/{instance}/connectSettings`** with a credential ProxyBox knows, over
  HTTPS: the answer is read, and its `region` and its `PRIMARY` and `PRIVATE` addresses are
  noted for `project:region:instance`, each with its type, which says whether a connection to
  it may go out through an egress ([Through an egress](#through-an-egress)). An answer
  over plain HTTP could be anybody's on the way, and teaches nothing. The instance's outgoing
  address is not one to connect to, and is left out. Learnt whoever asked: Google says what
  the addresses are, and who may connect to them is decided on each connection. An address
  learnt stands for its instance for a day after it was last seen; connectors ask again every
  hour, before their certificate runs out.
- **`POST …/instances/{instance}:generateEphemeralCert`**, and **`POST
  …/instances/{instance}/createEphemeral`** (`sslCerts.createEphemeral`, an older way to the
  same certificate): every token in the body (`access_token`, or `accessToken`), with which
  the certificate logs in to the database, must be one ProxyBox saw made from this
  environment's own GCP tokens, as the `Authorization` must. A certificate for another
  account's login would let the environment into the instance as that account. A request
  with a token from elsewhere is refused with a 403, and so is one without a credential
  ProxyBox knows. A request is taken for one by the method's name at the end of its path (its
  last segment, or what follows a colon in it), however the path is escaped and in whatever
  case, and on whichever of Google's hosts it goes to; a resource whose name merely holds a
  method's is not one. Where ProxyBox puts a person's Google sign-in into `Authorization`
  ([gcp.md](gcp.md#pinned-credentials)), the sign-in takes the place of the header alone,
  and the body is judged all the same.

A connection to port 3307 of an address learnt is then decided for the connecting
environment: let through, as raw TCP is, when it is granted the instance; refused otherwise.
Another port of the same address is refused, and so is an address nobody learnt.

## Setting up GCP

Two service accounts, one for each role, and the instance taking IAM logins. MySQL here;
PostgreSQL is the same with its own `GRANT`s.

1. **The instance.** IAM database authentication on, and connections from connectors alone:

   ```sh
   gcloud sql instances patch main --database-flags=cloudsql_iam_authentication=on
   gcloud sql instances patch main --connector-enforcement=REQUIRED
   ```

   With no authorized networks, nothing reaches the instance but the connectors, with a
   certificate the Admin API made.

2. **The service accounts**, which the roles impersonate ([gcp.md](gcp.md#setting-up-gcp)),
   each with `roles/cloudsql.client` (to ask for settings and certificates) and
   `roles/cloudsql.instanceUser` (to log in with IAM). An IAM condition keeps them to the
   instance:

   ```sh
   for sa in db-reader db-writer; do
     gcloud iam service-accounts create $sa --project=proj
     for role in roles/cloudsql.client roles/cloudsql.instanceUser; do
       gcloud projects add-iam-policy-binding proj --role=$role \
         --member=serviceAccount:$sa@proj.iam.gserviceaccount.com \
         --condition='title=main,expression=resource.name == "projects/proj/instances/main" && resource.service == "sqladmin.googleapis.com"'
     done
     gcloud iam service-accounts add-iam-policy-binding $sa@proj.iam.gserviceaccount.com \
       --role=roles/iam.workloadIdentityUser \
       --member="principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/mondenkind/attribute.role/$sa"
   done
   ```

3. **The database users.** Each service account is a user of the instance; in MySQL its name
   is the account's address up to the `@`:

   ```sh
   gcloud sql users create db-reader@proj.iam.gserviceaccount.com --instance=main --type=cloud_iam_service_account
   gcloud sql users create db-writer@proj.iam.gserviceaccount.com --instance=main --type=cloud_iam_service_account
   ```

   ```sql
   GRANT SELECT ON app.* TO 'db-reader'@'%';
   GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'db-writer'@'%';
   ```

ProxyBox must reach the address it connects to, on port 3307: the `PRIMARY` one over its
own network to the Internet, or through an egress for a connection that goes out through
one ([Through an egress](#through-an-egress)); a `PRIVATE` one, whatever its range,
only where its own network reaches the VPC.

## Using it from an environment

```sh
mondenkind gcp adc --role db-reader --impersonate db-reader@proj.iam.gserviceaccount.com \
  --out ~/.config/mondenkind/db-reader.json
GOOGLE_APPLICATION_CREDENTIALS=~/.config/mondenkind/db-reader.json \
  cloud-sql-proxy --auto-iam-authn --port 3306 proj:asia-northeast1:main &
mysql -h 127.0.0.1 -P 3306 -u db-reader
```

`--auto-iam-authn` has the proxy put the login token into the certificate, so that no
password is asked for; the user name is the service account's, up to the `@`. Writing is the
other role, approved for a while (`mondenkind request --set db-writer`), and a proxy of its
own on another port, with the other ADC file:

```sh
mondenkind gcp adc --role db-writer --impersonate db-writer@proj.iam.gserviceaccount.com \
  --out ~/.config/mondenkind/db-writer.json
GOOGLE_APPLICATION_CREDENTIALS=~/.config/mondenkind/db-writer.json \
  cloud-sql-proxy --auto-iam-authn --port 3308 proj:asia-northeast1:main &
mysql -h 127.0.0.1 -P 3308 -u db-writer
```

When the approval ends, ProxyBox hands out no more tokens of the role. The Google tokens made
from them stay good at Google until they run out, within the hour, and so does the proxy's
certificate ([What keeps reading apart from writing](#what-keeps-reading-apart-from-writing)).

### The environment's network

The connector connects to the instance's address, which the environment cannot reach, so the
connection has to be led back to ProxyBox, as raw TCP to ProxyBox's own addresses is
([tcp.md](tcp.md#reaching-the-host)):

- `mondenkind setup` does it where ProxyBox says it carries Cloud SQL (which it does with
  `[gcp]` configured): its rules lead every connection to port 3307, whatever the address,
  to `mondenkind relay`, or to ProxyBox's raw TCP listener where ProxyBox is the gateway.
- Where ProxyBox is the gateway and the rules are its own, as in `examples/compose`, one
  more rule redirects port 3307 into `[tcp] transparent_listen`:
  `iptables -t nat -A PREROUTING -s <environments> -p tcp --dport 3307 -j REDIRECT --to-ports 3940`.

### Through an egress

A connection that goes out through an egress ([egress.md](egress.md)), the environment's or
the one it chose, reaches an instance's `PRIMARY` address through the egress, as raw TCP to
a host does: from the egress node, through the exit node, at the address learnt, with no
name to resolve. It goes out there or not at all: refused when no set gives the egress,
failed when the egress is not up, and never made directly instead. `mondenkind env-log` and
the audit trail note it for the egress (`egress:jp`) as well as for the instance. When the
environment goes out through an egress, the connector's calls to the Admin API go out
through it too, as any host's do.

A `PRIVATE` address is the instance's VPC, not the internet, whatever its range (a VPC may
use public ranges as its own): ProxyBox reaches it over its own network, whatever the
egress, and never asks an exit node for it. What decides is the type the Admin API gave the
address, not its range alone: only a `PRIMARY` address in a public range goes out through
an egress.

## Limits worth knowing

- The addresses are learnt, not configured, and kept in memory, as are the Google tokens
  ProxyBox saw made ([gcp.md](gcp.md#pinned-credentials)): after ProxyBox restarts, it knows
  neither. A connector's next connection is refused, and so is its request for the settings
  with the token it got before the restart. Once it has a token made since, its next request
  for the settings teaches the address, and the connection after goes through. Starting the
  connector again gets it one at once; otherwise it gets one when the one it holds runs out,
  within the hour. This way keeps nothing across restarts.
- Private Service Connect is not covered: the Admin API gives such an instance a DNS name,
  not an address, and ProxyBox learns nothing to let a connection through by.
- Nothing inside the connection is looked at or logged: it is TLS between the connector and
  the instance. ProxyBox's log and `mondenkind env-log` say which environment connected to
  which instance (`cloudsql:proj:asia-northeast1:main`), and when.
- IPv4: the relay and the transparent listener read IPv4 destinations.

## Ways it may change

The way of [What ProxyBox watches](#what-proxybox-watches) may give way to one of these,
with the definitions as they are:

- **A Cloud SQL Auth Proxy outside the environments, granted by name.** A proxy for each
  service account, one that reads and one that writes, runs where ProxyBox reaches it by a
  name, and an environment is granted that name's port with `tcp` ([tcp.md](tcp.md)).
  ProxyBox decides by name, as everywhere else, and needs to know nothing of Cloud SQL.
- **Private Service Connect, over the tailnet and by name.** An instance with Private
  Service Connect is reached by its DNS name, from a node of the tailnet that routes to its
  network ([tailscale.md](tailscale.md#names-on-the-tailnet)), and granted by that name.
- **ProxyBox asking the Admin API itself.** ProxyBox looks up the instances the permission
  sets name, as its own identity in the workload identity pool, rather than learning from
  the connectors: the addresses are known before the first connection, after a restart
  too, and followed when they change.
- **Warpgate's database targets, for a database that takes a user and a password.** Not
  needed where IAM logs in, as here. Where a database takes only a user and a password and
  the password is to be kept from the environment, Warpgate ([warpgate.md](warpgate.md))
  can hold it, and the environment logs in to Warpgate instead.
