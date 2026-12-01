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
  settings, and holds the connector to this environment's own credentials. Granted with
  `domains`, the Admin API is a tunnel ProxyBox does not look into, it learns no address, and
  every connection is refused.
- An instance is asked for like anything else: `mondenkind request --cloudsql
  proj:asia-northeast1:main`, or the set that grants it. `mondenkind env-log` says which.

## What ProxyBox watches

On the Admin API (`/sql/v1beta4/projects/…` and `/v1/projects/…`), with the credentials
pinned as on every Google host ([gcp.md](gcp.md#pinned-credentials)):

- **`GET …/instances/{instance}/connectSettings`** with a credential ProxyBox knows: the
  answer is read, and its `region` and its `PRIMARY` and `PRIVATE` addresses are noted for
  `project:region:instance`. The instance's outgoing address is not one to connect to, and is
  left out. Learnt whoever asked: Google says what the addresses are, and who may connect to
  them is decided on each connection. An address learnt stands for its instance for a day
  after it was last seen; connectors ask again every hour, before their certificate runs out.
- **`POST …/instances/{instance}:generateEphemeralCert`**: the token in the body
  (`access_token`), with which the certificate logs in to the database, must be one ProxyBox
  saw made from this environment's own GCP tokens, as the `Authorization` must. A certificate
  for another account's login would let the environment into the instance as that account.
  A request with a token from elsewhere is refused with a 403.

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

ProxyBox must reach the address it connects to: the public one over its own network to the
Internet, on port 3307; a private one only where its network reaches the VPC.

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

When the approval ends, the role's next token is refused; the proxy's certificate lasts out
its hour.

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

## Limits worth knowing

- The addresses are learnt, not configured, and kept in memory: after ProxyBox restarts, the
  first connection of a connector that learnt its address before is refused. The Cloud SQL
  connectors ask for the settings again after a failed connection, and the next one goes
  through.
- Private Service Connect is not covered: the connectors reach such an instance by its DNS
  name, which a [`tcp`](tcp.md) grant can name where ProxyBox's network resolves and reaches
  it.
- Nothing inside the connection is looked at or logged: it is TLS between the connector and
  the instance. ProxyBox's log and `mondenkind env-log` say which environment connected to
  which instance (`cloudsql:proj:asia-northeast1:main`), and when.
- IPv4: the relay and the transparent listener read IPv4 destinations.
- The connectors' newer way through the Admin API itself (the SQL Data API, a gRPC stream to
  `sqladmin.googleapis.com`) is not what this page is about; it carries no raw TCP at all.
