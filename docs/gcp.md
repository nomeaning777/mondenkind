# GCP through Workload Identity Federation

An environment can act in GCP without any key being anywhere: ProxyBox is an OpenID Connect
issuer, a workload identity pool trusts it, and the environment's tools exchange ProxyBox's
tokens for Google's themselves. What an environment may do there is a **role**, a claim in the
token, granted by permission sets like anything else; the pool maps the role to service
accounts or IAM roles. ProxyBox holds no GCP credential and mints no GCP token.

```
environment ──GET /v1/gcp/token?role=deploy──▶ ProxyBox      (JWT: sub=dev, role=deploy)
environment ──token──▶ sts.googleapis.com                     (federated access token)
environment ──token──▶ iamcredentials.googleapis.com          (impersonate deployer@…)
```

## Roles in the definitions

```toml
[permission_sets.gcp-viewer]
domains = ["*.googleapis.com"]
gcp = ["viewer"]

[permission_sets.gcp-deploy]
domains = ["*.googleapis.com", "*.gke.goog"]
gcp = ["deploy"]

[users.alice]
permission_sets = ["gcp-viewer"]
requestable_permission_sets = ["gcp-deploy"]
```

A role is a name (`a-z`, `0-9`, `-`), and means nothing to ProxyBox beyond "this environment
may claim it". Google's hosts are granted with `gcp_hosts` rather than `domains`, which pins
the credentials (next section); the list must hold the hosts the tools talk to: STS and IAM
Credentials (`*.googleapis.com` covers both), Artifact Registry (`*.pkg.dev`), Container
Registry (`gcr.io`, `*.gcr.io`), GKE's DNS endpoints (`*.gke.goog`) as needed. An agent asks
for a role as for anything else: `mondenkind request --set gcp-deploy`, or `--gcp deploy` for
the role alone.

## Pinned credentials

A host granted with `domains` is a tunnel: anything may be sent to it, with any credential.
For Google's hosts that would be a way out: data written to another project's bucket or
registry under a credential brought in from elsewhere, or under none, into a bucket that
takes anonymous writes. `gcp_hosts` closes it. Such hosts are always intercepted, and ProxyBox
lets a request through only when

- it carries a credential ProxyBox saw being made from this environment's own tokens: the
  federated token STS answered, the service account token IAM Credentials answered, the
  registry token a registry's `/v2/token` answered (`Bearer`, or docker's and pip's
  `Basic oauth2accesstoken:…`);
- or it carries none and only reads (`GET`, `HEAD`, `OPTIONS`); public downloads still work.

Everything else is refused with a 403 and a line in `mondenkind env-log`: a `Bearer` from
another account, a `_json_key` login, a `POST` to `oauth2.googleapis.com/token` (another
Google login), a write without a credential, an exchange at STS of a token ProxyBox did not
issue or issued to another environment. ProxyBox learns the credentials by watching the
exchanges, which is why they are intercepted: the sandbox trusts ProxyBox's CA, and `mondenkind
ca env` sets `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE` and `PIP_CERT` for the tools that keep roots
of their own (gcloud, pip); docker uses the system store, which `ca install --system` fills.

What stays: the Google tokens live in the environment for an hour, as they do on a GCE VM.

## Configuring ProxyBox

```toml
[gcp]
issuer = "https://proxybox.example.internal" # the iss claim; a name, nothing is served there
audience = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/mondenkind/providers/proxybox"
key_file = "/var/lib/mondenkind/gcp-issuer.p8" # made at first start; keep it
token_lifetime = "10m" # a minute to an hour
```

The key is an ES256 key, made when missing and kept, so that the JWKS given to the pool stays
good. Print it with:

```sh
mondenkind-proxybox --config proxybox.toml gcp jwks > jwks.json
```

To rotate, delete the key file, restart, print the new JWKS and give it to the provider again;
in between, tokens fail to exchange. (A JWKS may hold several keys; a smoother rotation is a
matter of concatenating the old and the new `keys` before the switch.)

## Setting up GCP

1. **The pool and the provider**, trusting ProxyBox's issuer with the uploaded JWKS. The
   issuer URI must equal `issuer` above; nobody fetches anything from it.

   ```sh
   gcloud iam workload-identity-pools create mondenkind --location=global
   gcloud iam workload-identity-pools providers create-oidc proxybox \
     --location=global --workload-identity-pool=mondenkind \
     --issuer-uri=https://proxybox.example.internal \
     --jwk-json-path=jwks.json \
     --attribute-mapping='google.subject=assertion.sub,attribute.role=assertion.role,attribute.owner=assertion.owner'
   ```

   `audience` in the configuration is this provider's resource name
   (`gcloud iam workload-identity-pools providers describe proxybox ... --format='value(name)'`,
   with `//iam.googleapis.com/` in front).

2. **What a role may do.** Bind the role, as a `principalSet`, to what it should have: a
   service account to impersonate, or IAM roles directly.

   ```sh
   # The role deploy may impersonate deployer@…
   gcloud iam service-accounts add-iam-policy-binding deployer@proj.iam.gserviceaccount.com \
     --role=roles/iam.workloadIdentityUser \
     --member='principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/mondenkind/attribute.role/deploy'
   # The role viewer may read the project, with no service account in between
   gcloud projects add-iam-policy-binding proj --role=roles/viewer \
     --member='principalSet://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/mondenkind/attribute.role/viewer'
   ```

   `google.subject` is the environment's id, so an environment can be bound on its own too
   (`principal://.../subject/dev`), and `attribute.owner` is `user:alice` or `group:infra`.

3. **GKE.** The same tokens authenticate `kubectl` through gcloud (`gke-gcloud-auth-plugin`
   uses gcloud's credentials). Bind `roles/container.developer` (or your own) to the role,
   and use the cluster's **DNS-based endpoint** (`gcloud container clusters get-credentials
   --dns-endpoint`, hosts under `*.gke.goog`): ProxyBox refuses connections to addresses, and
   the classic endpoint is one.

## Using it from an environment

```sh
mondenkind gcp roles                                   # what you hold, and the audience
mondenkind gcp adc --role deploy --impersonate deployer@proj.iam.gserviceaccount.com
gcloud auth login --cred-file=~/.config/gcloud/application_default_credentials.json
```

`gcp adc` writes an `external_account` ADC file: Google's libraries read it from the default
place with no setting, gcloud takes it with `auth login --cred-file`, Terraform's google
provider through ADC as well. The file names ProxyBox's token endpoint as its credential
source, so every token is fetched when needed and the role is checked each time: an approval
that expires stops the next exchange, and nothing long-lived is ever written.

Two roles at once are two files: write the second with `--out`, and point
`GOOGLE_APPLICATION_CREDENTIALS` at it for the commands that need it (or `gcloud auth login
--cred-file` once more and `gcloud config set account`). Without `--impersonate`, the
federated token itself is used, which works where the role is bound directly.

`mondenkind gcp token --role deploy` prints a raw token, for tools that take one. A role the
environment does not hold is refused, and `mondenkind env-log` says which set would grant
it.

## What the tokens say

```json
{ "iss": "https://proxybox.example.internal", "sub": "dev", "aud": "//iam.googleapis.com/…/providers/proxybox",
  "environment": "dev", "owner": "user:alice", "role": "deploy", "iat": …, "exp": …, "jti": "…" }
```

They are good for `token_lifetime` (ten minutes by default), which only has to cover the
exchange at STS; the Google tokens that come out of it live an hour, as they always do.

## Trying it in the compose sandbox

`examples/compose/compose.gcp.yaml` adds the issuer to the sandbox: put the key in
`examples/compose/secrets/gcp-issuer.p8`, set the pool's `issuer` and `audience` in
`proxybox.gcp.toml`, and start with both files. The definitions grant `alice` the role
`reader` and let her ask for `writer`; bind them in the pool (a bucket's `objectViewer` and
`objectCreator`, say; federated identities need uniform bucket-level access on the bucket) and,
in the sandbox, exchange a token by hand to see it work:

```sh
TOKEN=$(mondenkind gcp token --role reader)
curl -s https://sts.googleapis.com/v1/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d "audience=$(mondenkind gcp roles --json | jq -r .audience)" \
  -d scope=https://www.googleapis.com/auth/cloud-platform \
  -d requested_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d subject_token_type=urn:ietf:params:oauth:token-type:jwt \
  --data-urlencode "subject_token=$TOKEN"
```
