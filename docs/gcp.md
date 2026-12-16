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
  registry token a registry's `/v2/token` answered (`Bearer`, or `Basic` as docker and pip
  send it: `oauth2accesstoken:…`, and `_dcgcloud_token:…` from the credential helper that
  `gcloud auth configure-docker` sets up);
- or it carries none and only reads (`GET`, `HEAD`, `OPTIONS`); public downloads still work.

Everything else is refused with a 403 and a line in `mondenkind env-log`: a `Bearer` from
another account, a `_json_key` login, a `POST` to `oauth2.googleapis.com/token` (another
Google login), a write without a credential, an exchange at STS of a token ProxyBox did not
issue or issued to another environment. ProxyBox learns the credentials by watching the
exchanges, which is why they are intercepted: the sandbox trusts ProxyBox's CA, and `mondenkind
ca env` sets `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`, `PIP_CERT` and `HTTPLIB2_CA_CERTS` for the
tools that keep roots of their own (gcloud, pip, httplib2 as in gsutil and the Google API
clients); docker uses the system store, which `ca install --system` fills.

A request is judged by what it sends on: the credential it brought, one ProxyBox put into
`Authorization` in its place, or none where one was taken out. Where the outcome is clear
before anything is made for the request, it is refused then: a token ProxyBox would mint for
it (GitHub's, a JWT) is none of these credentials, while a stored value it would put in is
judged by its value. Exactly one `Authorization` is looked at: two are refused, and so is
one that is not text.

One exception: a request whose `Authorization` ProxyBox fills with a person's Google
sign-in (`google-user`, [secrets.md](secrets.md#with-gcps-pinned-credentials)), chosen over
every other secret and token that wanted the header, is not held to the pinning. What goes
to Google is then ProxyBox's own credential. It is never made on `sts`, `oauth2` and
`iamcredentials.googleapis.com`; and a request for a Cloud SQL certificate is looked into all
the same, since the sign-in takes the place of the header alone and the login token in its
body is the environment's ([cloudsql.md](cloudsql.md#what-proxybox-watches)).

What stays: the Google tokens live in the environment for an hour, as they do on a GCE VM.

## Configuring ProxyBox

```toml
[issuer]
url = "https://proxybox.example.internal" # the iss claim; a name, nothing is served there
key_file = "/var/lib/mondenkind/issuer.p8" # PKCS#8, DER or PEM; made at first start when missing

[gcp]
audience = "//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/mondenkind/providers/proxybox"
token_lifetime = "10m" # a minute to an hour
```

`[issuer]` is ProxyBox as a signer of tokens, shared with the tokens for programs inside
(`docs/jwt.md`): one name, one key, and the audience tells the tokens apart. Before it
existed, `issuer` and `key_file` were written under `[gcp]`; ProxyBox does not start with them
there and says where they go. Keep the key the pool was given: name its file in `[issuer]`
(`/var/lib/mondenkind/gcp-issuer.p8` was the default).

The key is an ES256 (P-256) key in PKCS#8, as DER or PEM. It is ProxyBox's identity towards
the pool: the JWKS the provider is given is derived from it, so it must outlive restarts and
redeployments. Two ways to have one:

- **Made by ProxyBox**, when the file is missing: fine for a trial such as the compose
  example, where it lands in the state volume. Print the JWKS with
  `mondenkind-proxybox --config proxybox.toml issuer jwks > jwks.json` (which also makes the key
  when run against a configuration whose `key_file` does not exist yet).
- **Made outside and handed in as a secret**: the right way for a deployment, next to the
  GitHub App key and the Tailscale OAuth secret, so that it is kept and rotated like them
  and survives the loss of the state volume. In the KubeVirt example that is the
  `proxybox-secrets` Secret, with `key_file = "/etc/mondenkind/secrets/gcp-issuer.p8"`.
  `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out gcp-issuer.p8` makes
  such a key; so does Pulumi, which can also derive the JWKS and feed the provider:

  ```ts
  import * as crypto from "node:crypto";
  import * as tls from "@pulumi/tls";

  const key = new tls.PrivateKey("proxybox-issuer", { algorithm: "ECDSA", ecdsaCurve: "P256" });
  // The JWKS: the public key as a JWK, with RFC 7638's thumbprint as kid, as ProxyBox names it.
  const jwks = key.publicKeyPem.apply((pem) => {
    const jwk = crypto.createPublicKey(pem).export({ format: "jwk" }) as { crv: string; kty: string; x: string; y: string };
    const kid = crypto
      .createHash("sha256")
      .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
      .digest("base64url");
    return JSON.stringify({ keys: [{ ...jwk, kid, use: "sig", alg: "ES256" }] });
  });
  // ... oidc: { issuerUri, jwksJson: jwks } on the provider, and
  // key.privateKeyPemPkcs8 as `gcp-issuer.p8` in the proxybox-secrets Secret.
  ```

To rotate, replace the key and give the provider the new JWKS; in between, tokens fail to
exchange. (A JWKS may hold several keys; a smoother rotation is a matter of listing the old
and the new key together before the switch.)

Leave the provider's allowed audiences at the default, its own resource name. The key also
signs the tokens of `docs/jwt.md`, for audiences the definitions and the environments'
owners choose; ProxyBox makes none of those for the provider's name, and a provider that
took another audience would take such a token as if it carried a role.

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

3. **Cloud SQL.** The roles log in to databases as their service accounts, through the
   connectors: [cloudsql.md](cloudsql.md).

4. **GKE.** The same tokens authenticate `kubectl` through gcloud (`gke-gcloud-auth-plugin`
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
`examples/compose/secrets/gcp-issuer.p8`, set the issuer's `url` and the pool's `audience` in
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
