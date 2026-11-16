# Tokens for programs inside (JWT)

A program with authentication of its own, an MCP server run inside the organisation, an
internal API, wants to know who is calling. ProxyBox knows: every request of an environment
passes through it. With an `[issuer]` section it signs short-lived JSON Web Tokens that say
which environment asks, whose it is and what its permission sets add, and the program checks
them with ProxyBox's public key. No shared secret, nothing for the environment to keep.

```
environment ──request with the placeholder──▶ ProxyBox      (signs a token: sub=dev, aud=notes-mcp)
ProxyBox ──request with Authorization: Bearer <token>──▶ notes.internal.example
notes.internal.example ──GET /.well-known/jwks.json──▶ ProxyBox      (once in a while)
```

## Audiences in the definitions

```toml
[permission_sets.notes]
http = [{ domain = "notes.internal.example" }]
jwt = [
  { audience = "notes-mcp", claims = { roles = [
    "reader",
  ] }, inject = { domain = "notes.internal.example", header = "Authorization", format = "Bearer {value}" } },
]

[permission_sets.notes-writer]
includes = ["notes"]
jwt = [{ audience = "notes-mcp", claims = { roles = ["writer"] } }]

[users.alice]
permission_sets = ["notes"]
requestable_permission_sets = ["notes-writer"]
```

- `audience` names the program the tokens are for, as it expects to read it in `aud`: 1 to
  255 characters of letters, digits and `-._~:/@`. A name (`notes-mcp`) or a URL
  (`https://notes.internal.example`) both do. An audience of GCP's workload identity
  federation is refused; those tokens come from `gcp` roles (`docs/gcp.md`).
- `claims` is what the set adds to what a token says: a text, or a list of texts. Lists add
  up across every set an environment holds for the audience, so use a list for whatever
  adds up (`roles`, `scopes`). A text has one value: sets that say it differently contradict
  one another. Within a set and the sets it includes that is an error in the definitions;
  between sets an environment came to hold together, no token is made, and `mondenkind jwt`
  and the env-log say which claim. The names every token carries (below) cannot be set.
- `inject` is where ProxyBox puts a fresh token into requests: one table or a list of them,
  with `domain`, `header`, `format`, `paths`, `methods`, `when` and `placeholder` as for
  secrets (`docs/secrets.md`).
  Such hosts are intercepted. Omit it for a program the environment hands the token to
  itself.
- A `jwt` entry reaches nothing by itself: the host still needs `http`, `domains` or `mcp`.

## What a token says

| Claim         | Value                                                                           |
| ------------- | ------------------------------------------------------------------------------- |
| `iss`         | the `[issuer]` `url`                                                            |
| `aud`         | the audience                                                                    |
| `sub`         | the environment's id (`dev`)                                                    |
| `environment` | the same                                                                        |
| `owner`       | the environment's owner: `user:alice` or `group:infra`                          |
| `groups`      | the groups the environment draws on besides its owner, by name                  |
| `sets`        | the permission sets behind the token, the ones holding the audience             |
| `iat`, `exp`  | when it was made and when it ends: `token_lifetime` later, or with the approval |
| `jti`         | a random id, new for every token                                                |
| the others    | the sets' `claims` for the audience                                             |

Tokens are ES256 (P-256), with the key's RFC 7638 thumbprint as `kid`.

`groups` has the additional groups the environment names, and those its owner and they
draw on in turn (`additional_groups` of a user or a group, `docs/secrets.md`): every group
whose sets and secrets it uses.

## Into requests

A token is injected like a secret (`docs/secrets.md`, "Placeholders"):

- By default only a request that asks gets one: the header carries the placeholder
  `mondenkind-injected` (`Authorization: Bearer mondenkind-injected`), and ProxyBox puts the
  token in its place. `when = "always"` gives every request one.
- A request that brings a credential of its own to such a host is refused, as for secrets:
  the host is spoken to as the environment and as nobody else.
- With `placeholder = "mondenkind-injected:<name>"` the token is for requests that ask by
  that name, and for no others: so a request chooses between a token and a secret, or
  between two audiences, on one header.
- When a secret and a token want the same header, the narrower of the two wins: the one
  limited to the request's path (`paths`), then the one limited to its method (`methods`).
  Where they are alike, the secret.
- Through the MCP relay (`docs/mcp.md`) ProxyBox makes the requests itself and always adds
  the token: declare the server in `mcp_servers`, grant its tools with `mcp`, and inject on
  the server's host, without a `placeholder`: the relay says no name.

Each request gets a token of its own, made when the request passes. Nothing is cached, so a
grant that ends stops the tokens at once.

## By hand

```sh
mondenkind jwt                                # the audiences held, their claims, where tokens go
mondenkind jwt token --audience notes-mcp     # a token, for a program that takes one
mondenkind request --jwt wiki --reason "..."  # ask for an audience
mondenkind request --set notes-writer         # ask for a set, with what it adds
```

The API behind them is `GET /v1/jwt` and `GET /v1/jwt/token?audience=...`. A token handed
out this way is the environment's to keep until `exp`; an injected one never reaches it.

## Configuring ProxyBox

```toml
[issuer]
url = "https://proxybox.example.internal" # the iss claim
key_file = "/var/lib/mondenkind/issuer.p8" # PKCS#8, DER or PEM; made at first start when missing

[jwt]
token_lifetime = "10m" # a minute to an hour; optional
```

- `url` is the issuer's name, what programs compare `iss` with. Nothing has to be served
  there. If it is where ProxyBox's user API answers
  (`http://mondenkind.tail1234.ts.net`), OpenID Connect discovery works from it too. With
  `[gcp]` it must be `https://`.
- The key is the one `[gcp]` uses, when both are configured: one issuer, one key, and the
  audience tells the tokens apart. It must outlive restarts; `docs/gcp.md` says how to make
  one outside and hand it in as a secret. A configuration from before `[issuer]` had these
  two under `[gcp]` as `issuer` and `key_file`; ProxyBox says so and does not start until
  they are moved, and it refuses to make a new key while the former one
  (`/var/lib/mondenkind/gcp-issuer.p8`) is there unnamed.

## Checking tokens

The public keys, a JSON Web Key Set, are read from ProxyBox without saying who asks:

- `GET /.well-known/jwks.json` on the user API, for programs on the tailnet
  (`http://mondenkind.tail1234.ts.net/.well-known/jwks.json`, `docs/tailscale.md`);
- the same path on the environment API, for programs on the environments' network;
- `mondenkind-proxybox --config proxybox.toml issuer jwks`, for a program that is given the
  keys as a file.

`/.well-known/openid-configuration` is next to it for libraries that start from the issuer.
ProxyBox publishes the keys nowhere else.

A program checks the signature, `iss`, `aud` and `exp`, and then decides. In Python, with
PyJWT:

```python
import jwt

keys = jwt.PyJWKClient("http://mondenkind.tail1234.ts.net/.well-known/jwks.json")

def caller(token: str) -> dict:
    claims = jwt.decode(
        token,
        keys.get_signing_key_from_jwt(token).key,
        algorithms=["ES256"],
        audience="notes-mcp",
        issuer="https://proxybox.example.internal",
        options={"require": ["exp", "iat", "sub", "aud", "iss"]},
    )
    if claims["owner"] != "user:alice" and "docs" not in claims["groups"]:
        raise PermissionError(claims["sub"])
    return claims
```

In Go, with `github.com/golang-jwt/jwt/v5` and `github.com/MicahParks/keyfunc/v3`:

```go
keys, err := keyfunc.NewDefaultCtx(ctx, []string{"http://mondenkind.tail1234.ts.net/.well-known/jwks.json"})
if err != nil {
	return err
}
token, err := jwt.Parse(raw, keys.Keyfunc,
	jwt.WithValidMethods([]string{"ES256"}),
	jwt.WithAudience("notes-mcp"),
	jwt.WithIssuer("https://proxybox.example.internal"),
	jwt.WithExpirationRequired(),
)
if err != nil {
	return err
}
claims := token.Claims.(jwt.MapClaims)
owner, _ := claims["owner"].(string) // then decide: owner, groups, the sets' claims
```

## What to decide on

- **`aud`, always.** Every token of ProxyBox is signed with the same key: the ones for
  another program, and the ones for GCP. The audience is all that tells them apart.
- **Who, not merely that.** A valid token for your audience says the caller is an
  environment of this ProxyBox, and which. It does not say an administrator meant it to
  call you: an environment may ask for any audience with `request --jwt`, and its owner
  approves. Decide by `sub`, `owner` and `groups`, or by a claim only sets carry. Sets are
  written in the definitions; a token asked for by audience alone carries no claims and an
  empty `sets`.
- **Federations need more than `aud`.** A system that trades these tokens for credentials
  of its own (a cloud's identity federation other than GCP's, a vault) must match on `sub`
  or on a claim only sets carry as well. ProxyBox keeps the audiences of GCP's providers
  to `gcp` roles by itself; it knows no other system's.
- **The token is a bearer token.** Injected, it never reaches the environment. Handed out
  with `mondenkind jwt token`, it is the environment's until `exp`, a few minutes, and
  ending a grant does not take such a token back. Keep `token_lifetime` short and, for
  what must not be replayed, remember `jti`.
- **An environment is not a person.** `owner` names who answers for the environment, not
  who typed. What runs inside is an agent.

To rotate the key, replace the file and restart: tokens signed before fail from then on,
and programs that read the keys from ProxyBox pick up the new one (the responses are cached
for five minutes). With GCP the provider needs the new JWKS as well (`docs/gcp.md`).
