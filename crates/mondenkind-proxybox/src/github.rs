//! Installation tokens of GitHub Apps: a JWT signed with the App's private key buys a token
//! for one installation, narrowed to repositories and permissions, which is cached until
//! shortly before GitHub lets it expire. The key never leaves ProxyBox; neither does the
//! JWT.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use jiff::{SignedDuration, Timestamp};
use mondenkind_core::{Scope, SecretRef};
use mondenkind_http::{
    OriginClient, OriginDialer, error_chain, origin_client, upstream_tls_config,
};
use mondenkind_store::github::{GithubApp, GithubOauthApp, Installation};
use rustls::SignatureScheme;
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::secrets::Secret;

/// How long the App JWT is good for; GitHub allows ten minutes at most.
const JWT_LIFETIME: SignedDuration = SignedDuration::from_mins(9);
/// How long GitHub has to answer a token request. Past it the mint fails, and so does the
/// request waiting for the token, rather than both hanging on a connection that is going
/// nowhere.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How far back the JWT's issue time is set, for clocks that run ahead.
const JWT_SKEW: SignedDuration = SignedDuration::from_secs(60);
/// A cached token is replaced when less than this remains.
const RENEW_MARGIN: SignedDuration = SignedDuration::from_mins(5);

#[derive(Debug, thiserror::Error)]
pub enum GithubError {
    #[error("TLS configuration for GitHub: {0}")]
    Tls(rustls::Error),
    #[error("the private key is not a PEM private key: {0}")]
    KeyPem(rustls::pki_types::pem::Error),
    #[error("the private key cannot be used for RS256: {0}")]
    Key(String),
    #[error("GitHub did not answer: {0}")]
    Transport(String),
    #[error("GitHub answered {status}: {detail}")]
    Refused { status: u16, detail: String },
    #[error("GitHub's answer could not be read: {0}")]
    Answer(String),
}

/// The account named by a placeholder header value (`Bearer mondenkind-injected:acme`, or
/// the bare placeholder), if any.
pub fn placeholder_account(value: &str) -> Option<&str> {
    let value = value.trim();
    // `Bearer` as documented, `token` as `gh` sends it.
    let value = ["Bearer ", "bearer ", "token ", "Token "]
        .iter()
        .find_map(|scheme| value.strip_prefix(scheme))
        .unwrap_or(value)
        .trim();
    let rest = value.strip_prefix(mondenkind_api::INJECTED_PLACEHOLDER)?;
    rest.strip_prefix(':').filter(|account| !account.is_empty())
}

/// A token GitHub issued, and what it is good for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedToken {
    pub token: Secret,
    pub expires_at: Timestamp,
    /// The permissions GitHub confirmed.
    pub permissions: BTreeMap<String, String>,
}

/// What a token is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Wanted {
    secret: SecretRef,
    /// Which version of the secret: the App, and where its key is (a file, or the value its
    /// owner stored last, whose nonce is new at every store), so that a secret replaced does
    /// not get the tokens of the one before.
    version: (u64, String),
    installation: u64,
    /// Repository names within the installation's account; empty asks for all of them.
    repositories: Vec<String>,
    permissions: BTreeMap<String, String>,
}

/// Which version of a key `key` is: its file, or the nonce of the value stored last.
fn key_version(key: &mondenkind_store::SecretSource) -> String {
    match key {
        mondenkind_store::SecretSource::File(path) => format!("file:{}", path.display()),
        mondenkind_store::SecretSource::Stored { nonce, .. } => format!(
            "stored:{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
    }
}

/// Talks to the GitHubs' APIs, and keeps the tokens it got.
pub struct Minter {
    client: OriginClient<Arc<dyn OriginDialer>, Full<Bytes>>,
    /// Where to talk instead of each App's own GitHub, its API and its sign-in pages
    /// alike; for tests.
    api_base_override: Option<String>,
    cache: Mutex<HashMap<Wanted, IssuedToken>>,
    /// User tokens, of people who signed in.
    users: crate::github_user::Users,
}

impl std::fmt::Debug for Minter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Minter")
            .field("api_base_override", &self.api_base_override)
            .finish()
    }
}

/// Why a token could not be minted for a grant.
#[derive(Debug, thiserror::Error)]
pub enum MintError {
    #[error("scope: {0}")]
    Scope(#[from] mondenkind_store::github::ScopeError),
    /// The scope could use several installations and the App names no default.
    #[error("the App is installed in several accounts ({}); name repositories in the scope to choose one", accounts.join(", "))]
    SeveralAccounts { accounts: Vec<String> },
    /// The request needs an account the grant's scope does not allow.
    #[error("account {0} is outside the grant's scope")]
    AccountOutsideScope(String),
    #[error("cannot read {path}: {source}")]
    Key {
        path: String,
        #[source]
        source: std::io::Error,
    },
    /// A token acting as a person is handed out only narrowed, and the scope names no
    /// repositories to narrow it to.
    #[error(
        "a token acting as a person is handed out only narrowed to repositories; name them in the scope"
    )]
    NotNarrowed,
    /// The sign-in cannot serve any more.
    #[error("{0}; sign in again: mondenkind user github login")]
    SignIn(String),
    #[error(transparent)]
    GitHub(#[from] GithubError),
}

impl Minter {
    /// Talks to the GitHubs through `origins`: the same roads ProxyBox's proxies take, so
    /// that a GitHub Enterprise Server that lives on the tailnet is reached from the node.
    pub fn new(origins: Arc<dyn OriginDialer>) -> Result<Self, GithubError> {
        let tls = upstream_tls_config().map_err(GithubError::Tls)?;
        Ok(Self {
            client: origin_client(origins, tls),
            api_base_override: None,
            cache: Mutex::new(HashMap::new()),
            users: crate::github_user::Users::default(),
        })
    }

    /// Talks to `api_base` instead of each App's GitHub; for tests. No trailing slash.
    pub fn with_api_base(mut self, api_base: impl Into<String>) -> Self {
        self.api_base_override = Some(api_base.into());
        self
    }

    /// A token for `secret`, an App whose private key `key` holds, narrowed by
    /// `scope`: from the cache when one is still good, else freshly minted.
    pub async fn token_for(
        &self,
        secret: &SecretRef,
        app: &GithubApp,
        key: &mondenkind_store::SecretSource,
        scope: &Scope,
    ) -> Result<IssuedToken, MintError> {
        let narrowed = app.narrow(scope)?;
        let installation = match narrowed.installations.as_slice() {
            [one] => *one,
            several => app
                .default
                .as_deref()
                .and_then(|owner| several.iter().find(|i| i.owner() == owner))
                .copied()
                .ok_or_else(|| MintError::SeveralAccounts {
                    accounts: several.iter().map(|i| i.owner().to_owned()).collect(),
                })?,
        };
        self.issue(secret, app, key, installation, &narrowed).await
    }

    /// A token for one installation the request has chosen, within the grant's `scope`.
    pub async fn token_for_installation(
        &self,
        secret: &SecretRef,
        app: &GithubApp,
        key: &mondenkind_store::SecretSource,
        installation: &Installation,
        scope: &Scope,
    ) -> Result<IssuedToken, MintError> {
        let narrowed = app.narrow(scope)?;
        if !narrowed
            .installations
            .iter()
            .any(|i| i.id == installation.id)
        {
            return Err(MintError::AccountOutsideScope(
                installation.owner().to_owned(),
            ));
        }
        self.issue(secret, app, key, installation, &narrowed).await
    }

    async fn issue(
        &self,
        secret: &SecretRef,
        app: &GithubApp,
        key: &mondenkind_store::SecretSource,
        installation: &Installation,
        narrowed: &mondenkind_store::github::Narrowed<'_>,
    ) -> Result<IssuedToken, MintError> {
        let wanted = Wanted {
            secret: secret.clone(),
            version: (app.app_id, key_version(key)),
            installation: installation.id,
            repositories: repository_names(installation, &narrowed.repositories),
            permissions: {
                let mut permissions = installation.permissions.clone();
                permissions.extend(narrowed.permissions.clone());
                permissions
            },
        };
        let now = Timestamp::now();
        if let Some(cached) = self.cached(&wanted, now) {
            debug!(%secret, installation = installation.id, "installation token from the cache");
            return Ok(cached);
        }
        // Read only when minting: a file, or the key its owner stored.
        let key = crate::secrets::read_source(secret, key).map_err(|error| MintError::Key {
            path: secret.to_string(),
            source: std::io::Error::other(error.to_string()),
        })?;
        let jwt = app_jwt(key.expose(), app.app_id, now)?;
        let api_base = self
            .api_base_override
            .clone()
            .unwrap_or_else(|| app.api_base());
        let issued = self.request_token(&api_base, &jwt, &wanted).await?;
        info!(
            %secret,
            github = %app.host,
            installation = installation.id,
            repositories = wanted.repositories.join(","),
            permissions = ?issued.permissions,
            expires_at = %issued.expires_at,
            "installation token minted"
        );
        self.cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(wanted, issued.clone());
        Ok(issued)
    }

    fn cached(&self, wanted: &Wanted, now: Timestamp) -> Option<IssuedToken> {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(wanted)
            .filter(|token| token.expires_at.duration_since(now) > RENEW_MARGIN)
            .cloned()
    }

    async fn request_token(
        &self,
        api_base: &str,
        jwt: &str,
        wanted: &Wanted,
    ) -> Result<IssuedToken, GithubError> {
        #[derive(serde::Serialize)]
        struct Body<'a> {
            #[serde(skip_serializing_if = "Vec::is_empty")]
            repositories: &'a Vec<String>,
            permissions: &'a BTreeMap<String, String>,
        }
        #[derive(Deserialize)]
        struct Answer {
            token: String,
            expires_at: Timestamp,
            #[serde(default)]
            permissions: BTreeMap<String, String>,
        }
        let body = serde_json::to_vec(&Body {
            repositories: &wanted.repositories,
            permissions: &wanted.permissions,
        })
        .expect("plain data");
        let request = http::Request::post(format!(
            "{api_base}/app/installations/{}/access_tokens",
            wanted.installation
        ))
        .header(http::header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(http::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header(http::header::USER_AGENT, "mondenkind")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("static request parts");
        let (status, bytes) = self.send(request).await?;
        if !status.is_success() {
            let detail = refusal_detail(&bytes);
            warn!(%api_base, installation = wanted.installation, status = status.as_u16(), %detail, "GitHub refused to issue an installation token");
            return Err(GithubError::Refused {
                status: status.as_u16(),
                detail,
            });
        }
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|e| GithubError::Answer(e.to_string()))?;
        Ok(IssuedToken {
            token: Secret::new(answer.token),
            expires_at: answer.expires_at,
            permissions: answer.permissions,
        })
    }
}

impl Minter {
    /// Sends `request` to a GitHub and reads the whole answer, within [`REQUEST_TIMEOUT`].
    pub(crate) async fn send(
        &self,
        request: http::Request<Full<Bytes>>,
    ) -> Result<(http::StatusCode, Bytes), GithubError> {
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|e| GithubError::Transport(error_chain(&e)))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|e| GithubError::Transport(error_chain(&e)))?
                .to_bytes();
            Ok::<_, GithubError>((status, bytes))
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                GithubError::Transport(format!(
                    "no answer within {} seconds",
                    REQUEST_TIMEOUT.as_secs()
                ))
            })?
    }

    pub(crate) fn users_cache(&self) -> &crate::github_user::Users {
        &self.users
    }

    /// Where `app`'s REST API is, or the tests' stand-in.
    pub(crate) fn api_base_of(&self, app: &GithubOauthApp) -> String {
        self.api_base_override
            .clone()
            .unwrap_or_else(|| app.api_base())
    }

    /// Where people sign in to `app`'s GitHub, or the tests' stand-in.
    pub(crate) fn web_base_of(&self, app: &GithubOauthApp) -> String {
        self.api_base_override
            .clone()
            .unwrap_or_else(|| app.web_base())
    }
}

/// What GitHub said when refusing: its `message`, else the start of the body.
pub(crate) fn refusal_detail(bytes: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|v| v.get("message")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(bytes).chars().take(200).collect())
}

/// The repository names to ask for: the scope's when it names some (none when it names a
/// whole account), else the definition's when they are all named explicitly.
fn repository_names(
    installation: &Installation,
    scoped: &[mondenkind_store::github::RepositoryPattern],
) -> Vec<String> {
    let patterns = if scoped.is_empty() {
        &installation.repositories
    } else {
        scoped
    };
    if patterns.iter().any(|p| p.name.is_none()) {
        return Vec::new();
    }
    patterns.iter().filter_map(|p| p.name.clone()).collect()
}

/// The JWT GitHub takes as the App: RS256 over `{"iat","exp","iss"}`.
fn app_jwt(key_pem: &str, app_id: u64, now: Timestamp) -> Result<String, GithubError> {
    let der = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(GithubError::KeyPem)?;
    let key = any_supported_type(&der).map_err(|e| GithubError::Key(e.to_string()))?;
    let signer = key
        .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
        .ok_or_else(|| GithubError::Key("not an RSA key".to_owned()))?;
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let header = encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = encode(
        serde_json::json!({
            "iat": (now - JWT_SKEW).as_second(),
            "exp": (now + JWT_LIFETIME).as_second(),
            // A string: GitHub Enterprise Server takes no number here ("Integration must
            // generate a public key"), github.com takes either.
            "iss": app_id.to_string(),
        })
        .to_string()
        .as_bytes(),
    );
    let signing_input = format!("{header}.{claims}");
    let signature = signer
        .sign(signing_input.as_bytes())
        .map_err(|e| GithubError::Key(e.to_string()))?;
    Ok(format!("{signing_input}.{}", encode(&signature)))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use axum::extract::{Path, State};
    use axum::routing::post;
    use axum::{Json, Router};
    use mondenkind_store::github::{GithubAppConfig, InstallationConfig};

    use super::*;

    pub(crate) const KEY: &str = include_str!("../tests/fixtures/github-app-test.pem");

    /// Reaches origins plainly, by the system's resolver: the fake GitHub is on loopback.
    struct TcpOrigins;

    impl OriginDialer for TcpOrigins {
        fn dial<'a>(&'a self, host: &'a str, port: u16) -> mondenkind_http::DialFuture<'a> {
            Box::pin(async move {
                let stream =
                    tokio::net::TcpStream::connect((host, port))
                        .await
                        .map_err(|error| {
                            mondenkind_http::Rejection::new(
                                mondenkind_http::StatusCode::BAD_GATEWAY,
                                error.to_string(),
                            )
                        })?;
                Ok(mondenkind_http::upstream_stream(stream))
            })
        }
    }

    /// A minter for tests, reaching origins plainly.
    pub(crate) fn test_minter() -> Minter {
        Minter::new(Arc::new(TcpOrigins)).unwrap()
    }
    const PUBLIC_KEY: &[u8] = include_bytes!("../tests/fixtures/github-app-test.pub.der");

    /// What the fake GitHub saw: one entry per token request.
    #[derive(Default)]
    pub(crate) struct Seen {
        pub(crate) calls: Mutex<Vec<(u64, serde_json::Value, u64)>>,
        pub(crate) refuse: Mutex<Option<u16>>,
    }

    async fn access_tokens(
        State(seen): State<Arc<Seen>>,
        Path(installation): Path<u64>,
        headers: http::HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> (http::StatusCode, Json<serde_json::Value>) {
        // The JWT must be RS256 over the App id, signed with the App's key.
        let bearer = headers[http::header::AUTHORIZATION].to_str().unwrap();
        let jwt = bearer.strip_prefix("Bearer ").unwrap();
        let [header, claims, signature] = jwt.split('.').collect::<Vec<_>>()[..] else {
            panic!("not a JWT: {jwt}");
        };
        let decode = |s: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s)
                .unwrap()
        };
        let header: serde_json::Value = serde_json::from_slice(&decode(header)).unwrap();
        assert_eq!(header["alg"], "RS256");
        let claims: serde_json::Value = serde_json::from_slice(&decode(claims)).unwrap();
        assert!(claims["exp"].as_i64().unwrap() > claims["iat"].as_i64().unwrap());
        let signing_input = jwt.rsplit_once('.').unwrap().0;
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            PUBLIC_KEY,
        )
        .verify(signing_input.as_bytes(), &decode(signature))
        .expect("the JWT is signed with the App's key");
        // Sent as a string, which GitHub Enterprise Server insists on.
        let app_id: u64 = claims["iss"].as_str().unwrap().parse().unwrap();
        seen.calls
            .lock()
            .unwrap()
            .push((installation, body.clone(), app_id));
        if let Some(status) = *seen.refuse.lock().unwrap() {
            return (
                http::StatusCode::from_u16(status).unwrap(),
                Json(serde_json::json!({"message": "Bad credentials"})),
            );
        }
        let n = seen.calls.lock().unwrap().len();
        (
            http::StatusCode::CREATED,
            Json(serde_json::json!({
                "token": format!("ghs_test_{n}"),
                "expires_at": (Timestamp::now() + SignedDuration::from_mins(60)).to_string(),
                "permissions": body["permissions"],
                "repositories": [],
            })),
        )
    }

    pub(crate) async fn fake_github() -> (Arc<Seen>, String) {
        let seen = Arc::new(Seen::default());
        let router = Router::new()
            .route("/app/installations/{id}/access_tokens", post(access_tokens))
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (seen, format!("http://{address}"))
    }

    fn app() -> GithubApp {
        GithubApp::from_config(GithubAppConfig {
            app_id: 42,
            host: None,
            installations: vec![
                InstallationConfig {
                    id: 1,
                    repositories: vec!["nomeaning777/*".into()],
                    permissions: BTreeMap::from([
                        ("contents".into(), "write".into()),
                        ("issues".into(), "write".into()),
                    ]),
                },
                InstallationConfig {
                    id: 2,
                    repositories: vec!["acme/tot".into(), "acme/web".into()],
                    permissions: BTreeMap::from([("contents".into(), "read".into())]),
                },
            ],
            default: None,
        })
        .unwrap()
    }

    /// The test key in a file of its own, since the tests run side by side.
    fn key_file(tag: &str) -> mondenkind_store::SecretSource {
        let path =
            std::env::temp_dir().join(format!("mondenkind-gh-{}-{tag}.pem", std::process::id()));
        std::fs::write(&path, KEY).unwrap();
        mondenkind_store::SecretSource::File(path)
    }

    fn path_of(source: &mondenkind_store::SecretSource) -> &std::path::Path {
        match source {
            mondenkind_store::SecretSource::File(path) => path,
            mondenkind_store::SecretSource::Stored { .. } => unreachable!("a file in the tests"),
        }
    }

    fn scope(pairs: &[(&str, &str)]) -> Scope {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// A GitHub Enterprise Server that lives on the tailnet is reached through the node,
    /// never through the host's network, where its name means nothing.
    #[tokio::test]
    async fn a_github_on_the_tailnet_is_reached_through_the_node() {
        use mondenkind_tailnet::fake::FakeTailnet;
        use mondenkind_tailnet::{NodeConfig, Tailnet};

        use crate::http::Origins;
        use crate::private_names::PrivateNames;
        use crate::resolve::tests::FakeResolver;

        let (_seen, base) = fake_github().await;
        let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
        let tailnet = FakeTailnet::new();
        tailnet.set_dns_suffixes(&["internal"]);
        tailnet.add_service(
            "ghes.internal",
            port,
            format!("127.0.0.1:{port}").parse().unwrap(),
        );
        let node = tailnet
            .join(
                NodeConfig {
                    hostname: "proxybox".into(),
                    tags: vec![],
                    ephemeral: true,
                    control_url: None,
                    udp_port: None,
                    static_endpoints: Vec::new(),
                },
                None,
            )
            .await
            .unwrap();
        // The host's resolver answers nothing for the name; only the node knows it.
        let origins = Arc::new(
            Origins::new(FakeResolver::new([])).with_private(Arc::new(PrivateNames::new(node))),
        );
        let minter = Minter::new(origins)
            .unwrap()
            .with_api_base(format!("http://ghes.internal:{port}"));
        let key = key_file("tailnet");
        let issued = minter
            .token_for(
                &"user:alice/app".parse::<SecretRef>().unwrap(),
                &app(),
                &key,
                &scope(&[("repositories", "acme/tot")]),
            )
            .await
            .unwrap();
        // Minted by the fake GitHub, so the request reached it through the node.
        assert_eq!(issued.token.expose(), "ghs_test_1");
    }

    #[tokio::test]
    async fn tokens_are_minted_for_the_scope_and_cached() {
        let (seen, base) = fake_github().await;
        let minter = test_minter().with_api_base(base);
        let secret: SecretRef = "user:alice/app".parse().unwrap();
        let key = key_file("minted");

        // acme/tot narrows to installation 2; contents stays at the profile's read.
        let issued = minter
            .token_for(
                &secret,
                &app(),
                &key,
                &scope(&[("repositories", "acme/tot")]),
            )
            .await
            .unwrap();
        assert_eq!(issued.token.expose(), "ghs_test_1");
        assert_eq!(issued.permissions["contents"], "read");
        {
            let calls = seen.calls.lock().unwrap();
            assert_eq!(calls.len(), 1);
            let (installation, body, app_id) = &calls[0];
            assert_eq!(*installation, 2);
            assert_eq!(*app_id, 42);
            assert_eq!(body["repositories"], serde_json::json!(["tot"]));
            assert_eq!(body["permissions"], serde_json::json!({"contents": "read"}));
        }
        // The same want is served from the cache.
        let again = minter
            .token_for(
                &secret,
                &app(),
                &key,
                &scope(&[("repositories", "acme/tot")]),
            )
            .await
            .unwrap();
        assert_eq!(again, issued);
        assert_eq!(seen.calls.lock().unwrap().len(), 1);

        // nomeaning777/* is a whole account: no repositories are named; a lowered permission
        // overlays the profile.
        let lowered = minter
            .token_for(
                &secret,
                &app(),
                &key,
                &scope(&[
                    ("repositories", "nomeaning777/*"),
                    ("permissions.contents", "read"),
                ]),
            )
            .await
            .unwrap();
        assert_eq!(lowered.token.expose(), "ghs_test_2");
        {
            let calls = seen.calls.lock().unwrap();
            let (installation, body, _) = &calls[1];
            assert_eq!(*installation, 1);
            assert!(body.get("repositories").is_none(), "{body}");
            assert_eq!(
                body["permissions"],
                serde_json::json!({"contents": "read", "issues": "write"})
            );
        }

        // A key its owner stored: cached while it stays, minted anew once it is replaced, so
        // that a secret stored again never gets the tokens of the one before.
        let vault = crate::secrets::test_vault();
        let stored = |value: &str| {
            let (nonce, sealed) = vault.seal(&secret, value);
            mondenkind_store::SecretSource::Stored { nonce, sealed }
        };
        let first = stored(KEY);
        let tot = scope(&[("repositories", "acme/tot")]);
        let before = seen.calls.lock().unwrap().len();
        minter
            .token_for(&secret, &app(), &first, &tot)
            .await
            .unwrap();
        minter
            .token_for(&secret, &app(), &first, &tot)
            .await
            .unwrap();
        assert_eq!(
            seen.calls.lock().unwrap().len(),
            before + 1,
            "the file's token is not reused"
        );
        let replaced = stored(KEY);
        minter
            .token_for(&secret, &app(), &replaced, &tot)
            .await
            .unwrap();
        assert_eq!(
            seen.calls.lock().unwrap().len(),
            before + 2,
            "replaced: minted anew"
        );
        std::fs::remove_file(path_of(&key)).unwrap();
    }

    #[test]
    fn placeholders_name_an_account() {
        assert_eq!(
            placeholder_account("Bearer mondenkind-injected:acme"),
            Some("acme")
        );
        assert_eq!(
            placeholder_account("mondenkind-injected:acme"),
            Some("acme")
        );
        assert_eq!(
            placeholder_account("token mondenkind-injected:acme"),
            Some("acme")
        );
        assert_eq!(placeholder_account("Bearer mondenkind-injected"), None);
        assert_eq!(placeholder_account("token mondenkind-injected"), None);
        assert_eq!(placeholder_account("Bearer mondenkind-injected:"), None);
        assert_eq!(placeholder_account("Bearer ghp_real"), None);
    }

    #[tokio::test]
    async fn a_request_s_installation_must_be_within_the_scope() {
        let (seen, base) = fake_github().await;
        let minter = test_minter().with_api_base(base);
        let secret: SecretRef = "user:alice/app".parse().unwrap();
        let key = key_file("installation");
        let app = app();
        let acme = app.installation_for_owner("acme").unwrap();
        let error = minter
            .token_for_installation(
                &secret,
                &app,
                &key,
                acme,
                &scope(&[("repositories", "nomeaning777/*")]),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, MintError::AccountOutsideScope(ref a) if a == "acme"),
            "{error}"
        );
        let issued = minter
            .token_for_installation(&secret, &app, &key, acme, &Scope::new())
            .await
            .unwrap();
        assert_eq!(issued.token.expose(), "ghs_test_1");
        assert_eq!(seen.calls.lock().unwrap()[0].0, 2);
        std::fs::remove_file(path_of(&key)).unwrap();
    }

    #[tokio::test]
    async fn an_unscoped_token_needs_one_account_or_a_default() {
        let (seen, base) = fake_github().await;
        let minter = test_minter().with_api_base(base);
        let secret: SecretRef = "user:alice/app".parse().unwrap();
        let key = key_file("unscoped");
        let error = minter
            .token_for(&secret, &app(), &key, &Scope::new())
            .await
            .unwrap_err();
        assert!(
            matches!(error, MintError::SeveralAccounts { ref accounts } if accounts == &["nomeaning777", "acme"]),
            "{error}"
        );
        let mut with_default = app();
        with_default.default = Some("acme".into());
        let issued = minter
            .token_for(&secret, &with_default, &key, &Scope::new())
            .await
            .unwrap();
        assert_eq!(issued.token.expose(), "ghs_test_1");
        let calls = seen.calls.lock().unwrap();
        assert_eq!(calls[0].0, 2);
        // The definition names acme's repositories explicitly, so they are asked for.
        assert_eq!(
            calls[0].1["repositories"],
            serde_json::json!(["tot", "web"])
        );
        std::fs::remove_file(path_of(&key)).unwrap();
    }

    #[tokio::test]
    async fn refusals_and_bad_keys_are_reported() {
        let (seen, base) = fake_github().await;
        let minter = test_minter().with_api_base(base);
        let secret: SecretRef = "user:alice/app".parse().unwrap();
        let key = key_file("refusals");
        *seen.refuse.lock().unwrap() = Some(401);
        let error = minter
            .token_for(
                &secret,
                &app(),
                &key,
                &scope(&[("repositories", "acme/tot")]),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, MintError::GitHub(GithubError::Refused { status: 401, ref detail }) if detail == "Bad credentials"),
            "{error}"
        );
        let missing = mondenkind_store::SecretSource::File(
            std::env::temp_dir().join("mondenkind-gh-missing.pem"),
        );
        let error = minter
            .token_for(
                &secret,
                &app(),
                &missing,
                &scope(&[("repositories", "acme/tot")]),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, MintError::Key { .. }), "{error}");
        std::fs::write(path_of(&key), "not a key").unwrap();
        let error = minter
            .token_for(
                &secret,
                &app(),
                &key,
                &scope(&[("repositories", "acme/tot")]),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, MintError::GitHub(GithubError::KeyPem(_))),
            "{error}"
        );
        std::fs::remove_file(path_of(&key)).unwrap();
    }
}
