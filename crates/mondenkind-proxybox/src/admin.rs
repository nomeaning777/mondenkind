//! The operator API from the operator's side: what `apply` and `kubernetes` send to a running
//! ProxyBox over loopback, and the token it takes, which ProxyBox makes and both sides read
//! from the same file (`[api] admin_token_file`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use http_body_util::{BodyExt, Full};
use mondenkind_api as api;

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("admin API at {address}: {source}")]
    Transport {
        address: SocketAddr,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("definitions refused: {0}")]
    Refused(String),
    #[error(
        "admin token {path}: {source} (ProxyBox makes it when it starts; `[api] admin_token_file` says where)"
    )]
    Token {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Where the admin API is, and the token it takes. The token never shows in `Debug`.
#[derive(Clone)]
pub struct AdminApi {
    pub address: SocketAddr,
    token: String,
}

impl std::fmt::Debug for AdminApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminApi")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl AdminApi {
    pub fn new(address: SocketAddr, token: String) -> Self {
        Self { address, token }
    }

    /// The admin API at `address`, with the token `path` holds.
    pub fn with_token_file(address: SocketAddr, path: &Path) -> Result<Self, AdminError> {
        Ok(Self::new(address, read_token(path)?))
    }
}

/// The token in `path`, without surrounding whitespace.
pub fn read_token(path: &Path) -> Result<String, AdminError> {
    let token_error = |source| AdminError::Token {
        path: path.to_owned(),
        source,
    };
    let text = std::fs::read_to_string(path).map_err(token_error)?;
    let token = text.trim();
    if token.is_empty() {
        return Err(token_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty",
        )));
    }
    Ok(token.to_owned())
}

/// The token in `path`, made there (32 random bytes, base64url, mode 0600) when there is
/// none: what the running ProxyBox asks for.
pub fn token_or_create(path: &Path) -> Result<String, AdminError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if path.exists() {
        return read_token(path);
    }
    let token_error = |source| AdminError::Token {
        path: path.to_owned(),
        source,
    };
    let mut bytes = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| token_error(std::io::Error::other("no system randomness")))?;
    let token = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(token_error)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(token_error)?;
    file.write_all(format!("{token}\n").as_bytes())
        .map_err(token_error)?;
    tracing::info!(path = %path.display(), "made the admin API's token");
    Ok(token)
}

/// `router` answering only requests with `Authorization: Bearer <token>`; the others get 401.
pub fn guarded(router: axum::Router, token: String) -> axum::Router {
    use axum::response::IntoResponse;

    let token = std::sync::Arc::new(token);
    router.layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let token = token.clone();
            async move {
                let given = request
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "));
                if given.is_some_and(|given| same(given.as_bytes(), token.as_bytes())) {
                    return next.run(request).await;
                }
                (
                    http::StatusCode::UNAUTHORIZED,
                    [(http::header::WWW_AUTHENTICATE, "Bearer")],
                    axum::Json(api::Error {
                        code: api::ErrorCode::Unauthorized,
                        message: "the admin API takes `Authorization: Bearer <token>`, the token in [api] admin_token_file".to_owned(),
                    }),
                )
                    .into_response()
            }
        },
    ))
}

/// Whether `a` and `b` are equal, in a time that does not tell where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl AdminError {
    /// Whether ProxyBox could not be reached at all, as opposed to having answered.
    pub fn is_transport(&self) -> bool {
        matches!(self, AdminError::Transport { .. })
    }
}

/// Replaces the running ProxyBox's definitions with `text`, a definitions file's contents.
pub async fn put_definitions(
    admin: &AdminApi,
    text: String,
) -> Result<api::DefinitionsSummary, AdminError> {
    let address = admin.address;
    let transport = |source: Box<dyn std::error::Error + Send + Sync>| AdminError::Transport {
        address,
        source,
    };
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<bytes::Bytes>>();
    let request = http::Request::put(format!("http://{address}/v1/definitions"))
        .header(http::header::CONTENT_TYPE, "application/toml")
        .header(
            http::header::AUTHORIZATION,
            format!("Bearer {}", admin.token),
        )
        .body(Full::new(bytes::Bytes::from(text)))
        .map_err(|e| transport(Box::new(e)))?;
    let response = client
        .request(request)
        .await
        .map_err(|e| transport(Box::new(e)))?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| transport(Box::new(e)))?
        .to_bytes();
    if !status.is_success() {
        let message = serde_json::from_slice::<api::Error>(&body)
            .map(|e| e.message)
            .unwrap_or_else(|_| format!("HTTP {status}"));
        return Err(AdminError::Refused(message));
    }
    serde_json::from_slice(&body).map_err(|e| transport(Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    #[test]
    fn the_token_is_made_once_and_kept_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mondenkind-admin-{}", uuid::Uuid::new_v4()));
        let path = dir.join("state/admin.token");
        let made = token_or_create(&path).unwrap();
        assert!(made.len() >= 43, "{made}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(token_or_create(&path).unwrap(), made);
        assert_eq!(read_token(&path).unwrap(), made);
        // Another ProxyBox's token is another.
        assert_ne!(
            token_or_create(&dir.join("other/admin.token")).unwrap(),
            made
        );
        let missing = read_token(&dir.join("none")).unwrap_err().to_string();
        assert!(missing.contains("ProxyBox makes it"), "{missing}");
        assert!(
            !format!(
                "{:?}",
                AdminApi::new("127.0.0.1:9090".parse().unwrap(), made.clone())
            )
            .contains(&made)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_admin_api_answers_only_its_token() {
        let router = guarded(
            axum::Router::new().route("/v1/requests", axum::routing::get(|| async { "listed" })),
            "s3cret-token".to_owned(),
        );
        let call = |authorization: Option<&str>| {
            let router = router.clone();
            let mut request = http::Request::get("/v1/requests");
            if let Some(value) = authorization {
                request = request.header(http::header::AUTHORIZATION, value);
            }
            async move {
                router
                    .oneshot(request.body(axum::body::Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(
            call(Some("Bearer s3cret-token")).await,
            http::StatusCode::OK
        );
        for refused in [
            None,
            Some("Bearer s3cret-toke"),
            Some("Bearer s3cret-token2"),
            Some("Basic czNjcmV0LXRva2Vu"),
            Some("s3cret-token"),
            Some("Bearer "),
        ] {
            assert_eq!(
                call(refused).await,
                http::StatusCode::UNAUTHORIZED,
                "{refused:?}"
            );
        }
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd") && !same(b"abc", b"ab"));
    }
}
