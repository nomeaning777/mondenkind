//! Warpgate's HTTP API, called with a token.
//!
//! Warpgate serves two APIs under its web address: one for whoever is signed in
//! (`/@warpgate/api`), and the administrators' (`/@warpgate/admin/api`). Both take an API
//! token in the `X-Warpgate-Token` header: a user's own, whose rights are that user's admin
//! roles, or the one Warpgate was started with (`--enable-admin-token`), which may do
//! everything.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Deserialize;
use tracing::warn;

use crate::Version;

/// The header Warpgate takes an API token in.
const TOKEN_HEADER: &str = "x-warpgate-token";
/// The API for whoever is signed in, under Warpgate's address.
const USER_API: &str = "/@warpgate/api";
/// How long one call may take, the answer's body included.
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
/// How much of an answer that is no success is kept to say what went wrong.
const DETAIL_LIMIT: usize = 200;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("system root certificates: {0}")]
    RootCertificates(std::io::Error),
    #[error("the certificates to know Warpgate by: {0}")]
    Certificates(String),
    #[error("Warpgate did not answer: {0}")]
    Transport(String),
    #[error("Warpgate does not take the token")]
    Unauthorized,
    #[error("Warpgate answered {status}: {detail}")]
    Refused { status: u16, detail: String },
    #[error("Warpgate's answer could not be read: {0}")]
    Answer(String),
}

type Connections = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// One Warpgate, and the token it is spoken to with. The token is never printed.
pub struct Api {
    client: Connections,
    base: String,
    token: String,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("base", &self.base)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// `base` is where Warpgate's web interface is (`https://warpgate.example.com:8888`),
    /// and `token` an API token it takes. The server is known by the system's root
    /// certificates; [`Api::trusting`] says otherwise.
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> Result<Self, ApiError> {
        // The provider is named, as everywhere in the workspace: with ring and aws-lc-rs
        // both in the build, rustls refuses to guess.
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
            .map_err(ApiError::RootCertificates)?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(https),
            base: base.into().trim_end_matches('/').to_owned(),
            token: token.into(),
        })
    }

    /// Knows the server by the certificates in `pem` alone, and no longer by the system's:
    /// for a Warpgate whose certificate is the one it made for itself, or a private
    /// authority's. The name in `base` must still be one the certificate is for.
    pub fn trusting(mut self, pem: &[u8]) -> Result<Self, ApiError> {
        let unusable = |error: &dyn std::fmt::Display| ApiError::Certificates(error.to_string());
        let mut roots = rustls::RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(pem) {
            let certificate = certificate.map_err(|error| unusable(&error))?;
            roots.add(certificate).map_err(|error| unusable(&error))?;
        }
        if roots.is_empty() {
            return Err(unusable(&"none given"));
        }
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| unusable(&error))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        self.client = Client::builder(TokioExecutor::new()).build(https);
        Ok(self)
    }

    /// Which release this Warpgate is.
    ///
    /// Warpgate says so only to callers it knows, and answers the others as if there were
    /// nothing to say. That makes this the question to ask first: an answer means that the
    /// address, the certificate and the token are all right.
    pub async fn version(&self) -> Result<Version, ApiError> {
        #[derive(Deserialize)]
        struct Info {
            version: Option<String>,
        }
        let info: Info = self
            .call(http::Method::GET, &format!("{USER_API}/info"), None)
            .await?;
        let name = info.version.ok_or(ApiError::Unauthorized)?;
        Version::parse(&name).ok_or_else(|| {
            ApiError::Answer(format!("it calls itself {name:?}, which is no release"))
        })
    }

    /// One call: `path` under the address, with the token, and the answer read as JSON.
    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: http::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, ApiError> {
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header(TOKEN_HEADER, &self.token)
            .header(http::header::USER_AGENT, "mondenkind")
            .header(http::header::ACCEPT, "application/json");
        let bytes = match body {
            Some(json) => {
                request = request.header(http::header::CONTENT_TYPE, "application/json");
                Bytes::from(json.to_string())
            }
            None => Bytes::new(),
        };
        let request = request
            .body(Full::new(bytes))
            .map_err(|error| ApiError::Transport(format!("{path}: {error}")))?;
        let answer = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|error| ApiError::Transport(chain(&error)))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|error| ApiError::Transport(chain(&error)))?
                .to_bytes();
            Ok::<_, ApiError>((status, bytes))
        };
        let (status, bytes) =
            tokio::time::timeout(CALL_TIMEOUT, answer)
                .await
                .map_err(|_| {
                    ApiError::Transport(format!("no answer within {}s", CALL_TIMEOUT.as_secs()))
                })??;
        if status == http::StatusCode::UNAUTHORIZED {
            return Err(ApiError::Unauthorized);
        }
        if !status.is_success() {
            // Warpgate says why in plain text, or in a JSON string.
            let detail: String = serde_json::from_slice::<String>(&bytes)
                .unwrap_or_else(|_| String::from_utf8_lossy(&bytes).into_owned())
                .chars()
                .take(DETAIL_LIMIT)
                .collect();
            warn!(status = status.as_u16(), %detail, path, "Warpgate refused a call");
            return Err(ApiError::Refused {
                status: status.as_u16(),
                detail,
            });
        }
        serde_json::from_slice(&bytes).map_err(|error| ApiError::Answer(error.to_string()))
    }
}

/// An error with what caused it, down to the first cause: the client's own words for a
/// failed connection ("client error (Connect)") leave out the certificate or the refusal
/// that explains it.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;

    use super::*;

    /// A Warpgate that says its release to whoever brings the token `good`, and nothing to
    /// the others, as the real one does.
    async fn warpgate(said: &'static str) -> String {
        let info = move |headers: HeaderMap| async move {
            let known = headers.get("x-warpgate-token").is_some_and(|t| t == "good");
            axum::Json(serde_json::json!({
                "version": known.then_some(said),
                "username": null,
                "ports": {},
            }))
        };
        serve(Router::new().route("/@warpgate/api/info", get(info))).await
    }

    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        format!("http://{address}")
    }

    #[tokio::test]
    async fn the_release_is_told_to_the_token_and_to_nobody_else() {
        let base = warpgate("v0.30.4").await;
        // A trailing slash in the address is no part of it.
        let api = Api::new(format!("{base}/"), "good").unwrap();
        assert_eq!(api.version().await.unwrap(), Version::new(0, 30, 4));
        assert_eq!(format!("{api:?}"), format!("Api {{ base: {base:?}, .. }}"));

        let stranger = Api::new(&base, "wrong").unwrap();
        assert!(matches!(
            stranger.version().await,
            Err(ApiError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn a_name_that_is_no_release_is_said_as_it_is() {
        let api = Api::new(warpgate("unknown").await, "good").unwrap();
        let error = api.version().await.unwrap_err();
        assert!(matches!(error, ApiError::Answer(_)), "{error}");
        assert!(error.to_string().contains("\"unknown\""), "{error}");
    }

    #[tokio::test]
    async fn what_warpgate_refuses_is_told_with_its_reason() {
        // The administrators' API answers 401 to a token it does not take, with nothing
        // more; other refusals come with a reason, in plain text or as a JSON string.
        for (status, body, expected) in [
            (
                StatusCode::FORBIDDEN,
                "admin permission required: UsersEdit",
                "admin permission required: UsersEdit",
            ),
            (StatusCode::BAD_REQUEST, "\"username\"", "username"),
        ] {
            let router = Router::new().route(
                "/@warpgate/api/info",
                get(move || async move { (status, body).into_response() }),
            );
            let api = Api::new(serve(router).await, "good").unwrap();
            match api.version().await.unwrap_err() {
                ApiError::Refused {
                    status: said,
                    detail,
                } => {
                    assert_eq!(said, status.as_u16());
                    assert_eq!(detail, expected);
                }
                other => panic!("{other}"),
            }
        }
        let router = Router::new().route(
            "/@warpgate/api/info",
            get(|| async { StatusCode::UNAUTHORIZED }),
        );
        let api = Api::new(serve(router).await, "good").unwrap();
        assert!(matches!(api.version().await, Err(ApiError::Unauthorized)));
    }

    #[tokio::test]
    async fn a_warpgate_that_is_not_there_is_said_with_the_cause() {
        // A port nobody listens on.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let api = Api::new(format!("http://{address}"), "good").unwrap();
        let error = api.version().await.unwrap_err();
        assert!(matches!(error, ApiError::Transport(_)), "{error}");
        assert!(
            error.to_string().to_lowercase().contains("refused"),
            "{error}"
        );
    }

    #[test]
    fn certificates_to_trust_have_to_be_certificates() {
        let api = || Api::new("https://warpgate.example.com:8888", "good").unwrap();
        for pem in ["", "no certificate at all"] {
            let error = api().trusting(pem.as_bytes()).unwrap_err();
            assert!(matches!(error, ApiError::Certificates(_)), "{error}");
        }
        let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let error = api().trusting(broken.as_bytes()).unwrap_err();
        assert!(matches!(error, ApiError::Certificates(_)), "{error}");
    }
}
