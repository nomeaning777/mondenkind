//! Tailscale's REST API, as an OAuth client: mints the auth keys nodes join with, and says
//! who owns the device behind a tailnet address.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use jiff::{SignedDuration, Timestamp};
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::{debug, warn};

/// Where Tailscale's API is.
pub const DEFAULT_API_BASE: &str = "https://api.tailscale.com";
/// How long a device listing is trusted before it is fetched again.
const DEVICES_TTL: SignedDuration = SignedDuration::from_secs(60);
/// How long an auth key may be used after it is minted: long enough for one join.
const AUTH_KEY_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("system root certificates: {0}")]
    RootCertificates(std::io::Error),
    #[error("Tailscale's API did not answer: {0}")]
    Transport(String),
    #[error("Tailscale's API answered {status}: {detail}")]
    Refused { status: u16, detail: String },
    #[error("Tailscale's API answer could not be read: {0}")]
    Answer(String),
}

/// A device on the tailnet, as the API lists it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Device {
    pub id: String,
    /// The MagicDNS name, such as `laptop.tail1234.ts.net`.
    pub name: String,
    pub hostname: String,
    pub addresses: Vec<IpAddr>,
    /// The login of the user who owns the device, or the tag owner's for tagged devices.
    pub user: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Who owns which device, as the coordination server lists it. [`Api`] is the real one;
/// a fake stands in for tests.
#[async_trait::async_trait]
pub trait Directory: Send + Sync {
    /// The device at a tailnet address, if the tailnet has one there.
    async fn device_at(&self, address: IpAddr) -> Result<Option<Device>, ApiError>;
}

#[async_trait::async_trait]
impl Directory for Api {
    async fn device_at(&self, address: IpAddr) -> Result<Option<Device>, ApiError> {
        Api::device_at(self, address).await
    }
}

/// Mints the auth keys nodes join with.
#[async_trait::async_trait]
pub trait AuthKeys: Send + Sync {
    /// A single-use key for a node registered with `tags`, ephemeral or not, with
    /// `description` shown in the admin console.
    async fn create_auth_key(
        &self,
        tags: &[String],
        ephemeral: bool,
        description: &str,
    ) -> Result<String, ApiError>;
}

#[async_trait::async_trait]
impl AuthKeys for Api {
    async fn create_auth_key(
        &self,
        tags: &[String],
        ephemeral: bool,
        description: &str,
    ) -> Result<String, ApiError> {
        Api::create_auth_key(self, tags, ephemeral, description).await
    }
}

#[derive(Debug)]
struct Token {
    value: String,
    expires_at: Timestamp,
}

#[derive(Debug)]
struct Devices {
    list: Vec<Device>,
    fetched_at: Timestamp,
}

/// An OAuth client of one tailnet. The secret is never printed.
pub struct Api {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    base: String,
    tailnet: String,
    client_id: String,
    client_secret: String,
    token: Mutex<Option<Token>>,
    devices: Mutex<Option<Arc<Devices>>>,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("tailnet", &self.tailnet)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

impl Api {
    /// `tailnet` is the tailnet's name (`example.com`, or `-` for the client's own).
    pub fn new(
        tailnet: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
    ) -> Result<Self, ApiError> {
        // The provider is named: tailscale-rs brings aws-lc-rs into the build, and rustls
        // refuses to guess between it and ring.
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
            .map_err(ApiError::RootCertificates)?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(https),
            base: DEFAULT_API_BASE.to_owned(),
            tailnet: tailnet.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            token: Mutex::new(None),
            devices: Mutex::new(None),
        })
    }

    /// Talks to `base` instead of Tailscale; for tests. No trailing slash.
    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base = base.into();
        self
    }

    /// Mints a one-time, pre-authorized auth key for a device with `tags`.
    pub async fn create_auth_key(
        &self,
        tags: &[String],
        ephemeral: bool,
        description: &str,
    ) -> Result<String, ApiError> {
        #[derive(Deserialize)]
        struct Answer {
            key: String,
        }
        let body = serde_json::json!({
            "capabilities": {
                "devices": {
                    "create": {
                        "reusable": false,
                        "ephemeral": ephemeral,
                        "preauthorized": true,
                        "tags": tags,
                    }
                }
            },
            "expirySeconds": AUTH_KEY_LIFETIME.as_secs(),
            "description": description,
        });
        let answer: Answer = self
            .call(
                http::Method::POST,
                &format!("/api/v2/tailnet/{}/keys", self.tailnet),
                Some(body),
            )
            .await?;
        debug!(?tags, ephemeral, "auth key minted");
        Ok(answer.key)
    }

    /// Every device of the tailnet, fetched at most once a minute.
    pub async fn devices(&self) -> Result<Vec<Device>, ApiError> {
        let now = Timestamp::now();
        let mut cache = self.devices.lock().await;
        if let Some(devices) = cache.as_ref()
            && now.duration_since(devices.fetched_at) < DEVICES_TTL
        {
            return Ok(devices.list.clone());
        }
        #[derive(Deserialize)]
        struct Answer {
            devices: Vec<Device>,
        }
        let answer: Answer = self
            .call(
                http::Method::GET,
                &format!("/api/v2/tailnet/{}/devices", self.tailnet),
                None,
            )
            .await?;
        debug!(devices = answer.devices.len(), "device list fetched");
        *cache = Some(Arc::new(Devices {
            list: answer.devices.clone(),
            fetched_at: now,
        }));
        Ok(answer.devices)
    }

    /// The device at `address`, fetching the list afresh when a cached one does not know it.
    pub async fn device_at(&self, address: IpAddr) -> Result<Option<Device>, ApiError> {
        let find =
            |devices: Vec<Device>| devices.into_iter().find(|d| d.addresses.contains(&address));
        if let Some(device) = find(self.devices().await?) {
            return Ok(Some(device));
        }
        self.devices.lock().await.take();
        Ok(find(self.devices().await?))
    }

    async fn token(&self) -> Result<String, ApiError> {
        let mut token = self.token.lock().await;
        if let Some(current) = token.as_ref()
            && current.expires_at > Timestamp::now() + SignedDuration::from_secs(60)
        {
            return Ok(current.value.clone());
        }
        #[derive(Deserialize)]
        struct Answer {
            access_token: String,
            expires_in: i64,
        }
        let form = format!(
            "client_id={}&client_secret={}",
            url::form_urlencoded::byte_serialize(self.client_id.as_bytes()).collect::<String>(),
            url::form_urlencoded::byte_serialize(self.client_secret.as_bytes()).collect::<String>(),
        );
        let request = http::Request::post(format!("{}/api/v2/oauth/token", self.base))
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(http::header::USER_AGENT, "mondenkind")
            .body(Full::new(Bytes::from(form)))
            .expect("static request parts");
        let answer: Answer = self.send(request).await?;
        debug!("API token obtained");
        *token = Some(Token {
            value: answer.access_token.clone(),
            expires_at: Timestamp::now() + SignedDuration::from_secs(answer.expires_in),
        });
        Ok(answer.access_token)
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: http::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<T, ApiError> {
        let token = self.token().await?;
        let mut request = http::Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base))
            .header(http::header::AUTHORIZATION, format!("Bearer {token}"))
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
            .expect("static request parts");
        self.send(request).await
    }

    async fn send<T: serde::de::DeserializeOwned>(
        &self,
        request: http::Request<Full<Bytes>>,
    ) -> Result<T, ApiError> {
        let response = self
            .client
            .request(request)
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| ApiError::Transport(e.to_string()))?
            .to_bytes();
        if !status.is_success() {
            let detail = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v.get("message")?.as_str().map(str::to_owned))
                .unwrap_or_else(|| String::from_utf8_lossy(&bytes).chars().take(200).collect());
            warn!(status = status.as_u16(), %detail, "Tailscale's API refused a call");
            return Err(ApiError::Refused {
                status: status.as_u16(),
                detail,
            });
        }
        serde_json::from_slice(&bytes).map_err(|e| ApiError::Answer(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};

    use super::*;

    #[derive(Default)]
    struct Seen {
        tokens: StdMutex<usize>,
        devices_calls: StdMutex<usize>,
        keys: StdMutex<Vec<serde_json::Value>>,
    }

    async fn token(State(seen): State<Arc<Seen>>, body: String) -> impl IntoResponse {
        assert_eq!(body, "client_id=k1&client_secret=s%3Dcret");
        *seen.tokens.lock().unwrap() += 1;
        axum::Json(
            serde_json::json!({"access_token": "tok", "token_type": "Bearer", "expires_in": 3600}),
        )
    }

    fn authorized(headers: &HeaderMap) -> bool {
        headers
            .get("authorization")
            .is_some_and(|v| v == "Bearer tok")
    }

    async fn devices(State(seen): State<Arc<Seen>>, headers: HeaderMap) -> impl IntoResponse {
        if !authorized(&headers) {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({"message": "no"})),
            );
        }
        *seen.devices_calls.lock().unwrap() += 1;
        (
            StatusCode::OK,
            axum::Json(serde_json::json!({"devices": [
                {"id": "1", "name": "laptop.tail1.ts.net", "hostname": "laptop", "addresses": ["100.64.0.1", "fd7a::1"], "user": "alice@github", "tags": []},
                {"id": "2", "name": "env-dev.tail1.ts.net", "hostname": "env-dev", "addresses": ["100.64.0.2"], "user": "tagged-devices", "tags": ["tag:mondenkind-env"]},
            ]})),
        )
    }

    async fn keys(
        State(seen): State<Arc<Seen>>,
        headers: HeaderMap,
        axum::Json(body): axum::Json<serde_json::Value>,
    ) -> impl IntoResponse {
        if !authorized(&headers) {
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(serde_json::json!({"message": "no"})),
            );
        }
        seen.keys.lock().unwrap().push(body);
        (
            StatusCode::OK,
            axum::Json(serde_json::json!({"id": "k", "key": "tskey-auth-test"})),
        )
    }

    async fn fake() -> (Arc<Seen>, Api) {
        let seen = Arc::new(Seen::default());
        let router = Router::new()
            .route("/api/v2/oauth/token", post(token))
            .route("/api/v2/tailnet/example.com/devices", get(devices))
            .route("/api/v2/tailnet/example.com/keys", post(keys))
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let api = Api::new("example.com", "k1", "s=cret")
            .unwrap()
            .with_base(format!("http://{address}"));
        (seen, api)
    }

    #[tokio::test]
    async fn devices_are_looked_up_by_address_with_a_cache() {
        let (seen, api) = fake().await;
        let laptop = api
            .device_at("100.64.0.1".parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(laptop.user, "alice@github");
        assert_eq!(laptop.hostname, "laptop");
        let env = api
            .device_at("100.64.0.2".parse().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(env.tags, ["tag:mondenkind-env"]);
        assert_eq!(
            *seen.devices_calls.lock().unwrap(),
            1,
            "served from the cache"
        );
        // An unknown address makes the list be fetched again, once.
        assert!(
            api.device_at("100.64.0.9".parse().unwrap())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(*seen.devices_calls.lock().unwrap(), 2);
        assert_eq!(*seen.tokens.lock().unwrap(), 1, "one token for every call");
    }

    #[tokio::test]
    async fn auth_keys_are_minted_tagged_ephemeral_and_single_use() {
        let (seen, api) = fake().await;
        let key = api
            .create_auth_key(&["tag:mondenkind-env".to_owned()], true, "env dev")
            .await
            .unwrap();
        assert_eq!(key, "tskey-auth-test");
        let keys = seen.keys.lock().unwrap();
        let create = &keys[0]["capabilities"]["devices"]["create"];
        assert_eq!(create["reusable"], false);
        assert_eq!(create["ephemeral"], true);
        assert_eq!(create["preauthorized"], true);
        assert_eq!(create["tags"], serde_json::json!(["tag:mondenkind-env"]));
        assert_eq!(keys[0]["description"], "env dev");
        assert_eq!(
            format!("{api:?}"),
            "Api { tailnet: \"example.com\", client_id: \"k1\", .. }"
        );
    }
}
