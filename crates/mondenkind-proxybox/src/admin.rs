//! The operator API from the operator's side: what `apply` and `kubernetes` send to a running
//! ProxyBox over loopback.

use std::net::SocketAddr;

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
}

impl AdminError {
    /// Whether ProxyBox could not be reached at all, as opposed to having answered.
    pub fn is_transport(&self) -> bool {
        matches!(self, AdminError::Transport { .. })
    }
}

/// Replaces the running ProxyBox's definitions with `text`, a definitions file's contents.
pub async fn put_definitions(
    address: SocketAddr,
    text: String,
) -> Result<api::DefinitionsSummary, AdminError> {
    let transport = |source: Box<dyn std::error::Error + Send + Sync>| AdminError::Transport {
        address,
        source,
    };
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<bytes::Bytes>>();
    let request = http::Request::put(format!("http://{address}/v1/definitions"))
        .header(http::header::CONTENT_TYPE, "application/toml")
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
