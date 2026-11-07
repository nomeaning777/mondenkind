//! Logging a node out, which tailscale-rs leaves out.
//!
//! `tailscale logout` is a registration request carrying the node's current key and an
//! expiry in the far past; the coordination server expires the key at once and deletes the
//! device if it is ephemeral. The request goes over the same Noise connection registration
//! does, which tailscale-rs's parts open for us.

use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::StatusCode;
use tailscale::keys::{NodePublicKey, NodeState, PersistState};
use tracing::debug;
use ts_capabilityversion::CapabilityVersion;
use ts_control_serde::{HostInfo, RegisterRequest, RegisterResponse};
use ts_http_util::{BytesBody, ClientExt, Http2, ResponseExt};
use url::Url;

use crate::TailnetError;

/// The expiry tailscaled sends when logging out: `time.Unix(123, 0)`.
const LOGOUT_EXPIRY: i64 = 123;

/// How the coordination server regards a node's key, as a registration request without
/// credentials finds out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Standing {
    /// The key is current and the device is on the tailnet.
    Registered,
    /// The key has expired; the device is still listed.
    Expired,
    /// The server does not know the key: the device is gone.
    Unknown,
}

/// Expires the node's key at `control_url` and reports where that left the node.
pub(crate) async fn expire(
    control_url: &Url,
    hostname: &str,
    persisted: &PersistState,
) -> Result<Standing, TailnetError> {
    let state = NodeState::from(persisted);
    let node_key = state.node_keys.public;
    let conn = ts_control::connect(control_url, &state.machine_keys)
        .await
        .map_err(|e| TailnetError::Backend(format!("connecting to {control_url}: {e}")))?;
    let register_url = control_url
        .join("machine/register")
        .map_err(|e| TailnetError::Backend(e.to_string()))?;

    // The server answers the logout itself with an error once it has deleted an ephemeral
    // device (tailscaled ignores the answer too), so the outcome is read off a second,
    // plain registration.
    let (status, _) = post(&conn, &register_url, &logout_request(hostname, node_key)).await?;
    debug!(%hostname, %status, "sent the logout");
    let (status, body) = post(&conn, &register_url, &plain_request(hostname, node_key)).await?;
    if !status.is_success() {
        return Err(TailnetError::Backend(format!(
            "registration after logout answered {status}"
        )));
    }
    let answer: RegisterResponse =
        serde_json::from_slice(&body).map_err(|e| TailnetError::Backend(e.to_string()))?;
    Ok(if answer.node_key_expired {
        Standing::Expired
    } else if answer.machine_authorized {
        Standing::Registered
    } else {
        Standing::Unknown
    })
}

/// What `tailscale logout` sends.
fn logout_request(hostname: &str, node_key: NodePublicKey) -> RegisterRequest<'_> {
    RegisterRequest {
        expiry: Some(DateTime::<Utc>::from_timestamp(LOGOUT_EXPIRY, 0).expect("a valid instant")),
        ..plain_request(hostname, node_key)
    }
}

/// A registration with nothing to add: how a node announces itself at every start.
fn plain_request(hostname: &str, node_key: NodePublicKey) -> RegisterRequest<'_> {
    RegisterRequest {
        version: CapabilityVersion::CURRENT,
        node_key,
        hostinfo: HostInfo {
            hostname: Some(hostname),
            app: "tailscale-rs (mondenkind)",
            ipn_version: ts_control::PKG_VERSION,
            ..Default::default()
        },
        ..Default::default()
    }
}

async fn post(
    conn: &Http2<BytesBody>,
    url: &Url,
    request: &RegisterRequest<'_>,
) -> Result<(StatusCode, Bytes), TailnetError> {
    let body = serde_json::to_vec(request).map_err(|e| TailnetError::Backend(e.to_string()))?;
    let load_balancer = request
        .node_key
        .to_string()
        .parse()
        .map_err(|_| TailnetError::Backend("node key is not a header value".to_owned()))?;
    let response = conn
        .post(
            url,
            [(http::HeaderName::from_static("ts-lb"), load_balancer)],
            Bytes::from(body).into(),
        )
        .await
        .map_err(|e| TailnetError::Backend(format!("registration request: {e}")))?;
    let status = response.status();
    let body = response
        .collect_bytes()
        .await
        .map_err(|e| TailnetError::Backend(format!("registration response: {e}")))?;
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_logout_request_expires_the_current_key_in_the_far_past() {
        let state = NodeState::from(&PersistState::default());
        let request = logout_request("env-dev", state.node_keys.public);
        let json: serde_json::Value = serde_json::to_value(&request).unwrap();
        assert_eq!(json["Expiry"], "1970-01-01T00:02:03Z");
        assert_eq!(json["NodeKey"], state.node_keys.public.to_string());
        assert_eq!(json["Hostinfo"]["Hostname"], "env-dev");
        assert!(json.get("Auth").is_none(), "no credentials: {json}");
        assert!(
            json.get("Ephemeral").is_none(),
            "no re-registration: {json}"
        );
        let plain: serde_json::Value =
            serde_json::to_value(plain_request("env-dev", state.node_keys.public)).unwrap();
        assert!(plain.get("Expiry").is_none(), "{plain}");
    }
}
