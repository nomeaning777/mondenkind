//! Tokens for programs inside that check them: ProxyBox signs, with the issuer's key, a
//! token that says who an environment is (its name, its owner and groups) and whatever the
//! permission sets it holds add, for the audience a `jwt` grant names. A program with
//! authentication of its own, an MCP server say, verifies it with the issuer's public keys
//! and decides by what it says. Which audiences an environment may have tokens for, and
//! what they say, is the policy's, `Permission::Jwt`. See `docs/jwt.md`.

use std::sync::Arc;

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use jiff::{SignedDuration, Timestamp};
use mondenkind_core::{ClaimValue, JwtIdentity};
use serde_json::{Map, Value, json};

use crate::gcp::Issued;
use crate::oidc::{Issuer, OidcError, Token};

/// Where the issuer's public keys are read, on ProxyBox's APIs and under the issuer's URL.
pub const JWKS_PATH: &str = "/.well-known/jwks.json";
/// Where the issuer's OpenID Connect discovery document is.
pub const DISCOVERY_PATH: &str = "/.well-known/openid-configuration";

/// The issuer, as it signs for programs inside.
pub struct Jwt {
    issuer: Arc<Issuer>,
    lifetime: SignedDuration,
    /// The audience of the tokens for GCP, which no `jwt` grant may be for: those carry a
    /// role a workload identity pool acts on.
    gcp_audience: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum JwtError {
    #[error("the audience is the one GCP's tokens are made for; those come from `gcp` roles")]
    GcpAudience,
    #[error("the grant behind the token has ended")]
    Ended,
    #[error(transparent)]
    Oidc(#[from] OidcError),
}

impl Jwt {
    pub fn new(
        issuer: Arc<Issuer>,
        lifetime: SignedDuration,
        gcp_audience: Option<String>,
    ) -> Self {
        Self {
            issuer,
            lifetime,
            gcp_audience,
        }
    }

    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// A token that says `identity`, as the policy put it together. It is good for the
    /// configured lifetime, and no longer than the approvals behind it.
    pub fn token(&self, identity: &JwtIdentity, now: Timestamp) -> Result<Issued, JwtError> {
        // A provider takes its resource name with or without `https:` before it.
        let bare = |audience: &str| {
            let lower = audience.to_ascii_lowercase();
            lower
                .strip_prefix("https:")
                .map(str::to_owned)
                .unwrap_or(lower)
        };
        if self
            .gcp_audience
            .as_deref()
            .is_some_and(|gcp| bare(gcp) == bare(identity.audience.as_str()))
        {
            return Err(JwtError::GcpAudience);
        }
        let lifetime = match identity.expires_at {
            Some(end) => self.lifetime.min(end.duration_since(now)),
            None => self.lifetime,
        };
        if lifetime < SignedDuration::from_secs(1) {
            return Err(JwtError::Ended);
        }
        // Whole seconds, as `exp` counts them, and never past the end.
        let lifetime = SignedDuration::from_secs(lifetime.as_secs());
        let mut claims = Map::new();
        // What the sets add first: who the environment is cannot be said by them (the
        // policy refuses those names), and is written over them all the same.
        for (name, value) in &identity.claims {
            let value = match value {
                ClaimValue::Text(text) => json!(text),
                ClaimValue::List(items) => json!(items),
            };
            claims.insert(name.clone(), value);
        }
        claims.insert(
            "environment".into(),
            json!(identity.environment.to_string()),
        );
        claims.insert("owner".into(), json!(identity.owner.to_string()));
        let groups: Vec<String> = identity.groups.iter().map(ToString::to_string).collect();
        claims.insert("groups".into(), json!(groups));
        let sets: Vec<String> = identity.sets.iter().map(ToString::to_string).collect();
        claims.insert("sets".into(), json!(sets));
        let token = self.issuer.issue(
            &Token {
                subject: identity.environment.to_string(),
                audience: identity.audience.to_string(),
                lifetime,
                claims,
            },
            now,
        )?;
        Ok(Issued {
            token,
            expires_at: now + lifetime,
        })
    }
}

/// The OpenID Connect discovery document of `issuer`: where its keys are and how it signs,
/// for verifiers that find the keys from the issuer's name.
pub fn discovery(issuer: &Issuer) -> Value {
    let name = issuer.issuer();
    json!({
        "issuer": name,
        "jwks_uri": format!("{}/.well-known/jwks.json", name.trim_end_matches('/')),
        "id_token_signing_alg_values_supported": ["ES256"],
        "response_types_supported": ["id_token"],
        "subject_types_supported": ["public"],
        "claims_supported": [
            "iss", "sub", "aud", "iat", "exp", "jti", "environment", "owner", "groups", "sets",
        ],
    })
}

/// The keys as an API answers with them; not found when ProxyBox issues no tokens. They
/// change only when the key file does, so verifiers may keep them a while.
pub fn jwks_response(jwt: Option<&Jwt>) -> Response {
    public(jwt.map(|jwt| jwt.issuer().jwks()))
}

/// The discovery document as an API answers with it.
pub fn discovery_response(jwt: Option<&Jwt>) -> Response {
    public(jwt.map(|jwt| discovery(jwt.issuer())))
}

fn public(document: Option<Value>) -> Response {
    match document {
        Some(document) => (
            [(header::CACHE_CONTROL, "public, max-age=300")],
            Json(document),
        )
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            "this ProxyBox issues no tokens; [issuer] is not configured\n",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use mondenkind_core::{
        Claims, EnvironmentId, GroupId, JwtAudience, PermissionSetId, Principal, UserId,
    };

    use super::*;

    const GCP_AUDIENCE: &str = "an-audience-gcp-was-given";

    fn jwt() -> Jwt {
        let key = std::env::temp_dir()
            .join(format!("mondenkind-jwt-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8");
        Jwt::new(
            Arc::new(Issuer::open(&key, "https://proxybox.example").unwrap()),
            SignedDuration::from_mins(10),
            Some(GCP_AUDIENCE.to_owned()),
        )
    }

    fn identity(audience: &str) -> JwtIdentity {
        JwtIdentity {
            environment: EnvironmentId::new("dev").unwrap(),
            owner: Principal::User(UserId::new("alice").unwrap()),
            groups: BTreeSet::from([GroupId::new("docs").unwrap()]),
            audience: JwtAudience::new(audience).unwrap(),
            claims: Claims::from([
                ("team".to_owned(), ClaimValue::Text("notes".to_owned())),
                (
                    "roles".to_owned(),
                    ClaimValue::List(["reader".to_owned(), "writer".to_owned()].into()),
                ),
            ]),
            sets: BTreeSet::from([PermissionSetId::new("notes-read").unwrap()]),
            expires_at: None,
        }
    }

    #[test]
    fn a_token_says_who_the_environment_is_and_what_the_sets_add() {
        let jwt = jwt();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let issued = jwt.token(&identity("notes-mcp"), now).unwrap();
        assert_eq!(issued.expires_at, now + SignedDuration::from_mins(10));
        let claims = jwt.issuer().verify(&issued.token, now).unwrap();
        assert_eq!(claims["iss"], "https://proxybox.example");
        assert_eq!(claims["sub"], "dev");
        assert_eq!(claims["aud"], "notes-mcp");
        assert_eq!(claims["environment"], "dev");
        assert_eq!(claims["owner"], "user:alice");
        assert_eq!(claims["groups"], json!(["docs"]));
        assert_eq!(claims["sets"], json!(["notes-read"]));
        assert_eq!(claims["team"], "notes");
        assert_eq!(claims["roles"], json!(["reader", "writer"]));
        assert_eq!(claims["iat"], 1_700_000_000);
        assert_eq!(claims["exp"], 1_700_000_600);
        assert!(claims["jti"].is_string());
    }

    #[test]
    fn a_token_ends_with_the_approval_behind_it() {
        let jwt = jwt();
        let now = "2026-11-05T12:00:00.7Z".parse::<Timestamp>().unwrap();
        let mut identity = identity("notes-mcp");
        identity.expires_at = Some("2026-11-05T12:03:00Z".parse().unwrap());
        let issued = jwt.token(&identity, now).unwrap();
        assert!(issued.expires_at <= identity.expires_at.unwrap());
        let claims = jwt.issuer().verify(&issued.token, now).unwrap();
        let end = identity.expires_at.unwrap().as_second();
        assert!(claims["exp"].as_i64().unwrap() <= end);
        assert!(claims["exp"].as_i64().unwrap() >= end - 1);
        // An approval about to end makes no token at all.
        identity.expires_at = Some("2026-11-05T12:00:01Z".parse().unwrap());
        assert!(matches!(jwt.token(&identity, now), Err(JwtError::Ended)));
        // One far away leaves the lifetime as configured.
        identity.expires_at = Some("2026-11-06T12:00:00Z".parse().unwrap());
        let issued = jwt.token(&identity, now).unwrap();
        assert_eq!(issued.expires_at, now + SignedDuration::from_mins(10));
    }

    #[test]
    fn no_token_is_made_for_the_audience_of_gcp() {
        let jwt = jwt();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        for audience in [
            GCP_AUDIENCE,
            "AN-AUDIENCE-GCP-WAS-GIVEN",
            "https:an-audience-gcp-was-given",
        ] {
            assert!(
                matches!(
                    jwt.token(&identity(audience), now),
                    Err(JwtError::GcpAudience)
                ),
                "{audience}"
            );
        }
        assert!(jwt.token(&identity("another"), now).is_ok());
    }

    #[test]
    fn the_discovery_document_names_the_keys() {
        let jwt = jwt();
        let document = discovery(jwt.issuer());
        assert_eq!(document["issuer"], "https://proxybox.example");
        assert_eq!(
            document["jwks_uri"],
            "https://proxybox.example/.well-known/jwks.json"
        );
        assert_eq!(
            document["id_token_signing_alg_values_supported"],
            json!(["ES256"])
        );
    }
}
