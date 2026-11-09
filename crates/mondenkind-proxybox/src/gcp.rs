//! GCP through Workload Identity Federation. ProxyBox is an OIDC issuer the workload identity
//! pool trusts; an environment gets a token that names it (`sub`) and, when asked for one,
//! the role it holds (`role`), exchanges it at STS itself and impersonates whatever service
//! account the pool lets that role impersonate. ProxyBox holds no GCP credential and mints no
//! GCP token: which roles an environment may claim is the policy's, `Permission::Gcp`, and the
//! rest is Google's. See `docs/gcp.md`.

use jiff::{SignedDuration, Timestamp};
use mondenkind_core::{GcpRole, IsolatedEnvironment};
use serde_json::{Map, json};

use crate::oidc::{Issuer, OidcError, Token};

/// The issuer, as configured for one pool's provider.
pub struct Gcp {
    issuer: Issuer,
    audience: String,
    lifetime: SignedDuration,
}

/// A token, and when it stops being good.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    pub token: String,
    pub expires_at: Timestamp,
}

impl Gcp {
    pub fn new(issuer: Issuer, audience: String, lifetime: SignedDuration) -> Self {
        Self {
            issuer,
            audience,
            lifetime,
        }
    }

    /// The `aud` of the tokens: the provider's resource name, which the environments' ADC
    /// files name too.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// A token for `environment` in `role`. Whether the environment holds the role is the
    /// caller's to have checked. Every token carries a role, so that the pool's attribute
    /// mapping (`attribute.role=assertion.role`) always finds one.
    pub fn token(
        &self,
        environment: &IsolatedEnvironment,
        role: &GcpRole,
        now: Timestamp,
    ) -> Result<Issued, OidcError> {
        let mut claims = Map::new();
        claims.insert("environment".into(), json!(environment.id.to_string()));
        claims.insert("owner".into(), json!(environment.owner.to_string()));
        claims.insert("role".into(), json!(role.to_string()));
        let token = self.issuer.issue(
            &Token {
                subject: environment.id.to_string(),
                audience: self.audience.clone(),
                lifetime: self.lifetime,
                claims,
            },
            now,
        )?;
        Ok(Issued {
            token,
            expires_at: now + self.lifetime,
        })
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine;
    use mondenkind_core::{EnvironmentId, Principal, UserId};

    use super::*;

    #[test]
    fn tokens_name_the_environment_and_the_role() {
        let key = std::env::temp_dir()
            .join(format!("mondenkind-gcp-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8");
        let issuer = Issuer::open(&key, "https://proxybox.example").unwrap();
        let gcp = Gcp::new(
            issuer,
            "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x"
                .into(),
            SignedDuration::from_mins(10),
        );
        let dev = IsolatedEnvironment::new(
            EnvironmentId::new("dev").unwrap(),
            Principal::User(UserId::new("alice").unwrap()),
        );
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let issued = gcp
            .token(&dev, &GcpRole::new("deploy").unwrap(), now)
            .unwrap();
        assert_eq!(issued.expires_at, now + SignedDuration::from_mins(10));
        let payload = issued.token.split('.').nth(1).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["sub"], "dev");
        assert_eq!(claims["environment"], "dev");
        assert_eq!(claims["owner"], "user:alice");
        assert_eq!(claims["role"], "deploy");
        assert_eq!(claims["aud"], gcp.audience());
    }
}
