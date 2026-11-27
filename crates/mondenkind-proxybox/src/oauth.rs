//! What signing people in through OAuth takes, whichever service it is (Google, PagerDuty):
//! the `state` and the PKCE verifier a sign-in keeps, the claims of the ID token the token
//! endpoint gives, and the form posted there.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::Full;
use ring::rand::SecureRandom;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::secrets::Secret;

/// 32 random bytes, for a `state` or a PKCE verifier (43 characters, as RFC 7636 asks).
pub(crate) fn random_token() -> String {
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .expect("system randomness");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A PKCE verifier, which a sign-in keeps to trade its code with, and the challenge (S256)
/// the authorization URL carries.
pub(crate) struct Pkce {
    pub verifier: Secret,
    pub challenge: String,
}

impl Pkce {
    pub(crate) fn new() -> Self {
        let verifier = Secret::new(random_token());
        let challenge = URL_SAFE_NO_PAD.encode(ring::digest::digest(
            &ring::digest::SHA256,
            verifier.expose().as_bytes(),
        ));
        Self {
            verifier,
            challenge,
        }
    }
}

/// An ID token's `aud`: one audience, or several.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum Audience {
    One(String),
    Several(Vec<String>),
}

impl Audience {
    /// Every audience named.
    pub(crate) fn all(&self) -> &[String] {
        match self {
            Audience::One(aud) => std::slice::from_ref(aud),
            Audience::Several(auds) => auds,
        }
    }

    pub(crate) fn contains(&self, aud: &str) -> bool {
        self.all().iter().any(|named| named == aud)
    }
}

/// The claims of an ID token the token endpoint gave. Its signature is not checked: it came
/// from the service over TLS.
pub(crate) fn id_token_claims<T: DeserializeOwned>(id_token: &str) -> Result<T, String> {
    let payload = id_token
        .split('.')
        .nth(1)
        .ok_or_else(|| "the ID token is not a JWT".to_owned())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .map_err(|e| format!("the ID token is not a JWT: {e}"))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("the ID token's claims: {e}"))
}

/// A form POST asking for JSON back, as OAuth token endpoints take it.
pub(crate) fn form_post(url: &str, pairs: &[(&str, &str)]) -> http::Request<Full<Bytes>> {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    http::Request::post(url)
        .header(http::header::ACCEPT, "application/json")
        .header(http::header::USER_AGENT, "mondenkind")
        .header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(Full::new(Bytes::from(body)))
        .expect("static request parts")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pkce_challenge_is_the_verifiers_digest() {
        let pkce = Pkce::new();
        assert_eq!(pkce.verifier.expose().len(), 43);
        assert_eq!(
            pkce.challenge,
            URL_SAFE_NO_PAD.encode(ring::digest::digest(
                &ring::digest::SHA256,
                pkce.verifier.expose().as_bytes()
            ))
        );
        assert_ne!(Pkce::new().verifier, pkce.verifier);
        assert_ne!(random_token(), random_token());
    }

    #[test]
    fn an_id_tokens_claims_are_read_without_its_signature() {
        #[derive(Deserialize)]
        struct Claims {
            aud: Audience,
        }
        let token = |claims: &str| format!("e30.{}.c2ln", URL_SAFE_NO_PAD.encode(claims));
        let one: Claims = id_token_claims(&token(r#"{"aud":"a"}"#)).unwrap();
        assert!(one.aud.contains("a") && !one.aud.contains("b"));
        let several: Claims = id_token_claims(&token(r#"{"aud":["a","b"]}"#)).unwrap();
        assert_eq!(several.aud.all(), ["a", "b"]);
        assert!(id_token_claims::<Claims>("nope").is_err());
        assert!(
            id_token_claims::<Claims>(&token("{}"))
                .err()
                .unwrap()
                .contains("claims")
        );
    }
}
