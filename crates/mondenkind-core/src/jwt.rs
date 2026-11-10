//! Tokens about an environment, for programs that check them: what a `jwt` grant says.
//!
//! ProxyBox signs the tokens (it alone has the key); the policy only knows for whom a token
//! may be made, the audience, and what a set adds to what the token says, the claims. Who
//! the environment is (its name, owner and groups) goes into every token and is not a set's
//! to say.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::Injection;

/// Longest audience accepted.
pub const MAX_AUDIENCE_LEN: usize = 255;
/// Longest claim name accepted.
pub const MAX_CLAIM_NAME_LEN: usize = 64;

/// Claims every token carries, which a set cannot set: the registered ones, and the
/// environment's identity.
pub const RESERVED_CLAIMS: [&str; 11] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "environment",
    "owner",
    "groups",
    "sets",
];

/// Audiences that belong to GCP's workload identity federation: tokens for those carry a
/// role and come from `gcp` grants, never from `jwt` ones. A provider takes its resource
/// name with or without `https:` before it, so the host anywhere in an audience is refused.
const GCP_AUDIENCE_HOST: &str = "iam.googleapis.com";

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JwtError {
    #[error(
        "audience {0:?} must be 1 to {MAX_AUDIENCE_LEN} characters: letters, digits, `-`, `.`, `_`, `~`, `:`, `/` or `@`"
    )]
    Audience(String),
    #[error(
        "audience {0:?} is a GCP workload identity provider's; those tokens come from `gcp` roles"
    )]
    GcpAudience(String),
    #[error(
        "claim {0:?} must be 1 to {MAX_CLAIM_NAME_LEN} characters: letters, digits, `_`, `-`, `.`, `:` or `/`"
    )]
    ClaimName(String),
    #[error("claim {0:?} is one every token carries; a set cannot set it")]
    ReservedClaim(String),
    #[error("claim {0:?} has a value with control characters")]
    ClaimValue(String),
}

/// Whom a token is for: the `aud` the program checking it expects, a name of its own
/// choosing or its URL. An environment may write one in a request, which people then read
/// where it is asked about, so it is kept to characters that mean nothing there.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Display)]
pub struct JwtAudience(String);

impl JwtAudience {
    pub fn new(value: impl Into<String>) -> Result<Self, JwtError> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_AUDIENCE_LEN
            || !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~:/@".contains(c))
        {
            return Err(JwtError::Audience(value));
        }
        if value.to_ascii_lowercase().contains(GCP_AUDIENCE_HOST) {
            return Err(JwtError::GcpAudience(value));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for JwtAudience {
    type Err = JwtError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

/// What a set says in a claim: one text, or several that add up with other sets' (roles,
/// scopes).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClaimValue {
    Text(String),
    List(BTreeSet<String>),
}

impl fmt::Display for ClaimValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write!(f, "{text}"),
            Self::List(items) => {
                let items: Vec<&str> = items.iter().map(String::as_str).collect();
                write!(f, "[{}]", items.join(", "))
            }
        }
    }
}

/// The claims of one grant or of a whole token, by name.
pub type Claims = BTreeMap<String, ClaimValue>;

/// Tokens for one audience: what the set adds to them, and the requests ProxyBox puts them
/// into itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtAccess {
    pub audience: JwtAudience,
    claims: Claims,
    /// Where the proxy puts a fresh token into requests, as it does secrets.
    pub inject: Vec<Injection>,
}

impl JwtAccess {
    pub fn new(
        audience: JwtAudience,
        claims: Claims,
        inject: Vec<Injection>,
    ) -> Result<Self, JwtError> {
        for (name, value) in &claims {
            let well_formed = !name.is_empty()
                && name.len() <= MAX_CLAIM_NAME_LEN
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_-.:/".contains(c));
            if !well_formed {
                return Err(JwtError::ClaimName(name.clone()));
            }
            if RESERVED_CLAIMS.contains(&name.as_str()) {
                return Err(JwtError::ReservedClaim(name.clone()));
            }
            let clean = |text: &String| !text.chars().any(char::is_control);
            let fine = match value {
                ClaimValue::Text(text) => clean(text),
                ClaimValue::List(items) => items.iter().all(clean),
            };
            if !fine {
                return Err(JwtError::ClaimValue(name.clone()));
            }
        }
        Ok(Self {
            audience,
            claims,
            inject,
        })
    }

    /// Tokens for `audience` that say who the environment is and nothing more: what a
    /// request from an environment can ask for.
    pub fn plain(audience: JwtAudience) -> Self {
        Self {
            audience,
            claims: Claims::new(),
            inject: Vec::new(),
        }
    }

    /// What the set adds to the token.
    pub fn claims(&self) -> &Claims {
        &self.claims
    }
}

impl fmt::Display for JwtAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "jwt {}", self.audience)?;
        if !self.claims.is_empty() {
            let claims: Vec<String> = self
                .claims
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            write!(f, " {{{}}}", claims.join(", "))?;
        }
        if !self.inject.is_empty() {
            let targets: Vec<String> = self.inject.iter().map(|i| i.to_string()).collect();
            write!(f, " -> {}", targets.join(", "))?;
        }
        Ok(())
    }
}

/// Puts `more` into `claims`, as a token made under several grants has them: lists add up,
/// a text must be said the same by everyone. The name of the claim two grants disagree
/// about, otherwise.
pub fn merge_claims(claims: &mut Claims, more: &Claims) -> Result<(), String> {
    for (name, value) in more {
        match (claims.get_mut(name), value) {
            (None, _) => {
                claims.insert(name.clone(), value.clone());
            }
            (Some(ClaimValue::List(mine)), ClaimValue::List(theirs)) => {
                mine.extend(theirs.iter().cloned());
            }
            (Some(mine), theirs) if mine == theirs => {}
            (Some(_), _) => return Err(name.clone()),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn audience(value: &str) -> JwtAudience {
        JwtAudience::new(value).unwrap()
    }

    fn text(value: &str) -> ClaimValue {
        ClaimValue::Text(value.to_owned())
    }

    fn list(values: &[&str]) -> ClaimValue {
        ClaimValue::List(values.iter().map(|v| (*v).to_owned()).collect())
    }

    #[test]
    fn audiences_are_printable_names_and_never_gcps() {
        for good in ["notes-mcp", "https://notes.internal.example/", "a"] {
            assert_eq!(audience(good).as_str(), good);
        }
        for bad in [
            "",
            "two words",
            "tab\there",
            "naïve",
            "<!channel>",
            "a`b",
            "a|b",
            "a&b",
            "a*b",
        ] {
            assert!(
                matches!(JwtAudience::new(bad), Err(JwtError::Audience(_))),
                "{bad:?}"
            );
        }
        assert!(matches!(
            JwtAudience::new("x".repeat(MAX_AUDIENCE_LEN + 1)),
            Err(JwtError::Audience(_))
        ));
        assert!(matches!(
            JwtAudience::new(
                "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x"
            ),
            Err(JwtError::GcpAudience(_))
        ));
        // A provider takes its name with `https:` before it too.
        for gcp in [
            "https://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
            "HTTPS://IAM.GoogleAPIs.com/projects/1",
        ] {
            assert!(
                matches!(JwtAudience::new(gcp), Err(JwtError::GcpAudience(_))),
                "{gcp}"
            );
        }
    }

    #[test]
    fn a_set_cannot_say_who_the_environment_is() {
        let claims = |name: &str, value: ClaimValue| Claims::from([(name.to_owned(), value)]);
        let access = JwtAccess::new(
            audience("notes"),
            claims("role", text("reader")),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(access.to_string(), "jwt notes {role=reader}");
        assert_eq!(JwtAccess::plain(audience("notes")).to_string(), "jwt notes");
        for reserved in RESERVED_CLAIMS {
            assert_eq!(
                JwtAccess::new(audience("notes"), claims(reserved, text("x")), Vec::new()),
                Err(JwtError::ReservedClaim(reserved.to_owned()))
            );
        }
        for bad in ["", "two words", "naïve"] {
            assert_eq!(
                JwtAccess::new(audience("notes"), claims(bad, text("x")), Vec::new()),
                Err(JwtError::ClaimName(bad.to_owned()))
            );
        }
        assert_eq!(
            JwtAccess::new(audience("notes"), claims("role", text("a\nb")), Vec::new()),
            Err(JwtError::ClaimValue("role".to_owned()))
        );
    }

    #[test]
    fn lists_add_up_and_texts_must_agree() {
        let mut claims = Claims::from([
            ("team".to_owned(), text("notes")),
            ("roles".to_owned(), list(&["reader"])),
        ]);
        merge_claims(
            &mut claims,
            &Claims::from([
                ("team".to_owned(), text("notes")),
                ("roles".to_owned(), list(&["writer"])),
                ("tier".to_owned(), text("dev")),
            ]),
        )
        .unwrap();
        assert_eq!(claims["roles"], list(&["reader", "writer"]));
        assert_eq!(claims["tier"], text("dev"));
        assert_eq!(
            merge_claims(
                &mut claims,
                &Claims::from([("team".to_owned(), text("other"))])
            ),
            Err("team".to_owned())
        );
        // A text and a list under one name do not add up either.
        assert_eq!(
            merge_claims(
                &mut claims,
                &Claims::from([("roles".to_owned(), text("admin"))])
            ),
            Err("roles".to_owned())
        );
    }
}
