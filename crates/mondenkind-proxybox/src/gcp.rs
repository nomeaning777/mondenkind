//! GCP through Workload Identity Federation. ProxyBox is an OIDC issuer the workload identity
//! pool trusts; an environment gets a token that names it (`sub`) and, when asked for one,
//! the role it holds (`role`), exchanges it at STS itself and impersonates whatever service
//! account the pool lets that role impersonate. ProxyBox holds no GCP credential and mints no
//! GCP token: which roles an environment may claim is the policy's, `Permission::Gcp`, and the
//! rest is Google's. See `docs/gcp.md`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use jiff::{SignedDuration, Timestamp};
use mondenkind_core::{EnvironmentId, GcpRole, IsolatedEnvironment};
use mondenkind_http::Inspection;
use serde_json::{Map, json};

use crate::oidc::{Issuer, OidcError, Token};

/// The issuer, as configured for one pool's provider.
pub struct Gcp {
    issuer: Arc<Issuer>,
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
    pub fn new(issuer: Arc<Issuer>, audience: String, lifetime: SignedDuration) -> Self {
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

/// What an exchange's answer taught: a credential, nothing (it failed), or a successful
/// answer whose credential could not be read, which the environment then holds and ProxyBox
/// refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Learned {
    Credential,
    Nothing,
    Unreadable,
}

/// Pinning Google's credentials on the hosts a `gcp_hosts` grant names: only credentials that
/// came out of this environment's own tokens are let through, so that Google's hosts cannot
/// carry data out under a credential brought in from elsewhere. ProxyBox learns the
/// credentials as they are made, from the answers of the exchanges it watches: STS, where its
/// own tokens become Google's; IAM Credentials, where those become a service account's; and
/// the registries' token endpoints, where those become registry tokens. Everything else
/// to a pinned host must carry one of those, except that reading without any is allowed.
pub struct Pinning {
    /// The issuer whose tokens may be exchanged; none means no exchange is let through.
    gcp: Option<Arc<Gcp>>,
    known: Mutex<HashMap<EnvironmentId, Vec<Known>>>,
}

/// A credential ProxyBox saw being made, by digest, until it expires.
struct Known {
    digest: [u8; 32],
    expires_at: Timestamp,
}

/// How many credentials an environment is remembered to hold at most.
const KNOWN_CAP: usize = 256;
/// The bodies of the exchanges watched are small; this is plenty.
pub const EXCHANGE_BODY_LIMIT: usize = 64 * 1024;
/// How long a credential is trusted when its answer does not say.
const DEFAULT_CREDENTIAL_LIFETIME: SignedDuration = SignedDuration::from_hours(1);
/// How long an expired credential is remembered, to be told apart from one never seen.
const KEEP_EXPIRED: SignedDuration = SignedDuration::from_hours(1);

/// Why a request to a pinned host is not let through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRefusal {
    /// For the log and the client, in a few words.
    pub reason: &'static str,
    /// What to do instead.
    pub advice: &'static str,
}

const ADVICE_USE_OWN: &str = "Google's hosts take only credentials from this environment's GCP roles here; set them up with `mondenkind gcp adc`";
const ADVICE_EXPIRED: &str =
    "get a fresh one from this environment's GCP role; `mondenkind gcp adc` sets that up";

/// What the pinning knows of a token for an environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Knowledge {
    /// Seen made for the environment, and good still.
    Known,
    /// Seen made for the environment, and expired since.
    Expired,
    Unknown,
}

/// The `Basic` user names under which the password is an access token: what docker and pip
/// are told to send, and what `docker-credential-gcloud` answers (the helper that
/// `gcloud auth configure-docker` sets up).
const TOKEN_USERS: [&str; 2] = ["oauth2accesstoken", "_dcgcloud_token"];

/// The credential a request carries, as far as pinning cares.
enum Credential {
    None,
    Bearer(String),
    Basic {
        user: String,
        password: String,
    },
    /// More than one `Authorization`: only one could be looked at, and all would go on.
    Several,
    Other,
}

/// The credential in `headers`: their one `Authorization`, which must be text to be read; a
/// value that is not is no credential ProxyBox knows, not the absence of one.
fn credential(headers: &http::HeaderMap) -> Credential {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Credential::None;
    };
    if values.next().is_some() {
        return Credential::Several;
    }
    let Ok(value) = value.to_str() else {
        return Credential::Other;
    };
    let value = value.trim();
    if let Some(token) = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
    {
        return Credential::Bearer(token.trim().to_owned());
    }
    if let Some(encoded) = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
    {
        use base64::Engine;
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
            return Credential::Other;
        };
        let decoded = String::from_utf8_lossy(&decoded).into_owned();
        return match decoded.split_once(':') {
            Some((user, password)) => Credential::Basic {
                user: user.to_owned(),
                password: password.to_owned(),
            },
            None => Credential::Other,
        };
    }
    Credential::Other
}

/// Whether `host` is held to the pinning whatever is put into requests to it: where
/// Google's credentials are made from others. Nothing ProxyBox injects takes a request
/// there out of it.
pub fn always_pinned(host: &str) -> bool {
    matches!(
        host,
        "sts.googleapis.com" | "oauth2.googleapis.com" | "iamcredentials.googleapis.com"
    )
}

/// Whether `host` is one of Google's artifact registries.
fn is_registry(host: &str) -> bool {
    host == "gcr.io" || host.ends_with(".gcr.io") || host.ends_with(".pkg.dev")
}

impl Pinning {
    pub fn new(gcp: Option<Arc<Gcp>>) -> Self {
        Self {
            gcp,
            known: Mutex::new(HashMap::new()),
        }
    }

    /// Decides a request to a pinned host: let through, with the bodies to watch, or not.
    pub fn check(
        &self,
        environment: &EnvironmentId,
        host: &str,
        request: &http::request::Parts,
        now: Timestamp,
    ) -> Result<Inspection, PinRefusal> {
        let path = request.uri.path();
        let method = &request.method;
        let watch_exchange = Inspection {
            request_body: Some(EXCHANGE_BODY_LIMIT),
            response_body: Some(EXCHANGE_BODY_LIMIT),
        };
        let watch_answer = Inspection {
            request_body: None,
            response_body: Some(EXCHANGE_BODY_LIMIT),
        };
        // Other Google logins: a refresh token, a key's assertion, an authorization code.
        if host == "oauth2.googleapis.com"
            && path.starts_with("/token")
            && method != http::Method::GET
        {
            return Err(PinRefusal {
                reason: "a Google login from elsewhere",
                advice: ADVICE_USE_OWN,
            });
        }
        // The exchange of ProxyBox's own tokens; the body says which, and is checked then. It
        // needs no credential besides; one that comes along is held to what any other is.
        if host == "sts.googleapis.com" && path == "/v1/token" && method == http::Method::POST {
            return match &self.gcp {
                Some(_) => {
                    self.carried(environment, request, now)?;
                    Ok(watch_exchange)
                }
                None => Err(PinRefusal {
                    reason: "no GCP tokens are issued here",
                    advice: "ProxyBox has no [gcp] section; there is nothing to exchange",
                }),
            };
        }
        let carried = self.carried(environment, request, now)?;
        // Cloud SQL's connectors: the instance's addresses are learnt from the settings, and
        // the token a certificate logs in to the database with is held to what the
        // `Authorization` is ([`Pinning::check_login_token`]). Without a credential, Google
        // answers neither; nothing is learnt from what it says then, and no certificate is
        // asked for without one, whatever the method says.
        if carried && crate::cloudsql::settings_call(host, method, path).is_some() {
            return Ok(watch_answer);
        }
        if crate::cloudsql::asks_for_a_certificate(path) {
            return if carried {
                Ok(Inspection {
                    request_body: Some(EXCHANGE_BODY_LIMIT),
                    response_body: None,
                })
            } else {
                Err(PinRefusal {
                    reason: "a Cloud SQL certificate asked for without a known credential",
                    advice: ADVICE_USE_OWN,
                })
            };
        }
        // Credentials made from known ones: a service account's, a registry's.
        let makes_credentials = (host == "iamcredentials.googleapis.com"
            && (path.ends_with(":generateAccessToken") || path.ends_with(":generateIdToken")))
            || (is_registry(host) && (path == "/v2/token" || path == "/token"));
        if makes_credentials {
            return if carried {
                Ok(watch_answer)
            } else {
                Err(PinRefusal {
                    reason: "credentials asked for without a known one",
                    advice: ADVICE_USE_OWN,
                })
            };
        }
        if carried
            || matches!(
                *method,
                http::Method::GET | http::Method::HEAD | http::Method::OPTIONS
            )
        {
            Ok(Inspection::none())
        } else {
            Err(PinRefusal {
                reason: "written to without a credential",
                advice: "writes to Google's hosts need a credential ProxyBox knows; `mondenkind gcp adc` sets one up",
            })
        }
    }

    /// Whether the request carries a credential known for the environment: `Bearer` one, or
    /// `Basic` under one of [`TOKEN_USERS`] with one. A credential from elsewhere is a
    /// refusal, not a mere absence.
    fn carried(
        &self,
        environment: &EnvironmentId,
        request: &http::request::Parts,
        now: Timestamp,
    ) -> Result<bool, PinRefusal> {
        match credential(&request.headers) {
            Credential::None => Ok(false),
            Credential::Bearer(token) => match self.knowledge(environment, &token, now) {
                Knowledge::Known => Ok(true),
                Knowledge::Expired => Err(expired()),
                Knowledge::Unknown => Err(PinRefusal {
                    reason: "ProxyBox does not recognize this credential for this environment",
                    advice: ADVICE_USE_OWN,
                }),
            },
            Credential::Basic { user, password } if TOKEN_USERS.contains(&user.as_str()) => {
                match self.knowledge(environment, &password, now) {
                    Knowledge::Known => Ok(true),
                    Knowledge::Expired => Err(expired()),
                    Knowledge::Unknown => Err(PinRefusal {
                        reason: "a key or password from elsewhere",
                        advice: ADVICE_USE_OWN,
                    }),
                }
            }
            Credential::Basic { .. } => Err(PinRefusal {
                reason: "a key or password from elsewhere",
                advice: ADVICE_USE_OWN,
            }),
            Credential::Several => Err(PinRefusal {
                reason: "more than one credential",
                advice: "send one Authorization header, with one credential this environment's GCP roles made",
            }),
            Credential::Other => Err(PinRefusal {
                reason: "a credential of an unknown kind",
                advice: ADVICE_USE_OWN,
            }),
        }
    }

    /// The body of an exchange at STS: the token exchanged must be one of ProxyBox's own,
    /// issued to this environment.
    pub fn check_exchange(
        &self,
        environment: &EnvironmentId,
        body: &[u8],
        now: Timestamp,
    ) -> Result<(), PinRefusal> {
        let Some(gcp) = &self.gcp else {
            return Err(PinRefusal {
                reason: "no GCP tokens are issued here",
                advice: "ProxyBox has no [gcp] section; there is nothing to exchange",
            });
        };
        let form: HashMap<String, String> = form_urlencoded::parse(body).into_owned().collect();
        let Some(subject) = form.get("subject_token") else {
            return Err(PinRefusal {
                reason: "an exchange without a subject token",
                advice: ADVICE_USE_OWN,
            });
        };
        let claims = gcp.issuer().verify(subject, now).map_err(|_| PinRefusal {
            reason: "an exchange of a token ProxyBox did not issue",
            advice: ADVICE_USE_OWN,
        })?;
        // The issuer signs for programs inside too; only a token made for the pool is one
        // to exchange there.
        if claims.get("aud").and_then(serde_json::Value::as_str) != Some(gcp.audience()) {
            return Err(PinRefusal {
                reason: "an exchange of a token made for something else",
                advice: ADVICE_USE_OWN,
            });
        }
        if claims.get("sub").and_then(serde_json::Value::as_str) != Some(environment.as_str()) {
            return Err(PinRefusal {
                reason: "an exchange of another environment's token",
                advice: ADVICE_USE_OWN,
            });
        }
        Ok(())
    }

    /// The body of a request for a Cloud SQL client certificate: every token it would log in
    /// to the database with must be a credential ProxyBox saw made from this environment's
    /// own tokens, as the `Authorization` must. A certificate for another account's login
    /// would let the environment into the instance as that account.
    pub fn check_login_token(
        &self,
        environment: &EnvironmentId,
        body: &[u8],
        now: Timestamp,
    ) -> Result<(), PinRefusal> {
        let tokens = crate::cloudsql::login_tokens(body).map_err(|reason| PinRefusal {
            reason,
            advice: ADVICE_USE_OWN,
        })?;
        for token in tokens {
            match self.knowledge(environment, &token, now) {
                Knowledge::Known => {}
                Knowledge::Expired => return Err(expired()),
                Knowledge::Unknown => {
                    return Err(PinRefusal {
                        reason: "a database login token ProxyBox did not see made for this environment",
                        advice: ADVICE_USE_OWN,
                    });
                }
            }
        }
        Ok(())
    }

    /// Learns the credential in the answer of an exchange, if there is one: STS's
    /// `access_token` with `expires_in`, IAM Credentials' `accessToken` with `expireTime` or
    /// `token`, a registry's `token` or `access_token`. Whether a successful answer held
    /// none that could be read: a credential the environment has and ProxyBox will refuse.
    pub fn learn(
        &self,
        environment: &EnvironmentId,
        status: http::StatusCode,
        body: &[u8],
        now: Timestamp,
    ) -> Learned {
        if !status.is_success() {
            return Learned::Nothing;
        }
        let Ok(answer) = serde_json::from_slice::<serde_json::Value>(body) else {
            return Learned::Unreadable;
        };
        let token = ["access_token", "accessToken", "token"]
            .iter()
            .find_map(|key| answer.get(*key).and_then(serde_json::Value::as_str));
        let Some(token) = token else {
            return Learned::Unreadable;
        };
        let expires_at = answer
            .get("expires_in")
            .and_then(serde_json::Value::as_i64)
            .map(|seconds| now + SignedDuration::from_secs(seconds))
            .or_else(|| {
                answer
                    .get("expireTime")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|text| text.parse::<Timestamp>().ok())
            })
            .unwrap_or(now + DEFAULT_CREDENTIAL_LIFETIME);
        self.remember(environment, token, expires_at, now);
        Learned::Credential
    }

    pub fn remember(
        &self,
        environment: &EnvironmentId,
        token: &str,
        expires_at: Timestamp,
        now: Timestamp,
    ) {
        let mut known = self
            .known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = known.entry(environment.clone()).or_default();
        list.retain(|entry| now.duration_since(entry.expires_at) < KEEP_EXPIRED);
        // Full: an expired one makes room first, the one that expired earliest; a good one
        // only when none is, the oldest.
        if list.len() >= KNOWN_CAP {
            let expired = list
                .iter()
                .enumerate()
                .filter(|(_, entry)| entry.expires_at <= now)
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(index, _)| index);
            list.remove(expired.unwrap_or(0));
        }
        list.push(Known {
            digest: digest(token),
            expires_at,
        });
    }

    pub fn knows(&self, environment: &EnvironmentId, token: &str, now: Timestamp) -> bool {
        self.knowledge(environment, token, now) == Knowledge::Known
    }

    /// What is known of `token` for `environment` at `now`: expired only for an hour after
    /// it expired, unknown since, whatever else was learnt meanwhile.
    pub fn knowledge(&self, environment: &EnvironmentId, token: &str, now: Timestamp) -> Knowledge {
        let wanted = digest(token);
        let known = self
            .known
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let latest = known
            .get(environment)
            .into_iter()
            .flatten()
            .filter(|entry| entry.digest == wanted)
            .map(|entry| entry.expires_at)
            .max();
        match latest {
            Some(expires_at) if expires_at > now => Knowledge::Known,
            Some(expires_at) if now.duration_since(expires_at) < KEEP_EXPIRED => Knowledge::Expired,
            _ => Knowledge::Unknown,
        }
    }
}

/// Why a credential seen made, and expired since, is not let through.
fn expired() -> PinRefusal {
    PinRefusal {
        reason: "this environment's GCP credential has expired",
        advice: ADVICE_EXPIRED,
    }
}

fn digest(token: &str) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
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
            Arc::new(issuer),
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

    mod pinning {
        use super::*;

        fn env(name: &str) -> EnvironmentId {
            EnvironmentId::new(name).unwrap()
        }

        fn gcp() -> Arc<Gcp> {
            let key = std::env::temp_dir()
                .join(format!("mondenkind-pin-{}", uuid::Uuid::new_v4()))
                .join("issuer.p8");
            Arc::new(Gcp::new(
                Arc::new(Issuer::open(&key, "https://proxybox.example").unwrap()),
                "aud".into(),
                SignedDuration::from_mins(10),
            ))
        }

        fn parts(method: &str, uri: &str, authorization: Option<&str>) -> http::request::Parts {
            let mut builder = http::Request::builder().method(method).uri(uri);
            if let Some(value) = authorization {
                builder = builder.header("authorization", value);
            }
            builder.body(()).unwrap().into_parts().0
        }

        fn basic(user: &str, password: &str) -> String {
            use base64::Engine;
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
            )
        }

        /// A service account whose name holds a certificate method's (`createephemeral-db`)
        /// is impersonated as any other: the answer that makes its token is watched, and the
        /// token learnt serves the Admin API next. Its name is not taken for the method.
        #[test]
        fn a_service_account_named_like_a_certificate_method_is_impersonated_as_any() {
            let now = Timestamp::from_second(1_700_000_000).unwrap();
            let pinning = Pinning::new(Some(gcp()));
            let dev = env("dev");
            pinning.remember(&dev, "federated", now + SignedDuration::from_hours(1), now);
            // Where `mondenkind gcp adc --impersonate` has the ADC file make the token.
            let url: http::Uri = mondenkind_api::AdcFile::new(
                "aud",
                "url",
                Some("createephemeral-db@proj.iam.gserviceaccount.com"),
            )
            .service_account_impersonation_url
            .unwrap()
            .parse()
            .unwrap();
            let mint = parts("POST", url.path(), Some("Bearer federated"));
            assert_eq!(
                pinning.check(&dev, url.host().unwrap(), &mint, now),
                Ok(Inspection {
                    request_body: None,
                    response_body: Some(EXCHANGE_BODY_LIMIT),
                })
            );
            assert_eq!(
                pinning.learn(
                    &dev,
                    http::StatusCode::OK,
                    br#"{"accessToken": "ya29.db", "expireTime": "2023-11-14T23:13:20Z"}"#,
                    now,
                ),
                Learned::Credential
            );
            let settings = parts(
                "GET",
                "/sql/v1beta4/projects/proj/instances/main/connectSettings",
                Some("Bearer ya29.db"),
            );
            assert_eq!(
                pinning.check(&dev, crate::cloudsql::ADMIN_HOST, &settings, now),
                Ok(Inspection {
                    request_body: None,
                    response_body: Some(EXCHANGE_BODY_LIMIT),
                })
            );
        }

        #[test]
        fn only_credentials_seen_made_are_let_through_and_reads_without_any() {
            let now = Timestamp::from_second(1_700_000_000).unwrap();
            let pinning = Pinning::new(Some(gcp()));
            let dev = env("dev");
            let storage = |method: &str, auth: Option<&str>| {
                pinning.check(
                    &dev,
                    "storage.googleapis.com",
                    &parts(method, "/storage/v1/b/x/o", auth),
                    now,
                )
            };
            assert_eq!(storage("GET", None), Ok(Inspection::none()));
            assert_eq!(
                storage("POST", None).unwrap_err().reason,
                "written to without a credential"
            );
            assert_eq!(
                storage("GET", Some("Bearer ya29.elsewhere"))
                    .unwrap_err()
                    .reason,
                "ProxyBox does not recognize this credential for this environment"
            );
            assert_eq!(
                storage("GET", Some(&basic("_json_key", "{...}")))
                    .unwrap_err()
                    .reason,
                "a key or password from elsewhere"
            );
            // A value that is no text is a credential all the same, of a kind not known.
            let mut unreadable = parts("GET", "/storage/v1/b/x/o", None);
            unreadable.headers.insert(
                "authorization",
                http::HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
            );
            assert_eq!(
                pinning
                    .check(&dev, "storage.googleapis.com", &unreadable, now)
                    .unwrap_err()
                    .reason,
                "a credential of an unknown kind"
            );

            // A credential learnt from STS's answer is good, as Bearer or as docker's Basic.
            pinning.learn(
                &dev,
                http::StatusCode::OK,
                br#"{"access_token":"ya29.ours","expires_in":3600}"#,
                now,
            );
            assert_eq!(
                storage("POST", Some("Bearer ya29.ours")),
                Ok(Inspection::none())
            );
            // One known credential, not two: the second would go on unlooked at.
            for second in ["Bearer ya29.elsewhere", "Bearer ya29.ours"] {
                let mut both = parts("POST", "/storage/v1/b/x/o", Some("Bearer ya29.ours"));
                both.headers
                    .append("authorization", second.parse().unwrap());
                assert_eq!(
                    pinning
                        .check(&dev, "storage.googleapis.com", &both, now)
                        .unwrap_err()
                        .reason,
                    "more than one credential",
                    "{second}"
                );
            }
            for user in ["oauth2accesstoken", "_dcgcloud_token"] {
                assert_eq!(
                    storage("PUT", Some(&basic(user, "ya29.ours"))),
                    Ok(Inspection::none()),
                    "{user}"
                );
            }
            // The name says the password is a token; under another name it is a password.
            assert_eq!(
                storage("PUT", Some(&basic("_json_key", "ya29.ours")))
                    .unwrap_err()
                    .reason,
                "a key or password from elsewhere"
            );
            // Another environment does not know it; nobody does once it has expired.
            assert_eq!(
                pinning
                    .check(
                        &env("other"),
                        "storage.googleapis.com",
                        &parts("GET", "/", Some("Bearer ya29.ours")),
                        now
                    )
                    .unwrap_err()
                    .reason,
                "ProxyBox does not recognize this credential for this environment"
            );
            assert!(!pinning.knows(&dev, "ya29.ours", now + SignedDuration::from_hours(2)));
            // Once expired, it is said to be so, not to be unknown, for an hour. It expires
            // an hour after it was learnt.
            let later = now + SignedDuration::from_mins(90);
            assert_eq!(
                pinning.knowledge(&dev, "ya29.ours", later),
                Knowledge::Expired
            );
            assert_eq!(
                pinning
                    .check(
                        &dev,
                        "storage.googleapis.com",
                        &parts("GET", "/", Some("Bearer ya29.ours")),
                        later
                    )
                    .unwrap_err()
                    .reason,
                "this environment's GCP credential has expired"
            );
            assert_eq!(
                pinning
                    .check(
                        &dev,
                        "storage.googleapis.com",
                        &parts("GET", "/", Some(&basic("oauth2accesstoken", "ya29.ours"))),
                        later
                    )
                    .unwrap_err()
                    .reason,
                "this environment's GCP credential has expired"
            );
            assert_eq!(
                pinning.knowledge(&dev, "ya29.never", later),
                Knowledge::Unknown
            );
        }

        #[test]
        fn expired_credentials_are_said_to_be_so_for_an_hour_whatever_else_is_learnt() {
            let now = Timestamp::from_second(1_700_000_000).unwrap();
            let pinning = Pinning::new(Some(gcp()));
            let dev = env("dev");
            let expires_at = now + SignedDuration::from_mins(1);
            pinning.remember(&dev, "ya29.brief", expires_at, now);
            // Nothing else is learnt meanwhile: expired for an hour after it expired, then
            // unknown, as at an hour exactly and a day after.
            for (after, knowledge) in [
                (SignedDuration::ZERO, Knowledge::Expired),
                (SignedDuration::from_mins(30), Knowledge::Expired),
                (
                    SignedDuration::from_hours(1) - SignedDuration::from_secs(1),
                    Knowledge::Expired,
                ),
                (SignedDuration::from_hours(1), Knowledge::Unknown),
                (SignedDuration::from_hours(24), Knowledge::Unknown),
            ] {
                assert_eq!(
                    pinning.knowledge(&dev, "ya29.brief", expires_at + after),
                    knowledge,
                    "{after}"
                );
            }
            // Another learnt meanwhile changes nothing of it.
            let later = expires_at + SignedDuration::from_mins(30);
            pinning.remember(
                &dev,
                "ya29.next",
                later + SignedDuration::from_hours(1),
                later,
            );
            assert_eq!(
                pinning.knowledge(&dev, "ya29.brief", later),
                Knowledge::Expired
            );
            assert_eq!(
                pinning.knowledge(
                    &dev,
                    "ya29.brief",
                    expires_at + SignedDuration::from_hours(2)
                ),
                Knowledge::Unknown
            );
        }

        #[test]
        fn a_full_list_makes_room_with_an_expired_credential_before_a_good_one() {
            let now = Timestamp::from_second(1_700_000_000).unwrap();
            let pinning = Pinning::new(Some(gcp()));
            let dev = env("dev");
            // A long-lived one first, then short-lived ones until the list is full.
            pinning.remember(&dev, "ya29.long", now + SignedDuration::from_hours(10), now);
            for n in 1..KNOWN_CAP {
                pinning.remember(
                    &dev,
                    &format!("ya29.short-{n}"),
                    now + SignedDuration::from_mins(1),
                    now,
                );
            }
            // Once the short ones expire, one more: an expired one makes room for it, and the
            // long-lived one is still known.
            let later = now + SignedDuration::from_mins(2);
            pinning.remember(
                &dev,
                "ya29.more",
                later + SignedDuration::from_hours(1),
                later,
            );
            assert_eq!(
                pinning.knowledge(&dev, "ya29.long", later),
                Knowledge::Known
            );
            assert_eq!(
                pinning.knowledge(&dev, "ya29.more", later),
                Knowledge::Known
            );
            assert_eq!(
                pinning.knowledge(&dev, "ya29.short-1", later),
                Knowledge::Unknown
            );
            assert_eq!(
                pinning.knowledge(&dev, "ya29.short-2", later),
                Knowledge::Expired
            );
            // With none expired, the oldest makes room.
            let full = Pinning::new(Some(gcp()));
            for n in 0..KNOWN_CAP {
                full.remember(
                    &dev,
                    &format!("ya29.good-{n}"),
                    now + SignedDuration::from_hours(1),
                    now,
                );
            }
            full.remember(
                &dev,
                "ya29.newest",
                now + SignedDuration::from_hours(1),
                now,
            );
            assert_eq!(full.knowledge(&dev, "ya29.good-0", now), Knowledge::Unknown);
            assert_eq!(full.knowledge(&dev, "ya29.good-1", now), Knowledge::Known);
            assert_eq!(full.knowledge(&dev, "ya29.newest", now), Knowledge::Known);
        }

        #[test]
        fn exchanges_are_watched_and_only_own_tokens_exchanged() {
            let now = Timestamp::from_second(1_700_000_000).unwrap();
            let gcp = gcp();
            let pinning = Pinning::new(Some(gcp.clone()));
            let dev = IsolatedEnvironment::new(
                env("dev"),
                mondenkind_core::Principal::User(mondenkind_core::UserId::new("alice").unwrap()),
            );
            let sts = parts("POST", "/v1/token", None);
            assert_eq!(
                pinning.check(&dev.id, "sts.googleapis.com", &sts, now),
                Ok(Inspection {
                    request_body: Some(EXCHANGE_BODY_LIMIT),
                    response_body: Some(EXCHANGE_BODY_LIMIT),
                })
            );
            // An exchange needs no credential; one that comes along is held to the rule.
            assert_eq!(
                pinning
                    .check(
                        &dev.id,
                        "sts.googleapis.com",
                        &parts("POST", "/v1/token", Some("Bearer ya29.elsewhere")),
                        now
                    )
                    .unwrap_err()
                    .reason,
                "ProxyBox does not recognize this credential for this environment"
            );
            let own = gcp
                .token(&dev, &GcpRole::new("reader").unwrap(), now)
                .unwrap()
                .token;
            let form = |token: &str| {
                form_urlencoded::Serializer::new(String::new())
                    .append_pair(
                        "grant_type",
                        "urn:ietf:params:oauth:grant-type:token-exchange",
                    )
                    .append_pair("subject_token", token)
                    .finish()
                    .into_bytes()
            };
            assert_eq!(pinning.check_exchange(&dev.id, &form(&own), now), Ok(()));
            assert_eq!(
                pinning
                    .check_exchange(&env("other"), &form(&own), now)
                    .unwrap_err()
                    .reason,
                "an exchange of another environment's token"
            );
            assert_eq!(
                pinning
                    .check_exchange(&dev.id, &form("eyJ.foreign.token"), now)
                    .unwrap_err()
                    .reason,
                "an exchange of a token ProxyBox did not issue"
            );
            // A token the same key signed for a program inside is not one for the pool.
            let inside = gcp
                .issuer()
                .issue(
                    &Token {
                        subject: "dev".into(),
                        audience: "notes-mcp".into(),
                        lifetime: SignedDuration::from_mins(10),
                        claims: Map::new(),
                    },
                    now,
                )
                .unwrap();
            assert_eq!(
                pinning
                    .check_exchange(&dev.id, &form(&inside), now)
                    .unwrap_err()
                    .reason,
                "an exchange of a token made for something else"
            );
            assert_eq!(
                pinning
                    .check_exchange(&dev.id, b"grant_type=refresh_token", now)
                    .unwrap_err()
                    .reason,
                "an exchange without a subject token"
            );

            // Other Google logins never pass; credential-making endpoints need a known one and
            // are watched for their answer.
            assert_eq!(
                pinning
                    .check(
                        &dev.id,
                        "oauth2.googleapis.com",
                        &parts("POST", "/token", None),
                        now
                    )
                    .unwrap_err()
                    .reason,
                "a Google login from elsewhere"
            );
            let mint = |auth: Option<&str>| {
                parts(
                    "POST",
                    "/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
                    auth,
                )
            };
            assert_eq!(
                pinning
                    .check(&dev.id, "iamcredentials.googleapis.com", &mint(None), now)
                    .unwrap_err()
                    .reason,
                "credentials asked for without a known one"
            );
            assert_eq!(
                pinning
                    .check(
                        &dev.id,
                        "iamcredentials.googleapis.com",
                        &mint(Some("Bearer federated")),
                        now
                    )
                    .unwrap_err()
                    .reason,
                "ProxyBox does not recognize this credential for this environment"
            );
            let mint = mint(Some("Bearer federated"));
            pinning.remember(
                &dev.id,
                "federated",
                now + SignedDuration::from_hours(1),
                now,
            );
            assert_eq!(
                pinning.check(&dev.id, "iamcredentials.googleapis.com", &mint, now),
                Ok(Inspection {
                    request_body: None,
                    response_body: Some(EXCHANGE_BODY_LIMIT),
                })
            );
            pinning.learn(
                &dev.id,
                http::StatusCode::OK,
                br#"{"accessToken":"ya29.sa","expireTime":"2023-11-14T23:13:20Z"}"#,
                now,
            );
            assert!(pinning.knows(&dev.id, "ya29.sa", now));
            let registry = parts(
                "GET",
                "/v2/token?service=asia-docker.pkg.dev&scope=repository:p/r:push",
                Some(&basic("oauth2accesstoken", "ya29.sa")),
            );
            assert!(
                pinning
                    .check(&dev.id, "asia-docker.pkg.dev", &registry, now)
                    .is_ok()
            );
            pinning.learn(
                &dev.id,
                http::StatusCode::OK,
                br#"{"token":"registry.jwt","expires_in":300}"#,
                now,
            );
            assert!(pinning.knows(&dev.id, "registry.jwt", now));
            // A failed exchange teaches nothing.
            assert_eq!(
                pinning.learn(
                    &dev.id,
                    http::StatusCode::UNAUTHORIZED,
                    br#"{"access_token":"never"}"#,
                    now,
                ),
                Learned::Nothing
            );
            assert!(!pinning.knows(&dev.id, "never", now));
            // A successful answer that cannot be read (gzip, say) is said to be, since the
            // credential in it will be refused.
            assert_eq!(
                pinning.learn(
                    &dev.id,
                    http::StatusCode::OK,
                    b"\x1f\x8b\x08\x00compressed",
                    now
                ),
                Learned::Unreadable
            );
            assert_eq!(
                pinning.learn(&dev.id, http::StatusCode::OK, br#"{"other":1}"#, now),
                Learned::Unreadable
            );
            assert_eq!(
                pinning.learn(
                    &dev.id,
                    http::StatusCode::OK,
                    br#"{"access_token":"ya29.read"}"#,
                    now
                ),
                Learned::Credential
            );
        }
    }
}
