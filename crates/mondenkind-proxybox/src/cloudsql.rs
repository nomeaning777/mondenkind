//! Cloud SQL through its connectors (`docs/cloudsql.md`). A connector (the Cloud SQL Auth
//! Proxy, a language connector) asks the Admin API, `sqladmin.googleapis.com`, for an
//! instance's connection settings and for a client certificate, and connects to the server
//! side proxy on port [`CLOUDSQL_SERVER_PORT`] of the address the settings name: an address,
//! never a name. ProxyBox watches the Admin API where Google's credentials are pinned, learns
//! the addresses from Google's own answer, and lets a connection to one of them through for
//! an environment granted the instance there. ProxyBox holds no credential for any of it: the
//! connection is TLS between the connector and the instance, with a certificate the Admin API
//! made for the caller, and IAM says who logs in as whom.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Mutex;

use jiff::{SignedDuration, Timestamp};
use mondenkind_core::{CLOUDSQL_SERVER_PORT, CloudSqlInstance};

/// The Admin API's host.
pub const ADMIN_HOST: &str = "sqladmin.googleapis.com";

/// How long an address learnt keeps standing for its instance unless seen again: connectors
/// ask for the settings again before their certificate runs out, every hour, so an address
/// in use is seen long before this.
pub const KEEP: SignedDuration = SignedDuration::from_hours(24);

/// How many instances are kept at most; the one seen longest ago makes room.
const CAP: usize = 4096;

/// A call to the Admin API that ProxyBox watches, with the project and the instance its path
/// names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminCall {
    /// `GET .../projects/{project}/instances/{instance}/connectSettings`: the answer names
    /// the instance's region and addresses.
    ConnectSettings { project: String, instance: String },
    /// `POST .../projects/{project}/instances/{instance}:generateEphemeralCert`: the body may
    /// carry the token the certificate logs in to the database with (IAM database
    /// authentication).
    EphemeralCert { project: String, instance: String },
}

/// What `method` on `path` of `host` is, among the calls ProxyBox watches. The paths of the
/// API's `v1beta4` (`/sql/v1beta4/projects/...`), which the connectors use, and of `v1`
/// (`/v1/projects/...`).
pub fn admin_call(host: &str, method: &http::Method, path: &str) -> Option<AdminCall> {
    if host != ADMIN_HOST {
        return None;
    }
    let rest = path
        .strip_prefix("/sql/v1beta4/projects/")
        .or_else(|| path.strip_prefix("/v1/projects/"))?;
    let (project, rest) = rest.split_once("/instances/")?;
    let project = decode(project)?;
    if let Some(instance) = rest.strip_suffix("/connectSettings") {
        return (*method == http::Method::GET && is_segment(instance)).then(|| {
            AdminCall::ConnectSettings {
                project,
                instance: instance.to_owned(),
            }
        });
    }
    if let Some(instance) = rest.strip_suffix(":generateEphemeralCert") {
        return (*method == http::Method::POST && is_segment(instance)).then(|| {
            AdminCall::EphemeralCert {
                project,
                instance: instance.to_owned(),
            }
        });
    }
    None
}

/// One segment of a path, with nothing that would make it another.
fn is_segment(text: &str) -> bool {
    !text.is_empty() && !text.contains(['/', '%', '?', '#'])
}

/// A project as its path segment names it: a domain-scoped one's colon may come escaped.
fn decode(segment: &str) -> Option<String> {
    let decoded = segment.replace("%3A", ":").replace("%3a", ":");
    is_segment(&decoded).then_some(decoded)
}

/// The instance an answer of `connectSettings` is about and the addresses a connector may
/// connect to: the public one (`PRIMARY`) and the private one (`PRIVATE`). The instance's
/// own outgoing address and the names of Private Service Connect are none of them.
pub fn connect_settings(
    project: &str,
    instance: &str,
    body: &[u8],
) -> Result<(CloudSqlInstance, Vec<IpAddr>), &'static str> {
    let answer: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "the answer is not JSON")?;
    let region = answer
        .get("region")
        .and_then(serde_json::Value::as_str)
        .ok_or("the answer names no region")?;
    let instance = CloudSqlInstance::new(project, region, instance)
        .map_err(|_| "the answer is about no instance a grant could name")?;
    let addresses = answer
        .get("ipAddresses")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| {
            matches!(
                entry.get("type").and_then(serde_json::Value::as_str),
                Some("PRIMARY" | "PRIVATE")
            )
        })
        .filter_map(|entry| entry.get("ipAddress")?.as_str()?.parse::<IpAddr>().ok())
        .collect();
    Ok((instance, addresses))
}

/// The token a request for a certificate logs in with, when it carries one: its body's
/// `access_token`. Unreadable bodies are an error, since they would hide one.
pub fn login_token(body: &[u8]) -> Result<Option<String>, &'static str> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let request: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "the request for a certificate is not JSON")?;
    let token = ["access_token", "accessToken"]
        .iter()
        .find_map(|key| request.get(*key));
    match token {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(token)) => Ok(Some(token.clone())),
        Some(_) => Err("the request for a certificate carries a token that is not text"),
    }
}

/// The addresses learnt, and the instances they stand for, each with when it was last seen.
/// An address says what, never who: the policy is asked for the connecting environment on
/// every connection, and what one environment's connector learnt serves every environment.
#[derive(Default)]
pub struct Addresses {
    learnt: Mutex<Learnt>,
}

#[derive(Default)]
struct Learnt {
    by_instance: HashMap<CloudSqlInstance, Seen>,
    by_address: HashMap<IpAddr, BTreeMap<CloudSqlInstance, Timestamp>>,
}

struct Seen {
    addresses: Vec<IpAddr>,
    at: Timestamp,
}

impl Addresses {
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes that the Admin API said, at `now`, that `instance` is at `addresses`: these
    /// replace what was learnt of it before.
    pub fn learn(&self, instance: &CloudSqlInstance, addresses: &[IpAddr], now: Timestamp) {
        let mut learnt = self
            .learnt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        learnt.forget(instance);
        if learnt.by_instance.len() >= CAP
            && let Some(oldest) = learnt
                .by_instance
                .iter()
                .min_by_key(|(_, seen)| seen.at)
                .map(|(instance, _)| instance.clone())
        {
            learnt.forget(&oldest);
        }
        for address in addresses {
            learnt
                .by_address
                .entry(*address)
                .or_default()
                .insert(instance.clone(), now);
        }
        learnt.by_instance.insert(
            instance.clone(),
            Seen {
                addresses: addresses.to_vec(),
                at: now,
            },
        );
    }

    /// The instances `address` stands for at `now`, as last learnt, in name order.
    pub fn instances_at(&self, address: IpAddr, now: Timestamp) -> Vec<CloudSqlInstance> {
        let learnt = self
            .learnt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        learnt
            .by_address
            .get(&address)
            .into_iter()
            .flatten()
            .filter(|(_, seen)| now.duration_since(**seen) < KEEP)
            .map(|(instance, _)| instance.clone())
            .collect()
    }
}

impl Learnt {
    fn forget(&mut self, instance: &CloudSqlInstance) {
        let Some(seen) = self.by_instance.remove(instance) else {
            return;
        };
        for address in seen.addresses {
            if let Some(instances) = self.by_address.get_mut(&address) {
                instances.remove(instance);
                if instances.is_empty() {
                    self.by_address.remove(&address);
                }
            }
        }
    }
}

/// Whether a connection to `port` is one a grant of an instance lets through.
pub fn is_server_port(port: u16) -> bool {
    port == CLOUDSQL_SERVER_PORT
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: i64) -> Timestamp {
        Timestamp::from_second(1_700_000_000 + seconds).unwrap()
    }

    fn instance(text: &str) -> CloudSqlInstance {
        text.parse().unwrap()
    }

    #[test]
    fn the_calls_watched_are_told_by_their_paths() {
        let get = http::Method::GET;
        let post = http::Method::POST;
        assert_eq!(
            admin_call(
                ADMIN_HOST,
                &get,
                "/sql/v1beta4/projects/proj/instances/main/connectSettings"
            ),
            Some(AdminCall::ConnectSettings {
                project: "proj".into(),
                instance: "main".into()
            })
        );
        assert_eq!(
            admin_call(
                ADMIN_HOST,
                &post,
                "/v1/projects/example.com%3Aproj/instances/main:generateEphemeralCert"
            ),
            Some(AdminCall::EphemeralCert {
                project: "example.com:proj".into(),
                instance: "main".into()
            })
        );
        for (host, method, path) in [
            (
                "sts.googleapis.com",
                &get,
                "/sql/v1beta4/projects/proj/instances/main/connectSettings",
            ),
            (
                ADMIN_HOST,
                &post,
                "/sql/v1beta4/projects/proj/instances/main/connectSettings",
            ),
            (
                ADMIN_HOST,
                &get,
                "/sql/v1beta4/projects/proj/instances/main:generateEphemeralCert",
            ),
            (
                ADMIN_HOST,
                &get,
                "/sql/v1beta4/projects/proj/instances/a/b/connectSettings",
            ),
            (
                ADMIN_HOST,
                &get,
                "/sql/v1beta4/projects/proj/instances/main",
            ),
        ] {
            assert_eq!(
                admin_call(host, method, path),
                None,
                "{method} {host}{path}"
            );
        }
    }

    #[test]
    fn the_settings_give_the_region_and_the_addresses_to_connect_to() {
        let body = br#"{
            "kind": "sql#connectSettings",
            "region": "asia-northeast1",
            "databaseVersion": "MYSQL_8_0",
            "ipAddresses": [
                {"type": "PRIMARY", "ipAddress": "34.84.1.2"},
                {"type": "OUTGOING", "ipAddress": "34.84.9.9"},
                {"type": "PRIVATE", "ipAddress": "10.20.0.3"}
            ]
        }"#;
        let (found, addresses) = connect_settings("proj", "main", body).unwrap();
        assert_eq!(found, instance("proj:asia-northeast1:main"));
        assert_eq!(
            addresses,
            [
                "34.84.1.2".parse::<IpAddr>().unwrap(),
                "10.20.0.3".parse().unwrap()
            ]
        );
        assert!(connect_settings("proj", "main", b"{}").is_err());
        assert!(connect_settings("proj", "main", b"nope").is_err());
    }

    #[test]
    fn a_login_token_is_read_from_the_request_for_a_certificate() {
        assert_eq!(
            login_token(br#"{"public_key": "k", "access_token": "ya29.x"}"#),
            Ok(Some("ya29.x".to_owned()))
        );
        assert_eq!(login_token(br#"{"public_key": "k"}"#), Ok(None));
        assert_eq!(login_token(b""), Ok(None));
        assert!(login_token(b"public_key=k").is_err());
        assert!(login_token(br#"{"access_token": 3}"#).is_err());
    }

    #[test]
    fn addresses_stand_for_what_was_last_learnt_for_a_day() {
        let addresses = Addresses::new();
        let main = instance("proj:asia-northeast1:main");
        let public: IpAddr = "34.84.1.2".parse().unwrap();
        let moved: IpAddr = "34.84.1.3".parse().unwrap();
        assert!(addresses.instances_at(public, at(0)).is_empty());
        addresses.learn(&main, &[public], at(0));
        assert_eq!(
            addresses.instances_at(public, at(60)),
            std::slice::from_ref(&main)
        );
        // Gone a day after it was last seen; seen again, it stays.
        assert!(addresses.instances_at(public, at(86_400)).is_empty());
        addresses.learn(&main, &[public], at(86_000));
        assert_eq!(
            addresses.instances_at(public, at(86_400)),
            std::slice::from_ref(&main)
        );
        // A new answer replaces the old one.
        addresses.learn(&main, &[moved], at(90_000));
        assert!(addresses.instances_at(public, at(90_000)).is_empty());
        assert_eq!(addresses.instances_at(moved, at(90_000)), [main]);
    }
}
