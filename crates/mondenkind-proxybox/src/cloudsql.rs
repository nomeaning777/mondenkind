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

/// A request for an instance's connection settings, with the project and the instance its
/// path names: `GET .../projects/{project}/instances/{instance}/connectSettings`, whose
/// answer names the instance's region and addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsCall {
    pub project: String,
    pub instance: String,
}

/// The request for an instance's settings that `method` on `path` of `host` is, if it is one.
/// The paths of the API's `v1beta4` (`/sql/v1beta4/projects/...`), which the connectors use,
/// and of `v1` (`/v1/projects/...`). A path written otherwise teaches nothing, and connections
/// to the instance are refused until it is asked for again the usual way.
pub fn settings_call(host: &str, method: &http::Method, path: &str) -> Option<SettingsCall> {
    if host != ADMIN_HOST || *method != http::Method::GET {
        return None;
    }
    let rest = path
        .strip_prefix("/sql/v1beta4/projects/")
        .or_else(|| path.strip_prefix("/v1/projects/"))?;
    let (project, rest) = rest.split_once("/instances/")?;
    let project = decode(project)?;
    let instance = rest.strip_suffix("/connectSettings")?;
    is_segment(instance).then(|| SettingsCall {
        project,
        instance: instance.to_owned(),
    })
}

/// Whether a request to `path` may ask for a client certificate, whose body may carry the
/// token the certificate logs in to the database with: `instances.generateEphemeralCert`,
/// which the connectors call, or `sslCerts.createEphemeral`, the older way to the same
/// certificate. Told by the method's name at the end of the path, however the path is
/// escaped and in whatever case, and whatever host and version it goes to. Where that is
/// in doubt (a slash after it; a resource named just as a method is), it is taken for one,
/// and only looked at more closely than it needed; a resource whose name merely holds a
/// method's (a service account `createephemeral-db@…`) is not one.
pub fn asks_for_a_certificate(path: &str) -> bool {
    // An escape decoded by one server and another may come doubled; a few rounds cover that.
    let mut decoded = path.as_bytes().to_vec();
    for _ in 0..3 {
        let next = mondenkind_core::percent_decoded(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded.make_ascii_lowercase();
    let end = decoded
        .iter()
        .rposition(|byte| *byte != b'/')
        .map_or(0, |at| at + 1);
    let last = decoded[..end]
        .rsplit(|byte| *byte == b'/')
        .next()
        .unwrap_or_default();
    // The method is the last segment, as gRPC's paths and `…/createEphemeral` end, or what
    // follows a colon in it, as a custom method's `…:generateEphemeralCert` does.
    std::iter::once(last)
        .chain(last.split(|byte| *byte == b':').skip(1))
        .any(|name| {
            CERTIFICATE_METHODS
                .iter()
                .any(|method| name == method.as_bytes())
        })
}

/// The names of the methods that make a client certificate, in lowercase.
const CERTIFICATE_METHODS: [&str; 2] = ["generateephemeralcert", "createephemeral"];

/// One segment of a path, with nothing that would make it another.
fn is_segment(text: &str) -> bool {
    !text.is_empty() && !text.contains(['/', '%', '?', '#'])
}

/// A project as its path segment names it: a domain-scoped one's colon may come escaped.
fn decode(segment: &str) -> Option<String> {
    let decoded = segment.replace("%3A", ":").replace("%3a", ":");
    is_segment(&decoded).then_some(decoded)
}

/// What the Admin API says an address of an instance is (`ipAddresses[].type`). Only the
/// public one is the internet, and the type says which that is, not the range: a VPC may use
/// public ranges as its own (privately used public IPs), and its instances' private addresses
/// with them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `PRIMARY`: the address the instance is reached at over the internet.
    Primary,
    /// `PRIVATE`: the address in the instance's VPC, whatever its range.
    Private,
}

/// An address the Admin API gave for an instance, with what it said the address is.
pub type TypedAddress = (IpAddr, Kind);

/// The instance an answer of `connectSettings` is about and the addresses a connector may
/// connect to, each with what it is: the public one (`PRIMARY`) and the private one
/// (`PRIVATE`). The instance's own outgoing address and the names of Private Service Connect
/// are none of them.
pub fn connect_settings(
    project: &str,
    instance: &str,
    body: &[u8],
) -> Result<(CloudSqlInstance, Vec<TypedAddress>), &'static str> {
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
        .filter_map(|entry| {
            let kind = match entry.get("type")?.as_str()? {
                "PRIMARY" => Kind::Primary,
                "PRIVATE" => Kind::Private,
                _ => return None,
            };
            let address = entry.get("ipAddress")?.as_str()?.parse::<IpAddr>().ok()?;
            Some((address, kind))
        })
        .collect();
    Ok((instance, addresses))
}

/// The tokens a request for a certificate logs in with: those of its body's `access_token`,
/// however its name is written (`accessToken`) and as often as it comes. Google takes one of
/// them, and which is not ProxyBox's to know, so each is to be judged. An unreadable body is
/// an error, since it would hide one.
pub fn login_tokens(body: &[u8]) -> Result<Vec<String>, &'static str> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }
    let Fields(fields) =
        serde_json::from_slice(body).map_err(|_| "the request for a certificate is not JSON")?;
    let mut tokens = Vec::new();
    for (name, value) in fields {
        let name: String = name
            .chars()
            .filter(|c| *c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if name != "accesstoken" {
            continue;
        }
        match value {
            serde_json::Value::Null => {}
            serde_json::Value::String(token) => tokens.push(token),
            _ => return Err("the request for a certificate carries a token that is not text"),
        }
    }
    Ok(tokens)
}

/// A JSON object's fields in the order they come, each as often as it comes: a map would keep
/// one of two fields of the same name, not necessarily the one Google takes.
struct Fields(Vec<(String, serde_json::Value)>);

impl<'de> serde::Deserialize<'de> for Fields {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Fields;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Fields, A::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Fields(fields))
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

/// The addresses learnt, and the instances they stand for, each with what the address is to
/// it and when it was last seen. An address says what, never who: the policy is asked for the
/// connecting environment on every connection, and what one environment's connector learnt
/// serves every environment.
#[derive(Default)]
pub struct Addresses {
    learnt: Mutex<Learnt>,
}

#[derive(Default)]
struct Learnt {
    by_instance: HashMap<CloudSqlInstance, Seen>,
    by_address: HashMap<IpAddr, BTreeMap<CloudSqlInstance, (Kind, Timestamp)>>,
}

struct Seen {
    addresses: Vec<IpAddr>,
    at: Timestamp,
}

impl Addresses {
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes that the Admin API said, at `now`, that `instance` is at `addresses`, each what
    /// it says it is: these replace what was learnt of it before, unless that was learnt from
    /// an answer later than `now`, which an answer whose handling was held up must not undo.
    /// An address said to be both is taken to be private.
    pub fn learn(&self, instance: &CloudSqlInstance, addresses: &[TypedAddress], now: Timestamp) {
        let mut learnt = self
            .learnt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if learnt
            .by_instance
            .get(instance)
            .is_some_and(|seen| seen.at > now)
        {
            return;
        }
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
        for (address, kind) in addresses {
            let (known, _) = learnt
                .by_address
                .entry(*address)
                .or_default()
                .entry(instance.clone())
                .or_insert((*kind, now));
            if *kind == Kind::Private {
                *known = Kind::Private;
            }
        }
        learnt.by_instance.insert(
            instance.clone(),
            Seen {
                addresses: addresses.iter().map(|(address, _)| *address).collect(),
                at: now,
            },
        );
    }

    /// The instances `address` stands for at `now`, as last learnt, in name order, each with
    /// what the address is to it.
    pub fn instances_at(&self, address: IpAddr, now: Timestamp) -> Vec<(CloudSqlInstance, Kind)> {
        let learnt = self
            .learnt
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        learnt
            .by_address
            .get(&address)
            .into_iter()
            .flatten()
            .filter(|(_, (_, seen))| now.duration_since(*seen) < KEEP)
            .map(|(instance, (kind, _))| (instance.clone(), *kind))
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
    fn the_settings_asked_for_are_told_by_their_paths() {
        let get = http::Method::GET;
        let post = http::Method::POST;
        assert_eq!(
            settings_call(
                ADMIN_HOST,
                &get,
                "/sql/v1beta4/projects/proj/instances/main/connectSettings"
            ),
            Some(SettingsCall {
                project: "proj".into(),
                instance: "main".into()
            })
        );
        assert_eq!(
            settings_call(
                ADMIN_HOST,
                &get,
                "/v1/projects/example.com%3Aproj/instances/main/connectSettings"
            ),
            Some(SettingsCall {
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
                "/sql/v1beta4/projects/proj/instances/a/b/connectSettings",
            ),
            (
                ADMIN_HOST,
                &get,
                "/sql/v1beta4/projects/proj/instances/main",
            ),
        ] {
            assert_eq!(
                settings_call(host, method, path),
                None,
                "{method} {host}{path}"
            );
        }
    }

    #[test]
    fn a_request_for_a_certificate_is_told_however_its_path_is_written() {
        for path in [
            "/sql/v1beta4/projects/proj/instances/main:generateEphemeralCert",
            "/v1/projects/example.com%3Aproj/instances/main:generateEphemeralCert",
            // Escaped, once or twice, or in another case: Google may take any of them.
            "/sql/v1beta4/projects/proj/instances/main%3AgenerateEphemeralCert",
            "/sql/v1beta4/projects/proj/instances/main%253AgenerateEphemeralCert",
            "/sql/v1beta4/projects/proj/instances/main:%67enerateEphemeralCert",
            "//sql/v1beta4/projects/proj/instances/main:generateephemeralcert",
            // gRPC's path.
            "/google.cloud.sql.v1beta4.SqlConnectService/GenerateEphemeralCert",
            // sslCerts.createEphemeral, the older way to the same certificate.
            "/sql/v1beta4/projects/proj/instances/main/createEphemeral",
            "/v1/projects/proj/instances/main/createEphemeral",
            "/sql/v1beta4/projects/proj/instances/main%2FcreateEphemeral",
            "/google.cloud.sql.v1beta4.SqlSslCertsService/CreateEphemeral",
            // In doubt, one: a slash after the method, a resource named just as one is.
            "/sql/v1beta4/projects/proj/instances/main:generateEphemeralCert/",
            "/sql/v1beta4/projects/proj/instances/main/createEphemeral//",
            "/sql/v1beta4/projects/proj/instances/createephemeral",
        ] {
            assert!(asks_for_a_certificate(path), "{path}");
        }
        for path in [
            "/sql/v1beta4/projects/proj/instances/main/connectSettings",
            "/sql/v1beta4/projects/proj/instances/main/sslCerts",
            "/v1/token",
            // A method's name inside a resource's is not the method.
            "/v1/projects/-/serviceAccounts/createephemeral-db@proj.iam.gserviceaccount.com:generateAccessToken",
            "/v1/projects/-/serviceAccounts/generateEphemeralCert@proj.iam.gserviceaccount.com:generateIdToken",
            "/sql/v1beta4/projects/createephemeral-proj/instances/main/connectSettings",
            "/sql/v1beta4/projects/proj/instances/generateephemeralcert-db",
            "/storage/v1/b/bucket/o/createEphemeral.txt",
        ] {
            assert!(!asks_for_a_certificate(path), "{path}");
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
                {"type": "PRIVATE", "ipAddress": "10.20.0.3"},
                {"type": "PRIVATE", "ipAddress": "11.20.0.3"}
            ]
        }"#;
        let (found, addresses) = connect_settings("proj", "main", body).unwrap();
        assert_eq!(found, instance("proj:asia-northeast1:main"));
        // Each is what the type says, whatever its range.
        assert_eq!(
            addresses,
            [
                ("34.84.1.2".parse::<IpAddr>().unwrap(), Kind::Primary),
                ("10.20.0.3".parse().unwrap(), Kind::Private),
                ("11.20.0.3".parse().unwrap(), Kind::Private)
            ]
        );
        assert!(connect_settings("proj", "main", b"{}").is_err());
        assert!(connect_settings("proj", "main", b"nope").is_err());
    }

    #[test]
    fn the_login_tokens_are_read_from_the_request_for_a_certificate() {
        let tokens = |body: &[u8]| login_tokens(body).unwrap();
        assert_eq!(
            tokens(br#"{"public_key": "k", "access_token": "ya29.x"}"#),
            ["ya29.x"]
        );
        assert!(tokens(br#"{"public_key": "k"}"#).is_empty());
        assert!(tokens(br#"{"public_key": "k", "access_token": null}"#).is_empty());
        assert!(tokens(b"").is_empty());
        // Every one, whichever Google takes: under either name, escaped, and twice over.
        assert_eq!(
            tokens(br#"{"access_token": "ya29.a", "accessToken": "ya29.b"}"#),
            ["ya29.a", "ya29.b"]
        );
        assert_eq!(
            tokens(br#"{"access_token": "ya29.a", "access_token": "ya29.b"}"#),
            ["ya29.a", "ya29.b"]
        );
        assert_eq!(tokens(br#"{"access\u005ftoken": "ya29.c"}"#), ["ya29.c"]);
        assert!(login_tokens(b"public_key=k").is_err());
        assert!(login_tokens(br#"["access_token", "ya29.x"]"#).is_err());
        assert!(login_tokens(br#"{"access_token": 3}"#).is_err());
    }

    /// An answer learnt late, after one that came later than it: what the later one said
    /// stands, the addresses and their types alike, whichever way the types went.
    #[test]
    fn an_answer_learnt_late_does_not_undo_a_later_one() {
        let main = instance("proj:asia-northeast1:main");
        let pupi: IpAddr = "11.20.0.3".parse().unwrap();
        let other: IpAddr = "34.84.1.3".parse().unwrap();
        for (earlier, later) in [
            (Kind::Primary, Kind::Private),
            (Kind::Private, Kind::Primary),
        ] {
            let addresses = Addresses::new();
            addresses.learn(&main, &[(pupi, later)], at(60));
            // The earlier answer, about the same address and another, comes in after.
            addresses.learn(&main, &[(pupi, earlier), (other, earlier)], at(30));
            assert_eq!(
                addresses.instances_at(pupi, at(90)),
                [(main.clone(), later)],
                "{earlier:?} then {later:?}"
            );
            assert!(
                addresses.instances_at(other, at(90)).is_empty(),
                "{earlier:?} then {later:?}"
            );
            // Nor is it taken for when the instance was last seen: the later answer keeps its
            // day, which the earlier one's would have ended sooner.
            assert_eq!(
                addresses.instances_at(pupi, at(86_430)),
                [(main.clone(), later)]
            );
            // An answer later still replaces it, as ever.
            addresses.learn(&main, &[(other, earlier)], at(120));
            assert!(addresses.instances_at(pupi, at(150)).is_empty());
            assert_eq!(
                addresses.instances_at(other, at(150)),
                [(main.clone(), earlier)]
            );
        }
    }

    #[test]
    fn addresses_stand_for_what_was_last_learnt_for_a_day() {
        let addresses = Addresses::new();
        let main = instance("proj:asia-northeast1:main");
        let public: IpAddr = "34.84.1.2".parse().unwrap();
        let moved: IpAddr = "34.84.1.3".parse().unwrap();
        let primary = |address| (address, Kind::Primary);
        assert!(addresses.instances_at(public, at(0)).is_empty());
        addresses.learn(&main, &[primary(public)], at(0));
        assert_eq!(
            addresses.instances_at(public, at(60)),
            [(main.clone(), Kind::Primary)]
        );
        // Gone a day after it was last seen; seen again, it stays.
        assert!(addresses.instances_at(public, at(86_400)).is_empty());
        addresses.learn(&main, &[primary(public)], at(86_000));
        assert_eq!(
            addresses.instances_at(public, at(86_400)),
            [(main.clone(), Kind::Primary)]
        );
        // A new answer replaces the old one.
        addresses.learn(&main, &[primary(moved)], at(90_000));
        assert!(addresses.instances_at(public, at(90_000)).is_empty());
        assert_eq!(
            addresses.instances_at(moved, at(90_000)),
            [(main.clone(), Kind::Primary)]
        );
        // An address said to be both is private, whichever comes first.
        for both in [
            [primary(moved), (moved, Kind::Private)],
            [(moved, Kind::Private), primary(moved)],
        ] {
            addresses.learn(&main, &both, at(90_000));
            assert_eq!(
                addresses.instances_at(moved, at(90_000)),
                [(main.clone(), Kind::Private)]
            );
        }
    }
}
