//! Cloud SQL instances: which ones an environment may connect to through Cloud SQL's
//! connectors (the Cloud SQL Auth Proxy, the language connectors). A connector asks the Admin
//! API for the instance's address and a client certificate, then speaks TLS to the server
//! side proxy on [`CLOUDSQL_SERVER_PORT`] of that address. The address is an address, not a
//! name; ProxyBox learns it from the Admin API's answer, which it watches, and lets a
//! connection to it through for the environments granted the instance.

use std::fmt;
use std::str::FromStr;

/// The port Cloud SQL's server side proxy takes connectors' connections on: the only one a
/// grant of an instance opens.
pub const CLOUDSQL_SERVER_PORT: u16 = 3307;

/// The longest instance name Cloud SQL takes.
const MAX_INSTANCE_LEN: usize = 98;
/// The longest region name accepted; Google's are far shorter.
const MAX_REGION_LEN: usize = 63;
/// The longest project accepted, with a domain in front for a domain-scoped project
/// (`example.com:project`).
const MAX_PROJECT_LEN: usize = 255;

/// Why a text is not an instance's connection name.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CloudSqlInstanceError {
    #[error("{0:?} is not an instance's connection name, which is written project:region:instance")]
    Shape(String),
    #[error(
        "project {0:?}: lowercase letters, digits and hyphens, maybe after a domain and a colon"
    )]
    Project(String),
    #[error("region {0:?}: lowercase letters, digits and hyphens")]
    Region(String),
    #[error(
        "instance {0:?}: lowercase letters, digits and hyphens, beginning with a letter, at most {MAX_INSTANCE_LEN}"
    )]
    Instance(String),
}

/// A Cloud SQL instance, by its connection name: `project:region:instance`, the name the
/// connectors are given. A domain-scoped project keeps its domain:
/// `example.com:project:region:instance`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CloudSqlInstance {
    project: String,
    region: String,
    instance: String,
}

impl CloudSqlInstance {
    pub fn new(project: &str, region: &str, instance: &str) -> Result<Self, CloudSqlInstanceError> {
        if !is_project(project) {
            return Err(CloudSqlInstanceError::Project(project.to_owned()));
        }
        if region.is_empty() || region.len() > MAX_REGION_LEN || !is_lower_word(region) {
            return Err(CloudSqlInstanceError::Region(region.to_owned()));
        }
        if !is_instance(instance) {
            return Err(CloudSqlInstanceError::Instance(instance.to_owned()));
        }
        Ok(Self {
            project: project.to_owned(),
            region: region.to_owned(),
            instance: instance.to_owned(),
        })
    }

    /// The project, with its domain in front when it is domain-scoped: as the Admin API's
    /// paths name it.
    pub fn project(&self) -> &str {
        &self.project
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// The instance's own name, as the Admin API's paths name it.
    pub fn instance(&self) -> &str {
        &self.instance
    }
}

/// Lowercase letters, digits and hyphens, at least one.
fn is_lower_word(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A project id, or a domain, a colon and a project id.
fn is_project(text: &str) -> bool {
    if text.is_empty() || text.len() > MAX_PROJECT_LEN {
        return false;
    }
    let id = match text.split_once(':') {
        Some((domain, id)) => {
            let domain_ok = !domain.is_empty()
                && domain
                    .split('.')
                    .all(|label| is_lower_word(label) && !label.starts_with('-'));
            if !domain_ok {
                return false;
            }
            id
        }
        None => text,
    };
    is_lower_word(id) && !id.starts_with('-') && !id.ends_with('-')
}

fn is_instance(text: &str) -> bool {
    text.len() <= MAX_INSTANCE_LEN
        && is_lower_word(text)
        && text.as_bytes()[0].is_ascii_lowercase()
        && !text.ends_with('-')
}

impl FromStr for CloudSqlInstance {
    type Err = CloudSqlInstanceError;

    /// From the connection name. The region and the instance are the last two parts; what
    /// comes before them is the project, a domain-scoped one included.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let shape = || CloudSqlInstanceError::Shape(text.to_owned());
        let (rest, instance) = text.rsplit_once(':').ok_or_else(shape)?;
        let (project, region) = rest.rsplit_once(':').ok_or_else(shape)?;
        Self::new(project, region, instance)
    }
}

impl fmt::Display for CloudSqlInstance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.project, self.region, self.instance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_names_are_read_and_written_back() {
        let plain: CloudSqlInstance = "my-proj:asia-northeast1:main-db".parse().unwrap();
        assert_eq!(plain.project(), "my-proj");
        assert_eq!(plain.region(), "asia-northeast1");
        assert_eq!(plain.instance(), "main-db");
        assert_eq!(plain.to_string(), "my-proj:asia-northeast1:main-db");

        let scoped: CloudSqlInstance = "example.com:my-proj:us-central1:db".parse().unwrap();
        assert_eq!(scoped.project(), "example.com:my-proj");
        assert_eq!(scoped.to_string(), "example.com:my-proj:us-central1:db");
    }

    #[test]
    fn what_is_not_a_connection_name_is_refused() {
        for (text, wrong) in [
            ("db", "shape"),
            ("proj:db", "shape"),
            (":region:db", "project"),
            ("Proj:region:db", "project"),
            ("-proj:region:db", "project"),
            ("ex..com:proj:region:db", "project"),
            ("proj::db", "region"),
            ("proj:Region:db", "region"),
            ("proj:region:", "instance"),
            ("proj:region:1db", "instance"),
            ("proj:region:db-", "instance"),
            ("proj:region:db_1", "instance"),
            ("proj:region:*", "instance"),
        ] {
            let error = text.parse::<CloudSqlInstance>().unwrap_err();
            let kind = match error {
                CloudSqlInstanceError::Shape(_) => "shape",
                CloudSqlInstanceError::Project(_) => "project",
                CloudSqlInstanceError::Region(_) => "region",
                CloudSqlInstanceError::Instance(_) => "instance",
            };
            assert_eq!(kind, wrong, "{text}");
        }
        let long = format!("proj:region:a{}", "b".repeat(MAX_INSTANCE_LEN));
        assert!(long.parse::<CloudSqlInstance>().is_err());
    }
}
