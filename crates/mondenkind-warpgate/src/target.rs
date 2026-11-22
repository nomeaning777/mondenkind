//! Targets at Warpgate: what a user reaches through it, by a login that names one, while
//! the user holds a role the target is attached to.
//!
//! What is read of a target is what whoever logs in to it needs: what it is called, what
//! its administrators say of it, and how it is reached. Where it is, whom Warpgate logs in
//! as there and what with is Warpgate's to know. That is in its answer all the same, with
//! the passwords spelled out to a token that may change targets, and none of it is kept.

use serde::Deserialize;

/// How a target is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetKind {
    /// Over SSH: by a login at Warpgate's SSH port that names the target.
    Ssh,
    /// Otherwise, by what Warpgate calls the kind (`Http`, `Postgres`, `Kubernetes`, ...):
    /// nothing a login over SSH reaches.
    Other(String),
}

impl<'de> Deserialize<'de> for TargetKind {
    /// From what Warpgate says a target's options are: their kind, and nothing else of
    /// them.
    fn deserialize<D: serde::Deserializer<'de>>(options: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Options {
            kind: String,
        }
        let Options { kind } = Options::deserialize(options)?;
        Ok(match kind.as_str() {
            "Ssh" => Self::Ssh,
            _ => Self::Other(kind),
        })
    }
}

/// A target at Warpgate.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Target {
    /// Its name, which is what a login names after the user: `user:name`.
    pub name: String,
    /// What its administrators say of it.
    #[serde(default)]
    pub description: String,
    #[serde(rename = "options")]
    pub kind: TargetKind,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_is_read_by_its_name_and_its_kind_and_nothing_of_where_it_is() {
        // As Warpgate 0.30.4 answers a token that may change targets: with how it logs in
        // there, the password included.
        let said = r#"{
            "allow_roles": [],
            "description": "the primary",
            "group_id": null,
            "id": "0ce625cc-c612-4520-8498-eed075574c06",
            "name": "db-1",
            "options": {
                "allow_insecure_algos": false,
                "auth": { "kind": "Password", "password": "not-for-proxybox" },
                "host": "10.1.2.3",
                "jump_host": null,
                "kind": "Ssh",
                "port": 22,
                "username": "root"
            },
            "rate_limit_bytes_per_second": null,
            "require_approval": false,
            "ticket_max_duration_seconds": null,
            "ticket_max_uses": null,
            "ticket_require_approval": false,
            "ticket_requests_disabled": true
        }"#;
        let target: Target = serde_json::from_str(said).unwrap();
        assert_eq!(
            target,
            Target {
                name: "db-1".to_owned(),
                description: "the primary".to_owned(),
                kind: TargetKind::Ssh,
            }
        );
        // Nothing of the rest is anywhere in what was read.
        let read = format!("{target:?}");
        for kept_out in ["not-for-proxybox", "10.1.2.3", "root"] {
            assert!(!read.contains(kept_out), "{read}");
        }

        // Another kind, by what Warpgate calls it; and a target nobody described.
        let other: Target = serde_json::from_str(
            r#"{ "name": "wiki", "options": { "kind": "Http", "url": "https://wiki.internal" } }"#,
        )
        .unwrap();
        assert_eq!(other.kind, TargetKind::Other("Http".to_owned()));
        assert_eq!(other.description, "");
        // `ssh` is how Warpgate writes the kind in its own files, and not in its answers.
        let lower: Target =
            serde_json::from_str(r#"{ "name": "x", "options": { "kind": "ssh" } }"#).unwrap();
        assert_eq!(lower.kind, TargetKind::Other("ssh".to_owned()));
        // A target that says nothing of how it is reached is none that can be read.
        assert!(serde_json::from_str::<Target>(r#"{ "name": "x", "options": {} }"#).is_err());
        assert!(serde_json::from_str::<Target>(r#"{ "name": "x" }"#).is_err());
    }
}
