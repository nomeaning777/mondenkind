//! What a container turned out to be, from Docker, whatever configuration it was made from:
//! whether it is on its environment's network alone, and what of this machine it was given
//! that it could use against the point of an environment. The former is refused, the latter
//! said: the repository's configuration is the user's to trust.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{LocalError, docker, proxybox};

/// What of the user's home is worth a warning, and what it is.
const PRIVATE: [(&str, &str); 14] = [
    (".ssh", "your SSH keys"),
    (".config/gh", "your GitHub login"),
    (".config/gcloud", "your Google Cloud login"),
    (".config/mondenkind", "what decides its own permissions"),
    (
        ".local/state/mondenkind",
        "what decides its own permissions",
    ),
    (".aws", "your AWS logins"),
    (".azure", "your Azure login"),
    (".kube", "your Kubernetes logins"),
    (".docker", "your registry logins"),
    (".gnupg", "your GnuPG keys"),
    (".netrc", "your logins"),
    (".git-credentials", "your git logins"),
    (".npmrc", "your npm login"),
    (".pypirc", "your PyPI login"),
];
/// Capabilities with which a container takes over the machine it is on.
const POWERS: [&str; 5] = [
    "ALL",
    "SYS_ADMIN",
    "SYS_MODULE",
    "SYS_RAWIO",
    "DAC_READ_SEARCH",
];

/// Checks `container`, which is to be on the network of slot `index` and no other, and
/// returns what to warn of.
pub fn container(container: &str, index: u8, home: &Path) -> Result<Vec<String>, LocalError> {
    let inspected = docker::output(["container", "inspect", container])?;
    let inspected: Value = serde_json::from_str(&inspected).map_err(LocalError::Encode)?;
    let inspected = &inspected[0];
    let network = proxybox::network(index);
    let others: Vec<String> = networks(inspected)
        .into_iter()
        .filter(|other| *other != network)
        .collect();
    if !others.is_empty() {
        return Err(LocalError::OtherNetworks(others));
    }
    let agent = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from);
    Ok(warnings(inspected, home, agent.as_deref()))
}

fn networks(inspected: &Value) -> Vec<String> {
    inspected
        .pointer("/NetworkSettings/Networks")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|networks| networks.keys().cloned())
        .collect()
}

fn warnings(inspected: &Value, home: &Path, agent: Option<&Path>) -> Vec<String> {
    let mut warnings = Vec::new();
    let mounts = inspected.get("Mounts").and_then(Value::as_array);
    for mount in mounts.into_iter().flatten() {
        let text = |key: &str| mount.get(key).and_then(Value::as_str).unwrap_or_default();
        if text("Type") != "bind" {
            continue;
        }
        // Docker Desktop names this machine's files under a directory of its own.
        let source = text("Source");
        let source = Path::new(source.strip_prefix("/host_mnt").unwrap_or(source));
        if let Some(what) = exposed(source, home, agent) {
            warnings.push(format!(
                "{} is mounted at {}: {what}",
                source.display(),
                text("Destination")
            ));
        }
    }
    let host = &inspected["HostConfig"];
    if host["Privileged"] == true {
        warnings.push("it is privileged: it can take over this machine".to_owned());
    }
    let added = host["CapAdd"].as_array();
    for capability in added.into_iter().flatten().filter_map(Value::as_str) {
        let name = capability.trim_start_matches("CAP_");
        if POWERS.contains(&name) {
            warnings.push(format!(
                "it has the capability {name}: it can take over this machine"
            ));
        }
    }
    if host["PidMode"] == "host" {
        warnings.push("it sees this machine's processes, and what they were given".to_owned());
    }
    warnings
}

/// What an environment gets with the file or directory `source`, if that is worth a warning.
fn exposed(source: &Path, home: &Path, agent: Option<&Path>) -> Option<String> {
    let name = source.file_name().unwrap_or_default().to_string_lossy();
    if ["docker.sock", "podman.sock", "containerd.sock"].contains(&name.as_ref()) {
        return Some("it can have this machine do anything, outside the environment".to_owned());
    }
    if agent == Some(source) {
        return Some("it can log in with the keys your SSH agent holds".to_owned());
    }
    if home.starts_with(source) {
        return Some("all of your files, your keys and logins among them".to_owned());
    }
    let mut private = PRIVATE
        .iter()
        .map(|(path, what)| (home.join(path), what))
        .filter(|(path, _)| source.starts_with(path) || path.starts_with(source))
        .map(|(_, what)| *what)
        .collect::<Vec<_>>();
    private.dedup();
    (!private.is_empty()).then(|| private.join(", "))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn bind(source: &str) -> Value {
        json!({"Type": "bind", "Source": source, "Destination": "/x"})
    }

    #[test]
    fn what_gives_the_machine_or_its_logins_away_is_said() {
        let home = Path::new("/home/alice");
        let agent = Path::new("/tmp/ssh-x/agent.1");
        let warned = |inspected: Value| warnings(&inspected, home, Some(agent));
        for (source, what) in [
            ("/var/run/docker.sock", "this machine do anything"),
            ("/home/alice/.ssh", "your SSH keys"),
            ("/home/alice/.ssh/id_ed25519", "your SSH keys"),
            ("/home/alice/.config/gh", "your GitHub login"),
            (
                "/host_mnt/home/alice/.config/gh/hosts.yml",
                "your GitHub login",
            ),
            ("/home/alice/.config", "your Google Cloud login"),
            ("/home/alice", "all of your files"),
            ("/", "all of your files"),
            ("/tmp/ssh-x/agent.1", "your SSH agent"),
        ] {
            let said = warned(json!({"Mounts": [bind(source)]}));
            assert_eq!(said.len(), 1, "{source}: {said:?}");
            assert!(said[0].contains(what), "{source}: {said:?}");
        }
        let fine = json!({
            "Mounts": [
                bind("/home/alice/src/app"),
                bind("/home/alice/.sshfs"),
                bind("/home/alice/.claude"),
                {"Type": "volume", "Source": "/var/lib/docker/volumes/x/_data", "Destination": "/y"},
            ],
            "HostConfig": {"Privileged": false, "CapAdd": ["SYS_PTRACE"], "PidMode": ""},
        });
        assert!(warned(fine).is_empty());
    }

    #[test]
    fn powers_over_the_machine_are_said() {
        let said = warnings(
            &json!({"HostConfig": {"Privileged": true, "CapAdd": ["CAP_SYS_ADMIN"], "PidMode": "host"}}),
            Path::new("/home/alice"),
            None,
        );
        assert_eq!(said.len(), 3, "{said:?}");
    }

    #[test]
    fn a_container_is_on_the_networks_docker_lists() {
        let inspected = json!({"NetworkSettings": {"Networks": {"host": {}, "a": {}}}});
        let mut on = networks(&inspected);
        on.sort();
        assert_eq!(on, ["a", "host"]);
    }
}
