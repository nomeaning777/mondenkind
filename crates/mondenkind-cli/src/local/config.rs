//! What the user says about their local environments (`~/.config/mondenkind/local.toml`),
//! and what holds when they say nothing:
//!
//! ```toml
//! # What every environment may reach from the start, in place of the list below.
//! granted = ["builtin:github", "builtin:claude-code", "builtin:node", "cloud"]
//! # What an environment may ask for by name, besides single domains and the like.
//! requestable = ["builtin:rust"]
//!
//! # Permission sets of your own, written as in ProxyBox's definitions (docs/sandbox.md).
//! [permission_sets.cloud]
//! domains = ["storage.googleapis.com"]
//! secrets = ["gcloud"]
//! inject = [{ secret = "gcloud", domain = "storage.googleapis.com", header = "Authorization", format = "Bearer {value}" }]
//!
//! # A secret is the output of a command run on this machine when a request needs it.
//! [secrets.gcloud]
//! command = ["gcloud", "auth", "print-access-token"]
//! cache = "5m" # how long ProxyBox uses the value before the command is run again
//!
//! # Where the agents keep their login and settings: volumes shared by the local
//! # environments, or directories of this machine.
//! [mounts]
//! claude = "~/.claude"
//! codex = "~/.codex"
//!
//! # Added to every image a devcontainer.json names.
//! [devcontainer_features]
//! "ghcr.io/anthropics/devcontainer-features/claude-code:1" = {}
//! ```
//!
//! The file is the user's alone. A repository cannot bring one: an agent that may write to
//! the repository would decide what it is allowed.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use jiff::Span;
use serde::Deserialize;

use super::LocalError;

/// How many environments there can be at a time: each has a network and an SSH port of its
/// own, both set aside when ProxyBox starts.
pub const SLOTS: u8 = 16;

/// What every environment holds unless the configuration says otherwise: the host's GitHub
/// login, the agents' services, VSCode's server and extensions, and the registries, which are
/// fetched from only.
const GRANTED: [&str; 12] = [
    "builtin:github",
    "builtin:claude-code",
    "builtin:codex",
    "builtin:vscode",
    "builtin:node",
    "builtin:python",
    "builtin:rust",
    "builtin:go",
    "builtin:ruby",
    "builtin:mise",
    "builtin:debian",
    "builtin:ubuntu",
];
/// What an environment may ask for by name unless the configuration says otherwise.
const REQUESTABLE: [&str; 2] = ["builtin:bazel", "builtin:github-ssh"];

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Permission sets every environment holds.
    pub granted: Vec<String>,
    /// Permission sets an environment may ask for by name.
    pub requestable: Vec<String>,
    /// Sets of the user's own, as ProxyBox's definitions have them, which checks them.
    pub permission_sets: toml::Table,
    /// Secrets, by name: commands run on this machine.
    pub secrets: BTreeMap<String, SecretCommand>,
    pub mounts: Mounts,
    /// Features added to the images of `devcontainer.json`s, by name with their options:
    /// an agent the repository's image does not have, say.
    pub devcontainer_features: toml::Table,
    /// The image of environments whose repository has no `devcontainer.json`; one built here
    /// when not given.
    pub image: Option<String>,
    /// ProxyBox's image, instead of the release of this CLI's version.
    pub proxybox_image: Option<String>,
    /// The first of the ports on this machine's loopback that lead to the environments' SSH,
    /// one per environment.
    pub ssh_port: u16,
    /// The range the environments' networks are cut out of: a /24 nothing else here uses.
    pub subnet: Subnet,
}

impl Default for Config {
    fn default() -> Self {
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        Self {
            granted: owned(&GRANTED),
            requestable: owned(&REQUESTABLE),
            permission_sets: toml::Table::new(),
            secrets: BTreeMap::new(),
            mounts: Mounts::default(),
            devcontainer_features: toml::Table::new(),
            image: None,
            proxybox_image: None,
            ssh_port: 2200,
            subnet: Subnet([10, 213, 0]),
        }
    }
}

/// A secret that is what a command prints.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecretCommand {
    /// The program and its arguments. No shell reads it.
    pub command: Vec<String>,
    /// `opaque`, or `github-token` for a token GitHub takes.
    #[serde(default = "opaque")]
    pub kind: String,
    /// How long ProxyBox uses what it printed before it is run again.
    #[serde(default = "cache")]
    pub cache: Cache,
}

/// A [`Span`], which compares by what it says.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(transparent)]
pub struct Cache(pub Span);

impl PartialEq for Cache {
    fn eq(&self, other: &Self) -> bool {
        self.0.fieldwise() == other.0.fieldwise()
    }
}

fn opaque() -> String {
    "opaque".to_owned()
}

fn cache() -> Cache {
    Cache(Span::new().minutes(5))
}

/// Where the agents' directories (`~/.claude`, `~/.codex`) are kept: directories of this
/// machine, or, where none is named, volumes of Docker's shared by the local environments.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mounts {
    pub claude: Option<PathBuf>,
    pub codex: Option<PathBuf>,
}

/// The first three numbers of a /24.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String")]
pub struct Subnet([u8; 3]);

impl TryFrom<String> for Subnet {
    type Error = String;

    fn try_from(text: String) -> Result<Self, String> {
        text.strip_suffix("/24")
            .and_then(|address| address.parse::<Ipv4Addr>().ok())
            .map(|address| address.octets())
            .filter(|octets| octets[3] == 0)
            .map(|[a, b, c, _]| Self([a, b, c]))
            .ok_or_else(|| format!("{text:?} is not a /24, such as 10.213.0.0/24"))
    }
}

impl std::fmt::Display for Subnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let [a, b, c] = self.0;
        write!(f, "{a}.{b}.{c}.0/24")
    }
}

/// One environment's share of the range and of the ports: a /28 whose first address is
/// Docker's, the second ProxyBox's and the third the environment's. The upper half is for
/// the other containers of a Compose project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    subnet: Subnet,
    index: u8,
}

impl Slot {
    fn address(self, host: u8) -> Ipv4Addr {
        let [a, b, c] = self.subnet.0;
        Ipv4Addr::new(a, b, c, self.index * 16 + host)
    }

    pub fn network(self) -> String {
        format!("{}/28", self.address(0))
    }

    pub fn gateway(self) -> Ipv4Addr {
        self.address(1)
    }

    pub fn proxybox(self) -> Ipv4Addr {
        self.address(2)
    }

    pub fn environment(self) -> Ipv4Addr {
        self.address(3)
    }

    /// Where Docker takes the addresses of containers that name none.
    pub fn others(self) -> String {
        format!("{}/29", self.address(8))
    }

    /// Every address that is the environment's: the /28 without Docker's and ProxyBox's.
    pub fn addresses(self) -> [String; 3] {
        [
            format!("{}/32", self.address(3)),
            format!("{}/30", self.address(4)),
            format!("{}/29", self.address(8)),
        ]
    }
}

impl Config {
    /// The configuration at `path`, or the defaults when there is no file.
    pub fn load(path: &Path) -> Result<Self, LocalError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|detail| LocalError::Config {
                path: path.to_owned(),
                detail,
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(LocalError::Read {
                path: path.to_owned(),
                source,
            }),
        }
    }

    fn parse(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|error| error.to_string())?;
        if config.ssh_port == 0 || config.ssh_port > u16::MAX - u16::from(SLOTS) {
            return Err(format!("ssh_port {} has no room", config.ssh_port));
        }
        for (name, secret) in &config.secrets {
            if secret.command.is_empty() {
                return Err(format!("[secrets.{name}] command is empty"));
            }
        }
        Ok(config)
    }

    pub fn slot(&self, index: u8) -> Slot {
        Slot {
            subnet: self.subnet,
            index,
        }
    }

    /// The port on this machine's loopback that leads to the SSH of slot `index`, which is
    /// the port ProxyBox listens on for it too.
    pub fn port(&self, index: u8) -> u16 {
        self.ssh_port + u16::from(index)
    }

    /// Every secret, the host's GitHub login (`gh auth token`) among them unless the
    /// configuration has a `github` of its own.
    pub fn all_secrets(&self) -> BTreeMap<String, SecretCommand> {
        let mut secrets = self.secrets.clone();
        secrets
            .entry("github".to_owned())
            .or_insert_with(|| SecretCommand {
                command: ["gh", "auth", "token"].map(str::to_owned).into(),
                kind: "github-token".to_owned(),
                cache: cache(),
            });
        secrets
    }
}

/// `path` with a leading `~/` as `home`.
pub fn expand(path: &Path, home: &Path) -> PathBuf {
    match path.strip_prefix("~") {
        Ok(rest) => home.join(rest),
        Err(_) => path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_nothing_said_the_hosts_github_login_is_the_one_secret() {
        let config = Config::parse("").unwrap();
        assert!(config.granted.contains(&"builtin:github".to_owned()));
        let secrets = config.all_secrets();
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets["github"].command, ["gh", "auth", "token"]);
        assert_eq!(secrets["github"].kind, "github-token");
    }

    #[test]
    fn a_secret_is_a_command_with_a_cache() {
        let config = Config::parse(
            "granted = [\"cloud\"]\n\
             [permission_sets.cloud]\ndomains = [\"storage.googleapis.com\"]\n\
             [secrets.gcloud]\ncommand = [\"gcloud\", \"auth\", \"print-access-token\"]\ncache = \"50m\"\n\
             [secrets.github]\ncommand = [\"pass\", \"github\"]\nkind = \"github-token\"\n",
        )
        .unwrap();
        assert_eq!(config.granted, ["cloud"]);
        assert!(config.permission_sets.contains_key("cloud"));
        let secrets = config.all_secrets();
        assert_eq!(
            secrets["gcloud"].cache,
            Cache(Span::new().minutes(50)),
            "{secrets:?}"
        );
        assert_eq!(secrets["gcloud"].kind, "opaque");
        assert_eq!(secrets["github"].command, ["pass", "github"]);
    }

    #[test]
    fn what_cannot_work_is_refused() {
        for (text, problem) in [
            ("grants = []", "unknown field"),
            ("[secrets.x]\ncommand = []", "[secrets.x] command is empty"),
            ("subnet = \"10.0.0.0/16\"", "is not a /24"),
            ("subnet = \"10.0.0.7/24\"", "is not a /24"),
            ("ssh_port = 65530", "has no room"),
        ] {
            let error = Config::parse(text).unwrap_err();
            assert!(error.contains(problem), "{text}: {error}");
        }
    }

    #[test]
    fn every_slot_has_addresses_and_a_port_of_its_own() {
        let config = Config::parse("subnet = \"192.168.77.0/24\"\nssh_port = 2300").unwrap();
        assert_eq!(config.subnet.to_string(), "192.168.77.0/24");
        let slot = config.slot(1);
        assert_eq!(slot.network(), "192.168.77.16/28");
        assert_eq!(slot.gateway().to_string(), "192.168.77.17");
        assert_eq!(slot.proxybox().to_string(), "192.168.77.18");
        assert_eq!(slot.environment().to_string(), "192.168.77.19");
        assert_eq!(slot.others(), "192.168.77.24/29");
        assert_eq!(
            slot.addresses(),
            ["192.168.77.19/32", "192.168.77.20/30", "192.168.77.24/29"]
        );
        assert_eq!(config.port(1), 2301);
        let last = config.slot(SLOTS - 1);
        assert_eq!(last.others(), "192.168.77.248/29");
    }

    #[test]
    fn a_tilde_is_the_home_directory() {
        let home = Path::new("/home/alice");
        assert_eq!(
            expand(Path::new("~/.claude"), home),
            Path::new("/home/alice/.claude")
        );
        assert_eq!(expand(Path::new("/srv/x"), home), Path::new("/srv/x"));
    }
}
