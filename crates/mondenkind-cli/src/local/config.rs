//! What the user says about their local environments (`~/.config/mondenkind/local.toml`),
//! and what holds when they say nothing:
//!
//! ```toml
//! # What every environment may reach from the start, in place of the list below.
//! granted = ["builtin:github", "builtin:claude-code", "builtin:node", "cloud"]
//! # What an environment may ask for by name, besides single domains and the like.
//! requestable = ["builtin:rust"]
//! # A GitHub Enterprise Server every environment reaches, with the login `gh` has for it
//! # here (`gh auth token --hostname`), and at the address it has here.
//! github_enterprise = "ghe.example.com"
//! # A script of this machine's that every environment runs as its user once it is up.
//! provision = "~/.config/mondenkind/provision.sh"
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
//!
//! # Installed with mise into the default image, the one of repositories without a
//! # devcontainer.json, as mise.toml's [tools] has them.
//! [tools]
//! "npm:@google/gemini-cli" = "latest"
//! go = "1.25"
//! ```
//!
//! The file is the user's alone: an agent that may write to a repository would otherwise
//! decide what it is allowed. A repository brings sets of its own in another file, which gives
//! nothing until the user trusts it ([`super::repository`]).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use jiff::{SignedDuration, Span, SpanRelativeTo};
use serde::Deserialize;

use super::LocalError;
use super::state::Paths;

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
/// The name of the set `github_enterprise` makes, and of its secret.
pub const GITHUB_ENTERPRISE: &str = "github-enterprise";
/// The MTUs `mtu` may be: from the least every IPv4 host takes in whole to Ethernet's, beyond
/// which no way to the internet goes.
const MTUS: std::ops::RangeInclusive<u16> = 576..=1500;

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
    /// Tools installed with mise into the image built here, by name with their versions, as
    /// `[tools]` of a `mise.toml` has them: an agent the image does not have, say.
    pub tools: toml::Table,
    /// ProxyBox's image, instead of the release of this CLI's version.
    pub proxybox_image: Option<String>,
    /// The first of the ports on this machine's loopback that lead to the environments' SSH,
    /// one per environment.
    pub ssh_port: u16,
    /// The range the environments' networks are cut out of: a /24 nothing else here uses.
    pub subnet: Subnet,
    /// The MTU of ProxyBox's network to the outside, which every connection of the
    /// environments' goes out over, ProxyBox ending theirs and making its own. Within the
    /// smallest on the way out: with a larger one, the first handshake with a host stalls
    /// wherever path-MTU discovery has to find it.
    pub mtu: u16,
    /// The host name of a GitHub Enterprise Server that every environment reaches, with the
    /// token `gh` has for it here.
    pub github_enterprise: Option<String>,
    /// A script of this machine's that every environment runs as its user once it is up: the
    /// user's git configuration, say, which no repository brings.
    pub provision: Option<PathBuf>,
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
            tools: toml::Table::new(),
            proxybox_image: None,
            ssh_port: 2200,
            subnet: Subnet([10, 213, 0]),
            mtu: 1280,
            github_enterprise: None,
            provision: None,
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

impl Cache {
    /// Whether ProxyBox takes it: one it refused would be supplied over and over.
    fn check(self) -> Result<(), &'static str> {
        /// The longest ProxyBox takes: a thousand years.
        const LONGEST: SignedDuration = SignedDuration::from_hours(1000 * 8766);

        match self.0.to_duration(SpanRelativeTo::days_are_24_hours()) {
            Err(_) => Err("may be of weeks, days, hours and less, and not of months or years"),
            Ok(duration) if !duration.is_positive() => Err("must be longer than nothing"),
            Ok(duration) if duration > LONGEST => Err("is longer than 1000 years"),
            Ok(_) => Ok(()),
        }
    }
}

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

impl Subnet {
    /// Whether `address` is in this /24.
    pub fn contains(self, address: Ipv4Addr) -> bool {
        address.octets()[..3] == self.0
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
    /// The configuration at `path`, or the defaults when there is no file, and the text it
    /// was read from.
    pub fn read(path: &Path) -> Result<(Self, String), LocalError> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(source) => {
                return Err(LocalError::Read {
                    path: path.to_owned(),
                    source,
                });
            }
        };
        let config = Self::parse(&text).map_err(|detail| LocalError::Config {
            path: path.to_owned(),
            detail,
        })?;
        Ok((config, text))
    }

    /// The configuration the last `up` applied, whatever the user's file says since: what is
    /// in force, and what everything but `up` goes by. Where a secret goes and the command it
    /// comes from belong together, and only `up` changes both. Before any `up` got so far, the
    /// user's file.
    pub fn applied(paths: &Paths) -> Result<Self, LocalError> {
        let applied = paths.applied();
        let path = if applied.exists() {
            &applied
        } else {
            &paths.config
        };
        Self::read(path).map(|(config, _)| config)
    }

    fn parse(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|error| error.to_string())?;
        if config.ssh_port == 0 || config.ssh_port > u16::MAX - u16::from(SLOTS) {
            return Err(format!("ssh_port {} has no room", config.ssh_port));
        }
        if !MTUS.contains(&config.mtu) {
            return Err(format!(
                "mtu {} is out of range; {} to {}",
                config.mtu,
                MTUS.start(),
                MTUS.end()
            ));
        }
        // Relative, it would be another file in every directory `up` is run in.
        if let Some(path) = &config.provision
            && !path.is_absolute()
            && !path.starts_with("~")
        {
            return Err(format!(
                "provision {path:?} is a path from where `up` is run: start it with / or ~/",
                path = path.display().to_string()
            ));
        }
        for (name, secret) in &config.secrets {
            if secret.command.is_empty() {
                return Err(format!("[secrets.{name}] command is empty"));
            }
            secret
                .cache
                .check()
                .map_err(|wrong| format!("[secrets.{name}] cache {wrong}"))?;
        }
        if config.image.is_some() && !config.tools.is_empty() {
            return Err(
                "[tools] are installed into the image built here, which image replaces: install them into yours, or remove image".to_owned(),
            );
        }
        if let Some(host) = &config.github_enterprise {
            if !is_host_name(host) {
                return Err(format!(
                    "github_enterprise {host:?} is not a host name, such as ghe.example.com"
                ));
            }
            if host == "github.com" || host.ends_with(".ghe.com") {
                return Err(format!(
                    "github_enterprise {host:?} is not a GitHub Enterprise Server of its own"
                ));
            }
            if config.permission_sets.contains_key(GITHUB_ENTERPRISE) {
                return Err(format!(
                    "[permission_sets.{GITHUB_ENTERPRISE}] is the set github_enterprise makes: name yours otherwise"
                ));
            }
            // Its variables would stand over those of github_enterprise's set, as the first
            // set to declare one gives its value: `GH_HOST` among them, which takes every
            // repository's `gh` to the server.
            if let Some(name) = config
                .permission_sets
                .iter()
                .find(|(_, set)| includes_github_enterprise(set, host))
                .map(|(name, _)| name)
            {
                return Err(format!(
                    "[permission_sets.{name}] includes builtin:github-enterprise for {host}, which github_enterprise grants already: remove that set, and {name:?} from granted"
                ));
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

    /// Every secret, the host's GitHub login among them unless the configuration has a
    /// `github` of its own, and so the login for `github_enterprise`. Each is asked for by its
    /// host: alone, `gh auth token` answers for whatever host `gh` takes by default, which is
    /// a GitHub Enterprise Server where that is all it is logged in to, or `GH_HOST` says so,
    /// and its token is not to go to github.com.
    pub fn all_secrets(&self) -> BTreeMap<String, SecretCommand> {
        let mut secrets = self.secrets.clone();
        let login = |host: &str| SecretCommand {
            command: ["gh", "auth", "token", "--hostname", host]
                .map(str::to_owned)
                .into(),
            kind: "github-token".to_owned(),
            cache: cache(),
        };
        secrets
            .entry("github".to_owned())
            .or_insert_with(|| login("github.com"));
        if let Some(host) = &self.github_enterprise {
            secrets
                .entry(GITHUB_ENTERPRISE.to_owned())
                .or_insert_with(|| login(host));
        }
        secrets
    }

    /// `[tools]` as mise's global configuration has them, for the image built here; nothing
    /// where there are none.
    pub fn mise_config(&self) -> String {
        if self.tools.is_empty() {
            return String::new();
        }
        let config =
            toml::Table::from_iter([("tools".to_owned(), toml::Value::Table(self.tools.clone()))]);
        toml::to_string(&config).expect("a table is TOML")
    }

    /// The sets every environment holds: `granted`, and the one `github_enterprise` makes.
    pub fn all_granted(&self) -> Vec<String> {
        let mut granted = self.granted.clone();
        if self.github_enterprise.is_some() {
            granted.push(GITHUB_ENTERPRISE.to_owned());
        }
        granted
    }

    /// The sets of the user's own, and the one `github_enterprise` makes: ProxyBox's
    /// `builtin:github-enterprise` for the host, without its `GH_HOST`, with which `gh` would
    /// take the server for every repository, github.com's too. `gh` knows the server from its
    /// configuration instead ([`super::inside::settle`]).
    pub fn all_permission_sets(&self) -> toml::Table {
        let mut sets = self.permission_sets.clone();
        if let Some(host) = &self.github_enterprise {
            let set: toml::Table = toml::from_str(&format!(
                "description = \"{host}, GitHub Enterprise Server, with your login\"\n\
                 includes = [{{ set = \"builtin:github-enterprise\", with = {{ host = \"{host}\" }} }}]\n\
                 env = {{ GH_HOST = \"\" }}\n"
            ))
            .expect("the set is TOML");
            sets.insert(GITHUB_ENTERPRISE.to_owned(), toml::Value::Table(set));
        }
        sets
    }
}

/// Whether a permission set of the user's includes `builtin:github-enterprise` for `host`.
fn includes_github_enterprise(set: &toml::Value, host: &str) -> bool {
    let Some(includes) = set.get("includes").and_then(toml::Value::as_array) else {
        return false;
    };
    includes.iter().any(|include| {
        include.get("set").and_then(toml::Value::as_str) == Some("builtin:github-enterprise")
            && include
                .get("with")
                .and_then(|with| with.get("host"))
                .and_then(toml::Value::as_str)
                .is_some_and(|theirs| theirs.eq_ignore_ascii_case(host))
    })
}

/// Whether `text` is a host name as DNS has them: labels of letters, digits and hyphens,
/// lowercase, at least two.
fn is_host_name(text: &str) -> bool {
    let labels: Vec<&str> = text.split('.').collect();
    labels.len() >= 2
        && text.len() <= 253
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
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
        assert_eq!(
            secrets["github"].command,
            ["gh", "auth", "token", "--hostname", "github.com"]
        );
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
    fn what_up_applied_holds_whatever_the_users_file_says_since() {
        let dir = std::env::temp_dir().join(format!("mondenkind-conf-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths {
            home: dir.clone(),
            state: dir.clone(),
            config: dir.join("local.toml"),
        };
        let says = |command: &str| format!("[secrets.x]\ncommand = [\"{command}\"]\n");
        let applied = || {
            Config::applied(&paths).unwrap().secrets["x"]
                .command
                .clone()
        };

        std::fs::write(&paths.config, says("first")).unwrap();
        assert_eq!(applied(), ["first"], "nothing was applied yet");
        let (_, text) = Config::read(&paths.config).unwrap();
        std::fs::write(paths.applied(), text).unwrap();
        std::fs::write(&paths.config, says("second")).unwrap();
        assert_eq!(applied(), ["first"]);
        // Not even when it cannot be read.
        std::fs::write(&paths.config, "grants = []").unwrap();
        assert_eq!(applied(), ["first"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_github_enterprise_server_is_its_host_name_and_the_login_gh_has_for_it() {
        let config = Config::parse("github_enterprise = \"ghe.example.com\"\n").unwrap();
        let secrets = config.all_secrets();
        assert_eq!(
            secrets[GITHUB_ENTERPRISE].command,
            ["gh", "auth", "token", "--hostname", "ghe.example.com"]
        );
        assert_eq!(secrets[GITHUB_ENTERPRISE].kind, "github-token");
        assert_eq!(
            secrets["github"].command,
            ["gh", "auth", "token", "--hostname", "github.com"]
        );
        let granted = config.all_granted();
        assert_eq!(granted.last().map(String::as_str), Some(GITHUB_ENTERPRISE));
        assert!(granted.contains(&"builtin:github".to_owned()));
        let set = &config.all_permission_sets()[GITHUB_ENTERPRISE];
        assert_eq!(
            set["includes"][0]["set"].as_str(),
            Some("builtin:github-enterprise")
        );
        assert_eq!(
            set["includes"][0]["with"]["host"].as_str(),
            Some("ghe.example.com")
        );
        assert_eq!(set["env"]["GH_HOST"].as_str(), Some(""));

        // A login of the user's own stands.
        let config = Config::parse(
            "github_enterprise = \"ghe.example.com\"\n\
             [secrets.github-enterprise]\ncommand = [\"pass\", \"ghe\"]\n",
        )
        .unwrap();
        assert_eq!(
            config.all_secrets()[GITHUB_ENTERPRISE].command,
            ["pass", "ghe"]
        );
        // Without one, nothing of it.
        let config = Config::parse("").unwrap();
        assert!(!config.all_secrets().contains_key(GITHUB_ENTERPRISE));
        assert!(!config.all_granted().contains(&GITHUB_ENTERPRISE.to_owned()));
        assert!(config.all_permission_sets().is_empty());
    }

    #[test]
    fn what_cannot_work_is_refused() {
        for (text, problem) in [
            ("grants = []", "unknown field"),
            ("[secrets.x]\ncommand = []", "[secrets.x] command is empty"),
            (
                "[secrets.x]\ncommand = [\"x\"]\ncache = \"0s\"",
                "[secrets.x] cache must be longer than nothing",
            ),
            (
                "[secrets.x]\ncommand = [\"x\"]\ncache = \"-5m\"",
                "must be longer than nothing",
            ),
            (
                "[secrets.x]\ncommand = [\"x\"]\ncache = \"1mo\"",
                "not of months",
            ),
            (
                "[secrets.x]\ncommand = [\"x\"]\ncache = \"9000000h\"",
                "longer than 1000 years",
            ),
            ("subnet = \"10.0.0.0/16\"", "is not a /24"),
            ("provision = \"provision.sh\"", "start it with / or ~/"),
            (
                "provision = \"~alice/provision.sh\"",
                "start it with / or ~/",
            ),
            ("subnet = \"10.0.0.7/24\"", "is not a /24"),
            ("ssh_port = 65530", "has no room"),
            ("mtu = 575", "mtu 575 is out of range; 576 to 1500"),
            ("mtu = 1501", "mtu 1501 is out of range"),
            ("mtu = 0", "out of range"),
            ("mtu = 70000", "invalid value"),
            (
                "github_enterprise = \"https://ghe.example.com\"",
                "is not a host name",
            ),
            (
                "github_enterprise = \"GHE.example.com\"",
                "is not a host name",
            ),
            ("github_enterprise = \"ghe\"", "is not a host name"),
            (
                "github_enterprise = \"github.com\"",
                "not a GitHub Enterprise Server",
            ),
            (
                "github_enterprise = \"acme.ghe.com\"",
                "not a GitHub Enterprise Server",
            ),
            (
                "github_enterprise = \"ghe.example.com\"\n[permission_sets.github-enterprise]\ndomains = []",
                "name yours otherwise",
            ),
            (
                "github_enterprise = \"ghe.example.com\"\ngranted = [\"ghe\"]\n\
                 [permission_sets.ghe]\n\
                 includes = [{ set = \"builtin:github-enterprise\", with = { host = \"GHE.example.com\" } }]\n",
                "[permission_sets.ghe] includes builtin:github-enterprise for ghe.example.com",
            ),
            (
                "image = \"ubuntu:24.04\"\n[tools]\nnode = \"22\"\n",
                "[tools] are installed into the image built here, which image replaces",
            ),
        ] {
            let error = Config::parse(text).unwrap_err();
            assert!(error.contains(problem), "{text}: {error}");
        }
        // Another server's, or without github_enterprise, a set of the user's stands.
        for text in [
            "github_enterprise = \"ghe.example.com\"\n\
             [permission_sets.other]\n\
             includes = [{ set = \"builtin:github-enterprise\", with = { host = \"git.example.org\" } }]\n",
            "[permission_sets.ghe]\n\
             includes = [{ set = \"builtin:github-enterprise\", with = { host = \"ghe.example.com\" } }]\n",
        ] {
            assert!(Config::parse(text).is_ok(), "{text}");
        }
    }

    #[test]
    fn tools_are_mises_global_configuration() {
        assert_eq!(Config::parse("").unwrap().mise_config(), "");
        // An image of the user's own goes without them.
        assert!(Config::parse("image = \"ubuntu:24.04\"\n[tools]\n").is_ok());
        let config = Config::parse(
            "[tools]\n\"npm:@google/gemini-cli\" = \"latest\"\n\
             go = \"1.25\"\n\
             python = [\"3.13\", \"3.12\"]\n\
             ripgrep = { version = \"14\", os = [\"linux\"] }\n",
        )
        .unwrap();
        let mise: toml::Table = toml::from_str(&config.mise_config()).unwrap();
        assert_eq!(mise.keys().collect::<Vec<_>>(), ["tools"]);
        assert_eq!(mise["tools"].as_table(), Some(&config.tools));
        assert_eq!(
            mise["tools"]["npm:@google/gemini-cli"].as_str(),
            Some("latest")
        );
        assert_eq!(mise["tools"]["ripgrep"]["os"][0].as_str(), Some("linux"));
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
    fn proxybox_goes_out_with_1280_unless_told_another_mtu() {
        assert_eq!(Config::parse("").unwrap().mtu, 1280);
        for mtu in [576, 1200, 1500] {
            assert_eq!(Config::parse(&format!("mtu = {mtu}")).unwrap().mtu, mtu);
        }
    }

    #[test]
    fn the_script_every_environment_runs_is_a_file_of_this_machines() {
        assert_eq!(Config::parse("").unwrap().provision, None);
        for path in ["~/.config/mondenkind/provision.sh", "/srv/provision.sh"] {
            let config = Config::parse(&format!("provision = {path:?}")).unwrap();
            assert_eq!(config.provision.as_deref(), Some(Path::new(path)));
        }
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
