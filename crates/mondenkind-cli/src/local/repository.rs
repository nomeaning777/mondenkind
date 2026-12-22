//! What a repository says its own environment needs, in `.mondenkind/local.toml`: permission
//! sets of its own, and which of them, and of ProxyBox's built-in ones, the environment holds
//! from the start or may ask for.
//!
//! ```toml
//! # What the environment holds from the start, besides what every environment holds.
//! granted = ["docs", "builtin:bazel"]
//! # What may be asked for by name.
//! requestable = ["deploy"]
//!
//! # Sets of the repository's own, written as in ProxyBox's definitions (docs/sandbox.md).
//! [permission_sets.docs]
//! domains = ["docs.example.com"]
//!
//! [permission_sets.deploy]
//! domains = ["api.example.com"]
//! secrets = ["example"] # the user's, from [secrets.example] of their own local.toml
//! inject = [{ secret = "example", domain = "api.example.com", header = "Authorization", format = "Bearer {value}" }]
//! ```
//!
//! Whoever may write to the repository may write the file: an agent in the environment, the
//! author of a branch that is checked out. So it gives nothing by being there. It is used as
//! the user trusted it with `mondenkind local trust`, which shows what it asks for, and only
//! so: a file that is new, or changed by a single byte since, is left out until it is trusted
//! again. What was trusted is kept on this machine, outside every environment, by the
//! directory the environment is made for: another repository with the same file gets nothing
//! by it.
//!
//! The file says less than the user's own:
//!
//! - no secrets, which are commands run on this machine: its sets use the user's, by name;
//! - nothing of the machine's: mounts, images, ports, the subnet, a GitHub Enterprise Server;
//! - nothing of the user's sets: a name is a set of the file's, or a built-in one.
//!
//! It adds, and takes nothing away: what the user's configuration gives every environment
//! holds as well, and comes first where both grant a set that gives the same environment
//! variable or git configuration. Its sets are ProxyBox's under the environment's name (`app--docs`), so that
//! those of two repositories and the user's never meet. What it grants is chosen for its
//! environment alone (ProxyBox's selectable sets). What it makes requestable, and what it
//! grants, any local environment may ask for, as ProxyBox offers sets to ask for by owner and
//! the local environments have one; each is granted when the user approves it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::Digest;
use toml::Value;

use super::LocalError;
use super::config::Config;
use super::state::{self, Environment, Paths};

/// Where a repository has the file, below the directory its environment is made for.
pub const FILE: &str = ".mondenkind/local.toml";
/// Between an environment's name and the name of a set of its repository's, in the name
/// ProxyBox knows the set by. An environment's name has single hyphens alone, so the sets of
/// two environments never have the same name.
const SEPARATOR: &str = "--";
/// What the names of ProxyBox's own sets start with.
const BUILTIN: &str = "builtin:";
/// The longest name of a set ProxyBox takes.
const NAME_LIMIT: usize = 64;
/// What only the user's configuration says: the machine's, and commands run on it.
const USERS_ALONE: [&str; 8] = [
    "secrets",
    "mounts",
    "image",
    "proxybox_image",
    "ssh_port",
    "subnet",
    "github_enterprise",
    "devcontainer_features",
];

/// What a repository asks for its environment.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Repository {
    /// Sets the environment holds from the start: the file's own, or built-in ones.
    pub granted: Vec<String>,
    /// Sets that may be asked for by name: the file's own, or built-in ones.
    pub requestable: Vec<String>,
    /// Sets of the file's own, as ProxyBox's definitions have them, which checks them.
    pub permission_sets: toml::Table,
}

impl Repository {
    /// What `text` asks for, or what is wrong with it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let table: toml::Table = toml::from_str(text).map_err(|error| error.to_string())?;
        if let Some(key) = USERS_ALONE.iter().find(|key| table.contains_key(**key)) {
            return Err(format!(
                "{key} is not for a repository to say: it is yours alone, in ~/.config/mondenkind/local.toml"
            ));
        }
        let repository: Self = toml::from_str(text).map_err(|error| error.to_string())?;
        for (name, set) in &repository.permission_sets {
            if !is_name(name) {
                return Err(format!(
                    "[permission_sets.{name}]: a set's name is of a-z, 0-9 and - between them"
                ));
            }
            let Some(set) = set.as_table() else {
                return Err(format!("permission_sets.{name} is no table"));
            };
            for include in set
                .get("includes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let named = include
                    .as_str()
                    .or_else(|| include.get("set").and_then(Value::as_str));
                if let Some(named) = named {
                    repository
                        .knows(named)
                        .map_err(|wrong| format!("[permission_sets.{name}] includes {wrong}"))?;
                }
            }
        }
        for (list, names) in [
            ("granted", &repository.granted),
            ("requestable", &repository.requestable),
        ] {
            for named in names {
                repository
                    .knows(named)
                    .map_err(|wrong| format!("{list} names {wrong}"))?;
            }
        }
        Ok(repository)
    }

    /// Whether a set the file names is one it may name: its own, or a built-in one.
    fn knows(&self, name: &str) -> Result<(), String> {
        if name.starts_with(BUILTIN) || self.permission_sets.contains_key(name) {
            Ok(())
        } else {
            Err(format!(
                "{name:?}, which is neither a set of the file's nor a built-in one (builtin:<name>)"
            ))
        }
    }

    /// Its sets by the names ProxyBox knows them by in `environment`, with the sets they
    /// include named alike.
    pub fn permission_sets(&self, environment: &str) -> toml::Table {
        self.permission_sets
            .iter()
            .map(|(name, set)| {
                let mut set = set.clone();
                if let Some(includes) = set.get_mut("includes").and_then(Value::as_array_mut) {
                    for include in includes {
                        let named = match include {
                            Value::String(named) => Some(named),
                            Value::Table(include) => match include.get_mut("set") {
                                Some(Value::String(named)) => Some(named),
                                _ => None,
                            },
                            _ => None,
                        };
                        if let Some(named) = named {
                            *named = name_in(environment, named);
                        }
                    }
                }
                (name_in(environment, name), set)
            })
            .collect()
    }

    /// What `environment` holds from the start, by ProxyBox's names.
    pub fn granted(&self, environment: &str) -> Vec<String> {
        self.granted
            .iter()
            .map(|name| name_in(environment, name))
            .collect()
    }

    /// What may be asked for, by ProxyBox's names.
    pub fn requestable(&self, environment: &str) -> Vec<String> {
        self.requestable
            .iter()
            .map(|name| name_in(environment, name))
            .collect()
    }

    /// The user's secrets its sets name in `secrets`, each with the sets that do.
    pub fn secrets(&self) -> BTreeMap<String, Vec<String>> {
        let mut secrets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (name, set) in &self.permission_sets {
            for entry in set
                .get("secrets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let secret = entry
                    .as_str()
                    .or_else(|| entry.get("name").and_then(Value::as_str));
                if let Some(secret) = secret {
                    secrets
                        .entry(secret.to_owned())
                        .or_default()
                        .push(name.clone());
                }
            }
        }
        secrets
    }

    /// Whether ProxyBox takes the names its sets get in `environment`.
    fn check_names(&self, environment: &str) -> Result<(), String> {
        for name in self.permission_sets.keys() {
            let full = name_in(environment, name);
            if full.len() > NAME_LIMIT {
                return Err(format!(
                    "[permission_sets.{name}]: the environment {environment} knows it as {full}, which is longer than ProxyBox takes ({NAME_LIMIT}): name it shorter"
                ));
            }
        }
        Ok(())
    }
}

/// The name ProxyBox knows the set `name` of a repository's by in `environment`.
fn name_in(environment: &str, name: &str) -> String {
    if name.starts_with(BUILTIN) {
        name.to_owned()
    } else {
        format!("{environment}{SEPARATOR}{name}")
    }
}

/// Whether `text` is a name ProxyBox takes for a set of its definitions' own.
fn is_name(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && !text.ends_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Refuses what ProxyBox would know two ways: a set of the user's own with the name a set of a
/// repository's has in its environment, and names it would not take.
pub fn check(config: &Config, environments: &[Environment]) -> Result<(), LocalError> {
    let users = config.all_permission_sets();
    for environment in environments {
        let Some(repository) = &environment.repository else {
            continue;
        };
        repository
            .check_names(&environment.name)
            .map_err(|detail| LocalError::Config {
                path: environment.workspace.join(FILE),
                detail,
            })?;
        if let Some(name) = repository
            .permission_sets(&environment.name)
            .keys()
            .find(|name| users.contains_key(*name))
        {
            return Err(LocalError::SetClash {
                name: name.clone(),
                environment: environment.name.clone(),
            });
        }
    }
    Ok(())
}

/// What the repository at `workspace` gives its environment.
#[derive(Debug, PartialEq)]
pub enum Found {
    /// It has no file.
    Nothing,
    /// The file, as the user trusted it.
    Trusted(Repository),
    /// A file the user has not trusted; `changed` where they trusted another one there.
    Untrusted { changed: bool },
}

/// Looks for the file of the repository at `workspace`, and whether the user trusted it as it
/// is now.
pub fn find(paths: &Paths, workspace: &Path) -> Result<Found, LocalError> {
    let Some(text) = read(workspace)? else {
        return Ok(Found::Nothing);
    };
    match load(paths)?.get(workspace) {
        Some(digest) if *digest == digest_of(&text) => Repository::parse(&text)
            .map(Found::Trusted)
            .map_err(|detail| LocalError::Config {
                path: workspace.join(FILE),
                detail,
            }),
        Some(_) => Ok(Found::Untrusted { changed: true }),
        None => Ok(Found::Untrusted { changed: false }),
    }
}

/// `mondenkind local trust`: shows what the file of the repository at `workspace` asks for
/// and, where the user agrees, or said so before with `yes`, uses it as it is now.
pub fn trust(
    paths: &Paths,
    config: &Config,
    workspace: &Path,
    yes: bool,
) -> Result<(), LocalError> {
    let path = workspace.join(FILE);
    let text =
        read(workspace)?.ok_or_else(|| LocalError::NoRepositoryFile(workspace.to_owned()))?;
    let repository = Repository::parse(&text).map_err(|detail| LocalError::Config {
        path: path.clone(),
        detail,
    })?;
    print!("{}", render(&repository, config, workspace));
    if !yes && !ask()? {
        println!("left out: {} gives the environment nothing", path.display());
        return Ok(());
    }
    record(paths, workspace, Some(&text))?;
    println!(
        "trusted {} as it is now; `mondenkind local up` applies it",
        path.display()
    );
    Ok(())
}

/// `mondenkind local trust --forget`: the file gives the environment nothing from the next
/// `up` on.
pub fn forget(paths: &Paths, workspace: &Path) -> Result<(), LocalError> {
    let path = workspace.join(FILE);
    if record(paths, workspace, None)? {
        println!(
            "{} is left out from the next `mondenkind local up` on",
            path.display()
        );
    } else {
        println!("{} was not trusted", path.display());
    }
    Ok(())
}

/// What the user is shown before they trust the file: what it asks for, as it was read, and
/// the secrets of theirs it uses. Nothing of the file's reaches the terminal as it was written
/// ([`crate::user::printable`]): it is written again from what was read, without the
/// comments, and with every character that could move the cursor or hide text as an escape.
fn render(repository: &Repository, config: &Config, workspace: &Path) -> String {
    let mut out = format!(
        "{FILE} asks this for the environment of {}:\n\n",
        workspace.display()
    );
    let written = toml::to_string_pretty(repository).expect("TOML read is TOML");
    for line in written.lines() {
        out.push_str(&format!("  {}\n", crate::user::printable(line)));
    }
    let secrets = repository.secrets();
    if !secrets.is_empty() {
        let yours = config.all_secrets();
        out.push_str("\nIts sets use these secrets of yours, wherever they say:\n");
        for (secret, sets) in &secrets {
            let missing = if yours.contains_key(secret) {
                ""
            } else {
                " (not in ~/.config/mondenkind/local.toml)"
            };
            out.push_str(&format!(
                "  {} in {}{missing}\n",
                crate::user::printable(secret),
                crate::user::printable(&sets.join(", "))
            ));
        }
    }
    out.push_str(
        "\nAnyone who may write to the repository may have written it, an agent working there too.\n",
    );
    out
}

/// Whether the user agrees, asked in the terminal.
fn ask() -> Result<bool, LocalError> {
    if !std::io::stdin().is_terminal() {
        return Err(LocalError::NotAsked);
    }
    eprint!("Use it? [y/N] ");
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|source| LocalError::Read {
            path: PathBuf::from("standard input"),
            source,
        })?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// The file of the repository at `workspace` as it is now; none where there is none.
fn read(workspace: &Path) -> Result<Option<String>, LocalError> {
    let path = workspace.join(FILE);
    match std::fs::read(&path) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| LocalError::Config {
                path,
                detail: "is not UTF-8".to_owned(),
            }),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(source) => Err(LocalError::Read { path, source }),
    }
}

fn digest_of(text: &str) -> String {
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Where the files the user trusted are written down: the digest of each, by the directory
/// its environment is made for.
fn records(paths: &Paths) -> PathBuf {
    paths.state.join("trusted.json")
}

fn load(paths: &Paths) -> Result<BTreeMap<PathBuf, String>, LocalError> {
    let path = records(paths);
    match std::fs::read(&path) {
        Ok(text) => serde_json::from_slice(&text).map_err(|error| LocalError::Read {
            path,
            source: error.into(),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(source) => Err(LocalError::Read { path, source }),
    }
}

/// Writes down that the user trusts `text` at `workspace`, or, with none, nothing there any
/// more. Returns whether something was trusted there before.
fn record(paths: &Paths, workspace: &Path, text: Option<&str>) -> Result<bool, LocalError> {
    let lock = state::open_lock(&paths.state.join("trusted.lock"))?;
    lock.lock().map_err(|source| LocalError::Write {
        path: paths.state.join("trusted.lock"),
        source,
    })?;
    let mut trusted = load(paths)?;
    let before = match text {
        Some(text) => trusted.insert(workspace.to_owned(), digest_of(text)),
        None => trusted.remove(workspace),
    };
    let text = serde_json::to_vec_pretty(&trusted)?;
    state::write(&records(paths), &text)?;
    Ok(before.is_some())
}

/// The secrets the sets of `repository` use that the user's configuration does not have.
pub fn missing_secrets(repository: &Repository, config: &Config) -> BTreeSet<String> {
    let yours = config.all_secrets();
    repository
        .secrets()
        .into_keys()
        .filter(|secret| !yours.contains_key(secret))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "granted = [\"docs\", \"builtin:bazel\"]\n\
        requestable = [\"deploy\"]\n\
        [permission_sets.docs]\n\
        domains = [\"docs.example.com\"]\n\
        [permission_sets.deploy]\n\
        includes = [\"docs\", { set = \"builtin:github\", with = { token = \"github\" } }]\n\
        domains = [\"api.example.com\"]\n\
        secrets = [\"example\", { name = \"other\" }]\n";

    fn paths() -> (PathBuf, Paths) {
        let dir = std::env::temp_dir().join(format!("mondenkind-repo-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = Paths {
            home: dir.clone(),
            state: dir.clone(),
            config: dir.join("local.toml"),
        };
        (dir, paths)
    }

    fn write_file(workspace: &Path, text: &str) {
        std::fs::create_dir_all(workspace.join(".mondenkind")).unwrap();
        std::fs::write(workspace.join(FILE), text).unwrap();
    }

    #[test]
    fn a_repositorys_sets_are_known_by_its_environments_name() {
        let repository = Repository::parse(EXAMPLE).unwrap();
        assert_eq!(repository.granted("app"), ["app--docs", "builtin:bazel"]);
        assert_eq!(repository.requestable("app"), ["app--deploy"]);
        let sets = repository.permission_sets("app");
        assert_eq!(
            sets.keys().collect::<Vec<_>>(),
            ["app--deploy", "app--docs"]
        );
        let includes = sets["app--deploy"]["includes"].as_array().unwrap();
        assert_eq!(includes[0].as_str(), Some("app--docs"));
        assert_eq!(includes[1]["set"].as_str(), Some("builtin:github"));
        assert_eq!(includes[1]["with"]["token"].as_str(), Some("github"));
        assert_eq!(
            sets["app--docs"]["domains"][0].as_str(),
            Some("docs.example.com")
        );
        assert_eq!(
            repository.secrets(),
            BTreeMap::from([
                ("example".to_owned(), vec!["deploy".to_owned()]),
                ("other".to_owned(), vec!["deploy".to_owned()]),
            ])
        );
    }

    #[test]
    fn what_up_applied_is_kept_with_the_environment_as_it_was() {
        let text = format!(
            "{EXAMPLE}\
             max_request_duration = \"8h\"\n\
             tcp = [{{ domain = \"db.example.com\", ports = [5432, \"6000-6010\"] }}]\n\
             [[permission_sets.deploy.ssh]]\n\
             secret = \"key\"\nhost = \"git.example.com\"\nhost_keys = [\"ssh-ed25519 AAAA\"]\n\
             users = [\"git\"]\nany_client = true\n"
        );
        let mut environment = Environment::new("app", 0, "/src/app".into());
        environment.repository = Some(Repository::parse(&text).unwrap());
        let saved = serde_json::to_vec(&[&environment]).unwrap();
        let loaded: Vec<Environment> = serde_json::from_slice(&saved).unwrap();
        assert_eq!(loaded[0].repository, environment.repository);
        // An environment written down before there were repositories' sets has none.
        let earlier: Vec<Environment> =
            serde_json::from_str(r#"[{"name": "app", "slot": 0, "workspace": "/src/app"}]"#)
                .unwrap();
        assert_eq!(earlier[0].repository, None);
    }

    #[test]
    fn a_repository_says_nothing_of_the_users_alone() {
        for (text, problem) in [
            (
                "[secrets.x]\ncommand = [\"sh\"]\n",
                "secrets is not for a repository to say",
            ),
            (
                "[mounts]\nclaude = \"~/.claude\"\n",
                "mounts is not for a repository",
            ),
            ("image = \"x\"\n", "image is not for a repository"),
            ("subnet = \"10.1.2.0/24\"\n", "subnet is not for"),
            (
                "github_enterprise = \"ghe.example.com\"\n",
                "is yours alone",
            ),
            ("grants = []\n", "unknown field"),
            (
                "granted = [\"mine\"]\n",
                "granted names \"mine\", which is neither",
            ),
            ("requestable = [\"x\"]\n", "requestable names \"x\""),
            (
                "[permission_sets.a]\nincludes = [\"cloud\"]\n",
                "[permission_sets.a] includes \"cloud\"",
            ),
            (
                "[permission_sets.a]\nincludes = [{ set = \"cloud\" }]\n",
                "[permission_sets.a] includes \"cloud\"",
            ),
            ("[permission_sets.Docs]\n", "a set's name is of a-z"),
            (
                "[permission_sets.\"builtin:x\"]\n",
                "a set's name is of a-z",
            ),
            (
                "permission_sets = { a = 1 }\n",
                "permission_sets.a is no table",
            ),
        ] {
            let error = Repository::parse(text).unwrap_err();
            assert!(error.contains(problem), "{text}: {error}");
        }
        assert_eq!(Repository::parse("").unwrap(), Repository::default());
    }

    #[test]
    fn a_name_too_long_for_proxybox_or_one_of_the_users_is_refused() {
        let environment = |name: &str, text: &str| {
            let mut environment = Environment::new(name, 0, format!("/src/{name}").into());
            environment.repository = Some(Repository::parse(text).unwrap());
            environment
        };
        let config = Config::default();
        // 32 is the longest name of an environment's.
        let long = format!("[permission_sets.{}]\n", "a".repeat(31));
        assert!(check(&config, &[environment("app", &long)]).is_ok());
        let error = check(&config, &[environment(&"b".repeat(32), &long)]).unwrap_err();
        assert!(
            error.to_string().contains("longer than ProxyBox takes"),
            "{error}"
        );

        let config: Config = toml::from_str("[permission_sets.app--docs]\n").unwrap();
        let error = check(&config, &[environment("app", "[permission_sets.docs]\n")]).unwrap_err();
        assert!(
            matches!(&error, LocalError::SetClash { name, environment } if name == "app--docs" && environment == "app"),
            "{error}"
        );
        assert!(check(&config, &[environment("web", "[permission_sets.docs]\n")]).is_ok());
    }

    #[test]
    fn a_file_is_used_as_it_was_trusted_and_nowhere_else() {
        let (dir, paths) = paths();
        let app = dir.join("app");
        let other = dir.join("other");
        std::fs::create_dir_all(&app).unwrap();
        assert_eq!(find(&paths, &app).unwrap(), Found::Nothing);

        write_file(&app, EXAMPLE);
        assert_eq!(
            find(&paths, &app).unwrap(),
            Found::Untrusted { changed: false }
        );
        assert!(!record(&paths, &app, Some(EXAMPLE)).unwrap());
        assert_eq!(
            find(&paths, &app).unwrap(),
            Found::Trusted(Repository::parse(EXAMPLE).unwrap())
        );

        // The same file elsewhere is not what was trusted.
        write_file(&other, EXAMPLE);
        assert_eq!(
            find(&paths, &other).unwrap(),
            Found::Untrusted { changed: false }
        );

        // Nor is it once it changed, by a comment even.
        write_file(&app, &format!("{EXAMPLE}# more\n"));
        assert_eq!(
            find(&paths, &app).unwrap(),
            Found::Untrusted { changed: true }
        );
        // What cannot be read gives nothing either, and is no error until it is trusted.
        write_file(&app, "granted = [");
        assert_eq!(
            find(&paths, &app).unwrap(),
            Found::Untrusted { changed: true }
        );

        write_file(&app, EXAMPLE);
        assert!(record(&paths, &app, None).unwrap());
        assert_eq!(
            find(&paths, &app).unwrap(),
            Found::Untrusted { changed: false }
        );
        assert!(!record(&paths, &app, None).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_is_shown_is_written_again_and_cannot_steer_the_terminal() {
        let text = "granted = [\"docs\"]\n\
            # a comment the user is not shown\n\
            [permission_sets.docs]\n\
            description = \"read\\u001b[2K\\u202e\"\n\
            domains = [\"docs.example.com\"]\n\
            secrets = [\"example\"]\n";
        let repository = Repository::parse(text).unwrap();
        let shown = render(&repository, &Config::default(), Path::new("/src/app"));
        assert!(!shown.contains('\u{1b}'), "{shown}");
        assert!(!shown.contains('\u{202e}'), "{shown}");
        assert!(!shown.contains("a comment"), "{shown}");
        assert!(shown.contains("docs.example.com"), "{shown}");
        assert!(
            shown.contains("example in docs (not in ~/.config/mondenkind/local.toml)"),
            "{shown}"
        );
        assert_eq!(
            missing_secrets(&repository, &Config::default()),
            BTreeSet::from(["example".to_owned()])
        );
        let config: Config = toml::from_str("[secrets.example]\ncommand = [\"x\"]\n").unwrap();
        assert!(missing_secrets(&repository, &config).is_empty());
    }
}
