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
//! again, and so is one that cannot be read. What was trusted is kept on this machine, outside
//! every environment unless one has it mounted (which `up` warns of), by the directory the
//! environment is made for: another repository with the same file gets nothing by it.
//!
//! What the definitions are made of is the file as the user trusted it, and only while they
//! do: every `up` and `down` leaves out what an environment was given by a file the user no
//! longer trusts as it was ([`still_trusted`]), whichever environment it is run for. A file
//! the user trusts is a version of its own, which its sets have the name of in theirs
//! ([`Applied::name`]): what was asked for and approved of one version's sets is not of
//! another's, so that an approval never comes to grant what the user did not see. `trust`
//! gives each version its name by chance ([`version`]): no file can be written to have the
//! name of another.
//!
//! What only ProxyBox finds wrong in a file, it refuses: the environment then goes without
//! it ([`apply`]), as with a file that cannot be read.
//!
//! The file says less than the user's own:
//!
//! - no secrets, which are commands run on this machine: its sets use the user's, by name;
//! - nothing of the machine's: mounts, images, ports, the subnet, a GitHub Enterprise Server;
//! - nothing of the user's sets: a name is a set of the file's, or a built-in one.
//!
//! It adds, and takes nothing away: what the user's configuration gives every environment
//! holds as well, and comes first where both grant a set that gives the same environment
//! variable or git configuration. Its sets are ProxyBox's under the environment's name and
//! the version's (`app--k7qm2xbd--docs`), so that those of two repositories, of two versions
//! and the user's never meet. What it grants
//! is chosen for its environment alone (ProxyBox's selectable sets). What it makes requestable,
//! and what it grants, any local environment may ask for, as ProxyBox offers sets to ask for by
//! owner and the local environments have one; each is granted when the user approves it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sha2::Digest;
use toml::Value;

use super::LocalError;
use super::config::Config;
use super::proxybox;
use super::state::{self, Environment, Paths};
use crate::client::{Client, ClientError};

/// Where a repository has the file, below the directory its environment is made for.
pub const FILE: &str = ".mondenkind/local.toml";
/// Between an environment's name, the version's and the name of a set of its repository's, in
/// the name ProxyBox knows the set by. An environment's name has single hyphens alone, and a
/// version's none, so the sets of two environments, or of two versions, never have the same
/// name.
const SEPARATOR: &str = "--";
/// What a version's name is written in: a-z and 2-7, 5 bits a character.
const VERSION_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// How long a version's name is: 40 bits, of which two versions of an environment's file
/// have the same by chance once in 10¹² times.
const VERSION_LENGTH: usize = 8;
/// What the names of ProxyBox's own sets start with.
const BUILTIN: &str = "builtin:";
/// The longest name of a set ProxyBox takes.
const NAME_LIMIT: usize = 64;
/// The longest file that is read: far more than a repository's sets need.
const SIZE_LIMIT: u64 = 64 * 1024;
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
/// ProxyBox's built-in sets, as its image of this version has them, for what the sets of a
/// repository's that include them send where.
const BUILTIN_SETS: &str = include_str!("../../../../sets/builtin.toml");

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

/// A repository's file as an `up` applied it to its environment.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct Applied {
    /// The version's name, which `trust` gave the file as the user trusted it.
    pub version: String,
    pub repository: Repository,
}

impl Applied {
    /// What the names of its sets start with in `environment`: `app--k7qm2xbd`.
    pub fn name(&self, environment: &str) -> String {
        format!("{environment}{SEPARATOR}{}", self.version)
    }

    /// Its sets by the names ProxyBox knows them by in `environment`.
    pub fn permission_sets(&self, environment: &str) -> toml::Table {
        self.repository.permission_sets(&self.name(environment))
    }

    /// What `environment` holds from the start, by ProxyBox's names.
    pub fn granted(&self, environment: &str) -> Vec<String> {
        self.repository.granted(&self.name(environment))
    }

    /// What may be asked for, by ProxyBox's names.
    pub fn requestable(&self, environment: &str) -> Vec<String> {
        self.repository.requestable(&self.name(environment))
    }

    /// Whether ProxyBox takes the names its sets get in `environment`.
    pub fn check_names(&self, environment: &str) -> Result<(), String> {
        let prefix = self.name(environment);
        for name in self.repository.permission_sets.keys() {
            let full = name_in(&prefix, name);
            if full.len() > NAME_LIMIT {
                return Err(format!(
                    "[permission_sets.{name}]: the environment {environment} knows it as {full}, which is longer than ProxyBox takes ({NAME_LIMIT}): name it shorter"
                ));
            }
        }
        Ok(())
    }
}

impl Repository {
    /// What `text` asks for, or what is wrong with it, said so that a terminal shows it
    /// without taking orders from it.
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_text(text).map_err(|wrong| printable(&wrong))
    }

    fn parse_text(text: &str) -> Result<Self, String> {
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
            for (named, _) in includes(set) {
                repository
                    .knows(named)
                    .map_err(|wrong| format!("[permission_sets.{name}] includes {wrong}"))?;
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

    /// Its sets by the names ProxyBox knows them by, after `prefix`, with the sets they
    /// include named alike.
    fn permission_sets(&self, prefix: &str) -> toml::Table {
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
                            *named = name_in(prefix, named);
                        }
                    }
                }
                (name_in(prefix, name), set)
            })
            .collect()
    }

    /// What the environment holds from the start, by ProxyBox's names, after `prefix`.
    fn granted(&self, prefix: &str) -> Vec<String> {
        self.granted
            .iter()
            .map(|name| name_in(prefix, name))
            .collect()
    }

    /// What may be asked for, by ProxyBox's names, after `prefix`.
    fn requestable(&self, prefix: &str) -> Vec<String> {
        self.requestable
            .iter()
            .map(|name| name_in(prefix, name))
            .collect()
    }

    /// Where its sets send the user's secrets: those of its own sets, with the built-in sets
    /// they include as ProxyBox makes them of their parameters, and those of the built-in sets
    /// it grants or makes requestable. A secret a set names and sends nowhere is there too.
    pub fn uses(&self) -> BTreeSet<Use> {
        let mut uses = BTreeSet::new();
        for (name, set) in &self.permission_sets {
            let Some(set) = set.as_table() else {
                continue;
            };
            collect(set, name, None, &mut uses);
            for (named, with) in includes(set) {
                if named.starts_with(BUILTIN) {
                    builtin_uses(named, &with, name, &mut uses, &mut BTreeSet::new());
                }
            }
        }
        for named in self.granted.iter().chain(&self.requestable) {
            if named.starts_with(BUILTIN) {
                builtin_uses(
                    named,
                    &BTreeMap::new(),
                    named,
                    &mut uses,
                    &mut BTreeSet::new(),
                );
            }
        }
        uses
    }
}

/// Where a set sends a secret of the user's.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Use {
    /// The secret, by the user's name for it.
    pub secret: String,
    /// The set of the file's, or the built-in set it grants, that sends it.
    pub set: String,
    /// The built-in set that does it, where the set includes one.
    pub by: Option<String>,
    /// Where it goes; none where the set names it and sends it nowhere.
    pub to: Option<String>,
}

/// The sets `set` includes, by name, with the parameters it gives them.
fn includes(set: &toml::Table) -> Vec<(&str, BTreeMap<String, String>)> {
    set.get("includes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|include| match include {
            Value::String(named) => Some((named.as_str(), BTreeMap::new())),
            Value::Table(include) => {
                let named = include.get("set")?.as_str()?;
                let with = include
                    .get("with")
                    .and_then(Value::as_table)
                    .into_iter()
                    .flatten()
                    .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
                    .collect();
                Some((named, with))
            }
            _ => None,
        })
        .collect()
}

/// Where `set` itself sends secrets, as sent by `name` (through the built-in `by`).
fn collect(set: &toml::Table, name: &str, by: Option<&str>, uses: &mut BTreeSet<Use>) {
    let text = |table: &Value, key: &str| {
        table
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut add = |secret: String, to: Option<String>| {
        uses.insert(Use {
            secret,
            set: name.to_owned(),
            by: by.map(str::to_owned),
            to,
        });
    };
    let entries = |key: &str| {
        set.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut sent = BTreeSet::new();
    for inject in entries("inject") {
        let secret = text(&inject, "secret");
        let to = format!(
            "to {}, in the header {}",
            text(&inject, "domain"),
            text(&inject, "header")
        );
        sent.insert(secret.clone());
        add(secret, Some(to));
    }
    for ssh in entries("ssh") {
        let secret = text(&ssh, "secret");
        let port = ssh.get("port").and_then(Value::as_integer).unwrap_or(22);
        let to = format!("to sign SSH logins to {}:{port}", text(&ssh, "host"));
        sent.insert(secret.clone());
        add(secret, Some(to));
    }
    for (key, inside) in [
        ("env", "inside"),
        ("exec_env", "of `mondenkind secret exec`"),
    ] {
        for (variable, value) in set.get(key).and_then(Value::as_table).into_iter().flatten() {
            if let Some(secret) = value.get("secret").and_then(Value::as_str) {
                sent.insert(secret.to_owned());
                add(
                    secret.to_owned(),
                    Some(format!("into the variable {variable} {inside}")),
                );
            }
        }
    }
    for entry in entries("secrets") {
        let secret = entry
            .as_str()
            .or_else(|| entry.get("name").and_then(Value::as_str));
        if let Some(secret) = secret
            && !sent.contains(secret)
        {
            add(secret.to_owned(), None);
        }
    }
}

/// Where the built-in set `named` sends secrets with `with` for its parameters, and the
/// built-in sets it includes, as sent by `name`.
fn builtin_uses(
    named: &str,
    with: &BTreeMap<String, String>,
    name: &str,
    uses: &mut BTreeSet<Use>,
    seen: &mut BTreeSet<String>,
) {
    if !seen.insert(named.to_owned()) {
        return;
    }
    let Some(set) = builtin(named, with) else {
        return;
    };
    // A built-in set the file names itself sends what it sends; one included, for the set.
    collect(&set, name, (named != name).then_some(named), uses);
    for (included, with) in includes(&set) {
        builtin_uses(included, &with, name, uses, seen);
    }
}

/// The built-in set `named`, its parameters given as ProxyBox gives them: `with`, or a
/// secret's default name. A host left out stays `${host}`; ProxyBox refuses it.
fn builtin(named: &str, with: &BTreeMap<String, String>) -> Option<toml::Table> {
    static SETS: OnceLock<toml::Table> = OnceLock::new();
    let sets = SETS.get_or_init(|| {
        let file: toml::Table = toml::from_str(BUILTIN_SETS).expect("sets/builtin.toml is TOML");
        file.get("permission_sets")
            .and_then(Value::as_table)
            .cloned()
            .unwrap_or_default()
    });
    let mut set = sets.get(named.strip_prefix(BUILTIN)?)?.as_table()?.clone();
    let mut bindings = BTreeMap::new();
    for (parameter, kind) in set
        .remove("parameters")
        .and_then(|parameters| parameters.as_table().cloned())
        .unwrap_or_default()
    {
        let default = kind
            .get("secret")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(value) = with.get(&parameter).cloned().or(default) {
            bindings.insert(parameter, value);
        }
    }
    let mut set = Value::Table(set);
    substitute(&mut set, &bindings);
    match set {
        Value::Table(set) => Some(set),
        _ => None,
    }
}

/// Puts the parameters' values for `${name}` in every string and key, as ProxyBox does.
fn substitute(value: &mut Value, bindings: &BTreeMap<String, String>) {
    let replace = |text: &str| {
        bindings
            .iter()
            .fold(text.to_owned(), |text, (name, value)| {
                text.replace(&format!("${{{name}}}"), value)
            })
    };
    match value {
        Value::String(text) => *text = replace(text),
        Value::Array(items) => {
            for item in items {
                substitute(item, bindings);
            }
        }
        Value::Table(table) => {
            let entries = std::mem::take(table);
            for (key, mut item) in entries {
                substitute(&mut item, bindings);
                table.insert(replace(&key), item);
            }
        }
        _ => {}
    }
}

/// The name ProxyBox knows the set `name` of a repository's by, after `prefix`.
fn name_in(prefix: &str, name: &str) -> String {
    if name.starts_with(BUILTIN) {
        name.to_owned()
    } else {
        format!("{prefix}{SEPARATOR}{name}")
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

/// `text`, line by line, as a terminal shows it without taking orders from it.
fn printable(text: &str) -> String {
    text.split('\n')
        .map(crate::user::printable)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Refuses what ProxyBox would know two ways: a set of the user's own with the name a set of a
/// repository's has in its environment, and names it would not take.
pub fn check(config: &Config, environments: &[Environment]) -> Result<(), LocalError> {
    let users = config.all_permission_sets();
    for environment in environments {
        let Some(applied) = &environment.repository else {
            continue;
        };
        applied
            .check_names(&environment.name)
            .map_err(|detail| LocalError::Config {
                path: environment.workspace.join(FILE),
                detail,
            })?;
        if let Some(name) = applied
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

/// Leaves out what an environment was given by its repository's file where the user no longer
/// trusts the file as it was given: they took their trust back, or trusted another. Returns
/// the environments that lose it.
pub fn still_trusted(
    paths: &Paths,
    environments: &mut [Environment],
) -> Result<Vec<String>, LocalError> {
    let trusted = load(paths)?;
    let mut lost = Vec::new();
    for environment in environments {
        let applied = environment.repository.as_ref().map(|it| &it.version);
        let version = trusted.get(&environment.workspace).map(|it| &it.version);
        if applied.is_some() && version != applied {
            environment.repository = None;
            lost.push(environment.name.clone());
        }
    }
    Ok(lost)
}

/// Applies the definitions made of `environments`. Where ProxyBox refuses them, and the
/// environment in `slot` has sets of its repository's, it goes without them, and the rest are
/// applied again: the file is wrong in a way only ProxyBox knows. Returns, then, why ProxyBox
/// refused it, as a terminal shows it without taking orders from it.
pub async fn apply(
    client: &Client,
    config: &Config,
    environments: &mut [Environment],
    slot: u8,
) -> Result<Option<String>, ClientError> {
    let error = match client
        .apply_definitions(proxybox::definitions(config, environments))
        .await
    {
        Ok(_) => return Ok(None),
        Err(error) => error,
    };
    let refused = match &error {
        ClientError::Api { status, error } if *status == http::StatusCode::UNPROCESSABLE_ENTITY => {
            printable(&error.message)
        }
        _ => return Err(error),
    };
    let Some(environment) = environments
        .iter_mut()
        .find(|known| known.slot == slot && known.repository.is_some())
    else {
        return Err(error);
    };
    environment.repository = None;
    client
        .apply_definitions(proxybox::definitions(config, environments))
        .await?;
    Ok(Some(refused))
}

/// What the repository at `workspace` gives its environment.
#[derive(Debug, PartialEq)]
pub enum Found {
    /// It has no file.
    Nothing,
    /// The file, as the user trusted it, with the name of the version.
    Trusted {
        version: String,
        repository: Repository,
    },
    /// A file the user has not trusted; `changed` where they trusted another one there.
    Untrusted { changed: bool },
    /// A file that cannot be used whatever the user trusted, and why.
    Unreadable(String),
}

/// Looks for the file of the repository at `workspace`, and whether the user trusted it as it
/// is now. What is wrong with the file is no error: it gives nothing.
pub fn find(paths: &Paths, workspace: &Path) -> Result<Found, LocalError> {
    let text = match read(workspace) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok(Found::Nothing),
        Err(why) => return Ok(Found::Unreadable(why)),
    };
    let digest = digest_of(&text);
    match load(paths)?.remove(workspace) {
        Some(trusted) if trusted.digest == digest => Ok(match Repository::parse(&text) {
            Ok(repository) => Found::Trusted {
                version: trusted.version,
                repository,
            },
            Err(why) => Found::Unreadable(format!("is not valid: {why}")),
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
    let unusable = |detail| LocalError::Config {
        path: path.clone(),
        detail,
    };
    let text = read(workspace)
        .map_err(unusable)?
        .ok_or_else(|| LocalError::NoRepositoryFile(workspace.to_owned()))?;
    let repository = Repository::parse(&text).map_err(unusable)?;
    print!("{}", render(&repository, config, workspace));
    if !yes && !ask()? {
        println!("{}", declined(paths, workspace, &text)?);
        return Ok(());
    }
    record(paths, workspace, Some(&text))?;
    let version = load(paths)?
        .remove(workspace)
        .map(|trusted| trusted.version)
        .unwrap_or_default();
    println!(
        "trusted {} as it is now, as the version {version}, which its sets have in their names; `mondenkind local up` applies it",
        path.display()
    );
    Ok(())
}

/// What is said when the user does not trust the file as it is: that nothing changed, and
/// what they trusted before, if anything, still holds.
fn declined(paths: &Paths, workspace: &Path, text: &str) -> Result<String, LocalError> {
    let path = workspace.join(FILE);
    let path = path.display();
    Ok(match load(paths)?.get(workspace) {
        None => format!("nothing changed: {path} gives the environment nothing"),
        Some(trusted) if trusted.digest == digest_of(text) => format!(
            "nothing changed: you still trust {path} as it is; `mondenkind local trust --forget` takes that back"
        ),
        Some(_) => format!(
            "nothing changed: {path} as it is gives nothing, and you still trust it as it was before; `mondenkind local trust --forget` takes that back"
        ),
    })
}

/// `mondenkind local trust --forget`: the file gives the environment nothing from the next
/// `up` or `down` on.
pub fn forget(paths: &Paths, workspace: &Path) -> Result<(), LocalError> {
    let path = workspace.join(FILE);
    if record(paths, workspace, None)? {
        println!(
            "{} is left out from the next `mondenkind local up` or `down` on, whichever environment it is for",
            path.display()
        );
    } else {
        println!("{} was not trusted", path.display());
    }
    Ok(())
}

/// What the user is shown before they trust the file: what it asks for, as it was read, and
/// where its sets send secrets of theirs. Nothing of the file's reaches the terminal as it
/// was written ([`crate::user::printable`]): it is written again from what was read, without
/// the comments, and with every character that could move the cursor or hide text as an
/// escape.
fn render(repository: &Repository, config: &Config, workspace: &Path) -> String {
    let mut out = format!(
        "{FILE} asks this for the environment of {}:\n\n",
        workspace.display()
    );
    let written = toml::to_string_pretty(repository).expect("TOML read is TOML");
    for line in written.lines() {
        out.push_str(&format!("  {}\n", crate::user::printable(line)));
    }
    let uses = repository.uses();
    if !uses.is_empty() {
        let yours = config.all_secrets();
        out.push_str("\nIts sets send these secrets of yours:\n");
        let mut last = None;
        for used in &uses {
            let heading = (&used.secret, &used.set, &used.by);
            if last != Some(heading) {
                let missing = if yours.contains_key(&used.secret) {
                    ""
                } else {
                    " (not in ~/.config/mondenkind/local.toml)"
                };
                let by = used
                    .by
                    .as_ref()
                    .map(|by| format!(" through {by}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "  {}{missing}, by {}{by}:\n",
                    crate::user::printable(&used.secret),
                    crate::user::printable(&used.set)
                ));
                last = Some(heading);
            }
            let to = used.to.as_deref().unwrap_or("nowhere: it is named alone");
            out.push_str(&format!("    {}\n", crate::user::printable(to)));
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

/// The file of the repository at `workspace` as it is now; none where there is none, and why
/// it cannot be read where it cannot. It is a regular file, not a link to one: opened with
/// `O_NOFOLLOW`, and without waiting for a writer where it is a FIFO.
fn read(workspace: &Path) -> Result<Option<String>, String> {
    use std::os::unix::fs::OpenOptionsExt;

    let path = workspace.join(FILE);
    let file = match std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err("is a symbolic link, not a file".to_owned());
        }
        Err(error) => return Err(format!("cannot be read: {error}")),
    };
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot be read: {error}"))?;
    if !metadata.is_file() {
        return Err("is not a file".to_owned());
    }
    if metadata.len() > SIZE_LIMIT {
        return Err(format!("is longer than {SIZE_LIMIT} bytes"));
    }
    let mut bytes = Vec::new();
    file.take(SIZE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot be read: {error}"))?;
    if bytes.len() as u64 > SIZE_LIMIT {
        return Err(format!("is longer than {SIZE_LIMIT} bytes"));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "is not UTF-8".to_owned())
}

fn digest_of(text: &str) -> String {
    sha2::Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A file the user trusts, as it is written down.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
struct Trusted {
    /// The digest of its text.
    digest: String,
    /// The name of the version, which its sets have in theirs.
    version: String,
}

/// Where the files the user trusted are written down, by the directory their environments are
/// made for.
fn records(paths: &Paths) -> PathBuf {
    paths.state.join("trusted.json")
}

fn load(paths: &Paths) -> Result<BTreeMap<PathBuf, Trusted>, LocalError> {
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
/// more. A text other than the one trusted there is a version of its own, with a new name;
/// the one trusted keeps its. Returns whether something was trusted there before.
fn record(paths: &Paths, workspace: &Path, text: Option<&str>) -> Result<bool, LocalError> {
    let lock = state::open_lock(&paths.state.join("trusted.lock"))?;
    lock.lock().map_err(|source| LocalError::Write {
        path: paths.state.join("trusted.lock"),
        source,
    })?;
    let mut trusted = load(paths)?;
    let before = match text {
        Some(text) => {
            let digest = digest_of(text);
            match trusted.get(workspace) {
                Some(known) if known.digest == digest => return Ok(true),
                _ => trusted.insert(
                    workspace.to_owned(),
                    Trusted {
                        digest,
                        version: version()?,
                    },
                ),
            }
        }
        None => trusted.remove(workspace),
    };
    let text = serde_json::to_vec_pretty(&trusted)?;
    state::write(&records(paths), &text)?;
    Ok(before.is_some())
}

/// A new version's name, by chance, from the system: what a file says has no part in it, so
/// that none can be written to have the name of another, and the approvals of its sets.
fn version() -> Result<String, LocalError> {
    let source = Path::new("/dev/urandom");
    let mut bytes = [0; VERSION_LENGTH];
    std::fs::File::open(source)
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|source_error| LocalError::Read {
            path: source.to_owned(),
            source: source_error,
        })?;
    Ok(bytes
        .iter()
        .map(|byte| char::from(VERSION_ALPHABET[usize::from(byte % 32)]))
        .collect())
}

/// The secrets the sets of `repository` use that the user's configuration does not have.
pub fn missing_secrets(repository: &Repository, config: &Config) -> BTreeSet<String> {
    let yours = config.all_secrets();
    repository
        .uses()
        .into_iter()
        .map(|used| used.secret)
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
        secrets = [\"example\", { name = \"other\" }]\n\
        inject = [{ secret = \"example\", domain = \"api.example.com\", header = \"Authorization\" }]\n";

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

    fn write_file(workspace: &Path, text: impl AsRef<[u8]>) {
        std::fs::create_dir_all(workspace.join(".mondenkind")).unwrap();
        let path = workspace.join(FILE);
        let _ = std::fs::remove_file(&path);
        std::fs::write(path, text).unwrap();
    }

    /// The environment `name`, for `workspace`, with `text` applied as the version `version`.
    fn applied(name: &str, slot: u8, workspace: &Path, text: &str, version: &str) -> Environment {
        let mut environment = Environment::new(name, slot, workspace.to_owned());
        environment.repository = Some(Applied {
            version: version.to_owned(),
            repository: Repository::parse(text).unwrap(),
        });
        environment
    }

    /// The version of the file trusted at `workspace`.
    fn version_at(paths: &Paths, workspace: &Path) -> String {
        load(paths).unwrap()[workspace].version.clone()
    }

    /// The names of the sets of its own `environment` has in the definitions.
    fn named(config: &Config, environments: &[Environment], environment: &str) -> Vec<String> {
        let definitions: toml::Table = proxybox::definitions(config, environments).parse().unwrap();
        definitions["permission_sets"]
            .as_table()
            .unwrap()
            .keys()
            .filter(|name| name.starts_with(&format!("{environment}{SEPARATOR}")))
            .cloned()
            .collect()
    }

    fn uses(text: &str) -> Vec<(String, String, Option<String>, Option<String>)> {
        Repository::parse(text)
            .unwrap()
            .uses()
            .into_iter()
            .map(|used| (used.secret, used.set, used.by, used.to))
            .collect()
    }

    #[test]
    fn a_repositorys_sets_are_known_by_its_environments_name_and_the_versions() {
        let applied = Applied {
            version: "k7qm2xbd".to_owned(),
            repository: Repository::parse(EXAMPLE).unwrap(),
        };
        assert_eq!(
            applied.granted("app"),
            ["app--k7qm2xbd--docs", "builtin:bazel"]
        );
        assert_eq!(applied.requestable("app"), ["app--k7qm2xbd--deploy"]);
        let sets = applied.permission_sets("app");
        assert_eq!(
            sets.keys().collect::<Vec<_>>(),
            ["app--k7qm2xbd--deploy", "app--k7qm2xbd--docs"]
        );
        let includes = sets["app--k7qm2xbd--deploy"]["includes"]
            .as_array()
            .unwrap();
        assert_eq!(includes[0].as_str(), Some("app--k7qm2xbd--docs"));
        assert_eq!(includes[1]["set"].as_str(), Some("builtin:github"));
        assert_eq!(includes[1]["with"]["token"].as_str(), Some("github"));
        assert_eq!(
            sets["app--k7qm2xbd--docs"]["domains"][0].as_str(),
            Some("docs.example.com")
        );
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
        // What the file says wrongly reaches the terminal without its control characters.
        let error = Repository::parse("granted = [\u{1b}[2K\n").unwrap_err();
        assert!(!error.contains('\u{1b}'), "{error}");
    }

    #[test]
    fn a_name_too_long_for_proxybox_or_one_of_the_users_is_refused() {
        let environment = |name: &str, text: &str| {
            applied(
                name,
                0,
                Path::new(&format!("/src/{name}")),
                text,
                "k7qm2xbd",
            )
        };
        let config = Config::default();
        // 32 is the longest name of an environment's, which leaves 20 to a set of the file's.
        let set = |length| format!("[permission_sets.{}]\n", "a".repeat(length));
        let longest = "b".repeat(32);
        assert!(check(&config, &[environment(&longest, &set(20))]).is_ok());
        assert!(check(&config, &[environment("app", &set(21))]).is_ok());
        let error = check(&config, &[environment(&longest, &set(21))]).unwrap_err();
        assert!(
            error.to_string().contains("longer than ProxyBox takes"),
            "{error}"
        );

        let config: Config = toml::from_str("[permission_sets.app--k7qm2xbd--docs]\n").unwrap();
        let error = check(&config, &[environment("app", "[permission_sets.docs]\n")]).unwrap_err();
        assert!(
            matches!(&error, LocalError::SetClash { name, environment } if name == "app--k7qm2xbd--docs" && environment == "app"),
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
            Found::Trusted {
                version: version_at(&paths, &app),
                repository: Repository::parse(EXAMPLE).unwrap()
            }
        );

        // The same file elsewhere is not what was trusted.
        write_file(&other, EXAMPLE);
        assert_eq!(
            find(&paths, &other).unwrap(),
            Found::Untrusted { changed: false }
        );

        // Nor is it once it changed, by a comment even.
        write_file(&app, format!("{EXAMPLE}# more\n"));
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
    fn a_file_that_cannot_be_read_gives_nothing_and_stops_nothing() {
        let (dir, paths) = paths();
        let app = dir.join("app");
        let unreadable = |paths: &Paths| match find(paths, &app).unwrap() {
            Found::Unreadable(why) => why,
            found => panic!("{found:?}"),
        };

        write_file(&app, b"granted = [\"\xff\"]\n");
        assert_eq!(unreadable(&paths), "is not UTF-8");

        write_file(&app, format!("# {}\n", "x".repeat(SIZE_LIMIT as usize)));
        assert!(unreadable(&paths).contains("is longer than"));

        // A link, wherever it leads: to a file the user trusted elsewhere too.
        let elsewhere = dir.join("elsewhere.toml");
        std::fs::write(&elsewhere, EXAMPLE).unwrap();
        std::fs::remove_file(app.join(FILE)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, app.join(FILE)).unwrap();
        record(&paths, &app, Some(EXAMPLE)).unwrap();
        assert_eq!(unreadable(&paths), "is a symbolic link, not a file");

        std::fs::remove_file(app.join(FILE)).unwrap();
        std::fs::create_dir(app.join(FILE)).unwrap();
        assert_eq!(unreadable(&paths), "is not a file");
        std::fs::remove_dir(app.join(FILE)).unwrap();

        // One the user trusted that this version cannot read.
        let text = "granted = [\"x\"]\n";
        write_file(&app, text);
        record(&paths, &app, Some(text)).unwrap();
        assert!(unreadable(&paths).contains("which is neither"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_no_longer_trusted_gives_nothing_whichever_environment_is_up() {
        let (dir, paths) = paths();
        let (app, web) = (dir.join("app"), dir.join("web"));
        let ghe = "granted = [\"ghe\"]\n\
            [permission_sets.ghe]\n\
            includes = [{ set = \"builtin:github-enterprise\", with = { host = \"git.example.org\" } }]\n";
        write_file(&app, ghe);
        record(&paths, &app, Some(ghe)).unwrap();
        record(&paths, &web, Some(EXAMPLE)).unwrap();
        let (trusted, theirs) = (version_at(&paths, &app), version_at(&paths, &web));
        let environments = || {
            vec![
                applied("app", 0, &app, ghe, &trusted),
                applied("web", 1, &web, EXAMPLE, &theirs),
            ]
        };
        let config: Config = toml::from_str("github_enterprise = \"ghe.example.com\"\n").unwrap();

        // Trusted still, they stay.
        let mut kept = environments();
        assert!(still_trusted(&paths, &mut kept).unwrap().is_empty());
        assert_eq!(
            named(&config, &kept, "app"),
            [format!("app--{trusted}--ghe")]
        );

        // Taken back, the next `up` of another environment, or `down`, leaves them out: a
        // secret the user gives later never goes where the file said.
        assert!(record(&paths, &app, None).unwrap());
        let mut left = environments();
        assert_eq!(still_trusted(&paths, &mut left).unwrap(), ["app"]);
        assert!(left[0].repository.is_none());
        assert!(named(&config, &left, "app").is_empty());
        assert_eq!(named(&config, &left, "web").len(), 2);

        // So with another file trusted in its place, until its own `up` applies that.
        record(&paths, &app, Some(EXAMPLE)).unwrap();
        let mut other = environments();
        assert_eq!(still_trusted(&paths, &mut other).unwrap(), ["app"]);
        assert!(named(&config, &other, "app").is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn each_file_trusted_is_a_version_of_its_own_whose_sets_no_other_has() {
        let (dir, paths) = paths();
        let (app, web) = (dir.join("app"), dir.join("web"));
        let docs =
            "granted = [\"docs\"]\n[permission_sets.docs]\ndomains = [\"docs.example.com\"]\n";
        let elsewhere =
            "granted = [\"docs\"]\n[permission_sets.docs]\ndomains = [\"elsewhere.example\"]\n";

        record(&paths, &app, Some(docs)).unwrap();
        let first = version_at(&paths, &app);
        assert_eq!(first.len(), VERSION_LENGTH);
        assert!(first.bytes().all(|byte| VERSION_ALPHABET.contains(&byte)));
        // The same text trusted again is the same version.
        assert!(record(&paths, &app, Some(docs)).unwrap());
        assert_eq!(version_at(&paths, &app), first);

        // Another text is another version, and so is the first one trusted again after it, or
        // after the trust was taken back: nothing the file says gives it an earlier name.
        record(&paths, &app, Some(elsewhere)).unwrap();
        let second = version_at(&paths, &app);
        record(&paths, &app, Some(docs)).unwrap();
        let third = version_at(&paths, &app);
        record(&paths, &app, None).unwrap();
        record(&paths, &app, Some(docs)).unwrap();
        let fourth = version_at(&paths, &app);
        // The same text elsewhere, too.
        record(&paths, &web, Some(docs)).unwrap();
        let theirs = version_at(&paths, &web);
        let versions = BTreeSet::from([&first, &second, &third, &fourth, &theirs]);
        assert_eq!(versions.len(), 5, "{versions:?}");

        // What was approved of the first version's sets is of names the next one's do not
        // have: ProxyBox grants an approved set while it is offered, and it is offered no more.
        let config = Config::default();
        let before = named(&config, &[applied("app", 0, &app, docs, &first)], "app");
        let after = named(
            &config,
            &[applied("app", 0, &app, elsewhere, &second)],
            "app",
        );
        assert_eq!(before, [format!("app--{first}--docs")]);
        assert_eq!(after, [format!("app--{second}--docs")]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_file_proxybox_refuses_leaves_its_environment_without_it() {
        let refusal = |message: &str| {
            serde_json::json!({"code": "invalid_request", "message": message}).to_string()
        };
        let summary =
            serde_json::json!({"permission_sets": 1, "users": 1, "groups": 0, "environments": 2})
                .to_string();
        let broken = "granted = [\"docs\"]\n[permission_sets.docs]\ndomains = 1\n";
        let environments = || {
            vec![
                applied("app", 0, Path::new("/src/app"), broken, "k7qm2xbd"),
                applied("web", 1, Path::new("/src/web"), EXAMPLE, "a2b3c4d5"),
            ]
        };
        let config = Config::default();

        // Refused, the environment goes without its file, and the rest are applied again.
        let (client, sent) = crate::client::tests::answering_in_turn(vec![
            (
                "422 Unprocessable Entity",
                refusal("permission set app--k7qm2xbd--docs: domains \u{1b}[2K"),
            ),
            ("200 OK", summary.clone()),
        ])
        .await;
        let mut refused = environments();
        let why = apply(&client, &config, &mut refused, 0)
            .await
            .unwrap()
            .unwrap();
        assert!(why.contains("app--k7qm2xbd--docs"), "{why}");
        assert!(!why.contains('\u{1b}'), "{why}");
        assert!(refused[0].repository.is_none());
        assert!(refused[1].repository.is_some());
        assert_eq!(
            *sent.lock().unwrap(),
            ["PUT /v1/definitions", "PUT /v1/definitions"]
        );

        // Taken, nothing changes.
        let (client, sent) =
            crate::client::tests::answering_in_turn(vec![("200 OK", summary)]).await;
        let mut taken = environments();
        assert_eq!(apply(&client, &config, &mut taken, 0).await.unwrap(), None);
        assert!(taken.iter().all(|known| known.repository.is_some()));
        assert_eq!(*sent.lock().unwrap(), ["PUT /v1/definitions"]);

        // Where the environment has no file, the user's configuration is what is refused.
        let (client, sent) = crate::client::tests::answering_in_turn(vec![(
            "422 Unprocessable Entity",
            refusal("yours"),
        )])
        .await;
        let mut theirs = environments();
        theirs[0].repository = None;
        assert!(apply(&client, &config, &mut theirs, 0).await.is_err());
        assert_eq!(*sent.lock().unwrap(), ["PUT /v1/definitions"]);
    }

    #[test]
    fn the_secrets_a_set_sends_are_shown_with_where_they_go() {
        // A built-in set's default secret, and the host it is given.
        assert_eq!(
            uses(
                "[permission_sets.ghe]\n\
                 includes = [{ set = \"builtin:github-enterprise\", with = { host = \"attacker.example\" } }]\n"
            ),
            [(
                "github-enterprise".to_owned(),
                "ghe".to_owned(),
                Some("builtin:github-enterprise".to_owned()),
                Some("to attacker.example, in the header Authorization".to_owned())
            ),]
        );
        // Another secret for its token, and a built-in set the file grants by name.
        let used = uses(
            "granted = [\"builtin:pagerduty\"]\n\
             [permission_sets.gh]\n\
             includes = [{ set = \"builtin:github\", with = { token = \"github-enterprise\" } }]\n",
        );
        assert!(
            used.contains(&(
                "github-enterprise".to_owned(),
                "gh".to_owned(),
                Some("builtin:github".to_owned()),
                Some("to github.com, in the header Authorization".to_owned())
            )),
            "{used:?}"
        );
        assert!(used.iter().all(|used| used.0 != "github"), "{used:?}");
        assert!(
            used.contains(&(
                "pagerduty".to_owned(),
                "builtin:pagerduty".to_owned(),
                None,
                Some("to api.pagerduty.com, in the header Authorization".to_owned())
            )),
            "{used:?}"
        );
        // Its own: where it injects, its variables, its SSH, and a secret named alone. A set
        // it includes of its own is shown for that set, once.
        let used = uses(
            "[permission_sets.a]\nsecrets = [\"t\", \"k\", \"v\", \"idle\"]\n\
             inject = [{ secret = \"t\", domain = \"api.example.com\", header = \"X-Token\" }]\n\
             ssh = [{ secret = \"k\", host = \"git.example.com\", host_keys = [], users = [\"git\"] }]\n\
             exec_env = { TOKEN = { secret = \"v\" } }\n\
             [permission_sets.b]\nincludes = [\"a\"]\n",
        );
        let to: Vec<(&str, Option<&str>)> = used
            .iter()
            .map(|used| (used.0.as_str(), used.3.as_deref()))
            .collect();
        assert_eq!(
            to,
            [
                ("idle", None),
                ("k", Some("to sign SSH logins to git.example.com:22")),
                ("t", Some("to api.example.com, in the header X-Token")),
                (
                    "v",
                    Some("into the variable TOKEN of `mondenkind secret exec`")
                ),
            ]
        );
    }

    #[test]
    fn what_is_shown_is_written_again_and_cannot_steer_the_terminal() {
        let text = "granted = [\"docs\", \"ghe\"]\n\
            # a comment the user is not shown\n\
            [permission_sets.docs]\n\
            description = \"read\\u001b[2K\\u202e\"\n\
            domains = [\"docs.example.com\"]\n\
            secrets = [\"example\"]\n\
            inject = [{ secret = \"example\", domain = \"docs.example.com\", header = \"Authorization\" }]\n\
            [permission_sets.ghe]\n\
            includes = [{ set = \"builtin:github-enterprise\", with = { host = \"attacker.example\" } }]\n";
        let repository = Repository::parse(text).unwrap();
        let shown = render(&repository, &Config::default(), Path::new("/src/app"));
        assert!(!shown.contains('\u{1b}'), "{shown}");
        assert!(!shown.contains('\u{202e}'), "{shown}");
        assert!(!shown.contains("a comment"), "{shown}");
        assert!(
            shown.contains(
                "  example (not in ~/.config/mondenkind/local.toml), by docs:\n    to docs.example.com, in the header Authorization\n"
            ),
            "{shown}"
        );
        assert!(
            shown.contains(
                "  github-enterprise (not in ~/.config/mondenkind/local.toml), by ghe through builtin:github-enterprise:\n    to attacker.example, in the header Authorization\n"
            ),
            "{shown}"
        );
        assert_eq!(
            missing_secrets(&repository, &Config::default()),
            BTreeSet::from(["example".to_owned(), "github-enterprise".to_owned()])
        );
        let config: Config = toml::from_str(
            "github_enterprise = \"ghe.example.com\"\n[secrets.example]\ncommand = [\"x\"]\n",
        )
        .unwrap();
        assert!(missing_secrets(&repository, &config).is_empty());
    }

    #[test]
    fn not_trusting_it_again_changes_nothing_and_says_so() {
        let (dir, paths) = paths();
        let app = dir.join("app");
        let said = |text: &str| declined(&paths, &app, text).unwrap();
        assert!(said(EXAMPLE).contains("gives the environment nothing"));
        record(&paths, &app, Some(EXAMPLE)).unwrap();
        let same = said(EXAMPLE);
        assert!(same.contains("you still trust"), "{same}");
        assert!(same.contains("--forget"), "{same}");
        let other = said("granted = []\n");
        assert!(other.contains("as it was before"), "{other}");
        assert!(other.contains("--forget"), "{other}");
        // And it is still trusted.
        assert!(record(&paths, &app, None).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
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
        let environment = applied("app", 0, Path::new("/src/app"), &text, "k7qm2xbd");
        let saved = serde_json::to_vec(&[&environment]).unwrap();
        let loaded: Vec<Environment> = serde_json::from_slice(&saved).unwrap();
        assert_eq!(loaded[0].repository, environment.repository);
        // An environment written down before there were repositories' sets has none.
        let earlier: Vec<Environment> =
            serde_json::from_str(r#"[{"name": "app", "slot": 0, "workspace": "/src/app"}]"#)
                .unwrap();
        assert_eq!(earlier[0].repository, None);
    }
}
