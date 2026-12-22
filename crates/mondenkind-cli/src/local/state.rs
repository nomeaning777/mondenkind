//! What `mondenkind local` remembers on this machine, in `~/.local/state/mondenkind/local`:
//! the environments there are, the SSH keys it made, and the log of its resident process.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::LocalError;
use super::config::SLOTS;
use super::repository::Applied;

/// The longest name an environment gets: with the number that may follow it, short enough for
/// ProxyBox's ids and for a host name.
const NAME_LIMIT: usize = 32;

/// An environment, as the commands after `up` need it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Environment {
    pub name: String,
    /// Which of the networks and SSH ports is its own.
    pub slot: u8,
    /// The directory it was made for.
    pub workspace: PathBuf,
    /// Its container's id; none while it is being made.
    #[serde(default)]
    pub container: Option<String>,
    /// Whether what was approved for an earlier environment of the same name is taken back.
    /// `down` does so when ProxyBox answers; when not, its records still have it, and the
    /// environment is not to run before they do not.
    #[serde(default)]
    pub clean: bool,
    /// Who commands run as in it.
    #[serde(default)]
    pub user: String,
    /// Where the workspace is in it.
    #[serde(default)]
    pub folder: String,
    /// Variables commands are given there, besides the container's own.
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
    /// Whether it answers SSH.
    #[serde(default)]
    pub ssh: bool,
    /// What its repository's `.mondenkind/local.toml` gives it, as the user trusted it: what
    /// the last `up` applied, which the definitions are made of while the user still trusts
    /// it as it was.
    #[serde(default)]
    pub repository: Option<Applied>,
}

impl Environment {
    pub fn new(name: &str, slot: u8, workspace: PathBuf) -> Self {
        Self {
            name: name.to_owned(),
            slot,
            workspace,
            container: None,
            clean: false,
            user: String::new(),
            folder: String::new(),
            variables: BTreeMap::new(),
            ssh: false,
            repository: None,
        }
    }
}

/// The state's directory, and where this user's own files are.
#[derive(Clone, Debug)]
pub struct Paths {
    pub home: PathBuf,
    pub state: PathBuf,
    pub config: PathBuf,
}

impl Paths {
    pub fn find() -> Result<Self, LocalError> {
        let home = std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(PathBuf::from)
            .ok_or(LocalError::NoHome)?;
        let under = |variable: &str, default: &str| match std::env::var_os(variable) {
            Some(dir) if Path::new(&dir).is_absolute() => PathBuf::from(dir),
            _ => home.join(default),
        };
        let state = under("XDG_STATE_HOME", ".local/state").join("mondenkind/local");
        let config = under("XDG_CONFIG_HOME", ".config").join("mondenkind/local.toml");
        make_dir(&state)?;
        Ok(Self {
            home,
            state,
            config,
        })
    }

    fn environments(&self) -> PathBuf {
        self.state.join("environments.json")
    }

    /// The text of the configuration the last `up` applied.
    pub fn applied(&self) -> PathBuf {
        self.state.join("applied.toml")
    }

    /// Every environment there is, by slot.
    pub fn load(&self) -> Result<Vec<Environment>, LocalError> {
        let path = self.environments();
        let text = match std::fs::read(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => return Err(LocalError::Read { path, source }),
        };
        serde_json::from_slice(&text).map_err(|error| LocalError::Read {
            path,
            source: error.into(),
        })
    }

    pub fn save(&self, environments: &[Environment]) -> Result<(), LocalError> {
        let text = serde_json::to_vec_pretty(environments).map_err(LocalError::Encode)?;
        write(&self.environments(), &text)
    }

    /// Keeps other `up`s and `down`s waiting until what is returned is dropped.
    pub fn lock(&self) -> Result<File, LocalError> {
        let path = self.state.join("lock");
        let file = open_lock(&path)?;
        file.lock().map_err(|source| LocalError::Write {
            path: path.clone(),
            source,
        })?;
        Ok(file)
    }
}

/// The file at `path`, made when missing, for locking.
pub fn open_lock(path: &Path) -> Result<File, LocalError> {
    File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|source| LocalError::Write {
            path: path.to_owned(),
            source,
        })
}

/// Makes `path`, this user's alone.
fn make_dir(path: &Path) -> Result<(), LocalError> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|source| LocalError::Write {
            path: path.to_owned(),
            source,
        })
}

/// Writes `path` in place of what was there, this user's alone: there are private keys.
pub fn write(path: &Path, contents: &[u8]) -> Result<(), LocalError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let failed = |source| LocalError::Write {
        path: path.to_owned(),
        source,
    };
    let fresh = path.with_extension("new");
    let mut file = File::options()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&fresh)
        .map_err(failed)?;
    file.write_all(contents).map_err(failed)?;
    std::fs::rename(&fresh, path).map_err(failed)
}

/// The environment made for `directory` or for a directory it is in.
pub fn at<'a>(environments: &'a [Environment], directory: &Path) -> Option<&'a Environment> {
    environments
        .iter()
        .filter(|environment| directory.starts_with(&environment.workspace))
        .max_by_key(|environment| environment.workspace.as_os_str().len())
}

/// A new environment for `workspace`, named after it, in the first slot that is free.
pub fn allocate(
    environments: &[Environment],
    workspace: &Path,
    name: Option<&str>,
) -> Result<Environment, LocalError> {
    let slot = (0..SLOTS)
        .find(|slot| environments.iter().all(|other| other.slot != *slot))
        .ok_or(LocalError::Full(SLOTS))?;
    let taken = |name: &str| environments.iter().any(|other| other.name == name);
    let name = match name {
        Some(name) if name_of(name) != name => {
            return Err(LocalError::Name(name.to_owned()));
        }
        Some(name) if taken(name) => return Err(LocalError::NameTaken(name.to_owned())),
        Some(name) => name.to_owned(),
        None => {
            let base = name_of(
                &workspace
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_lowercase(),
            );
            std::iter::once(base.clone())
                .chain((2..).map(|number| format!("{base}-{number}")))
                .find(|name| !taken(name))
                .expect("there are more numbers than slots")
        }
    };
    Ok(Environment::new(&name, slot, workspace.to_owned()))
}

/// `text` as ProxyBox's ids are written: `a-z`, `0-9` and single `-` between them.
fn name_of(text: &str) -> String {
    let mut name = String::new();
    for c in text.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    name.truncate(NAME_LIMIT);
    let name = name.trim_end_matches('-');
    if name.is_empty() {
        "workspace".to_owned()
    } else {
        name.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_environment_is_named_after_its_directory_and_no_two_alike() {
        let mut environments = Vec::new();
        for (workspace, name, slot) in [
            ("/src/My App", "my-app", 0),
            ("/work/my-app", "my-app-2", 1),
            ("/src/日本語", "workspace", 2),
            ("/src/.dotfiles", "dotfiles", 3),
        ] {
            let made = allocate(&environments, Path::new(workspace), None).unwrap();
            assert_eq!((made.name.as_str(), made.slot), (name, slot), "{workspace}");
            environments.push(made);
        }
        // What is removed leaves its slot for the next.
        environments.remove(1);
        let made = allocate(&environments, Path::new("/x"), Some("chosen")).unwrap();
        assert_eq!((made.name.as_str(), made.slot), ("chosen", 1));
        for name in ["My App", "my-app", ""] {
            assert!(
                allocate(&environments, Path::new("/x"), Some(name)).is_err(),
                "{name}"
            );
        }
        let long = "a".repeat(80);
        let made = allocate(&environments, Path::new(&format!("/{long}")), None).unwrap();
        assert_eq!(made.name.len(), NAME_LIMIT);
    }

    #[test]
    fn there_are_as_many_environments_as_slots() {
        let mut environments = Vec::new();
        for number in 0..SLOTS {
            let workspace = PathBuf::from(format!("/src/{number}"));
            environments.push(allocate(&environments, &workspace, None).unwrap());
        }
        assert!(matches!(
            allocate(&environments, Path::new("/src/more"), None),
            Err(LocalError::Full(SLOTS))
        ));
    }

    #[test]
    fn a_directory_belongs_to_the_nearest_environment_above_it() {
        let environments = [
            Environment::new("outer", 0, "/src".into()),
            Environment::new("inner", 1, "/src/app".into()),
        ];
        let found =
            |directory: &str| at(&environments, Path::new(directory)).map(|e| e.name.clone());
        assert_eq!(found("/src/app/lib").as_deref(), Some("inner"));
        assert_eq!(found("/src/application").as_deref(), Some("outer"));
        assert_eq!(found("/elsewhere"), None);
    }

    #[test]
    fn what_is_saved_is_loaded_and_is_this_users_alone() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mondenkind-local-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let paths = Paths {
            home: dir.clone(),
            state: dir.clone(),
            config: dir.join("local.toml"),
        };
        assert!(paths.load().unwrap().is_empty());
        paths
            .save(&[Environment::new("app", 3, "/src/app".into())])
            .unwrap();
        assert_eq!(paths.load().unwrap()[0].slot, 3);
        let mode = std::fs::metadata(dir.join("environments.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
