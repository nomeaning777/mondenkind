//! `mondenkind watch`: keeps what this environment's permission sets declare in files, so
//! that shells read them without asking ProxyBox: the variables in `env.sh` of a directory
//! of the user's own (`/run/mondenkind/<uid>` by default), the same in `env` for systemd
//! (`EnvironmentFile=-/run/mondenkind/%U/env`, read when the service starts), and the git
//! configuration in `~/.config/mondenkind/gitconfig`, which git reads at every run. Beside
//! them it answers SSH clients as their agent, with the keys ProxyBox holds (see
//! [`crate::ssh`]), and keeps `ssh_config` and `ssh_known_hosts` in `~/.config/mondenkind`,
//! which lead OpenSSH to it for the servers the sets name.
//!
//! Under systemd (`Type=notify`) it says it is ready once it first wrote the files, or after
//! [`READY_WITHIN`] when ProxyBox is slow to answer: `mondenkind setup` has the user's own
//! systemd start after that, so that their services find the variables at boot.
//!
//! It asks every `--interval` with the `ETag` of the last answer, and reads the secrets the
//! variables stand for again only when the answer changed (each read is recorded by
//! ProxyBox), or when a token read before is about to expire. A file is rewritten only when
//! its contents change. `generation` is derived from the variables, written into `env.sh` as
//! well, and checked at every turn, so an interrupted write is completed at the next one.
//! The shells' hook (`/etc/mondenkind/shell.sh`) loads `env.sh` at the next prompt when
//! `generation` differs from what it loaded, and records the generation `env.sh` itself
//! carries: what a shell records is always what it has. When another
//! writer (`mondenkind request` after an approval) changed the files, the watcher no longer
//! trusts what it knew and reads everything again.

use std::path::{Path, PathBuf};
use std::time::Duration;

use jiff::{Span, Timestamp};
use mondenkind_api as api;
use tracing::{info, warn};

use crate::client::{Client, ClientError};

#[derive(Debug, clap::Args)]
pub struct WatchArgs {
    /// The directory of `env.sh` and `generation`; `/run/mondenkind/<uid>` by default.
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// How often to ask ProxyBox.
    #[arg(long, value_name = "SPAN", default_value = "30s")]
    pub interval: Span,
    /// Write the files once and exit.
    #[arg(long)]
    pub once: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum WatchError {
    #[error("--interval {0} is not a positive span")]
    Interval(Span),
    #[error("{path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Client(#[from] ClientError),
}

/// How long before a token expires it is read again.
const EXPIRY_MARGIN: Duration = Duration::from_secs(5 * 60);

/// Where `ssh_config` is kept, under the home of the account: what `~/.ssh/config`
/// includes (`mondenkind setup`).
const SSH_CONFIG: &str = ".config/mondenkind/ssh_config";

/// `ssh_config` as the watcher of this account last wrote it. Empty where there is none
/// to read: no watcher has run for the account, or none says where its home is.
pub fn written_ssh_config() -> String {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let written = home.and_then(|home| std::fs::read_to_string(home.join(SSH_CONFIG)).ok());
    written.unwrap_or_default()
}

/// The directory of the files for the user running this, as the shells' hook finds it.
pub fn default_dir() -> PathBuf {
    // SAFETY: getuid cannot fail and touches no memory.
    let uid = unsafe { libc::getuid() };
    PathBuf::from(format!("/run/mondenkind/{uid}"))
}

/// Runs until stopped (or once, with `--once`).
pub async fn run(client: &Client, args: &WatchArgs) -> Result<(), WatchError> {
    let interval = args
        .interval
        .total((
            jiff::Unit::Second,
            jiff::SpanRelativeTo::days_are_24_hours(),
        ))
        .ok()
        .filter(|seconds| *seconds > 0.0)
        .map(Duration::from_secs_f64)
        .ok_or(WatchError::Interval(args.interval))?;
    let mut watcher = Watcher::new(args.dir.clone().unwrap_or_else(default_dir));
    if args.once {
        return watcher.tick(client).await;
    }
    info!(dir = %watcher.dir.display(), ?interval, "keeping the sets' variables and git configuration");
    let (agent, socket) = (client.clone(), watcher.socket());
    tokio::spawn(async move {
        // Without it the files are still kept; SSH clients find no agent.
        if let Err(error) = crate::ssh::serve(agent, socket).await {
            warn!("no SSH agent: {error}");
        }
    });
    // Ready (`Type=notify`) once the files are written, or once ProxyBox has had READY_WITHIN to
    // answer: the user's own systemd starts after it, and their services with the variables.
    let mut result = {
        let mut first = std::pin::pin!(watcher.tick(client));
        let early = tokio::time::timeout(READY_WITHIN, &mut first).await;
        let told = notify_ready();
        match early {
            Ok(result) => result,
            Err(_) => {
                if told {
                    warn!(
                        "ProxyBox has not answered in {READY_WITHIN:?}; systemd goes on, and services starting now have none of the variables"
                    );
                }
                first.await
            }
        }
    };
    loop {
        if let Err(error) = result {
            // ProxyBox away or a file unwritable: what was written stays, and so do the shells.
            warn!("{error}");
        }
        tokio::time::sleep(interval).await;
        result = watcher.tick(client).await;
    }
}

/// How long the first write may take before the watcher says it is ready all the same: the
/// user's login waits for it at boot.
pub const READY_WITHIN: Duration = Duration::from_secs(15);

/// Tells systemd the service is ready, where it asks (`NOTIFY_SOCKET`, for `Type=notify`):
/// whether it was told.
fn notify_ready() -> bool {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    match notify(&socket, "READY=1") {
        Ok(()) => true,
        Err(error) => {
            warn!(socket = %socket.to_string_lossy(), "systemd could not be told the watcher is ready: {error}");
            false
        }
    }
}

/// Sends `state` to systemd's notification socket: a path, or an abstract name after `@`.
fn notify(socket: &std::ffi::OsStr, state: &str) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};

    let address = match socket.as_bytes().strip_prefix(b"@") {
        #[cfg(target_os = "linux")]
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            SocketAddr::from_abstract_name(name)?
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "abstract sockets are Linux's",
            ));
        }
        None => SocketAddr::from_pathname(socket)?,
    };
    UnixDatagram::unbound()?.send_to_addr(state.as_bytes(), &address)?;
    Ok(())
}

/// Writes the files once, as after an approval, where the directory is there and this user's:
/// shells see the new variables at their next prompt rather than at the watcher's next turn.
/// Says nothing when it cannot; the watcher will.
pub async fn refresh_now(client: &Client) {
    let dir = default_dir();
    if !owned_by_me(&dir) {
        return;
    }
    if let Err(error) = Watcher::new(dir).tick(client).await {
        eprintln!("mondenkind: the sets' variables could not be refreshed: {error}");
    }
}

fn owned_by_me(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: as in default_dir.
    let uid = unsafe { libc::getuid() };
    std::fs::metadata(dir).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid)
}

struct Watcher {
    dir: PathBuf,
    /// The `ETag` of the variables last written, when every secret could be read.
    tag: Option<String>,
    /// When a token among them is to be read again.
    read_again_at: Option<Timestamp>,
    /// The generation this watcher last published.
    published: Option<String>,
}

impl Watcher {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            tag: None,
            read_again_at: None,
            published: None,
        }
    }

    /// Where the SSH agent answers.
    fn socket(&self) -> PathBuf {
        self.dir.join(crate::ssh::SOCKET_NAME)
    }

    /// Whether the files are still the ones this watcher wrote: an interrupted write, or
    /// another writer, means what it knew no longer describes them.
    fn files_are_mine(&self) -> bool {
        let generation = std::fs::read_to_string(self.dir.join("generation"))
            .ok()
            .map(|text| text.trim().to_owned());
        let script = std::fs::read_to_string(self.dir.join("env.sh"))
            .ok()
            .and_then(|text| written_generation(&text));
        let systemd = std::fs::read_to_string(self.dir.join("env"))
            .ok()
            .and_then(|text| systemd_generation(&text));
        self.published.is_some()
            && generation == self.published
            && script == self.published
            && systemd == self.published
    }

    async fn tick(&mut self, client: &Client) -> Result<(), WatchError> {
        if !self.files_are_mine() {
            self.tag = None;
        }
        let due = self.read_again_at.is_some_and(|at| Timestamp::now() >= at);
        let tag = if due { None } else { self.tag.as_deref() };
        if let Some((declared, tag)) = client.env_if_changed(tag).await? {
            let (variables, complete, expires_at) = resolve(client, declared).await;
            self.published = None;
            self.published = Some(self.write_env(&variables)?);
            // A secret that could not be read is tried again at the next turn.
            self.tag = tag.filter(|_| complete);
            self.read_again_at = expires_at.map(|at| {
                at.checked_sub(Span::try_from(EXPIRY_MARGIN).expect("small"))
                    .unwrap_or(at)
            });
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let entries = client.gitconfig().await?;
            let path = home.join(".config/mondenkind/gitconfig");
            replace(&path, &crate::setup::gitconfig(&entries), 0o644)?;
            let keys = client.ssh_keys().await?;
            // What the environment has at the bastion, where ProxyBox keeps users at one:
            // the bastion is a server of the files while a role is held there.
            let warpgate = client.warpgate().await?;
            let known_hosts = home.join(".config/mondenkind/ssh_known_hosts");
            replace(
                &known_hosts,
                &crate::ssh::known_hosts(&keys, warpgate.as_ref()),
                0o644,
            )?;
            replace(
                &home.join(SSH_CONFIG),
                &crate::ssh::config(&keys, warpgate.as_ref(), &self.socket(), &known_hosts),
                0o644,
            )?;
        }
        Ok(())
    }

    /// Writes `env.sh`, then the generation that goes with it, each only when it differs; the
    /// generation published.
    fn write_env(&self, variables: &[(String, String)]) -> Result<String, WatchError> {
        let text = env_script(variables);
        let generation = written_generation(&text).expect("env_script writes it");
        replace(
            &self.dir.join("env"),
            &systemd_env(variables, &generation, &self.socket()),
            0o600,
        )?;
        replace(&self.dir.join("env.sh"), &text, 0o600)?;
        replace(
            &self.dir.join("generation"),
            &format!("{generation}\n"),
            0o600,
        )?;
        Ok(generation)
    }
}

/// The generation of `env.sh`, from its contents: the same file has the same one, whoever
/// wrote it and however often.
fn generation_of(text: &str) -> String {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut hasher);
    format!("{:016x}", hasher.finish())
}

/// The variables with the secrets' values read; whether every one could be; and when the
/// first token read expires.
async fn resolve(
    client: &Client,
    declared: Vec<api::EnvVariable>,
) -> (Vec<(String, String)>, bool, Option<Timestamp>) {
    let mut variables: Vec<(String, String)> = Vec::new();
    let mut complete = true;
    let mut expires_at: Option<Timestamp> = None;
    for variable in declared {
        if !is_name(&variable.name) {
            warn!(name = %variable.name, from = %variable.from, "not a variable name; left out");
            continue;
        }
        if variables.iter().any(|(name, _)| *name == variable.name) {
            warn!(name = %variable.name, from = %variable.from, "declared twice; keeping the first");
            continue;
        }
        let value = match (variable.value, variable.secret) {
            (Some(value), _) => value,
            (None, Some(secret)) => match client.secret(&secret).await {
                Ok(value) => {
                    if let Some(at) = value.expires_at {
                        expires_at = Some(expires_at.map_or(at, |first| first.min(at)));
                    }
                    value.value
                }
                Err(error) => {
                    warn!(name = %variable.name, %secret, "{error}");
                    complete = false;
                    continue;
                }
            },
            (None, None) => continue,
        };
        variables.push((variable.name, value));
    }
    (variables, complete, expires_at)
}

/// A name a shell takes after `export` and nothing more.
fn is_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// `env.sh`: export lines; the names, so that the hook can unset those a later version no
/// longer has; and last, the generation of all that, which the hook records once loaded.
pub(crate) fn env_script(variables: &[(String, String)]) -> String {
    let mut text = String::from(
        "# Written by `mondenkind watch`: the variables this environment's permission sets declare.\n",
    );
    for (name, value) in variables {
        text.push_str(&format!("export {name}={}\n", quote(value)));
    }
    let names: Vec<&str> = variables.iter().map(|(name, _)| name.as_str()).collect();
    text.push_str(&format!("__mondenkind_names='{}'\n", names.join(" ")));
    let generation = generation_of(&text);
    text.push_str(&format!("{WRITTEN}{generation}'\n"));
    text
}

/// How `env.sh` says which generation it is.
const WRITTEN: &str = "__mondenkind_written='";

/// The generation `env.sh` says it is.
pub(crate) fn written_generation(text: &str) -> Option<String> {
    text.lines()
        .rev()
        .find_map(|line| line.strip_prefix(WRITTEN)?.strip_suffix('\''))
        .map(str::to_owned)
}

/// How `env` says which generation it is, in a comment systemd skips.
const SYSTEMD_WRITTEN: &str = "# generation ";

/// The generation `env` says it is.
fn systemd_generation(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix(SYSTEMD_WRITTEN))
        .map(str::to_owned)
}

/// `env` for systemd's `EnvironmentFile=`: `NAME="value"` lines, with what is special inside
/// double quotes escaped, and the generation it goes with.
fn systemd_env(variables: &[(String, String)], generation: &str, socket: &Path) -> String {
    // The agent, for SSH clients in services, unless a set says another.
    let agent = ("SSH_AUTH_SOCK".to_owned(), socket.display().to_string());
    let declared = variables.iter().any(|(name, _)| *name == agent.0);
    let variables = variables.iter().chain((!declared).then_some(&agent));
    let mut text = format!(
        "# Written by `mondenkind watch`: the variables this environment's permission sets declare,\n# for EnvironmentFile=-/run/mondenkind/%U/env (read when the service starts).\n{SYSTEMD_WRITTEN}{generation}\n",
    );
    for (name, value) in variables {
        let mut escaped = String::with_capacity(value.len());
        for c in value.chars() {
            if matches!(c, '\\' | '"' | '$' | '`') {
                escaped.push('\\');
            }
            escaped.push(c);
        }
        text.push_str(&format!("{name}=\"{escaped}\"\n"));
    }
    text
}

/// Single quotes, which keep everything but themselves.
fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// Writes `path` through a file beside it, when the contents differ. Whether it did.
fn replace(path: &Path, text: &str, mode: u32) -> Result<bool, WatchError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    if std::fs::read_to_string(path).is_ok_and(|current| current == text) {
        return Ok(false);
    }
    let failed = |source| WatchError::Write {
        path: path.to_owned(),
        source,
    };
    if let Some(parent) = path.parent().filter(|parent| !parent.exists()) {
        std::fs::create_dir_all(parent).map_err(failed)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(failed)?;
    }
    let temporary = path.with_extension(format!("new-{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&temporary)
        .map_err(failed)?;
    file.write_all(text.as_bytes()).map_err(failed)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(failed)?;
    drop(file);
    std::fs::rename(&temporary, path).map_err(failed)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_script_exports_quoted_values_and_names_them() {
        let text = env_script(&[
            ("GH_TOKEN".into(), "mondenkind-injected".into()),
            ("X".into(), "it's $(not run)".into()),
        ]);
        let body = "# Written by `mondenkind watch`: the variables this environment's permission sets declare.\n\
             export GH_TOKEN='mondenkind-injected'\n\
             export X='it'\\''s $(not run)'\n\
             __mondenkind_names='GH_TOKEN X'\n";
        let generation = generation_of(body);
        assert_eq!(text, format!("{body}__mondenkind_written='{generation}'\n"));
        assert_eq!(written_generation(&text), Some(generation));
        // For systemd: double quotes, and what they would read otherwise escaped.
        assert_eq!(
            systemd_env(
                &[
                    ("GH_TOKEN".into(), "mondenkind-injected".into()),
                    ("X".into(), "it's \"$HOME\" \\ `x`".into()),
                ],
                "0123",
                Path::new("/run/mondenkind/1000/ssh-agent.sock"),
            )
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
            [
                "GH_TOKEN=\"mondenkind-injected\"",
                "X=\"it's \\\"\\$HOME\\\" \\\\ \\`x\\`\"",
                "SSH_AUTH_SOCK=\"/run/mondenkind/1000/ssh-agent.sock\""
            ]
        );
        assert!(is_name("GH_TOKEN") && is_name("_x1"));
        for bad in ["", "1X", "A-B", "A;B", "A B", "$(x)"] {
            assert!(!is_name(bad), "{bad}");
        }
    }

    #[test]
    fn systemd_is_told_at_a_path_or_an_abstract_name() {
        use std::os::unix::net::UnixDatagram;

        let dir = std::env::temp_dir().join(format!("mondenkind-watch-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify");
        let listener = UnixDatagram::bind(&path).unwrap();
        notify(path.as_os_str(), "READY=1").unwrap();
        let mut buffer = [0; 64];
        let read = listener.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..read], b"READY=1");
        std::fs::remove_dir_all(&dir).unwrap();

        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;

            let name = format!("mondenkind-watch-{}", uuid::Uuid::new_v4());
            let listener =
                UnixDatagram::bind_addr(&SocketAddr::from_abstract_name(&name).unwrap()).unwrap();
            notify(std::ffi::OsStr::new(&format!("@{name}")), "READY=1").unwrap();
            let read = listener.recv(&mut buffer).unwrap();
            assert_eq!(&buffer[..read], b"READY=1");
        }
    }

    #[test]
    fn files_change_only_when_their_contents_do() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mondenkind-watch-{}", uuid::Uuid::new_v4()));
        let watcher = Watcher::new(dir.join("run"));
        let variables = vec![("A".to_owned(), "1".to_owned())];
        watcher.write_env(&variables).unwrap();
        let mode = std::fs::metadata(dir.join("run"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700);
        let mode = std::fs::metadata(dir.join("run/env.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let first = std::fs::read_to_string(dir.join("run/generation")).unwrap();
        watcher.write_env(&variables).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("run/generation")).unwrap(),
            first
        );
        watcher
            .write_env(&[("A".to_owned(), "2".to_owned())])
            .unwrap();
        assert_ne!(
            std::fs::read_to_string(dir.join("run/generation")).unwrap(),
            first
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_interrupted_or_foreign_write_is_noticed_and_completed() {
        let dir = std::env::temp_dir().join(format!("mondenkind-watch-{}", uuid::Uuid::new_v4()));
        let mut watcher = Watcher::new(dir.clone());
        let old = vec![("A".to_owned(), "1".to_owned())];
        let new = vec![("A".to_owned(), "2".to_owned())];
        // Nothing published yet: nothing known to trust.
        assert!(!watcher.files_are_mine());
        watcher.published = Some(watcher.write_env(&old).unwrap());
        assert!(watcher.files_are_mine());
        // The new env.sh went out, the generation did not (a failure, or a stop, between).
        std::fs::write(dir.join("env.sh"), env_script(&new)).unwrap();
        assert!(
            !watcher.files_are_mine(),
            "the files say something else now"
        );
        // The next write of the same variables completes the publication.
        let generation = watcher.write_env(&new).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("generation"))
                .unwrap()
                .trim(),
            generation
        );
        assert_eq!(
            Some(generation.clone()),
            written_generation(&env_script(&new))
        );
        // `env` alone left from a writer that stopped before `env.sh` (variables missing, say).
        watcher.published = Some(generation.clone());
        assert!(watcher.files_are_mine());
        std::fs::write(
            dir.join("env"),
            systemd_env(
                &old,
                &written_generation(&env_script(&old)).unwrap(),
                &watcher.socket(),
            ),
        )
        .unwrap();
        assert!(!watcher.files_are_mine(), "env says something else now");
        watcher.write_env(&new).unwrap();
        assert!(watcher.files_are_mine());
        assert!(
            std::fs::read_to_string(dir.join("env"))
                .unwrap()
                .contains("A=\"2\"")
        );
        // Another writer: its files, its generation, not this watcher's.
        watcher.published = Some(generation);
        assert!(watcher.files_are_mine());
        Watcher::new(dir.clone()).write_env(&old).unwrap();
        assert!(!watcher.files_are_mine());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
