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
//! It asks with the `ETag` of the last answer, and reads the secrets the variables stand for
//! again only when the answer changed (each read is recorded by ProxyBox), or when a token
//! read before is about to expire. ProxyBox holds the question until what the environment
//! holds may have changed (definitions applied, a request approved, revoked or released), or
//! `--interval` has passed, and the watcher then looks at everything and asks again:
//! a change is in the files within a moment. An older ProxyBox answers at once, and is asked
//! again every `--interval`. A file is rewritten only when its contents change. `generation`
//! is derived from the variables, written into `env.sh` as well, and checked at every turn,
//! so an interrupted write is completed at the next one.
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
    /// How long ProxyBox holds a question when nothing changes, which is how late what it is
    /// not told of (a secret's file rewritten, an approval run out) can be; how often it is
    /// asked when it answers at once (an older ProxyBox) or not at all.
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
        return watcher.tick(client, None).await.map(|_| ());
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
    let asked = tokio::time::Instant::now();
    let result = {
        let mut first = std::pin::pin!(watcher.tick(client, Some(interval)));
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
    match keep_asking(&mut watcher, client, interval, asked, result).await {}
}

/// Asks ProxyBox again and again, the question before asked at `asked` and its turn ended
/// with `result`.
async fn keep_asking(
    watcher: &mut Watcher,
    client: &Client,
    interval: Duration,
    mut asked: tokio::time::Instant,
    mut result: Result<bool, WatchError>,
) -> std::convert::Infallible {
    loop {
        match result {
            // ProxyBox held the question until something changed or the interval passed: the
            // next follows, though not sooner than BETWEEN_QUESTIONS after the one before.
            Ok(true) => tokio::time::sleep_until(asked + BETWEEN_QUESTIONS).await,
            Ok(false) => {
                let until_due = watcher.until_due(Timestamp::now());
                tokio::time::sleep(unheld_pause(interval, until_due)).await;
            }
            Err(error) => {
                // ProxyBox away or a file unwritable: what was written stays, and so do the
                // shells.
                warn!("{error}");
                tokio::time::sleep(interval).await;
            }
        }
        asked = tokio::time::Instant::now();
        result = watcher.tick(client, Some(interval)).await;
    }
}

/// The shortest time between two questions to a ProxyBox that holds them: changes that come
/// one after the other are taken a few at a time, and a ProxyBox that answers at once all the
/// same is not asked without pause.
const BETWEEN_QUESTIONS: Duration = Duration::from_secs(1);

/// How long to wait for the next question after one ProxyBox answered at once, not holding
/// questions (an older ProxyBox): the interval, or less where the variables are to be read
/// again before (`until_due`), a token about to expire, though not less than
/// [`BETWEEN_QUESTIONS`] for that.
fn unheld_pause(interval: Duration, until_due: Option<Duration>) -> Duration {
    until_due.map_or(interval, |until| interval.min(until.max(BETWEEN_QUESTIONS)))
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
    if let Err(error) = Watcher::new(dir).tick(client, None).await {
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
    /// The home of the account, where git's and OpenSSH's files are kept; none where none is
    /// said, and those are not kept then.
    home: Option<PathBuf>,
    /// The `ETag` of the variables last written.
    tag: Option<String>,
    /// When they are to be read again, all the same: a token among them is about to expire,
    /// or a secret could not be read.
    read_again_at: Option<Timestamp>,
    /// The generation this watcher last published.
    published: Option<String>,
    /// The generation of ProxyBox's policy (`Mondenkind-Generation`) that this watcher last
    /// looked at everything by, the git and SSH configuration too: ProxyBox does not hold a
    /// question of a watcher that missed a change of it since.
    seen: Option<String>,
}

impl Watcher {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            home: std::env::var_os("HOME").map(PathBuf::from),
            tag: None,
            read_again_at: None,
            published: None,
            seen: None,
        }
    }

    /// How long until the variables are to be read again all the same, if they are.
    fn until_due(&self, now: Timestamp) -> Option<Duration> {
        self.read_again_at
            .map(|at| Duration::try_from(at.duration_since(now)).unwrap_or_default())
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

    /// Writes the files anew where what they hold changed. With `interval`, ProxyBox is asked
    /// to hold the question that long when nothing changed, though no longer than until the
    /// variables are to be read again, and when they are, too; and a secret that could not be
    /// read is read again after it. Whether ProxyBox holds questions.
    async fn tick(
        &mut self,
        client: &Client,
        interval: Option<Duration>,
    ) -> Result<bool, WatchError> {
        if !self.files_are_mine() {
            self.tag = None;
        }
        let now = Timestamp::now();
        let due = self.read_again_at.is_some_and(|at| now >= at);
        let tag = if due { None } else { self.tag.as_deref() };
        // Read again, the variables are asked for without the tag, and ProxyBox answers at once
        // whatever the wait: it is asked for the interval all the same, for its answer to say
        // whether it holds questions, and the next question to follow at once.
        let wait = interval.map(|interval| match self.until_due(now) {
            Some(until) if !due => until.min(interval),
            _ => interval,
        });
        let answer = client
            .env_if_changed(tag, self.seen.as_deref(), wait)
            .await?;
        if let Some((declared, tag)) = answer.changed {
            let (variables, complete, expires_at) = resolve(client, declared).await;
            self.published = None;
            self.published = Some(self.write_env(&variables)?);
            self.tag = tag;
            let after_interval = now.checked_add(interval.unwrap_or_default()).unwrap_or(now);
            self.read_again_at = expires_at.map(|at| {
                let early = at
                    .checked_sub(Span::try_from(EXPIRY_MARGIN).expect("small"))
                    .unwrap_or(at);
                // A token that lasts less than the margin: after the interval, as when
                // ProxyBox did not hold questions, rather than at every question.
                if early > now { early } else { after_interval }
            });
            if !complete {
                // A secret that could not be read is tried again after the interval, while
                // ProxyBox holds the questions in between, as it does for the tag.
                self.read_again_at = Some(
                    self.read_again_at
                        .map_or(after_interval, |at| at.min(after_interval)),
                );
            }
        }
        if let Some(home) = self.home.clone() {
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
        // Everything the answer is of was looked at: what changes from now on is for the
        // next question. A turn that failed before this asks with the generation before.
        self.seen = answer.generation;
        Ok(answer.waits)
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

    /// The path a question asks for.
    fn path(request: &str) -> &str {
        request.split_whitespace().nth(1).unwrap_or_default()
    }

    /// An answer of a fake ProxyBox: the status, more headers (each ending in CRLF) and the
    /// body.
    fn answer(status: &str, headers: &str, body: &str) -> (String, String) {
        (
            format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{headers}"),
            body.to_owned(),
        )
    }

    /// What ProxyBox answers but for the variables and the secrets: no git configuration, no
    /// SSH keys, no bastion.
    fn the_rest(request: &str) -> (String, String) {
        match path(request) {
            "/v1/gitconfig" | "/v1/ssh" => answer("200 OK", "", "[]"),
            _ => answer("404 Not Found", "", ""),
        }
    }

    /// The questions for the variables among `asked`.
    fn env_questions(asked: &crate::client::tests::Asked) -> Vec<String> {
        let asked = asked.lock().unwrap();
        asked
            .iter()
            .filter(|request| path(request) == "/v1/env")
            .cloned()
            .collect()
    }

    /// What a question says in `header`.
    fn said<'a>(request: &'a str, header: &str) -> Option<&'a str> {
        request
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{header}: ")))
            .map(str::trim)
    }

    /// A watcher of a directory of its own, with a home of its own.
    fn watcher_in(dir: &Path) -> Watcher {
        Watcher {
            home: Some(dir.join("home")),
            ..Watcher::new(dir.join("run"))
        }
    }

    const INTERVAL: Option<Duration> = Some(Duration::from_secs(30));

    #[tokio::test]
    async fn the_generation_goes_back_once_everything_of_its_answer_was_looked_at() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // A ProxyBox whose policy is a generation further at every question for the
        // variables, which stay the same; and whose git configuration fails when broken.
        let (questions, broken) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (counted, breaks) = (questions.clone(), broken.clone());
        let (client, asked) = crate::client::tests::serving(move |request| {
            match path(request) {
                "/v1/env" => {
                    let generation = counted.fetch_add(1, Ordering::SeqCst) + 1;
                    let headers = format!(
                        "etag: \"t\"\r\npreference-applied: wait=30\r\nmondenkind-generation: {generation}\r\n"
                    );
                    match said(request, "if-none-match") {
                        Some(_) => answer("304 Not Modified", &headers, ""),
                        None => answer("200 OK", &headers, "[]"),
                    }
                }
                "/v1/gitconfig" if breaks.load(Ordering::SeqCst) => {
                    answer("500 Internal Server Error", "", "")
                }
                _ => the_rest(request),
            }
        })
        .await;
        let dir = std::env::temp_dir().join(format!("mondenkind-watch-{}", uuid::Uuid::new_v4()));
        let mut watcher = watcher_in(&dir);
        assert!(watcher.tick(&client, INTERVAL).await.unwrap());
        assert!(watcher.tick(&client, INTERVAL).await.unwrap());
        // The answer of generation 3 comes, but git's configuration cannot be read: what
        // changed with it is still to be looked at.
        broken.store(true, Ordering::SeqCst);
        assert!(watcher.tick(&client, INTERVAL).await.is_err());
        broken.store(false, Ordering::SeqCst);
        assert!(watcher.tick(&client, INTERVAL).await.unwrap());
        let generations: Vec<Option<String>> = env_questions(&asked)
            .iter()
            .map(|request| said(request, "mondenkind-generation").map(str::to_owned))
            .collect();
        assert_eq!(
            generations,
            [None, Some("1".into()), Some("2".into()), Some("2".into())]
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_secret_that_cannot_be_read_is_tried_again_after_the_interval() {
        // A variable that stands for a secret ProxyBox cannot read now.
        let (client, asked) = crate::client::tests::serving(|request| match path(request) {
            "/v1/env" => {
                let headers = "etag: \"t\"\r\npreference-applied: wait=30\r\n";
                match said(request, "if-none-match") {
                    Some(_) => answer("304 Not Modified", headers, ""),
                    None => answer(
                        "200 OK",
                        headers,
                        r#"[{"name":"T","secret":"user:alice/t","from":"set:x"}]"#,
                    ),
                }
            }
            "/v1/secrets/user:alice%2ft" => answer("500 Internal Server Error", "", ""),
            _ => the_rest(request),
        })
        .await;
        let secret_questions = |asked: &crate::client::tests::Asked| {
            let asked = asked.lock().unwrap();
            asked
                .iter()
                .filter(|request| path(request).starts_with("/v1/secrets/"))
                .count()
        };
        let dir = std::env::temp_dir().join(format!("mondenkind-watch-{}", uuid::Uuid::new_v4()));
        let mut watcher = watcher_in(&dir);
        watcher.tick(&client, INTERVAL).await.unwrap();
        assert!(
            !std::fs::read_to_string(dir.join("run/env.sh"))
                .unwrap()
                .contains("T=")
        );
        // The next question keeps the tag, for ProxyBox to hold it until something changes
        // or the interval has passed; it does not ask afresh at once, to read the secret
        // again at every question.
        watcher.tick(&client, INTERVAL).await.unwrap();
        let questions = env_questions(&asked);
        assert_eq!(said(&questions[1], "if-none-match"), Some("\"t\""));
        assert!(said(&questions[1], "prefer").is_some());
        assert_eq!(secret_questions(&asked), 1);
        // Once the interval has passed, the variables are asked for afresh, and the secret
        // is tried again.
        watcher.read_again_at = Some(Timestamp::now() - Span::new().seconds(1));
        watcher.tick(&client, INTERVAL).await.unwrap();
        let questions = env_questions(&asked);
        assert_eq!(said(&questions[2], "if-none-match"), None);
        assert_eq!(said(&questions[2], "prefer"), Some("wait=30"));
        assert_eq!(secret_questions(&asked), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_question_that_reads_again_asks_to_be_held_and_the_next_follows_at_once() {
        // A ProxyBox that holds questions, and says so where a question asks for it. It tells
        // when each question for the variables came.
        let (came, mut questions) = tokio::sync::mpsc::unbounded_channel();
        let (client, _) = crate::client::tests::serving(move |request| match path(request) {
            "/v1/env" => {
                let _ = came.send((tokio::time::Instant::now(), request.to_owned()));
                let mut headers = String::from("etag: \"t\"\r\n");
                if let Some(wait) = said(request, "prefer") {
                    headers.push_str(&format!("preference-applied: {wait}\r\n"));
                }
                match said(request, "if-none-match") {
                    Some(_) => answer("304 Not Modified", &headers, ""),
                    None => answer("200 OK", &headers, "[]"),
                }
            }
            _ => the_rest(request),
        })
        .await;
        let dir = std::env::temp_dir().join(format!("mondenkind-watch-{}", uuid::Uuid::new_v4()));
        let mut watcher = watcher_in(&dir);
        // The variables are to be read again: a token about to expire, or a secret that could
        // not be read.
        watcher.read_again_at = Some(Timestamp::now() - Span::new().seconds(1));
        let interval = Duration::from_secs(30);
        let asked = tokio::time::Instant::now();
        let ((first, reading), (second, next)) = tokio::select! {
            never = keep_asking(&mut watcher, &client, interval, asked, Ok(true)) => match never {},
            both = async {
                (questions.recv().await.unwrap(), questions.recv().await.unwrap())
            } => both,
        };
        // Asked without the tag, to read them again, and for the interval all the same:
        // ProxyBox answers at once, and says that it holds questions.
        assert_eq!(said(&reading, "if-none-match"), None);
        assert_eq!(said(&reading, "prefer"), Some("wait=30"));
        // The next question follows at once, not after the interval, with the tag, to be
        // held.
        assert!(second - first <= BETWEEN_QUESTIONS, "{:?}", second - first);
        assert_eq!(said(&next, "if-none-match"), Some("\"t\""));
        assert_eq!(said(&next, "prefer"), Some("wait=30"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_token_is_read_again_in_time_however_long_the_interval() {
        // A token that expires in two minutes, less than the margin.
        let expires = Timestamp::now() + Span::new().minutes(2);
        let token = format!(
            r#"{{"name":"user:alice/t","kind":"github-app","value":"ghs_x","expires_at":"{expires}"}}"#
        );
        let (client, asked) = crate::client::tests::serving(move |request| match path(request) {
            "/v1/env" => {
                let headers = "etag: \"t\"\r\npreference-applied: wait=30\r\n";
                match said(request, "if-none-match") {
                    Some(_) => answer("304 Not Modified", headers, ""),
                    None => answer(
                        "200 OK",
                        headers,
                        r#"[{"name":"T","secret":"user:alice/t","from":"set:x"}]"#,
                    ),
                }
            }
            "/v1/secrets/user:alice%2ft" => answer("200 OK", "", &token),
            _ => the_rest(request),
        })
        .await;
        let dir = std::env::temp_dir().join(format!("mondenkind-watch-{}", uuid::Uuid::new_v4()));
        let mut watcher = watcher_in(&dir);
        let before = Timestamp::now();
        watcher.tick(&client, INTERVAL).await.unwrap();
        assert!(
            std::fs::read_to_string(dir.join("run/env.sh"))
                .unwrap()
                .contains("T=")
        );
        // It lasts less than the margin: read again after the interval, not at every question.
        let again = watcher.read_again_at.expect("a token to read again");
        assert!(again >= before + Span::new().seconds(30), "{again}");
        // Due in less than a second: the question waits that long, a second rounded up, and
        // not the whole interval past it.
        watcher.read_again_at = Some(Timestamp::now() + Span::new().milliseconds(400));
        watcher.tick(&client, INTERVAL).await.unwrap();
        let questions = env_questions(&asked);
        assert_eq!(said(&questions[1], "prefer"), Some("wait=1"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_proxybox_that_holds_no_questions_is_asked_again_in_time_for_a_token() {
        let minutes = |m: u64| Duration::from_secs(60 * m);
        // Nothing to read again: the interval.
        assert_eq!(
            unheld_pause(Duration::from_secs(30), None),
            Duration::from_secs(30)
        );
        assert_eq!(
            unheld_pause(Duration::from_secs(30), Some(minutes(5))),
            Duration::from_secs(30)
        );
        // A token to read again before the interval is over, ten minutes say: then.
        assert_eq!(unheld_pause(minutes(10), Some(minutes(2))), minutes(2));
        // Due now: not without pause, nor longer than the interval itself.
        assert_eq!(
            unheld_pause(Duration::from_secs(30), Some(Duration::ZERO)),
            BETWEEN_QUESTIONS
        );
        assert_eq!(
            unheld_pause(Duration::from_millis(500), Some(Duration::ZERO)),
            Duration::from_millis(500)
        );
    }
}
