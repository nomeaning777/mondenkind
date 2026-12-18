//! The process of `mondenkind local`'s that stays on this machine while there are
//! environments: it runs the commands the secrets are the output of when ProxyBox asks for
//! one, and puts the environments' requests before the user.
//!
//! `up` starts it, replacing the one before, and `down` ends it with the last environment; it
//! also ends by itself once ProxyBox is gone. It talks to ProxyBox's admin API, and ProxyBox
//! never to it: nothing listens here.

use std::collections::{BTreeMap, HashSet};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mondenkind_api as api;
use tracing::{info, warn};

use super::config::{Config, SecretCommand};
use super::notify::{self, Notifier};
use super::requests;
use super::state::{Paths, open_lock};
use super::{LocalError, docker, proxybox};
use crate::client::Client;

/// How long ProxyBox holds a question for the secrets wanted.
const SUPPLY_WAIT: Duration = Duration::from_secs(30);
/// How long a secret's command may take: less than ProxyBox has a request wait.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
/// How often ProxyBox is asked for pending requests.
const REQUESTS_INTERVAL: Duration = Duration::from_secs(1);
/// The log is begun anew once it is this long.
const LOG_LIMIT: u64 = 1 << 20;

fn lock_path(paths: &Paths) -> PathBuf {
    paths.state.join("resident.lock")
}

pub fn log_path(paths: &Paths) -> PathBuf {
    paths.state.join("resident.log")
}

/// Starts the resident process, in place of an earlier one.
pub fn start(paths: &Paths) -> Result<(), LocalError> {
    stop(paths)?;
    let path = log_path(paths);
    let failed = |source| LocalError::Write {
        path: path.clone(),
        source,
    };
    let anew = std::fs::metadata(&path).is_ok_and(|log| log.len() > LOG_LIMIT);
    let log = std::fs::File::options()
        .create(true)
        .write(true)
        .truncate(anew)
        .append(!anew)
        .open(&path)
        .map_err(failed)?;
    let program = std::env::current_exe().map_err(|source| LocalError::Start {
        program: "mondenkind".to_owned(),
        source,
    })?;
    let mut command = Command::new(&program);
    command
        .args(["local", "resident"])
        .current_dir(&paths.home)
        .stdin(Stdio::null())
        .stdout(log.try_clone().map_err(failed)?)
        .stderr(log);
    // SAFETY: setsid is async-signal-safe and touches no memory.
    unsafe {
        // A session of its own: closing the terminal does not end it, and what it starts is
        // of its process group.
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().map_err(|source| LocalError::Start {
        program: program.display().to_string(),
        source,
    })?;
    Ok(())
}

/// Ends the resident process and what it started, if it runs.
pub fn stop(paths: &Paths) -> Result<(), LocalError> {
    let path = lock_path(paths);
    let file = open_lock(&path)?;
    // Whoever holds the lock wrote its id into the file: the id is of no other process.
    for turn in 0..50 {
        if file.try_lock().is_ok() {
            return Ok(());
        }
        let id = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok())
            .filter(|id| *id > 1);
        if let Some(id) = id {
            let signal = if turn < 30 {
                libc::SIGTERM
            } else {
                libc::SIGKILL
            };
            // SAFETY: sends a signal and touches no memory. The group is the process's own.
            unsafe { libc::kill(-id, signal) };
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(LocalError::ResidentStays)
}

/// Whether it runs.
pub fn is_running(paths: &Paths) -> bool {
    open_lock(&lock_path(paths)).is_ok_and(|file| file.try_lock().is_err())
}

/// The resident process itself: runs until it is told to end, or ProxyBox is gone.
pub async fn run(paths: &Paths) -> Result<(), LocalError> {
    let path = lock_path(paths);
    let mut lock = open_lock(&path)?;
    if lock.try_lock().is_err() {
        return Err(LocalError::ResidentStays);
    }
    let written = |source| LocalError::Write {
        path: path.clone(),
        source,
    };
    {
        use std::io::{Seek, Write};
        lock.set_len(0).map_err(written)?;
        lock.rewind().map_err(written)?;
        write!(lock, "{}", std::process::id()).map_err(written)?;
    }
    // Once, and what `up` applied: where the secrets go is of the same configuration. A
    // command the user changes is run from the next `up` on, which replaces this process.
    let secrets = Config::applied(paths)?.all_secrets();
    let notifier = Notifier::find();
    info!(?notifier, "answering for the local environments");
    let told = Told::default();
    while docker::is_running(proxybox::CONTAINER) {
        let error = match proxybox::ready().await {
            Ok(client) => tokio::select! {
                error = supply(&client, &secrets) => error,
                error = put_before_the_user(&client, notifier, &told) => error,
            },
            Err(error) => error,
        };
        warn!("{error}");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    info!("ProxyBox is gone");
    Ok(())
}

/// Answers for the secrets ProxyBox wants, until it cannot be asked.
async fn supply(client: &Client, secrets: &BTreeMap<String, SecretCommand>) -> LocalError {
    let asked: Arc<Mutex<HashSet<String>>> = Arc::default();
    loop {
        let wanted = match client.wanted_supplies(SUPPLY_WAIT).await {
            Ok(supplies) => supplies.wanted,
            Err(error) => return error.into(),
        };
        for secret in wanted {
            if !asked.lock().expect("no panic").insert(secret.clone()) {
                continue;
            }
            let (client, asked) = (client.clone(), asked.clone());
            let command = command_of(secrets, &secret).cloned();
            tokio::spawn(async move {
                let answer = match command {
                    Some(command) => answer(&command).await,
                    None => api::Supply::Failed {
                        failed: "the host's configuration has no such secret".to_owned(),
                    },
                };
                info!(%secret, ?answer, "answering for a secret");
                if let Err(error) = client.supply(&secret, &answer).await {
                    warn!(%secret, "{error}");
                    // Still wanted, it would be asked for again at once, and its command run
                    // over and over.
                    let refused = api::Supply::Failed {
                        failed: "ProxyBox did not take the value; the host's log says why"
                            .to_owned(),
                    };
                    let _ = client.supply(&secret, &refused).await;
                }
                asked.lock().expect("no panic").remove(&secret);
            });
        }
        // What is wanted stays so until it is answered for.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The command of the secret ProxyBox names `user:local/<name>`.
fn command_of<'a>(
    secrets: &'a BTreeMap<String, SecretCommand>,
    secret: &str,
) -> Option<&'a SecretCommand> {
    let (owner, name) = secret.split_once('/')?;
    secrets
        .get(name)
        .filter(|_| owner == format!("user:{}", proxybox::USER))
}

/// Runs the secret's command and makes of it what ProxyBox is told. Why it failed is told
/// only as far as an environment may know it: the program, but neither its arguments nor
/// what it said, which is in the log.
async fn answer(secret: &SecretCommand) -> api::Supply {
    let program = &secret.command[0];
    let shown = Path::new(program).file_name().unwrap_or_default();
    let shown = shown.to_string_lossy();
    let failed = |what: String| api::Supply::Failed {
        failed: format!("`{shown}`, run on the host, {what}"),
    };
    let run = tokio::process::Command::new(program)
        .args(&secret.command[1..])
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(COMMAND_TIMEOUT, run).await {
        Err(_) => failed(format!("took longer than {COMMAND_TIMEOUT:?}")),
        Ok(Err(error)) => failed(format!("could not be started: {error}")),
        Ok(Ok(output)) if !output.status.success() => {
            let said = String::from_utf8_lossy(&output.stderr);
            warn!("{}: {}", secret.command.join(" "), said.trim());
            failed(format!(
                "failed ({}); its message is in the host's log",
                output.status
            ))
        }
        Ok(Ok(output)) => match String::from_utf8(output.stdout) {
            Ok(value) if !value.trim().is_empty() => api::Supply::Value {
                value: value.trim().to_owned(),
                good_for: secret.cache.0,
            },
            _ => failed("printed nothing".to_owned()),
        },
    }
}

/// The requests the user was told of already.
type Told = Arc<Mutex<HashSet<String>>>;

/// Puts each pending request before the user once, until ProxyBox cannot be asked.
async fn put_before_the_user(
    client: &Client,
    notifier: Option<Notifier>,
    told: &Told,
) -> LocalError {
    loop {
        let pending = match client.approvers_requests(Some("pending")).await {
            Ok(pending) => pending,
            Err(error) => return error.into(),
        };
        for request in pending {
            if !told.lock().expect("no panic").insert(request.id.clone()) {
                continue;
            }
            info!(request = %request.id, environment = %request.environment, "a request waits for a decision");
            let Some(notifier) = notifier else {
                continue;
            };
            let client = client.clone();
            tokio::spawn(async move {
                if let Err(error) = ask(&client, notifier, &request).await {
                    warn!(request = %request.id, "{error}");
                }
            });
        }
        tokio::time::sleep(REQUESTS_INTERVAL).await;
    }
}

/// Shows `request`, and does what the user chose. Left alone, the request stays pending.
async fn ask(
    client: &Client,
    notifier: Notifier,
    request: &api::PermissionRequest,
) -> Result<(), LocalError> {
    let question = requests::question(request);
    let Some(chosen) = notify::ask(notifier, &question).await? else {
        info!(request = %request.id, "the notification was closed without a choice");
        return Ok(());
    };
    let choice = &question.choices[chosen];
    info!(request = %request.id, choice = %choice.label, "decided from the notification");
    match requests::decide(client, &request.id, &choice.decision).await {
        Ok(_) => Ok(()),
        Err(error) => {
            // The click had no effect, which the user would otherwise not see.
            notify::tell(notifier, "mondenkind", &format!("Not done: {error}")).await;
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(command: &[&str]) -> SecretCommand {
        let quoted: Vec<String> = command.iter().map(|word| format!("{word:?}")).collect();
        toml::from_str(&format!("command = [{}]", quoted.join(", "))).unwrap()
    }

    #[tokio::test]
    async fn a_secret_is_what_its_command_prints() {
        let answered = answer(&secret(&["printf", "gho_x\n"])).await;
        assert!(
            matches!(&answered, api::Supply::Value { value, .. } if value == "gho_x"),
            "{answered:?}"
        );
        for (command, why) in [
            (
                &["/bin/sh", "-c", "echo no login >&2; exit 4"][..],
                "exit status: 4",
            ),
            (&["true"], "printed nothing"),
            (&["mondenkind-no-such-program"], "could not be started"),
        ] {
            let api::Supply::Failed { failed } = answer(&secret(command)).await else {
                panic!("{command:?} gave a value");
            };
            assert!(failed.contains(why), "{failed}");
            // Neither its arguments nor what it said are passed on.
            assert!(!failed.contains("no login"), "{failed}");
        }
    }

    #[test]
    fn only_the_users_own_secrets_have_commands() {
        let secrets = BTreeMap::from([("github".to_owned(), secret(&["gh", "auth", "token"]))]);
        assert!(command_of(&secrets, "user:local/github").is_some());
        assert!(command_of(&secrets, "group:local/github").is_none());
        assert!(command_of(&secrets, "user:local/other").is_none());
    }
}
