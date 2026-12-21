//! The Windows around WSL, whose OpenSSH is the one VSCode there logs in with: its user's public
//! keys, found through WSL's interop, and the configuration it reads. Nothing on Windows is
//! written, and no private key leaves where it is.

use std::ffi::OsStr;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use base64::Engine;
use sha2::Digest;

use super::config::Config;
use super::state::Environment;

/// How long a program reached through WSL's interop is waited for. One that does not answer
/// is left out, not to hold `up`, which takes the user's keys of Windows on every run.
const PATIENCE: Duration = Duration::from_secs(10);

/// Whether this is WSL.
pub fn around() -> bool {
    std::fs::read_to_string("/proc/version")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("microsoft")
}

/// `cmd.exe` of Windows, as WSL reaches it: the first in a directory of `path` (the PATH) given
/// whole. A relative one, the current directory among them, is passed over: that is the
/// repository's, which the agents write.
pub fn cmd(path: &OsStr) -> Option<PathBuf> {
    std::env::split_paths(path)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join("cmd.exe"))
        .find(|file| file.is_file())
}

/// The Windows user's home, as WSL reaches it. None where WSL's interop is off.
fn home() -> Option<PathBuf> {
    let said = output("cmd.exe", &["/d", "/c", "echo %USERPROFILE%"])?;
    place(&output("wslpath", &["-u", &profile(&said)?])?)
}

/// The directory `wslpath` printed. None unless it is a whole path: a relative one would be
/// read from where `up` runs, the repository, which the agents write.
fn place(said: &str) -> Option<PathBuf> {
    let place = PathBuf::from(said.trim());
    place.is_absolute().then_some(place)
}

/// The user's profile directory, from what `cmd.exe` echoed: none where the variable was not
/// set, and `cmd.exe` echoes the name back.
fn profile(said: &str) -> Option<String> {
    let profile = said.lines().map(str::trim).find(|line| !line.is_empty())?;
    (!profile.contains('%')).then(|| profile.to_owned())
}

/// The Windows user's public keys: `%USERPROFILE%\.ssh\*.pub`, and those of Windows's SSH
/// agent. Empty where WSL's interop is off.
pub fn keys() -> Vec<String> {
    let mut keys: Vec<String> = home()
        .map(|home| super::inside::public_keys_in(&home.join(".ssh")))
        .unwrap_or_default();
    if let Some(agent) = output("ssh-add.exe", &["-L"]) {
        keys.extend(super::inside::public_keys(&agent));
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Where the OpenSSH of Windows takes `host`, by its configuration: the host name and the
/// port. None where it could not be asked.
pub fn ssh_destination(host: &str) -> Option<(String, u16)> {
    match run(Command::new("ssh.exe").args(["-G", host]), PATIENCE) {
        Ran::Said(said) => super::editor::parse_destination(&said),
        Ran::Failed | Ran::Late => None,
    }
}

/// What `program` printed, where it ran and succeeded in time. Windows's programs started
/// from a directory of WSL's say on their standard error that they start elsewhere.
fn output(program: &str, args: &[&str]) -> Option<String> {
    match run(Command::new(program).args(args), PATIENCE) {
        Ran::Said(said) => Some(said),
        Ran::Failed => None,
        Ran::Late => {
            eprintln!(
                "mondenkind: warning: {program} did not answer in {} seconds: the keys of Windows it was asked for are left out",
                PATIENCE.as_secs()
            );
            None
        }
    }
}

/// How a program run with a limit to its time ended.
#[derive(Debug, PartialEq, Eq)]
enum Ran {
    /// It succeeded, having printed this.
    Said(String),
    /// It could not start, or failed.
    Failed,
    /// It was still running when the time was up, and was killed.
    Late,
}

/// Runs `command` for no longer than `patience`.
fn run(command: &mut Command, patience: Duration) -> Ran {
    let deadline = Instant::now() + patience;
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Ran::Failed;
    };
    // Read aside, as whatever holds the pipe may not let go of it.
    let (sent, said) = mpsc::channel();
    if let Some(mut stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            let _ = stdout.read_to_end(&mut text);
            let _ = sent.send(text);
        });
    }
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Ran::Late;
            }
            Err(_) => return Ran::Failed,
        }
    };
    match said.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(text) if status.success() => Ran::Said(String::from_utf8_lossy(&text).into_owned()),
        Ok(_) => Ran::Failed,
        Err(_) => Ran::Late,
    }
}

/// The lines before the hosts: what the host key is, as `known_hosts` has it and by its
/// fingerprint, which the first connection shows to be trusted.
pub fn preamble(host_key: &str) -> String {
    let key = host_key.trim();
    let fingerprint = fingerprint(key).unwrap_or_else(|| "unknown".to_owned());
    format!(
        "# mondenkind local, for the OpenSSH of Windows. Every environment has the same host key:\n\
         # the first connection asks to trust it, by its fingerprint {fingerprint}.\n\
         # Or add this line to %USERPROFILE%\\.ssh\\known_hosts: mondenkind-local {key}\n"
    )
}

/// An environment, for the OpenSSH of Windows: with no path of WSL's, which it cannot read.
/// Windows reaches the ports of WSL's loopback on its own, and its OpenSSH tries its user's
/// keys of itself. It is handed nothing of Windows's, as the hosts of WSL are not.
pub fn ssh_config(config: &Config, environment: &Environment) -> String {
    let mut text = format!(
        "Host mondenkind-{}\n  HostName 127.0.0.1\n  Port {}\n  User {}\n  HostKeyAlias mondenkind-local\n",
        environment.name,
        config.port(environment.slot),
        environment.user
    );
    for option in super::NOT_FORWARDED {
        text.push_str(&format!("  {}\n", option.replacen('=', " ", 1)));
    }
    text
}

/// A public key's fingerprint as OpenSSH shows it: `SHA256:` and the digest of the key, in
/// base64 without padding.
fn fingerprint(key: &str) -> Option<String> {
    let blob = key.split_whitespace().nth(1)?;
    let blob = base64::engine::general_purpose::STANDARD
        .decode(blob)
        .ok()?;
    let digest = sha2::Sha256::digest(&blob);
    Some(format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn cmd_is_found_in_a_whole_directory_of_the_path() {
        let dir = std::env::temp_dir().join(format!("mondenkind-cmd-{}", uuid::Uuid::new_v4()));
        let (system32, other) = (dir.join("System32"), dir.join("other"));
        std::fs::create_dir_all(&system32).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(system32.join("cmd.exe"), "").unwrap();
        let path =
            std::env::join_paths([other.as_path(), Path::new("."), system32.as_path()]).unwrap();
        assert_eq!(cmd(&path), Some(system32.join("cmd.exe")));
        // Not one a relative directory has, the current one among them.
        let up = std::env::current_dir().unwrap().components().count() - 1;
        let relative: PathBuf = std::iter::repeat_n(Path::new(".."), up)
            .chain([system32.strip_prefix("/").unwrap()])
            .collect();
        assert!(relative.join("cmd.exe").is_file());
        let path = std::env::join_paths([relative.as_path(), other.as_path()]).unwrap();
        assert_eq!(cmd(&path), None);
        assert_eq!(cmd(OsStr::new("")), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_profile_is_what_cmd_echoed_unless_it_knew_no_such_variable() {
        assert_eq!(
            profile("C:\\Users\\me\r\n").as_deref(),
            Some("C:\\Users\\me")
        );
        assert_eq!(profile("%USERPROFILE%\r\n"), None);
        assert_eq!(profile("\r\n"), None);
    }

    #[test]
    fn the_home_is_taken_only_as_a_whole_path() {
        assert_eq!(
            place("/mnt/c/Users/me\n"),
            Some(PathBuf::from("/mnt/c/Users/me"))
        );
        assert_eq!(place("\n"), None);
        assert_eq!(place(""), None);
        assert_eq!(place("Users/me\n"), None);
    }

    #[test]
    fn a_program_is_waited_for_no_longer_than_the_patience() {
        let shell = |script: &str| {
            let mut command = Command::new("sh");
            command.args(["-c", script]);
            command
        };
        let patience = Duration::from_millis(300);
        assert_eq!(
            run(&mut shell("echo said"), patience),
            Ran::Said("said\n".to_owned())
        );
        assert_eq!(run(&mut shell("echo said; exit 7"), patience), Ran::Failed);
        assert_eq!(
            run(&mut Command::new("/nonexistent/program"), patience),
            Ran::Failed
        );
        let started = Instant::now();
        assert_eq!(run(&mut shell("sleep 30"), patience), Ran::Late);
        // What it left holding its output is not waited for either.
        assert_eq!(run(&mut shell("sleep 3 & echo said"), patience), Ran::Late);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_fingerprint_is_the_one_openssh_shows() {
        // `ssh-keygen -lf` says SHA256:pnASGU7x0LydsxNZNud2TGy7+GU0b2g3BXtFc3lCPyQ of this key.
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJkaA1b2rh++y1Qivf5cy0FVaqkTDDtK7aXEBqMrqKT1 x";
        assert_eq!(
            fingerprint(key).as_deref(),
            Some("SHA256:pnASGU7x0LydsxNZNud2TGy7+GU0b2g3BXtFc3lCPyQ")
        );
        assert_eq!(fingerprint("nonsense"), None);
    }

    #[test]
    fn the_hosts_for_windows_name_no_file() {
        let environment = {
            let mut environment = Environment::new("app", 2, "/src/app".into());
            environment.user = "dev".to_owned();
            environment
        };
        let text = ssh_config(&Config::default(), &environment);
        assert_eq!(
            text,
            "Host mondenkind-app\n  HostName 127.0.0.1\n  Port 2202\n  User dev\n  \
             HostKeyAlias mondenkind-local\n  ForwardAgent no\n  ForwardX11 no\n"
        );
        let preamble = preamble(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJkaA1b2rh++y1Qivf5cy0FVaqkTDDtK7aXEBqMrqKT1 x\n",
        );
        assert!(
            preamble.lines().all(|line| line.starts_with('#')),
            "{preamble}"
        );
        assert!(preamble.contains("mondenkind-local ssh-ed25519 AAAAC3"));
    }
}
