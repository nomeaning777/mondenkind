//! The Windows around WSL, whose OpenSSH is the one VSCode there logs in with: its user's public
//! keys, found through WSL's interop, and the configuration it reads. Nothing on Windows is
//! written, and no private key leaves where it is.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::Engine;
use sha2::Digest;

use super::config::Config;
use super::state::Environment;

/// Whether this is WSL.
pub fn around() -> bool {
    std::fs::read_to_string("/proc/version")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("microsoft")
}

/// The Windows user's home, as WSL reaches it. None where WSL's interop is off.
pub fn home() -> Option<PathBuf> {
    let said = output(Command::new("cmd.exe").args(["/d", "/c", "echo %USERPROFILE%"]))?;
    let here = output(Command::new("wslpath").args(["-u", &profile(&said)?]))?;
    Some(PathBuf::from(here.trim()))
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
    if let Some(agent) = output(Command::new("ssh-add.exe").arg("-L")) {
        keys.extend(super::inside::public_keys(&agent));
    }
    keys.sort();
    keys.dedup();
    keys
}

/// What `command` printed, where it ran and succeeded. Windows's programs started from a
/// directory of WSL's say on their standard error that they start elsewhere.
fn output(command: &mut Command) -> Option<String> {
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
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
/// keys of itself.
pub fn ssh_config(config: &Config, environment: &Environment) -> String {
    format!(
        "Host mondenkind-{}\n  HostName 127.0.0.1\n  Port {}\n  User {}\n  HostKeyAlias mondenkind-local\n",
        environment.name,
        config.port(environment.slot),
        environment.user
    )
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
    use super::*;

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
             HostKeyAlias mondenkind-local\n"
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
