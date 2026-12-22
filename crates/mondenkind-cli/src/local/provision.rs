//! A script of the user's own (`provision` in `~/.config/mondenkind/local.toml`), which every
//! environment runs as its user once `up` has made it: for what all of the user's
//! environments are to have and no repository brings, their git configuration, say.
//!
//! It runs once in a container, as a repository's `postCreateCommand` does: when the
//! environment is made, and again at an `up` after the script changed or failed. The container
//! keeps a copy of what last ran to its end, by which this is told. It runs as `mondenkind local
//! run` runs a command, in the repository's directory, and goes out through ProxyBox.

use std::path::Path;
use std::process::Stdio;

use super::state::Environment;
use super::{LocalError, docker};

/// Where the environment has the script, which its user runs.
const SCRIPT: &str = "/etc/mondenkind/provision";
/// Where it has a copy of the script that last ran to its end.
const DONE: &str = "/etc/mondenkind/provisioned";

/// Puts the script into place, readable to everyone, for `$1`. It comes on standard input.
const PUT: &str = r#"
mkdir -p "${1%/*}"
cat > "$1"
chmod 755 "$1"
"#;

/// Runs `script`, read from `path`, in the environment, unless it ran to its end there as it
/// is. What it prints goes to this terminal's standard error. Whether it ran.
pub fn run(environment: &Environment, path: &Path, script: &[u8]) -> Result<bool, LocalError> {
    let Some(container) = environment.container.as_deref() else {
        return Err(LocalError::NotUp(environment.name.clone()));
    };
    let done = docker::output(["container", "exec", "--user", "0", container, "cat", DONE]).ok();
    if done.as_deref().is_some_and(|done| is_same(done, script)) {
        return Ok(false);
    }
    docker::output_with(
        [
            "container",
            "exec",
            "--interactive",
            "--user",
            "0",
            container,
            "sh",
            "-eu",
            "-c",
            PUT,
            "sh",
            SCRIPT,
        ],
        script,
    )?;
    eprintln!(
        "mondenkind: running {} in {}",
        path.display(),
        environment.name
    );
    let mut command = super::exec_as_user(environment, container, &environment.folder, &[]);
    command.args(program(script));
    let status = command
        .stdin(Stdio::null())
        .stdout(std::io::stderr())
        .status()
        .map_err(|source| LocalError::Start {
            program: "docker".to_owned(),
            source,
        })?;
    if !status.success() {
        return Err(LocalError::Provision {
            path: path.to_owned(),
            status: status.to_string(),
        });
    }
    docker::output([
        "container",
        "exec",
        "--user",
        "0",
        container,
        "cp",
        SCRIPT,
        DONE,
    ])?;
    Ok(true)
}

/// Whether `done`, as `docker` printed the copy of what last ran, is `script`: without the
/// newlines it ends with, which [`docker::output`] leaves out and a shell does not mind.
fn is_same(done: &str, script: &[u8]) -> bool {
    done == String::from_utf8_lossy(script).trim_end_matches('\n')
}

/// What runs the script: itself, where its first line names a program (`#!/bin/bash`), and the
/// shell otherwise.
fn program(script: &[u8]) -> Vec<&'static str> {
    if script.starts_with(b"#!") {
        vec![SCRIPT]
    } else {
        vec!["sh", SCRIPT]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_script_that_ran_runs_again_only_once_changed() {
        let script = b"git config --global pull.rebase true\n\n";
        assert!(is_same("git config --global pull.rebase true", script));
        assert!(!is_same("git config --global pull.rebase false", script));
        assert!(!is_same("", script));
    }

    #[test]
    fn a_script_names_its_program_or_is_the_shells() {
        assert_eq!(program(b"#!/bin/bash\nshopt -s globstar\n"), [SCRIPT]);
        assert_eq!(
            program(b"git config --global pull.rebase true\n"),
            ["sh", SCRIPT]
        );
    }
}
