//! A script of the user's own (`provision` in `~/.config/mondenkind/local.toml`), which every
//! environment runs as its user once `up` has made it: for what all of the user's
//! environments are to have and no repository brings, their git configuration, say.
//!
//! It runs once in a container, as a repository's `postCreateCommand` does: when the
//! environment is made, and again at an `up` after the script changed or failed. The container
//! keeps a copy of what last ran to its end, by which this is told, and loses it as another
//! script starts. It runs as `mondenkind local run` runs a command, in the repository's
//! directory, and goes out through ProxyBox.

use std::path::Path;
use std::process::{ExitStatus, Stdio};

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
    provision(
        &mut Docker {
            environment,
            container,
        },
        &environment.name,
        path,
        script,
    )
}

/// What is done in the container to run the script, apart from deciding whether to.
trait Container {
    /// The copy of the script that last ran to its end, as [`docker::output`] has it.
    fn done(&self) -> Option<String>;
    /// Forgets that any script ran to its end.
    fn forget(&mut self) -> Result<(), LocalError>;
    /// Puts `script` in place to be run.
    fn put(&mut self, script: &[u8]) -> Result<(), LocalError>;
    /// Runs what was put in place with `program`.
    fn run(&mut self, program: &[&str]) -> Result<ExitStatus, LocalError>;
    /// Keeps a copy of what was put in place, as the script that last ran to its end.
    fn keep(&mut self) -> Result<(), LocalError>;
}

fn provision(
    container: &mut impl Container,
    name: &str,
    path: &Path,
    script: &[u8],
) -> Result<bool, LocalError> {
    if container.done().is_some_and(|done| is_same(&done, script)) {
        return Ok(false);
    }
    // Before it starts: one that fails is then taken for one that never ran, and the next `up`
    // runs whatever script there is by then, the one that last ran to its end among them.
    container.forget()?;
    container.put(script)?;
    eprintln!("mondenkind: running {} in {name}", path.display());
    let status = container.run(&program(script))?;
    if !status.success() {
        return Err(LocalError::Provision {
            path: path.to_owned(),
            status: status.to_string(),
        });
    }
    container.keep()?;
    Ok(true)
}

/// An environment's container, which `docker` runs things in.
struct Docker<'a> {
    environment: &'a Environment,
    container: &'a str,
}

impl Docker<'_> {
    /// `docker container exec` of `args` as root, with `input` on standard input where given.
    fn as_root(&self, args: &[&str], input: Option<&[u8]>) -> Result<String, LocalError> {
        let mut command = vec!["container", "exec", "--interactive", "--user", "0"];
        command.push(self.container);
        command.extend(args);
        match input {
            Some(input) => docker::output_with(command, input),
            None => docker::output(command),
        }
    }
}

impl Container for Docker<'_> {
    fn done(&self) -> Option<String> {
        self.as_root(&["cat", DONE], None).ok()
    }

    fn forget(&mut self) -> Result<(), LocalError> {
        self.as_root(&["rm", "-f", DONE], None).map(|_| ())
    }

    fn put(&mut self, script: &[u8]) -> Result<(), LocalError> {
        self.as_root(&["sh", "-eu", "-c", PUT, "sh", SCRIPT], Some(script))
            .map(|_| ())
    }

    fn run(&mut self, program: &[&str]) -> Result<ExitStatus, LocalError> {
        let environment = self.environment;
        let mut command =
            super::exec_as_user(environment, self.container, &environment.folder, &[]);
        command
            .args(program)
            .stdin(Stdio::null())
            .stdout(std::io::stderr())
            .status()
            .map_err(|source| LocalError::Start {
                program: "docker".to_owned(),
                source,
            })
    }

    fn keep(&mut self) -> Result<(), LocalError> {
        self.as_root(&["cp", SCRIPT, DONE], None).map(|_| ())
    }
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
    use std::os::unix::process::ExitStatusExt;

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

    /// A container whose scripts set `pull.rebase` and end with `exit <code>`, line by line.
    #[derive(Default)]
    struct Fake {
        done: Option<String>,
        put: Vec<u8>,
        rebase: Option<bool>,
        runs: usize,
    }

    impl Container for Fake {
        fn done(&self) -> Option<String> {
            self.done.clone()
        }

        fn forget(&mut self) -> Result<(), LocalError> {
            self.done = None;
            Ok(())
        }

        fn put(&mut self, script: &[u8]) -> Result<(), LocalError> {
            self.put = script.to_vec();
            Ok(())
        }

        fn run(&mut self, _: &[&str]) -> Result<ExitStatus, LocalError> {
            self.runs += 1;
            for line in String::from_utf8_lossy(&self.put).lines() {
                match line.strip_prefix("git config --global pull.rebase ") {
                    Some(value) => self.rebase = Some(value == "true"),
                    None => {
                        if let Some(code) = line.strip_prefix("exit ") {
                            return Ok(ExitStatus::from_raw(code.parse::<i32>().unwrap() << 8));
                        }
                    }
                }
            }
            Ok(ExitStatus::from_raw(0))
        }

        fn keep(&mut self) -> Result<(), LocalError> {
            let kept = String::from_utf8_lossy(&self.put);
            self.done = Some(kept.trim_end_matches('\n').to_owned());
            Ok(())
        }
    }

    #[test]
    fn the_script_that_ran_to_its_end_runs_again_after_another_failed() {
        let path = Path::new("/home/alice/provision.sh");
        let first = b"git config --global pull.rebase true\n";
        let failing = b"git config --global pull.rebase false\nexit 9\n";
        let mut container = Fake::default();
        let mut up = |script: &[u8]| provision(&mut container, "app", path, script);

        assert!(up(first).unwrap());
        assert!(!up(first).unwrap(), "it ran to its end as it is");
        let error = up(failing).unwrap_err();
        assert!(matches!(error, LocalError::Provision { .. }), "{error}");
        // The first one again: what the failing one did is undone only by running it.
        assert!(up(first).unwrap());
        assert!(!up(first).unwrap());
        assert_eq!(container.rebase, Some(true));
        assert_eq!(container.runs, 3);
    }

    #[test]
    fn a_script_that_failed_runs_again_unchanged() {
        let path = Path::new("/home/alice/provision.sh");
        let failing = b"git config --global pull.rebase false\nexit 9\n";
        let mut container = Fake::default();
        for _ in 0..2 {
            assert!(provision(&mut container, "app", path, failing).is_err());
        }
        assert_eq!(container.runs, 2);
        assert_eq!(container.done, None);
    }
}
