//! `mondenkind local herdr`: an environment opened in herdr (<https://herdr.dev>), the
//! terminal workspace for agents, as a remote machine of its: `herdr --remote <host>`, at the
//! host `ssh-config` names. herdr puts its server into the environment over that SSH, from
//! this machine (the binary it runs, or one it downloads here), and runs it there; the
//! environment fetches nothing for it. No SSH configuration is written here: where the host is
//! not in it as it is to be, the error says what to add. In WSL, the herdr of WSL's, which runs
//! in the terminal it is started in, with the OpenSSH and the hosts of WSL.

use std::io::ErrorKind;
use std::os::unix::process::CommandExt;
use std::process::Command;

use super::LocalError;
use super::config::Config;
use super::editor;
use super::state::Environment;

/// Runs herdr on `environment` in place of this process, with `args` of its own after the
/// host; returns only why it could not.
pub fn open(config: &Config, environment: &Environment, args: &[String]) -> LocalError {
    if !environment.ssh {
        return LocalError::NoSsh(environment.name.clone());
    }
    let host = format!("mondenkind-{}", environment.name);
    let port = config.port(environment.slot);
    // herdr's own SSH configuration includes the user's first, which is what `ssh -G` reads.
    match editor::destination(Command::new("ssh").args(["-G", &host])) {
        Some(destination) if !editor::leads_to(&destination, port) => {
            return LocalError::NoSshHost {
                host,
                port,
                file: "~/.ssh/config",
                add: "mondenkind local ssh-config",
                needs: "herdr",
            };
        }
        Some(_) => {}
        None => eprintln!(
            "mondenkind: warning: OpenSSH could not be asked whether ~/.ssh/config has {host}; if herdr does not connect, add what `mondenkind local ssh-config` prints there"
        ),
    }
    let error = command(&host, args).exec();
    match error.kind() {
        ErrorKind::NotFound => LocalError::NoHerdr,
        _ => LocalError::Start {
            program: "herdr".to_owned(),
            source: error,
        },
    }
}

/// `herdr --remote <host>` and the arguments of herdr's own.
fn command(host: &str, args: &[String]) -> Command {
    let mut command = Command::new("herdr");
    command.args(["--remote", host]).args(args);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn herdr_is_run_on_the_host_of_ssh_config() {
        let args = ["--session".to_owned(), "agents".to_owned()];
        let command = command("mondenkind-app", &args);
        assert_eq!(command.get_program(), "herdr");
        let given: Vec<&std::ffi::OsStr> = command.get_args().collect();
        assert_eq!(given, ["--remote", "mondenkind-app", "--session", "agents"]);
    }
}
