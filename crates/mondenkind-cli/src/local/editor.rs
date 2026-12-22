//! `mondenkind local editor`: VSCode, or an editor made from it, opened on an environment with
//! its Remote-SSH, at the host `ssh-config` names and in the environment's folder. In WSL, the
//! editor of the Windows around it, which logs in with the OpenSSH of Windows and the hosts of
//! `ssh-config --windows`. Neither SSH configuration is written here: where the host is not in
//! it as it is to be, the error says what to add.

use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};

use super::LocalError;
use super::config::Config;
use super::state::Environment;
use super::windows;

/// An editor that opens a folder of an SSH host with `<program> --remote ssh-remote+<host>
/// <folder>`.
#[derive(Debug, PartialEq, Eq)]
pub struct Editor {
    /// What it is called on the command line of `mondenkind local editor`.
    pub name: &'static str,
    /// Its command, on the PATH of the machine it runs on.
    pub program: &'static str,
    /// What its makers call it.
    pub title: &'static str,
}

/// The editors known.
pub const EDITORS: [Editor; 5] = [
    Editor {
        name: "code",
        program: "code",
        title: "VSCode",
    },
    Editor {
        name: "code-insiders",
        program: "code-insiders",
        title: "VSCode Insiders",
    },
    Editor {
        name: "cursor",
        program: "cursor",
        title: "Cursor",
    },
    Editor {
        name: "windsurf",
        program: "windsurf",
        title: "Windsurf",
    },
    Editor {
        name: "codium",
        program: "codium",
        title: "VSCodium",
    },
];

/// The editor called `name`; `vscode` is `code`.
pub fn find(name: &str) -> Result<&'static Editor, LocalError> {
    let name = if name == "vscode" { "code" } else { name };
    EDITORS
        .iter()
        .find(|editor| editor.name == name)
        .ok_or_else(|| LocalError::UnknownEditor(name.to_owned()))
}

/// Opens `environment` in `editor`, in `folder`.
pub fn open(
    config: &Config,
    environment: &Environment,
    editor: &Editor,
    folder: &str,
) -> Result<(), LocalError> {
    if !environment.ssh {
        return Err(LocalError::NoSsh(environment.name.clone()));
    }
    let host = format!("mondenkind-{}", environment.name);
    let port = config.port(environment.slot);
    let remote = format!("ssh-remote+{host}");
    let on_windows = windows::around();
    if on_windows
        && let Some(argument) = [editor.program, "--remote", &remote, folder]
            .into_iter()
            .find(|argument| !cmd_takes_as_is(argument))
    {
        return Err(LocalError::NotForCmd {
            argument: argument.to_owned(),
            title: editor.title,
            host,
        });
    }
    // Run in a directory of Windows's own, not in the one this runs in: `cmd.exe` looks for the
    // editor in its current directory before the PATH, and the repository's are the agents' to
    // write, a `cursor.cmd` among them.
    let cmd = if on_windows {
        let cmd = std::env::var_os("PATH")
            .and_then(|path| windows::cmd(&path))
            .ok_or(LocalError::NoCmd)?;
        let directory = cmd.parent().map(Path::to_owned).ok_or(LocalError::NoCmd)?;
        Some((cmd, directory))
    } else {
        None
    };
    let (configured, file, add) = if on_windows {
        (
            windows::ssh_destination(&host),
            "%USERPROFILE%\\.ssh\\config on Windows",
            "mondenkind local ssh-config --windows",
        )
    } else {
        (
            destination(Command::new("ssh").args(["-G", &host])),
            "~/.ssh/config",
            "mondenkind local ssh-config",
        )
    };
    match configured {
        Some(destination) if !leads_to(&destination, port) => {
            return Err(LocalError::NoSshHost {
                host,
                port,
                file,
                add,
                needs: "the editor's Remote-SSH",
            });
        }
        Some(_) => {}
        None => eprintln!(
            "mondenkind: warning: OpenSSH could not be asked whether {file} has {host}; if {} does not connect, add what `{add}` prints there",
            editor.title
        ),
    }
    let mut command = match &cmd {
        // The editor's command of Windows: the one of WSL's PATH would open it in WSL.
        Some((cmd, directory)) => {
            let mut command = Command::new(cmd);
            command
                .current_dir(directory)
                .args(["/d", "/c", editor.program]);
            command
        }
        None => Command::new(editor.program),
    };
    command
        .args(["--remote", &remote, folder])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let where_ = if on_windows { " on Windows" } else { "" };
    let output = command.output().map_err(|error| match error.kind() {
        ErrorKind::NotFound => LocalError::NoEditor {
            title: editor.title,
            program: editor.program,
            where_,
        },
        _ => LocalError::Start {
            program: editor.program.to_owned(),
            source: error,
        },
    })?;
    if !output.status.success() {
        if on_windows {
            return Err(LocalError::NoEditor {
                title: editor.title,
                program: editor.program,
                where_,
            });
        }
        return Err(LocalError::EditorFailed {
            command: format!("{} --remote {remote} {folder}", editor.program),
            detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    if editor.name != "code" && editor.name != "code-insiders" {
        eprintln!(
            "mondenkind: {} installs its server in the environment from its makers' hosts, which environments do not reach unless allowed. If it does not connect, `mondenkind local run -- mondenkind env-log` names them; allow one with `mondenkind local run -- mondenkind request --read <host>`, then `mondenkind local requests approve <id>`",
            editor.title
        );
    }
    Ok(())
}

/// Whether `cmd.exe` takes `argument` as it is, as part of a command line: letters and digits,
/// of any script, and `/ . _ - +`. Nothing is escaped for it. Its rules for quotes, carets and
/// percent signs differ from those of the programs it runs; a folder of the environment, which
/// an agent there may name, would otherwise run commands of Windows. A space is left out with
/// the rest, as a space through WSL, `cmd.exe` and the editor's script has not been tried.
fn cmd_takes_as_is(argument: &str) -> bool {
    !argument.is_empty()
        && argument
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+'))
}

/// Where OpenSSH takes `host` to, by its configuration: the host name and the port of `ssh
/// -G`'s answer. None where it could not be asked.
pub fn destination(command: &mut Command) -> Option<(String, u16)> {
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    parse_destination(&String::from_utf8_lossy(&output.stdout))
}

/// The host name and the port in what `ssh -G` printed.
pub fn parse_destination(said: &str) -> Option<(String, u16)> {
    let value = |key: &str| {
        said.lines()
            .find_map(|line| line.trim().strip_prefix(key)?.strip_prefix(' '))
            .map(str::trim)
    };
    Some((value("hostname")?.to_owned(), value("port")?.parse().ok()?))
}

/// Whether OpenSSH's destination is the environment's port on this machine's loopback, as
/// `ssh-config` writes it. A host it has no entry for is its own name, at port 22.
pub fn leads_to((hostname, port): &(String, u16), expected: u16) -> bool {
    *port == expected && ["localhost", "127.0.0.1"].contains(&hostname.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_editor_is_known_by_its_command() {
        assert_eq!(find("cursor").unwrap().program, "cursor");
        assert_eq!(find("vscode").unwrap(), find("code").unwrap());
        assert!(matches!(find("vim"), Err(LocalError::UnknownEditor(name)) if name == "vim"));
    }

    #[test]
    fn cmd_is_handed_letters_digits_and_a_few_marks_alone() {
        for fine in [
            "cursor",
            "--remote",
            "ssh-remote+mondenkind-my_app.2",
            "/workspaces/app/src/日本語のディレクトリ",
            "/workspaces/Ünïcödé/c++",
        ] {
            assert!(cmd_takes_as_is(fine), "{fine}");
        }
        for not in [
            "/workspaces/a&calc",
            "/workspaces/a|calc",
            "/workspaces/a^b",
            "/workspaces/%PATH%",
            "/workspaces/a\"b",
            "/workspaces/a b",
            "/workspaces/a<b",
            "/workspaces/a>b",
            "/workspaces/(a)",
            "/workspaces/a!b",
            "/workspaces/a,b;c=d",
            "/workspaces/a\tb",
            "/workspaces/a\nb",
            "/workspaces/a\\b",
            "/workspaces/a\u{FF06}b",
            "",
        ] {
            assert!(!cmd_takes_as_is(not), "{not}");
        }
    }

    #[test]
    fn the_destination_is_what_ssh_g_says() {
        let said = "user dev\nhostname localhost\nport 2201\nhostkeyalias mondenkind-local\n";
        let destination = parse_destination(said).unwrap();
        assert_eq!(destination, ("localhost".to_owned(), 2201));
        assert!(leads_to(&destination, 2201));
        assert!(!leads_to(&destination, 2200));
        // A host OpenSSH has no entry for.
        let unknown = parse_destination("hostname mondenkind-app\nport 22\r\n").unwrap();
        assert!(!leads_to(&unknown, 2201));
        assert!(leads_to(&("127.0.0.1".to_owned(), 2203), 2203));
        assert_eq!(parse_destination("nothing\n"), None);
    }
}
