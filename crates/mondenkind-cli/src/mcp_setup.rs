//! `mondenkind mcp setup`: registering the relayed MCP servers with the agents of this
//! machine.
//!
//! An agent that has a command for it is told through that command, since it owns its
//! configuration and may be rewriting it at this very moment: Claude Code (`claude mcp add`)
//! and Codex (`codex mcp add`). The others have none, and their files are edited: Cursor's
//! `~/.cursor/mcp.json` and Hermes's `~/.hermes/config.yaml`, where only the entries of the
//! servers registered are touched.
//!
//! What is registered is a name and a URL on ProxyBox, nothing secret. What an agent has
//! already is treated with care: an entry that says the same is not written again, an entry
//! of ProxyBox's with another URL gets the new one, and an entry of the same name that is
//! something else is kept unless the caller asks to replace it. Servers no longer relayed
//! are left where they are: ProxyBox refuses them and says what to ask for.

use std::ffi::{OsStr, OsString};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Map, Value, json};

/// An agent MCP servers are registered with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Agent {
    /// Claude Code, through `claude mcp add --scope user`.
    Claude,
    /// Codex, through `codex mcp add`.
    Codex,
    /// Cursor: `~/.cursor/mcp.json`.
    Cursor,
    /// Hermes Agent: `~/.hermes/config.yaml`.
    Hermes,
}

impl Agent {
    pub const ALL: [Agent; 4] = [Agent::Claude, Agent::Codex, Agent::Cursor, Agent::Hermes];

    pub fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
            Agent::Cursor => "cursor",
            Agent::Hermes => "hermes",
        }
    }

    /// What makes a running agent see what was registered.
    pub fn hint(self) -> &'static str {
        match self {
            Agent::Claude | Agent::Codex => "seen by sessions started from now on",
            Agent::Cursor => {
                "seen by sessions started from now on; `cursor-agent mcp enable <name>` approves one if asked"
            }
            Agent::Hermes => "`/reload-mcp` in a running session; the gateway reloads by itself",
        }
    }
}

/// What became of one server with one agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    /// Written, new or over an older entry.
    Registered,
    /// There already, saying the same.
    Unchanged,
    /// The agent has something else under the name, and it was left alone.
    Kept,
}

/// One server to register: its name and the URL on ProxyBox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub name: String,
    pub url: String,
}

/// What an entry found under a server's name is, by its URL if it has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    Same,
    /// A relayed server of ProxyBox's, at another URL.
    Ours,
    Other,
}

impl Server {
    fn judge(&self, url: Option<&str>) -> Found {
        match url.map(|url| url.trim().trim_end_matches('/')) {
            Some(url) if url == self.url => Found::Same,
            Some(url) if url.ends_with(&format!("/v1/mcp/{}", self.name)) => Found::Ours,
            _ => Found::Other,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum McpSetupError {
    #[error("HOME is not set, so the agents' configuration is not found")]
    NoHome,
    #[error(
        "no agent found here (looked for `claude` and `codex` on PATH, and for ~/.cursor and ~/.hermes); name one with --into"
    )]
    NoAgent,
    #[error("`{0}` is not on PATH, so MCP servers cannot be registered with it")]
    NoCommand(&'static str),
    #[error("could not run `{command}`: {source}")]
    Run {
        command: String,
        #[source]
        source: std::io::Error,
    },
    #[error("`{command}` failed ({status}): {output}")]
    Failed {
        command: String,
        status: std::process::ExitStatus,
        output: String,
    },
    #[error("could not read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("could not write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is not the JSON it should be: {reason}; register the servers there by hand")]
    Json { path: PathBuf, reason: String },
    #[error(
        "{path}: `mcp_servers` is written in a way this command does not edit ({found:?}); register the servers there by hand"
    )]
    Yaml { path: PathBuf, found: String },
}

/// Where the agents are looked for: a home directory and a search path for commands.
#[derive(Clone, Debug)]
pub struct Machine {
    pub home: PathBuf,
    pub path: OsString,
}

impl Machine {
    /// This process's own: `$HOME` and `$PATH`.
    pub fn current() -> Result<Self, McpSetupError> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|home| !home.as_os_str().is_empty())
            .ok_or(McpSetupError::NoHome)?;
        Ok(Self {
            home,
            path: std::env::var_os("PATH").unwrap_or_default(),
        })
    }

    fn command(&self, name: &str) -> Option<PathBuf> {
        std::env::split_paths(&self.path)
            .map(|dir| dir.join(name))
            .find(|candidate| {
                std::fs::metadata(candidate)
                    .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
                    .unwrap_or(false)
            })
    }

    fn cursor_file(&self) -> PathBuf {
        self.home.join(".cursor").join("mcp.json")
    }

    fn hermes_file(&self) -> PathBuf {
        self.home.join(".hermes").join("config.yaml")
    }

    /// Whether `agent` is in use here: its command is on the path, or its directory exists.
    pub fn has(&self, agent: Agent) -> bool {
        match agent {
            Agent::Claude | Agent::Codex => self.command(agent.name()).is_some(),
            Agent::Cursor => self.home.join(".cursor").is_dir(),
            Agent::Hermes => self.home.join(".hermes").is_dir(),
        }
    }

    /// The agents to register with: the ones named, or every one in use here.
    pub fn agents(&self, into: &[Agent]) -> Result<Vec<Agent>, McpSetupError> {
        let mut agents: Vec<Agent> = if into.is_empty() {
            Agent::ALL.into_iter().filter(|a| self.has(*a)).collect()
        } else {
            into.to_vec()
        };
        agents.sort();
        agents.dedup();
        if agents.is_empty() {
            return Err(McpSetupError::NoAgent);
        }
        Ok(agents)
    }

    /// Registers `servers` with `agent` and says what became of each. An entry of the same
    /// name that is not a relayed server of ProxyBox's is kept, unless `replace`.
    pub fn register(
        &self,
        agent: Agent,
        servers: &[Server],
        replace: bool,
    ) -> Result<Vec<Outcome>, McpSetupError> {
        match agent {
            Agent::Claude => {
                let claude = self
                    .command("claude")
                    .ok_or(McpSetupError::NoCommand("claude"))?;
                servers
                    .iter()
                    .map(|server| {
                        let add = [
                            "mcp",
                            "add",
                            "--transport",
                            "http",
                            "--scope",
                            "user",
                            &server.name,
                            &server.url,
                        ];
                        // `get` fails for a name Claude Code does not have.
                        let said = match self.run(&claude, &["mcp", "get", &server.name]) {
                            Ok(said) => said,
                            Err(McpSetupError::Failed { .. }) => {
                                self.run(&claude, &add)?;
                                return Ok(Outcome::Registered);
                            }
                            Err(error) => return Err(error),
                        };
                        let field = |name: &str| {
                            said.lines()
                                .find_map(|line| line.trim().strip_prefix(name))
                                .map(str::trim)
                        };
                        let found = server.judge(field("URL:"));
                        if found == Found::Same {
                            return Ok(Outcome::Unchanged);
                        }
                        // `get` shows one entry, and one of another scope hides the user's.
                        // Only an entry seen to be the user's is ever removed: otherwise
                        // `add` either finds the name free there, or what it has is kept.
                        if !field("Scope:").is_some_and(|scope| scope.starts_with("User")) {
                            return match self.run(&claude, &add) {
                                Ok(_) => Ok(Outcome::Registered),
                                // The name is taken in the user's scope.
                                Err(McpSetupError::Failed { output, .. })
                                    if output.contains("already exists") =>
                                {
                                    Ok(Outcome::Kept)
                                }
                                Err(error) => Err(error),
                            };
                        }
                        if found == Found::Other && !replace {
                            return Ok(Outcome::Kept);
                        }
                        // `add` refuses a name it has, so the old entry goes first.
                        self.run(&claude, &["mcp", "remove", "--scope", "user", &server.name])?;
                        self.run(&claude, &add)?;
                        Ok(Outcome::Registered)
                    })
                    .collect()
            }
            Agent::Codex => {
                let codex = self
                    .command("codex")
                    .ok_or(McpSetupError::NoCommand("codex"))?;
                servers
                    .iter()
                    .map(|server| {
                        // `get` fails for a name Codex does not have.
                        match self.run(&codex, &["mcp", "get", &server.name, "--json"]) {
                            Ok(said) => {
                                let had: Option<Value> = serde_json::from_str(&said).ok();
                                let url = had
                                    .as_ref()
                                    .and_then(|had| had.pointer("/transport/url"))
                                    .and_then(Value::as_str);
                                match server.judge(url) {
                                    Found::Same => return Ok(Outcome::Unchanged),
                                    Found::Other if !replace => return Ok(Outcome::Kept),
                                    Found::Ours | Found::Other => {}
                                }
                            }
                            Err(McpSetupError::Failed { .. }) => {}
                            Err(error) => return Err(error),
                        }
                        // `add` replaces an entry of the same name.
                        self.run(&codex, &["mcp", "add", &server.name, "--url", &server.url])?;
                        Ok(Outcome::Registered)
                    })
                    .collect()
            }
            Agent::Cursor => {
                let path = self.cursor_file();
                let text = read(&path)?;
                let (edited, outcomes) =
                    cursor_json(text.as_deref(), servers, replace).map_err(|reason| {
                        McpSetupError::Json {
                            path: path.clone(),
                            reason,
                        }
                    })?;
                if let Some(edited) = edited {
                    write(&path, &edited)?;
                }
                Ok(outcomes)
            }
            Agent::Hermes => {
                let path = self.hermes_file();
                let text = read(&path)?;
                let (edited, outcomes) =
                    hermes_yaml(text.as_deref().unwrap_or(""), servers, replace).map_err(
                        |found| McpSetupError::Yaml {
                            path: path.clone(),
                            found,
                        },
                    )?;
                if let Some(edited) = edited {
                    write(&path, &edited)?;
                }
                Ok(outcomes)
            }
        }
    }

    /// Runs an agent's command to its end and returns what it printed. It runs in the home
    /// directory, so that the agent looks at the user's own configuration and not at that
    /// of whatever project the caller stands in.
    fn run(&self, program: &Path, args: &[&str]) -> Result<String, McpSetupError> {
        let command = || {
            let name = program
                .file_name()
                .unwrap_or(OsStr::new("?"))
                .to_string_lossy();
            format!("{name} {}", args.join(" "))
        };
        // A command being written at this moment cannot be run yet; it can a moment later.
        let mut tries = 0;
        let output = loop {
            let ran = Command::new(program)
                .args(args)
                .current_dir(&self.home)
                .stdin(Stdio::null())
                .output();
            match ran {
                Err(error)
                    if error.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 20 =>
                {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(source) => {
                    return Err(McpSetupError::Run {
                        command: command(),
                        source,
                    });
                }
                Ok(output) => break output,
            }
        };
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let mut said = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if said.is_empty() {
            said = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        }
        Err(McpSetupError::Failed {
            command: command(),
            status: output.status,
            output: said,
        })
    }
}

fn read(path: &Path) -> Result<Option<String>, McpSetupError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(McpSetupError::Read {
            path: path.to_owned(),
            source,
        }),
    }
}

/// Writes beside the file and renames over it, so that a reader never sees half of it. A
/// link is followed, and the file it leads to is the one replaced.
fn write(path: &Path, contents: &str) -> Result<(), McpSetupError> {
    let failed = |at: &Path| {
        let path = at.to_owned();
        move |source| McpSetupError::Write { path, source }
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(failed(parent))?;
    }
    let path = &std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".mondenkind-tmp");
    let beside = path.with_file_name(name);
    std::fs::write(&beside, contents).map_err(failed(&beside))?;
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&beside, meta.permissions());
    }
    std::fs::rename(&beside, path).map_err(failed(path))
}

/// Cursor's `mcp.json` with `servers` in `mcpServers`, or none when nothing changes. An
/// entry of ProxyBox's gets its `url` set and keeps what else it says.
fn cursor_json(
    text: Option<&str>,
    servers: &[Server],
    replace: bool,
) -> Result<(Option<String>, Vec<Outcome>), String> {
    let mut document: Value = match text.map(str::trim) {
        None | Some("") => json!({}),
        Some(text) => serde_json::from_str(text).map_err(|error| error.to_string())?,
    };
    let root = document
        .as_object_mut()
        .ok_or("the document is not an object")?;
    let entries = root
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or("`mcpServers` is not an object")?;
    let mut outcomes = Vec::new();
    for server in servers {
        let fresh = json!({ "url": server.url });
        let outcome = match entries.get_mut(&server.name) {
            None => {
                entries.insert(server.name.clone(), fresh);
                Outcome::Registered
            }
            Some(entry) => match server.judge(entry.get("url").and_then(Value::as_str)) {
                Found::Same => Outcome::Unchanged,
                Found::Ours => {
                    entry["url"] = Value::String(server.url.clone());
                    Outcome::Registered
                }
                Found::Other if replace => {
                    *entry = fresh;
                    Outcome::Registered
                }
                Found::Other => Outcome::Kept,
            },
        };
        outcomes.push(outcome);
    }
    if !outcomes.contains(&Outcome::Registered) {
        return Ok((None, outcomes));
    }
    let mut text = serde_json::to_string_pretty(&document).map_err(|error| error.to_string())?;
    text.push('\n');
    Ok((Some(text), outcomes))
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// Neither blank nor a comment.
fn says_something(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && !trimmed.starts_with('#')
}

/// What follows the key of the mapping entry `line` opens, if it opens `key`, bare or quoted.
fn value_of<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let trimmed = line.trim_start();
    [
        format!("{key}:"),
        format!("\"{key}\":"),
        format!("'{key}':"),
    ]
    .iter()
    .find_map(|start| trimmed.strip_prefix(start.as_str()))
    .filter(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
    .map(|rest| rest.split(" #").next().unwrap_or("").trim())
}

/// Hermes's `config.yaml` with `servers` under `mcp_servers`, or none when nothing changes;
/// edited as text, so that the rest of the file stays as it was written. An entry of
/// ProxyBox's gets its `url` line set and keeps what else it says. A `mcp_servers` written
/// inline is not edited; what was found is the error.
fn hermes_yaml(
    text: &str,
    servers: &[Server],
    replace: bool,
) -> Result<(Option<String>, Vec<Outcome>), String> {
    let ending = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let top = lines
        .iter()
        .position(|line| indent_of(line) == 0 && value_of(line, "mcp_servers").is_some());
    let top = match top {
        Some(top) => {
            match value_of(&lines[top], "mcp_servers").unwrap_or("") {
                "" => {}
                "{}" | "null" | "~" => lines[top] = "mcp_servers:".to_owned(),
                _ => return Err(lines[top].clone()),
            }
            top
        }
        None => {
            while lines.last().is_some_and(|line| line.trim().is_empty()) {
                lines.pop();
            }
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push("mcp_servers:".to_owned());
            lines.len() - 1
        }
    };
    // The block: what follows, up to the next line at the margin that says something.
    let block_end = |lines: &[String]| {
        let next = lines[top + 1..]
            .iter()
            .position(|line| says_something(line) && indent_of(line) == 0)
            .map_or(lines.len(), |offset| top + 1 + offset);
        // Blank lines and comments before the next key belong to that key.
        (top + 1..next)
            .rev()
            .find(|&i| says_something(&lines[i]))
            .map_or(top + 1, |last| last + 1)
    };
    let child = lines[top + 1..block_end(&lines)]
        .iter()
        .find(|line| says_something(line))
        .map_or(2, |line| indent_of(line));
    if child == 0 {
        return Err(lines[top].clone());
    }
    let pad = " ".repeat(child);
    let mut outcomes = Vec::new();
    for server in servers {
        let end = block_end(&lines);
        let fresh = [
            format!("{pad}{}:", server.name),
            format!("{pad}  url: \"{}\"", server.url),
        ];
        let start = (top + 1..end).find(|&i| {
            indent_of(&lines[i]) == child && value_of(&lines[i], &server.name).is_some()
        });
        let Some(start) = start else {
            lines.splice(end..end, fresh);
            outcomes.push(Outcome::Registered);
            continue;
        };
        let stop = (start + 1..end)
            .find(|&i| says_something(&lines[i]) && indent_of(&lines[i]) <= child)
            .unwrap_or(end);
        // The entry's own keys are the lines as deep as its first.
        let depth = (start + 1..stop)
            .find(|&i| says_something(&lines[i]))
            .map(|i| indent_of(&lines[i]));
        let inline = !value_of(&lines[start], &server.name)
            .unwrap_or("")
            .is_empty();
        let url = (start + 1..stop)
            .filter(|_| !inline)
            .find(|&i| Some(indent_of(&lines[i])) == depth && value_of(&lines[i], "url").is_some());
        let had = url
            .and_then(|i| value_of(&lines[i], "url"))
            .map(|value| value.trim_matches(['"', '\'']));
        let outcome = match (server.judge(had), url) {
            (Found::Same, _) => Outcome::Unchanged,
            (Found::Ours, Some(url)) => {
                let deeper = " ".repeat(indent_of(&lines[url]));
                lines[url] = format!("{deeper}url: \"{}\"", server.url);
                Outcome::Registered
            }
            _ if replace => {
                let last = (start..stop)
                    .rev()
                    .find(|&i| says_something(&lines[i]))
                    .map_or(start + 1, |last| last + 1);
                lines.splice(start..last, fresh);
                Outcome::Registered
            }
            _ => Outcome::Kept,
        };
        outcomes.push(outcome);
    }
    if !outcomes.contains(&Outcome::Registered) {
        return Ok((None, outcomes));
    }
    let mut text = lines.join(ending);
    text.push_str(ending);
    Ok((Some(text), outcomes))
}

#[cfg(test)]
mod tests {
    use super::Outcome::{Kept, Registered, Unchanged};
    use super::*;

    const CONTEXT7: &str = "http://proxybox:8080/v1/mcp/context7";
    const GH: &str = "http://proxybox:8080/v1/mcp/gh";

    fn servers() -> Vec<Server> {
        vec![
            Server {
                name: "context7".into(),
                url: CONTEXT7.into(),
            },
            Server {
                name: "gh".into(),
                url: GH.into(),
            },
        ]
    }

    fn machine() -> Machine {
        let dir =
            std::env::temp_dir().join(format!("mondenkind-mcp-setup-{}", uuid::Uuid::new_v4()));
        let home = dir.join("home");
        let bin = dir.join("bin");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        Machine {
            home,
            path: bin.into_os_string(),
        }
    }

    fn script(machine: &Machine, name: &str, script: &str) {
        let bin = PathBuf::from(&machine.path).join(name);
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// An agent's command: it records the calls that change something in
    /// `<home>/<name>.log`, and `get` answers with `<home>/<name>.<server>` if there is one,
    /// which `remove` takes away and `add` refuses to overwrite, as Claude Code does.
    fn fake_command(machine: &Machine, name: &str) {
        let home = machine.home.display();
        script(
            machine,
            name,
            &format!(
                "#!/bin/sh\n\
                 case \"$2\" in\n\
                 get) exec cat \"{home}/{name}.$3\" 2>/dev/null ;;\n\
                 esac\n\
                 echo \"$*\" >> '{home}/{name}.log'\n\
                 case \"$2\" in\n\
                 remove) rm -f \"{home}/{name}.$5\" ;;\n\
                 add) if [ {name} = claude ] && [ -e \"{home}/{name}.$7\" ]; then echo 'already exists' >&2; exit 1; fi ;;\n\
                 esac\n"
            ),
        );
    }

    fn has(machine: &Machine, name: &str, server: &str, says: &str) {
        std::fs::write(machine.home.join(format!("{name}.{server}")), says).unwrap();
    }

    fn log(machine: &Machine, name: &str) -> String {
        let path = machine.home.join(format!("{name}.log"));
        let log = std::fs::read_to_string(&path).unwrap_or_default();
        let _ = std::fs::remove_file(path);
        log
    }

    #[test]
    fn the_agents_in_use_are_the_ones_registered_with_unless_named() {
        let machine = machine();
        assert!(matches!(machine.agents(&[]), Err(McpSetupError::NoAgent)));

        fake_command(&machine, "codex");
        std::fs::create_dir_all(machine.home.join(".hermes")).unwrap();
        assert_eq!(machine.agents(&[]).unwrap(), [Agent::Codex, Agent::Hermes]);
        assert_eq!(
            machine
                .agents(&[Agent::Cursor, Agent::Claude, Agent::Cursor])
                .unwrap(),
            [Agent::Claude, Agent::Cursor]
        );
        // An agent named but absent says so, where its command is what registers.
        assert!(matches!(
            machine.register(Agent::Claude, &servers(), false),
            Err(McpSetupError::NoCommand("claude"))
        ));
    }

    #[test]
    fn claude_is_told_through_its_command_and_keeps_what_is_not_proxyboxs() {
        let machine = machine();
        fake_command(&machine, "claude");
        let add =
            |name: &str, url: &str| format!("mcp add --transport http --scope user {name} {url}\n");
        let both = [add("context7", CONTEXT7), add("gh", GH)].concat();

        assert_eq!(
            machine.register(Agent::Claude, &servers(), false).unwrap(),
            [Registered, Registered]
        );
        assert_eq!(log(&machine, "claude"), both);

        // One says the same, the other is somebody's own under the same name.
        has(
            &machine,
            "claude",
            "context7",
            &format!("context7:\n  Scope: User config\n  Type: http\n  URL: {CONTEXT7}\n"),
        );
        has(
            &machine,
            "claude",
            "gh",
            "gh:\n  Scope: User config\n  Type: stdio\n  Command: gh-mcp\n",
        );
        assert_eq!(
            machine.register(Agent::Claude, &servers(), false).unwrap(),
            [Unchanged, Kept]
        );
        assert_eq!(log(&machine, "claude"), "");

        // ProxyBox's own at an older address is moved; the other one only when asked.
        has(
            &machine,
            "claude",
            "context7",
            "context7:\n  Scope: User config\n  URL: http://10.0.0.1:8080/v1/mcp/context7\n",
        );
        assert_eq!(
            machine.register(Agent::Claude, &servers(), true).unwrap(),
            [Registered, Registered]
        );
        assert_eq!(
            log(&machine, "claude"),
            format!(
                "mcp remove --scope user context7\n{}mcp remove --scope user gh\n{}",
                add("context7", CONTEXT7),
                add("gh", GH)
            )
        );
    }

    #[test]
    fn claude_never_removes_what_it_has_not_seen_in_the_users_scope() {
        let machine = machine();
        fake_command(&machine, "claude");
        let add = format!("mcp add --transport http --scope user context7 {CONTEXT7}\n");
        // A project's entry is what `get` shows, ProxyBox's at an older address; the user's
        // scope may hold something else under the name. The name is tried, and what is
        // there stays, asked to replace or not.
        has(
            &machine,
            "claude",
            "context7",
            "context7:\n  Scope: Local config\n  URL: http://old:8080/v1/mcp/context7\n",
        );
        for replace in [false, true] {
            assert_eq!(
                machine
                    .register(Agent::Claude, &servers()[..1], replace)
                    .unwrap(),
                [Kept]
            );
            assert_eq!(log(&machine, "claude"), add);
        }
        // A failure of another kind is a failure.
        script(
            &machine,
            "claude",
            "#!/bin/sh\n[ \"$2\" = get ] && { echo '  Scope: Local config'; exit 0; }\necho 'disk full' >&2\nexit 1\n",
        );
        let error = machine
            .register(Agent::Claude, &servers()[..1], false)
            .unwrap_err();
        assert!(error.to_string().contains("disk full"), "{error}");
        fake_command(&machine, "claude");
        // The same URL in whatever scope needs nothing.
        has(
            &machine,
            "claude",
            "context7",
            &format!("context7:\n  Scope: Project config\n  URL: {CONTEXT7}\n"),
        );
        assert_eq!(
            machine
                .register(Agent::Claude, &servers()[..1], true)
                .unwrap(),
            [Unchanged]
        );
        assert_eq!(log(&machine, "claude"), "");
    }

    #[test]
    fn commands_run_in_the_home_directory() {
        let machine = machine();
        let home = machine.home.display();
        script(
            &machine,
            "codex",
            &format!("#!/bin/sh\n[ \"$2\" = get ] && exit 1\npwd -P >> '{home}/pwd'\n"),
        );
        machine
            .register(Agent::Codex, &servers()[..1], false)
            .unwrap();
        let ran_in = std::fs::read_to_string(machine.home.join("pwd")).unwrap();
        assert_eq!(
            Path::new(ran_in.trim()),
            std::fs::canonicalize(&machine.home).unwrap()
        );
    }

    #[test]
    fn codex_is_told_through_its_command_and_keeps_what_is_not_proxyboxs() {
        let machine = machine();
        fake_command(&machine, "codex");
        has(
            &machine,
            "codex",
            "context7",
            &format!(
                r#"{{"name":"context7","transport":{{"type":"streamable_http","url":"{CONTEXT7}"}}}}"#
            ),
        );
        has(
            &machine,
            "codex",
            "gh",
            r#"{"name":"gh","transport":{"type":"stdio","command":"gh-mcp"}}"#,
        );
        assert_eq!(
            machine.register(Agent::Codex, &servers(), false).unwrap(),
            [Unchanged, Kept]
        );
        assert_eq!(log(&machine, "codex"), "");

        assert_eq!(
            machine.register(Agent::Codex, &servers(), true).unwrap(),
            [Unchanged, Registered]
        );
        assert_eq!(log(&machine, "codex"), format!("mcp add gh --url {GH}\n"));

        std::fs::remove_file(machine.home.join("codex.context7")).unwrap();
        assert_eq!(
            machine
                .register(Agent::Codex, &servers()[..1], false)
                .unwrap(),
            [Registered]
        );
        assert_eq!(
            log(&machine, "codex"),
            format!("mcp add context7 --url {CONTEXT7}\n")
        );
    }

    #[test]
    fn a_command_that_fails_says_what_it_said() {
        let machine = machine();
        script(
            &machine,
            "codex",
            "#!/bin/sh\necho 'no such thing' >&2\nexit 3\n",
        );
        let error = machine
            .register(Agent::Codex, &servers(), false)
            .unwrap_err();
        let said = error.to_string();
        assert!(said.contains("codex mcp add context7"), "{said}");
        assert!(said.contains("no such thing"), "{said}");
    }

    #[test]
    fn cursors_file_gains_the_servers_and_keeps_the_rest() {
        let machine = machine();
        let path = machine.cursor_file();
        let written = || std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            machine
                .register(Agent::Cursor, &servers()[..1], false)
                .unwrap(),
            [Registered]
        );
        assert_eq!(
            written(),
            format!(
                "{{\n  \"mcpServers\": {{\n    \"context7\": {{\n      \"url\": \"{CONTEXT7}\"\n    }}\n  }}\n}}\n"
            )
        );

        // The order of the keys stays; ProxyBox's entry keeps its headers; the command of
        // the same name is somebody's own.
        let before = r#"{
  "zeta": true,
  "mcpServers": {
    "local": {"command": "npx", "args": ["x"]},
    "context7": {"url": "http://old:8080/v1/mcp/context7", "headers": {"A": "b"}},
    "gh": {"command": "gh-mcp"}
  },
  "alpha": 1
}"#;
        std::fs::write(&path, before).unwrap();
        assert_eq!(
            machine.register(Agent::Cursor, &servers(), false).unwrap(),
            [Registered, Kept]
        );
        let after = format!(
            r#"{{
  "zeta": true,
  "mcpServers": {{
    "local": {{
      "command": "npx",
      "args": [
        "x"
      ]
    }},
    "context7": {{
      "url": "{CONTEXT7}",
      "headers": {{
        "A": "b"
      }}
    }},
    "gh": {{
      "command": "gh-mcp"
    }}
  }},
  "alpha": 1
}}
"#
        );
        assert_eq!(written(), after);

        // Nothing to change: the file is not written at all.
        std::fs::write(
            &path,
            before.replace("http://old:8080/v1/mcp/context7", CONTEXT7),
        )
        .unwrap();
        let untouched = written();
        assert_eq!(
            machine.register(Agent::Cursor, &servers(), false).unwrap(),
            [Unchanged, Kept]
        );
        assert_eq!(written(), untouched);

        assert_eq!(
            machine.register(Agent::Cursor, &servers(), true).unwrap(),
            [Unchanged, Registered]
        );
        assert!(written().contains(&format!("\"gh\": {{\n      \"url\": \"{GH}\"\n    }}")));

        std::fs::write(&path, "[]").unwrap();
        assert!(matches!(
            machine.register(Agent::Cursor, &servers(), false),
            Err(McpSetupError::Json { .. })
        ));
        assert_eq!(written(), "[]");
    }

    fn yaml(text: &str, servers: &[Server], replace: bool) -> (Option<String>, Vec<Outcome>) {
        hermes_yaml(text, servers, replace).unwrap()
    }

    #[test]
    fn hermes_gains_a_block_when_it_has_none() {
        let entry = format!("mcp_servers:\n  context7:\n    url: \"{CONTEXT7}\"\n");
        let one = &servers()[..1];
        assert_eq!(
            yaml("", one, false),
            (Some(entry.clone()), vec![Registered])
        );
        assert_eq!(
            yaml("model:\n  default: x\n\n", one, false).0.unwrap(),
            format!("model:\n  default: x\n\n{entry}")
        );
        assert_eq!(
            yaml("mcp_servers: {}  # none yet\nmodel: x\n", one, false)
                .0
                .unwrap(),
            format!("{entry}model: x\n")
        );
        assert_eq!(
            yaml("a: 1\r\nmcp_servers:\r\n", one, false).0.unwrap(),
            entry
                .replace("mcp_servers:", "a: 1\nmcp_servers:")
                .replace('\n', "\r\n")
        );
    }

    const HERMES: &str = "\
# my config
model:
  default: x   # keep
mcp_servers:
    # the docs
    context7:
        timeout: 30
        headers:
            url: not-this-one
        url: http://old:8080/v1/mcp/context7  # moved
        tools:
            include: [a]
    local:
        command: npx
    gh:
        command: gh-mcp
        args: [serve]

# the gateway
gateway:
  port: 1
";

    #[test]
    fn hermes_entries_of_proxyboxs_get_the_url_and_the_rest_is_kept() {
        let (edited, outcomes) = yaml(HERMES, &servers(), false);
        assert_eq!(outcomes, [Registered, Kept]);
        let edited = edited.unwrap();
        assert_eq!(
            edited,
            HERMES.replace(
                "url: http://old:8080/v1/mcp/context7  # moved",
                &format!("url: \"{CONTEXT7}\"")
            )
        );
        // Doing it again changes nothing, and nothing is written.
        assert_eq!(
            yaml(&edited, &servers(), false),
            (None, vec![Unchanged, Kept])
        );
    }

    #[test]
    fn hermes_entries_that_are_something_else_are_replaced_only_when_asked() {
        let (edited, outcomes) = yaml(HERMES, &servers()[1..], true);
        assert_eq!(outcomes, [Registered]);
        assert_eq!(
            edited.unwrap(),
            HERMES.replace(
                "    gh:\n        command: gh-mcp\n        args: [serve]\n",
                &format!("    gh:\n      url: \"{GH}\"\n")
            )
        );
        // An entry on one line is somebody's own too.
        let inline = "mcp_servers:\n  gh: {url: x}\n";
        assert_eq!(yaml(inline, &servers()[1..], false), (None, vec![Kept]));
    }

    #[test]
    fn hermes_entries_are_added_at_the_end_of_the_block() {
        let before = "mcp_servers:\n  local:\n    command: npx\n\n# next\nother: 1\n";
        assert_eq!(
            yaml(before, &servers()[1..], false).0.unwrap(),
            format!(
                "mcp_servers:\n  local:\n    command: npx\n  gh:\n    url: \"{GH}\"\n\n# next\nother: 1\n"
            )
        );
    }

    #[test]
    fn hermes_blocks_written_inline_are_left_alone() {
        let found = hermes_yaml("mcp_servers: {a: {url: x}}\n", &servers(), true).unwrap_err();
        assert_eq!(found, "mcp_servers: {a: {url: x}}");
    }

    #[test]
    fn files_are_written_whole_and_through_links() {
        let machine = machine();
        let dotfiles = machine.home.join("dotfiles");
        std::fs::create_dir_all(&dotfiles).unwrap();
        std::fs::create_dir_all(machine.home.join(".hermes")).unwrap();
        std::fs::write(dotfiles.join("hermes.yaml"), "model: x\n").unwrap();
        std::os::unix::fs::symlink(dotfiles.join("hermes.yaml"), machine.hermes_file()).unwrap();

        machine
            .register(Agent::Hermes, &servers()[..1], false)
            .unwrap();
        let expected = format!("model: x\n\nmcp_servers:\n  context7:\n    url: \"{CONTEXT7}\"\n");
        assert_eq!(
            std::fs::read_to_string(dotfiles.join("hermes.yaml")).unwrap(),
            expected
        );
        assert!(
            std::fs::symlink_metadata(machine.hermes_file())
                .unwrap()
                .is_symlink()
        );
        for dir in [dotfiles, machine.home.join(".hermes")] {
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
        }
    }
}
