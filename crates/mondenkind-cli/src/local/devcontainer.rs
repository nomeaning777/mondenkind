//! A repository's own `devcontainer.json`, brought up by the official `devcontainer` CLI.
//!
//! The file is not interpreted here. The CLI is given a copy with what `local` needs changed
//! (`--override-config`): the network, ProxyBox's variables and the agents' directories. A
//! configuration of Compose's gets one more Compose file, which puts every service on the
//! environment's network. What came of it is then read from Docker, and held against what an
//! environment has to be.
//!
//! The image is built, and features are installed, on the machine's own network, as trusted as
//! building the repository outside is. `postCreateCommand` and the like run once the container
//! is behind ProxyBox.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Map, Value, json};

use super::config::{Config, Slot};
use super::inside::{self, AgentDir};
use super::proxybox::{self, LABEL};
use super::state::{Environment, Paths};
use super::{LocalError, docker};

/// An SSH server for images that bring none.
const SSHD_FEATURE: &str = "ghcr.io/devcontainers/features/sshd:1";
/// What the CLI's log says when the image does not take it.
const SSHD_FAILED: &[u8] = b"(ghcr.io/devcontainers/features/sshd) failed to install";
/// Options of `docker run`'s that would give the container another network than its own.
const NETWORK_OPTIONS: [&str; 12] = [
    "--network",
    "--net",
    "--ip",
    "--ip6",
    "--dns",
    "--dns-option",
    "--dns-search",
    "--link",
    "--network-alias",
    "--net-alias",
    "--publish",
    "-p",
];

/// The variables `gh` and its like take a GitHub token from. The host's values are for nobody
/// inside: a configuration may hand any variable on (`${localEnv:GH_TOKEN}`, or a Compose
/// file's `${GH_TOKEN}`), so the CLI is run without these.
const GITHUB_TOKENS: [&str; 4] = [
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
];
/// Variables that say who and where the user is, which most configurations ask for and nobody
/// needs a warning of. What is mounted from the home directory is looked at by itself.
const WHO_AND_WHERE: [&str; 5] = ["HOME", "USER", "USERNAME", "USERPROFILE", "PWD"];
/// Names the project Compose and the CLI make the services in.
const PROJECT_ENV: &str = "COMPOSE_PROJECT_NAME";

/// The configuration the repository at `workspace` brings, where the specification says
/// tools look for it.
pub fn find(workspace: &Path) -> Result<Option<PathBuf>, LocalError> {
    for name in [".devcontainer/devcontainer.json", ".devcontainer.json"] {
        let path = workspace.join(name);
        if path.is_file() {
            return Ok(Some(path));
        }
    }
    // One directory further down there may be several, for people to choose from.
    let mut others: Vec<PathBuf> = std::fs::read_dir(workspace.join(".devcontainer"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path().join("devcontainer.json"))
        .filter(|path| path.is_file())
        .collect();
    others.sort();
    match others.len() {
        0 | 1 => Ok(others.pop()),
        _ => Err(LocalError::SeveralConfigurations(others)),
    }
}

/// Where the `devcontainer` CLI is.
#[derive(Debug)]
enum Cli {
    /// On this machine.
    Installed {
        /// The Compose project its services are to be of.
        project: String,
    },
    /// In an image built here, run as this user with the machine's Docker socket. Of this
    /// machine's variables it has none but those in `options`.
    Image { image: String, options: Vec<String> },
}

impl Cli {
    fn find(paths: &Paths, workspace: &Path, environment: &str) -> Result<Self, LocalError> {
        // A project of the environment's own, whatever name the files give theirs: in one that
        // is there already, Compose would take the user's other containers for its own.
        let project = format!("mondenkind-local-{environment}");
        if crate::setup::which("devcontainer").is_some() {
            return Ok(Self::Installed { project });
        }
        // SAFETY: these cannot fail and touch no memory.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let image = proxybox::build(
            "devcontainer",
            include_str!("images/devcontainer.Dockerfile"),
            &[("UID", uid.to_string()), ("GID", gid.to_string())],
        )?;
        let socket = socket()?;
        let mut options = vec![
            "--user".to_owned(),
            format!("{uid}:{gid}"),
            "--env".to_owned(),
            format!("HOME={}", paths.home.display()),
            "--env".to_owned(),
            format!("DOCKER_CONFIG={}", registries(paths)?.display()),
            "--env".to_owned(),
            format!("{PROJECT_ENV}={project}"),
            "--mount".to_owned(),
            inside::mount("bind", &socket, "/var/run/docker.sock"),
            // A home of its own, for what the CLI keeps there.
            "--tmpfs".to_owned(),
            format!("{}:uid={uid},gid={gid},mode=700", paths.home.display()),
            "--tmpfs".to_owned(),
            format!("/tmp:uid={uid},gid={gid},mode=1777"),
        ];
        for dir in [&paths.state, workspace] {
            let dir = dir.to_string_lossy();
            options.extend(["--mount".to_owned(), inside::mount("bind", &dir, &dir)]);
        }
        if let Some(group) = group_of(&image, &socket) {
            options.extend(["--group-add".to_owned(), group]);
        }
        Ok(Self::Image { image, options })
    }

    /// `program` (`devcontainer`, or `docker` as that one has it) with `args`.
    fn command(&self, program: &str, args: &[String]) -> Command {
        match self {
            Self::Installed { project } => {
                let mut command = Command::new(program);
                command.args(args).env(PROJECT_ENV, project);
                for name in GITHUB_TOKENS {
                    command.env_remove(name);
                }
                command
            }
            Self::Image { image, options } => {
                let mut command = docker::command(["run", "--rm", "--interactive"]);
                command
                    .args(options)
                    .args(["--label", LABEL, image, program])
                    .args(args);
                command
            }
        }
    }

    /// Runs it with its progress shown, and returns what it printed as its result. With
    /// `sshd_added`, mondenkind added the SSH server's feature, which `--no-ssh` does without
    /// where the image does not take it.
    fn run(&self, program: &str, args: &[String], sshd_added: bool) -> Result<String, LocalError> {
        let start = |source| LocalError::Start {
            program: program.to_owned(),
            source,
        };
        let mut child = self
            .command(program, args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(start)?;
        let log = child.stderr.take();
        // The log is shown as it comes, and read for whether the SSH server failed.
        let shown = std::thread::spawn(move || {
            log.map(|log| show(log, &mut std::io::stderr(), SSHD_FAILED))
                .unwrap_or(false)
        });
        let output = child.wait_with_output().map_err(start)?;
        let sshd_failed = shown.join().unwrap_or(false);
        let said = String::from_utf8_lossy(&output.stdout).into_owned();
        if output.status.success() {
            return Ok(said);
        }
        // What it printed as its result says why, shorter than its log above does.
        let why = result(&said).ok().and_then(|result| {
            let text = |key: &str| result.get(key)?.as_str().map(str::to_owned);
            text("message").or_else(|| text("description"))
        });
        let mut why =
            why.unwrap_or_else(|| format!("{program} {} failed", args.first().map_or("", |a| a)));
        if sshd_added && sshd_failed {
            why.push_str(&format!(
                "\nThe image does not take {SSHD_FEATURE}, which is for Debian, Ubuntu and the like: do without SSH, with --no-ssh"
            ));
        }
        Err(LocalError::Devcontainer(why))
    }

    fn json(&self, args: &[String], sshd_added: bool) -> Result<Value, LocalError> {
        result(&self.run("devcontainer", args, sshd_added)?)
    }
}

/// Copies `log` to `to` as it comes, and returns whether `sought` was in it.
fn show(mut log: impl Read, to: &mut impl Write, sought: &[u8]) -> bool {
    let mut found = false;
    // The end of what came before, for what is cut in two between reads.
    let mut before: Vec<u8> = Vec::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = match log.read(&mut buffer) {
            Ok(0) | Err(_) => return found,
            Ok(read) => read,
        };
        let _ = to.write_all(&buffer[..read]);
        before.extend_from_slice(&buffer[..read]);
        found |= before.windows(sought.len()).any(|window| window == sought);
        let keep = sought.len().saturating_sub(1).min(before.len());
        before.drain(..before.len() - keep);
    }
}

/// The CLI's result: the last line of what it printed, as JSON.
fn result(said: &str) -> Result<Value, LocalError> {
    said.lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .and_then(|line| serde_json::from_str(line).ok())
        .ok_or_else(|| LocalError::Devcontainer("it printed no result".to_owned()))
}

/// The engine's socket, as the containers of this machine can mount it.
fn socket() -> Result<String, LocalError> {
    const USUAL: &str = "/var/run/docker.sock";
    // With Docker Desktop and its like the engine is in a machine of its own, where the
    // socket is at the usual place whatever its path is here.
    if cfg!(target_os = "macos") {
        return Ok(USUAL.to_owned());
    }
    let endpoint = match std::env::var("DOCKER_HOST") {
        Ok(host) if !host.is_empty() => host,
        _ => docker::output([
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ])?,
    };
    endpoint
        .strip_prefix("unix://")
        .map(str::to_owned)
        .ok_or(LocalError::RemoteEngine(endpoint))
}

/// The group the socket belongs to, as containers see it.
fn group_of(image: &str, socket: &str) -> Option<String> {
    docker::output([
        "run",
        "--rm",
        "--network",
        "none",
        "--mount",
        &inside::mount("bind", socket, "/var/run/docker.sock"),
        image,
        "stat",
        "-c",
        "%g",
        "/var/run/docker.sock",
    ])
    .ok()
    .filter(|group| !group.is_empty())
}

/// A directory with the user's logins to registries, for the CLI in the image: those written
/// down in Docker's configuration. Helpers that keep logins elsewhere are not in the image,
/// and naming them would fail every pull, the public images' included.
fn registries(paths: &Paths) -> Result<PathBuf, LocalError> {
    let own = std::env::var_os("DOCKER_CONFIG")
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.home.join(".docker"));
    let configuration: Value = std::fs::read(own.join("config.json"))
        .ok()
        .and_then(|text| serde_json::from_slice(&text).ok())
        .unwrap_or_default();
    let helped = configuration.get("credsStore").is_some();
    let logins = match configuration.get("auths") {
        Some(logins) if !helped => logins.clone(),
        _ => json!({}),
    };
    let dir = paths.state.join("docker");
    std::fs::create_dir_all(&dir).map_err(|source| LocalError::Write {
        path: dir.clone(),
        source,
    })?;
    super::state::write(
        &dir.join("config.json"),
        json!({ "auths": logins }).to_string().as_bytes(),
    )?;
    Ok(dir)
}

/// What an environment of the repository's configuration is made with.
pub struct Plan<'a> {
    pub config: &'a Config,
    pub paths: &'a Paths,
    pub workspace: &'a Path,
    /// The repository's `devcontainer.json`.
    pub file: &'a Path,
    /// The agents' directories.
    pub dirs: &'a [AgentDir],
    /// Further directories of this machine's to mount at their own paths.
    pub also: &'a [PathBuf],
    /// Whether the container is to have an SSH server.
    pub ssh: bool,
}

/// A container the CLI brought up, whose `postCreateCommand` and the like are still to run.
pub struct Made {
    cli: Cli,
    options: Vec<String>,
}

/// The name of the copy the CLI is given of an environment's configuration.
fn override_name(environment: &str) -> String {
    format!("{environment}.devcontainer.json")
}

/// The name of the Compose file added to an environment's.
fn compose_name(environment: &str) -> String {
    format!("{environment}.compose.yaml")
}

/// Removes what was written for `environment`.
pub fn forget(paths: &Paths, environment: &str) {
    for name in [override_name(environment), compose_name(environment)] {
        // Not there for an environment made otherwise.
        let _ = std::fs::remove_file(paths.state.join(name));
    }
}

/// Brings up the container of `environment`'s, and fills in what is known of it then.
pub fn up(plan: &Plan<'_>, environment: &mut Environment) -> Result<Made, LocalError> {
    let Plan {
        config,
        paths,
        workspace,
        file,
        ..
    } = *plan;
    let cli = Cli::find(paths, workspace, &environment.name)?;
    let mut options = vec![
        "--workspace-folder".to_owned(),
        workspace.display().to_string(),
        "--config".to_owned(),
        file.display().to_string(),
    ];
    let read = cli.json(&with("read-configuration", &options), false)?;
    let Some(Value::Object(mut configuration)) = read.get("configuration").cloned() else {
        return Err(LocalError::Devcontainer("no configuration".to_owned()));
    };
    if configuration.contains_key("initializeCommand") {
        eprintln!(
            "mondenkind: warning: {} has an initializeCommand, which runs outside the environment",
            file.display()
        );
    }
    if matches!(cli, Cli::Installed { .. }) {
        let text = std::fs::read_to_string(file).map_err(|source| LocalError::Read {
            path: file.to_owned(),
            source,
        })?;
        for warning in handed_on(&text, |name| std::env::var_os(name).is_some()) {
            eprintln!("mondenkind: warning: {}: {warning}", file.display());
        }
    }
    let slot = config.slot(environment.slot);
    let mut variables = inside::variables(slot);
    for dir in plan.dirs {
        variables.push((dir.variable.to_owned(), dir.target()));
    }
    let composed = configuration.contains_key("dockerComposeFile");
    let mut mounts: Vec<String> = plan
        .dirs
        .iter()
        .map(|dir| {
            let mut mount = dir.mount();
            // Shared by the environments: not one of the Compose project's own.
            if composed && dir.is_volume() {
                mount.push_str(",external=true");
            }
            mount
        })
        .collect();
    mounts.extend(plan.also.iter().map(|dir| {
        let dir = dir.to_string_lossy();
        inside::mount("bind", &dir, &dir)
    }));
    let dropped = own_network(&mut configuration, environment, slot, &variables, &mounts);
    if !dropped.is_empty() {
        eprintln!(
            "mondenkind: warning: {}: left out, as the environment's network is ProxyBox's: {}",
            file.display(),
            dropped.join(" ")
        );
    }
    if composed {
        compose(
            &cli,
            &mut configuration,
            file,
            paths,
            environment,
            slot,
            &variables,
        )?;
    }
    let overriding = paths.state.join(override_name(&environment.name));
    super::state::write(
        &overriding,
        Value::Object(configuration).to_string().as_bytes(),
    )?;
    options.extend([
        "--override-config".to_owned(),
        overriding.display().to_string(),
        "--id-label".to_owned(),
        format!("{LABEL}.environment={}", environment.name),
    ]);
    let mut features = Map::new();
    if plan.ssh {
        features.insert(SSHD_FEATURE.to_owned(), json!({}));
    }
    for (name, with) in &config.devcontainer_features {
        features.insert(
            name.clone(),
            serde_json::to_value(with).map_err(LocalError::Encode)?,
        );
    }
    let mut up = with("up", &options);
    up.extend(
        [
            "--skip-post-create",
            // The file would be written into the repository, with the features added here.
            "--no-lockfile",
            "--additional-features",
        ]
        .map(str::to_owned),
    );
    up.push(Value::Object(features).to_string());
    let made = cli.json(&up, plan.ssh)?;
    let text = |key: &str| made.get(key).and_then(Value::as_str).map(str::to_owned);
    environment.container = text("containerId");
    environment.user = text("remoteUser").unwrap_or_else(|| "root".to_owned());
    environment.folder =
        text("remoteWorkspaceFolder").unwrap_or_else(|| workspace.display().to_string());
    if environment.container.is_none() {
        return Err(LocalError::Devcontainer(
            "its result names no container".to_owned(),
        ));
    }
    Ok(Made { cli, options })
}

impl Made {
    /// The variables the configuration gives what is run in the container (`remoteEnv`), with
    /// the container's own filled in.
    pub fn read_variables(&self, environment: &mut Environment) -> Result<(), LocalError> {
        let mut args = with("read-configuration", &self.options);
        args.push("--include-merged-configuration".to_owned());
        let read = self.cli.json(&args, false)?;
        environment.variables = read
            .pointer("/mergedConfiguration/remoteEnv")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
            .collect();
        Ok(())
    }

    /// Runs the configuration's `onCreateCommand`, `postCreateCommand` and the rest, those
    /// that are due, in the container.
    pub fn run_commands(&self) -> Result<(), LocalError> {
        self.cli
            .json(&with("run-user-commands", &self.options), false)
            .map(|_| ())
    }
}

fn with(command: &str, options: &[String]) -> Vec<String> {
    std::iter::once(command.to_owned())
        .chain(options.iter().cloned())
        .collect()
}

/// Gives the configuration the environment's network, `variables` and `mounts`, in place of
/// any network it names: what was left out for it.
fn own_network(
    configuration: &mut Map<String, Value>,
    environment: &Environment,
    slot: Slot,
    variables: &[(String, String)],
    mounts: &[String],
) -> Vec<String> {
    let mut dropped = Vec::new();
    if !configuration.contains_key("dockerComposeFile") {
        let given: Vec<String> = configuration
            .get("runArgs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|argument| argument.as_str().map(str::to_owned))
            .collect();
        let (mut kept, without) = without_network(given);
        dropped = without;
        if !kept
            .iter()
            .any(|a| a == "-h" || a.starts_with("--hostname"))
        {
            kept.push(format!("--hostname={}", environment.name));
        }
        kept.extend([
            format!("--network={}", proxybox::network(environment.slot)),
            format!("--ip={}", slot.environment()),
            format!("--dns={}", slot.proxybox()),
            format!("--label={}", proxybox::label_of(&environment.name)),
        ]);
        configuration.insert("runArgs".to_owned(), json!(kept));
        // Ports published on this machine: there is no way in but ProxyBox's.
        if let Some(port) = configuration.remove("appPort") {
            dropped.push(format!("appPort {port}"));
        }
    }
    let theirs = configuration
        .entry("containerEnv")
        .or_insert_with(|| json!({}));
    if let Some(theirs) = theirs.as_object_mut() {
        for (name, value) in variables {
            if is_theirs_to_say(name) && theirs.contains_key(name) {
                continue;
            }
            theirs.insert(name.clone(), json!(value));
        }
    }
    let theirs = configuration.entry("mounts").or_insert_with(|| json!([]));
    if let Some(theirs) = theirs.as_array_mut() {
        theirs.extend(mounts.iter().map(|mount| json!(mount)));
    }
    dropped
}

/// What to say of the variables of this machine's that the configuration `text` asks for, of
/// those that are `set`.
fn handed_on(text: &str, set: impl Fn(&str) -> bool) -> Vec<String> {
    let (tokens, others): (Vec<String>, Vec<String>) = variables_asked_for(text)
        .into_iter()
        .filter(|name| set(name) && !WHO_AND_WHERE.contains(&name.as_str()))
        .partition(|name| GITHUB_TOKENS.contains(&name.as_str()));
    let mut said = Vec::new();
    if !tokens.is_empty() {
        said.push(format!(
            "left empty, as GitHub's token stays outside and ProxyBox puts it into requests: {}",
            tokens.join(", ")
        ));
    }
    if !others.is_empty() {
        said.push(format!(
            "it takes these variables of this machine's, whose values can be read inside then: {}",
            others.join(", ")
        ));
    }
    said
}

/// The variables of this machine's that a `devcontainer.json` asks for, as
/// `${localEnv:NAME}`, `${localEnv:NAME:default}` or `${env:NAME}`, outside its comments.
fn variables_asked_for(text: &str) -> BTreeSet<String> {
    let text = without_comments(text);
    text.split("${")
        .skip(1)
        .filter_map(|rest| rest.split_once('}'))
        .filter_map(|(inside, _)| {
            let mut parts = inside.split(':');
            matches!(parts.next(), Some("localEnv" | "env"))
                .then(|| parts.next())
                .flatten()
        })
        .map(str::to_owned)
        .collect()
}

/// JSON with comments, without them.
fn without_comments(text: &str) -> String {
    let mut kept = String::new();
    let mut rest = text.chars().peekable();
    let mut quoted = false;
    while let Some(c) = rest.next() {
        match (c, rest.peek()) {
            ('\\', Some(_)) if quoted => {
                kept.push(c);
                kept.extend(rest.next());
                continue;
            }
            ('"', _) => quoted = !quoted,
            ('/', Some('/')) if !quoted => {
                while rest.next_if(|c| *c != '\n').is_some() {}
                continue;
            }
            ('/', Some('*')) if !quoted => {
                rest.next();
                let mut last = ' ';
                for c in rest.by_ref() {
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
                continue;
            }
            _ => {}
        }
        kept.push(c);
    }
    kept
}

/// Whether the repository's value of a variable stays: not where ProxyBox is, nor which CA is
/// to be trusted.
fn is_theirs_to_say(name: &str) -> bool {
    matches!(
        name,
        "BASH_ENV" | "GIT_TERMINAL_PROMPT" | "CLAUDE_CONFIG_DIR" | "CODEX_HOME"
    )
}

/// `docker run`'s arguments without those of [`NETWORK_OPTIONS`], and those.
fn without_network(arguments: Vec<String>) -> (Vec<String>, Vec<String>) {
    let (mut kept, mut dropped) = (Vec::new(), Vec::new());
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let (name, value) = match argument.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (argument.as_str(), None),
        };
        if matches!(name, "-P" | "--publish-all") {
            dropped.push(argument);
        } else if NETWORK_OPTIONS.contains(&name) {
            let apart = if value.is_none() {
                arguments.next()
            } else {
                None
            };
            dropped.push(argument);
            dropped.extend(apart);
        } else {
            kept.push(argument);
        }
    }
    (kept, dropped)
}

/// Adds a Compose file that puts every service on the environment's network, and on no other.
fn compose(
    cli: &Cli,
    configuration: &mut Map<String, Value>,
    file: &Path,
    paths: &Paths,
    environment: &Environment,
    slot: Slot,
    variables: &[(String, String)],
) -> Result<(), LocalError> {
    let dir = file.parent().unwrap_or(file);
    let files: Vec<String> = match configuration.get("dockerComposeFile") {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(several)) => several
            .iter()
            .filter_map(|file| file.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    };
    let service = configuration
        .get("service")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut args = vec!["compose".to_owned()];
    for file in &files {
        args.extend([
            "--file".to_owned(),
            dir.join(file).to_string_lossy().into_owned(),
        ]);
    }
    args.extend(["--profile", "*", "config", "--services"].map(str::to_owned));
    let services = cli.run("docker", &args, false)?;
    let added = paths.state.join(compose_name(&environment.name));
    super::state::write(
        &added,
        compose_file(
            services.lines(),
            &service,
            &environment.name,
            slot,
            variables,
            &proxybox::network(environment.slot),
        )
        .as_bytes(),
    )?;
    let files: Vec<String> = files
        .into_iter()
        .chain([added.display().to_string()])
        .collect();
    configuration.insert("dockerComposeFile".to_owned(), json!(files));
    Ok(())
}

/// The Compose file itself. Values are written as JSON, which YAML takes.
fn compose_file<'a>(
    services: impl Iterator<Item = &'a str>,
    main: &str,
    environment: &str,
    slot: Slot,
    variables: &[(String, String)],
    network: &str,
) -> String {
    let mut text = String::from("# Written by `mondenkind local`.\nservices:\n");
    for service in services.filter(|service| !service.is_empty()) {
        let (address, given) = if service == main {
            let variables: Map<String, Value> = variables
                .iter()
                .filter(|(name, _)| !is_theirs_to_say(name))
                .map(|(name, value)| (name.clone(), json!(value)))
                .collect();
            (
                json!({ "ipv4_address": slot.environment().to_string() }),
                Value::Object(variables),
            )
        } else {
            (json!({}), json!({}))
        };
        text.push_str(&format!(
            "  {}:\n    network_mode: !reset null\n    networks: !override {}\n    dns: !override {}\n    ports: !reset []\n    labels: {}\n    environment: {given}\n",
            json!(service),
            json!({ "mondenkind": address }),
            json!([slot.proxybox().to_string()]),
            json!({ LABEL: environment }),
        ));
    }
    text.push_str(&format!(
        "networks:\n  mondenkind: {}\n",
        json!({ "name": network, "external": true })
    ));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_is_shown_whole_and_read_for_what_is_sought() {
        let log = b"step 1\nERROR: Feature \"SSH server\" (ghcr.io/devcontainers/features/sshd) failed to install! Look\n";
        // Read a few bytes at a time, so that what is sought is cut in two.
        struct Slowly<'a>(&'a [u8]);
        impl Read for Slowly<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let read = self.0.len().min(buffer.len()).min(7);
                buffer[..read].copy_from_slice(&self.0[..read]);
                self.0 = &self.0[read..];
                Ok(read)
            }
        }
        let mut shown = Vec::new();
        assert!(show(Slowly(log), &mut shown, SSHD_FAILED));
        assert_eq!(shown, log);
        let other = b"Error response from daemon: failed to set up container networking\n";
        assert!(!show(Slowly(other), &mut Vec::new(), SSHD_FAILED));
    }

    fn environment() -> Environment {
        Environment::new("app", 1, "/src/app".into())
    }

    fn slot() -> Slot {
        Config::default().slot(1)
    }

    #[test]
    fn the_container_is_on_its_environments_network_whatever_the_file_says() {
        let mut configuration = json!({
            "image": "debian",
            "runArgs": ["--network=host", "--cap-add=SYS_PTRACE", "--dns", "1.1.1.1", "-p", "80:80", "--init"],
            "appPort": 3000,
            "containerEnv": {"SSL_CERT_FILE": "/theirs", "CLAUDE_CONFIG_DIR": "/theirs", "OWN": "1"},
            "mounts": ["source=x,target=/x,type=volume"],
        });
        let configuration = configuration.as_object_mut().unwrap();
        let variables = [
            ("SSL_CERT_FILE".to_owned(), "/ours".to_owned()),
            ("CLAUDE_CONFIG_DIR".to_owned(), "/ours".to_owned()),
        ];
        let dropped = own_network(
            configuration,
            &environment(),
            slot(),
            &variables,
            &["type=volume,source=c,target=/c".to_owned()],
        );
        assert_eq!(
            dropped,
            [
                "--network=host",
                "--dns",
                "1.1.1.1",
                "-p",
                "80:80",
                "appPort 3000"
            ]
        );
        assert_eq!(
            configuration["runArgs"],
            json!([
                "--cap-add=SYS_PTRACE",
                "--init",
                "--hostname=app",
                "--network=mondenkind-local-1",
                "--ip=10.213.0.19",
                "--dns=10.213.0.18",
                "--label=dev.mondenkind.local=app"
            ])
        );
        assert_eq!(
            configuration["containerEnv"],
            json!({"SSL_CERT_FILE": "/ours", "CLAUDE_CONFIG_DIR": "/theirs", "OWN": "1"})
        );
        assert_eq!(configuration["mounts"].as_array().unwrap().len(), 2);
        assert!(!configuration.contains_key("appPort"));
    }

    #[test]
    fn every_service_of_a_compose_file_is_put_on_the_one_network() {
        let variables = [("MONDENKIND_API".to_owned(), "http://x:8080".to_owned())];
        let text = compose_file(
            "app\ndb\n".lines(),
            "app",
            "site",
            slot(),
            &variables,
            "mondenkind-local-1",
        );
        assert!(
            text.contains(
                "  \"app\":\n    network_mode: !reset null\n    networks: !override {\"mondenkind\":{\"ipv4_address\":\"10.213.0.19\"}}\n"
            ),
            "{text}"
        );
        assert!(text.contains("environment: {\"MONDENKIND_API\":\"http://x:8080\"}\n"));
        assert!(
            text.contains(
                "  \"db\":\n    network_mode: !reset null\n    networks: !override {\"mondenkind\":{}}\n"
            ),
            "{text}"
        );
        assert!(text.contains("\"external\":true"), "{text}");
        // Every one of them is known for the environment's, and goes with it.
        let label = "labels: {\"dev.mondenkind.local\":\"site\"}\n";
        assert_eq!(text.matches(label).count(), 2, "{text}");
    }

    #[test]
    fn the_hosts_variables_a_configuration_hands_on_are_named() {
        let text = r#"{
            // "remoteEnv": {"OLD": "${localEnv:COMMENTED_OUT}"},
            /* and "${localEnv:NEITHER}" */
            "image": "https://example.com/x", // not a comment from "//" on
            "containerEnv": {"GH_TOKEN": "${localEnv:GH_TOKEN}", "A": "\"${localEnv:NPM_TOKEN:none}"},
            "remoteEnv": {"B": "${env:OTHER}", "C": "${containerEnv:PATH}", "D": "${localEnv:UNSET}"},
            "mounts": ["source=${localEnv:HOME}${localEnv:USERPROFILE}/.aws,target=/a,type=bind"],
        }"#;
        assert_eq!(
            variables_asked_for(text).into_iter().collect::<Vec<_>>(),
            [
                "GH_TOKEN",
                "HOME",
                "NPM_TOKEN",
                "OTHER",
                "UNSET",
                "USERPROFILE"
            ]
        );
        let said = handed_on(text, |name| name != "UNSET");
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].starts_with("left empty") && said[0].ends_with(": GH_TOKEN"));
        assert!(said[1].ends_with(": NPM_TOKEN, OTHER"), "{said:?}");
        assert!(handed_on(text, |_| false).is_empty());
    }

    #[test]
    fn the_cli_has_no_github_token_and_a_project_of_the_environments_own() {
        let cli = Cli::Installed {
            project: "mondenkind-local-app".to_owned(),
        };
        let command = cli.command("devcontainer", &["up".to_owned()]);
        let given: Vec<_> = command.get_envs().collect();
        for name in GITHUB_TOKENS {
            assert!(given.contains(&(name.as_ref(), None)), "{given:?}");
        }
        assert!(given.contains(&(PROJECT_ENV.as_ref(), Some("mondenkind-local-app".as_ref()))));
    }

    #[test]
    fn the_result_is_the_last_line() {
        let said = "some log\n{\"outcome\":\"success\",\"containerId\":\"abc\"}\n\n";
        assert_eq!(result(said).unwrap()["containerId"], "abc");
        assert!(result("nothing").is_err());
    }

    #[test]
    fn a_configuration_is_found_where_tools_look_for_it() {
        let dir = std::env::temp_dir().join(format!("mondenkind-dc-{}", uuid::Uuid::new_v4()));
        let make = |name: &str| {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "{}").unwrap();
        };
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(find(&dir).unwrap(), None);
        make(".devcontainer/web/devcontainer.json");
        assert_eq!(
            find(&dir).unwrap(),
            Some(dir.join(".devcontainer/web/devcontainer.json"))
        );
        make(".devcontainer/api/devcontainer.json");
        assert!(matches!(
            find(&dir),
            Err(LocalError::SeveralConfigurations(found)) if found.len() == 2
        ));
        make(".devcontainer.json");
        assert_eq!(find(&dir).unwrap(), Some(dir.join(".devcontainer.json")));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
