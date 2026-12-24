//! `mondenkind local`: environments on one machine with Docker and nothing else. ProxyBox
//! runs as a container beside them, with one user, whoever runs this; the environments are
//! containers on networks that lead to it alone.
//!
//! It is for a person working with an agent: what the agent connects to is what the person
//! allowed, tokens stay outside, and more is asked for and allowed on the spot. It is not
//! the isolation of a machine of one's own (`docs/local.md` says what it does not do).
//!
//! - [`config`]: what the user says about it, and what holds otherwise.
//! - [`repository`]: what a repository says its own environment needs, used as the user
//!   trusted it.
//! - [`proxybox`]: ProxyBox's container, its definitions and the networks.
//! - [`inside`]: what is done in an environment's container, whoever made it.
//! - [`devcontainer`]: containers made from a repository's `devcontainer.json`.
//! - [`check`]: what a container turned out to be.
//! - [`provision`]: the user's own script, which every environment runs once.
//! - [`resident`]: the process that supplies the secrets and puts requests before the user,
//!   with [`requests`] and [`notify`].

use std::io::IsTerminal;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use jiff::Span;
use mondenkind_api as api;

use crate::client::ClientError;

mod check;
mod config;
mod devcontainer;
mod docker;
mod editor;
mod herdr;
mod inside;
mod notify;
mod provision;
mod proxybox;
mod repository;
mod requests;
mod resident;
mod state;
mod windows;

use config::Config;
use inside::AgentDir;
use state::{Environment, Paths};

/// The user of the image built here.
const USER: &str = "dev";
/// Lets `local` run inside an environment, for working on `local` itself.
const NESTED_ENV: &str = "MONDENKIND_LOCAL_ALLOW_NESTED";

#[derive(Debug, clap::Args)]
pub struct LocalArgs {
    #[command(subcommand)]
    pub command: LocalCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum LocalCommand {
    /// Make the environment of a repository, or have it run again: from its
    /// `devcontainer.json` where it has one, from a default image otherwise. Starts ProxyBox
    /// with the first one. Idempotent: run it again after a reboot, or to apply a change of
    /// what environments are allowed (`~/.config/mondenkind/local.toml`, and the repository's
    /// `.mondenkind/local.toml` once trusted).
    Up(UpArgs),
    /// Show what the repository's `.mondenkind/local.toml` asks for its environment and, if
    /// you agree, use it as it is now from the next `up` on. A file that is new, or changed
    /// since, gives nothing until it is trusted again.
    Trust(TrustArgs),
    /// Run a command in an environment, as its user, in the directory this one is in there:
    /// `mondenkind local run -- claude`. A shell without one.
    Run {
        #[command(flatten)]
        which: Which,
        /// The command and its arguments, after `--`.
        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Log in to an environment over SSH, or run a command there. Any SSH client gets in, at
    /// the port `status` says: `ssh -p 2200 dev@localhost`.
    Ssh {
        #[command(flatten)]
        which: Which,
        /// The command and its arguments, after `--`.
        #[arg(last = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Open an environment in VSCode, or in an editor made from it, with its Remote-SSH: at
    /// the host `ssh-config` names, which the SSH configuration is to have. In WSL, the editor
    /// of Windows, with the hosts of `ssh-config --windows`.
    Editor {
        /// code, code-insiders, cursor, windsurf or codium.
        #[arg(default_value = "code")]
        editor: String,
        #[command(flatten)]
        which: Which,
    },
    /// Open an environment in herdr, the terminal workspace for agents, as a remote machine:
    /// `herdr --remote mondenkind-<name>`, at the host `ssh-config` names, which the SSH
    /// configuration is to have. herdr puts its server into the environment over SSH.
    Herdr {
        #[command(flatten)]
        which: Which,
        /// herdr's own arguments, after `--`: `-- --session agents`.
        #[arg(last = true, value_name = "ARGS")]
        args: Vec<String>,
    },
    /// Print the environments for `~/.ssh/config`, as hosts named `mondenkind-<name>`.
    SshConfig {
        /// For the OpenSSH of the Windows around WSL, which VSCode there uses: for
        /// `%USERPROFILE%\.ssh\config`, with no path of WSL's in it.
        #[arg(long)]
        windows: bool,
    },
    /// List the environments.
    #[command(visible_alias = "ls")]
    Status,
    /// List what the environments asked for, newest last, or show one request; approve, deny
    /// and revoke.
    #[command(args_conflicts_with_subcommands = true)]
    Requests {
        /// Id of the request to show.
        id: Option<String>,
        #[command(subcommand)]
        command: Option<RequestsCommand>,
    },
    /// Remove an environment: its containers and its network, and what was approved for it.
    /// ProxyBox goes with the last one. Volumes stay: the agents' logins, and ProxyBox's
    /// state.
    Down {
        #[command(flatten)]
        which: Which,
        /// Every environment.
        #[arg(long, conflicts_with_all = ["name", "workspace"])]
        all: bool,
        /// The volumes as well: the agents' logins, and ProxyBox's CA and its record of what
        /// was done.
        #[arg(long, requires = "all")]
        volumes: bool,
    },
    /// The process that answers ProxyBox for the secrets and puts the requests before the
    /// user. `up` starts it.
    #[command(hide = true)]
    Resident,
}

#[derive(Debug, clap::Args)]
pub struct UpArgs {
    /// The directory to make an environment for, instead of the repository this one is in.
    #[arg(long, value_name = "DIR")]
    workspace: Option<PathBuf>,
    /// The environment's name, instead of the directory's.
    #[arg(long)]
    name: Option<String>,
    /// The `devcontainer.json` to use, where there are several.
    #[arg(long, value_name = "FILE", conflicts_with = "no_devcontainer")]
    devcontainer: Option<PathBuf>,
    /// Use the default image though the repository has a `devcontainer.json`.
    #[arg(long)]
    no_devcontainer: bool,
    /// Do without SSH: no server is added to the image a `devcontainer.json` names.
    #[arg(long)]
    no_ssh: bool,
}

#[derive(Debug, clap::Args)]
pub struct TrustArgs {
    /// The directory the environment is made for, instead of the repository this one is in.
    #[arg(long, value_name = "DIR")]
    workspace: Option<PathBuf>,
    /// Trust it without asking: for a file you have read.
    #[arg(long, short)]
    yes: bool,
    /// No longer use the file: from the next `up` on, the environment has nothing of it.
    #[arg(long, conflicts_with = "yes")]
    forget: bool,
}

/// Which environment is meant.
#[derive(Debug, clap::Args)]
pub struct Which {
    /// The environment, by name; the one this directory belongs to otherwise.
    #[arg(long, short)]
    name: Option<String>,
    /// The directory it was made for.
    #[arg(long, value_name = "DIR", conflicts_with = "name")]
    workspace: Option<PathBuf>,
}

#[derive(Debug, clap::Subcommand)]
pub enum RequestsCommand {
    /// Approve a request: for as long as it asks, or, where it does not say, until the
    /// environment is removed.
    Approve {
        id: String,
        /// How long it holds, such as 30m or 8h.
        #[arg(long = "for", value_name = "DURATION")]
        span: Option<Span>,
    },
    /// Deny a request.
    Deny { id: String },
    /// Take back what was approved: it stops applying at once.
    Revoke { id: String },
}

#[derive(Debug, thiserror::Error)]
pub enum LocalError {
    #[error(
        "this is an environment of ProxyBox's already: `mondenkind local` is for the machine around it. For more access from in here, `mondenkind request`"
    )]
    Nested,
    #[error("cannot run {program}: {source}")]
    Start {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("`{command}` failed: {detail}")]
    Docker { command: String, detail: String },
    #[error(
        "Docker Engine {version} is too old: `mondenkind local` needs {oldest} or later, whose networks can be isolated from this machine"
    )]
    OldEngine { version: String, oldest: u64 },
    #[error(
        "the devcontainer CLI needs Docker's socket, and Docker is at {0}; install the CLI here (`npm install -g @devcontainers/cli`), or use `--no-devcontainer`"
    )]
    RemoteEngine(String),
    #[error("{path}: {detail}", path = .path.display())]
    Config { path: PathBuf, detail: String },
    #[error("cannot read {path}: {source}", path = .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write {path}: {source}", path = .path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("could not encode or decode JSON: {0}")]
    Encode(#[from] serde_json::Error),
    #[error("HOME is not set")]
    NoHome,
    #[error("[mounts]: {path} is no directory", path = .0.display())]
    NoDirectory(PathBuf),
    #[error(
        "{path} holds your home directory, with your keys and logins; run this in a repository, or name the directory with --workspace", path = .0.display()
    )]
    Home(PathBuf),
    #[error(
        "there are {0} environments, which is as many as there can be; remove one with `mondenkind local down --name <name>`"
    )]
    Full(u8),
    #[error("{0:?} is no name for an environment: a-z, 0-9 and single - between them, 32 at most")]
    Name(String),
    #[error("there is another environment named {0}")]
    NameTaken(String),
    #[error("there is no environment named {0}; `mondenkind local status` lists them")]
    NoEnvironment(String),
    #[error("{path} has no environment; make one with `mondenkind local up`", path = .0.display())]
    NoEnvironmentAt(PathBuf),
    #[error("{0} is not running; `mondenkind local up` starts it")]
    NotUp(String),
    #[error("{0} answers no SSH: its image has no server, or it was made with --no-ssh")]
    NoSsh(String),
    #[error(
        "something here uses {network} already; set another range in ~/.config/mondenkind/local.toml, such as subnet = \"10.214.0.0/24\" ({detail})"
    )]
    Subnet { network: String, detail: String },
    #[error(
        "there are environments with addresses of another range than the subnet ~/.config/mondenkind/local.toml names: remove them with `mondenkind local down --all`, or put the range back"
    )]
    OtherSubnet,
    #[error(
        "one of the ports {first} to {last} is taken; set another first one in ~/.config/mondenkind/local.toml, such as ssh_port = 2300 ({detail})"
    )]
    Ports {
        first: u16,
        last: u16,
        detail: String,
    },
    #[error("ProxyBox is not running; `mondenkind local up` starts it")]
    NoProxyBox,
    #[error("ProxyBox does not answer: {detail}\n{logs}")]
    NotReady { detail: String, logs: String },
    #[error(
        "the container {container} has {address} on {network}, the address of the environment's own, and is not one of the environment's: remove it, or take it off the network with `docker network disconnect {network} {container}`, and run `mondenkind local up` again"
    )]
    AddressTaken {
        address: std::net::Ipv4Addr,
        network: String,
        container: String,
    },
    #[error("ProxyBox, started from the image {image}, has ended. It said last:\n{logs}")]
    Ended { image: String, logs: String },
    #[error("ProxyBox has no CLI for {0}, the machine the environment is built for")]
    NoCli(String),
    #[error("ProxyBox refuses the configuration: {0}")]
    Definitions(#[source] ClientError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("devcontainer: {0}")]
    Devcontainer(String),
    #[error("the repository has several configurations; choose one with --devcontainer: {}", shown(.0))]
    SeveralConfigurations(Vec<PathBuf>),
    #[error(
        "the container is on other networks than its environment's ({}), where it would reach what ProxyBox is to decide on; it was removed", .0.join(", ")
    )]
    OtherNetworks(Vec<String>),
    #[error("the earlier resident process does not end")]
    ResidentStays,
    #[error("{program} failed: {detail}")]
    Notify { program: String, detail: String },
    #[error("there is no request {0}; `mondenkind local requests` lists them")]
    NoRequest(String),
    #[error("{0:?} is no editor known here: code, code-insiders, cursor, windsurf or codium")]
    UnknownEditor(String),
    #[error(
        "{file} does not take {host} to port {port} of this machine, as {needs} needs: add what `{add}` prints there (in place of an earlier {host}, where it has one), then run this again"
    )]
    NoSshHost {
        host: String,
        port: u16,
        file: &'static str,
        add: &'static str,
        needs: &'static str,
    },
    #[error(
        "herdr is not on the PATH here: install it (https://herdr.dev/tui/docs/install/), then run this again"
    )]
    NoHerdr,
    #[error("{program} cannot be run{where_}: install {title}, with `{program}` on the PATH")]
    NoEditor {
        title: &'static str,
        program: &'static str,
        where_: &'static str,
    },
    #[error("`{command}` failed: {detail}")]
    EditorFailed { command: String, detail: String },
    #[error(
        "{argument:?} is not handed to cmd.exe of Windows, which could take some of its characters for commands: open the folder from {title} instead, with Remote-SSH on the host {host}"
    )]
    NotForCmd {
        argument: String,
        title: &'static str,
        host: String,
    },
    #[error(
        "cmd.exe of Windows is in no directory of the PATH here: WSL's interop with Windows is off, or the PATH has none of Windows's (appendWindowsPath in /etc/wsl.conf)"
    )]
    NoCmd,
    #[error(
        "the request asks for a temporary secret, whose value ProxyBox takes on its user API alone; a local ProxyBox has none. Deny it, or give the environment the secret through ~/.config/mondenkind/local.toml"
    )]
    TemporarySecret,
    #[error("{path} has no {file}", path = .0.display(), file = repository::FILE)]
    NoRepositoryFile(PathBuf),
    #[error(
        "trusting a file needs an answer, and there is no terminal to ask in: read what it asks for, then run this again with --yes"
    )]
    NotAsked,
    #[error(
        "[permission_sets.{name}] of ~/.config/mondenkind/local.toml has the name the environment {environment} knows a set of its repository's by: name yours otherwise"
    )]
    SetClash { name: String, environment: String },
    #[error("{path} failed in the environment ({status})", path = .path.display())]
    Provision { path: PathBuf, status: String },
}

fn shown(paths: &[PathBuf]) -> String {
    let paths: Vec<String> = paths.iter().map(|p| p.display().to_string()).collect();
    paths.join(", ")
}

/// Runs a subcommand of `local`'s.
pub async fn run(args: LocalArgs, json: bool) -> Result<ExitCode, LocalError> {
    if is_environment() && std::env::var_os(NESTED_ENV).is_none() {
        return Err(LocalError::Nested);
    }
    let paths = Paths::find()?;
    match args.command {
        LocalCommand::Up(args) => up(&paths, &args).await?,
        LocalCommand::Trust(args) => {
            let workspace = workspace(args.workspace.as_deref(), &paths.home)?;
            if args.forget {
                repository::forget(&paths, &workspace)?;
            } else {
                let (config, _) = Config::read(&paths.config)?;
                repository::trust(&paths, &config, &workspace, args.yes)?;
            }
        }
        LocalCommand::Run { which, command } => {
            let environments = paths.load()?;
            return Err(run_in(choose(&environments, &which)?, &command));
        }
        LocalCommand::Ssh { which, command } => {
            let config = Config::applied(&paths)?;
            let environments = paths.load()?;
            return Err(ssh(
                &config,
                &paths,
                choose(&environments, &which)?,
                &command,
            ));
        }
        LocalCommand::Editor { editor, which } => {
            let editor = editor::find(&editor)?;
            let config = Config::applied(&paths)?;
            let environments = paths.load()?;
            let environment = choose(&environments, &which)?;
            if !environment
                .container
                .as_deref()
                .is_some_and(docker::is_running)
            {
                return Err(LocalError::NotUp(environment.name.clone()));
            }
            if !windows::around() {
                // What the hosts of `ssh-config` say to know the environments by.
                known_hosts(&paths)?;
            }
            editor::open(&config, environment, editor, &folder_of(environment))?;
        }
        LocalCommand::Herdr { which, args } => {
            let config = Config::applied(&paths)?;
            let environments = paths.load()?;
            let environment = choose(&environments, &which)?;
            if !environment
                .container
                .as_deref()
                .is_some_and(docker::is_running)
            {
                return Err(LocalError::NotUp(environment.name.clone()));
            }
            // What the hosts of `ssh-config` say to know the environments by, for the ssh herdr
            // runs with `~/.ssh/config`: without it, OpenSSH asks whether to trust the host key,
            // and herdr's `machine` commands, which do not let it ask, fail.
            known_hosts(&paths)?;
            return Err(herdr::open(&config, environment, &args));
        }
        LocalCommand::SshConfig { windows } => {
            let config = Config::applied(&paths)?;
            let environments = paths.load()?;
            let answering = environments.iter().filter(|e| e.ssh);
            if windows {
                print!("{}", windows::preamble(&host_key(&paths)?));
                for environment in answering {
                    print!("{}", windows::ssh_config(&config, environment));
                }
                if windows::around() && windows::keys().is_empty() {
                    eprintln!(
                        "mondenkind: warning: no public key of Windows's was found for these to take: make one with `ssh-keygen` in PowerShell, then run `mondenkind local up` again. Where WSL's interop is off, Windows cannot be asked: put the public key into `~/.ssh` here instead"
                    );
                }
            } else {
                known_hosts(&paths)?;
                for environment in answering {
                    print!("{}", ssh_config(&config, &paths, environment));
                }
            }
        }
        LocalCommand::Status => status(&paths, json)?,
        LocalCommand::Requests { id, command } => {
            return decide(id, command, json).await;
        }
        LocalCommand::Down {
            which,
            all,
            volumes,
        } => down(&paths, &which, all, volumes).await?,
        LocalCommand::Resident => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .with_ansi(false)
                .init();
            resident::run(&paths).await?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Whether this is an environment of some ProxyBox's: one has where it is, or its CA.
fn is_environment() -> bool {
    std::env::var_os(crate::endpoint::API_ENV).is_some()
        || Path::new("/etc/mondenkind")
            .join(crate::ca::CA_FILE)
            .exists()
}

/// The directory an environment is made for: the one named, or the repository the current
/// one is in, or the current one.
fn workspace(given: Option<&Path>, home: &Path) -> Result<PathBuf, LocalError> {
    let canonical = |path: &Path| {
        path.canonicalize().map_err(|source| LocalError::Read {
            path: path.to_owned(),
            source,
        })
    };
    // Named, it is what the user wants: what is in it is warned of, and no more.
    if let Some(given) = given {
        return canonical(given);
    }
    let here = canonical(Path::new("."))?;
    let workspace = git(&here, &["rev-parse", "--show-toplevel"])
        .map(PathBuf::from)
        .filter(|top| here.starts_with(top))
        .unwrap_or(here);
    let home = home.canonicalize().unwrap_or_else(|_| home.to_owned());
    if home.starts_with(&workspace) {
        return Err(LocalError::Home(workspace));
    }
    Ok(workspace)
}

/// The directory `workspace` shares with the repository it is a worktree of, when that is
/// elsewhere: git finds nothing without it.
fn repository_elsewhere(workspace: &Path) -> Option<PathBuf> {
    git(
        workspace,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )
    .map(PathBuf::from)
    .filter(|common| common.is_absolute() && !common.starts_with(workspace))
}

/// What git says in `directory`; none where it fails, or there is no git.
fn git(directory: &Path, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(args)
        .output()
        .ok()?;
    let said = String::from_utf8(output.stdout).ok()?;
    let said = said.trim_end_matches('\n');
    (output.status.success() && !said.is_empty()).then(|| said.to_owned())
}

/// The environment `which` means.
fn choose<'a>(
    environments: &'a [Environment],
    which: &Which,
) -> Result<&'a Environment, LocalError> {
    if let Some(name) = &which.name {
        return environments
            .iter()
            .find(|environment| environment.name == *name)
            .ok_or_else(|| LocalError::NoEnvironment(name.clone()));
    }
    let directory = which.workspace.as_deref().unwrap_or(Path::new("."));
    let directory = directory
        .canonicalize()
        .map_err(|source| LocalError::Read {
            path: directory.to_owned(),
            source,
        })?;
    state::at(environments, &directory).ok_or(LocalError::NoEnvironmentAt(directory))
}

async fn up(paths: &Paths, args: &UpArgs) -> Result<(), LocalError> {
    let workspace = workspace(args.workspace.as_deref(), &paths.home)?;
    docker::check()?;
    let _lock = paths.lock()?;
    let (config, text) = Config::read(&paths.config)?;
    let dirs = AgentDir::all(&config, paths)?;
    // Read before anything is made, so that a script that is not there fails nothing.
    let script = match &config.provision {
        Some(path) => {
            let path = config::expand(path, &paths.home);
            let script = std::fs::read(&path).map_err(|source| LocalError::Read {
                path: path.clone(),
                source,
            })?;
            Some((path, script))
        }
        None => None,
    };
    let file = match &args.devcontainer {
        Some(file) => Some(file.canonicalize().map_err(|source| LocalError::Read {
            path: file.clone(),
            source,
        })?),
        None if args.no_devcontainer => None,
        None => devcontainer::find(&workspace)?,
    };

    let found = repository::find(paths, &workspace)?;

    let mut environments = paths.load()?;
    let known = environments
        .iter()
        .position(|environment| environment.workspace == workspace);
    let mut environment = match known {
        Some(index) => environments.remove(index),
        None => state::allocate(&environments, &workspace, args.name.as_deref())?,
    };
    if args.no_ssh {
        environment.ssh = false;
    }
    // Written down before anything is made, so that `down` finds it whatever fails; with what
    // its repository gave it before, which ProxyBox has until it takes what it gives now.
    environments.push(environment.clone());
    environments.sort_by_key(|environment| environment.slot);
    paths.save(&environments)?;
    let mut unused = None;
    environment.repository = match found {
        repository::Found::Trusted {
            version,
            repository,
        } => {
            let applied = repository::Applied {
                version,
                repository,
            };
            match applied.check_names(&environment.name) {
                // Of no use to this environment: as one that cannot be read.
                Err(why) => {
                    unused = Some(repository::Found::Unreadable(format!(
                        "is not valid: {why}"
                    )));
                    None
                }
                Ok(()) => Some(applied),
            }
        }
        repository::Found::Nothing => None,
        found => {
            unused = Some(found);
            None
        }
    };
    for known in &mut environments {
        if known.slot == environment.slot {
            known.repository = environment.repository.clone();
        }
    }
    // The others keep what their files gave them while the user trusts those as they were.
    let lost = repository::still_trusted(paths, &mut environments)?;
    if let Some(known) = environments
        .iter()
        .find(|known| known.slot == environment.slot)
    {
        environment.repository = known.repository.clone();
    }
    repository::check(&config, &environments)?;

    let save = |environment: &Environment, environments: &mut [Environment]| {
        for known in environments.iter_mut() {
            if known.slot == environment.slot {
                *known = environment.clone();
            }
        }
        paths.save(environments)
    };

    proxybox::start(&config, &environments)?;
    let client = proxybox::ready().await?;
    // Nobody supplies a secret while where it goes changes: the earlier process has the
    // earlier commands, for the earlier destinations, and the next one those of `config`.
    resident::stop(paths)?;
    match repository::apply(&client, &config, &mut environments, environment.slot).await {
        Ok(None) => {}
        // What only ProxyBox finds wrong in the file: as one that cannot be read.
        Ok(Some(why)) => {
            environment.repository = None;
            unused = Some(repository::Found::Unreadable(format!(
                "is refused by ProxyBox: {why}"
            )));
        }
        Err(error) => {
            // Refused, the earlier definitions hold still, and with them the earlier commands.
            // After any other error it is not known which hold, and nobody supplies until an
            // `up` knows.
            if matches!(error, ClientError::Api { .. }) && paths.applied().exists() {
                resident::start(paths)?;
            }
            return Err(LocalError::Definitions(error));
        }
    }
    state::write(&paths.applied(), text.as_bytes())?;
    resident::start(paths)?;
    paths.save(&environments)?;

    if !environment.clean {
        requests::end_all(&client, &environment.name).await?;
        environment.clean = true;
        save(&environment, &mut environments)?;
    }

    for dir in &dirs {
        dir.make()?;
    }
    make_way(&config, &environment, file.is_some())?;
    let also: Vec<PathBuf> = repository_elsewhere(&workspace).into_iter().collect();
    let made = match &file {
        Some(file) => {
            let plan = devcontainer::Plan {
                config: &config,
                paths,
                workspace: &workspace,
                file,
                dirs: &dirs,
                also: &also,
                ssh: !args.no_ssh,
            };
            Some(devcontainer::up(&plan, &mut environment)?)
        }
        None => {
            start_default(&config, &mut environment, &dirs, &also)?;
            None
        }
    };
    save(&environment, &mut environments)?;

    for container in containers(&environment)? {
        match check::container(&container, environment.slot, &paths.home) {
            Ok(warnings) => {
                for warning in warnings {
                    eprintln!("mondenkind: warning: {warning}");
                }
            }
            Err(error) => {
                remove_containers(&environment)?;
                return Err(error);
            }
        }
        // The other services of a Compose file go out through ProxyBox as well.
        if environment.container.as_deref() != Some(&container) {
            proxybox::link(&config, environment.slot, &container)?;
        }
    }
    inside::join(&config, paths, &environment)?;
    inside::settle(&config, paths, &environment, &dirs)?;
    if let Some(made) = &made {
        made.read_variables(&mut environment)?;
        if let Err(error) = made.run_commands() {
            eprintln!(
                "mondenkind: warning: {error}; the environment is up nevertheless. What ProxyBox refused: `mondenkind local run -- mondenkind env-log`"
            );
        }
    }
    // After the repository's own commands, so that what the user says has the last word.
    if let Some((path, script)) = &script
        && let Err(error) = provision::run(&environment, path, script)
    {
        eprintln!(
            "mondenkind: warning: {error}; the environment is up nevertheless, and the next `up` runs it again. What ProxyBox refused: `mondenkind local run -- mondenkind env-log`"
        );
    }
    let answered = environment.ssh;
    environment.ssh = !args.no_ssh
        && inside::serve_ssh(
            &environment,
            &inside::host_key(paths)?,
            &inside::authorized_keys(paths)?,
        )?;
    save(&environment, &mut environments)?;
    if environment.ssh != answered {
        proxybox::set_rules(&config, &environments)?;
    }
    advise(&config, paths, &environment, args);
    if let Some(found) = unused {
        untrusted(&workspace, &found, args.workspace.is_some());
    }
    for name in lost {
        no_longer_trusted(&name, &environments);
    }
    Ok(())
}

/// The name of the container of an environment that has no `devcontainer.json`.
fn default_container(environment: &Environment) -> String {
    format!("mondenkind-local-env-{}", environment.name)
}

/// Frees the environment's address for the container about to start, which Docker starts with
/// no other on it. Where the environment's container was made the other way before, from the
/// default image or from a `devcontainer.json`, and the repository has or lacks one since, that
/// one has the address still: it is stopped, and kept with what is in it, unless it was made to
/// be removed when it stops (`--rm`). A container that is not the environment's is the user's
/// to remove.
fn make_way(
    config: &Config,
    environment: &Environment,
    devcontainer: bool,
) -> Result<(), LocalError> {
    let address = config.slot(environment.slot).environment();
    let network = proxybox::network(environment.slot);
    let Some((id, name)) = docker::holder(&network, address)? else {
        return Ok(());
    };
    let of = docker::output([
        "container",
        "inspect",
        "--format",
        &format!("{{{{index .Config.Labels {:?}}}}}", proxybox::LABEL),
        &id,
    ])?;
    match in_the_way(environment, &name, &of, devcontainer) {
        Way::Free => Ok(()),
        Way::Earlier => {
            let from = if devcontainer {
                "the default image"
            } else {
                "a devcontainer.json"
            };
            let removed = docker::output([
                "container",
                "inspect",
                "--format",
                "{{.HostConfig.AutoRemove}}",
                &id,
            ])?;
            let after = if removed.trim() == "true" {
                "made with --rm, it is removed with what is in it".to_owned()
            } else {
                format!("what is in it is kept until `docker rm {name}`")
            };
            eprintln!(
                "mondenkind: warning: stopped {name}, the environment's container from {from}, which had its address; {after}"
            );
            docker::output(["container", "stop", &id]).map(|_| ())
        }
        Way::Other => Err(LocalError::AddressTaken {
            address,
            network,
            container: name,
        }),
    }
}

/// What the container `name`, of the environment `of` says, is to the one about to start with
/// the address it has.
#[derive(Debug, PartialEq, Eq)]
enum Way {
    /// The one itself, or one of the same configuration's.
    Free,
    /// The environment's, made the other way.
    Earlier,
    /// Not the environment's.
    Other,
}

fn in_the_way(environment: &Environment, name: &str, of: &str, devcontainer: bool) -> Way {
    if of != environment.name {
        Way::Other
    } else if (name == default_container(environment)) == devcontainer {
        Way::Earlier
    } else {
        Way::Free
    }
}

/// The image of a repository that brings no configuration: the user's, or the one built here,
/// which is built the first time.
fn default_image(config: &Config) -> Result<String, LocalError> {
    if let Some(image) = &config.image {
        return Ok(image.clone());
    }
    // SAFETY: these cannot fail and touch no memory.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    // root's files are nobody's here: the agents refuse to work as root.
    let of = |id: u32| if id == 0 { 1000 } else { id }.to_string();
    proxybox::build(
        "environment",
        include_str!("images/environment.Dockerfile"),
        &[
            ("UID", of(uid)),
            ("GID", of(gid)),
            ("TOOLS", config.mise_config()),
        ],
    )
}

/// The container of a repository that brings no configuration: made, or started again. The
/// image is built only to make it: a container that is there keeps the image it was made
/// from, whatever `[tools]` says since.
fn start_default(
    config: &Config,
    environment: &mut Environment,
    dirs: &[AgentDir],
    also: &[PathBuf],
) -> Result<(), LocalError> {
    let name = default_container(environment);
    // The image built here runs as its user; one of the user's own as whoever it says (below).
    let user = config.image.is_none().then_some(USER);
    let slot = config.slot(environment.slot);
    let workspace = environment.workspace.display().to_string();
    if !docker::succeeds(["container", "inspect", &name]) {
        let image = default_image(config)?;
        let mut command: Vec<String> = [
            "container",
            "create",
            "--init",
            "--name",
            &name,
            "--hostname",
            &environment.name,
            "--label",
            &proxybox::label_of(&environment.name),
            "--network",
            &proxybox::network(environment.slot),
            "--ip",
            &slot.environment().to_string(),
            "--dns",
            &slot.proxybox().to_string(),
            "--workdir",
            &workspace,
        ]
        .map(str::to_owned)
        .into();
        let here = also.iter().map(|dir| dir.display().to_string());
        for dir in here.chain([workspace.clone()]) {
            command.extend(["--mount".to_owned(), inside::mount("bind", &dir, &dir)]);
        }
        for dir in dirs {
            command.extend(["--mount".to_owned(), dir.mount()]);
            command.extend([
                "--env".to_owned(),
                format!("{}={}", dir.variable, dir.target()),
            ]);
        }
        for (name, value) in inside::variables(slot) {
            command.extend(["--env".to_owned(), format!("{name}={value}")]);
        }
        command.extend([image, "sleep".to_owned(), "infinity".to_owned()]);
        docker::output(command)?;
    }
    if !docker::is_running(&name) {
        docker::output(["container", "start", &name])?;
    }
    environment.container = Some(docker::output([
        "container",
        "inspect",
        "--format",
        "{{.Id}}",
        &name,
    ])?);
    environment.user = match user {
        Some(user) => user.to_owned(),
        None => {
            let user = docker::output(["container", "exec", &name, "id", "-un"])?;
            if user.is_empty() {
                "root".to_owned()
            } else {
                user
            }
        }
    };
    environment.folder = workspace;
    Ok(())
}

/// Every container made for `environment`: its own, and the other services' of its Compose
/// file. Told by the label they were made with, whatever else is in a project or on a network.
fn containers(environment: &Environment) -> Result<Vec<String>, LocalError> {
    docker::containers(&format!("label={}", proxybox::label_of(&environment.name)))
}

/// Removes them, with their anonymous volumes.
fn remove_containers(environment: &Environment) -> Result<(), LocalError> {
    for container in containers(environment)? {
        docker::output(["container", "rm", "--force", "--volumes", &container])?;
    }
    Ok(())
}

/// How to log in over SSH: with any client, for who has a key of their own.
fn login(config: &Config, paths: &Paths, environment: &Environment) -> String {
    if inside::users_keys(paths).is_empty() {
        return format!("mondenkind local ssh --name {}", environment.name);
    }
    format!(
        "ssh -p {} {}@localhost",
        config.port(environment.slot),
        environment.user
    )
}

/// Warns that the repository's file gives the environment nothing, as the user has not trusted
/// it, not as it is now, or it cannot be read.
fn untrusted(workspace: &Path, found: &repository::Found, named: bool) {
    let path = workspace.join(repository::FILE);
    let path = path.display();
    let trust = if named {
        format!("mondenkind local trust --workspace {}", workspace.display())
    } else {
        "mondenkind local trust".to_owned()
    };
    let why = match found {
        repository::Found::Unreadable(why) => {
            eprintln!("mondenkind: warning: {path} gives the environment nothing: it {why}");
            return;
        }
        repository::Found::Untrusted { changed: true } => " since it changed after you trusted it",
        _ => ", as you have not trusted it",
    };
    eprintln!(
        "mondenkind: warning: {path} gives the environment nothing{why}: `{trust}` shows what it asks for, then `mondenkind local up` applies it"
    );
}

/// Warns that the environment `name` lost what its repository's file gave it, as the user no
/// longer trusts the file as it was.
fn no_longer_trusted(name: &str, environments: &[Environment]) {
    let Some(environment) = environments.iter().find(|known| known.name == name) else {
        return;
    };
    eprintln!(
        "mondenkind: warning: {name} no longer has the sets of {}, as you no longer trust the file as it was given; `mondenkind local up --workspace {}` applies what you trust now",
        environment.workspace.join(repository::FILE).display(),
        environment.workspace.display()
    );
}

/// What there is to know once an environment is up.
fn advise(config: &Config, paths: &Paths, environment: &Environment, args: &UpArgs) {
    println!(
        "{} is up, for {}",
        environment.name,
        environment.workspace.display()
    );
    println!("  run a command  mondenkind local run -- claude");
    if let Some(applied) = &environment.repository {
        for (what, sets) in [
            ("holds too", applied.granted(&environment.name)),
            ("may ask for", applied.requestable(&environment.name)),
        ] {
            if !sets.is_empty() {
                println!("  {what:<13}  {} ({})", sets.join(", "), repository::FILE);
            }
        }
        for secret in repository::missing_secrets(&applied.repository, config) {
            eprintln!(
                "mondenkind: warning: the sets of {} use the secret {secret}, which ~/.config/mondenkind/local.toml does not have: they go without it until [secrets.{secret}] is there, and `up` runs again",
                repository::FILE
            );
        }
    }
    if environment.ssh {
        println!("  log in         {}", login(config, paths, environment));
    } else if !args.no_ssh {
        eprintln!(
            "mondenkind: warning: {} answers no SSH: its image has no server",
            environment.name
        );
    }
    if notify::Notifier::find().is_none() {
        eprintln!(
            "mondenkind: nothing here shows notifications (notify-send is missing): see what is asked for with `mondenkind local requests`"
        );
    }
    let all = config.all_secrets();
    let logged_in = |args: &[&str]| {
        std::process::Command::new("gh")
            .args(["auth", "token"])
            .args(args)
            .output()
            .is_ok_and(|output| output.status.success())
    };
    if let Some(github) = all.get("github")
        && github.command == ["gh", "auth", "token", "--hostname", "github.com"]
        && config.granted.iter().any(|set| set == "builtin:github")
        && !logged_in(&["--hostname", "github.com"])
    {
        eprintln!(
            "mondenkind: warning: GitHub is of no use inside until you log in here: gh auth login"
        );
    }
    if let Some(host) = &config.github_enterprise
        && all[config::GITHUB_ENTERPRISE].command == ["gh", "auth", "token", "--hostname", host]
        && !logged_in(&["--hostname", host])
    {
        eprintln!(
            "mondenkind: warning: {host} is of no use inside until you log in to it here: gh auth login --hostname {host}"
        );
    }
}

/// Runs `command` in the environment, in place of this process; returns only why it could
/// not.
fn run_in(environment: &Environment, command: &[String]) -> LocalError {
    let Some(container) = environment
        .container
        .as_deref()
        .filter(|container| docker::is_running(container))
    else {
        return LocalError::NotUp(environment.name.clone());
    };
    let mut options = vec!["--interactive"];
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        options.push("--tty");
        // Others may be unknown inside, and then nothing that draws works.
        if std::env::var("TERM").is_ok_and(|term| term.ends_with("256color")) {
            options.extend(["--env", "TERM=xterm-256color"]);
        }
        if std::env::var_os("COLORTERM").is_some() {
            options.extend(["--env", "COLORTERM"]);
        }
    }
    let mut docker = exec_as_user(environment, container, &folder_of(environment), &options);
    docker.args(command);
    LocalError::Start {
        program: "docker".to_owned(),
        source: docker.exec(),
    }
}

/// `docker container exec` with `options`, which runs the arguments it is given next as `run`
/// does: as the environment's user, in `folder`, with the variables of its configuration, in a
/// login shell ([`RUN`]).
fn exec_as_user(
    environment: &Environment,
    container: &str,
    folder: &str,
    options: &[&str],
) -> std::process::Command {
    let mut docker = docker::command(["container", "exec"]);
    docker.args(options);
    for (name, value) in &environment.variables {
        docker.arg("--env").arg(format!("{name}={value}"));
    }
    docker.args(["--user", &environment.user]);
    docker.args(["--workdir", folder]);
    docker.args([container, "sh", "-c", RUN, "sh"]);
    docker
}

/// Runs its arguments, or a shell, as a login shell has them: with what profiles set, the
/// container's own PATH first (Debian's profile forgets it), and the permission sets'
/// variables.
const RUN: &str = r#"
shell=$(command -v bash || command -v sh)
[ "$#" -gt 0 ] || set -- "$shell"
MONDENKIND_PATH=$PATH exec "$shell" -lc '
PATH=$MONDENKIND_PATH:$PATH
unset MONDENKIND_PATH
[ ! -r /etc/mondenkind/shell.sh ] || . /etc/mondenkind/shell.sh
exec "$@"
' "$shell" "$@"
"#;

/// The directory in the environment that is this one, or the workspace's where this one is
/// outside of it.
fn folder_of(environment: &Environment) -> String {
    let below = std::env::current_dir()
        .ok()
        .and_then(|here| here.canonicalize().ok())
        .and_then(|here| {
            here.strip_prefix(&environment.workspace)
                .ok()
                .map(Path::to_owned)
        })
        .unwrap_or_default();
    if below.as_os_str().is_empty() {
        return environment.folder.clone();
    }
    format!(
        "{}/{}",
        environment.folder.trim_end_matches('/'),
        below.display()
    )
}

/// Logs in over SSH in place of this process; returns only why it could not.
fn ssh(
    config: &Config,
    paths: &Paths,
    environment: &Environment,
    command: &[String],
) -> LocalError {
    if !environment.ssh {
        return LocalError::NoSsh(environment.name.clone());
    }
    let known = match known_hosts(paths) {
        Ok(known) => known,
        Err(error) => return error,
    };
    let mut ssh = std::process::Command::new("ssh");
    ssh.args(["-p", &config.port(environment.slot).to_string()]);
    for option in ssh_options(paths, &known) {
        ssh.args(["-o", &option]);
    }
    ssh.arg(format!("{}@localhost", environment.user));
    if !command.is_empty() {
        ssh.arg("--").args(command);
    }
    LocalError::Start {
        program: "ssh".to_owned(),
        source: ssh.exec(),
    }
}

/// Neither the user's SSH agent, with which an environment could log in elsewhere as them, nor
/// their X display: said for every host, as a `Host *` of theirs may hand both. In
/// `~/.ssh/config`, a `Host *` that comes before the host still wins.
const NOT_FORWARDED: [&str; 2] = ["ForwardAgent=no", "ForwardX11=no"];

/// The options that have a client know the environments by the one host key they share, hand
/// them nothing of this machine's, and log in with the key made here where the user has none.
fn ssh_options(paths: &Paths, known_hosts: &Path) -> Vec<String> {
    let mut options = vec![
        "HostKeyAlias=mondenkind-local".to_owned(),
        format!("UserKnownHostsFile=\"{}\"", known_hosts.display()),
    ];
    options.extend(NOT_FORWARDED.map(str::to_owned));
    let own = inside::own_key(paths);
    if own.exists() {
        options.push(format!("IdentityFile=\"{}\"", own.display()));
    }
    options
}

/// The public half of the environments' host key, made the first time.
fn host_key(paths: &Paths) -> Result<String, LocalError> {
    inside::host_key(paths)?;
    let public = paths.state.join("ssh_host_key.pub");
    std::fs::read_to_string(&public).map_err(|source| LocalError::Read {
        path: public,
        source,
    })
}

/// The file that says the environments' host key, written anew.
fn known_hosts(paths: &Paths) -> Result<PathBuf, LocalError> {
    let key = host_key(paths)?;
    let path = paths.state.join("known_hosts");
    state::write(&path, format!("mondenkind-local {key}").as_bytes())?;
    Ok(path)
}

/// `environment` as a host of `~/.ssh/config`.
fn ssh_config(config: &Config, paths: &Paths, environment: &Environment) -> String {
    let mut text = format!(
        "Host mondenkind-{}\n  HostName localhost\n  Port {}\n  User {}\n",
        environment.name,
        config.port(environment.slot),
        environment.user
    );
    for option in ssh_options(paths, &paths.state.join("known_hosts")) {
        text.push_str(&format!("  {}\n", option.replacen('=', " ", 1)));
    }
    text
}

fn status(paths: &Paths, json: bool) -> Result<(), LocalError> {
    let config = Config::applied(paths)?;
    let environments = paths.load()?;
    let running = |environment: &Environment| {
        environment
            .container
            .as_deref()
            .is_some_and(docker::is_running)
    };
    if json {
        let environments: Vec<serde_json::Value> = environments
            .iter()
            .map(|environment| {
                serde_json::json!({
                    "name": environment.name,
                    "workspace": environment.workspace,
                    "running": running(environment),
                    "container": environment.container,
                    "user": environment.user,
                    "folder": environment.folder,
                    "ssh_port": environment.ssh.then(|| config.port(environment.slot)),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&environments)?);
        return Ok(());
    }
    if environments.is_empty() {
        println!("no environments; make one with `mondenkind local up`");
        return Ok(());
    }
    for environment in &environments {
        println!(
            "{}  {}  {}",
            environment.name,
            if running(environment) {
                "up"
            } else {
                "stopped"
            },
            environment.workspace.display()
        );
        if environment.ssh {
            println!("  {}", login(&config, paths, environment));
        }
    }
    if !resident::is_running(paths) {
        println!(
            "nothing answers for the secrets and shows the requests; `mondenkind local up` starts it ({} may say why)",
            resident::log_path(paths).display()
        );
    }
    Ok(())
}

async fn decide(
    id: Option<String>,
    command: Option<RequestsCommand>,
    json: bool,
) -> Result<ExitCode, LocalError> {
    let client = proxybox::admin()?;
    let decided = match (id, command) {
        (_, Some(RequestsCommand::Approve { id, span })) => {
            requests::approve(&client, &id, span).await?
        }
        (_, Some(RequestsCommand::Deny { id })) => {
            requests::decide(&client, &id, &requests::Decision::Deny).await?
        }
        (_, Some(RequestsCommand::Revoke { id })) => requests::revoke(&client, &id).await?,
        (Some(id), None) => {
            let request = requests::find(&client, &id).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&request)?);
            } else {
                print!("{}", crate::render_request(&request));
            }
            return Ok(ExitCode::SUCCESS);
        }
        (None, None) => {
            let mut requests = client.approvers_requests(None).await?;
            requests.sort_by_key(|request| request.requested_at);
            if json {
                println!("{}", serde_json::to_string_pretty(&requests)?);
            } else if requests.is_empty() {
                println!("no requests");
            } else {
                for request in &requests {
                    println!("{}", request_line(request));
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&decided)?);
    } else {
        println!("{}", request_line(&decided));
    }
    Ok(ExitCode::SUCCESS)
}

fn request_line(request: &api::PermissionRequest) -> String {
    format!(
        "{}  {}",
        request.environment,
        crate::render_request_line(request)
    )
}

async fn down(paths: &Paths, which: &Which, all: bool, volumes: bool) -> Result<(), LocalError> {
    let _lock = paths.lock()?;
    let mut environments = paths.load()?;
    let going: Vec<Environment> = if all {
        environments.clone()
    } else {
        vec![choose(&environments, which)?.clone()]
    };
    let client = proxybox::admin().ok();
    for environment in &going {
        if let Some(client) = &client {
            requests::end_all(client, &environment.name).await?;
        }
        remove_containers(environment)?;
        remove_network(environment)?;
        devcontainer::forget(paths, &environment.name);
        environments.retain(|other| other.slot != environment.slot);
        paths.save(&environments)?;
        println!("removed {}", environment.name);
    }
    if environments.is_empty() {
        resident::stop(paths)?;
        proxybox::stop(volumes)?;
        if volumes {
            for volume in AgentDir::VOLUMES {
                docker::output(["volume", "rm", "--force", volume])?;
            }
        }
        println!("removed ProxyBox");
    } else if let Some(client) = &client {
        let config = Config::applied(paths)?;
        // What the files of the environments left gave them holds while the user trusts it.
        let lost = repository::still_trusted(paths, &mut environments)?;
        client
            .apply_definitions(proxybox::definitions(&config, &environments))
            .await
            .map_err(LocalError::Definitions)?;
        paths.save(&environments)?;
        for name in lost {
            no_longer_trusted(&name, &environments);
        }
    }
    Ok(())
}

/// Removes the environment's network. Who is on it still, ProxyBox first of all, leaves it.
fn remove_network(environment: &Environment) -> Result<(), LocalError> {
    let network = proxybox::network(environment.slot);
    if docker::succeeds(["network", "inspect", &network]) {
        for container in docker::containers(&format!("network={network}"))? {
            let _ = docker::output(["network", "disconnect", "--force", &network, &container]);
        }
        docker::output(["network", "rm", &network])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_earlier_container_of_the_other_configuration_makes_way() {
        let app = Environment::new("app", 0, "/src/app".into());
        let way = |name, of, devcontainer| in_the_way(&app, name, of, devcontainer);
        // A devcontainer.json added since: the default image's is in the way, and the reverse.
        assert_eq!(way("mondenkind-local-env-app", "app", true), Way::Earlier);
        assert_eq!(way("brave_turing", "app", false), Way::Earlier);
        // The one to start, already running.
        assert_eq!(way("mondenkind-local-env-app", "app", false), Way::Free);
        assert_eq!(way("brave_turing", "app", true), Way::Free);
        // Not this environment's, whatever its name.
        assert_eq!(way("mondenkind-local-env-app", "web", true), Way::Other);
        assert_eq!(way("brave_turing", "", true), Way::Other);
    }

    fn environment() -> Environment {
        let mut environment = Environment::new("app", 2, "/src/app".into());
        environment.user = "dev".to_owned();
        environment.ssh = true;
        environment
    }

    #[test]
    fn an_environment_is_named_or_the_one_of_the_directory() {
        let environments = [environment()];
        let which = |name: Option<&str>, workspace: Option<&str>| Which {
            name: name.map(str::to_owned),
            workspace: workspace.map(PathBuf::from),
        };
        assert_eq!(
            choose(&environments, &which(Some("app"), None))
                .unwrap()
                .slot,
            2
        );
        assert!(matches!(
            choose(&environments, &which(Some("other"), None)),
            Err(LocalError::NoEnvironment(_))
        ));
        assert!(matches!(
            choose(&environments, &which(None, Some("/"))),
            Err(LocalError::NoEnvironmentAt(_))
        ));
    }

    #[test]
    fn the_hosts_of_ssh_config_have_the_port_of_their_slot() {
        let dir = std::env::temp_dir().join(format!("mondenkind-ssh-{}", uuid::Uuid::new_v4()));
        let paths = Paths {
            home: dir.clone(),
            state: dir.clone(),
            config: dir.join("local.toml"),
        };
        assert_eq!(
            ssh_config(&Config::default(), &paths, &environment()),
            format!(
                "Host mondenkind-app\n  HostName localhost\n  Port 2202\n  User dev\n  \
                 HostKeyAlias mondenkind-local\n  UserKnownHostsFile \"{}/known_hosts\"\n  \
                 ForwardAgent no\n  ForwardX11 no\n",
                dir.display()
            )
        );
    }

    #[test]
    fn a_home_directory_is_no_workspace_unless_named() {
        let dir = std::env::current_dir().unwrap();
        // The repository these tests are in, as a home of somebody's.
        let top = workspace(None, Path::new("/nobody")).unwrap();
        assert!(dir.starts_with(&top));
        assert!(matches!(
            workspace(None, &top.join("below")),
            Err(LocalError::Home(_))
        ));
        assert_eq!(workspace(Some(&top), &top).unwrap(), top);
    }
}
