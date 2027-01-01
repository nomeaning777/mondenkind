//! `mondenkind`: the command line for an isolated environment.
//!
//! Shows what the environment may reach, asks for more, and prints the settings the
//! environment's tools need. Talks to ProxyBox over the environment API.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use jiff::Span;
use mondenkind_api as api;

mod ca;
mod client;
mod dotenv;
mod endpoint;
mod google_login;
mod jks;
mod local;
mod loopback;
mod mcp_setup;
mod pagerduty_login;
mod relay;
mod setup;
mod skill;
mod slack_login;
mod ssh;
mod user;
mod watch;

use client::{Client, ClientError};
use relay::RelayArgs;

#[derive(Debug, Parser)]
#[command(
    name = "mondenkind",
    version,
    about = "Talk to ProxyBox from an isolated environment"
)]
struct Cli {
    /// Where ProxyBox's API is, such as http://proxybox:8080. Found automatically otherwise.
    #[arg(long, global = true)]
    api: Option<String>,
    /// Print JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show this environment, what it holds and what it may ask for.
    Status,
    /// List this environment's permission requests, or show one; give one back once the work
    /// it was for is done (`release`).
    #[command(args_conflicts_with_subcommands = true)]
    Requests {
        /// Id of the request to show.
        id: Option<String>,
        #[command(subcommand)]
        command: Option<RequestsCommand>,
    },
    /// What became of this environment's attempts, newest first: what ProxyBox refused,
    /// what was allowed but failed, what went through, and what to do about each.
    EnvLog {
        /// Only the last so long, such as 30m or 24h.
        #[arg(long, value_name = "DURATION", default_value = "1h")]
        since: Span,
    },
    /// Print the environment variables this environment should have, for
    /// `eval "$(mondenkind env)"`: where ProxyBox's API is, the trust variables, and the ones
    /// the permission sets it holds declare (a placeholder such as `mondenkind-injected` for a
    /// token ProxyBox puts into requests itself, a model's URL, a secret's value). The proxy
    /// variables only with `--proxy`: where ports 80 and 443 are redirected to ProxyBox,
    /// tools just connect.
    Env(EnvArgs),
    /// Print the git configuration the permission sets this environment holds declare, in
    /// git's own format; `mondenkind setup` has `~/.gitconfig` include it from
    /// `~/.config/mondenkind/gitconfig`.
    Gitconfig,
    /// Secrets this environment may use.
    #[command(subcommand)]
    Secret(SecretCommand),
    /// MCP servers ProxyBox relays to this environment.
    #[command(subcommand)]
    Mcp(McpCommand),
    /// GCP through workload identity federation: the roles this environment holds, tokens,
    /// and the ADC file that makes gcloud and Google's libraries use them.
    #[command(subcommand)]
    Gcp(GcpCommand),
    /// Egresses: ways out to the internet through Tailscale exit nodes, which ProxyBox's
    /// configuration declares and the permission sets give. Lists the ones this environment
    /// may go out through, and how each stands, without a subcommand. An environment whose
    /// definition names one goes out through it already; a connection through the proxy
    /// chooses one with the proxy user name `egress-<name>` and any password
    /// (`HTTPS_PROXY=http://egress-jp:mondenkind@proxybox:3128`), or at the egress's own port.
    Egress {
        #[command(subcommand)]
        command: Option<EgressCommand>,
    },
    /// Tokens ProxyBox signs that say who this environment is, for programs with
    /// authentication of their own (an MCP server inside, say). Lists the audiences held
    /// without a subcommand; where a permission set says so, ProxyBox puts the token into
    /// the requests itself and nothing here is needed.
    Jwt {
        #[command(subcommand)]
        command: Option<JwtCommand>,
    },
    /// SSH with keys ProxyBox holds and never hands out: lists them, and the servers and
    /// login names the permission sets let each log in to, without a subcommand; and,
    /// where ProxyBox keeps users at a Warpgate bastion, what this environment has there.
    /// `mondenkind watch` answers SSH clients as their agent, so `ssh` just works for
    /// those servers; when ssh says the agent refused, `mondenkind env-log` says why.
    Ssh {
        #[command(subcommand)]
        command: Option<SshCommand>,
    },
    /// Skills ProxyBox hands out to agents (Agent Skills format), and their installation.
    #[command(subcommand)]
    Skill(SkillCommand),
    /// ProxyBox's CA certificate, which tools must trust for intercepted hosts. Prints it
    /// (PEM) without a subcommand.
    Ca {
        #[command(subcommand)]
        command: Option<CaCommand>,
    },
    /// Ask the environment's owner for more access, or for a secret they are to give the
    /// value of (--temporary-secret).
    ///
    /// Exit status: 0 once approved (or submitted, without --wait), 3 when denied, revoked or
    /// given back, 4 when the request expired undecided, 5 when --wait ran out of time, 1 on
    /// any other error (2 is left to usage errors).
    Request(Box<RequestArgs>),
    /// Relay redirected raw TCP connections through ProxyBox's forward proxy. Runs until
    /// stopped; for environments whose network cannot lead such connections to ProxyBox
    /// itself. Logs at the level RUST_LOG says (info by default).
    Relay(RelayArgs),
    /// Keep what the permission sets declare in files, so that shells read them without
    /// asking ProxyBox: the variables in /run/mondenkind/<uid>/env.sh, which every new shell
    /// and every prompt loads when it changed, the same in .../env for systemd services
    /// (`EnvironmentFile=-/run/mondenkind/%U/env`, which `mondenkind setup` gives every service
    /// of the user's), and the git configuration. Runs until stopped, as the user it writes for
    /// (`mondenkind setup --user` makes it a service, ready once the files are written). Logs at
    /// the level RUST_LOG says (info by default).
    Watch(watch::WatchArgs),
    /// Set this machine up as an environment of ProxyBox's, as root: the CLI kept at
    /// ProxyBox's version, its CA in the system store, the variables every process needs,
    /// the redirects and the relay as services, the sets' variables for the user's shells and
    /// systemd services, the git configuration and the skills for the user, and a service
    /// that does it all again at boot. Idempotent.
    Setup(setup::SetupArgs),
    /// For people, on their own machine with Docker: environments of containers, behind a
    /// ProxyBox that runs beside them. `up` makes one for the repository this directory is
    /// in, `run` runs a command in it, and what it asks for is approved here.
    Local(local::LocalArgs),
    /// For people, from their own devices on the tailnet: the secrets you keep, yours and
    /// your groups', which environments holding a set that names them get, and the requests
    /// from the environments you approve for. Talks to ProxyBox's user API (--api, or
    /// MONDENKIND_USER_API).
    User(user::UserArgs),
}

#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("items").required(true).multiple(true))]
struct RequestArgs {
    /// A permission set to ask for, by name; repeatable. See `status` for the names.
    #[arg(long = "set", value_name = "NAME", group = "items")]
    sets: Vec<String>,
    /// A domain to read from over HTTP(S), with GET and HEAD only: exact, `*.suffix`, or
    /// `regex:...`; repeatable. Easier to approve than `--domain`; ProxyBox looks into the
    /// requests, so the tools must trust its CA (`mondenkind ca`).
    #[arg(long = "read", value_name = "DOMAIN", group = "items")]
    read: Vec<String>,
    /// A domain to ask for whole, every method and anything over TLS: exact, `*.suffix`, or
    /// `regex:...`; repeatable.
    #[arg(long = "domain", value_name = "DOMAIN", group = "items")]
    domains: Vec<String>,
    /// A secret to ask for: a bare name means the owner's; repeatable.
    #[arg(long = "secret", value_name = "NAME", group = "items")]
    secrets: Vec<String>,
    /// A relayed MCP server to ask for, every tool or `server:tool,tool`; repeatable.
    #[arg(long = "mcp", value_name = "SERVER[:TOOLS]", group = "items")]
    mcp: Vec<String>,
    /// Raw TCP to a host on ports, as `host:22` or `host:22,6000-6010`; repeatable. The
    /// host is a name, or the public IPv4 address of a server that has none
    /// (`198.51.100.7:1337`).
    #[arg(long = "tcp", value_name = "HOST:PORTS", group = "items")]
    tcp: Vec<String>,
    /// A role towards GCP to ask for, by name; repeatable. See `mondenkind gcp` for the
    /// roles you hold.
    #[arg(long = "gcp", value_name = "ROLE", group = "items")]
    gcp: Vec<String>,
    /// A Cloud SQL instance to connect to through its connectors, by its connection name
    /// (`project:region:instance`); repeatable. Who logs in to it as whom is IAM's to say,
    /// through the GCP roles you hold.
    #[arg(long = "cloudsql", value_name = "INSTANCE", group = "items")]
    cloudsql: Vec<String>,
    /// An audience to have tokens for, the name the program checking them expects;
    /// repeatable. Such a token says who this environment is and nothing a set adds. See
    /// `mondenkind jwt` for the audiences you hold.
    #[arg(long = "jwt", value_name = "AUDIENCE", group = "items")]
    jwt: Vec<String>,
    /// Limit every requested secret to this, as `key=value`; repeatable. The keys depend on
    /// the secret's kind, such as `repositories` for a GitHub App.
    #[arg(long = "scope", value_name = "KEY=VALUE", requires = "secrets")]
    scope: Vec<String>,
    /// A temporary secret to declare, for the owner to give the value of
    /// (`mondenkind user secret fill <id>`), which approves the request. Named
    /// `temporary-<something>`, it is the owner's and this environment's alone, and is gone
    /// when the request ends. Say where ProxyBox puts it into requests (--inject), that this
    /// environment reads it (--readable), or both; --for is needed. Beside it a request asks
    /// for --domain and --read, and nothing else.
    #[arg(
        long = "temporary-secret",
        value_name = "NAME",
        group = "items",
        requires = "requested_for"
    )]
    temporary_secret: Option<String>,
    /// Where ProxyBox puts the temporary secret into requests: the host, named in full, the
    /// header, and what the header carries, with `{value}` where the secret goes (the value
    /// alone when left out); repeatable. Tools send the placeholder `mondenkind-injected` in
    /// its place, as `token mondenkind-injected` for that format.
    #[arg(
        long = "inject",
        value_name = "domain=HOST,header=NAME[,format=TEXT]",
        requires = "temporary_secret"
    )]
    inject: Vec<String>,
    /// Let this environment read the temporary secret (`mondenkind secret get`, `exec`).
    /// Prefer --inject where it will do: what was read may stay here after the request ends.
    #[arg(long, requires = "temporary_secret")]
    readable: bool,
    /// Why the access is needed. Shown to the approver.
    #[arg(long)]
    reason: String,
    /// How long the access should last, such as 2h or 1d. Omit for no expiry.
    #[arg(long = "for", value_name = "DURATION")]
    requested_for: Option<Span>,
    /// Wait for the decision instead of returning right away.
    #[arg(long)]
    wait: bool,
    /// Give up waiting after this long. The request stays pending.
    #[arg(long, value_name = "DURATION", default_value = "1h", requires = "wait")]
    timeout: Span,
}

#[derive(Debug, Subcommand)]
enum RequestsCommand {
    /// Give back one of this environment's requests, approved and not expired, once the work
    /// it was for is done: what it grants stops applying at once, and the value of a
    /// temporary secret it declares is forgotten. Ask again should it be needed after all.
    /// What was read of a secret is not taken back by this.
    Release {
        /// The request's id, as `mondenkind requests` lists it.
        id: String,
    },
}

#[derive(Debug, Subcommand)]
enum SecretCommand {
    /// List the secrets this environment may read.
    List,
    /// Print a secret's value. A bare name means the owner's secret; `group:infra/aws-key`
    /// names one explicitly.
    Get { name: String },
    /// Run a command with secrets in its environment and nowhere else, without printing
    /// them: `mondenkind secret exec --env NPM_TOKEN=npm-token -- npm publish`. Each
    /// `--env` gives one variable: `NAME=SECRET` a secret's value (named as for `get`),
    /// `NAME` alone one the sets this environment holds declare in `exec_env`. Every secret
    /// is read, and recorded, as `get` does; if one cannot be, the command is not run.
    Exec {
        /// `NAME=SECRET`, or `NAME` for a variable of the sets' `exec_env`; repeatable.
        #[arg(long = "env", value_name = "NAME[=SECRET]", required = true)]
        env: Vec<String>,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
    /// Give back a temporary secret this environment holds, once the work it was for is
    /// done: the request that brought it ends, as if revoked, and ProxyBox forgets the
    /// value, as `mondenkind requests release` of that request does. What was read of it is
    /// not taken back by this.
    Release {
        /// Its name, as `secret list` shows it or bare.
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum EgressCommand {
    /// Run a command whose connections through the proxy go out through an egress:
    /// `mondenkind egress exec jp -- curl https://example.com`. Its HTTP_PROXY and
    /// HTTPS_PROXY (and their lower-case forms) choose the egress, and NO_PROXY leaves
    /// ProxyBox out, as `mondenkind env --proxy` does; nothing else of the environment
    /// changes. A program that ignores those variables goes out as the environment does.
    Exec {
        /// The egress, by name; `mondenkind egress` lists them.
        name: String,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true, value_name = "COMMAND")]
        command: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum GcpCommand {
    /// The roles this environment holds, and the pool's audience.
    Roles,
    /// Print a token for GCP's STS, in a role you hold.
    Token {
        /// The role the token is to carry.
        #[arg(long, value_name = "ROLE")]
        role: String,
    },
    /// Write the ADC file that has gcloud and Google's libraries get their tokens from
    /// ProxyBox, in a role, impersonating a service account the pool lets the role use.
    /// Without --out it is the default ADC file (~/.config/gcloud/application_default_credentials.json),
    /// which libraries read with no setting; for another role at the same time, write it
    /// elsewhere and point GOOGLE_APPLICATION_CREDENTIALS at it. gcloud itself takes it
    /// with `gcloud auth login --cred-file=<file>`.
    Adc {
        /// The role the tokens are to carry.
        #[arg(long, value_name = "ROLE")]
        role: String,
        /// The service account to impersonate, such as deployer@proj.iam.gserviceaccount.com.
        #[arg(long, value_name = "EMAIL")]
        impersonate: Option<String>,
        /// Where to write the file.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum SshCommand {
    /// Answer SSH clients as their agent until stopped, where `mondenkind watch` does not
    /// run: point them at it with `SSH_AUTH_SOCK`, or `IdentityAgent` in `~/.ssh/config`.
    /// Logs at the level RUST_LOG says (info by default).
    Agent {
        /// Where to listen; `ssh-agent.sock` in `/run/mondenkind/<uid>` by default.
        #[arg(long, value_name = "PATH")]
        socket: Option<PathBuf>,
    },
    /// What this environment has at the Warpgate bastion: the user ProxyBox keeps there
    /// for it, the roles it holds by its permission sets, how it logs in
    /// (`ssh '<user>:<target>'@<bastion>`), the targets its roles reach, each with the
    /// command that logs in to it (`ssh <target>.warpgate` once `mondenkind watch` has
    /// that name in `ssh_config`, where `scp` and `git` take it too), and the key its
    /// logins are signed with, or why none is signed at the moment.
    Warpgate,
}

#[derive(Debug, Subcommand)]
enum JwtCommand {
    /// Print a token for an audience you hold. It is good for minutes: get a new one
    /// rather than keeping it.
    Token {
        /// Whom the token is for.
        #[arg(long, value_name = "AUDIENCE")]
        audience: String,
    },
}

#[derive(Debug, Subcommand)]
enum McpCommand {
    /// List the relayed MCP servers, the tools allowed on each, and the URL to register.
    List,
    /// Print the URL to register for one server, as in
    /// `claude mcp add --transport http context7 "$(mondenkind mcp url context7)"`.
    Url { name: String },
    /// Register the relayed servers with the agents of this machine: Claude Code and Codex
    /// through their own commands, Cursor and Hermes in their configuration files. Run it
    /// again when another server has been approved.
    Setup {
        /// Servers to register, by name; all of them when none is named.
        names: Vec<String>,
        /// The agents to register with; the ones in use here when none is named (`claude`
        /// and `codex` on PATH, `~/.cursor`, `~/.hermes`).
        #[arg(long, value_enum, value_name = "AGENT")]
        into: Vec<mcp_setup::Agent>,
        /// Also replace an entry of the same name that is not a relayed server of
        /// ProxyBox's; such entries are kept otherwise.
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Debug, Subcommand)]
enum SkillCommand {
    /// List the skills ProxyBox offers.
    List,
    /// Install skills, all or the named ones, into each agent's skill directory. An older
    /// copy of a skill is replaced; other skills there are left alone.
    Install {
        /// Skills to install, by name; all of them when none is named.
        names: Vec<String>,
        /// Whose directory to install into: `claude` (~/.claude/skills, Claude Code's own),
        /// `agents` (~/.agents/skills, the shared Agent Skills location) or `hermes`
        /// (~/.hermes/skills); repeatable. All three, unless --into or --dir says otherwise.
        #[arg(long, value_enum, value_name = "AGENT")]
        into: Vec<skill::Agent>,
        /// A directory to install into, such as a project's `.claude/skills`; repeatable.
        #[arg(long, value_name = "DIR")]
        dir: Vec<std::path::PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum CaCommand {
    /// Fetch the CA and write it where tools can find it: `ca.crt`, `ca-bundle.crt` with
    /// the system roots added, and the same as Java's trust store (`java-cacerts`), in
    /// /etc/mondenkind as root or ~/.config/mondenkind otherwise, with Bazel pointed at it
    /// (/etc/bazel.bazelrc as root, ~/.bazelrc otherwise); also into ~/.pki/nssdb (Chromium)
    /// when certutil is installed. `mondenkind env` then
    /// names the files.
    Install {
        /// Directory to write into, instead of the default.
        #[arg(long, value_name = "DIR")]
        dir: Option<std::path::PathBuf>,
        /// Also add the CA to the system certificate store (needs root; Debian, Alpine,
        /// RHEL and the like).
        #[arg(long)]
        system: bool,
    },
    /// Print the `export` lines that make tools trust the installed CA, for
    /// `eval "$(mondenkind ca env)"`.
    Env,
}

#[derive(Debug, Args)]
struct EnvArgs {
    /// Also print HTTP_PROXY, HTTPS_PROXY and NO_PROXY (and their lower-case forms), pointing
    /// at ProxyBox's forward proxy: for an environment whose ports 80 and 443 are not
    /// redirected to ProxyBox, or for a tool that must reach a port other than those two.
    #[arg(long)]
    proxy: bool,
    /// Port of the HTTP(S) proxy on ProxyBox.
    #[arg(long, value_name = "PORT", default_value_t = DEFAULT_PROXY_PORT, requires = "proxy")]
    proxy_port: u16,
    /// Host name or address of ProxyBox's forward proxy, if not the one the API was found at.
    #[arg(long, value_name = "HOST", requires = "proxy")]
    host: Option<String>,
    /// Print `NAME='value'` lines for a `.env` file instead of `export` lines for a shell.
    #[arg(long)]
    dotenv: bool,
    /// With `--dotenv`, keep the lines in this file instead of printing them: in a block
    /// between two marker lines, which alone is replaced at every run. Every other line of
    /// the file stays as it is, so `mondenkind env --dotenv --into ~/.hermes/.env` is safe
    /// to run again after you or the agent changed the file.
    #[arg(long, value_name = "FILE", requires = "dotenv")]
    into: Option<std::path::PathBuf>,
}

/// Port the HTTP(S) proxy listens on by default.
const DEFAULT_PROXY_PORT: u16 = 3128;

/// Exit statuses of `request`, beyond success and generic failure.
const EXIT_DENIED: u8 = 3;
const EXIT_EXPIRED: u8 = 4;
const EXIT_WAIT_TIMEOUT: u8 = 5;

/// How often a pending request is checked while waiting.
const POLL_INTERVAL: Duration = Duration::from_secs(3);

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Endpoint(#[from] endpoint::EndpointError),
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("could not write the output: {0}")]
    Output(#[from] serde_json::Error),
    #[error(transparent)]
    Relay(#[from] relay::RelayError),
    #[error(transparent)]
    Dotenv(#[from] dotenv::DotenvError),
    #[error("the sets' variables are unavailable, so the file is left as it is: {0}")]
    NoSetVariables(#[source] ClientError),
    #[error("{name}: secret {secret}: {error}; the file is left as it is")]
    NoVariable {
        name: String,
        secret: String,
        #[source]
        error: Box<ClientError>,
    },
    #[error(transparent)]
    Setup(#[from] setup::SetupError),
    #[error(transparent)]
    Watch(#[from] watch::WatchError),
    #[error(transparent)]
    SshAgent(#[from] ssh::AgentError),
    #[error(transparent)]
    User(#[from] user::UserError),
    #[error(transparent)]
    Local(#[from] local::LocalError),
    #[error("--timeout {0:#} is not a positive duration")]
    Timeout(Span),
    #[error(transparent)]
    Ca(#[from] ca::CaError),
    #[error(transparent)]
    Skill(#[from] skill::SkillError),
    #[error(transparent)]
    McpSetup(#[from] mcp_setup::McpSetupError),
    #[error("the CA is not installed; run `mondenkind ca install` first")]
    CaNotInstalled,
    #[error("no MCP server named {0:?} is relayed to this environment; see `mondenkind mcp list`")]
    NoMcpServer(String),
    #[error("the API endpoint {0} names no host; pass --host")]
    NoHost(http::Uri),
    #[error("--scope {0:?} is not key=value")]
    Scope(String),
    #[error("--tcp {0:?} is not host:ports, such as db.example.com:5432")]
    Tcp(String),
    #[error(
        "--inject {0:?} is not domain=HOST,header=NAME[,format=TEXT], such as domain=api.pulumi.com,header=Authorization,format=token {{value}}"
    )]
    Inject(String),
    #[error(
        "this environment does not hold the GCP role {role:?}; it holds {held:?}. Ask with `mondenkind request --gcp {role}`"
    )]
    GcpRole { role: String, held: Vec<String> },
    #[error("cannot write {path}: {source}", path = .path.display())]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "egress {name} is not one this environment may go out through; `mondenkind egress` lists them, and `mondenkind status` the sets to ask for"
    )]
    NoEgress { name: String },
    #[error("ProxyBox has no forward proxy to choose egress {0} at")]
    NoForwardProxy(String),
    #[error("HOME is not set; pass --out")]
    NoHome,
    #[error("--env {0:?} is not NAME or NAME=SECRET, NAME a variable's name")]
    EnvEntry(String),
    #[error("--env {0}: given twice")]
    EnvTwice(String),
    #[error("--env {name}: no set this environment holds declares it in exec_env{}", declaring(.declared))]
    NoExecEnv { name: String, declared: Vec<String> },
    #[error(
        "--env {name}: {first} and {second} both declare it in exec_env; name the secret with --env {name}=SECRET"
    )]
    ExecEnvTwice {
        name: String,
        first: String,
        second: String,
    },
    #[error("--env {name}: {source}")]
    ExecSecret {
        name: String,
        #[source]
        source: ClientError,
    },
    #[error("cannot run {command}: {source}")]
    Exec {
        command: String,
        #[source]
        source: std::io::Error,
    },
}

/// ` (it declares A, B)` for the variables there are, or nothing.
fn declaring(names: &[String]) -> String {
    if names.is_empty() {
        String::new()
    } else {
        format!(" (it declares {})", names.join(", "))
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            eprintln!("mondenkind: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, Error> {
    // People's commands talk to the user API, which no environment's discovery finds.
    if let Command::User(args) = cli.command {
        print!("{}", user::run(args, cli.json).await?);
        return Ok(ExitCode::SUCCESS);
    }
    // And `local` is for the machine around its environments, which makes their ProxyBox.
    if let Command::Local(args) = cli.command {
        return Ok(local::run(args, cli.json).await?);
    }
    let endpoint = endpoint::discover(cli.api.as_deref())?;
    if let Command::Relay(args) = cli.command {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
        relay::run(args, &endpoint).await?;
        return Ok(ExitCode::SUCCESS);
    }
    let client = Client::new(endpoint.clone());
    if let Command::Watch(args) = &cli.command {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
        watch::run(&client, args).await?;
        return Ok(ExitCode::SUCCESS);
    }
    match cli.command {
        Command::Relay(_) | Command::Watch(_) | Command::User(_) | Command::Local(_) => {
            unreachable!("handled above")
        }
        Command::Env(args) => {
            let variables = env_variables(&client, &endpoint, &args).await?;
            if let Some(path) = &args.into {
                let borrowed: Vec<(&str, String)> = variables
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.clone()))
                    .collect();
                let merged = dotenv::update(path, &render_dotenv(&borrowed))?;
                for shadow in &merged.shadows {
                    eprintln!("mondenkind: {}", render_shadow(path, shadow));
                }
                let outcome = match merged.text {
                    Some(_) => "updated",
                    None => "unchanged",
                };
                if cli.json {
                    let shadowed: Vec<&str> =
                        merged.shadows.iter().map(|s| s.name.as_str()).collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "file": path,
                            "outcome": outcome,
                            "variables": variables.iter().map(|(name, _)| name).collect::<Vec<_>>(),
                            "also_set_outside": shadowed,
                        }))?
                    );
                } else {
                    println!(
                        "{outcome}: {} ({} variables)",
                        path.display(),
                        variables.len()
                    );
                }
            } else if cli.json {
                let object: serde_json::Map<String, serde_json::Value> = variables
                    .into_iter()
                    .map(|(name, value)| (name, value.into()))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&object)?);
            } else {
                let variables: Vec<(&str, String)> = variables
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.clone()))
                    .collect();
                if args.dotenv {
                    print!("{}", render_dotenv(&variables));
                } else {
                    print!("{}", render_exports(&variables));
                }
            }
        }
        Command::Ssh { command: None } => {
            let keys = client.ssh_keys().await?;
            if cli.json {
                // The keys alone, as ever: what there is at the bastion is its own
                // answer (`mondenkind ssh warpgate`).
                println!("{}", serde_json::to_string_pretty(&keys)?);
            } else {
                let warpgate = client.warpgate().await?;
                let written = watch::written_ssh_config();
                print!("{}", ssh::render_with(&keys, warpgate.as_ref(), &written));
            }
        }
        Command::Ssh {
            command: Some(SshCommand::Warpgate),
        } => {
            let warpgate = client.warpgate().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&warpgate)?);
            } else {
                match &warpgate {
                    Some(warpgate) => {
                        // A target is said by the name the watcher's file has for it.
                        let written = watch::written_ssh_config();
                        print!("{}", ssh::render_warpgate(warpgate, &written));
                    }
                    None => println!("ProxyBox keeps no users at a Warpgate bastion"),
                }
            }
        }
        Command::Ssh {
            command: Some(SshCommand::Agent { socket }),
        } => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();
            let socket = socket.unwrap_or_else(|| watch::default_dir().join(ssh::SOCKET_NAME));
            ssh::serve(client, socket).await?;
        }
        Command::Gitconfig => {
            let entries = client.gitconfig().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                print!("{}", setup::gitconfig(&entries));
            }
        }
        Command::Request(args) => return request(&client, *args, cli.json).await,
        Command::Secret(command) => return secret(&client, command, cli.json).await,
        Command::Mcp(command) => return mcp(&client, command, cli.json).await,
        Command::Skill(command) => return skill_command(&client, command, cli.json).await,
        Command::Ca { command: None } => {
            print!("{}", client.ca().await?);
            return Ok(ExitCode::SUCCESS);
        }
        Command::Ca {
            command: Some(CaCommand::Install { dir, system }),
        } => {
            let pem = client.ca().await?;
            let dir = dir.unwrap_or_else(ca::default_dir);
            let installed = ca::install(&pem, &dir, system)?;
            let bazelrc = ca::bazelrc_file();
            setup::managed_block(&bazelrc, &ca::bazelrc(&installed.java))?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ca": installed.ca,
                        "bundle": installed.bundle,
                        "java": installed.java,
                        "bazelrc": bazelrc,
                        "with_system_roots": installed.with_system_roots,
                        "system": installed.system,
                        "nss": installed.nss,
                    }))?
                );
            } else {
                if let Some(system) = &installed.system {
                    println!("added to the system store: {}", system.display());
                }
                if let Some(nss) = &installed.nss {
                    println!("added to the NSS database (Chromium): {}", nss.display());
                }
                println!("CA: {}", installed.ca.display());
                println!("bundle: {}", installed.bundle.display());
                println!("Java's trust store: {}", installed.java.display());
                println!("Bazel pointed at it in: {}", bazelrc.display());
                if !installed.with_system_roots {
                    eprintln!("mondenkind: no system roots found; the bundle holds the CA alone");
                }
                println!("run `eval \"$(mondenkind ca env)\"` to point tools at them");
            }
            return Ok(ExitCode::SUCCESS);
        }
        Command::Ca {
            command: Some(CaCommand::Env),
        } => {
            let installed = ca::locate().ok_or(Error::CaNotInstalled)?;
            let variables = ca::variables(&installed);
            if cli.json {
                let object: serde_json::Map<String, serde_json::Value> = variables
                    .into_iter()
                    .map(|(name, value)| (name.to_owned(), value.into()))
                    .collect();
                println!("{}", serde_json::to_string_pretty(&object)?);
            } else {
                print!("{}", render_exports(&variables));
            }
            return Ok(ExitCode::SUCCESS);
        }
        Command::Status => {
            let environment = client.environment().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&environment)?);
            } else {
                print!("{}", render_status(&environment));
            }
        }
        Command::Requests {
            command: Some(RequestsCommand::Release { id }),
            ..
        } => {
            let request = client.release_request(&id).await?;
            // What giving it back takes from the variables and the git configuration, at
            // once rather than at the watcher's next turn.
            watch::refresh_now(&client).await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&request)?);
            } else {
                println!(
                    "gave back request {}, which asked for {}",
                    request.id,
                    render_items(&request.items).join(", ")
                );
            }
        }
        Command::Requests {
            id: Some(id),
            command: None,
        } => {
            let request = client.request(&id).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&request)?);
            } else {
                print!("{}", render_request(&request));
            }
        }
        Command::Requests {
            id: None,
            command: None,
        } => {
            let requests = client.requests().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&requests)?);
            } else if requests.is_empty() {
                println!("no requests");
            } else {
                for request in &requests {
                    println!("{}", render_request_line(request));
                }
            }
        }
        Command::Gcp(command) => return gcp(&client, command, cli.json).await,
        Command::Egress { command } => return egress(&client, command, cli.json).await,
        Command::Jwt { command: None } => {
            let jwt = client.jwt().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&jwt)?);
            } else {
                print!("{}", render_jwt(&jwt));
            }
        }
        Command::Jwt {
            command: Some(JwtCommand::Token { audience }),
        } => {
            let token = client.jwt_token(&audience).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&token)?);
            } else {
                println!("{}", token.token);
            }
        }
        Command::Setup(args) => {
            let report = setup::run(&client, &args).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for step in &report.steps {
                    println!("{:<13} {}", step.step, step.done);
                }
            }
            return Ok(ExitCode::SUCCESS);
        }
        Command::EnvLog { since } => {
            let entries = client.env_log(&since.to_string()).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                print!(
                    "{}",
                    render_env_log(&entries, since, jiff::Timestamp::now())
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn gcp(client: &Client, command: GcpCommand, json: bool) -> Result<ExitCode, Error> {
    match command {
        GcpCommand::Roles => {
            let gcp = client.gcp().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&gcp)?);
            } else {
                println!("audience  {}", gcp.audience);
                println!("issuer    {}", gcp.issuer);
                if gcp.roles.is_empty() {
                    println!("roles     none; ask with `mondenkind request --gcp <role>`");
                } else {
                    println!("roles     {}", gcp.roles.join(", "));
                }
            }
        }
        GcpCommand::Token { role } => {
            let token = client.gcp_token(&role).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&token)?);
            } else {
                println!("{}", token.token);
            }
        }
        GcpCommand::Adc {
            role,
            impersonate,
            out,
        } => {
            let gcp = client.gcp().await?;
            if !gcp.roles.contains(&role) {
                return Err(Error::GcpRole {
                    role: role.clone(),
                    held: gcp.roles.clone(),
                });
            }
            let token_url = format!("{}/v1/gcp/token?role={role}", client.endpoint());
            let file = api::AdcFile::new(&gcp.audience, &token_url, impersonate.as_deref());
            let path = match out {
                Some(path) => path,
                None => default_adc_path()?,
            };
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|source| Error::Write {
                    path: path.clone(),
                    source,
                })?;
            }
            std::fs::write(&path, format!("{}\n", serde_json::to_string_pretty(&file)?)).map_err(
                |source| Error::Write {
                    path: path.clone(),
                    source,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "path": path,
                        "role": role,
                        "impersonate": impersonate,
                    }))?
                );
            } else {
                println!("wrote {}", path.display());
                println!(
                    "libraries: GOOGLE_APPLICATION_CREDENTIALS={}",
                    path.display()
                );
                println!(
                    "gcloud:    gcloud auth login --cred-file={}",
                    path.display()
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Where Google's libraries look for application default credentials when nothing says
/// otherwise: `$CLOUDSDK_CONFIG`, else `~/.config/gcloud`.
fn default_adc_path() -> Result<PathBuf, Error> {
    let dir = match std::env::var_os("CLOUDSDK_CONFIG") {
        Some(dir) => PathBuf::from(dir),
        None => PathBuf::from(std::env::var_os("HOME").ok_or(Error::NoHome)?)
            .join(".config")
            .join("gcloud"),
    };
    Ok(dir.join("application_default_credentials.json"))
}

/// The log as text: a line per entry, newest first, and under it what to do about it.
fn render_env_log(entries: &[api::LogEntry], since: Span, now: jiff::Timestamp) -> String {
    let window = jiff::fmt::friendly::SpanPrinter::new().span_to_string(&since);
    if entries.is_empty() {
        return format!(
            "nothing in the last {window}: no attempt of this environment's reached ProxyBox\n"
        );
    }
    let mut out = String::new();
    for entry in entries {
        let count = if entry.count > 1 {
            format!("  x{}", entry.count)
        } else {
            String::new()
        };
        let reason = if entry.reason.is_empty() {
            String::new()
        } else {
            format!("  {}", entry.reason)
        };
        out.push_str(&format!(
            "{:>8}  {:<7}  {:<7}  {}{reason}{count}\n",
            ago(now, entry.last),
            entry.outcome.as_str(),
            entry.what.as_str(),
            entry.target
        ));
        if let Some(example) = &entry.example {
            out.push_str(&format!("{:>8}  e.g. {example}\n", ""));
        }
        let advice = match &entry.now {
            api::LogNow::Granted => Some("granted now: try again".to_owned()),
            api::LogNow::Pending { request } => Some(format!(
                "asked already: request {request} is pending; do not ask again"
            )),
            api::LogNow::Requestable { sets } => Some(format!(
                "ask: mondenkind request {}",
                sets.iter()
                    .map(|set| format!("--set {set}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )),
            api::LogNow::Ask { arguments } => Some(format!("ask: mondenkind request {arguments}")),
            api::LogNow::Advice { advice } => Some(advice.clone()),
            api::LogNow::Nothing => None,
        };
        if let Some(advice) = advice {
            out.push_str(&format!("{:>8}  -> {advice}\n", ""));
        }
    }
    out
}

/// How long ago, roughly: `3s ago`, `12m ago`, `5h ago`.
fn ago(now: jiff::Timestamp, at: jiff::Timestamp) -> String {
    let seconds = now.duration_since(at).as_secs().max(0);
    match seconds {
        0..=59 => format!("{seconds}s ago"),
        60..=3599 => format!("{}m ago", seconds / 60),
        _ => format!("{}h ago", seconds / 3600),
    }
}

async fn skill_command(
    client: &Client,
    command: SkillCommand,
    json: bool,
) -> Result<ExitCode, Error> {
    match command {
        SkillCommand::List => {
            let skills = client.skills().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&skills)?);
            } else {
                for skill in &skills {
                    println!("{}: {}", skill.name, skill.description);
                    println!("  files: {}", skill.files.join(", "));
                }
            }
        }
        SkillCommand::Install { names, into, dir } => {
            let targets = skill::targets(&into, &dir)?;
            let offered = client.skills().await?;
            let mut installed = Vec::new();
            for chosen in skill::choose(&offered, &names)? {
                let mut files = Vec::new();
                for file in &chosen.files {
                    files.push((file.clone(), client.skill_file(&chosen.name, file).await?));
                }
                for target in &targets {
                    installed.push(skill::write(target, &chosen.name, &files)?);
                }
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&installed)?);
            } else {
                for dir in &installed {
                    println!("installed {}", dir.display());
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn mcp(client: &Client, command: McpCommand, json: bool) -> Result<ExitCode, Error> {
    let servers = client.mcp_servers().await?;
    let endpoint = client.endpoint();
    match command {
        McpCommand::List => {
            if json {
                println!("{}", serde_json::to_string_pretty(&servers)?);
            } else if servers.is_empty() {
                println!("no MCP servers");
            } else {
                print!("{}", render_mcp_servers(&servers, &endpoint));
            }
        }
        McpCommand::Url { name } => {
            let Some(server) = servers.iter().find(|s| s.name == name) else {
                return Err(Error::NoMcpServer(name));
            };
            println!("{endpoint}{}", server.path);
        }
        McpCommand::Setup {
            names,
            into,
            replace,
        } => {
            let mut chosen = Vec::new();
            for name in &names {
                if !servers.iter().any(|s| &s.name == name) {
                    return Err(Error::NoMcpServer(name.clone()));
                }
            }
            for server in &servers {
                if names.is_empty() || names.contains(&server.name) {
                    chosen.push(mcp_setup::Server {
                        name: server.name.clone(),
                        url: format!("{endpoint}{}", server.path),
                    });
                }
            }
            if chosen.is_empty() {
                if json {
                    println!("[]");
                } else {
                    println!("no MCP servers");
                }
                return Ok(ExitCode::SUCCESS);
            }
            let machine = mcp_setup::Machine::current()?;
            let agents = machine.agents(&into)?;
            let mut report = Vec::new();
            for agent in &agents {
                let outcomes = machine.register(*agent, &chosen, replace)?;
                report.push((*agent, outcomes));
            }
            if json {
                let report: Vec<_> = report
                    .iter()
                    .map(|(agent, outcomes)| {
                        let servers: Vec<_> = chosen
                            .iter()
                            .zip(outcomes)
                            .map(|(s, outcome)| serde_json::json!({"name": s.name, "outcome": outcome}))
                            .collect();
                        serde_json::json!({"agent": agent, "servers": servers})
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for (agent, outcomes) in &report {
                    print!("{}", render_mcp_setup(*agent, &chosen, outcomes));
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// What `mcp setup` did with one agent, a line per outcome there was.
fn render_mcp_setup(
    agent: mcp_setup::Agent,
    servers: &[mcp_setup::Server],
    outcomes: &[mcp_setup::Outcome],
) -> String {
    use mcp_setup::Outcome;
    let named = |wanted: Outcome| {
        let names: Vec<&str> = servers
            .iter()
            .zip(outcomes)
            .filter(|(_, outcome)| **outcome == wanted)
            .map(|(server, _)| server.name.as_str())
            .collect();
        (!names.is_empty()).then(|| names.join(", "))
    };
    let agent_name = agent.name();
    let mut said = String::new();
    if let Some(names) = named(Outcome::Registered) {
        said.push_str(&format!(
            "{agent_name}: registered {names} ({})\n",
            agent.hint()
        ));
    }
    if let Some(names) = named(Outcome::Unchanged) {
        said.push_str(&format!("{agent_name}: already registered: {names}\n"));
    }
    if let Some(names) = named(Outcome::Kept) {
        said.push_str(&format!(
            "{agent_name}: kept {names}: registered there as something else; --replace takes the name over\n"
        ));
    }
    said
}

fn render_mcp_servers(servers: &[api::McpServer], endpoint: &str) -> String {
    let width = servers.iter().map(|s| s.name.len()).max().unwrap_or(0);
    servers
        .iter()
        .map(|server| {
            let tools = match &server.tools {
                Some(tools) => tools.join(","),
                None => "(every tool)".to_owned(),
            };
            let mut line = format!("{:width$}  {endpoint}{}  {tools}", server.name, server.path);
            if !server.description.is_empty() {
                line.push_str(&format!("  {}", server.description));
            }
            line.push('\n');
            line
        })
        .collect()
}

async fn secret(client: &Client, command: SecretCommand, json: bool) -> Result<ExitCode, Error> {
    match command {
        SecretCommand::List => {
            let grants = client.secrets().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&grants)?);
            } else if grants.is_empty() {
                println!("no secrets");
            } else {
                print!("{}", render_secret_grants(&grants));
            }
        }
        SecretCommand::Get { name } => {
            let value = client.secret(&name).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("{}", value.value);
            }
        }
        SecretCommand::Exec { env, command } => {
            use std::os::unix::process::CommandExt;
            let variables = exec_variables(client, &env).await?;
            let (program, args) = command.split_first().expect("clap asks for a command");
            // Only returns when the command could not be started: then as env(1) does, 127
            // for a command not found and 126 for one that cannot be run.
            let source = std::process::Command::new(program)
                .args(args)
                .envs(variables)
                .exec();
            let code = match source.kind() {
                std::io::ErrorKind::NotFound => 127,
                _ => 126,
            };
            eprintln!(
                "mondenkind: {}",
                Error::Exec {
                    command: program.clone(),
                    source,
                }
            );
            return Ok(ExitCode::from(code));
        }
        SecretCommand::Release { name } => {
            let request = client.release_secret(&name).await?;
            // As for `requests release`.
            watch::refresh_now(client).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&request)?);
            } else {
                println!(
                    "gave {name} back; request {} is {}",
                    request.id,
                    render_state(&request.state)
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Where the value of a variable `secret exec` gives comes from.
#[derive(Debug, PartialEq, Eq)]
enum ExecValue {
    Literal(String),
    /// Read with `GET /v1/secrets/{name}`.
    Secret(String),
}

/// What each `--env` of `wanted` asks for: `NAME=SECRET` a secret, `NAME` the variable
/// `declared` (the sets' `exec_env`) has under that name.
fn exec_plan(
    wanted: &[String],
    declared: &[api::EnvVariable],
) -> Result<Vec<(String, ExecValue)>, Error> {
    let mut plan: Vec<(String, ExecValue)> = Vec::new();
    for entry in wanted {
        let (name, secret) = match entry.split_once('=') {
            Some((name, secret)) => (name, Some(secret)),
            None => (entry.as_str(), None),
        };
        let fits = name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !fits || secret.is_some_and(str::is_empty) {
            return Err(Error::EnvEntry(entry.clone()));
        }
        if plan.iter().any(|(given, _)| given == name) {
            return Err(Error::EnvTwice(name.to_owned()));
        }
        let value = match secret {
            Some(secret) => ExecValue::Secret(secret.to_owned()),
            None => {
                let mut matching = declared.iter().filter(|variable| variable.name == name);
                let variable = matching.next().ok_or_else(|| Error::NoExecEnv {
                    name: name.to_owned(),
                    declared: declared.iter().map(|v| v.name.clone()).collect(),
                })?;
                if let Some(other) = matching.find(|other| {
                    (&other.value, &other.secret) != (&variable.value, &variable.secret)
                }) {
                    return Err(Error::ExecEnvTwice {
                        name: name.to_owned(),
                        first: variable.from.clone(),
                        second: other.from.clone(),
                    });
                }
                match (&variable.value, &variable.secret) {
                    (Some(value), _) => ExecValue::Literal(value.clone()),
                    (None, Some(secret)) => ExecValue::Secret(secret.clone()),
                    (None, None) => ExecValue::Literal(String::new()),
                }
            }
        };
        plan.push((name.to_owned(), value));
    }
    Ok(plan)
}

/// The variables `--env` asks for, with their values: the sets' `exec_env` asked for only
/// when a bare name needs it, every secret read before anything runs.
async fn exec_variables(
    client: &Client,
    wanted: &[String],
) -> Result<Vec<(String, String)>, Error> {
    let declared = if wanted.iter().any(|entry| !entry.contains('=')) {
        client.exec_env().await?
    } else {
        Vec::new()
    };
    let mut variables = Vec::new();
    for (name, value) in exec_plan(wanted, &declared)? {
        let value = match value {
            ExecValue::Literal(value) => value,
            ExecValue::Secret(secret) => match client.secret(&secret).await {
                Ok(value) => value.value,
                Err(source) => return Err(Error::ExecSecret { name, source }),
            },
        };
        variables.push((name, value));
    }
    Ok(variables)
}

fn render_secret_grants(grants: &[api::SecretGrant]) -> String {
    let width = grants.iter().map(|g| g.name.len()).max().unwrap_or(0);
    grants
        .iter()
        .map(|grant| {
            let mut line = format!(
                "{:width$}  {}  {}{}  from {}",
                grant.name,
                grant.kind,
                if grant.readable {
                    "readable"
                } else {
                    "not handed out"
                },
                if grant.temporary { "  temporary" } else { "" },
                grant.source
            );
            if let Some(expires_at) = grant.expires_at {
                line.push_str(&format!(" until {}", time(expires_at)));
            }
            if !grant.scope.is_empty() {
                let pairs: Vec<String> = grant
                    .scope
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect();
                line.push_str(&format!("  {{{}}}", pairs.join(", ")));
            }
            if !grant.inject.is_empty() {
                let targets: Vec<String> = grant
                    .inject
                    .iter()
                    .map(|i| {
                        let mut text = format!("{} {}", i.domain, i.header);
                        if let Some(methods) = &i.methods {
                            text.push_str(&format!(" {}", methods.join(",")));
                        }
                        if let Some(paths) = &i.paths {
                            text.push_str(&format!(" {}", paths.join(",")));
                        }
                        if i.always {
                            text.push_str(" always");
                        }
                        if let Some(placeholder) = &i.placeholder {
                            text.push_str(&format!(" as {placeholder}"));
                        }
                        text
                    })
                    .collect();
                line.push_str(&format!("  -> {}", targets.join(", ")));
            }
            if !grant.description.is_empty() {
                line.push_str(&format!("  {}", grant.description));
            }
            line.push('\n');
            line
        })
        .collect()
}

async fn request(client: &Client, args: RequestArgs, json: bool) -> Result<ExitCode, Error> {
    let timeout = wait_duration(args.timeout)?;
    let mut request = client.submit(&submission(&args)?).await?;
    if args.wait {
        eprintln!(
            "mondenkind: request {} submitted; waiting for a decision (the request stays pending if you stop waiting)",
            request.id
        );
        let deadline = tokio::time::Instant::now() + timeout;
        while matches!(request.state, api::RequestState::Pending) {
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
            request = client.request(&request.id).await?;
        }
    }
    if matches!(request.state, api::RequestState::Approved { .. }) {
        // What the approval adds to the variables, at the shells' next prompt.
        watch::refresh_now(client).await;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&request)?);
    } else {
        print!("{}", render_request(&request));
    }
    Ok(exit_code(&request.state, args.wait))
}

fn submission(args: &RequestArgs) -> Result<api::SubmitRequest, Error> {
    let scope = args
        .scope
        .iter()
        .map(|pair| {
            pair.split_once('=')
                .filter(|(key, _)| !key.is_empty())
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .ok_or_else(|| Error::Scope(pair.clone()))
        })
        .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
    let tcp = args
        .tcp
        .iter()
        .map(|entry| {
            let (domain, ports) = entry
                .rsplit_once(':')
                .filter(|(domain, ports)| !domain.is_empty() && !ports.is_empty())
                .ok_or_else(|| Error::Tcp(entry.clone()))?;
            Ok(api::Permission::Tcp {
                domain: domain.to_owned(),
                ports: ports.split(',').map(str::to_owned).collect(),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let inject = args
        .inject
        .iter()
        .map(|spec| injection(spec))
        .collect::<Result<Vec<_>, Error>>()?;
    let items =
        args.sets
            .iter()
            .map(|set| api::RequestedItem::Set(set.clone()))
            .chain(args.read.iter().map(|domain| {
                api::RequestedItem::Permission(api::Permission::Http {
                    domain: domain.clone(),
                    methods: Some(api::READ_METHODS.map(str::to_owned).to_vec()),
                    paths: None,
                })
            }))
            .chain(args.domains.iter().map(|domain| {
                api::RequestedItem::Permission(api::Permission::Domain(domain.clone()))
            }))
            .chain(args.secrets.iter().map(|secret| {
                api::RequestedItem::Permission(api::Permission::Secret {
                    name: secret.clone(),
                    scope: scope.clone(),
                })
            }))
            .chain(args.mcp.iter().map(|entry| {
                let (server, tools) = match entry.split_once(':') {
                    Some((server, tools)) => (
                        server.to_owned(),
                        Some(tools.split(',').map(str::to_owned).collect()),
                    ),
                    None => (entry.clone(), None),
                };
                api::RequestedItem::Permission(api::Permission::Mcp { server, tools })
            }))
            .chain(tcp.into_iter().map(api::RequestedItem::Permission))
            .chain(args.gcp.iter().map(|role| {
                api::RequestedItem::Permission(api::Permission::Gcp { role: role.clone() })
            }))
            .chain(args.cloudsql.iter().map(|instance| {
                api::RequestedItem::Permission(api::Permission::Cloudsql {
                    instance: instance.clone(),
                })
            }))
            .chain(args.jwt.iter().map(|audience| {
                api::RequestedItem::Permission(api::Permission::Jwt {
                    audience: audience.clone(),
                })
            }))
            .chain(
                args.temporary_secret
                    .iter()
                    .map(|name| api::RequestedItem::TemporarySecret {
                        name: name.clone(),
                        readable: args.readable,
                        inject: inject.clone(),
                    }),
            )
            .collect();
    Ok(api::SubmitRequest {
        items,
        reason: args.reason.clone(),
        requested_for: args.requested_for,
    })
}

/// What `--inject` says: `domain=HOST,header=NAME[,format=TEXT]`, in any order. A comma
/// that starts no key of the three belongs to the value before it: a format may hold one.
fn injection(spec: &str) -> Result<api::Injection, Error> {
    let bad = || Error::Inject(spec.to_owned());
    let mut fields: Vec<(&str, String)> = Vec::new();
    for part in spec.split(',') {
        let key = part
            .split_once('=')
            .map(|(key, _)| key)
            .filter(|key| ["domain", "header", "format"].contains(key));
        match (key, fields.last_mut()) {
            (Some(key), _) => {
                if fields.iter().any(|(seen, _)| *seen == key) {
                    return Err(bad());
                }
                fields.push((key, part[key.len() + 1..].to_owned()));
            }
            (None, Some((_, value))) => {
                value.push(',');
                value.push_str(part);
            }
            (None, None) => return Err(bad()),
        }
    }
    let field = |name: &str| {
        fields
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.clone())
    };
    let (Some(domain), Some(header)) = (field("domain"), field("header")) else {
        return Err(bad());
    };
    if domain.is_empty() || header.is_empty() {
        return Err(bad());
    }
    Ok(api::Injection {
        domain,
        header,
        format: field("format"),
    })
}

/// The exit status for a request in `state`, after `waited` or not.
fn exit_code(state: &api::RequestState, waited: bool) -> ExitCode {
    match state {
        api::RequestState::Pending if waited => ExitCode::from(EXIT_WAIT_TIMEOUT),
        api::RequestState::Pending | api::RequestState::Approved { .. } => ExitCode::SUCCESS,
        api::RequestState::Denied { .. }
        | api::RequestState::Revoked { .. }
        | api::RequestState::Released { .. } => ExitCode::from(EXIT_DENIED),
        api::RequestState::Expired => ExitCode::from(EXIT_EXPIRED),
    }
}

/// `--timeout` as a duration; days are 24 hours, and calendar units are refused.
fn wait_duration(span: Span) -> Result<Duration, Error> {
    let seconds = span
        .total((
            jiff::Unit::Second,
            jiff::SpanRelativeTo::days_are_24_hours(),
        ))
        .map_err(|_| Error::Timeout(span))?;
    if seconds <= 0.0 {
        return Err(Error::Timeout(span));
    }
    Ok(Duration::from_secs_f64(seconds))
}

/// The variables an environment's tools need, in the order they are printed: the proxy
/// variables when asked for, then where the API is.
fn environment_variables(
    proxy: Option<(&str, u16)>,
    api: &http::Uri,
) -> Vec<(&'static str, String)> {
    let mut variables = proxy
        .map(|(host, port)| setup::proxy_variables(host, port))
        .unwrap_or_default();
    variables.push((
        endpoint::API_ENV,
        api.to_string().trim_end_matches('/').to_owned(),
    ));
    variables
}

/// Everything `mondenkind env` prints: where ProxyBox is, the trust variables when the CA is
/// installed, then what the environment's permission sets declare. A variable that stands
/// for a secret is read from ProxyBox, which records the read. The sets' part is left out
/// with a note when ProxyBox cannot be asked, so that a shell still gets the rest.
async fn env_variables(
    client: &Client,
    endpoint: &http::Uri,
    args: &EnvArgs,
) -> Result<Vec<(String, String)>, Error> {
    let host = match (&args.host, args.proxy) {
        (_, false) => None,
        (Some(host), true) => Some(host.clone()),
        (None, true) => Some(
            endpoint
                .host()
                .ok_or_else(|| Error::NoHost(endpoint.clone()))?
                .to_owned(),
        ),
    };
    let proxy = host.as_deref().map(|host| (host, args.proxy_port));
    let mut variables: Vec<(String, String)> = environment_variables(proxy, endpoint)
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect();
    if let Some(installed) = ca::locate() {
        variables.extend(
            ca::variables(&installed)
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value)),
        );
    }
    match client.env().await {
        Ok(declared) => {
            for variable in declared {
                if variables.iter().any(|(name, _)| *name == variable.name) {
                    eprintln!(
                        "mondenkind: {} is declared twice; keeping the first ({})",
                        variable.name, variable.from
                    );
                    continue;
                }
                let value = match (variable.value, variable.secret) {
                    (Some(value), _) => value,
                    (None, Some(secret)) => match client.secret(&secret).await {
                        Ok(value) => value.value,
                        // A file kept by `--into` would lose the line it holds for this.
                        Err(error) if args.into.is_some() => {
                            return Err(Error::NoVariable {
                                name: variable.name,
                                secret,
                                error: Box::new(error),
                            });
                        }
                        Err(error) => {
                            eprintln!("mondenkind: {}: secret {secret}: {error}", variable.name);
                            continue;
                        }
                    },
                    (None, None) => continue,
                };
                variables.push((variable.name, value));
            }
        }
        // A file kept by `--into` would lose the sets' variables it holds: leave it be.
        Err(error) if args.into.is_some() => return Err(Error::NoSetVariables(error)),
        Err(error) => eprintln!("mondenkind: the sets' variables are unavailable: {error}"),
    }
    Ok(variables)
}

/// `export` lines a POSIX shell can evaluate.
fn render_exports(variables: &[(&str, String)]) -> String {
    variables
        .iter()
        .map(|(name, value)| format!("export {name}='{}'\n", value.replace('\'', "'\\''")))
        .collect()
}

/// `NAME='value'` lines for a `.env` file, as dotenv readers take them: single quotes keep
/// the value as it is, and a quote inside is escaped.
fn render_dotenv(variables: &[(&str, String)]) -> String {
    variables
        .iter()
        .map(|(name, value)| format!("{name}='{}'\n", value.replace('\'', "\\'")))
        .collect()
}

/// What to make of a variable the file sets outside the block too.
fn render_shadow(path: &std::path::Path, shadow: &dotenv::Shadow) -> String {
    let path = path.display();
    if shadow.wins {
        format!(
            "{path} also sets {} after the block, and that line wins; remove it to use ProxyBox's",
            shadow.name
        )
    } else {
        format!(
            "{path} also sets {} before the block, which the block overrides",
            shadow.name
        )
    }
}

/// One line per request: id, outcome, what was asked.
fn render_request_line(request: &api::PermissionRequest) -> String {
    format!(
        "{}  {}  {}",
        request.id,
        render_state(&request.state),
        render_items(&request.items).join(", ")
    )
}

fn render_request(request: &api::PermissionRequest) -> String {
    let mut out = format!("request: {}\n", request.id);
    out.push_str(&format!("environment: {}\n", request.environment));
    out.push_str(&format!("state: {}\n", render_state(&request.state)));
    out.push_str(&format!("requested: {}\n", time(request.requested_at)));
    out.push_str(&format!(
        "requested for: {}\n",
        match request.requested_for {
            Some(span) => format!("{span:#}"),
            None => "no expiry".to_owned(),
        }
    ));
    if let Some(max) = request.max_duration {
        out.push_str(&format!("longest allowed: {max:#}\n"));
    }
    out.push_str("asks for:\n");
    for item in render_items(&request.items) {
        out.push_str(&format!("  {item}\n"));
    }
    out.push_str(&format!("reason: {}\n", request.reason));
    out
}

fn render_items(items: &[api::RequestedItem]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            api::RequestedItem::Set(id) => format!("set {id}"),
            api::RequestedItem::Permission(api::Permission::Domain(matcher)) => {
                format!("domain {matcher}")
            }
            api::RequestedItem::Permission(api::Permission::Http {
                domain,
                methods,
                paths,
            }) => {
                let mut text = format!("http {domain}");
                if let Some(methods) = methods {
                    text.push_str(&format!(" {}", methods.join(",")));
                }
                if let Some(paths) = paths {
                    text.push_str(&format!(" {}", paths.join(",")));
                }
                text
            }
            api::RequestedItem::Permission(api::Permission::Secret { name, scope })
                if scope.is_empty() =>
            {
                format!("secret {name}")
            }
            api::RequestedItem::Permission(api::Permission::Secret { name, scope }) => {
                let pairs: Vec<String> = scope.iter().map(|(k, v)| format!("{k}={v}")).collect();
                format!("secret {name} {{{}}}", pairs.join(", "))
            }
            api::RequestedItem::Permission(api::Permission::Mcp { server, tools }) => match tools {
                Some(tools) => format!("mcp {server} {}", tools.join(",")),
                None => format!("mcp {server}"),
            },
            api::RequestedItem::Permission(api::Permission::Tcp { domain, ports }) => {
                format!("tcp {domain}:{}", ports.join(","))
            }
            api::RequestedItem::Permission(api::Permission::Gcp { role }) => format!("gcp {role}"),
            api::RequestedItem::Permission(api::Permission::Cloudsql { instance }) => {
                format!("cloudsql {instance}")
            }
            api::RequestedItem::Permission(api::Permission::GcpHost { domain }) => {
                format!("gcp host {domain}")
            }
            api::RequestedItem::Permission(api::Permission::Jwt { audience }) => {
                format!("jwt {audience}")
            }
            api::RequestedItem::Permission(api::Permission::Environment {
                owner,
                environment,
                ports,
            }) => format!(
                "environment {owner}/{}:{}",
                environment.as_deref().unwrap_or("*"),
                ports.join(",")
            ),
            api::RequestedItem::Permission(api::Permission::Warpgate { role }) => {
                format!("warpgate role {role:?}")
            }
            api::RequestedItem::Permission(api::Permission::Egress { name }) => {
                format!("egress {name}")
            }
            api::RequestedItem::TemporarySecret {
                name,
                readable,
                inject,
            } => {
                let mut uses: Vec<String> = inject
                    .iter()
                    .map(|target| match &target.format {
                        Some(format) => {
                            format!(
                                "sent to {} in {} as {format:?}",
                                target.domain, target.header
                            )
                        }
                        None => format!("sent to {} in {}", target.domain, target.header),
                    })
                    .collect();
                if *readable {
                    uses.push("readable".to_owned());
                }
                format!("temporary secret {name} ({})", uses.join("; "))
            }
        })
        .collect()
}

/// The audiences held and what a token for each says, for people.
fn render_jwt(jwt: &api::Jwt) -> String {
    let mut out = format!("issuer  {}\n", jwt.issuer);
    if jwt.audiences.is_empty() {
        out.push_str("no audiences; ask with `mondenkind request --jwt <audience>` or for a set\n");
        return out;
    }
    for audience in &jwt.audiences {
        out.push_str(&format!("{}\n", audience.audience));
        if !audience.sets.is_empty() {
            out.push_str(&format!("  from    {}\n", audience.sets.join(", ")));
        }
        for (name, value) in &audience.claims {
            let value = match value {
                api::ClaimValue::Text(text) => text.clone(),
                api::ClaimValue::List(items) => format!("[{}]", items.join(", ")),
            };
            out.push_str(&format!("  claim   {name} = {value}\n"));
        }
        for target in &audience.inject {
            let mut text = format!("{} {}", target.domain, target.header);
            if let Some(methods) = &target.methods {
                text.push_str(&format!(" for {}", methods.join(", ")));
            }
            if let Some(paths) = &target.paths {
                text.push_str(&format!(" on {}", paths.join(", ")));
            }
            if target.always {
                text.push_str(" always");
            }
            if let Some(placeholder) = &target.placeholder {
                text.push_str(&format!(" as {placeholder}"));
            }
            out.push_str(&format!("  inject  {text}\n"));
        }
        if let Some(problem) = &audience.problem {
            out.push_str(&format!("  problem {problem}\n"));
        }
    }
    out
}

fn render_state(state: &api::RequestState) -> String {
    match state {
        api::RequestState::Pending => "pending".to_owned(),
        api::RequestState::Approved { by, expires_at, .. } => match expires_at {
            Some(expires_at) => format!("approved by {by} until {}", time(*expires_at)),
            None => format!("approved by {by}"),
        },
        api::RequestState::Denied {
            by, denial_reason, ..
        } => match denial_reason {
            Some(reason) => format!("denied by {by}: {reason}"),
            None => format!("denied by {by}"),
        },
        api::RequestState::Expired => "expired without a decision".to_owned(),
        api::RequestState::Revoked { by, .. } => format!("revoked by {by}"),
        api::RequestState::Released { at } => {
            format!("given back by the environment at {}", time(*at))
        }
    }
}

/// A timestamp to the second, in UTC.
fn time(at: jiff::Timestamp) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

async fn egress(
    client: &Client,
    command: Option<EgressCommand>,
    json: bool,
) -> Result<ExitCode, Error> {
    let environment = client.environment().await?;
    let Some(EgressCommand::Exec { name, command }) = command else {
        if json {
            println!("{}", serde_json::to_string_pretty(&environment.egresses)?);
        } else if environment.egresses.is_empty() {
            println!("no egresses");
        } else {
            print!("{}", render_egresses(&environment));
        }
        return Ok(ExitCode::SUCCESS);
    };
    let egress = environment
        .egresses
        .iter()
        .find(|egress| egress.name == name && egress.granted)
        .ok_or_else(|| Error::NoEgress { name: name.clone() })?;
    if !egress.up {
        eprintln!(
            "mondenkind: egress {name} is not up ({}); its connections fail until it is",
            egress.reason.as_deref().unwrap_or("no reason given")
        );
    }
    let setup = client.setup().await?;
    let variables = egress_variables(&setup, egress)?;
    use std::os::unix::process::CommandExt;
    let (program, args) = command.split_first().expect("clap asks for a command");
    // Only returns when the command could not be started: then as env(1) does.
    let source = std::process::Command::new(program)
        .args(args)
        .envs(variables)
        .exec();
    let code = match source.kind() {
        std::io::ErrorKind::NotFound => 127,
        _ => 126,
    };
    eprintln!(
        "mondenkind: {}",
        Error::Exec {
            command: program.clone(),
            source,
        }
    );
    Ok(ExitCode::from(code))
}

/// The password of the proxy URL `egress exec` gives. ProxyBox reads the user alone; a
/// password is there because Python's requests and Node's undici send no credentials for a
/// URL without one, and the choice would be lost.
const EGRESS_PROXY_PASSWORD: &str = "mondenkind";

/// The proxy variables that choose `egress`: the user `egress-<name>` with a password, at
/// the egress's own port where it has one and at the forward proxy otherwise, so that the
/// choice is made by the credentials whichever listener the connection reaches; NO_PROXY
/// leaving ProxyBox out.
fn egress_variables(
    setup: &api::Setup,
    egress: &api::Egress,
) -> Result<Vec<(&'static str, String)>, Error> {
    let host = &setup.host;
    let Some(port) = egress.proxy_port.or(setup.forward_proxy_port) else {
        return Err(Error::NoForwardProxy(egress.name.clone()));
    };
    let proxy = format!(
        "http://egress-{}:{EGRESS_PROXY_PASSWORD}@{host}:{port}",
        egress.name
    );
    let no_proxy = format!("{host},localhost,127.0.0.1");
    Ok(setup::PROXY_VARIABLES
        .into_iter()
        .map(|name| {
            let value = if name.eq_ignore_ascii_case("no_proxy") {
                no_proxy.clone()
            } else {
                proxy.clone()
            };
            (name, value)
        })
        .collect())
}

/// How an egress stands, in a few words.
fn render_egress_state(egress: &api::Egress) -> String {
    let mut words = Vec::new();
    if !egress.granted {
        words.push("not granted".to_owned());
    }
    words.push(match (egress.up, &egress.exit_node, &egress.reason) {
        (true, Some(exit_node), _) => format!("up, through {exit_node}"),
        (true, None, _) => "up".to_owned(),
        (false, _, Some(reason)) => format!("not up: {reason}"),
        (false, _, None) => "not up".to_owned(),
    });
    if let Some(port) = egress.proxy_port {
        words.push(format!("port {port}"));
    }
    words.join("; ")
}

/// The egresses an environment may go out through, one a line, the one it goes out
/// through marked.
fn render_egresses(environment: &api::Environment) -> String {
    let width = environment
        .egresses
        .iter()
        .map(|egress| egress.name.len())
        .max()
        .unwrap_or(0);
    environment
        .egresses
        .iter()
        .map(|egress| {
            let mark = if environment.egress.as_deref() == Some(egress.name.as_str()) {
                "*"
            } else {
                " "
            };
            format!(
                "{mark} {:width$}  {}\n",
                egress.name,
                render_egress_state(egress)
            )
        })
        .collect()
}

fn render_status(environment: &api::Environment) -> String {
    let mut out = format!(
        "environment: {} (owner {})\n",
        environment.id, environment.owner
    );
    if !environment.approvers.is_empty() {
        out.push_str(&format!(
            "approvers: {}\n",
            environment.approvers.join(", ")
        ));
    }
    if !environment.groups.is_empty() {
        out.push_str(&format!("groups: {}\n", environment.groups.join(", ")));
    }
    if let Some(node) = &environment.tailnet {
        let addresses = node
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let state = if addresses.is_empty() {
            "down".to_owned()
        } else {
            addresses.join(", ")
        };
        out.push_str(&format!("tailnet: {} ({state})\n", node.hostname));
        if !node.tags.is_empty() {
            out.push_str(&format!("  tags: {}\n", node.tags.join(", ")));
        }
        for forward in &node.forwards {
            out.push_str(&format!("  :{} -> {}\n", forward.port, forward.to));
        }
    }
    // The way out to the internet, when it is through an egress, and the others to choose.
    if let Some(name) = &environment.egress {
        let state = environment
            .egresses
            .iter()
            .find(|egress| &egress.name == name)
            .map(render_egress_state)
            .unwrap_or_else(|| "not up".to_owned());
        out.push_str(&format!(
            "egress: {name} ({state}); connections to the internet go out there or fail\n"
        ));
    }
    if !environment.egresses.is_empty() {
        out.push_str("egresses (* this environment's own):\n");
        out.push_str(&render_egresses(environment));
    }
    // What other environments connect to, where their sets reach this one.
    if let Some(serve) = &environment.serve {
        out.push_str(&format!("serves: {} (to other environments)\n", serve.name));
        for served in &serve.ports {
            out.push_str(&format!("  :{} -> {}\n", served.port, served.to));
        }
    }
    // And what this one connects to: a name, and the ports open to it there.
    if !environment.reaches.is_empty() {
        out.push_str("reaches:\n");
        let width = environment
            .reaches
            .iter()
            .map(|reached| reached.name.len())
            .max()
            .unwrap_or(0);
        for reached in &environment.reaches {
            let ports = match reached.ports.as_slice() {
                [] => "opens none of the ports granted".to_owned(),
                ports => ports
                    .iter()
                    .map(|port| format!(":{port}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            };
            out.push_str(&format!(
                "  {:width$}  {ports} ({})\n",
                reached.name, reached.owner
            ));
        }
    }
    out.push_str("granted:\n");
    out.push_str(&render_sets(&environment.granted_sets));
    out.push_str("requestable:\n");
    out.push_str(&render_sets(&environment.requestable_sets));
    out
}

fn render_sets(sets: &[api::PermissionSet]) -> String {
    if sets.is_empty() {
        return "  (none)\n".to_owned();
    }
    let width = sets.iter().map(|s| s.id.len()).max().unwrap_or(0);
    sets.iter()
        .map(|set| {
            let limit = match set.max_request_duration {
                Some(span) => format!(" (approvals up to {span:#})"),
                None => String::new(),
            };
            format!("  {:width$}  {}{limit}\n", set.id, set.description)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_exec_takes_variables_and_the_command_after_the_dashes() {
        let cli = Cli::try_parse_from([
            "mondenkind",
            "secret",
            "exec",
            "--env",
            "NPM_TOKEN=npm-token",
            "--env",
            "STAGE",
            "--",
            "npm",
            "publish",
            "--tag",
            "next",
        ])
        .unwrap();
        let Command::Secret(SecretCommand::Exec { env, command }) = cli.command else {
            panic!("not secret exec: {:?}", cli.command);
        };
        assert_eq!(env, ["NPM_TOKEN=npm-token", "STAGE"]);
        assert_eq!(command, ["npm", "publish", "--tag", "next"]);
        // Nothing to run, or nothing to give it.
        for args in [
            &["mondenkind", "secret", "exec", "--env", "X=y"][..],
            &["mondenkind", "secret", "exec", "--", "true"][..],
        ] {
            assert!(Cli::try_parse_from(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn secret_exec_says_where_each_value_comes_from() {
        let variable =
            |name: &str, value: Option<&str>, secret: Option<&str>, from: &str| api::EnvVariable {
                name: name.into(),
                value: value.map(Into::into),
                secret: secret.map(Into::into),
                from: from.into(),
            };
        let declared = [
            variable("AWS_KEY", None, Some("group:infra/aws-key"), "set:aws"),
            variable("STAGE", Some("prod"), None, "set:deploy"),
            variable("SAME", Some("1"), None, "set:a"),
            variable("SAME", Some("1"), None, "set:b"),
            variable("TWICE", Some("1"), None, "set:a"),
            variable("TWICE", Some("2"), None, "set:b"),
        ];
        let plan = |wanted: &[&str]| {
            exec_plan(
                &wanted.iter().map(|w| (*w).to_owned()).collect::<Vec<_>>(),
                &declared,
            )
        };
        assert_eq!(
            plan(&["NPM_TOKEN=npm-token", "AWS_KEY", "STAGE", "SAME"]).unwrap(),
            [
                ("NPM_TOKEN".into(), ExecValue::Secret("npm-token".into())),
                (
                    "AWS_KEY".into(),
                    ExecValue::Secret("group:infra/aws-key".into())
                ),
                ("STAGE".into(), ExecValue::Literal("prod".into())),
                ("SAME".into(), ExecValue::Literal("1".into())),
            ]
        );
        let refused = |wanted: &[&str]| plan(wanted).unwrap_err().to_string();
        assert_eq!(
            refused(&["MISSING"]),
            "--env MISSING: no set this environment holds declares it in exec_env (it declares AWS_KEY, STAGE, SAME, SAME, TWICE, TWICE)"
        );
        assert!(
            refused(&["TWICE"]).contains("set:a and set:b both declare it"),
            "{}",
            refused(&["TWICE"])
        );
        for entry in ["1X=y", "X=", "=y", "A-B", ""] {
            assert!(
                refused(&[entry]).contains("is not NAME or NAME=SECRET"),
                "{entry}"
            );
        }
        assert_eq!(refused(&["X=a", "X=b"]), "--env X: given twice");
    }

    #[test]
    fn dotenv_lines_quote_values_for_dotenv_readers() {
        let variables = vec![
            ("SLACK_BOT_TOKEN", "mondenkind-injected".to_owned()),
            ("DEMO", "it's".to_owned()),
        ];
        assert_eq!(
            render_dotenv(&variables),
            "SLACK_BOT_TOKEN='mondenkind-injected'\nDEMO='it\\'s'\n"
        );
    }

    #[test]
    fn the_env_log_is_rendered_newest_first_with_what_to_do() {
        let now = jiff::Timestamp::from_second(1_700_000_000).unwrap();
        let at =
            |seconds_ago: i64| jiff::Timestamp::from_second(1_700_000_000 - seconds_ago).unwrap();
        let entry = |outcome, what, target: &str, reason: &str, count, last, now_| api::LogEntry {
            outcome,
            what,
            target: target.into(),
            reason: reason.into(),
            count,
            first: last,
            last,
            example: None,
            now: now_,
        };
        let mut refused = entry(
            api::LogOutcome::Refused,
            api::LogWhat::Http,
            "api.github.com",
            "not allowed by the grant's limits",
            3,
            at(5),
            api::LogNow::Ask {
                arguments: "--domain api.github.com".into(),
            },
        );
        refused.example = Some("POST /repos/x/y/issues".into());
        let entries = vec![
            refused,
            entry(
                api::LogOutcome::Failed,
                api::LogWhat::Dns,
                "typo.example.org",
                "name does not exist",
                1,
                at(130),
                api::LogNow::Advice {
                    advice: "check the name".into(),
                },
            ),
            entry(
                api::LogOutcome::Refused,
                api::LogWhat::Connect,
                "registry.npmjs.org:443",
                "not granted",
                12,
                at(7200),
                api::LogNow::Requestable {
                    sets: vec!["nodejs".into()],
                },
            ),
            entry(
                api::LogOutcome::Allowed,
                api::LogWhat::Connect,
                "api.example.com:443",
                "",
                40,
                at(7300),
                api::LogNow::Nothing,
            ),
        ];
        let text = render_env_log(&entries, "1h".parse().unwrap(), now);
        let expected = [
            "  5s ago  refused  http     api.github.com  not allowed by the grant's limits  x3",
            "          e.g. POST /repos/x/y/issues",
            "          -> ask: mondenkind request --domain api.github.com",
            "  2m ago  failed   dns      typo.example.org  name does not exist",
            "          -> check the name",
            "  2h ago  refused  connect  registry.npmjs.org:443  not granted  x12",
            "          -> ask: mondenkind request --set nodejs",
            "  2h ago  allowed  connect  api.example.com:443  x40",
            "",
        ]
        .join("\n");
        assert_eq!(text, expected);
        assert_eq!(
            render_env_log(&[], "30m".parse().unwrap(), now),
            "nothing in the last 30m: no attempt of this environment's reached ProxyBox\n"
        );
    }

    #[test]
    fn egresses_are_shown_and_chosen_by_port_or_by_user() {
        let cli = Cli::try_parse_from([
            "mondenkind",
            "egress",
            "exec",
            "jp",
            "--",
            "curl",
            "-s",
            "https://example.com",
        ])
        .unwrap();
        let Command::Egress {
            command: Some(EgressCommand::Exec { name, command }),
        } = cli.command
        else {
            panic!("not egress exec: {:?}", cli.command);
        };
        assert_eq!(name, "jp");
        assert_eq!(command, ["curl", "-s", "https://example.com"]);
        assert!(Cli::try_parse_from(["mondenkind", "egress", "exec", "jp"]).is_err());
        assert!(Cli::try_parse_from(["mondenkind", "egress"]).is_ok());

        let egress = |name: &str, granted: bool, up: bool, port: Option<u16>| api::Egress {
            name: name.into(),
            granted,
            up,
            reason: (!up).then(|| "jp-exit is offline".to_owned()),
            exit_node: up.then(|| format!("{name}-exit.tail1234.ts.net")),
            proxy_port: port,
        };
        let setup = api::Setup {
            version: "0".into(),
            cli_sha256: Default::default(),
            host: "proxybox".into(),
            api_port: 8080,
            ntp_port: None,
            forward_proxy_port: Some(3128),
            transparent_tls_port: None,
            transparent_http_port: None,
            tcp_addresses: "198.18.0.0/16".into(),
            tcp_transparent_port: None,
            cloudsql_port: None,
            private_tcp: Vec::new(),
        };
        // The user name on the forward proxy, or the egress's own port.
        let variables = egress_variables(&setup, &egress("jp", true, true, None)).unwrap();
        assert_eq!(
            variables,
            [
                (
                    "HTTP_PROXY",
                    "http://egress-jp:mondenkind@proxybox:3128".to_owned()
                ),
                (
                    "HTTPS_PROXY",
                    "http://egress-jp:mondenkind@proxybox:3128".to_owned()
                ),
                (
                    "http_proxy",
                    "http://egress-jp:mondenkind@proxybox:3128".to_owned()
                ),
                (
                    "https_proxy",
                    "http://egress-jp:mondenkind@proxybox:3128".to_owned()
                ),
                ("NO_PROXY", "proxybox,localhost,127.0.0.1".to_owned()),
                ("no_proxy", "proxybox,localhost,127.0.0.1".to_owned()),
            ]
        );
        // At the egress's own port the credentials choose it too, should the connection
        // reach another listener.
        let variables = egress_variables(&setup, &egress("jp", true, true, Some(3129))).unwrap();
        assert_eq!(
            variables[1],
            (
                "HTTPS_PROXY",
                "http://egress-jp:mondenkind@proxybox:3129".to_owned()
            )
        );
        let without = api::Setup {
            forward_proxy_port: None,
            ..setup
        };
        assert!(matches!(
            egress_variables(&without, &egress("jp", true, true, None)),
            Err(Error::NoForwardProxy(_))
        ));

        let environment = api::Environment {
            id: "sandbox".into(),
            owner: "user:alice".into(),
            approvers: vec![],
            groups: vec![],
            tailnet: None,
            serve: None,
            reaches: vec![],
            granted_sets: vec![],
            requestable_sets: vec![],
            egress: Some("jp".into()),
            egresses: vec![
                egress("jp", true, false, None),
                egress("vultr-sgp", false, true, Some(3130)),
            ],
        };
        assert_eq!(
            render_egresses(&environment),
            "* jp         not up: jp-exit is offline\n\
             \x20 vultr-sgp  not granted; up, through vultr-sgp-exit.tail1234.ts.net; port 3130\n"
        );
        let text = render_status(&environment);
        assert!(
            text.contains(
                "egress: jp (not up: jp-exit is offline); connections to the internet go out there or fail\n\
                 egresses (* this environment's own):\n* jp "
            ),
            "{text}"
        );
    }

    #[test]
    fn status_is_rendered_as_a_table() {
        let environment = api::Environment {
            id: "sandbox".into(),
            owner: "user:alice".into(),
            approvers: vec!["alice".into()],
            groups: vec![],
            tailnet: None,
            serve: None,
            reaches: vec![],
            granted_sets: vec![api::PermissionSet {
                id: "web".into(),
                description: "example.com".into(),
                max_request_duration: None,
            }],
            requestable_sets: vec![
                api::PermissionSet {
                    id: "nodejs".into(),
                    description: "npm registry".into(),
                    max_request_duration: Some("8h".parse().unwrap()),
                },
                api::PermissionSet {
                    id: "gh".into(),
                    description: String::new(),
                    max_request_duration: None,
                },
            ],
            egress: None,
            egresses: Vec::new(),
        };
        assert_eq!(
            render_status(&environment),
            "environment: sandbox (owner user:alice)\n\
             approvers: alice\n\
             granted:\n\
             \x20 web  example.com\n\
             requestable:\n\
             \x20 nodejs  npm registry (approvals up to 8h)\n\
             \x20 gh      \n"
        );
        let empty = api::Environment {
            groups: vec!["agent-a".into(), "notes".into()],
            granted_sets: vec![],
            requestable_sets: vec![],
            ..environment
        };
        let text = render_status(&empty);
        assert!(text.contains("granted:\n  (none)\n"), "{text}");
        // The groups it uses besides its owner, where there are any.
        assert!(
            text.contains("approvers: alice\ngroups: agent-a, notes\ngranted:"),
            "{text}"
        );

        // Its tailnet node, with the tags it carries and its forwards.
        let on_the_tailnet = api::Environment {
            tailnet: Some(api::TailnetNode {
                hostname: "sandbox".into(),
                addresses: vec!["100.64.0.7".parse().unwrap()],
                forwards: vec![api::Forward {
                    port: 22,
                    to: "10.0.0.5:22".into(),
                }],
                tags: vec!["tag:mondenkind-env".into(), "tag:team-a".into()],
            }),
            ..empty.clone()
        };
        let text = render_status(&on_the_tailnet);
        assert!(
            text.contains(
                "tailnet: sandbox (100.64.0.7)\n\
                 \x20 tags: tag:mondenkind-env, tag:team-a\n\
                 \x20 :22 -> 10.0.0.5:22\n"
            ),
            "{text}"
        );

        // What it opens to other environments, and the ones it reaches itself.
        let agent = api::Environment {
            groups: vec![],
            serve: Some(api::Serve {
                name: "sandbox.env.mondenkind.internal".into(),
                ports: vec![
                    api::ServedPort {
                        port: 80,
                        to: "10.0.0.5:8080".into(),
                    },
                    api::ServedPort {
                        port: 9900,
                        to: "10.0.0.5:9900".into(),
                    },
                ],
            }),
            reaches: vec![
                api::Reached {
                    environment: "archive".into(),
                    owner: "group:research".into(),
                    name: "archive.env.mondenkind.internal".into(),
                    ports: vec![],
                },
                api::Reached {
                    environment: "researcher".into(),
                    owner: "group:research".into(),
                    name: "researcher.env.mondenkind.internal".into(),
                    ports: vec![9900, 9901],
                },
            ],
            ..empty
        };
        assert_eq!(
            render_status(&agent),
            "environment: sandbox (owner user:alice)\n\
             approvers: alice\n\
             serves: sandbox.env.mondenkind.internal (to other environments)\n\
             \x20 :80 -> 10.0.0.5:8080\n\
             \x20 :9900 -> 10.0.0.5:9900\n\
             reaches:\n\
             \x20 archive.env.mondenkind.internal     opens none of the ports granted (group:research)\n\
             \x20 researcher.env.mondenkind.internal  :9900 :9901 (group:research)\n\
             granted:\n\
             \x20 (none)\n\
             requestable:\n\
             \x20 (none)\n"
        );
    }

    #[test]
    fn env_prints_proxy_settings_only_when_asked() {
        let api = "http://proxybox:8080/".parse().unwrap();
        assert_eq!(
            render_exports(&environment_variables(None, &api)),
            "export MONDENKIND_API='http://proxybox:8080'\n"
        );
        let variables = environment_variables(Some(("proxybox", 3128)), &api);
        assert_eq!(
            render_exports(&variables),
            "export HTTP_PROXY='http://proxybox:3128'\n\
             export HTTPS_PROXY='http://proxybox:3128'\n\
             export http_proxy='http://proxybox:3128'\n\
             export https_proxy='http://proxybox:3128'\n\
             export NO_PROXY='proxybox,localhost,127.0.0.1'\n\
             export no_proxy='proxybox,localhost,127.0.0.1'\n\
             export MONDENKIND_API='http://proxybox:8080'\n"
        );
        assert_eq!(
            render_exports(&[("X", "it's".to_owned())]),
            "export X='it'\\''s'\n"
        );
    }

    #[test]
    fn a_submission_lists_sets_then_domains_then_secrets() {
        let args = RequestArgs {
            sets: vec!["nodejs".into()],
            read: vec!["docs.example.com".into()],
            domains: vec![
                "*.example.net".into(),
                "regex:cdn[0-9]+\\.example\\.com".into(),
            ],
            secrets: vec!["github-app".into(), "group:infra/aws-key".into()],
            mcp: vec![],
            tcp: Vec::new(),
            gcp: vec![],
            cloudsql: vec![],
            jwt: vec![],
            scope: vec!["repositories=nomeaning777/tot".into()],
            temporary_secret: None,
            inject: Vec::new(),
            readable: false,
            reason: "deploy".into(),
            requested_for: Some("2h".parse().unwrap()),
            wait: false,
            timeout: "1h".parse().unwrap(),
        };
        let body = submission(&args).unwrap();
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            serde_json::json!({
                "items": [
                    {"set": "nodejs"},
                    {"permission": {"http": {"domain": "docs.example.com", "methods": ["GET", "HEAD"]}}},
                    {"permission": {"domain": "*.example.net"}},
                    {"permission": {"domain": "regex:cdn[0-9]+\\.example\\.com"}},
                    {"permission": {"secret": {"name": "github-app", "scope": {"repositories": "nomeaning777/tot"}}}},
                    {"permission": {"secret": {"name": "group:infra/aws-key", "scope": {"repositories": "nomeaning777/tot"}}}},
                ],
                "reason": "deploy",
                "requested_for": "PT2H",
            })
        );
        let bad = RequestArgs {
            scope: vec!["novalue".into()],
            ..args
        };
        assert!(matches!(submission(&bad), Err(Error::Scope(s)) if s == "novalue"));
    }

    #[test]
    fn secret_grants_are_rendered_as_lines() {
        let grants = vec![
            api::SecretGrant {
                name: "user:alice/github-token".into(),
                kind: "github-token".into(),
                description: "PAT".into(),
                scope: std::collections::BTreeMap::new(),
                source: "set:github".into(),
                expires_at: None,
                inject: vec![
                    api::InjectionTarget {
                        domain: "api.github.com".into(),
                        header: "Authorization".into(),
                        paths: None,
                        methods: None,
                        always: false,
                        placeholder: Some("mondenkind-injected:bot".into()),
                    },
                    api::InjectionTarget {
                        domain: "uploads.github.com".into(),
                        header: "Authorization".into(),
                        paths: Some(vec!["/repos/**".into()]),
                        methods: Some(vec!["POST".into(), "PUT".into()]),
                        always: true,
                        placeholder: None,
                    },
                ],
                readable: false,
                temporary: false,
            },
            api::SecretGrant {
                name: "group:infra/app".into(),
                kind: "opaque".into(),
                description: String::new(),
                scope: std::collections::BTreeMap::from([(
                    "repositories".to_owned(),
                    "x/*".to_owned(),
                )]),
                source: "request:r1".into(),
                expires_at: Some("2026-11-06T05:00:00Z".parse().unwrap()),
                inject: Vec::new(),
                readable: true,
                temporary: false,
            },
            api::SecretGrant {
                name: "user:alice/temporary-pulumi".into(),
                kind: "opaque".into(),
                description: String::new(),
                scope: std::collections::BTreeMap::new(),
                source: "request:r2".into(),
                expires_at: Some("2026-11-06T07:00:00Z".parse().unwrap()),
                inject: vec![api::InjectionTarget {
                    domain: "api.pulumi.com".into(),
                    header: "Authorization".into(),
                    paths: None,
                    methods: None,
                    always: false,
                    placeholder: None,
                }],
                readable: false,
                temporary: true,
            },
        ];
        assert_eq!(
            render_secret_grants(&grants),
            "user:alice/github-token      github-token  not handed out  from set:github  -> api.github.com Authorization as mondenkind-injected:bot, uploads.github.com Authorization POST,PUT /repos/** always  PAT\n\
             group:infra/app              opaque  readable  from request:r1 until 2026-11-06T05:00:00Z  {repositories=x/*}\n\
             user:alice/temporary-pulumi  opaque  not handed out  temporary  from request:r2 until 2026-11-06T07:00:00Z  -> api.pulumi.com Authorization\n"
        );
    }

    #[test]
    fn raw_tcp_is_asked_for_by_name_or_by_address() {
        let cli = Cli::try_parse_from([
            "mondenkind",
            "request",
            "--tcp",
            "198.51.100.7:1337",
            "--tcp",
            "db.example.com:22,6000-6010",
            "--reason",
            "pwn 100",
        ])
        .unwrap();
        let Command::Request(args) = cli.command else {
            panic!("not request: {:?}", cli.command);
        };
        let body = submission(&args).unwrap();
        assert_eq!(
            serde_json::to_value(&body.items).unwrap(),
            serde_json::json!([
                {"permission": {"tcp": {"domain": "198.51.100.7", "ports": ["1337"]}}},
                {"permission": {"tcp": {"domain": "db.example.com", "ports": ["22", "6000-6010"]}}},
            ])
        );
        assert_eq!(
            render_items(&body.items),
            ["tcp 198.51.100.7:1337", "tcp db.example.com:22,6000-6010"]
        );
    }

    #[test]
    fn a_temporary_secret_is_declared_with_where_it_goes_and_for_how_long() {
        let cli = Cli::try_parse_from([
            "mondenkind",
            "request",
            "--temporary-secret",
            "temporary-pulumi",
            "--inject",
            "domain=api.pulumi.com,header=Authorization,format=token {value}",
            "--domain",
            "api.pulumi.com",
            "--reason",
            "pulumi up",
            "--for",
            "2h",
        ])
        .unwrap();
        let Command::Request(args) = cli.command else {
            panic!("not request: {:?}", cli.command);
        };
        let body = submission(&args).unwrap();
        assert_eq!(
            serde_json::to_value(&body).unwrap(),
            serde_json::json!({
                "items": [
                    {"permission": {"domain": "api.pulumi.com"}},
                    {"temporary_secret": {
                        "name": "temporary-pulumi",
                        "inject": [{"domain": "api.pulumi.com", "header": "Authorization", "format": "token {value}"}],
                    }},
                ],
                "reason": "pulumi up",
                "requested_for": "PT2H",
            })
        );
        assert_eq!(
            render_items(&body.items),
            [
                "domain api.pulumi.com",
                "temporary secret temporary-pulumi (sent to api.pulumi.com in Authorization as \"token {value}\")"
            ]
        );
        // Read, by itself.
        let cli = Cli::try_parse_from([
            "mondenkind",
            "request",
            "--temporary-secret",
            "temporary-db",
            "--readable",
            "--reason",
            "migrate",
            "--for",
            "1h",
        ])
        .unwrap();
        let Command::Request(args) = cli.command else {
            panic!("not request");
        };
        assert_eq!(
            render_items(&submission(&args).unwrap().items),
            ["temporary secret temporary-db (readable)"]
        );
        // --for is needed, and --inject and --readable go with a temporary secret only.
        for line in [
            &[
                "mondenkind",
                "request",
                "--temporary-secret",
                "temporary-db",
                "--readable",
                "--reason",
                "r",
            ][..],
            &[
                "mondenkind",
                "request",
                "--domain",
                "a.example",
                "--readable",
                "--reason",
                "r",
            ][..],
            &[
                "mondenkind",
                "request",
                "--domain",
                "a.example",
                "--inject",
                "domain=a.example,header=X",
                "--reason",
                "r",
            ][..],
        ] {
            assert!(Cli::try_parse_from(line).is_err(), "{line:?}");
        }
        let cli = Cli::try_parse_from(["mondenkind", "secret", "release", "temporary-db"]).unwrap();
        assert!(
            matches!(cli.command, Command::Secret(SecretCommand::Release { ref name }) if name == "temporary-db")
        );
    }

    #[test]
    fn requests_are_listed_shown_and_given_back_by_id() {
        let parse = |line: &[&str]| Cli::try_parse_from(line).map(|cli| cli.command);
        assert!(matches!(
            parse(&["mondenkind", "requests"]),
            Ok(Command::Requests {
                id: None,
                command: None
            })
        ));
        assert!(matches!(
            parse(&["mondenkind", "requests", "r1"]),
            Ok(Command::Requests { id: Some(ref id), command: None }) if id == "r1"
        ));
        assert!(matches!(
            parse(&["mondenkind", "requests", "release", "r1"]),
            Ok(Command::Requests {
                id: None,
                command: Some(RequestsCommand::Release { ref id }),
            }) if id == "r1"
        ));
        for line in [
            &["mondenkind", "requests", "release"][..],
            &["mondenkind", "requests", "r1", "release", "r1"][..],
        ] {
            assert!(parse(line).is_err(), "{line:?}");
        }
    }

    #[test]
    fn people_revoke_approvals_by_id_and_list_requests_in_a_state_the_api_knows() {
        use user::{RequestCommand, RequestStateName, UserArgs, UserCommand};
        let cli = Cli::try_parse_from(["mondenkind", "user", "request", "revoke", "r1"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::User(UserArgs {
                command: UserCommand::Request(RequestCommand::Revoke { ref request }),
                ..
            }) if request == "r1"
        ));
        let cli = Cli::try_parse_from([
            "mondenkind",
            "user",
            "request",
            "list",
            "--state",
            "approved",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::User(UserArgs {
                command: UserCommand::Request(RequestCommand::List {
                    state: Some(RequestStateName::Approved)
                }),
                ..
            })
        ));
        for line in [
            &["mondenkind", "user", "request", "revoke"][..],
            &[
                "mondenkind",
                "user",
                "request",
                "list",
                "--state",
                "granted",
            ][..],
        ] {
            assert!(Cli::try_parse_from(line).is_err(), "{line:?}");
        }
    }

    #[test]
    fn an_injection_is_written_as_keys_and_values() {
        let read = |spec: &str| injection(spec).map(|i| (i.domain, i.header, i.format));
        assert_eq!(
            read("domain=api.pulumi.com,header=Authorization").unwrap(),
            ("api.pulumi.com".into(), "Authorization".into(), None)
        );
        // In any order, and a format may hold commas and `=`.
        assert_eq!(
            read("format=Basic {basic:me},x=1,domain=h.example,header=X-Key").unwrap(),
            (
                "h.example".into(),
                "X-Key".into(),
                Some("Basic {basic:me},x=1".into())
            )
        );
        for bad in [
            "",
            "api.pulumi.com",
            "domain=api.pulumi.com",
            "header=Authorization",
            "domain=,header=X",
            "domain=a.example,header=X,domain=b.example",
            "host=a.example,header=X",
        ] {
            assert!(matches!(injection(bad), Err(Error::Inject(_))), "{bad}");
        }
    }

    #[test]
    fn mcp_servers_are_rendered_with_their_urls() {
        let servers = vec![
            api::McpServer {
                name: "context7".into(),
                path: "/v1/mcp/context7".into(),
                description: "library docs".into(),
                tools: Some(vec!["resolve-library-id".into(), "get-library-docs".into()]),
            },
            api::McpServer {
                name: "gh".into(),
                path: "/v1/mcp/gh".into(),
                description: String::new(),
                tools: None,
            },
        ];
        assert_eq!(
            render_mcp_servers(&servers, "http://proxybox:8080"),
            "context7  http://proxybox:8080/v1/mcp/context7  resolve-library-id,get-library-docs  library docs\n\
             gh        http://proxybox:8080/v1/mcp/gh  (every tool)\n"
        );
    }

    #[test]
    fn audiences_are_rendered_with_their_claims_and_where_tokens_go() {
        let mut jwt = api::Jwt {
            issuer: "https://proxybox.example".into(),
            audiences: vec![],
        };
        assert_eq!(
            render_jwt(&jwt),
            "issuer  https://proxybox.example\n\
             no audiences; ask with `mondenkind request --jwt <audience>` or for a set\n"
        );
        jwt.audiences = vec![
            api::JwtAudience {
                audience: "notes-mcp".into(),
                claims: std::collections::BTreeMap::from([
                    (
                        "roles".to_owned(),
                        api::ClaimValue::List(vec!["reader".into(), "writer".into()]),
                    ),
                    ("team".to_owned(), api::ClaimValue::Text("docs".into())),
                ]),
                sets: vec!["notes".into(), "notes-writer".into()],
                inject: vec![
                    api::InjectionTarget {
                        domain: "notes.example.org".into(),
                        header: "Authorization".into(),
                        paths: None,
                        methods: None,
                        always: false,
                        placeholder: Some("mondenkind-injected:notes".into()),
                    },
                    api::InjectionTarget {
                        domain: "notes.example.org".into(),
                        header: "X-Identity".into(),
                        paths: Some(vec!["/hook/**".into()]),
                        methods: Some(vec!["POST".into()]),
                        always: true,
                        placeholder: None,
                    },
                ],
                problem: None,
            },
            api::JwtAudience {
                audience: "wiki".into(),
                claims: Default::default(),
                sets: vec![],
                inject: vec![],
                problem: Some("the sets disagree on the claim \"team\"".into()),
            },
        ];
        assert_eq!(
            render_jwt(&jwt),
            "issuer  https://proxybox.example\n\
             notes-mcp\n\
            \x20 from    notes, notes-writer\n\
            \x20 claim   roles = [reader, writer]\n\
            \x20 claim   team = docs\n\
            \x20 inject  notes.example.org Authorization as mondenkind-injected:notes\n\
            \x20 inject  notes.example.org X-Identity for POST on /hook/** always\n\
             wiki\n\
            \x20 problem the sets disagree on the claim \"team\"\n"
        );
    }

    #[test]
    fn mcp_arguments_name_a_server_and_optionally_tools() {
        let args = RequestArgs {
            sets: vec![],
            read: vec![],
            domains: vec![],
            secrets: vec![],
            mcp: vec!["context7".into(), "github:list_issues,get_issue".into()],
            tcp: Vec::new(),
            gcp: vec![],
            cloudsql: vec![],
            jwt: vec![],
            scope: vec![],
            temporary_secret: None,
            inject: Vec::new(),
            readable: false,
            reason: "docs".into(),
            requested_for: None,
            wait: false,
            timeout: "1h".parse().unwrap(),
        };
        let body = submission(&args).unwrap();
        assert_eq!(
            serde_json::to_value(&body.items).unwrap(),
            serde_json::json!([
                {"permission": {"mcp": {"server": "context7"}}},
                {"permission": {"mcp": {"server": "github", "tools": ["list_issues", "get_issue"]}}},
            ])
        );
        assert_eq!(
            render_items(&body.items),
            ["mcp context7", "mcp github list_issues,get_issue"]
        );
    }

    #[test]
    fn exit_codes_follow_the_outcome() {
        let at = jiff::Timestamp::UNIX_EPOCH;
        let approved = api::RequestState::Approved {
            by: "a".into(),
            at,
            expires_at: None,
        };
        let denied = api::RequestState::Denied {
            by: "a".into(),
            at,
            denial_reason: None,
        };
        let revoked = api::RequestState::Revoked { by: "a".into(), at };
        assert_eq!(
            exit_code(&api::RequestState::Pending, false),
            ExitCode::SUCCESS
        );
        assert_eq!(
            exit_code(&api::RequestState::Pending, true),
            ExitCode::from(EXIT_WAIT_TIMEOUT)
        );
        assert_eq!(exit_code(&approved, true), ExitCode::SUCCESS);
        assert_eq!(exit_code(&denied, true), ExitCode::from(EXIT_DENIED));
        assert_eq!(exit_code(&revoked, false), ExitCode::from(EXIT_DENIED));
        assert_eq!(
            exit_code(&api::RequestState::Released { at }, false),
            ExitCode::from(EXIT_DENIED)
        );
        assert_eq!(
            render_state(&api::RequestState::Released { at }),
            "given back by the environment at 1970-01-01T00:00:00Z"
        );
        assert_eq!(
            exit_code(&api::RequestState::Expired, true),
            ExitCode::from(EXIT_EXPIRED)
        );
    }

    #[test]
    fn wait_durations_are_positive_and_use_24_hour_days() {
        assert_eq!(
            wait_duration("1d".parse().unwrap()).unwrap(),
            Duration::from_secs(86_400)
        );
        assert!(wait_duration("0s".parse().unwrap()).is_err());
        assert!(wait_duration("1 month".parse().unwrap()).is_err());
    }

    #[test]
    fn requests_are_rendered_as_lines_and_details() {
        let request = api::PermissionRequest {
            id: "r1".into(),
            environment: "sandbox".into(),
            owner: None,
            items: vec![
                api::RequestedItem::Set("nodejs".into()),
                api::RequestedItem::Permission(api::Permission::Domain("*.example.net".into())),
            ],
            reason: "npm install".into(),
            requested_for: Some("2h".parse().unwrap()),
            requested_at: "2026-11-06T03:14:11Z".parse().unwrap(),
            max_duration: Some("8h".parse().unwrap()),
            state: api::RequestState::Approved {
                by: "alice".into(),
                at: "2026-11-06T03:14:15Z".parse().unwrap(),
                expires_at: Some("2026-11-06T05:14:15.829Z".parse().unwrap()),
            },
        };
        assert_eq!(
            render_request_line(&request),
            "r1  approved by alice until 2026-11-06T05:14:15Z  set nodejs, domain *.example.net"
        );
        assert_eq!(
            render_request(&request),
            "request: r1\n\
             environment: sandbox\n\
             state: approved by alice until 2026-11-06T05:14:15Z\n\
             requested: 2026-11-06T03:14:11Z\n\
             requested for: 2h\n\
             longest allowed: 8h\n\
             asks for:\n\
             \x20 set nodejs\n\
             \x20 domain *.example.net\n\
             reason: npm install\n"
        );
        let denied = api::PermissionRequest {
            state: api::RequestState::Denied {
                by: "alice".into(),
                at: "2026-11-06T03:14:15Z".parse().unwrap(),
                denial_reason: Some("not now".into()),
            },
            requested_for: None,
            max_duration: None,
            ..request
        };
        let text = render_request(&denied);
        assert!(text.contains("state: denied by alice: not now\n"), "{text}");
        assert!(text.contains("requested for: no expiry\n"), "{text}");
        assert!(!text.contains("longest allowed"), "{text}");
    }
}
