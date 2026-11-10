//! `mondenkind setup`: makes this machine an environment of ProxyBox's, from what ProxyBox
//! says about itself (`GET /v1/setup`). Idempotent, meant for root, and for running again at
//! every boot (`--refresh`), so that the CLI, the CA and the skills follow ProxyBox.
//!
//! The steps, each one skippable:
//! - `cli`: the binary at `/usr/local/bin/mondenkind` follows ProxyBox's version.
//! - `ca`: ProxyBox's CA into `/etc/mondenkind` and the system store.
//! - `env`: `/etc/environment` for every process (where ProxyBox is, the trust variables,
//!   `GIT_TERMINAL_PROMPT=0`), and `/etc/profile.d/mondenkind.sh` for login shells, which
//!   runs `mondenkind env` and `mondenkind gitconfig` so that what the permission sets
//!   declare is fresh at each login.
//! - `redirect`: nft rules leading ports 80 and 443, and the raw TCP range, to ProxyBox, as a
//!   systemd unit; skipped where there is no `nft`.
//! - `relay`: `mondenkind relay` as a systemd unit, for the raw TCP range.
//! - `git`: the git configuration the permission sets declare, into
//!   `~/.config/mondenkind/gitconfig` of `--user`, included from their `~/.gitconfig`.
//! - `skills`: the skills into the agents' directories of `--user`.
//! - `boot`: a systemd unit running `mondenkind setup --refresh` at every boot.

use std::path::{Path, PathBuf};
use std::process::Command;

use mondenkind_api as api;

use crate::ca;
use crate::client::{Client, ClientError};
use crate::skill;

/// The steps, in the order they run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Step {
    Cli,
    Ca,
    Env,
    Redirect,
    Relay,
    Git,
    Skills,
    Boot,
}

impl Step {
    fn name(self) -> &'static str {
        match self {
            Step::Cli => "cli",
            Step::Ca => "ca",
            Step::Env => "env",
            Step::Redirect => "redirect",
            Step::Relay => "relay",
            Step::Git => "git",
            Step::Skills => "skills",
            Step::Boot => "boot",
        }
    }
}

#[derive(Debug, clap::Args)]
pub struct SetupArgs {
    /// The user whose agents get the skills; the user with uid 1000 when not named (the
    /// cloud images' default user), nobody when there is none.
    #[arg(long, value_name = "NAME")]
    pub user: Option<String>,
    /// Steps to leave out; repeatable.
    #[arg(long, value_name = "STEP", value_enum)]
    pub skip: Vec<Step>,
    /// The run at boot: the same, but quiet about what did not change.
    #[arg(long)]
    pub refresh: bool,
    /// Where the system lives; for tests. Everything is written under it.
    #[arg(long, hide = true, default_value = "/")]
    pub root: PathBuf,
}

#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Ca(#[from] ca::CaError),
    #[error(transparent)]
    Skill(#[from] skill::SkillError),
    #[error("cannot write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{command} failed: {detail}")]
    Command { command: String, detail: String },
    #[error("no user named {0:?}")]
    NoUser(String),
}

/// What a run did: the steps taken, with a word on each.
#[derive(Debug, Default, serde::Serialize)]
pub struct Report {
    pub steps: Vec<StepReport>,
}

#[derive(Debug, serde::Serialize)]
pub struct StepReport {
    pub step: &'static str,
    pub done: String,
}

impl Report {
    fn note(&mut self, step: Step, what: impl Into<String>) {
        self.steps.push(StepReport {
            step: step.name(),
            done: what.into(),
        });
    }
}

/// Runs the steps against `root`.
pub async fn run(client: &Client, args: &SetupArgs) -> Result<Report, SetupError> {
    let setup = client.setup().await?;
    let api = client.endpoint();
    let root = &args.root;
    let mut report = Report::default();
    let wanted = |step: Step| !args.skip.contains(&step);

    if wanted(Step::Cli) {
        report.note(Step::Cli, update_cli(client, &setup, root).await?);
    }
    let installed = if wanted(Step::Ca) {
        let pem = client.ca().await?;
        let installed = ca::install(&pem, &root.join("etc/mondenkind"), true)?;
        report.note(
            Step::Ca,
            format!(
                "{}{}",
                installed.ca.display(),
                if installed.system.is_some() {
                    ", and in the system store"
                } else {
                    ""
                }
            ),
        );
        Some(installed)
    } else {
        ca::locate()
    };
    if wanted(Step::Env) {
        let variables = environment_variables(&api, &setup, installed.as_ref());
        write_environment(&root.join("etc/environment"), &variables)?;
        write(
            &root.join("etc/profile.d/mondenkind.sh"),
            &profile_script(),
            0o644,
        )?;
        report.note(Step::Env, "/etc/environment, /etc/profile.d/mondenkind.sh");
    }
    if wanted(Step::Redirect) {
        // nft takes addresses, not names; ProxyBox's name is resolved once, here.
        let address = resolve(&setup.host)?;
        match redirect_rules(&setup, &address) {
            Some(rules) if which("nft").is_some() || !root_is_system(root) => {
                write(&root.join("etc/mondenkind/redirect.nft"), &rules, 0o644)?;
                write(
                    &root.join("etc/systemd/system/mondenkind-redirect.service"),
                    REDIRECT_UNIT,
                    0o644,
                )?;
                enable(root, "mondenkind-redirect.service")?;
                report.note(
                    Step::Redirect,
                    "ports 80 and 443 and the raw TCP range lead to ProxyBox",
                );
            }
            Some(_) => report.note(Step::Redirect, "skipped: no nft on this machine"),
            None => report.note(
                Step::Redirect,
                "skipped: ProxyBox has no transparent listeners",
            ),
        }
    }
    if wanted(Step::Relay) {
        write(
            &root.join("etc/systemd/system/mondenkind-relay.service"),
            &relay_unit(&api),
            0o644,
        )?;
        enable(root, "mondenkind-relay.service")?;
        report.note(Step::Relay, "mondenkind relay as a service");
    }
    if wanted(Step::Git) {
        match home_of(args.user.as_deref(), root)? {
            Some((user, home)) => {
                let entries = client.gitconfig().await?;
                let config_dir = home.join(".config");
                let had_config_dir = config_dir.exists();
                let path = config_dir.join("mondenkind").join("gitconfig");
                write(&path, &gitconfig(&entries), 0o644)?;
                let global = home.join(".gitconfig");
                include_gitconfig(&global, GITCONFIG_INCLUDE)?;
                chown_tree(&user, &global)?;
                chown_tree(&user, path.parent().unwrap_or(&path))?;
                if !had_config_dir {
                    chown_tree(&user, &config_dir)?;
                }
                report.note(Step::Git, format!("{} entries for {user}", entries.len()));
            }
            None => report.note(Step::Git, "skipped: no user to write for"),
        }
    }
    if wanted(Step::Skills) {
        match home_of(args.user.as_deref(), root)? {
            Some((user, home)) => {
                let targets = skill::targets_in_home(&[], &[], &home)?;
                let offered = client.skills().await?;
                let mut installed = Vec::new();
                for chosen in skill::choose(&offered, &[])? {
                    let mut files = Vec::new();
                    for file in &chosen.files {
                        files.push((file.clone(), client.skill_file(&chosen.name, file).await?));
                    }
                    for target in &targets {
                        installed.push(skill::write(target, &chosen.name, &files)?);
                    }
                }
                for target in &targets {
                    chown_tree(&user, target.parent().unwrap_or(target))?;
                }
                report.note(
                    Step::Skills,
                    format!("{} skill(s) for {user}", installed.len()),
                );
            }
            None => report.note(Step::Skills, "skipped: no user to install for"),
        }
    }
    if wanted(Step::Boot) {
        write(
            &root.join("etc/systemd/system/mondenkind-setup.service"),
            &boot_unit(&api, args),
            0o644,
        )?;
        enable_without_starting(root, "mondenkind-setup.service")?;
        report.note(Step::Boot, "mondenkind setup --refresh at every boot");
    }
    Ok(report)
}

/// Replaces the binary when ProxyBox's version differs from this one's.
async fn update_cli(
    client: &Client,
    setup: &api::Setup,
    root: &Path,
) -> Result<String, SetupError> {
    let path = root.join("usr/local/bin/mondenkind");
    if setup.version == env!("CARGO_PKG_VERSION") {
        return Ok(format!(
            "{} is ProxyBox's version",
            env!("CARGO_PKG_VERSION")
        ));
    }
    let arch = std::env::consts::ARCH;
    let bytes = client.cli_binary("linux", arch).await?;
    let fresh = path.with_extension("new");
    write_bytes(&fresh, &bytes, 0o755)?;
    std::fs::rename(&fresh, &path).map_err(|source| SetupError::Write {
        path: path.clone(),
        source,
    })?;
    Ok(format!(
        "{} replaced by ProxyBox's {}",
        env!("CARGO_PKG_VERSION"),
        setup.version
    ))
}

/// What every process needs: where ProxyBox is, the trust variables, and git kept from
/// prompting (it never has credentials to give; ProxyBox adds them).
pub fn environment_variables(
    api: &str,
    setup: &api::Setup,
    installed: Option<&ca::Installed>,
) -> Vec<(String, String)> {
    let mut variables = vec![(crate::endpoint::API_ENV.to_owned(), api.to_owned())];
    if let Some(installed) = installed {
        variables.extend(
            ca::variables(installed)
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value)),
        );
    }
    if let Some(port) = setup.forward_proxy_port {
        // Tools that speak to a proxy may; the redirects catch the rest.
        let proxy = format!("http://{}:{port}", setup.host);
        for name in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            variables.push((name.to_owned(), proxy.clone()));
        }
        let no_proxy = format!("{},localhost,127.0.0.1", setup.host);
        variables.push(("NO_PROXY".to_owned(), no_proxy.clone()));
        variables.push(("no_proxy".to_owned(), no_proxy));
    }
    variables.push(("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()));
    variables
}

/// Rewrites `/etc/environment`: lines for our names replaced, the rest kept.
fn write_environment(path: &Path, variables: &[(String, String)]) -> Result<(), SetupError> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let ours: std::collections::BTreeSet<&str> =
        variables.iter().map(|(name, _)| name.as_str()).collect();
    let mut lines: Vec<String> = existing
        .lines()
        .filter(|line| {
            let name = line.split('=').next().unwrap_or("").trim();
            !ours.contains(name)
        })
        .map(str::to_owned)
        .collect();
    for (name, value) in variables {
        lines.push(format!("{name}={value}"));
    }
    write(path, &format!("{}\n", lines.join("\n")), 0o644)
}

/// Where the user's git configuration from the sets goes, as `~/.gitconfig` includes it.
const GITCONFIG_INCLUDE: &str = "~/.config/mondenkind/gitconfig";

/// For login shells: what the permission sets declare, as ProxyBox says at that moment: the
/// variables, and the git configuration (replaced whole, only when it was fetched).
fn profile_script() -> String {
    "# mondenkind: what this environment's permission sets declare, fresh at each login.\n\
     if command -v mondenkind >/dev/null 2>&1; then\n  eval \"$(mondenkind env 2>/dev/null)\"\n  \
     if mkdir -p \"$HOME/.config/mondenkind\" 2>/dev/null \\\n     && mondenkind gitconfig > \"$HOME/.config/mondenkind/gitconfig.new\" 2>/dev/null; then\n    \
     mv \"$HOME/.config/mondenkind/gitconfig.new\" \"$HOME/.config/mondenkind/gitconfig\"\n  fi\nfi\n"
        .to_owned()
}

/// ProxyBox's address for the rules: `host` itself when it is one, else resolved, IPv4
/// first.
fn resolve(host: &str) -> Result<String, SetupError> {
    use std::net::ToSocketAddrs;

    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host.to_owned());
    }
    let addresses: Vec<std::net::SocketAddr> = (host, 0)
        .to_socket_addrs()
        .map_err(|error| SetupError::Command {
            command: format!("resolving {host}"),
            detail: error.to_string(),
        })?
        .collect();
    addresses
        .iter()
        .find(|a| a.is_ipv4())
        .or(addresses.first())
        .map(|address| address.ip().to_string())
        .ok_or_else(|| SetupError::Command {
            command: format!("resolving {host}"),
            detail: "no address".to_owned(),
        })
}

/// The nft rules leading the redirected ports to ProxyBox at `address`, or none when
/// ProxyBox has no transparent listeners.
pub fn redirect_rules(setup: &api::Setup, address: &str) -> Option<String> {
    let mut rules = Vec::new();
    if let Some(port) = setup.transparent_tls_port {
        rules.push(format!("tcp dport 443 dnat to {address}:{port}"));
    }
    if let Some(port) = setup.transparent_http_port {
        rules.push(format!("tcp dport 80 dnat to {address}:{port}"));
    }
    // Raw TCP: to ProxyBox's own listener where it is the gateway, else to the relay here.
    match setup.tcp_transparent_port {
        Some(port) => rules.push(format!(
            "ip daddr {} meta l4proto tcp dnat to {address}:{port}",
            setup.tcp_addresses
        )),
        None => rules.push(format!(
            "ip daddr {} meta l4proto tcp redirect to :{}",
            setup.tcp_addresses,
            crate::relay::DEFAULT_LISTEN
                .rsplit(':')
                .next()
                .unwrap_or("3940")
        )),
    }
    if rules.is_empty() {
        return None;
    }
    let chain = |hook: &str| {
        format!(
            "  chain {hook} {{\n    type nat hook {hook} priority dstnat; policy accept;\n    fib daddr type local return\n{}\n  }}\n",
            rules
                .iter()
                .map(|r| format!("    {r}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    Some(format!(
        "# Written by `mondenkind setup`: ports 80 and 443, and raw TCP to granted hosts, lead to\n# ProxyBox, from this machine and from containers in it. Local destinations are left alone.\ntable ip mondenkind {{\n{}{}}}\n",
        chain("output"),
        chain("prerouting")
    ))
}

const REDIRECT_UNIT: &str = "[Unit]\n\
Description=Lead ports 80 and 443, and raw TCP to granted hosts, to mondenkind ProxyBox\n\
Before=network-online.target\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart=/usr/sbin/nft -f /etc/mondenkind/redirect.nft\n\
ExecStop=/usr/sbin/nft delete table ip mondenkind\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n";

fn relay_unit(api: &str) -> String {
    format!(
        "[Unit]\n\
Description=Relay raw TCP to granted hosts through mondenkind ProxyBox\n\
After=network-online.target\n\
Wants=network-online.target\n\
StartLimitIntervalSec=0\n\
\n\
[Service]\n\
Environment={api_env}={api}\n\
ExecStart=/usr/local/bin/mondenkind relay\n\
DynamicUser=yes\n\
Restart=always\n\
RestartSec=2\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        api_env = crate::endpoint::API_ENV
    )
}

fn boot_unit(api: &str, args: &SetupArgs) -> String {
    let mut command = String::from("/usr/local/bin/mondenkind setup --refresh");
    if let Some(user) = &args.user {
        command.push_str(&format!(" --user {user}"));
    }
    for step in &args.skip {
        command.push_str(&format!(" --skip {}", step.name()));
    }
    format!(
        "[Unit]\n\
Description=Keep this machine set up for mondenkind ProxyBox (CLI, CA, skills)\n\
After=network-online.target\n\
Wants=network-online.target\n\
StartLimitIntervalSec=0\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
Restart=on-failure\n\
RestartSec=5\n\
Environment={api_env}={api}\n\
ExecStart={command}\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n",
        api_env = crate::endpoint::API_ENV
    )
}

/// A section and its subsection, as a git configuration file heads them.
type Heading = (String, Option<String>);

/// The entries the sets declare, as a git configuration file: `section.key` and
/// `section.subsection.key` keys grouped under their sections, in the order given.
pub fn gitconfig(entries: &[api::GitConfigEntry]) -> String {
    let mut sections: Vec<(Heading, Vec<(String, String)>)> = Vec::new();
    for entry in entries {
        let first = entry.key.find('.').unwrap_or(0);
        let last = entry.key.rfind('.').unwrap_or(first);
        let section = entry.key[..first].to_owned();
        let subsection = (first != last).then(|| entry.key[first + 1..last].to_owned());
        let name = entry.key[last + 1..].to_owned();
        let heading = (section, subsection);
        match sections.iter_mut().find(|(h, _)| *h == heading) {
            Some((_, keys)) => keys.push((name, entry.value.clone())),
            None => sections.push((heading, vec![(name, entry.value.clone())])),
        }
    }
    let mut text = String::from(
        "# What this environment's permission sets declare; written by `mondenkind gitconfig`.\n",
    );
    for ((section, subsection), keys) in sections {
        match subsection {
            Some(subsection) => text.push_str(&format!(
                "[{section} \"{}\"]\n",
                subsection.replace('\\', "\\\\").replace('"', "\\\"")
            )),
            None => text.push_str(&format!("[{section}]\n")),
        }
        for (name, value) in keys {
            let value = if value.is_empty()
                || value.starts_with(' ')
                || value.ends_with(' ')
                || value.contains([';', '#'])
            {
                format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
            } else {
                value
            };
            text.push_str(&format!("\t{name} = {value}\n"));
        }
    }
    text
}

/// Has the git configuration at `path` include `include`, once.
fn include_gitconfig(path: &Path, include: &str) -> Result<(), SetupError> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    if existing.contains(include) {
        return Ok(());
    }
    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&format!("[include]\n\tpath = {include}\n"));
    write(path, &text, 0o644)
}

/// The user to install the skills for, and their home: `--user`, else uid 1000.
fn home_of(user: Option<&str>, root: &Path) -> Result<Option<(String, PathBuf)>, SetupError> {
    let passwd = std::fs::read_to_string(root.join("etc/passwd")).unwrap_or_default();
    for line in passwd.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 7 {
            continue;
        }
        let matches = match user {
            Some(name) => fields[0] == name,
            None => fields[2] == "1000",
        };
        if matches {
            return Ok(Some((
                fields[0].to_owned(),
                root.join(fields[5].trim_start_matches('/')),
            )));
        }
    }
    match user {
        Some(name) => Err(SetupError::NoUser(name.to_owned())),
        None => Ok(None),
    }
}

fn chown_tree(user: &str, path: &Path) -> Result<(), SetupError> {
    if !path.exists() {
        return Ok(());
    }
    run_command(
        "chown",
        &["-R", &format!("{user}:"), &path.display().to_string()],
    )
}

fn enable(root: &Path, unit: &str) -> Result<(), SetupError> {
    if !root_is_system(root) {
        return Ok(());
    }
    run_command("systemctl", &["daemon-reload"])?;
    run_command("systemctl", &["enable", "--now", unit])
}

fn enable_without_starting(root: &Path, unit: &str) -> Result<(), SetupError> {
    if !root_is_system(root) {
        return Ok(());
    }
    run_command("systemctl", &["daemon-reload"])?;
    run_command("systemctl", &["enable", unit])
}

fn root_is_system(root: &Path) -> bool {
    root == Path::new("/")
}

fn which(binary: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .chain([PathBuf::from("/usr/sbin"), PathBuf::from("/sbin")])
            .map(|dir| dir.join(binary))
            .find(|path| path.is_file())
    })
}

fn run_command(command: &str, args: &[&str]) -> Result<(), SetupError> {
    let output =
        Command::new(command)
            .args(args)
            .output()
            .map_err(|error| SetupError::Command {
                command: format!("{command} {}", args.join(" ")),
                detail: error.to_string(),
            })?;
    if output.status.success() {
        return Ok(());
    }
    Err(SetupError::Command {
        command: format!("{command} {}", args.join(" ")),
        detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
    })
}

fn write(path: &Path, text: &str, mode: u32) -> Result<(), SetupError> {
    write_bytes(path, text.as_bytes(), mode)
}

fn write_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<(), SetupError> {
    use std::os::unix::fs::PermissionsExt;

    let failed = |source| SetupError::Write {
        path: path.to_path_buf(),
        source,
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(failed)?;
    }
    std::fs::write(path, bytes).map_err(failed)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> api::Setup {
        api::Setup {
            version: "0.1.0".into(),
            host: "10.43.0.53".into(),
            api_port: 8080,
            forward_proxy_port: Some(3128),
            transparent_tls_port: Some(3443),
            transparent_http_port: Some(3080),
            tcp_addresses: "198.18.0.0/16".into(),
            tcp_transparent_port: None,
        }
    }

    #[test]
    fn the_redirect_rules_lead_to_proxybox_and_the_relay() {
        let rules = redirect_rules(&setup(), "10.43.0.53").unwrap();
        assert!(
            rules.contains("tcp dport 443 dnat to 10.43.0.53:3443"),
            "{rules}"
        );
        assert!(
            rules.contains("tcp dport 80 dnat to 10.43.0.53:3080"),
            "{rules}"
        );
        assert!(
            rules.contains("ip daddr 198.18.0.0/16 meta l4proto tcp redirect to :3940"),
            "{rules}"
        );
        assert_eq!(rules.matches("fib daddr type local return").count(), 2);
        // Where ProxyBox is the gateway, the range goes to its own listener.
        let mut gateway = setup();
        gateway.tcp_transparent_port = Some(3940);
        assert!(
            redirect_rules(&gateway, "10.43.0.53")
                .unwrap()
                .contains("dnat to 10.43.0.53:3940")
        );
        // No transparent listeners: nothing to redirect.
        let mut none = setup();
        none.transparent_tls_port = None;
        none.transparent_http_port = None;
        assert!(
            redirect_rules(&none, "10.43.0.53").is_some(),
            "the raw TCP range is always redirected"
        );
        assert_eq!(resolve("10.43.0.53").unwrap(), "10.43.0.53");
        assert_eq!(resolve("localhost").unwrap(), "127.0.0.1");
    }

    #[test]
    fn gitconfig_entries_are_grouped_by_section() {
        let entry = |key: &str, value: &str| api::GitConfigEntry {
            key: key.into(),
            value: value.into(),
            from: "set:github".into(),
        };
        let config = gitconfig(&[
            entry("url.https://github.com/.insteadOf", "git@github.com:"),
            entry("core.autocrlf", "input"),
            entry("url.https://github.com/.insteadOf", "ssh://git@github.com/"),
            entry("credential.helper", "store --file ~/.x"),
        ]);
        assert!(
            config.contains(
                "[url \"https://github.com/\"]\n\tinsteadOf = git@github.com:\n\tinsteadOf = ssh://git@github.com/\n"
            ),
            "{config}"
        );
        assert!(config.contains("[core]\n\tautocrlf = input\n"), "{config}");
        assert!(
            config.contains("[credential]\n\thelper = store --file ~/.x\n"),
            "{config}"
        );
    }

    #[test]
    fn the_environment_file_keeps_other_lines_and_replaces_ours() {
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let path = dir.join("environment");
        write(&path, "PATH=/usr/bin\nMONDENKIND_API=http://old:1\n", 0o644).unwrap();
        let variables = environment_variables("http://10.43.0.53:8080", &setup(), None);
        write_environment(&path, &variables).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("PATH=/usr/bin\n"), "{text}");
        assert_eq!(text.matches("MONDENKIND_API=").count(), 1, "{text}");
        assert!(
            text.contains("MONDENKIND_API=http://10.43.0.53:8080\n"),
            "{text}"
        );
        assert!(
            text.contains("HTTPS_PROXY=http://10.43.0.53:3128\n"),
            "{text}"
        );
        assert!(text.contains("GIT_TERMINAL_PROMPT=0\n"), "{text}");
        // Twice is the same.
        write_environment(&path, &variables).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        let git = dir.join("gitconfig");
        write(&git, "[user]\n  name = alice", 0o644).unwrap();
        include_gitconfig(&git, GITCONFIG_INCLUDE).unwrap();
        include_gitconfig(&git, GITCONFIG_INCLUDE).unwrap();
        let text = std::fs::read_to_string(&git).unwrap();
        assert_eq!(text.matches(GITCONFIG_INCLUDE).count(), 1, "{text}");
        assert!(
            text.starts_with("[user]\n  name = alice\n[include]"),
            "{text}"
        );
    }

    #[test]
    fn the_user_comes_from_passwd_by_name_or_uid_1000() {
        let root = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        write(
            &root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\nsvc:x:999:999::/var/lib/svc:/usr/sbin/nologin\n",
            0o644,
        )
        .unwrap();
        let (user, home) = home_of(None, &root).unwrap().unwrap();
        assert_eq!(user, "ubuntu");
        assert_eq!(home, root.join("home/ubuntu"));
        let (user, _) = home_of(Some("svc"), &root).unwrap().unwrap();
        assert_eq!(user, "svc");
        assert!(matches!(
            home_of(Some("nobody"), &root),
            Err(SetupError::NoUser(_))
        ));
    }
}
