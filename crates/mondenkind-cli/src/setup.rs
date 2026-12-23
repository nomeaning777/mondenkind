//! `mondenkind setup`: makes this machine an environment of ProxyBox's, from what ProxyBox
//! says about itself (`GET /v1/setup`). Idempotent, meant for root, and for running again at
//! every boot (`--refresh`), so that the CLI, the CA and the skills follow ProxyBox.
//!
//! The steps, each one skippable:
//! - `cli`: the binary at `/usr/local/bin/mondenkind` is the build ProxyBox hands out,
//!   compared by SHA-256 (the version stays the same across builds); when it was replaced,
//!   setup starts again with the new binary, so that the other steps are the new build's.
//! - `ca`: ProxyBox's CA into `/etc/mondenkind` and the system store, the same as Java's
//!   trust store (`/etc/mondenkind/java-cacerts`), and Bazel pointed at it in
//!   `/etc/bazel.bazelrc`, which every user's Bazel reads.
//! - `env`: `/etc/environment` for every process (where ProxyBox is, the trust variables,
//!   `GIT_TERMINAL_PROMPT=0`; the proxy variables only where ports 80 and 443 are not
//!   redirected), and the shells' hook, `/etc/mondenkind/shell.sh`: bash (login shells
//!   through `/etc/profile.d`, the others through `/etc/bash.bashrc`) and zsh (`zshrc`) load
//!   the variables `mondenkind watch` keeps when a shell starts and at each prompt when they
//!   changed, without asking ProxyBox. A login shell asks it, as `mondenkind env`, only where
//!   nothing keeps them.
//! - `redirect`: nft rules leading ports 80 and 443, and raw TCP, to ProxyBox, as a
//!   systemd unit; skipped where there is no `nft`.
//! - `relay`: `mondenkind relay` as a systemd unit, for raw TCP; before the rules that lead
//!   to it.
//! - `time`: systemd-timesyncd asks ProxyBox for the time, where ProxyBox serves NTP on port
//!   123 (`[ntp]`); the Internet's servers are out of reach, and the attempts were noise.
//! - `git`: the git configuration the permission sets declare, into
//!   `~/.config/mondenkind/gitconfig` of `--user`, included from their `~/.gitconfig`.
//! - `ssh`: `~/.ssh/config` of `--user` includes `~/.config/mondenkind/ssh_config`, where
//!   `mondenkind watch` says which servers an SSH key ProxyBox holds logs in to.
//! - `watch`: `mondenkind watch` as a systemd unit running as `--user`, keeping the sets'
//!   variables in `/run/mondenkind/<uid>`, the git and SSH configuration current, and
//!   answering SSH clients as their agent. The user's own systemd starts after its first
//!   write, so that their services find the variables at boot, where the installed binary is
//!   the build running setup (another one may not say when it wrote).
//! - `user-services`: every service of `--user`'s own systemd reads those variables when it
//!   starts, through a drop-in for all of them (`~/.config/systemd/user/service.d`).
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
    Time,
    Git,
    Ssh,
    Watch,
    UserServices,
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
            Step::Time => "time",
            Step::Git => "git",
            Step::Ssh => "ssh",
            Step::Watch => "watch",
            Step::UserServices => "user-services",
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
    /// This machine's network already leads ports 80 and 443 and the raw TCP range to
    /// ProxyBox, its default gateway (a container of `mondenkind local`'s, say): no proxy
    /// variables, and the steps redirect and relay are left out.
    #[arg(long)]
    pub gateway: bool,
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
    let led = |step: Step| args.gateway && matches!(step, Step::Redirect | Step::Relay);
    let wanted = |step: Step| !args.skip.contains(&step) && !led(step);

    if wanted(Step::Cli) {
        match std::env::var(REPLACED) {
            // Started again by the run that replaced the binary: say what that run did.
            Ok(note) => report.note(Step::Cli, note),
            Err(_) => {
                let (note, replaced) = update_cli(client, &setup, root).await?;
                if replaced && root_is_system(root) {
                    return Err(start_again(&root.join("usr/local/bin/mondenkind"), &note));
                }
                report.note(Step::Cli, note);
            }
        }
    }
    let installed = if wanted(Step::Ca) {
        let pem = client.ca().await?;
        let installed = ca::install(&pem, &root.join("etc/mondenkind"), true)?;
        // The rc names the path as the machine sees it, not as written under `root`.
        let java =
            Path::new("/").join(installed.java.strip_prefix(root).unwrap_or(&installed.java));
        managed_block(&root.join("etc/bazel.bazelrc"), &ca::bazelrc(&java))?;
        report.note(
            Step::Ca,
            format!(
                "{}{}, Java's trust store, /etc/bazel.bazelrc",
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
    // Before the redirect, whose rules count on the relay to mark its own connections; one
    // that an earlier version started does not.
    if wanted(Step::Relay) {
        let changed = replace_or_remove(
            &root.join("etc/systemd/system/mondenkind-relay.service"),
            Some(relay_unit(&api)),
        )?;
        enable(root, "mondenkind-relay.service")?;
        if changed && root_is_system(root) {
            // Running already, it would keep the binary and the unit it started with. Only
            // then: the connections it carries end with it.
            run_command("systemctl", &["restart", "mondenkind-relay.service"])?;
        }
        report.note(Step::Relay, "mondenkind relay as a service");
    }
    // The redirect before the environment file: whether ports 80 and 443 lead to ProxyBox
    // decides whether it needs the proxy variables, and only a redirect seen in place counts.
    // A failure here still lets the file get them before setup reports it.
    let mut redirect_failure = None;
    let mut redirected = args.gateway && web_is_redirected(&setup);
    if wanted(Step::Redirect) {
        match redirect(&setup, root) {
            Ok((done, web)) => {
                redirected = web;
                report.note(Step::Redirect, done);
            }
            Err(error) => redirect_failure = Some(error),
        }
    }
    if wanted(Step::Env) {
        let variables = environment_variables(&api, &setup, installed.as_ref(), !redirected);
        write_environment(&root.join("etc/environment"), &variables)?;
        write(
            &root.join(SHELL_HOOK.trim_start_matches('/')),
            SHELL_SCRIPT,
            0o644,
        )?;
        write(
            &root.join("etc/profile.d/mondenkind.sh"),
            &profile_script(),
            0o644,
        )?;
        let mut written = vec!["/etc/environment".to_owned(), SHELL_HOOK.to_owned()];
        written.push("/etc/profile.d/mondenkind.sh".to_owned());
        for (rc, block) in [(bash_rc(root), BASH_BLOCK), (zsh_rc(root), ZSH_BLOCK)] {
            if let Some(rc) = rc {
                managed_block(&rc, block)?;
                written.push(format!(
                    "/{}",
                    rc.strip_prefix(root).unwrap_or(&rc).display()
                ));
            }
        }
        let proxy = variables.iter().any(|(name, _)| name == "HTTPS_PROXY");
        report.note(
            Step::Env,
            format!(
                "{}{}",
                written.join(", "),
                if proxy {
                    " (with the proxy variables: ports 80 and 443 are not redirected)"
                } else {
                    ""
                }
            ),
        );
    }
    if let Some(error) = redirect_failure {
        return Err(error);
    }
    if wanted(Step::Watch) {
        match account_of(args.user.as_deref(), root)? {
            Some((user, uid)) => {
                // The unit runs the installed binary: only this build is known to say when it
                // is ready. Another one (`--skip cli`, a build run from elsewhere) is started
                // without being waited for, rather than timed out again and again.
                let notify = is_this_build(&root.join("usr/local/bin/mondenkind"));
                write(
                    &root.join("etc/systemd/system/mondenkind-watch.service"),
                    &watch_unit(&api, &user, uid, notify),
                    0o644,
                )?;
                enable(root, "mondenkind-watch.service")?;
                if root_is_system(root) {
                    // Running already, it would keep the binary and the unit it started with.
                    run_command("systemctl", &["restart", "mondenkind-watch.service"])?;
                }
                report.note(
                    Step::Watch,
                    format!(
                        "mondenkind watch as a service, for {user}{}",
                        if notify {
                            ""
                        } else {
                            " (not waited for at boot: /usr/local/bin/mondenkind is another build than this one)"
                        }
                    ),
                );
            }
            None => report.note(Step::Watch, "skipped: no user to keep the variables for"),
        }
    }
    if wanted(Step::UserServices) {
        report.note(
            Step::UserServices,
            user_services(args.user.as_deref(), root)?,
        );
    }
    if wanted(Step::Time) {
        report.note(Step::Time, time(&setup, root)?);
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
    if wanted(Step::Ssh) {
        match home_of(args.user.as_deref(), root)? {
            Some((user, home)) => {
                let dir = home.join(".ssh");
                let had_dir = dir.exists();
                let path = dir.join("config");
                include_ssh_config(&path)?;
                chown_tree(&user, if had_dir { &path } else { &dir })?;
                report.note(
                    Step::Ssh,
                    format!("~/.ssh/config of {user} includes {SSH_CONFIG_INCLUDE}"),
                );
            }
            None => report.note(Step::Ssh, "skipped: no user to write for"),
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
/// Set for the run that replaced the binary starts again, to what it did.
const REPLACED: &str = "MONDENKIND_SETUP_REPLACED";

/// Puts ProxyBox's build at `/usr/local/bin/mondenkind` unless it is there already: what
/// was done, and whether the binary was replaced. A ProxyBox that says no digests is
/// compared by version, as before.
async fn update_cli(
    client: &Client,
    setup: &api::Setup,
    root: &Path,
) -> Result<(String, bool), SetupError> {
    let path = root.join("usr/local/bin/mondenkind");
    let arch = std::env::consts::ARCH;
    let wanted = setup.cli_sha256.get(&format!("linux/{arch}"));
    match wanted {
        Some(wanted) if sha256_of_file(&path).as_ref() == Some(wanted) => {
            return Ok((
                format!("ProxyBox's build ({}) is installed", short(wanted)),
                false,
            ));
        }
        None if setup.version == env!("CARGO_PKG_VERSION") => {
            return Ok((
                format!("{} is ProxyBox's version", env!("CARGO_PKG_VERSION")),
                false,
            ));
        }
        _ => {}
    }
    let bytes = client.cli_binary("linux", arch).await?;
    if let Some(wanted) = wanted {
        let got = sha256_hex(&bytes);
        if &got != wanted {
            return Err(SetupError::Command {
                command: format!("GET /v1/cli/linux/{arch}"),
                detail: format!(
                    "the binary's SHA-256 is {}, not the {} ProxyBox says; nothing replaced",
                    short(&got),
                    short(wanted)
                ),
            });
        }
    }
    let fresh = path.with_extension("new");
    write_bytes(&fresh, &bytes, 0o755)?;
    std::fs::rename(&fresh, &path).map_err(|source| SetupError::Write {
        path: path.clone(),
        source,
    })?;
    let what = match wanted {
        Some(wanted) => format!("replaced by ProxyBox's build ({})", short(wanted)),
        None => format!(
            "{} replaced by ProxyBox's {}",
            env!("CARGO_PKG_VERSION"),
            setup.version
        ),
    };
    Ok((what, true))
}

/// Runs setup again, with the same arguments, as the binary at `path`; returns only when that
/// cannot be done.
fn start_again(path: &Path, note: &str) -> SetupError {
    use std::os::unix::process::CommandExt;

    let error = Command::new(path)
        .args(std::env::args_os().skip(1))
        .env(REPLACED, note)
        .exec();
    SetupError::Command {
        command: format!("{} setup", path.display()),
        detail: format!("the new binary could not be started: {error}"),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sha256_of_file(path: &Path) -> Option<String> {
    std::fs::read(path).ok().map(|bytes| sha256_hex(&bytes))
}

/// Whether the binary at `path` is the one running, by SHA-256.
fn is_this_build(path: &Path) -> bool {
    std::env::current_exe().is_ok_and(|running| same_build(&running, path))
}

/// Whether the binaries at `a` and `b` are there and the same, by SHA-256.
fn same_build(a: &Path, b: &Path) -> bool {
    let digest = sha256_of_file(a);
    digest.is_some() && digest == sha256_of_file(b)
}

/// The first twelve hex digits, for people.
fn short(digest: &str) -> &str {
    &digest[..digest.len().min(12)]
}

/// Where systemd-timesyncd's configuration from setup goes.
const TIMESYNCD_DROP_IN: &str = "etc/systemd/timesyncd.conf.d/mondenkind.conf";
/// chrony's sources (Ubuntu from 25.10 on, Debian, Fedora): ProxyBox's, and the
/// distribution's, which setup empties while ProxyBox keeps the time and keeps aside.
const CHRONY_SOURCES: &str = "etc/chrony/sources.d";
const CHRONY_OURS: &str = "mondenkind.sources";
const CHRONY_UBUNTU: &str = "ubuntu-ntp-pools.sources";
const SAVED_SUFFIX: &str = ".mondenkind-saved";
/// What the distribution's sources file holds while ProxyBox keeps the time.
const CHRONY_EMPTIED: &str = "# Emptied by `mondenkind setup` while ProxyBox keeps the time; what it held is beside it, as .mondenkind-saved.\n";
/// What the clock's keepers last took, once they took it.
const TIME_APPLIED: &str = "var/lib/mondenkind/time-applied";

/// The `time` step: the clock's keeper asks ProxyBox, and nothing else, when ProxyBox serves
/// NTP: chrony at any port, timesyncd at 123 only (it takes no other). Without NTP, what an
/// earlier run wrote goes and the distribution's servers come back.
fn time(setup: &api::Setup, root: &Path) -> Result<String, SetupError> {
    let mut done = Vec::new();
    let timesyncd = setup.ntp_port == Some(123);
    let drop_in = root.join(TIMESYNCD_DROP_IN);
    let drop_in_text = timesyncd.then(|| {
        // `NTP=` alone empties the list other files built, so that ProxyBox is all.
        format!(
            "# Written by `mondenkind setup`: the time from ProxyBox, which keeps it from the host.\n[Time]\nNTP=\nNTP={}\nFallbackNTP=\n",
            setup.host
        )
    });
    let sources = root.join(CHRONY_SOURCES);
    let chrony = sources.is_dir();
    let ours_text = setup.ntp_port.map(|port| {
        format!(
            "# Written by `mondenkind setup`: the time from ProxyBox, which keeps it from the host.\nserver {} port {port} iburst prefer\n",
            setup.host
        )
    });
    // What was last applied is kept, and kept only once applying it worked. Files about to
    // change (rewritten by the distribution, say) undo that record before they are written,
    // so that they are applied too, and a failure anywhere, the undoing included, leaves the
    // next run to apply them.
    let applied = root.join(TIME_APPLIED);
    let about_to_change = would_replace(&drop_in, drop_in_text.as_deref())
        || (chrony
            && (would_replace(&sources.join(CHRONY_OURS), ours_text.as_deref())
                || would_set_aside(&sources.join(CHRONY_UBUNTU), setup.ntp_port.is_some())));
    if about_to_change && applied.exists() {
        std::fs::remove_file(&applied).map_err(|source| SetupError::Write {
            path: applied.clone(),
            source,
        })?;
    }
    replace_or_remove(&drop_in, drop_in_text)?;
    if timesyncd {
        done.push(format!("systemd-timesyncd asks ProxyBox ({})", setup.host));
    }
    if chrony {
        replace_or_remove(&sources.join(CHRONY_OURS), ours_text)?;
        set_aside(&sources.join(CHRONY_UBUNTU), setup.ntp_port.is_some())?;
        if setup.ntp_port.is_some() {
            done.push(format!("chrony asks ProxyBox ({})", setup.host));
        }
    }
    // The running keepers take the files as they now are, unless they did already. A keeper
    // not running reads the files when it starts.
    let wanted = format!("ntp={:?} host={}\n", setup.ntp_port, setup.host);
    if std::fs::read_to_string(&applied).ok().as_deref() != Some(wanted.as_str()) {
        if root_is_system(root) {
            if is_active("systemd-timesyncd") {
                run_command("systemctl", &["restart", "systemd-timesyncd.service"])?;
            }
            if sources.is_dir() && (is_active("chrony") || is_active("chronyd")) {
                run_command("chronyc", &["reload", "sources"])?;
            }
        }
        write(&applied, &wanted, 0o644)?;
    }
    Ok(match (done.is_empty(), setup.ntp_port) {
        (false, _) => done.join("; "),
        (true, Some(port)) => {
            format!("skipped: ProxyBox serves NTP on port {port}, and timesyncd asks on 123 only")
        }
        (true, None) => "skipped: ProxyBox serves no NTP".to_owned(),
    })
}

/// Whether the systemd unit `name` is running here.
fn is_active(name: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", &format!("{name}.service")])
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether [`replace_or_remove`] would change `path`.
fn would_replace(path: &Path, text: Option<&str>) -> bool {
    match text {
        Some(text) => std::fs::read_to_string(path).ok().as_deref() != Some(text),
        None => path.exists(),
    }
}

/// Whether [`set_aside`] would change `path`.
fn would_set_aside(path: &Path, aside: bool) -> bool {
    if aside {
        std::fs::read_to_string(path).is_ok_and(|current| current != CHRONY_EMPTIED)
    } else {
        saved_beside(path).exists()
    }
}

/// Where [`set_aside`] keeps what `path` held.
fn saved_beside(path: &Path) -> PathBuf {
    path.with_file_name(format!(
        "{}{SAVED_SUFFIX}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sources")
    ))
}

/// Writes `text` to `path`, or removes `path` for none; whether anything changed.
fn replace_or_remove(path: &Path, text: Option<String>) -> Result<bool, SetupError> {
    match text {
        Some(text) => {
            if std::fs::read_to_string(path).is_ok_and(|current| current == text) {
                return Ok(false);
            }
            write(path, &text, 0o644)?;
            Ok(true)
        }
        None if path.exists() => {
            std::fs::remove_file(path).map_err(|source| SetupError::Write {
                path: path.to_owned(),
                source,
            })?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// While `aside`, `path` holds no sources and what it held is kept beside it (`.mondenkind-
/// saved`); otherwise it is put back. The distribution's servers are out of reach, and asking
/// them would only fill the environment's log; their file is the distribution's to keep.
fn set_aside(path: &Path, aside: bool) -> Result<bool, SetupError> {
    let saved = saved_beside(path);
    let failed = |path: &Path| {
        let path = path.to_owned();
        move |source| SetupError::Write { path, source }
    };
    if aside {
        let current = std::fs::read_to_string(path).ok();
        if current.as_deref() == Some(CHRONY_EMPTIED) {
            return Ok(false);
        }
        if let Some(current) = current {
            // What the distribution wrote last is what comes back.
            write(&saved, &current, 0o644)?;
            write(path, CHRONY_EMPTIED, 0o644)?;
            return Ok(true);
        }
        return Ok(false);
    }
    if saved.exists() {
        std::fs::rename(&saved, path).map_err(failed(path))?;
        return Ok(true);
    }
    Ok(false)
}

/// The proxy variables. `setup` writes them only where ports 80 and 443 are not redirected,
/// and removes them otherwise.
pub const PROXY_VARIABLES: [&str; 6] = [
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// The redirect step: what it did, and whether ports 80 and 443 now lead to ProxyBox, which
/// counts only once the rules are seen loaded.
fn redirect(setup: &api::Setup, root: &Path) -> Result<(String, bool), SetupError> {
    // nft takes addresses, not names; ProxyBox's name is resolved once, here.
    let address = resolve(&setup.host)?;
    let system = root_is_system(root);
    match redirect_rules(setup, &address) {
        Some(rules) if which("nft").is_some() || !system => {
            write(&root.join("etc/mondenkind/redirect.nft"), &rules, 0o644)?;
            write(
                &root.join("etc/systemd/system/mondenkind-redirect.service"),
                REDIRECT_UNIT,
                0o644,
            )?;
            enable(root, "mondenkind-redirect.service")?;
            let web = web_is_redirected(setup);
            if system {
                // A unit that was already active is not run again by `enable --now`, and
                // its table may be an earlier one: load these rules, then look at them.
                run_command("systemctl", &["restart", "mondenkind-redirect.service"])?;
                let loaded = run_output("nft", &["list", "table", "ip", "mondenkind"])?;
                if web && !leads_web(&loaded, setup, &address) {
                    return Err(SetupError::Command {
                        command: "nft list table ip mondenkind".to_owned(),
                        detail: format!(
                            "the loaded rules do not lead ports 80 and 443 to {address}"
                        ),
                    });
                }
            }
            Ok((
                if web {
                    "ports 80 and 443 and raw TCP lead to ProxyBox"
                } else {
                    "raw TCP leads to ProxyBox; ports 80 and 443 do not (no transparent listeners)"
                }
                .to_owned(),
                web,
            ))
        }
        Some(_) => Ok(("skipped: no nft on this machine".to_owned(), false)),
        None => Ok((
            "skipped: ProxyBox has no transparent listeners".to_owned(),
            false,
        )),
    }
}

/// Whether the rules nft lists lead ports 80 and 443 to ProxyBox's transparent listeners at
/// `address`.
fn leads_web(loaded: &str, setup: &api::Setup, address: &str) -> bool {
    let leads = |port: u16, to: Option<u16>| {
        to.is_some_and(|to| {
            let target = format!("{address}:{to}");
            loaded.lines().any(|line| {
                line.contains(&format!("dport {port} "))
                    && line.contains("dnat")
                    && line.split_whitespace().any(|word| word == target)
            })
        })
    };
    leads(443, setup.transparent_tls_port) && leads(80, setup.transparent_http_port)
}

/// The proxy variables pointing at the forward proxy on `host`, which they leave ProxyBox
/// itself out of.
pub fn proxy_variables(host: &str, port: u16) -> Vec<(&'static str, String)> {
    let proxy = format!("http://{host}:{port}");
    let no_proxy = format!("{host},localhost,127.0.0.1");
    PROXY_VARIABLES
        .into_iter()
        .map(|name| {
            let value = if name.eq_ignore_ascii_case("no_proxy") {
                no_proxy.clone()
            } else {
                proxy.clone()
            };
            (name, value)
        })
        .collect()
}

/// Whether ProxyBox takes ports 80 and 443 redirected to it, so that the redirect step can
/// lead both there.
pub fn web_is_redirected(setup: &api::Setup) -> bool {
    setup.transparent_tls_port.is_some() && setup.transparent_http_port.is_some()
}

/// What every process needs: where ProxyBox is, the trust variables, git kept from
/// prompting (it never has credentials to give; ProxyBox adds them), and, with `proxy`, the
/// proxy variables.
pub fn environment_variables(
    api: &str,
    setup: &api::Setup,
    installed: Option<&ca::Installed>,
    proxy: bool,
) -> Vec<(String, String)> {
    let mut variables = vec![(crate::endpoint::API_ENV.to_owned(), api.to_owned())];
    if let Some(installed) = installed {
        variables.extend(
            ca::variables(installed)
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value)),
        );
    }
    if let Some(port) = setup.forward_proxy_port.filter(|_| proxy) {
        // Without the redirects, the forward proxy is the only way out for HTTP(S).
        variables.extend(
            proxy_variables(&setup.host, port)
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value)),
        );
    }
    variables.push(("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()));
    variables
}

/// Rewrites `/etc/environment`: lines for our names replaced, the rest kept.
fn write_environment(path: &Path, variables: &[(String, String)]) -> Result<(), SetupError> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    // The proxy variables are ours whether written this time or not: an earlier run may have
    // written them, before the redirects were there.
    let ours: std::collections::BTreeSet<&str> = variables
        .iter()
        .map(|(name, _)| name.as_str())
        .chain(PROXY_VARIABLES)
        .collect();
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

/// Where the shells' hook is.
const SHELL_HOOK: &str = "/etc/mondenkind/shell.sh";

/// The shells' hook, for bash and sh, and for zsh in sh emulation: loads `env.sh` when
/// `generation` differs from what this shell last loaded, first unsetting the variables the
/// version loaded before had. It records the generation `env.sh` itself carries, not the one
/// `generation` said: a write interrupted between the two files then means loading again at
/// the next prompt, never keeping variables the files no longer say. Reads two small files and starts no process (bash and zsh know
/// `UID`), so it may run at every prompt. The marks are exported: a shell started from one
/// that loaded the variables has them, and loads only what changed since.
const SHELL_SCRIPT: &str = r#"# Written by `mondenkind setup`: loads the variables this environment's permission sets
# declare, as `mondenkind watch` keeps them, when they changed since this shell last did.
__mondenkind_load() {
  __mondenkind_dir="/run/mondenkind/${UID:-$(id -u)}"
  # The agent `mondenkind watch` serves, for SSH clients that read only this; an agent
  # the shell has already (a forwarded one, say) stays.
  [ -n "${SSH_AUTH_SOCK-}" ] || [ ! -S "$__mondenkind_dir/ssh-agent.sock" ] \
    || export SSH_AUTH_SOCK="$__mondenkind_dir/ssh-agent.sock"
  __mondenkind_generation=
  { read -r __mondenkind_generation < "$__mondenkind_dir/generation"; } 2>/dev/null || return 0
  [ "$__mondenkind_generation" = "${__mondenkind_loaded-}" ] && return 0
  for __mondenkind_name in ${__mondenkind_names-}; do
    unset "$__mondenkind_name"
  done
  __mondenkind_written=
  if . "$__mondenkind_dir/env.sh"; then
    __mondenkind_loaded=$__mondenkind_written
    export __mondenkind_loaded __mondenkind_names
  fi
  return 0
}
__mondenkind_load
"#;

/// Appended to bash's file for interactive shells: the hook, and again at every prompt.
const BASH_BLOCK: &str = r#"[ -r /etc/mondenkind/shell.sh ] && . /etc/mondenkind/shell.sh && case ";${PROMPT_COMMAND-};" in
  *";__mondenkind_load;"*) ;;
  *) PROMPT_COMMAND="__mondenkind_load${PROMPT_COMMAND:+;$PROMPT_COMMAND}" ;;
esac
"#;

/// Appended to zsh's file for interactive shells: the hook in sh emulation (which its
/// function keeps), and again at every prompt.
const ZSH_BLOCK: &str = r#"if [[ -r /etc/mondenkind/shell.sh ]]; then
  emulate sh -c '. /etc/mondenkind/shell.sh'
  (( ${precmd_functions[(I)__mondenkind_load]} )) || precmd_functions+=(__mondenkind_load)
fi
"#;

/// bash's file for interactive shells that are not login shells: Debian's, else Fedora's.
fn bash_rc(root: &Path) -> Option<PathBuf> {
    ["etc/bash.bashrc", "etc/bashrc"]
        .into_iter()
        .map(|path| root.join(path))
        .find(|path| path.is_file())
}

/// zsh's file for interactive shells, where zsh is: Debian's `/etc/zsh`, else `/etc`.
fn zsh_rc(root: &Path) -> Option<PathBuf> {
    if root.join("etc/zsh").is_dir() {
        return Some(root.join("etc/zsh/zshrc"));
    }
    let rc = root.join("etc/zshrc");
    (rc.is_file() || (root_is_system(root) && which("zsh").is_some())).then_some(rc)
}

/// Puts `block` at the end of `path` between markers, in place of an earlier one; the rest
/// of the file stays.
pub(crate) fn managed_block(path: &Path, block: &str) -> Result<(), SetupError> {
    const BEGIN: &str = "# mondenkind: begin (written by `mondenkind setup`)";
    const END: &str = "# mondenkind: end";
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut lines = Vec::new();
    let mut inside = false;
    for line in existing.lines() {
        if line == BEGIN {
            inside = true;
        } else if line == END && inside {
            inside = false;
        } else if !inside {
            lines.push(line);
        }
    }
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let mut text = lines.join("\n");
    if !text.is_empty() {
        text.push_str("\n\n");
    }
    text.push_str(&format!("{BEGIN}\n{block}{END}\n"));
    write(path, &text, 0o644)
}

/// `mondenkind watch` for `user`, with the directory of `env.sh` made for them. With
/// `notify`, their own systemd (`user@<uid>.service`) starts once the watcher says it is
/// ready: after its first write, or [`crate::watch::READY_WITHIN`] at most, so that their
/// services, started with it at boot, find the variables. Without, nothing waits for it.
fn watch_unit(api: &str, user: &str, uid: u32, notify: bool) -> String {
    let kind = if notify { "notify" } else { "simple" };
    format!(
        "[Unit]\n\
Description=Keep what mondenkind's permission sets declare in files for {user}'s shells and services\n\
After=network-online.target\n\
Wants=network-online.target\n\
Before=user@{uid}.service\n\
\n\
[Service]\n\
Type={kind}\n\
User={user}\n\
Environment=MONDENKIND_API={api}\n\
RuntimeDirectory=mondenkind/{uid}\n\
RuntimeDirectoryMode=0700\n\
RuntimeDirectoryPreserve=restart\n\
ExecStart=/usr/local/bin/mondenkind watch\n\
Restart=always\n\
RestartSec=10\n\
\n\
[Install]\n\
WantedBy=multi-user.target\n"
    )
}

/// The drop-in for every service of the user's own systemd, under their home: a top-level
/// drop-in (`service.d`), which systemd applies to every service unit.
const USER_SERVICES_DROP_IN: &str = ".config/systemd/user/service.d/mondenkind.conf";

/// Every service of the user's reads the variables `mondenkind watch` keeps, when it starts.
/// The file may be missing (no watcher runs): the services start without them. What is in
/// it wins over a unit's own `Environment=` of the same name; `SSH_AUTH_SOCK` among them,
/// the watcher's agent unless a set says another. A drop-in of the same name in a unit's
/// own directory takes the place of this one for that unit alone.
const USER_SERVICES_TEXT: &str = "# Written by `mondenkind setup`: every service of this user's reads the variables this\n\
# environment's permission sets declare, as `mondenkind watch` keeps them, when it starts.\n\
# They win over the unit's own Environment= of the same name. SSH_AUTH_SOCK is among them:\n\
# the watcher's SSH agent, in place of any other, unless a set declares another.\n\
# A service that is not to have them: link mondenkind.conf in its own drop-in directory to\n\
# /dev/null (ln -s /dev/null ~/.config/systemd/user/<unit>.service.d/mondenkind.conf),\n\
# which leaves the unit's own EnvironmentFile= alone.\n\
[Service]\n\
EnvironmentFile=-/run/mondenkind/%U/env\n";

/// The `user-services` step: the drop-in for `user`'s services, and their systemd, when it
/// runs, told to read it again, at every run: a reload that failed is tried again by the
/// next. What runs keeps its environment until it restarts.
fn user_services(user: Option<&str>, root: &Path) -> Result<String, SetupError> {
    let (Some((user, uid)), Some((_, home))) = (account_of(user, root)?, home_of(user, root)?)
    else {
        return Ok("skipped: no user to write for".to_owned());
    };
    let (changed, created) = write_user_services_drop_in(&home)?;
    chown_tree(&user, &created)?;
    let reloaded = root_is_system(root) && is_active(&format!("user@{uid}"));
    if reloaded {
        run_command(
            "systemctl",
            &[
                "--user",
                &format!("--machine={user}@.host"),
                "daemon-reload",
            ],
        )?;
    }
    Ok(format!(
        "every systemd service of {user}'s reads the sets' variables when it starts (~/{USER_SERVICES_DROP_IN}){}",
        if changed && reloaded {
            "; restart the running ones to give them the variables"
        } else {
            ""
        }
    ))
}

/// Writes the drop-in under `home`: whether it changed, and the outermost path written that
/// was not there before (the file, or a directory made for it), for the user to own.
fn write_user_services_drop_in(home: &Path) -> Result<(bool, PathBuf), SetupError> {
    let path = home.join(USER_SERVICES_DROP_IN);
    let created = path
        .ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(home) && *dir != home)
        .filter(|dir| !dir.exists())
        .last()
        .unwrap_or(&path)
        .to_owned();
    let changed = replace_or_remove(&path, Some(USER_SERVICES_TEXT.to_owned()))?;
    Ok((changed, created))
}

/// For login shells: the hook; and where nothing keeps the variables (no `mondenkind watch`
/// for this user), what ProxyBox says at that moment: the variables, and the git
/// configuration (replaced whole, only when it was fetched).
fn profile_script() -> String {
    "# mondenkind: what this environment's permission sets declare.\n\
     [ -r /etc/mondenkind/shell.sh ] && . /etc/mondenkind/shell.sh\n\
     if [ -z \"${__mondenkind_loaded-}\" ] && command -v mondenkind >/dev/null 2>&1; then\n  eval \"$(mondenkind env 2>/dev/null)\"\n  \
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

/// The addresses that are not the internet's: private networks, this host, link-local,
/// carrier-grade NAT, benchmarking, multicast and reserved ones. ProxyBox grants none of them
/// but the addresses on private networks that the definitions name, which ProxyBox lists
/// (`private_tcp`), and what is at the others may be near: containers in this machine, on
/// networks of their own, say.
const NOT_THE_INTERNET: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 198.18.0.0/15, 224.0.0.0/3";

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
    let raw_tcp = match setup.tcp_transparent_port {
        Some(port) => format!("dnat to {address}:{port}"),
        None => format!(
            "redirect to :{}",
            crate::relay::DEFAULT_LISTEN
                .rsplit(':')
                .next()
                .unwrap_or("3940")
        ),
    };
    rules.push(format!(
        "ip daddr {} meta l4proto tcp {raw_tcp}",
        setup.tcp_addresses
    ));
    // Cloud SQL's connectors connect to an instance's address, whichever it is, on the server
    // side proxy's port: ProxyBox knows the addresses the Admin API gave, and decides.
    if let Some(port) = setup.cloudsql_port {
        rules.push(format!("tcp dport {port} {raw_tcp}"));
    }
    // A server granted by its address is connected to there, whichever it is, on any port:
    // the relay asks ProxyBox, which knows what is granted. Not what is bound for ProxyBox
    // itself, at the address its name resolved to just now; at another, the relay passes it
    // on. Where ProxyBox is the gateway, such connections get to it by the route, with the
    // address they are for, and its own network leads them on.
    if setup.tcp_transparent_port.is_none() {
        if address.parse::<std::net::Ipv4Addr>().is_ok() {
            rules.push(format!("ip daddr {address} return"));
        }
        // A server on a private network that the definitions grant is connected to at its
        // address too: on the ports they name alone, since the rest of that network may be
        // near, and is left alone.
        for private in &setup.private_tcp {
            if let Some(ports) = nft_ports(&private.ports) {
                rules.push(format!(
                    "ip daddr {} tcp dport {{ {ports} }} {raw_tcp}",
                    private.address
                ));
            }
        }
        rules.push(format!(
            "ip daddr != {{ {NOT_THE_INTERNET} }} meta l4proto tcp {raw_tcp}"
        ));
    }
    if rules.is_empty() {
        return None;
    }
    // The relay's own connections are left alone, whichever address ProxyBox's name resolves
    // to for it: led back to the relay, each would make it open another, without end. They
    // are made on this machine, so that only its own output has any.
    let relays = format!("meta mark {:#x} return", crate::relay::MARK);
    let chain = |hook: &str, first: &[String]| {
        format!(
            "  chain {hook} {{\n    type nat hook {hook} priority dstnat; policy accept;\n    fib daddr type local return\n{}\n  }}\n",
            first
                .iter()
                .chain(&rules)
                .map(|r| format!("    {r}"))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    Some(format!(
        "# Written by `mondenkind setup`: ports 80 and 443, and raw TCP, lead to\n# ProxyBox, from this machine and from containers in it. Local destinations are left alone.\n# Loading it again replaces what an earlier load left.\ntable ip mondenkind\ndelete table ip mondenkind\ntable ip mondenkind {{\n{}{}}}\n",
        chain("output", &[relays]),
        chain("prerouting", &[])
    ))
}

/// `ports` as nft writes a set of them, `22, 6000-6010`; none when one of them is no port or
/// range of ports, or there are none, so that only numbers ProxyBox gave go into the rules.
fn nft_ports(ports: &[String]) -> Option<String> {
    let port = |text: &str| text.trim().parse::<u16>().ok().filter(|port| *port != 0);
    let written = ports
        .iter()
        .map(|part| match part.split_once('-') {
            Some((first, last)) => {
                let (first, last) = (port(first)?, port(last)?);
                (first <= last).then(|| format!("{first}-{last}"))
            }
            None => port(part).map(|port| port.to_string()),
        })
        .collect::<Option<Vec<_>>>()?;
    (!written.is_empty()).then(|| written.join(", "))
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

/// The relay's service: as a user of its own, with nothing but what marking its connections
/// takes ([`crate::relay::MARK`]).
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
AmbientCapabilities=CAP_NET_ADMIN\n\
CapabilityBoundingSet=CAP_NET_ADMIN\n\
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
    if args.gateway {
        command.push_str(" --gateway");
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

/// Where the user's SSH configuration from the sets goes, as `~/.ssh/config` includes it.
const SSH_CONFIG_INCLUDE: &str = "~/.config/mondenkind/ssh_config";

/// Has the SSH configuration at `path` include ours, once: first, before any `Host` could
/// make it apply to that host alone. OpenSSH skips an included file that is not there.
fn include_ssh_config(path: &Path) -> Result<(), SetupError> {
    use std::os::unix::fs::PermissionsExt;

    let existing = std::fs::read_to_string(path).unwrap_or_default();
    if existing.contains(SSH_CONFIG_INCLUDE) {
        return Ok(());
    }
    let separator = if existing.is_empty() { "" } else { "\n" };
    write(
        path,
        &format!("Include {SSH_CONFIG_INCLUDE}\n{separator}{existing}"),
        0o600,
    )?;
    // OpenSSH refuses a configuration others could write, and expects the directory closed.
    if let Some(dir) = path.parent() {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |source| SetupError::Write {
                path: dir.to_owned(),
                source,
            },
        )?;
    }
    Ok(())
}

/// The user to keep the variables for, and their uid: `--user`, else uid 1000.
fn account_of(user: Option<&str>, root: &Path) -> Result<Option<(String, u32)>, SetupError> {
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
        if let (true, Ok(uid)) = (matches, fields[2].parse()) {
            return Ok(Some((fields[0].to_owned(), uid)));
        }
    }
    match user {
        Some(name) => Err(SetupError::NoUser(name.to_owned())),
        None => Ok(None),
    }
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

pub(crate) fn which(binary: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .chain([PathBuf::from("/usr/sbin"), PathBuf::from("/sbin")])
            .map(|dir| dir.join(binary))
            .find(|path| path.is_file())
    })
}

fn run_command(command: &str, args: &[&str]) -> Result<(), SetupError> {
    run_output(command, args).map(drop)
}

/// Runs `command`, and returns what it printed.
fn run_output(command: &str, args: &[&str]) -> Result<String, SetupError> {
    let output =
        Command::new(command)
            .args(args)
            .output()
            .map_err(|error| SetupError::Command {
                command: format!("{command} {}", args.join(" ")),
                detail: error.to_string(),
            })?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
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
            cli_sha256: Default::default(),
            ntp_port: None,
            host: "10.43.0.53".into(),
            api_port: 8080,
            forward_proxy_port: Some(3128),
            transparent_tls_port: Some(3443),
            transparent_http_port: Some(3080),
            tcp_addresses: "198.18.0.0/16".into(),
            tcp_transparent_port: None,
            cloudsql_port: None,
            private_tcp: Vec::new(),
        }
    }

    /// A ProxyBox that hands out `binary` as the CLI, counting the downloads.
    async fn cli_server(
        binary: &'static [u8],
    ) -> (Client, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let downloads = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = downloads.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let _ = stream.read(&mut request).await.unwrap();
                counted.fetch_add(1, Ordering::SeqCst);
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    binary.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(binary).await.unwrap();
            }
        });
        (
            Client::new(format!("http://{address}").parse().unwrap()),
            downloads,
        )
    }

    #[tokio::test]
    async fn the_cli_is_compared_by_its_digest_not_its_version() {
        use std::sync::atomic::Ordering;

        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let installed = dir.join("usr/local/bin/mondenkind");
        write(&installed, "old build", 0o755).unwrap();
        let (client, downloads) = cli_server(b"new build").await;
        let target = format!("linux/{}", std::env::consts::ARCH);
        let mut setup = setup();
        setup.version = env!("CARGO_PKG_VERSION").into();

        // The same version, another build: replaced, and checked against the digest.
        setup
            .cli_sha256
            .insert(target.clone(), sha256_hex(b"new build"));
        let (note, replaced) = update_cli(&client, &setup, &dir).await.unwrap();
        assert!(replaced, "{note}");
        assert_eq!(std::fs::read(&installed).unwrap(), b"new build");
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
        // Now the same build: nothing downloaded.
        let (note, replaced) = update_cli(&client, &setup, &dir).await.unwrap();
        assert!(!replaced, "{note}");
        assert!(note.contains(&sha256_hex(b"new build")[..12]), "{note}");
        assert_eq!(downloads.load(Ordering::SeqCst), 1);

        // A download that is not what ProxyBox says: refused, the binary left as it was.
        write(&installed, "old build", 0o755).unwrap();
        setup
            .cli_sha256
            .insert(target.clone(), sha256_hex(b"other"));
        let error = update_cli(&client, &setup, &dir).await.unwrap_err();
        assert!(error.to_string().contains("nothing replaced"), "{error}");
        assert_eq!(std::fs::read(&installed).unwrap(), b"old build");

        // A ProxyBox without digests: the version, as before.
        setup.cli_sha256.clear();
        let (note, replaced) = update_cli(&client, &setup, &dir).await.unwrap();
        assert!(!replaced, "{note}");
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        std::fs::remove_dir_all(&dir).unwrap();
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
        // Loaded again, it replaces the earlier table rather than adding to it.
        assert!(
            rules
                .contains("table ip mondenkind\ndelete table ip mondenkind\ntable ip mondenkind {"),
            "{rules}"
        );
        // Cloud SQL's port leads where ProxyBox says it carries connections to instances,
        // to the relay here, or to ProxyBox's own listener where it is the gateway.
        assert!(!rules.contains("dport 3307"), "{rules}");
        let mut cloudsql = setup();
        cloudsql.cloudsql_port = Some(3307);
        let rules = redirect_rules(&cloudsql, "10.43.0.53").unwrap();
        assert!(
            rules.contains("tcp dport 3307 redirect to :3940"),
            "{rules}"
        );
        // Where ProxyBox is the gateway, the range goes to its own listener.
        let mut gateway = setup();
        gateway.tcp_transparent_port = Some(3940);
        assert!(
            redirect_rules(&gateway, "10.43.0.53")
                .unwrap()
                .contains("dnat to 10.43.0.53:3940")
        );
        gateway.cloudsql_port = Some(3307);
        assert!(
            redirect_rules(&gateway, "10.43.0.53")
                .unwrap()
                .contains("tcp dport 3307 dnat to 10.43.0.53:3940")
        );
        // Anything else bound for the internet leads to the relay, which asks ProxyBox about
        // the address: last, and not what is bound for ProxyBox or stays on private networks.
        let rules = redirect_rules(&setup(), "10.43.0.53").unwrap();
        let lines: Vec<&str> = rules.lines().map(str::trim).collect();
        let at = |start: &str| {
            lines
                .iter()
                .position(|line| line.starts_with(start))
                .unwrap_or_else(|| panic!("{start}: {rules}"))
        };
        let internet = at("ip daddr != { 0.0.0.0/8, 10.0.0.0/8, ");
        assert!(
            lines[internet].ends_with("} meta l4proto tcp redirect to :3940"),
            "{rules}"
        );
        assert_eq!(at("ip daddr 10.43.0.53 return") + 1, internet);
        assert!(at("tcp dport 80 dnat") < internet);
        assert_eq!(lines[internet + 1], "}");
        // The relay's own connections leave before any rule leads them, whatever ProxyBox's
        // name resolves to: to the address the rules know, to another, or, when these rules
        // were made, to none of IPv4. Its service may mark them.
        for address in ["10.43.0.53", "203.0.113.7", "2001:db8::7"] {
            let rules = redirect_rules(&setup(), address).unwrap();
            let (output, prerouting) = rules.split_once("chain prerouting").unwrap();
            let lines: Vec<&str> = output.lines().map(str::trim).collect();
            let marked = lines
                .iter()
                .position(|line| *line == format!("meta mark {:#x} return", crate::relay::MARK))
                .unwrap_or_else(|| panic!("{rules}"));
            let leads = |line: &&str| line.contains("redirect to") || line.contains("dnat to");
            assert!(!lines[..marked].iter().any(leads), "{rules}");
            assert!(
                lines[marked..]
                    .iter()
                    .any(|line| line.starts_with("ip daddr != {") && leads(line)),
                "{rules}"
            );
            // What comes in from containers is none of the relay's, whatever it is marked.
            assert!(!prerouting.contains("meta mark"), "{rules}");
            assert_eq!(
                rules.contains(&format!("ip daddr {address} return")),
                !address.contains(':'),
                "{rules}"
            );
        }
        let unit = relay_unit("http://10.43.0.53:8080");
        assert!(
            unit.contains("\nAmbientCapabilities=CAP_NET_ADMIN\n"),
            "{unit}"
        );
        // A gateway gets them by the route, and a rule here would lose the address.
        assert!(
            !redirect_rules(&gateway, "10.43.0.53")
                .unwrap()
                .contains("ip daddr !="),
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

    /// A server on a private network that the definitions grant is led to the relay on the
    /// ports they name, and the rest of the network is left alone. Where ProxyBox is the
    /// gateway, the route takes it there already. Only numbers go into the rules.
    #[test]
    fn the_private_addresses_proxybox_lists_lead_to_the_relay_on_their_ports() {
        let private = |address: &str, ports: &[&str]| api::PrivateTcp {
            address: address.parse().unwrap(),
            ports: ports.iter().map(|p| (*p).to_owned()).collect(),
        };
        let mut listed = setup();
        listed.private_tcp = vec![
            private("10.1.2.3", &["22", "6000-6010"]),
            private("192.168.10.5", &["8888"]),
            // Not what ProxyBox gives: left out.
            private("192.168.10.6", &["8888; drop"]),
            private("192.168.10.7", &["0"]),
            private("192.168.10.8", &["9-8"]),
            private("192.168.10.9", &[]),
        ];
        let rules = redirect_rules(&listed, "10.43.0.53").unwrap();
        let lines: Vec<&str> = rules.lines().map(str::trim).collect();
        let at = |line: &str| {
            lines
                .iter()
                .position(|l| *l == line)
                .unwrap_or_else(|| panic!("{line}: {rules}"))
        };
        let lab = at("ip daddr 10.1.2.3 tcp dport { 22, 6000-6010 } redirect to :3940");
        let tool = at("ip daddr 192.168.10.5 tcp dport { 8888 } redirect to :3940");
        let internet = lines
            .iter()
            .position(|line| line.starts_with("ip daddr != {"))
            .unwrap();
        assert!(at("ip daddr 10.43.0.53 return") < lab, "{rules}");
        assert!(lab < tool && tool < internet, "{rules}");
        for address in [
            "192.168.10.6",
            "192.168.10.7",
            "192.168.10.8",
            "192.168.10.9",
        ] {
            assert!(!rules.contains(address), "{address}: {rules}");
        }
        // Both chains: this machine's own connections, and its containers'.
        assert_eq!(rules.matches("ip daddr 192.168.10.5 ").count(), 2);

        let mut gateway = listed;
        gateway.tcp_transparent_port = Some(3940);
        let rules = redirect_rules(&gateway, "10.43.0.53").unwrap();
        assert!(!rules.contains("192.168.10.5"), "{rules}");
    }

    #[test]
    fn the_shells_get_the_hook_in_a_block_of_their_own() {
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        // Debian's layout: bash.bashrc and /etc/zsh, each with lines of its own.
        write(
            &dir.join("etc/bash.bashrc"),
            "[ -z \"$PS1\" ] && return\nalias ll='ls -l'\n",
            0o644,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("etc/zsh")).unwrap();
        assert_eq!(bash_rc(&dir), Some(dir.join("etc/bash.bashrc")));
        assert_eq!(zsh_rc(&dir), Some(dir.join("etc/zsh/zshrc")));
        let rc = dir.join("etc/bash.bashrc");
        managed_block(&rc, BASH_BLOCK).unwrap();
        let once = std::fs::read_to_string(&rc).unwrap();
        assert!(
            once.starts_with("[ -z \"$PS1\" ] && return\nalias ll='ls -l'\n\n# mondenkind: begin"),
            "{once}"
        );
        assert!(once.ends_with("# mondenkind: end\n"), "{once}");
        // Again: the same file, one block.
        managed_block(&rc, BASH_BLOCK).unwrap();
        assert_eq!(std::fs::read_to_string(&rc).unwrap(), once);
        // A changed block replaces the earlier one, wherever it was.
        std::fs::write(&rc, format!("{once}export AFTER=1\n")).unwrap();
        managed_block(&rc, "# new\n").unwrap();
        let text = std::fs::read_to_string(&rc).unwrap();
        assert_eq!(text.matches("# mondenkind: begin").count(), 1, "{text}");
        assert!(
            text.contains("export AFTER=1\n\n# mondenkind: begin"),
            "{text}"
        );
        assert!(!text.contains("PROMPT_COMMAND"), "{text}");
        // Without zsh, nothing for it.
        let bare = dir.join("bare");
        std::fs::create_dir_all(&bare).unwrap();
        assert_eq!(zsh_rc(&bare), None);
        assert_eq!(bash_rc(&bare), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The hook itself, in `sh`, against files as the watcher writes them: a shell keeps what
    /// the files say, also after a write interrupted between `env.sh` and `generation`.
    #[test]
    fn the_hook_loads_what_the_files_say_after_an_interrupted_write() {
        let dir = std::env::temp_dir().join(format!("mondenkind-hook-{}", uuid::Uuid::new_v4()));
        let run = dir.join("run");
        std::fs::create_dir_all(&run).unwrap();
        let version = |value: &str| crate::watch::env_script(&[("A".into(), value.into())]);
        let (a, b) = (version("1"), version("2"));
        let generation = |text: &str| crate::watch::written_generation(text).unwrap();
        for (name, text) in [
            ("a.sh", a.clone()),
            ("b.sh", b.clone()),
            ("a.gen", format!("{}\n", generation(&a))),
            ("b.gen", format!("{}\n", generation(&b))),
        ] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let hook = SHELL_SCRIPT.replace(
            "/run/mondenkind/${UID:-$(id -u)}",
            &run.display().to_string(),
        );
        std::fs::write(dir.join("hook.sh"), hook).unwrap();
        let d = dir.display();
        let script = format!(
            r#"publish() {{ cp "{d}/$1.sh" "{d}/run/env.sh"; cp "{d}/$2.gen" "{d}/run/generation"; }}
publish a a
. "{d}/hook.sh"; echo "start A=$A"
publish b a
__mondenkind_load; echo "interrupted, this shell A=$A"
unset A __mondenkind_loaded __mondenkind_names
__mondenkind_load; echo "interrupted, a new shell A=$A"
publish a a
__mondenkind_load; echo "restored A=$A"
publish b b
__mondenkind_load; echo "changed A=$A"
__mondenkind_load; echo "unchanged A=$A"
"#
        );
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            stdout,
            "start A=1\n\
             interrupted, this shell A=1\n\
             interrupted, a new shell A=2\n\
             restored A=1\n\
             changed A=2\n\
             unchanged A=2\n",
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The hook points SSH clients at the agent where there is one and nothing else did.
    #[test]
    fn the_hook_names_the_agent_only_where_nothing_else_did() {
        let dir = std::env::temp_dir().join(format!("mondenkind-hook-{}", uuid::Uuid::new_v4()));
        let run = dir.join("run");
        std::fs::create_dir_all(&run).unwrap();
        let hook = SHELL_SCRIPT.replace(
            "/run/mondenkind/${UID:-$(id -u)}",
            &run.display().to_string(),
        );
        std::fs::write(dir.join("hook.sh"), hook).unwrap();
        let d = dir.display();
        let script = format!(
            r#"unset SSH_AUTH_SOCK
. "{d}/hook.sh"; echo "no agent: ${{SSH_AUTH_SOCK-unset}}"
SSH_AUTH_SOCK=/tmp/forwarded; __mondenkind_load; echo "another's: $SSH_AUTH_SOCK"
"#
        );
        let sh = |script: &str| {
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(script)
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        assert_eq!(sh(&script), "no agent: unset\nanother's: /tmp/forwarded\n");
        let _agent = std::os::unix::net::UnixListener::bind(run.join("ssh-agent.sock")).unwrap();
        assert_eq!(
            sh(&script),
            format!("no agent: {d}/run/ssh-agent.sock\nanother's: /tmp/forwarded\n")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_ssh_configuration_includes_ours_first_and_once() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mondenkind-ssh-{}", uuid::Uuid::new_v4()));
        let path = dir.join(".ssh/config");
        include_ssh_config(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "Include ~/.config/mondenkind/ssh_config\n"
        );
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&path), mode(&dir.join(".ssh"))), (0o600, 0o700));
        // Before what is there: after a `Host` it would hold for that host alone.
        std::fs::write(&path, "Host old\n  User me\n").unwrap();
        include_ssh_config(&path).unwrap();
        include_ssh_config(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "Include ~/.config/mondenkind/ssh_config\n\nHost old\n  User me\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_watcher_runs_as_the_user_with_a_directory_of_theirs() {
        let unit = watch_unit("http://10.43.0.53:8080", "alice", 1001, true);
        for line in [
            "User=alice\n",
            "Environment=MONDENKIND_API=http://10.43.0.53:8080\n",
            "RuntimeDirectory=mondenkind/1001\n",
            "RuntimeDirectoryMode=0700\n",
            "ExecStart=/usr/local/bin/mondenkind watch\n",
            // The user's own systemd waits for the first write.
            "Before=user@1001.service\n",
            "Type=notify\n",
        ] {
            assert!(unit.contains(line), "{line}: {unit}");
        }
        // Another build than this one may not say it is ready: not waited for.
        let unit = watch_unit("http://10.43.0.53:8080", "alice", 1001, false);
        assert!(unit.contains("Type=simple\n"), "{unit}");
        assert!(!unit.contains("Type=notify"), "{unit}");
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let installed = dir.join("usr/local/bin/mondenkind");
        write_bytes(&installed, b"a build", 0o755).unwrap();
        write_bytes(&dir.join("same"), b"a build", 0o755).unwrap();
        write_bytes(&dir.join("other"), b"another build", 0o755).unwrap();
        assert!(same_build(&dir.join("same"), &installed));
        assert!(!same_build(&dir.join("other"), &installed));
        assert!(!same_build(&dir.join("missing"), &dir.join("missing")));
        std::fs::remove_dir_all(&dir).unwrap();
        // The hook and the watcher agree on where the files are.
        assert!(SHELL_SCRIPT.contains("/run/mondenkind/${UID:-$(id -u)}"));
        // A login shell asks ProxyBox only when nothing was loaded.
        let profile = profile_script();
        assert!(
            profile.contains(". /etc/mondenkind/shell.sh\nif [ -z \"${__mondenkind_loaded-}\" ]"),
            "{profile}"
        );
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        write(
            &dir.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/zsh\nalice:x:1001:1001::/home/alice:/bin/bash\n",
            0o644,
        )
        .unwrap();
        assert_eq!(
            account_of(None, &dir).unwrap(),
            Some(("ubuntu".to_owned(), 1000))
        );
        assert_eq!(
            account_of(Some("alice"), &dir).unwrap(),
            Some(("alice".to_owned(), 1001))
        );
        assert!(account_of(Some("bob"), &dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn timesyncd_asks_proxybox_where_it_serves_ntp_and_forgets_it_after() {
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let mut served = setup();
        served.ntp_port = Some(123);
        let note = time(&served, &dir).unwrap();
        assert!(note.contains("asks ProxyBox (10.43.0.53)"), "{note}");
        let text = std::fs::read_to_string(dir.join(TIMESYNCD_DROP_IN)).unwrap();
        assert!(
            text.contains("[Time]\nNTP=\nNTP=10.43.0.53\nFallbackNTP=\n"),
            "{text}"
        );
        // Again: the same file.
        time(&served, &dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(TIMESYNCD_DROP_IN)).unwrap(),
            text
        );
        // On another port timesyncd cannot follow; without NTP the file goes.
        let mut other = setup();
        other.ntp_port = Some(1123);
        assert!(time(&other, &dir).unwrap().contains("123 only"));
        assert!(!dir.join(TIMESYNCD_DROP_IN).exists());
        time(&served, &dir).unwrap();
        assert!(time(&setup(), &dir).unwrap().contains("serves no NTP"));
        assert!(!dir.join(TIMESYNCD_DROP_IN).exists());
        // What was applied is kept, to be applied again only when it changes.
        assert_eq!(
            std::fs::read_to_string(dir.join(TIME_APPLIED)).unwrap(),
            "ntp=None host=10.43.0.53\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_record_that_cannot_be_undone_stops_before_any_file_is_written() {
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let mut served = setup();
        served.ntp_port = Some(123);
        time(&setup(), &dir).unwrap();
        // The record stands in the way: it cannot be removed, so nothing is written yet.
        std::fs::remove_file(dir.join(TIME_APPLIED)).unwrap();
        std::fs::create_dir_all(dir.join(TIME_APPLIED)).unwrap();
        assert!(time(&served, &dir).is_err());
        assert!(!dir.join(TIMESYNCD_DROP_IN).exists());
        // Once it can be, the next run writes and applies all of it.
        std::fs::remove_dir(dir.join(TIME_APPLIED)).unwrap();
        time(&served, &dir).unwrap();
        assert!(dir.join(TIMESYNCD_DROP_IN).exists());
        assert_eq!(
            std::fs::read_to_string(dir.join(TIME_APPLIED)).unwrap(),
            "ntp=Some(123) host=10.43.0.53\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn chrony_asks_proxybox_and_ubuntus_pools_wait_beside() {
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let sources = dir.join(CHRONY_SOURCES);
        let pools = "pool 1.ntp.ubuntu.com iburst maxsources 1 nts prefer\n";
        write(&sources.join(CHRONY_UBUNTU), pools, 0o644).unwrap();
        // chrony takes another port too.
        let mut served = setup();
        served.ntp_port = Some(1123);
        let note = time(&served, &dir).unwrap();
        assert_eq!(note, "chrony asks ProxyBox (10.43.0.53)");
        assert!(
            !dir.join(TIMESYNCD_DROP_IN).exists(),
            "timesyncd takes 123 only"
        );
        let ours = std::fs::read_to_string(sources.join(CHRONY_OURS)).unwrap();
        assert!(
            ours.contains("server 10.43.0.53 port 1123 iburst prefer\n"),
            "{ours}"
        );
        let emptied = std::fs::read_to_string(sources.join(CHRONY_UBUNTU)).unwrap();
        assert!(
            emptied.lines().all(|line| line.starts_with('#')),
            "{emptied}"
        );
        let saved = sources.join(format!("{CHRONY_UBUNTU}{SAVED_SUFFIX}"));
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), pools);
        // Again: nothing changes, the saved pools stay as they were.
        let applied = std::fs::read_to_string(dir.join(TIME_APPLIED)).unwrap();
        time(&served, &dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(TIME_APPLIED)).unwrap(),
            applied
        );
        // The distribution writes its pools back: emptied again and kept beside again, and
        // applied again (the record of what was applied undone, then written once done).
        write(&sources.join(CHRONY_UBUNTU), pools, 0o644).unwrap();
        time(&served, &dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(sources.join(CHRONY_UBUNTU)).unwrap(),
            emptied
        );
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), pools);
        assert_eq!(
            std::fs::read_to_string(dir.join(TIME_APPLIED)).unwrap(),
            applied
        );
        assert_eq!(std::fs::read_to_string(&saved).unwrap(), pools);
        assert_eq!(
            std::fs::read_to_string(sources.join(CHRONY_UBUNTU)).unwrap(),
            emptied
        );
        // On 123 both keepers ask ProxyBox.
        served.ntp_port = Some(123);
        assert_eq!(
            time(&served, &dir).unwrap(),
            "systemd-timesyncd asks ProxyBox (10.43.0.53); chrony asks ProxyBox (10.43.0.53)"
        );
        // Without NTP: ours goes, Ubuntu's pools come back.
        assert!(time(&setup(), &dir).unwrap().contains("serves no NTP"));
        assert!(!sources.join(CHRONY_OURS).exists());
        assert_eq!(
            std::fs::read_to_string(sources.join(CHRONY_UBUNTU)).unwrap(),
            pools
        );
        assert!(!saved.exists());
        std::fs::remove_dir_all(&dir).unwrap();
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
        let variables = environment_variables("http://10.43.0.53:8080", &setup(), None, true);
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
    fn the_proxy_variables_are_written_only_where_the_web_is_not_redirected() {
        let dir = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let path = dir.join("environment");
        assert!(web_is_redirected(&setup()));
        // Without the redirects: the forward proxy, and ProxyBox itself left out of it.
        let with = environment_variables("http://10.43.0.53:8080", &setup(), None, true);
        write_environment(&path, &with).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for name in PROXY_VARIABLES {
            assert_eq!(
                text.matches(&format!("\n{name}=")).count(),
                1,
                "{name}: {text}"
            );
        }
        assert!(
            text.contains("NO_PROXY=10.43.0.53,localhost,127.0.0.1\n"),
            "{text}"
        );
        // Redirected, on a later run: an earlier run's proxy variables go, the rest stays.
        let without = environment_variables("http://10.43.0.53:8080", &setup(), None, false);
        write_environment(&path, &without).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.to_ascii_lowercase().contains("_proxy="), "{text}");
        assert!(
            text.contains("MONDENKIND_API=http://10.43.0.53:8080\n"),
            "{text}"
        );
        assert!(text.contains("GIT_TERMINAL_PROMPT=0\n"), "{text}");
        // Only one of the two transparent listeners: the other port has no way but the proxy.
        let mut tls_only = setup();
        tls_only.transparent_http_port = None;
        assert!(!web_is_redirected(&tls_only));
        // The redirect step says whether the web leads to ProxyBox (into a root that is not
        // the system's, nothing is loaded and there is nothing to see).
        let root = dir.join("root");
        let (_, web) = redirect(&setup(), &root).unwrap();
        assert!(web);
        assert!(root.join("etc/mondenkind/redirect.nft").is_file());
        let (done, web) = redirect(&tls_only, &root).unwrap();
        assert!(!web, "{done}");
        // What nft lists: today's rules, or an earlier load's that lead elsewhere.
        let listed = |address: &str| {
            format!(
                "table ip mondenkind {{\n\tchain output {{\n\t\ttype nat hook output priority dstnat; policy accept;\n\t\tfib daddr type local return\n\t\ttcp dport 443 dnat to {address}:3443\n\t\ttcp dport 80 dnat to {address}:3080\n\t}}\n}}\n"
            )
        };
        assert!(leads_web(&listed("10.43.0.53"), &setup(), "10.43.0.53"));
        assert!(!leads_web(&listed("10.43.0.5"), &setup(), "10.43.0.53"));
        assert!(!leads_web(
            "table ip mondenkind {\n\tchain output {\n\t\tip daddr 198.18.0.0/16 meta l4proto tcp redirect to :3940\n\t}\n}\n",
            &setup(),
            "10.43.0.53"
        ));
        std::fs::remove_dir_all(&dir).unwrap();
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

    #[test]
    fn every_service_of_the_users_reads_the_watchers_file() {
        let home = std::env::temp_dir().join(format!("mondenkind-setup-{}", uuid::Uuid::new_v4()));
        let path = home.join(".config/systemd/user/service.d/mondenkind.conf");

        // Nothing under the home yet: `.config` is made, and is what the user is to own.
        std::fs::create_dir_all(&home).unwrap();
        assert_eq!(
            write_user_services_drop_in(&home).unwrap(),
            (true, home.join(".config"))
        );
        let text = std::fs::read_to_string(&path).unwrap();
        // The watcher's file for systemd, by the uid the user's systemd runs as; optional.
        assert!(
            text.ends_with("[Service]\nEnvironmentFile=-/run/mondenkind/%U/env\n"),
            "{text}"
        );

        // Written again: nothing changes, and only the file is the user's to own.
        assert_eq!(
            write_user_services_drop_in(&home).unwrap(),
            (false, path.clone())
        );

        // The user's units there already: the directory made for the drop-in alone.
        std::fs::remove_dir_all(home.join(".config/systemd/user/service.d")).unwrap();
        assert_eq!(
            write_user_services_drop_in(&home).unwrap(),
            (true, home.join(".config/systemd/user/service.d"))
        );
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn skipping_the_user_services_step_survives_the_boot_unit() {
        let args = SetupArgs {
            user: Some("ubuntu".into()),
            skip: vec![Step::UserServices],
            gateway: false,
            refresh: false,
            root: PathBuf::from("/"),
        };
        let unit = boot_unit("http://10.43.0.53:8080", &args);
        assert!(
            unit.contains("--user ubuntu --skip user-services\n"),
            "{unit}"
        );
        let led = SetupArgs {
            gateway: true,
            ..args
        };
        let unit = boot_unit("http://10.43.0.53:8080", &led);
        assert!(unit.contains("--skip user-services --gateway\n"), "{unit}");
        // What the boot unit says is what the command line takes.
        use clap::ValueEnum;
        assert_eq!(
            Step::from_str("user-services", false).unwrap(),
            Step::UserServices
        );
        for step in Step::value_variants() {
            assert_eq!(Step::from_str(step.name(), false).unwrap(), *step);
        }
    }
}
