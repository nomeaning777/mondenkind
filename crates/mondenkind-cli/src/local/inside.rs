//! What `mondenkind local` does in an environment's container once it runs, whoever made the
//! container: its way out and ProxyBox's CA, the variables and git configuration of its
//! permission sets, the skills, and an SSH server of its own. All of it can be done again.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::config::{Config, Slot};
use super::proxybox::{self, CONTAINER, LABEL};
use super::state::{Environment, Paths};
use super::{LocalError, docker};
use crate::ca;

/// Where the environment has the CLI, and where its trust in ProxyBox's CA is.
const CLI: &str = "/usr/local/bin/mondenkind";
const CA_DIR: &str = "/etc/mondenkind";
/// Where the agents' directories are, whoever the user is and wherever their home.
const AGENTS: &str = "/var/lib/mondenkind-agents";

/// An agent's directory, kept outside the container: a directory of this machine's, or one in
/// a volume that the local environments share. Agents keep their logins readable to their own
/// user alone, so in a volume every user id has a directory of its own: environments whose
/// users have the same id, as most do, share a login, and no environment takes another's away.
#[derive(Clone, Debug)]
pub struct AgentDir {
    /// Its name in the user's home, such as `.claude`.
    name: &'static str,
    /// The variable that tells the agent where the directory is.
    pub variable: &'static str,
    /// A directory of this machine's, or the name of a volume.
    source: Result<PathBuf, &'static str>,
}

impl AgentDir {
    /// Those of the agents the default image has.
    pub fn all(config: &Config, paths: &Paths) -> Result<Vec<Self>, LocalError> {
        let dir = |name, variable, volume, host: &Option<PathBuf>| {
            let source = match host {
                Some(host) => {
                    let host = super::config::expand(host, &paths.home);
                    if !host.is_dir() {
                        return Err(LocalError::NoDirectory(host));
                    }
                    Ok(host)
                }
                None => Err(volume),
            };
            Ok(Self {
                name,
                variable,
                source,
            })
        };
        Ok(vec![
            dir(
                ".claude",
                "CLAUDE_CONFIG_DIR",
                "mondenkind-local-claude",
                &config.mounts.claude,
            )?,
            dir(
                ".codex",
                "CODEX_HOME",
                "mondenkind-local-codex",
                &config.mounts.codex,
            )?,
        ])
    }

    /// The names of the volumes there may be.
    pub const VOLUMES: [&str; 2] = ["mondenkind-local-claude", "mondenkind-local-codex"];

    /// Where it is in the container.
    pub fn target(&self) -> String {
        format!("{AGENTS}/{}", self.name.trim_start_matches('.'))
    }

    /// Where its volume is in the container.
    fn volume(&self) -> String {
        format!("{AGENTS}/volumes/{}", self.name.trim_start_matches('.'))
    }

    /// Makes the volume, unless it is there. Docker would by itself, but Compose takes only
    /// what exists for what is not its project's own.
    pub fn make(&self) -> Result<(), LocalError> {
        match &self.source {
            Ok(_) => Ok(()),
            Err(volume) => {
                docker::output(["volume", "create", "--label", LABEL, volume]).map(|_| ())
            }
        }
    }

    /// As Docker's `--mount` takes it.
    pub fn mount(&self) -> String {
        match &self.source {
            Ok(host) => mount("bind", &host.to_string_lossy(), &self.target()),
            Err(volume) => mount("volume", volume, &self.volume()),
        }
    }

    pub fn is_volume(&self) -> bool {
        self.source.is_err()
    }
}

/// A mount as Docker's `--mount` takes it: comma-separated, the fields with a comma quoted.
pub fn mount(kind: &str, source: &str, target: &str) -> String {
    [
        format!("type={kind}"),
        format!("source={source}"),
        format!("target={target}"),
    ]
    .map(|field| {
        if field.contains([',', '"']) {
            format!("\"{}\"", field.replace('"', "\"\""))
        } else {
            field
        }
    })
    .join(",")
}

/// The variables every process of the container's has from its start: where ProxyBox is, the
/// trust in its CA, and, for shells that run commands rather than people, the hook that loads
/// what the permission sets declare.
pub fn variables(slot: Slot) -> Vec<(String, String)> {
    let dir = Path::new(CA_DIR);
    let installed = ca::Installed {
        ca: dir.join(ca::CA_FILE),
        bundle: dir.join(ca::BUNDLE_FILE),
        java: dir.join(ca::JAVA_FILE),
        with_system_roots: true,
        system: None,
        nss: None,
    };
    let mut variables = vec![
        (
            crate::endpoint::API_ENV.to_owned(),
            format!(
                "http://{}:{}",
                slot.proxybox(),
                crate::endpoint::DEFAULT_PORT
            ),
        ),
        ("GIT_TERMINAL_PROMPT".to_owned(), "0".to_owned()),
        ("BASH_ENV".to_owned(), format!("{CA_DIR}/shell.sh")),
    ];
    variables.extend(
        ca::variables(&installed)
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value)),
    );
    variables
}

/// The container `environment` runs in.
fn container(environment: &Environment) -> Result<&str, LocalError> {
    environment
        .container
        .as_deref()
        .ok_or_else(|| LocalError::NotUp(environment.name.clone()))
}

/// Runs `script` as a shell of `user`'s in the container, with `args`.
fn sh(container: &str, user: &str, script: &str, args: &[&str]) -> Result<String, LocalError> {
    let mut command = vec![
        "container",
        "exec",
        "--interactive",
        "--user",
        user,
        container,
        "sh",
        "-eu",
        "-s",
        "--",
    ];
    command.extend(args);
    docker::output_with(command, script.as_bytes())
}

/// Makes ProxyBox the way out of the container and has the container trust it.
pub fn join(config: &Config, paths: &Paths, environment: &Environment) -> Result<(), LocalError> {
    let container = container(environment)?;
    proxybox::link(config, environment.slot, container)?;
    install_cli(paths, container)?;
    sh(container, "0", JOIN, &[CLI, &environment.user])?;
    // The variables and the git configuration are kept by a process of the user's, and those
    // who come next are to find them.
    docker::output([
        "container",
        "exec",
        "--detach",
        "--user",
        &environment.user,
        container,
        CLI,
        "watch",
    ])?;
    sh(container, &environment.user, WATCHED, &[])?;
    Ok(())
}

/// `setup`, for a container: no services, no proxy variables. Then the directory of the
/// watcher, an earlier one stopped.
const JOIN: &str = r#"
cli=$1
user=$2
"$cli" setup --gateway --user "$user" --skip cli --skip time --skip watch \
  --skip user-services --skip skills --skip boot > /dev/null
for process in /proc/[0-9]*; do
  if [ "$(tr '\0' ' ' < "$process/cmdline" 2> /dev/null)" = "$cli watch " ]; then
    kill "${process#/proc/}" 2> /dev/null || :
  fi
done
uid=$(id -u "$user")
mkdir -p "/run/mondenkind/$uid"
chown "$uid" "/run/mondenkind/$uid"
chmod 700 "/run/mondenkind/$uid"
"#;

/// Waits for the watcher's first write. The environment is of use without it, so this gives
/// up quietly after ten seconds.
const WATCHED: &str = r#"
turn=0
while [ ! -e "/run/mondenkind/$(id -u)/generation" ] && [ "$turn" -lt 100 ]; do
  turn=$((turn + 1))
  sleep 0.1
done
"#;

/// Puts the build ProxyBox hands to environments into the container: static, so that the
/// container's libc does not matter.
fn install_cli(paths: &Paths, container: &str) -> Result<(), LocalError> {
    let machine = docker::output(["container", "exec", container, "uname", "-m"])?;
    let arch = match machine.as_str() {
        "arm64" => "aarch64",
        other => other,
    };
    let copy = paths.state.join("cli");
    let copy = copy.to_string_lossy();
    docker::output([
        "cp",
        &format!("{CONTAINER}:/usr/share/mondenkind/dist/linux-{arch}/mondenkind"),
        &copy,
    ])
    .map_err(|_| LocalError::NoCli(arch.to_owned()))?;
    docker::output(["cp", &copy, &format!("{container}:{CLI}")])?;
    let _ = std::fs::remove_file(&*copy);
    Ok(())
}

/// Has the user's agents find their directories, the skills, and whose commits theirs are.
pub fn settle(
    config: &Config,
    paths: &Paths,
    environment: &Environment,
    dirs: &[AgentDir],
) -> Result<(), LocalError> {
    let container = container(environment)?;
    for dir in dirs {
        let target = dir.target();
        if dir.is_volume() {
            let args = [&dir.volume(), &target, &environment.user];
            sh(container, "0", OWN, &args.map(String::as_str))?;
        }
        sh(container, &environment.user, LINK, &[&target, dir.name])?;
    }
    // Not into a directory of this machine's: what is there is the user's to keep.
    let mut into = vec!["agents"];
    if config.mounts.claude.is_none() {
        into.push("claude");
    }
    let mut command = vec![
        "container",
        "exec",
        "--user",
        &environment.user,
        container,
        CLI,
        "skill",
        "install",
    ];
    for agent in into {
        command.extend(["--into", agent]);
    }
    docker::output(command)?;
    let identity = |key| {
        std::process::Command::new("git")
            .args(["config", "--get", key])
            .current_dir(&paths.home)
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .unwrap_or_default()
    };
    sh(
        container,
        &environment.user,
        IDENTITY,
        &[&identity("user.name"), &identity("user.email")],
    )?;
    if let Some(host) = &config.github_enterprise {
        sh(container, &environment.user, GH_HOST, &[host])?;
    }
    Ok(())
}

/// Has `gh` know the GitHub Enterprise Server `$1`, where it does not yet, by an entry of its
/// own configuration with no token, which it takes from the variables: it then goes there for
/// the server's repositories, and for `gh api` outside a repository, while github.com's stay
/// github.com's. `GH_HOST` would take every repository there, and is left empty. Only `gh`
/// writes its configuration, which an older one migrates; one installed later has it at the
/// next `up`.
const GH_HOST: &str = r#"
command -v gh > /dev/null || exit 0
dir=${GH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/gh}
grep -qxF "$1:" "$dir/hosts.yml" 2> /dev/null ||
  gh config set --host "$1" git_protocol https > /dev/null 2>&1 || :
"#;

/// `$2` leads to the directory the user `$3` has in the volume at `$1`, by their id. Those of
/// other ids are left as they are.
const OWN: &str = r#"
uid=$(id -u "$3")
mkdir -p "$1/$uid"
chown "$uid:$(id -g "$3")" "$1/$uid"
chmod 700 "$1/$uid"
ln -sfn "$1/$uid" "$2"
"#;

/// `~/$2` leads to `$1`, unless there is one already.
const LINK: &str = r#"
[ -e "$HOME/$2" ] || [ -L "$HOME/$2" ] || ln -s "$1" "$HOME/$2"
"#;

/// The name and address the user commits with, where the environment has none.
const IDENTITY: &str = r#"
command -v git > /dev/null || exit 0
cd
[ -z "$1" ] || git config --get user.name > /dev/null || git config --global user.name "$1"
[ -z "$2" ] || git config --get user.email > /dev/null || git config --global user.email "$2"
"#;

/// Starts the environment's SSH server, which takes `keys` and nothing else; whether there
/// is one to start.
pub fn serve_ssh(
    environment: &Environment,
    host_key: &str,
    keys: &[String],
) -> Result<bool, LocalError> {
    let container = container(environment)?;
    let own = docker::output([
        "container",
        "inspect",
        "--format",
        "{{json .Config.Env}}",
        container,
    ])?;
    let own: Vec<String> = serde_json::from_str(&own).unwrap_or_default();
    let mut variables: BTreeMap<String, String> = own
        .iter()
        .filter_map(|variable| variable.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    variables.extend(environment.variables.clone());
    let config = sshd_config(&environment.user, &variables);
    let mut script = String::from(SSH_FILES);
    for (path, text) in [
        ("sshd_config", config.as_str()),
        ("host_key", host_key),
        ("authorized_keys", &format!("{}\n", keys.join("\n"))),
    ] {
        // Quoted, so that the shell takes the text as it is; none of the three has this line.
        script.push_str(&format!(
            "cat > \"$dir/{path}\" <<'MONDENKIND-END'\n{}\nMONDENKIND-END\n",
            text.trim_end_matches('\n')
        ));
    }
    script.push_str(SSH_START);
    Ok(sh(container, "0", &script, &[&environment.user])? != "none")
}

/// The server is told apart from one the image brings by its directory, its process and its
/// port. An account without a password is locked, which a server without PAM takes for one
/// nobody may log in to: `*` is no password either, but not a lock. Debian's bash reads
/// `bash.bashrc` for a command run over SSH, and not `BASH_ENV`; the file returns at once
/// where nobody is at a prompt, so the hook for that is at its very start.
const SSH_FILES: &str = r#"
user=$1
sshd=$(command -v sshd || ls /usr/sbin/sshd 2> /dev/null) || { echo none; exit 0; }
dir=/etc/mondenkind/ssh
mkdir -p "$dir" /run/mondenkind /run/sshd
umask 077
"#;

const SSH_START: &str = r#"
chmod 644 "$dir/authorized_keys"
chmod 755 "$dir"
sed -i "s/^$user:!*:/$user:*:/" /etc/shadow
rc=/etc/bash.bashrc
hook='[ -z "${SSH_CONNECTION-}" ] || [ ! -r /etc/mondenkind/shell.sh ] || . /etc/mondenkind/shell.sh'
if [ -f "$rc" ] && ! grep -qxF "$hook" "$rc"; then
  { printf '%s\n' "$hook"; cat "$rc"; } > "$rc.mondenkind"
  cat "$rc.mondenkind" > "$rc"
  rm "$rc.mondenkind"
fi
pid=$(cat /run/mondenkind/sshd.pid 2> /dev/null || :)
if [ -n "$pid" ] && grep -q sshd "/proc/$pid/cmdline" 2> /dev/null; then
  kill "$pid"
  turn=0
  while [ -e "/proc/$pid" ] && [ "$turn" -lt 50 ]; do
    turn=$((turn + 1))
    sleep 0.1
  done
fi
"$sshd" -f "$dir/sshd_config"
echo started
"#;

/// The server's configuration: keys alone, for `user` alone, whose sessions get `variables`
/// as the processes of the container have them.
fn sshd_config(user: &str, variables: &BTreeMap<String, String>) -> String {
    let set: Vec<String> = variables
        .iter()
        .filter(|(name, value)| {
            !matches!(
                name.as_str(),
                "HOME" | "HOSTNAME" | "USER" | "LOGNAME" | "SHELL" | "TERM" | "PWD"
            ) && !value.contains(['\n', '\r'])
        })
        .map(|(name, value)| {
            let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{name}={escaped}\"")
        })
        .collect();
    let root = if user == "root" {
        "prohibit-password"
    } else {
        "no"
    };
    let mut text = format!(
        "# Written by `mondenkind local`.\n\
         Port 22\n\
         ListenAddress 0.0.0.0\n\
         HostKey /etc/mondenkind/ssh/host_key\n\
         PidFile /run/mondenkind/sshd.pid\n\
         AuthorizedKeysFile /etc/mondenkind/ssh/authorized_keys\n\
         AllowUsers {user}\n\
         PermitRootLogin {root}\n\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         UsePAM no\n\
         PrintMotd no\n\
         AcceptEnv LANG LC_*\n\
         Subsystem sftp internal-sftp\n"
    );
    // One line: of several, the server takes the first alone.
    if !set.is_empty() {
        text.push_str(&format!("SetEnv {}\n", set.join(" ")));
    }
    text
}

/// The SSH server's host key, made once and the same for every environment, so that an
/// environment made anew is not taken for an impostor. Returns its private half.
pub fn host_key(paths: &Paths) -> Result<String, LocalError> {
    key(paths, "ssh_host_key", "mondenkind local")
}

/// The private half of the key kept as `name`, which is made the first time.
fn key(paths: &Paths, name: &str, comment: &str) -> Result<String, LocalError> {
    let path = paths.state.join(name);
    if let Ok(private) = std::fs::read_to_string(&path) {
        return Ok(private);
    }
    let (private, public) = proxybox::ssh_key(comment)?;
    super::state::write(&paths.state.join(format!("{name}.pub")), public.as_bytes())?;
    super::state::write(&path, private.as_bytes())?;
    Ok(private)
}

/// The key `mondenkind local ssh` logs in with where the user has none of their own.
pub fn own_key(paths: &Paths) -> PathBuf {
    paths.state.join("ssh_key")
}

/// The public keys that log in: the user's, and the one made for this, which is made when
/// they have none. In WSL also those of the Windows user, for VSCode there.
pub fn authorized_keys(paths: &Paths) -> Result<Vec<String>, LocalError> {
    let mut keys = users_keys(paths);
    if keys.is_empty() {
        key(paths, "ssh_key", "mondenkind local")?;
    }
    if super::windows::around() {
        keys.extend(super::windows::keys());
    }
    if let Ok(own) = std::fs::read_to_string(own_key(paths).with_extension("pub")) {
        keys.extend(public_keys(&own));
    }
    Ok(keys)
}

/// The user's own public keys: `~/.ssh/*.pub`, and those their agent holds.
pub fn users_keys(paths: &Paths) -> Vec<String> {
    let mut keys = public_keys_in(&paths.home.join(".ssh"));
    let agent = std::process::Command::new("ssh-add").arg("-L").output();
    if let Ok(agent) = agent
        && agent.status.success()
    {
        keys.extend(public_keys(&String::from_utf8_lossy(&agent.stdout)));
    }
    keys.sort();
    keys.dedup();
    keys
}

/// The public keys of the `*.pub` files in `dir`.
pub fn public_keys_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|e| e == "pub"))
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .flat_map(|text| public_keys(&text))
        .collect()
}

/// The lines of `text` that are public keys a server takes. Certificates are none: what they
/// let in is up to who signed them.
pub fn public_keys(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            let kind = line.split(' ').next().unwrap_or_default();
            ["ssh-", "ecdsa-", "sk-"]
                .iter()
                .any(|known| kind.starts_with(known))
                && !kind.contains("-cert-")
        })
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mount_survives_commas_in_its_paths() {
        assert_eq!(
            mount("bind", "/src/app", "/src/app"),
            "type=bind,source=/src/app,target=/src/app"
        );
        assert_eq!(
            mount("bind", "/src/a,b", "/w"),
            "type=bind,\"source=/src/a,b\",target=/w"
        );
    }

    #[test]
    fn sessions_over_ssh_have_the_containers_variables() {
        let variables = BTreeMap::from(
            [
                ("PATH", "/opt/tool/bin:/usr/bin"),
                ("HOME", "/root"),
                ("GREETING", "say \"hi\" \\o/"),
                ("LINES_OF_IT", "a\nb"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned())),
        );
        let config = sshd_config("dev", &variables);
        assert!(
            config.contains(
                "SetEnv \"GREETING=say \\\"hi\\\" \\\\o/\" \"PATH=/opt/tool/bin:/usr/bin\"\n"
            ),
            "{config}"
        );
        assert!(config.contains("AllowUsers dev\nPermitRootLogin no\n"));
        assert!(
            sshd_config("root", &BTreeMap::new()).contains("PermitRootLogin prohibit-password\n")
        );
    }

    #[test]
    fn only_public_keys_are_taken_for_keys() {
        assert_eq!(
            public_keys(
                "# mine\nssh-ed25519 AAAA me\nssh-ed25519-cert-v01@openssh.com AAAA me\n\
                 The agent has no identities.\necdsa-sha2-nistp256 BBBB\n"
            ),
            ["ssh-ed25519 AAAA me", "ecdsa-sha2-nistp256 BBBB"]
        );
    }

    #[test]
    fn the_agents_directories_are_volumes_or_this_machines() {
        let paths = Paths {
            home: std::env::temp_dir(),
            state: std::env::temp_dir(),
            config: std::env::temp_dir(),
        };
        let mut config = Config::default();
        let dirs = AgentDir::all(&config, &paths).unwrap();
        assert_eq!(
            dirs[0].mount(),
            "type=volume,source=mondenkind-local-claude,target=/var/lib/mondenkind-agents/volumes/claude"
        );
        assert_eq!(dirs[1].target(), "/var/lib/mondenkind-agents/codex");
        config.mounts.claude = Some("~/nowhere-of-mondenkinds".into());
        assert!(matches!(
            AgentDir::all(&config, &paths),
            Err(LocalError::NoDirectory(_))
        ));
        config.mounts.claude = Some("~".into());
        let dirs = AgentDir::all(&config, &paths).unwrap();
        let mount = dirs[0].mount();
        assert!(mount.starts_with("type=bind,source=/"), "{mount}");
        assert!(
            mount.ends_with(",target=/var/lib/mondenkind-agents/claude"),
            "{mount}"
        );
    }
}
