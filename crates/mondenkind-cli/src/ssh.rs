//! SSH with keys ProxyBox holds: an agent for the SSH clients of this environment, and the
//! files that lead OpenSSH to it.
//!
//! The agent has no key. Asked which keys there are, it answers with the public halves
//! ProxyBox lists (`GET /v1/ssh`), all of them or those for the server the client is with
//! (see below); asked to sign, it passes the request on
//! (`POST /v1/ssh/sign`) and ProxyBox signs what a permission set allows: a login to that
//! server, under one of those names. OpenSSH tells its agent which server a session is
//! with, and proves it with the server's own signature (`session-bind@openssh.com`); the
//! agent remembers that for the connection and passes it along. Clients that say nothing
//! (paramiko, Go's, libssh2) are signed for only where the set says `any_client`.
//!
//! A connection the agent was forwarded on (`ssh -A` from here, then an SSH client on that
//! other machine) is told apart by what OpenSSH says when it opens one, and its requests
//! are marked, for ProxyBox to refuse: the key is not lent onwards.
//!
//! `mondenkind watch` serves the agent beside the files it keeps, at `ssh-agent.sock` in
//! their directory, and writes `ssh_config` and `ssh_known_hosts` into
//! `~/.config/mondenkind`: for each server, the agent to ask, and the host keys the set
//! says it has. `~/.ssh/config` includes the former (`mondenkind setup`). The shells' hook
//! sets `SSH_AUTH_SOCK` where nothing else did, for the clients that read only that.
//!
//! # Which keys a client is told of
//!
//! An SSH client offers a server every key its agent tells it of, one after the other. A
//! key ProxyBox signs no login with there is nothing but a login that failed, to the
//! server: servers count those, and some shut out an address that has too many. So a
//! client that said which server its session is with is told of the keys that log in to
//! that server, and of no others. OpenSSH says so before it asks its agent for the keys,
//! on the same connection, and its own agent goes by that in the same way, for the keys
//! it holds for some servers only.
//!
//! A client that says nothing (paramiko, Go's, an OpenSSH before 8.9) is told of every
//! key, as before. So is one on a connection the agent was forwarded on. ProxyBox signs
//! little or nothing for these, and says why when it is asked to sign, which is how
//! whoever runs such a client learns what it lacks.
//!
//! # The bastion
//!
//! The Warpgate bastion is in the files for as long as the environment holds a role there
//! (`GET /v1/warpgate` says where it is), whether or not there is a key to log in with at
//! the moment: its user may not hold at Warpgate what the sets give yet. `ssh` then knows
//! the bastion by its host keys throughout, and says that the login was denied rather
//! than asking whether to trust a host it does not know.
//!
//! Nothing is tried there but a key the agent has, as far as these files can say it
//! (`IdentityFile none`, `PreferredAuthentications publickey`). The users ProxyBox keeps
//! there are let in by its key alone, while Warpgate tells whoever asks that it takes
//! passwords too: an OpenSSH without a key for the bastion would go on to the key files an
//! account has by default and to the other ways, none of which lets it in, and each of
//! which is a login that failed, to Warpgate. A session in which no key was offered and
//! nothing else tried is none it counts. A key file that the account's own configuration
//! names for every host, or that `-i` names, is tried all the same: `IdentityFile none`
//! takes out the files an account has by default, and OpenSSH has nothing that takes out
//! what another line names.
//!
//! # The targets at the bastion
//!
//! A login at the bastion names the target it is for in its user name
//! (`mk.user.alice.dev:db-1`), which is long to write, and which `scp` and its like part
//! at the `:`. So each target the environment's roles reach (`GET /v1/warpgate` lists
//! them) has a name of its own in `ssh_config`, what Warpgate calls it and `.warpgate`:
//! `ssh db-1.warpgate` logs in to it through the bastion, and `scp`, `sftp`, `rsync` and
//! `git` take the name as they take a host's. Under that name stand the bastion's host
//! and port, the login as its `User`, and what stands for the bastion itself. A user
//! named on the command line (`ssh root@db-1.warpgate`) takes the place of that login, and
//! is nobody Warpgate lets in: whom a target is logged in to as is Warpgate's to say.
//!
//! A target is called as Warpgate's administrators like, and has such a name where what
//! it is called is a name wherever OpenSSH reads one: letters and digits of ASCII, `-`,
//! `_` and `.`, beginning with a letter or a digit. Of what else it could have, `*` and
//! `?` are patterns to a `Host` line, `@`, `:` and `/` part what `scp` is given, and `ssh`
//! refuses blanks, quotes and what a shell reads in the name of a host: the names are
//! kept to what each of these takes as it stands. A target called otherwise is logged in
//! to under its login, as `mondenkind ssh warpgate` prints it. And no target has a name
//! that a server of these files is called: that name is the server's.
//!
//! The names are in the files once `mondenkind watch` has looked, as everything of them
//! is: a target that a role was given a moment ago has its name there within the
//! watcher's interval, and none has one where no watcher runs (`mondenkind ssh agent`
//! keeps no files). So `mondenkind ssh warpgate` prints the command by a target's name
//! where `ssh_config` as it is written has that name for it, and under the login
//! otherwise.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use mondenkind_api as api;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

use crate::client::{Client, ClientError};

/// The socket's name in the directory `mondenkind watch` keeps.
pub const SOCKET_NAME: &str = "ssh-agent.sock";

// Message numbers of the agent protocol (draft-ietf-sshm-ssh-agent).
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// The longest message read: OpenSSH's agent takes 256 KiB.
const MESSAGE_LIMIT: usize = 256 * 1024;

/// The most sessions remembered for one connection, as in OpenSSH's agent.
const BIND_LIMIT: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("{path}: {source}", path = .path.display())]
    Socket {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{path}: an agent is answering there already", path = .path.display())]
    InUse { path: PathBuf },
}

/// What one session of an SSH client is with, as the client told its agent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Bind {
    session_id: Vec<u8>,
    host_key: Vec<u8>,
    signature: Vec<u8>,
}

/// What an agent connection has said so far.
#[derive(Debug, Default)]
struct Connection {
    binds: Vec<Bind>,
    /// Whether the connection was opened for a forwarded agent: everything asked on it
    /// comes from another machine.
    forwarded: bool,
}

/// What to do about one message.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// Answer with this message type and nothing else.
    Reply(u8),
    /// Answer with the keys ProxyBox lists.
    Identities,
    /// Ask ProxyBox for the signature.
    Sign(api::SshSign),
}

/// Reads `string` (a length, then as many bytes) off the front of `data`.
fn take_string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let length = u32::from_be_bytes(data.get(..4)?.try_into().ok()?) as usize;
    let string = data.get(4..4usize.checked_add(length)?)?;
    *data = &data[4 + length..];
    Some(string)
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl Connection {
    /// The keys to tell the client of, among those ProxyBox lists.
    ///
    /// A client that said which server its session is with is told of the keys that log
    /// in to that server, which it named by its host key, and of no others: it offers
    /// the server every key it is told of. Where it said so more than once, the last is
    /// the server it is with. A client that said nothing is told of every key, and so is
    /// one on a connection the agent was forwarded on, where what was said last may be
    /// the server the agent was forwarded through: which key such a client may use, if
    /// any, ProxyBox says when it is asked to sign.
    fn told_of<'a>(&self, keys: &'a [api::SshKey]) -> Vec<&'a api::SshKey> {
        let Some(bind) = self.binds.last().filter(|_| !self.forwarded) else {
            return keys.iter().collect();
        };
        let is_there = |target: &api::SshTarget| {
            let mut host_keys = target.host_keys.iter().filter_map(|line| blob_of(line));
            host_keys.any(|blob| blob == bind.host_key)
        };
        keys.iter()
            .filter(|key| key.targets.iter().any(is_there))
            .collect()
    }

    /// Decides what one message (its type, then its contents) asks for. What is not
    /// understood fails, as the protocol has it.
    fn step(&mut self, message: &[u8]) -> Step {
        let Some((&kind, mut rest)) = message.split_first() else {
            return Step::Reply(FAILURE);
        };
        match kind {
            REQUEST_IDENTITIES => Step::Identities,
            SIGN_REQUEST => {
                let (Some(key), Some(data)) = (take_string(&mut rest), take_string(&mut rest))
                else {
                    return Step::Reply(FAILURE);
                };
                // A login starts with the session it is for; the server's proof for that
                // session, if the client gave one, goes along.
                let session_id = take_string(&mut &*data);
                let binding = self
                    .binds
                    .iter()
                    .rev()
                    .find(|bind| Some(bind.session_id.as_slice()) == session_id)
                    .map(|bind| api::SshBinding {
                        host_key: STANDARD.encode(&bind.host_key),
                        signature: STANDARD.encode(&bind.signature),
                    });
                Step::Sign(api::SshSign {
                    key: STANDARD.encode(key),
                    data: STANDARD.encode(data),
                    binding,
                    forwarded: self.forwarded,
                })
            }
            EXTENSION => {
                if take_string(&mut rest) != Some(SESSION_BIND) {
                    return Step::Reply(FAILURE);
                }
                let (Some(host_key), Some(session_id), Some(signature), Some(&[forwarding])) = (
                    take_string(&mut rest),
                    take_string(&mut rest),
                    take_string(&mut rest),
                    rest.get(..1),
                ) else {
                    return Step::Reply(FAILURE);
                };
                // Past the limit nothing more is taken, and a login for a session not
                // remembered goes without its proof: refused, unless the set says
                // `any_client`.
                if self.binds.len() >= BIND_LIMIT {
                    return Step::Reply(FAILURE);
                }
                self.forwarded |= forwarding != 0;
                self.binds.push(Bind {
                    session_id: session_id.to_vec(),
                    host_key: host_key.to_vec(),
                    signature: signature.to_vec(),
                });
                Step::Reply(SUCCESS)
            }
            _ => Step::Reply(FAILURE),
        }
    }
}

/// The key as SSH carries it, from `ssh-ed25519 AAAA... comment`.
fn blob_of(line: &str) -> Option<Vec<u8>> {
    STANDARD.decode(line.split_whitespace().nth(1)?).ok()
}

/// The answer to "which keys are there": each of `keys` that has a public half, named by
/// its secret.
fn identities<'a>(keys: impl IntoIterator<Item = &'a api::SshKey>) -> Vec<u8> {
    let keys: Vec<(Vec<u8>, &str)> = keys
        .into_iter()
        .filter_map(|key| Some((blob_of(key.public_key.as_deref()?)?, key.secret.as_str())))
        .collect();
    let mut out = vec![IDENTITIES_ANSWER];
    out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for (blob, comment) in keys {
        put_string(&mut out, &blob);
        put_string(&mut out, comment.as_bytes());
    }
    out
}

/// Serves the agent at `path` until stopped. Only this user (and root) is answered.
pub async fn serve(client: Client, path: PathBuf) -> Result<(), AgentError> {
    let listener = listen(&path).await?;
    info!(socket = %path.display(), "answering SSH clients with the keys ProxyBox holds");
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                warn!("the SSH agent could not accept a connection: {error}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        if !is_mine(&stream) {
            warn!("an SSH agent connection from another user was closed");
            continue;
        }
        let client = client.clone();
        tokio::spawn(async move {
            if let Err(error) = converse(&client, stream).await {
                debug!("an SSH agent connection ended: {error}");
            }
        });
    }
}

/// Binds the socket, in place of one nobody answers at any more.
async fn listen(path: &Path) -> Result<UnixListener, AgentError> {
    use std::os::unix::fs::PermissionsExt;

    let failed = |source| AgentError::Socket {
        path: path.to_owned(),
        source,
    };
    if UnixStream::connect(path).await.is_ok() {
        return Err(AgentError::InUse {
            path: path.to_owned(),
        });
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(failed(error)),
    }
    if let Some(parent) = path.parent().filter(|parent| !parent.exists()) {
        std::fs::create_dir_all(parent).map_err(failed)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).map_err(failed)?;
    }
    let listener = UnixListener::bind(path).map_err(failed)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(failed)?;
    Ok(listener)
}

/// Whether the other end is this user, or root: as OpenSSH's agent has it.
fn is_mine(stream: &UnixStream) -> bool {
    // SAFETY: getuid cannot fail and touches no memory.
    let me = unsafe { libc::getuid() };
    stream
        .peer_cred()
        .is_ok_and(|peer| peer.uid() == me || peer.uid() == 0)
}

/// Answers one connection until it closes.
async fn converse(client: &Client, mut stream: UnixStream) -> std::io::Result<()> {
    let mut connection = Connection::default();
    loop {
        let length = match stream.read_u32().await {
            Ok(length) => length as usize,
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        };
        if length == 0 || length > MESSAGE_LIMIT {
            return Err(std::io::Error::other(format!(
                "a message of {length} bytes"
            )));
        }
        let mut message = vec![0; length];
        stream.read_exact(&mut message).await?;
        let answer = match connection.step(&message) {
            Step::Reply(kind) => vec![kind],
            Step::Identities => match client.ssh_keys().await {
                Ok(keys) => {
                    let told_of = connection.told_of(&keys);
                    // Fewer than there are, where the client said which server it is
                    // with: for whoever wonders why `ssh` offered a server no key.
                    debug!(
                        told_of = told_of.len(),
                        held = keys.len(),
                        "an SSH client asked which keys there are"
                    );
                    identities(told_of)
                }
                Err(error) => {
                    warn!("the SSH keys could not be listed: {error}");
                    vec![FAILURE]
                }
            },
            Step::Sign(request) => match sign(client, &request).await {
                Ok(signature) => {
                    let mut out = vec![SIGN_RESPONSE];
                    put_string(&mut out, &signature);
                    out
                }
                Err(error) => {
                    // The SSH client only says the agent refused; why is here and in
                    // `mondenkind env-log`.
                    warn!("an SSH login was not signed: {error}");
                    vec![FAILURE]
                }
            },
        };
        stream.write_u32(answer.len() as u32).await?;
        stream.write_all(&answer).await?;
    }
}

#[derive(Debug, thiserror::Error)]
enum SignError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("ProxyBox answered with something other than a signature")]
    Malformed,
}

async fn sign(client: &Client, request: &api::SshSign) -> Result<Vec<u8>, SignError> {
    let answer = client.ssh_sign(request).await?;
    STANDARD
        .decode(answer.signature)
        .map_err(|_| SignError::Malformed)
}

/// A name or a key line that can stand in a file of lines as it is.
fn is_plain(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(|c| c.is_control())
}

/// A place logins go to: a host, the port it takes them on, and the host keys it is known
/// by there.
type Place<'a> = (&'a str, u16, &'a [String]);

/// The Warpgate bastion as a place of the files: for as long as the environment holds a
/// role there, whether or not it has a key to log in with at the moment.
fn bastion_place(warpgate: Option<&api::Warpgate>) -> Option<Place<'_>> {
    let warpgate = warpgate.filter(|warpgate| !warpgate.roles.is_empty())?;
    Some((
        warpgate.host.as_str(),
        warpgate.port,
        warpgate.host_keys.as_slice(),
    ))
}

/// The places of the files: where the keys log in, and the bastion. One whose name cannot
/// stand in a line of its own is left out.
fn places<'a>(keys: &'a [api::SshKey], warpgate: Option<&'a api::Warpgate>) -> Vec<Place<'a>> {
    let targets = keys.iter().flat_map(|key| &key.targets);
    let targets = targets.map(|target| {
        let host_keys = target.host_keys.as_slice();
        (target.host.as_str(), target.port, host_keys)
    });
    targets
        .chain(bastion_place(warpgate))
        .filter(|(host, ..)| is_plain(host) && !host.contains(char::is_whitespace))
        .collect()
}

/// Each server once, with its port: a server named on two ports is two.
fn servers<'a>(places: &[Place<'a>]) -> Vec<(&'a str, u16)> {
    let mut servers: Vec<(&str, u16)> = places
        .iter()
        .map(|(host, port, _)| (*host, *port))
        .collect();
    servers.sort();
    servers.dedup();
    servers
}

/// `ssh_known_hosts`: the host keys the sets say each server has, and those of the
/// bastion while the environment holds a role there (`warpgate`).
pub fn known_hosts(keys: &[api::SshKey], warpgate: Option<&api::Warpgate>) -> String {
    let places = places(keys, warpgate);
    let mut lines: Vec<String> = Vec::new();
    for (host, port) in servers(&places) {
        let name = match port {
            22 => host.to_owned(),
            port => format!("[{host}]:{port}"),
        };
        for (at, on, host_keys) in &places {
            if (*at, *on) != (host, port) {
                continue;
            }
            for host_key in host_keys.iter().filter(|key| is_plain(key)) {
                let line = format!("{name} {host_key}");
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
    }
    let mut text = String::from(
        "# Written by `mondenkind watch`: the host keys this environment's permission sets say the servers have.\n",
    );
    for line in lines {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

/// What makes the written host keys the only ones a server is known by: nothing asked, no
/// other file, command or DNS record consulted, and no key the server offers learned.
const ONLY_THESE_KEYS: &str = "  StrictHostKeyChecking yes\n  GlobalKnownHostsFile /dev/null\n  KnownHostsCommand none\n  VerifyHostKeyDNS no\n  UpdateHostKeys no\n";

/// What has nothing tried at the bastion but a key the agent has, as far as a file can
/// say it: not the key files an account has by default, which let nobody in as the user
/// ProxyBox keeps there, and no other way to log in than by a key. Whatever is tried
/// there and lets nobody in is a login that failed, to Warpgate. A key file that another
/// line of the account's configuration names is tried all the same: nothing takes that
/// out.
const A_KEY_OF_THE_AGENTS: &str = "  IdentityFile none\n  PreferredAuthentications publickey\n";

/// Whether `host` is the Warpgate bastion: the environment holds a role there, or a key
/// logs in there by the roles it holds.
fn is_the_bastion(keys: &[api::SshKey], warpgate: Option<&api::Warpgate>, host: &str) -> bool {
    let by_roles = |target: &api::SshTarget| target.host == host && target.source == "warpgate";
    bastion_place(warpgate).is_some_and(|(at, ..)| at == host)
        || keys.iter().flat_map(|key| &key.targets).any(by_roles)
}

/// What the names that `ssh_config` gives the targets at the bastion end with. No host of
/// the Internet's is called so, `warpgate` being no top-level domain.
const ALIAS_ENDING: &str = ".warpgate";

/// The longest name a host has in DNS. No target is given a longer one.
const NAME_LIMIT: usize = 253;

/// What comes before the targets in `ssh_config`.
const THE_TARGETS: &str = "\n# The targets this environment's roles reach at the Warpgate bastion, each under a name of\n# its own: `ssh <name>` logs in to it through the bastion, as the user ProxyBox keeps there.\n";

/// Whether `text` is a name wherever OpenSSH reads one, as it stands: in a `Host` or a
/// `HostName` line of `ssh_config`, and for the host on the command line of `ssh`, `scp`
/// and their like. Letters and digits of ASCII, `-`, `_` and `.`, beginning with a letter
/// or a digit: nothing that is a pattern to a `Host` line (`*`, `?`, a `!` first), that
/// parts what `scp` is given (`@`, `:`, `/`), that begins a comment or an option, or that
/// `ssh` refuses in the name of a host, as it does blanks and what a shell reads as more
/// than a letter.
fn is_a_name(text: &str) -> bool {
    let of_a_name = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    text.starts_with(|c: char| c.is_ascii_alphanumeric()) && text.chars().all(of_a_name)
}

/// The name `ssh_config` gives `target`, where it gives it one: what the target is called,
/// and [`ALIAS_ENDING`].
///
/// A target is called as Warpgate's administrators like, and has a name here where what
/// it is called is a name to OpenSSH ([`is_a_name`]). Its login is written as the `User`
/// of that name, and has to be one that every OpenSSH reads there as it stands
/// ([`ssh_takes`]).
fn alias_of(target: &api::WarpgateTarget) -> Option<String> {
    let alias = format!("{}{ALIAS_ENDING}", target.name);
    let fits = is_a_name(&target.name) && alias.len() <= NAME_LIMIT && ssh_takes(&target.login);
    fits.then_some(alias)
}

/// The names `ssh_config` has for the targets the roles reach, each with its target, in
/// the order of the targets' names. None where the bastion's own name is not one to write
/// after `HostName`, and none that a server of the files is called, the bastion among
/// them: that name is the server's, and its target is logged in to under its login.
fn aliases<'a>(
    keys: &[api::SshKey],
    warpgate: &'a api::Warpgate,
) -> Vec<(String, &'a api::WarpgateTarget)> {
    if !is_a_name(&warpgate.host) {
        return Vec::new();
    }
    let places = places(keys, Some(warpgate));
    let is_a_servers = |alias: &str| places.iter().any(|(host, ..)| *host == alias);
    targets_of(warpgate)
        .into_iter()
        .filter_map(|(target, _)| Some((alias_of(target)?, target)))
        .filter(|(alias, _)| !is_a_servers(alias))
        .collect()
}

/// `ssh_config`: for each server, the agent to ask and the host keys to know it by, and
/// nothing else is trusted for it. The bastion is a server for as long as the environment
/// holds a role there (`warpgate`), with or without a key to log in with, and nothing is
/// tried there but a key the agent has. The port is given where the server has one alone
/// that is not 22, so that `ssh user@host` reaches it.
///
/// After the servers, each target the roles reach, under a name of its own ([`aliases`]):
/// what is said for the bastion, then where the bastion is and the login for the target.
/// The port is given whatever it is: a name without one would go where a later line of
/// the account's configuration says.
pub fn config(
    keys: &[api::SshKey],
    warpgate: Option<&api::Warpgate>,
    socket: &Path,
    known_hosts: &Path,
) -> String {
    let places = places(keys, warpgate);
    let servers = servers(&places);
    let mut text = String::from(
        "# Written by `mondenkind watch`: the servers an SSH key ProxyBox holds logs in to, as this\n# environment's permission sets say. The key stays with ProxyBox; the agent asks it to sign.\n",
    );
    let mut hosts: Vec<&str> = servers.iter().map(|(host, _)| *host).collect();
    hosts.dedup();
    // What is said under every name of the file: the agent to ask, and the host keys to
    // know the server by.
    let by_the_agent = format!(
        "  IdentityAgent \"{}\"\n  UserKnownHostsFile \"{}\"\n{ONLY_THESE_KEYS}",
        socket.display(),
        known_hosts.display()
    );
    for host in hosts {
        let ports: Vec<u16> = servers
            .iter()
            .filter(|(name, _)| *name == host)
            .map(|(_, port)| *port)
            .collect();
        text.push_str(&format!("\nHost {host}\n{by_the_agent}"));
        if is_the_bastion(keys, warpgate, host) {
            text.push_str(A_KEY_OF_THE_AGENTS);
        }
        if let [port] = ports[..]
            && port != 22
        {
            text.push_str(&format!("  Port {port}\n"));
        }
    }
    if let Some(warpgate) = warpgate {
        let aliases = aliases(keys, warpgate);
        if !aliases.is_empty() {
            text.push_str(THE_TARGETS);
        }
        for (alias, target) in aliases {
            text.push_str(&format!(
                "\nHost {alias}\n{by_the_agent}{A_KEY_OF_THE_AGENTS}  HostName {}\n  Port {}\n  User \"{}\"\n",
                warpgate.host, warpgate.port, target.login
            ));
        }
    }
    text
}

/// What to say of a key a set names that nobody has made: logins fail until its owner does,
/// from their own device.
fn not_made(secret: &str) -> String {
    let (owner, name) = secret.split_once('/').unwrap_or(("", secret));
    let owner = match owner.strip_prefix("user:") {
        Some(_) => String::new(),
        None => format!(" --owner {owner}"),
    };
    format!(
        "not made yet, so logins fail: its owner runs `mondenkind user ssh-key create {name}{owner}` on their own device, and registers the key it prints at the servers"
    )
}

/// What `mondenkind ssh` prints: each key, and where it logs in.
pub fn render(keys: &[api::SshKey]) -> String {
    if keys.is_empty() {
        return "no SSH key is held by this environment\n".to_owned();
    }
    let mut text = String::new();
    for key in keys {
        text.push_str(&format!("{}\n", key.secret));
        match &key.public_key {
            Some(public_key) => text.push_str(&format!("  {public_key}\n")),
            None => text.push_str(&format!("  {}\n", not_made(&key.secret))),
        }
        for target in &key.targets {
            let port = match target.port {
                22 => String::new(),
                port => format!(" -p {port}"),
            };
            let mut notes = vec![target.source.clone()];
            if let Some(at) = target.expires_at {
                notes.push(format!("until {at}"));
            }
            if target.any_client {
                notes.push("any client".to_owned());
            }
            text.push_str(&format!(
                "  ssh{port} <{}>@{}  ({})\n",
                target.users.join("|"),
                target.host,
                notes.join(", ")
            ));
        }
    }
    text
}

/// What `mondenkind ssh` prints where ProxyBox keeps users at a Warpgate bastion: the keys
/// as [`render`] has them, and after them what the environment has at the bastion
/// ([`render_warpgate`], which `written` is for). The key it logs in with there is said
/// with the bastion, and not among the keys as well.
pub fn render_with(
    keys: &[api::SshKey],
    warpgate: Option<&api::Warpgate>,
    written: &str,
) -> String {
    let Some(warpgate) = warpgate else {
        return render(keys);
    };
    let others: Vec<api::SshKey> = keys
        .iter()
        .filter(|key| key.public_key.is_none() || key.public_key != warpgate.public_key)
        .cloned()
        .collect();
    let mut text = String::new();
    if !others.is_empty() {
        text.push_str(&render(&others));
        text.push('\n');
    }
    text.push_str(&render_warpgate(warpgate, written));
    text
}

/// `text` as one line of a terminal carries it: what is no letter of a line gives way to
/// a blank. A target is called and described by Warpgate's administrators, in any words.
fn on_a_line(text: &str) -> String {
    let blank = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().map(blank).collect()
}

/// Whether every OpenSSH's `ssh` takes `login` as it stands for the user of a login:
/// written on its command line (`ssh login@host`), or as the `User` of a host in its
/// configuration.
///
/// Since 9.6 `ssh` takes no user on its command line with a character a shell reads as
/// more than a letter, in whatever quotes it reaches `ssh`: it ends with "remote username
/// contains invalid characters" before it connects. Which characters those are has
/// changed from release to release, and distributions patch it. And 10.0 expands a user
/// as it does a path of its configuration, wherever the user comes from, so that a `%`
/// begins a token, and holds the outcome to the same check; the releases after it do so
/// for a `User` of the configuration alone, and those before it for none.
///
/// Refused here is what any of them was seen or read to refuse, or to read as something
/// else: those characters, a `%`, a `-` first or after a blank, and what is no letter of
/// a line; and no name at all is none `ssh` takes. A target's name is part of the login,
/// and Warpgate's administrators call a target as they like.
fn ssh_takes(login: &str) -> bool {
    let refused = |c: char| c.is_control() || "'`\"$\\;&<>|(){}%".contains(c);
    let letters: Vec<char> = login.chars().collect();
    let dash_after_a_blank = |pair: &[char]| pair[0].is_whitespace() && pair[1] == '-';
    !login.is_empty()
        && !login.starts_with('-')
        && !letters.iter().copied().any(refused)
        && !letters.windows(2).any(dash_after_a_blank)
}

/// What is said of a target in place of a command, where no command logs in to it.
const NO_COMMAND: &str = "no `ssh` command logs in to it, its name having a character that not every `ssh` takes in a login (such as a quote, `$`, `%`, `\\`, `;`, `&`, `|`, a bracket, or a `-` after a blank): tell the user, for Warpgate to call it otherwise";

/// The targets the roles reach, each once, in the order of their names, with the roles
/// that reach it.
fn targets_of(warpgate: &api::Warpgate) -> Vec<(&api::WarpgateTarget, Vec<&api::WarpgateRole>)> {
    let mut targets: Vec<(&api::WarpgateTarget, Vec<&api::WarpgateRole>)> = Vec::new();
    for role in &warpgate.roles {
        for target in role.targets.iter().flatten() {
            match targets
                .iter_mut()
                .find(|(known, _)| known.name == target.name)
            {
                Some((_, by)) => by.push(role),
                None => targets.push((target, vec![role])),
            }
        }
    }
    targets.sort_by(|(one, _), (other, _)| one.name.cmp(&other.name));
    targets
}

/// Whether `ssh_config` as it is written (`written`) has the name `alias` for a target
/// that is logged in to under `login`: a `Host` of that name and no other, with that
/// login for its `User`. A server of the files that is called so has no `User` there,
/// and is not it.
fn is_written(written: &str, alias: &str, login: &str) -> bool {
    let user = format!("  User \"{login}\"");
    written.split("\nHost ").any(|block| {
        let said = block.strip_prefix(alias);
        let said = said.and_then(|said| said.strip_prefix('\n'));
        said.is_some_and(|said| said.lines().any(|line| line == user))
    })
}

/// What `mondenkind ssh warpgate` prints: where the bastion is, the user ProxyBox keeps
/// there for this environment, the roles it holds, with which of them the bastion has
/// none called as, how it logs in, the targets the roles reach, each with the command
/// that logs in to it, or that none does ([`ssh_takes`]), and the key its logins are
/// signed with, or why none is signed now.
///
/// A target is logged in to by the name `ssh_config` has for it, where the file as it is
/// written (`written`) has one: `mondenkind watch` keeps the names there ([`config`]), and
/// has none yet for a target that a role was given since it last looked. Where no
/// watcher runs there is no such file, `written` is empty, and every target is logged in
/// to under its login.
pub fn render_warpgate(warpgate: &api::Warpgate, written: &str) -> String {
    let mut text = format!(
        "warpgate at {}:{}\n  user    {}\n",
        warpgate.host, warpgate.port, warpgate.user
    );
    if warpgate.roles.is_empty() {
        text.push_str(
            "  no role is held there, so there is nothing to log in for; ask for a permission set that gives one (`mondenkind status` lists them)\n",
        );
        return text;
    }
    for role in &warpgate.roles {
        // In quotes: a role is called as Warpgate has it, spaces and all.
        text.push_str(&format!("  role    {:?}", role.role));
        if let Some(at) = role.expires_at {
            text.push_str(&format!(" until {at}"));
        }
        // What it reaches is said below, by the target; here, that it reaches nothing, or
        // that nobody can say yet.
        match &role.targets {
            _ if role.missing => text.push_str(
                "  (Warpgate has no role of this name, so it lets in to nothing: tell the user)",
            ),
            None => text.push_str("  (which targets it reaches is not known yet)"),
            Some(targets) if targets.is_empty() => {
                text.push_str("  (reaches no target over SSH)");
            }
            Some(_) => {}
        }
        text.push('\n');
    }
    let port = match warpgate.port {
        22 => String::new(),
        port => format!(" -p {port}"),
    };
    let any_client = if warpgate.any_client {
        "  (any client)"
    } else {
        ""
    };
    text.push_str(&format!(
        "  login   ssh{port} '{}:<target>'@{}{any_client}\n",
        warpgate.user, warpgate.host
    ));
    for (target, by) in targets_of(warpgate) {
        let mut notes: Vec<String> = Vec::new();
        if !target.description.is_empty() {
            notes.push(on_a_line(&target.description));
        }
        // For as long as one of the roles that reach it is held: until the last of them
        // ends, where each has an end.
        let roles: Vec<String> = by.iter().map(|role| format!("{:?}", role.role)).collect();
        let ends: Option<Vec<_>> = by.iter().map(|role| role.expires_at).collect();
        let until = match ends.and_then(|ends| ends.into_iter().max()) {
            Some(at) => format!(" until {at}"),
            None => String::new(),
        };
        notes.push(format!("by {}{until}", roles.join(", ")));
        // The command that logs in to it, where there is one: by the name `ssh_config`
        // has for it as it is written, or else under its login, in quotes for the shell,
        // which what `ssh` takes for a login has none of.
        let alias = alias_of(target);
        let alias = alias.filter(|alias| is_written(written, alias, &target.login));
        let how = match alias {
            Some(alias) => format!("ssh {alias}"),
            None if ssh_takes(&target.login) => {
                format!("ssh{port} '{}'@{}", target.login, warpgate.host)
            }
            None => NO_COMMAND.to_owned(),
        };
        text.push_str(&format!(
            "  target  {}: {how}  ({})\n",
            on_a_line(&target.name),
            notes.join("; ")
        ));
    }
    match (&warpgate.public_key, &warpgate.problem) {
        (Some(public_key), _) => text.push_str(&format!("  key     {public_key}\n")),
        (None, Some(problem)) => text.push_str(&format!("  problem {problem}\n")),
        (None, None) => text.push_str("  problem no login is signed at the moment\n"),
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_string(&mut out, bytes);
        out
    }

    fn bind(host_key: &[u8], session: &[u8], forwarding: bool) -> Vec<u8> {
        let mut message = vec![EXTENSION];
        message.extend(string(SESSION_BIND));
        message.extend(string(host_key));
        message.extend(string(session));
        message.extend(string(b"signature"));
        message.push(forwarding as u8);
        message
    }

    fn sign_request(key: &[u8], session: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut data = string(session);
        data.extend_from_slice(b"the rest of a login");
        let mut message = vec![SIGN_REQUEST];
        message.extend(string(key));
        message.extend(string(&data));
        message.extend_from_slice(&0u32.to_be_bytes());
        (message, data)
    }

    fn target(host: &str, port: u16, host_key: &str) -> api::SshTarget {
        api::SshTarget {
            host: host.into(),
            port,
            host_keys: vec![host_key.into()],
            users: vec!["alice:*".into()],
            any_client: false,
            source: "set:warpgate".into(),
            expires_at: None,
        }
    }

    fn key(targets: Vec<api::SshTarget>) -> api::SshKey {
        api::SshKey {
            secret: "user:alice/bastion".into(),
            public_key: Some(format!(
                "ssh-ed25519 {} user:alice/bastion",
                STANDARD.encode(b"blob")
            )),
            targets,
        }
    }

    #[test]
    fn a_login_goes_on_with_what_the_client_said_about_its_session() {
        let mut connection = Connection::default();
        assert_eq!(connection.step(&[REQUEST_IDENTITIES]), Step::Identities);
        // Nothing said about the session: passed on as it is, for `any_client` to decide.
        let (message, data) = sign_request(b"key", b"session-1");
        assert_eq!(
            connection.step(&message),
            Step::Sign(api::SshSign {
                key: STANDARD.encode(b"key"),
                data: STANDARD.encode(&data),
                binding: None,
                forwarded: false,
            })
        );
        // OpenSSH says which server the session is with; the proof for that session is sent.
        assert_eq!(
            connection.step(&bind(b"host-a", b"session-1", false)),
            Step::Reply(SUCCESS)
        );
        assert_eq!(
            connection.step(&bind(b"host-b", b"session-2", false)),
            Step::Reply(SUCCESS)
        );
        let Step::Sign(request) = connection.step(&message) else {
            panic!("a sign request");
        };
        assert_eq!(
            request.binding,
            Some(api::SshBinding {
                host_key: STANDARD.encode(b"host-a"),
                signature: STANDARD.encode(b"signature"),
            })
        );
        assert!(!request.forwarded);
        let (other, _) = sign_request(b"key", b"session-3");
        let Step::Sign(request) = connection.step(&other) else {
            panic!("a sign request");
        };
        assert_eq!(request.binding, None, "no proof for another session");
    }

    #[test]
    fn a_forwarded_connection_marks_everything_asked_on_it() {
        let mut connection = Connection::default();
        // `ssh -A` opens the connection for the server it forwards to, and says so; the
        // SSH client over there then binds its own session, as any other.
        assert_eq!(
            connection.step(&bind(b"host-a", b"session-1", true)),
            Step::Reply(SUCCESS)
        );
        assert_eq!(
            connection.step(&bind(b"host-b", b"session-2", false)),
            Step::Reply(SUCCESS)
        );
        for session in [&b"session-1"[..], b"session-2", b"session-9"] {
            let (message, _) = sign_request(b"key", session);
            let Step::Sign(request) = connection.step(&message) else {
                panic!("a sign request");
            };
            assert!(request.forwarded, "{session:?}");
        }
    }

    #[test]
    fn what_is_not_understood_fails() {
        let mut connection = Connection::default();
        assert_eq!(connection.step(&[]), Step::Reply(FAILURE));
        // Adding or removing keys, locking: this agent has none of its own.
        for kind in [17, 18, 19, 22, 25] {
            assert_eq!(connection.step(&[kind]), Step::Reply(FAILURE), "{kind}");
        }
        let mut other = vec![EXTENSION];
        other.extend(string(b"query"));
        assert_eq!(connection.step(&other), Step::Reply(FAILURE));
        // Cut short, or a length past the end.
        let whole = bind(b"host", b"session", false);
        assert_eq!(
            connection.step(&whole[..whole.len() - 1]),
            Step::Reply(FAILURE)
        );
        assert_eq!(
            connection.step(&[SIGN_REQUEST, 0xff, 0xff, 0xff, 0xff, 1]),
            Step::Reply(FAILURE)
        );
        assert!(connection.binds.is_empty() && !connection.forwarded);
        // No more sessions than OpenSSH's agent remembers.
        for n in 0..BIND_LIMIT {
            let session = format!("session-{n}");
            assert_eq!(
                connection.step(&bind(b"host", session.as_bytes(), false)),
                Step::Reply(SUCCESS)
            );
        }
        assert_eq!(
            connection.step(&bind(b"host", b"one-more", true)),
            Step::Reply(FAILURE)
        );
        assert!(!connection.forwarded);
    }

    #[test]
    fn the_keys_are_listed_by_their_public_halves() {
        let answer = identities(&[key(Vec::new())]);
        let mut expected = vec![IDENTITIES_ANSWER, 0, 0, 0, 1];
        expected.extend(string(b"blob"));
        expected.extend(string(b"user:alice/bastion"));
        assert_eq!(answer, expected);
        assert_eq!(identities(&[]), [IDENTITIES_ANSWER, 0, 0, 0, 0]);
    }

    #[test]
    fn the_files_lead_openssh_to_the_agent_and_the_host_keys() {
        let keys = [key(vec![
            target("warpgate.example.com", 2222, "ssh-ed25519 AAAA"),
            target("warpgate.example.com", 2222, "ssh-rsa BBBB"),
            target("plain.example.com", 22, "ssh-ed25519 CCCC"),
            target("two.example.com", 22, "ssh-ed25519 DDDD"),
            target("two.example.com", 2022, "ssh-ed25519 EEEE"),
            // Not a line of its own, or more than a name: left out.
            target("bad.example.com\nHost *", 22, "ssh-ed25519 FFFF"),
            target("two words.example.com", 22, "ssh-ed25519 GGGG"),
        ])];
        assert_eq!(
            known_hosts(&keys, None)
                .lines()
                .filter(|line| !line.starts_with('#'))
                .collect::<Vec<_>>(),
            [
                "plain.example.com ssh-ed25519 CCCC",
                "two.example.com ssh-ed25519 DDDD",
                "[two.example.com]:2022 ssh-ed25519 EEEE",
                "[warpgate.example.com]:2222 ssh-ed25519 AAAA",
                "[warpgate.example.com]:2222 ssh-rsa BBBB",
            ]
        );
        let text = config(
            &keys,
            None,
            Path::new("/run/mondenkind/1000/ssh-agent.sock"),
            Path::new("/home/alice/.config/mondenkind/ssh_known_hosts"),
        );
        let block = |host: &str, port: &str| {
            format!(
                "\nHost {host}\n  IdentityAgent \"/run/mondenkind/1000/ssh-agent.sock\"\n  UserKnownHostsFile \"/home/alice/.config/mondenkind/ssh_known_hosts\"\n{ONLY_THESE_KEYS}{port}"
            )
        };
        let body: String = text
            .lines()
            .filter(|line| !line.starts_with('#'))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_eq!(
            body,
            format!(
                "{}{}{}",
                block("plain.example.com", ""),
                // Two ports: neither is the one `ssh host` means.
                block("two.example.com", ""),
                // A server that a key of a set's logs in to, whatever it or its set is
                // called: nothing says what is tried there.
                block("warpgate.example.com", "  Port 2222\n"),
            )
        );
        assert!(!config(&[], None, Path::new("/s"), Path::new("/k")).contains("Host "));
    }

    /// What `ssh_config` says for `host` beyond what it says for every server, which is
    /// the agent to ask and the host keys to know it by: line by line.
    fn said_of(text: &str, host: &str) -> Vec<String> {
        let block = text
            .split("\nHost ")
            .find_map(|block| block.strip_prefix(&format!("{host}\n")));
        let block = block.unwrap_or_else(|| panic!("no {host} in {text}"));
        // What the file says of itself is nothing it says for a host.
        let lines = block.lines().map(str::trim);
        let lines: Vec<&str> = lines.filter(|line| !line.starts_with('#')).collect();
        let head = format!(
            "IdentityAgent \"/s\"\nUserKnownHostsFile \"/k\"\n{}",
            ONLY_THESE_KEYS.replace("  ", "")
        );
        let head: Vec<&str> = head.lines().collect();
        assert_eq!(lines[..head.len()], head, "{text}");
        let rest = lines[head.len()..].iter();
        rest.filter(|line| !line.is_empty())
            .map(|line| (*line).to_owned())
            .collect()
    }

    fn named(secret: &str, blob: &[u8], targets: Vec<api::SshTarget>) -> api::SshKey {
        api::SshKey {
            secret: secret.into(),
            public_key: Some(format!("ssh-ed25519 {} {secret}", STANDARD.encode(blob))),
            targets,
        }
    }

    /// The keys an answer to "which keys are there" tells of, by what they are called.
    fn told(answer: &[u8]) -> Vec<String> {
        let (&kind, mut rest) = answer.split_first().unwrap();
        assert_eq!(kind, IDENTITIES_ANSWER);
        let count = u32::from_be_bytes(rest[..4].try_into().unwrap());
        rest = &rest[4..];
        let mut names = Vec::new();
        for _ in 0..count {
            take_string(&mut rest).unwrap();
            let name = take_string(&mut rest).unwrap();
            names.push(String::from_utf8(name.to_vec()).unwrap());
        }
        assert!(rest.is_empty());
        names
    }

    #[test]
    fn a_client_is_told_of_the_keys_that_log_in_to_the_server_it_is_with() {
        // A server at `host` whose host key is `blob`, as a set lists one and as an SSH
        // client names it to its agent.
        let at = |host: &str, blob: &[u8]| {
            let host_key = format!("ssh-ed25519 {}", STANDARD.encode(blob));
            target(host, 22, &host_key)
        };
        let one = named(
            "user:alice/one",
            b"one",
            vec![
                at("a.example.com", b"host-a"),
                at("both.example.com", b"host-both"),
            ],
        );
        let mut two = named(
            "user:alice/two",
            b"two",
            vec![
                at("b.example.com", b"host-b"),
                at("both.example.com", b"host-both"),
            ],
        );
        // A server with two host keys is the same server by either.
        let other_key = format!("ssh-ed25519 {}", STANDARD.encode(b"host-b-too"));
        two.targets[0].host_keys.push(other_key);
        // What is listed for a host key and is none is no server anybody is with.
        two.targets[0]
            .host_keys
            .push("ssh-ed25519 not*base64".into());
        // A key nobody has made is one no client is told of, wherever it logs in.
        let mut unmade = named(
            "user:alice/unmade",
            b"unmade",
            vec![
                at("a.example.com", b"host-a"),
                at("c.example.com", b"host-c"),
            ],
        );
        unmade.public_key = None;
        let keys = [one, two, unmade];
        let told_to = |connection: &Connection| told(&identities(connection.told_of(&keys)));
        let (one, two) = ("user:alice/one", "user:alice/two");
        // What a client says of the server its session is with, and is answered.
        let with = |connection: &mut Connection, host_key: &[u8], forwarding: bool| {
            let said = bind(host_key, b"a-session", forwarding);
            assert_eq!(connection.step(&said), Step::Reply(SUCCESS));
        };

        // A client that said nothing: every key, as an agent tells of its keys.
        let mut connection = Connection::default();
        assert_eq!(told_to(&connection), [one, two]);
        // One that said which server it is with, as OpenSSH does before it asks for the
        // keys: the keys that log in there, in the order ProxyBox lists them, and none
        // where no key does, or where the one that does is not made.
        for (host_key, its_keys) in [
            (&b"host-a"[..], vec![one]),
            (b"host-b", vec![two]),
            (b"host-b-too", vec![two]),
            (b"host-both", vec![one, two]),
            (b"host-c", Vec::new()),
            (b"somebody-else", Vec::new()),
            (b"", Vec::new()),
        ] {
            let mut connection = Connection::default();
            with(&mut connection, host_key, false);
            assert_eq!(told_to(&connection), its_keys, "{host_key:?}");
        }
        // It said so more than once: the last is the server it is with.
        with(&mut connection, b"host-a", false);
        with(&mut connection, b"host-b", false);
        assert_eq!(told_to(&connection), [two]);
        with(&mut connection, b"somebody-else", false);
        assert_eq!(told_to(&connection), Vec::<String>::new());

        // A connection the agent was forwarded on is told of every key, as before,
        // whatever is said on it: of the server the agent was forwarded through, and
        // then of the one the client at the far end is with. ProxyBox signs nothing asked
        // on it, and says so.
        let mut forwarded = Connection::default();
        with(&mut forwarded, b"host-a", true);
        assert_eq!(told_to(&forwarded), [one, two]);
        with(&mut forwarded, b"host-b", false);
        assert_eq!(told_to(&forwarded), [one, two]);
    }

    #[test]
    fn the_bastion_is_a_server_while_a_role_is_held_with_or_without_a_key() {
        let files = |keys: &[api::SshKey], warpgate: Option<&api::Warpgate>| {
            let text = config(keys, warpgate, Path::new("/s"), Path::new("/k"));
            let known: Vec<String> = known_hosts(keys, warpgate)
                .lines()
                .filter(|line| !line.starts_with('#'))
                .map(str::to_owned)
                .collect();
            (text, known)
        };
        let secrets = key(vec![target("plain.example.com", 22, "ssh-ed25519 CCCC")]);
        let plain = "plain.example.com ssh-ed25519 CCCC";
        let at_the_bastion = "[warpgate.example.com]:2222 ssh-ed25519 AAAA";
        // What is said for the bastion and for no other server: nothing is tried there
        // but a key the agent has.
        let a_key_of_the_agents = ["IdentityFile none", "PreferredAuthentications publickey"];
        let on_its_port = [a_key_of_the_agents[0], a_key_of_the_agents[1], "Port 2222"];
        let nothing = Vec::<String>::new();

        // A role is held, and there is no key to log in with at the moment: the bastion is
        // a server of the files all the same, known by its host keys and reached on its
        // port.
        let mut waiting = bastion(2222, &[("staging", None)]);
        waiting.public_key = None;
        waiting.problem = Some("not yet".into());
        let (text, known) = files(std::slice::from_ref(&secrets), Some(&waiting));
        assert_eq!(said_of(&text, "warpgate.example.com"), on_its_port);
        assert_eq!(known, [plain, at_the_bastion]);
        // The other server is as it is without a bastion.
        assert_eq!(said_of(&text, "plain.example.com"), nothing);

        // With a key to log in with, which ProxyBox lists among the keys: the same.
        let ready = bastion(2222, &[("staging", None)]);
        let mut there = target("warpgate.example.com", 2222, "ssh-ed25519 AAAA");
        there.source = "warpgate".into();
        let for_the_bastion = named("warpgate:mk.user.alice.dev", b"bastion", vec![there]);
        let keys = [for_the_bastion, secrets.clone()];
        let (text, known) = files(&keys, Some(&ready));
        assert_eq!(said_of(&text, "warpgate.example.com"), on_its_port);
        assert_eq!(said_of(&text, "plain.example.com"), nothing);
        assert_eq!(known, [plain, at_the_bastion]);
        // And the same where the key is all that says there is a bastion: a ProxyBox that
        // answers nothing about one, or holds no role by now.
        let idle = bastion(2222, &[]);
        for warpgate in [None, Some(&idle)] {
            let (text, known) = files(&keys, warpgate);
            assert_eq!(said_of(&text, "warpgate.example.com"), on_its_port);
            assert_eq!(known, [plain, at_the_bastion]);
        }

        // No role, and no key: there is nothing to log in for, and the bastion is no
        // server of the files.
        let (text, known) = files(std::slice::from_ref(&secrets), Some(&idle));
        assert!(!text.contains("warpgate.example.com"), "{text}");
        assert_eq!(known, [plain]);

        // A server that a key of a set's logs in to is not the bastion for being called
        // like it, or for its set being called so: whatever it takes may be tried there.
        let at_its_host = key(vec![target("warpgate.example.com", 22, "ssh-ed25519 DDDD")]);
        let (text, _) = files(std::slice::from_ref(&at_its_host), None);
        assert_eq!(said_of(&text, "warpgate.example.com"), nothing);
        // Where the bastion's host has such a server on another port, what is said for
        // the bastion is said for the host, which a `Host` is: and no port, there being
        // two.
        let (text, known) = files(std::slice::from_ref(&at_its_host), Some(&waiting));
        assert_eq!(said_of(&text, "warpgate.example.com"), a_key_of_the_agents);
        assert_eq!(
            known,
            ["warpgate.example.com ssh-ed25519 DDDD", at_the_bastion]
        );

        // A bastion whose name cannot stand in a line of its own is left out.
        let mut odd = waiting.clone();
        odd.host = "warpgate.example.com\nHost *".into();
        let (text, known) = files(std::slice::from_ref(&secrets), Some(&odd));
        assert!(!text.contains("warpgate"), "{text}");
        assert_eq!(known, [plain]);
    }

    #[test]
    fn the_keys_are_rendered_with_where_they_log_in() {
        assert_eq!(render(&[]), "no SSH key is held by this environment\n");
        let mut open = target("warpgate.example.com", 2222, "ssh-ed25519 AAAA");
        open.any_client = true;
        open.users.push("deploy".into());
        let text = render(&[key(vec![
            open,
            target("plain.example.com", 22, "ssh-ed25519 CCCC"),
        ])]);
        assert_eq!(
            text,
            format!(
                "user:alice/bastion\n  ssh-ed25519 {} user:alice/bastion\n  ssh -p 2222 <alice:*|deploy>@warpgate.example.com  (set:warpgate, any client)\n  ssh <alice:*>@plain.example.com  (set:warpgate)\n",
                STANDARD.encode(b"blob")
            )
        );
    }

    #[test]
    fn a_key_nobody_made_is_said_with_how_to_make_it() {
        let mut waiting = key(vec![target("plain.example.com", 22, "ssh-ed25519 CCCC")]);
        waiting.public_key = None;
        waiting.secret = "group:infra/bastion".into();
        assert_eq!(
            render(std::slice::from_ref(&waiting)),
            "group:infra/bastion\n  not made yet, so logins fail: its owner runs `mondenkind user ssh-key create bastion --owner group:infra` on their own device, and registers the key it prints at the servers\n  ssh <alice:*>@plain.example.com  (set:warpgate)\n"
        );
        assert!(not_made("user:alice/bastion").contains("create bastion` on"));
        // The agent has nothing to offer for it, but OpenSSH is led to the server all the
        // same, and says the login was denied rather than that it does not know the host.
        assert_eq!(
            identities(std::slice::from_ref(&waiting)),
            [IDENTITIES_ANSWER, 0, 0, 0, 0]
        );
        assert!(
            known_hosts(std::slice::from_ref(&waiting), None)
                .contains("plain.example.com ssh-ed25519 CCCC")
        );
    }

    /// What an environment has at a bastion on `port`: its user, those roles, and the key
    /// its logins are signed with.
    fn bastion(port: u16, roles: &[(&str, Option<&str>)]) -> api::Warpgate {
        api::Warpgate {
            host: "warpgate.example.com".into(),
            port,
            host_keys: vec!["ssh-ed25519 AAAA".into()],
            any_client: false,
            user: "mk.user.alice.dev".into(),
            roles: roles
                .iter()
                .map(|(role, until)| api::WarpgateRole {
                    role: (*role).into(),
                    expires_at: until.map(|at| at.parse().unwrap()),
                    missing: false,
                    // A role that reaches nothing, which is said of it.
                    targets: Some(Vec::new()),
                })
                .collect(),
            public_key: Some("ssh-ed25519 WWWW mk.user.alice.dev".into()),
            problem: None,
        }
    }

    /// A target as ProxyBox tells of one that the environment's user reaches.
    fn reaches(name: &str, description: &str) -> api::WarpgateTarget {
        api::WarpgateTarget {
            name: name.into(),
            description: description.into(),
            login: format!("mk.user.alice.dev:{name}"),
        }
    }

    #[test]
    fn what_there_is_at_the_bastion_is_rendered_with_how_to_log_in() {
        // The roles as Warpgate has them, each with its end where it has one, how a login
        // is written, the targets the roles reach, and the key logins are signed with.
        // Each target is there once, with the command that logs in to it, what is said of
        // it, and the roles that reach it: until the last of those ends, where each has an
        // end. Without a file of the watcher's, the command is under the target's login.
        let at_a_name = key(vec![target("db-1.warpgate", 22, "ssh-ed25519 DDDD")]);
        let roles = [
            ("DB Admins", Some("2026-11-20T12:00:00Z")),
            ("staging", None),
        ];
        let mut ready = bastion(2222, &roles);
        ready.roles[0].targets = Some(vec![reaches("db-1", "the primary"), reaches("db-2", "")]);
        ready.roles[1].targets = Some(vec![
            reaches("app-1", ""),
            reaches("db-1", "the primary"),
            reaches("web-1", ""),
        ]);
        let head = "warpgate at warpgate.example.com:2222\n  user    mk.user.alice.dev\n";
        let login = "  login   ssh -p 2222 'mk.user.alice.dev:<target>'@warpgate.example.com\n";
        let key = "  key     ssh-ed25519 WWWW mk.user.alice.dev\n";
        assert_eq!(
            render_warpgate(&ready, ""),
            format!(
                "{head}  role    \"DB Admins\" until 2026-11-20T12:00:00Z\n  role    \"staging\"\n{login}  target  app-1: ssh -p 2222 'mk.user.alice.dev:app-1'@warpgate.example.com  (by \"staging\")\n  target  db-1: ssh -p 2222 'mk.user.alice.dev:db-1'@warpgate.example.com  (the primary; by \"DB Admins\", \"staging\")\n  target  db-2: ssh -p 2222 'mk.user.alice.dev:db-2'@warpgate.example.com  (by \"DB Admins\" until 2026-11-20T12:00:00Z)\n  target  web-1: ssh -p 2222 'mk.user.alice.dev:web-1'@warpgate.example.com  (by \"staging\")\n{key}"
            )
        );
        // With the file as the watcher writes it, a target is logged in to by the name
        // the file has for it. Here it has one for each but `db-1`, whose name there is a
        // server's, which a key of a set's logs in to: that one stays under its login.
        // `mondenkind ssh` says the same after the keys.
        let written = |keys: &[api::SshKey], warpgate: &api::Warpgate| {
            config(keys, Some(warpgate), Path::new("/s"), Path::new("/k"))
        };
        let beside = std::slice::from_ref(&at_a_name);
        let shown = render_warpgate(&ready, &written(beside, &ready));
        assert_eq!(
            shown,
            format!(
                "{head}  role    \"DB Admins\" until 2026-11-20T12:00:00Z\n  role    \"staging\"\n{login}  target  app-1: ssh app-1.warpgate  (by \"staging\")\n  target  db-1: ssh -p 2222 'mk.user.alice.dev:db-1'@warpgate.example.com  (the primary; by \"DB Admins\", \"staging\")\n  target  db-2: ssh db-2.warpgate  (by \"DB Admins\" until 2026-11-20T12:00:00Z)\n  target  web-1: ssh web-1.warpgate  (by \"staging\")\n{key}"
            )
        );
        let with_the_keys = render_with(beside, Some(&ready), &written(beside, &ready));
        assert!(
            with_the_keys.ends_with(&format!("\n{shown}")),
            "{with_the_keys}"
        );
        // A file from before a role reached what it reaches now has the names it has: a
        // target that came since is under its login until the watcher has looked again.
        let mut before = ready.clone();
        before.roles[1].targets = Some(vec![reaches("app-1", "")]);
        let shown = render_warpgate(&ready, &written(&[], &before));
        let by_their_names = ["app-1", "db-1", "db-2"].map(|name| {
            let line = format!("  target  {name}: ssh {name}.warpgate  (");
            shown.contains(&line)
        });
        assert_eq!(by_their_names, [true; 3], "{shown}");
        let since =
            "  target  web-1: ssh -p 2222 'mk.user.alice.dev:web-1'@warpgate.example.com  (";
        assert!(shown.contains(since), "{shown}");
        // And a name that the file has for another's login is none for this target.
        let mut anothers = ready.clone();
        for role in &mut anothers.roles {
            for target in role.targets.iter_mut().flatten() {
                target.login = format!("mk.user.bob.dev:{}", target.name);
            }
        }
        let shown = render_warpgate(&ready, &written(&[], &anothers));
        assert!(!shown.contains(".warpgate  ("), "{shown}");
        // Two roles that each end: until the later.
        let both_end = [
            ("DB Admins", Some("2026-11-20T12:00:00Z")),
            ("staging", Some("2026-11-20T13:00:00Z")),
        ];
        let mut ending = bastion(2222, &both_end);
        ending.roles[0].targets = Some(vec![reaches("db-1", "")]);
        ending.roles[1].targets = Some(vec![reaches("db-1", "")]);
        assert!(
            render_warpgate(&ending, "").contains(
                "  target  db-1: ssh -p 2222 'mk.user.alice.dev:db-1'@warpgate.example.com  (by \"DB Admins\", \"staging\" until 2026-11-20T13:00:00Z)\n"
            ),
            "{}",
            render_warpgate(&ending, "")
        );

        // On the port SSH has by itself, and for any client. A target that `ssh_config`
        // has no name for, being called what is no name to OpenSSH, is logged in to under
        // the name ProxyBox says, in quotes for the shell; and what is said of a target
        // is said on its line. A target whose login `ssh` takes for none has no
        // command, since none logs in to it, and is said to have none: one with a quote in
        // its name, and one with what is no letter of a line, which no ProxyBox tells of
        // and which is not written to a terminal as it comes all the same.
        let mut plain = bastion(22, &[("staging", None)]);
        plain.any_client = true;
        plain.roles[0].targets = Some(vec![
            api::WarpgateTarget {
                name: "it's".into(),
                description: "two\nlines\u{1b}[31m".into(),
                login: "mk.user.alice.dev:it's".into(),
            },
            api::WarpgateTarget {
                name: "trial#host".into(),
                description: String::new(),
                login: "mk.user.alice.dev#trial#host".into(),
            },
            api::WarpgateTarget {
                name: "two\u{7}bells".into(),
                description: String::new(),
                login: "mk.user.alice.dev:two\u{7}bells".into(),
            },
            api::WarpgateTarget {
                name: "two words".into(),
                description: String::new(),
                login: "mk.user.alice.dev:two words".into(),
            },
        ]);
        assert_eq!(
            render_warpgate(&plain, ""),
            format!(
                "warpgate at warpgate.example.com:22\n  user    mk.user.alice.dev\n  role    \"staging\"\n  login   ssh 'mk.user.alice.dev:<target>'@warpgate.example.com  (any client)\n  target  it's: {NO_COMMAND}  (two lines [31m; by \"staging\")\n  target  trial#host: ssh 'mk.user.alice.dev#trial#host'@warpgate.example.com  (by \"staging\")\n  target  two bells: {NO_COMMAND}  (by \"staging\")\n  target  two words: ssh 'mk.user.alice.dev:two words'@warpgate.example.com  (by \"staging\")\n  key     ssh-ed25519 WWWW mk.user.alice.dev\n"
            )
        );
        assert!(NO_COMMAND.starts_with("no `ssh` command logs in to it"));

        // What a role reaches is said of the role where it reaches nothing over SSH, and
        // where ProxyBox has yet to be told.
        let mut bare = bastion(2222, &roles);
        bare.roles[1].targets = None;
        let nothing = "  (reaches no target over SSH)";
        let not_known = "  (which targets it reaches is not known yet)";
        assert_eq!(
            render_warpgate(&bare, ""),
            format!(
                "{head}  role    \"DB Admins\" until 2026-11-20T12:00:00Z{nothing}\n  role    \"staging\"{not_known}\n{login}{key}"
            )
        );

        // A role the bastion has none called as is said to be that, with or without an
        // end: the environment holds it, and it lets it in to nothing.
        let mut lacking = bastion(2222, &roles);
        lacking.roles[0].missing = true;
        lacking.roles[0].targets = None;
        let lacked =
            "  (Warpgate has no role of this name, so it lets in to nothing: tell the user)";
        assert_eq!(
            render_warpgate(&lacking, ""),
            format!(
                "{head}  role    \"DB Admins\" until 2026-11-20T12:00:00Z{lacked}\n  role    \"staging\"{nothing}\n{login}{key}"
            )
        );
        lacking.roles[0].missing = false;
        lacking.roles[1].missing = true;
        assert_eq!(
            render_warpgate(&lacking, ""),
            format!(
                "{head}  role    \"DB Admins\" until 2026-11-20T12:00:00Z{not_known}\n  role    \"staging\"{lacked}\n{login}{key}"
            )
        );

        // No login is signed now: why, in place of the key; and that much where the
        // answer does not say why. The targets are said all the same.
        let mut waiting = bastion(2222, &[("staging", None)]);
        waiting.public_key = None;
        waiting.problem = Some("ProxyBox has yet to see to it".into());
        waiting.roles[0].targets = Some(vec![reaches("web-1", "")]);
        let told = format!(
            "{head}  role    \"staging\"\n{login}  target  web-1: ssh -p 2222 'mk.user.alice.dev:web-1'@warpgate.example.com  (by \"staging\")\n"
        );
        assert_eq!(
            render_warpgate(&waiting, ""),
            format!("{told}  problem ProxyBox has yet to see to it\n")
        );
        waiting.problem = None;
        assert_eq!(
            render_warpgate(&waiting, ""),
            format!("{told}  problem no login is signed at the moment\n")
        );

        // No role: nothing to log in for, and what to do about that.
        let mut idle = bastion(2222, &[]);
        idle.public_key = None;
        assert_eq!(
            render_warpgate(&idle, ""),
            format!(
                "{head}  no role is held there, so there is nothing to log in for; ask for a permission set that gives one (`mondenkind status` lists them)\n"
            )
        );
    }

    /// What follows `mk.user.alice.dev:` in a login, and whether a command is printed for
    /// the login: which is whether `ssh` took it on its command line, as OpenSSH 9.6p1
    /// did in Ubuntu's build of it (3ubuntu13.20), asked with `ssh -G`. Other builds of
    /// 9.6 and later take `$` and a `\` that is not last; none was seen to take what this
    /// one refuses. With one exception, the `%`: this one takes it as a letter, and 10.0
    /// reads a token to expand there.
    const TRIED_ON_SSH: [(&str, bool); 33] = [
        ("db-1", true),
        ("trial#host", true),
        ("two words", true),
        ("dash-inside", true),
        ("at@sign", true),
        ("per%cent", false),
        ("star*", true),
        ("quest?ion", true),
        ("bang!", true),
        ("tilde~", true),
        ("equals=sign", true),
        ("comma,", true),
        ("slash/es", true),
        ("日本語", true),
        ("[brackets]", true),
        ("colon:inside", true),
        ("it's", false),
        ("say \"hi\"", false),
        ("back`tick", false),
        ("semi;colon", false),
        ("amp&ersand", false),
        ("less<than", false),
        ("more>than", false),
        ("pi|pe", false),
        ("par(en", false),
        ("par)en", false),
        ("bra{ce", false),
        ("bra}ce", false),
        ("blank -dash", false),
        ("trailing\\", false),
        ("back\\slash", false),
        ("dollar$sign", false),
        ("tab\t-dash", false),
    ];

    #[test]
    fn a_login_is_one_for_a_command_where_ssh_takes_it_on_its_command_line() {
        for (target, taken) in TRIED_ON_SSH {
            let login = format!("mk.user.alice.dev:{target}");
            assert_eq!(ssh_takes(&login), taken, "{login}");
        }
        // What is no letter of a line, which later releases refuse where this one may
        // not; a dash first, which no login of an environment's user has; and no name at
        // all, at which `ssh` says how it is to be used.
        for refused in [
            "mk.user.alice.dev:two\nlines",
            "mk.user.alice.dev:a\tb",
            "mk.user.alice.dev:bell\u{7}",
            "-oProxyCommand=x",
            "",
        ] {
            assert!(!ssh_takes(refused), "{refused:?}");
        }
        // The other form of a login, and one that names no target.
        assert!(ssh_takes("mk.user.alice.dev#trial#host"));
        assert!(ssh_takes("mk.user.alice.dev"));
    }

    /// Holds [`ssh_takes`] against the `ssh` of this machine: no login it would print a
    /// command for is one that `ssh` refuses. Run with
    /// `cargo test -p mondenkind-cli the_ssh_of_this_machine -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs OpenSSH's ssh"]
    fn what_a_command_is_printed_for_is_taken_by_the_ssh_of_this_machine() {
        let mut stricter = Vec::new();
        for (target, _) in TRIED_ON_SSH {
            let login = format!("mk.user.alice.dev:{target}");
            let asked = std::process::Command::new("ssh")
                .args(["-F", "/dev/null", "-G", &format!("{login}@localhost")])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            let taken = asked.status.success();
            assert!(
                taken || !ssh_takes(&login),
                "{login}: {}",
                String::from_utf8_lossy(&asked.stderr)
            );
            if taken && !ssh_takes(&login) {
                stricter.push(login);
            }
        }
        println!("taken by this `ssh`, and given no command all the same: {stricter:?}");
    }

    /// What a target is called, and whether `ssh_config` has a name for it.
    const NAMED: &[(&str, bool)] = &[
        ("db-1", true),
        ("DB-1", true),
        ("db_2", true),
        ("db.internal", true),
        ("9lives", true),
        ("a", true),
        ("x.warpgate", true),
        ("a..b", true),
        ("dash-last-", true),
        ("", false),
        ("-dash-first", false),
        (".dot-first", false),
        ("_underscore-first", false),
        ("two words", false),
        ("trial#host", false),
        ("it's", false),
        ("say\"hi\"", false),
        ("back`tick", false),
        ("star*", false),
        ("quest?ion", false),
        ("!bang-first", false),
        ("bang!", false),
        ("at@sign", false),
        ("colon:inside", false),
        ("slash/es", false),
        ("back\\slash", false),
        ("per%cent", false),
        ("dollar$sign", false),
        ("semi;colon", false),
        ("comma,", false),
        ("tilde~", false),
        ("equals=sign", false),
        ("[brackets]", false),
        ("par(en)", false),
        ("日本語", false),
        ("café", false),
        ("tab\there", false),
        ("two\nlines", false),
    ];

    #[test]
    fn a_target_has_a_name_in_the_files_where_what_it_is_called_is_a_name_to_openssh() {
        for (name, named) in NAMED {
            let alias = alias_of(&reaches(name, ""));
            let expected = named.then(|| format!("{name}.warpgate"));
            assert_eq!(alias, expected, "{name:?}");
        }
        // No name is longer than a host's is: 253 letters, with its ending.
        let longest = "a".repeat(253 - ".warpgate".len());
        let alias = alias_of(&reaches(&longest, ""));
        assert_eq!(alias.map(|alias| alias.len()), Some(253));
        assert_eq!(alias_of(&reaches(&format!("{longest}a"), "")), None);

        // The login is the `User` of the name, and has to be one that every OpenSSH reads
        // there as it stands. With a blank it is, in the quotes it is written in. With a
        // `%`, which the releases from 10.0 on expand there, it is not; nor with what
        // `ssh` takes in no login; nor is none at all.
        let under = |login: &str| api::WarpgateTarget {
            login: login.into(),
            ..reaches("db-1", "")
        };
        assert_eq!(
            alias_of(&under("mk.user two:db-1")),
            Some("db-1.warpgate".to_owned())
        );
        for login in [
            "mk.user.alice.dev:%h",
            "100%",
            "mk.user.alice.dev:db-1\"\n  ProxyCommand x",
            "mk.user.alice.dev:${HOME}",
            "it's",
            "-l",
            "",
        ] {
            assert_eq!(alias_of(&under(login)), None, "{login:?}");
        }
    }

    #[test]
    fn a_name_is_written_where_the_file_has_it_alone_on_a_line_for_the_login() {
        let written = "# what the file says of itself\n\nHost db-1.warpgate\n  HostName warpgate.example.com\n  Port 2222\n  User \"mk.user.alice.dev:db-1\"\n\nHost db-2.warpgate another\n  User \"mk.user.alice.dev:db-2\"\n\nHost db-3.warpgate.example.com\n  User \"mk.user.alice.dev:db-3\"\n\nHost db-4.warpgate\n  Port 2222\n";
        assert!(is_written(
            written,
            "db-1.warpgate",
            "mk.user.alice.dev:db-1"
        ));
        for (alias, login) in [
            // Another's login, and the login that stands under another name.
            ("db-1.warpgate", "mk.user.bob.dev:db-1"),
            ("db-1.warpgate", "mk.user.alice.dev:db-2"),
            // A name among others on its line, and one that goes on.
            ("db-2.warpgate", "mk.user.alice.dev:db-2"),
            ("db-3.warpgate", "mk.user.alice.dev:db-3"),
            // A name without a login under it, as a server of the files has it.
            ("db-4.warpgate", "mk.user.alice.dev:db-4"),
            // A name the file does not have.
            ("db-5.warpgate", "mk.user.alice.dev:db-5"),
        ] {
            assert!(!is_written(written, alias, login), "{alias} {login}");
        }
        assert!(!is_written("", "db-1.warpgate", "mk.user.alice.dev:db-1"));
    }

    #[test]
    fn each_target_the_roles_reach_has_a_name_of_its_own_in_the_files() {
        let written = |keys: &[api::SshKey], warpgate: &api::Warpgate| {
            config(keys, Some(warpgate), Path::new("/s"), Path::new("/k"))
        };
        // The names of the file, in its order.
        let names = |text: &str| -> Vec<String> {
            let names = text.lines().filter_map(|line| line.strip_prefix("Host "));
            names.map(str::to_owned).collect()
        };
        // What is said under the name of a target beyond what is said under every name:
        // what is said for the bastion, then where the bastion is, and the login.
        let leads = |host: &str, port: u16, login: &str| {
            vec![
                "IdentityFile none".to_owned(),
                "PreferredAuthentications publickey".to_owned(),
                format!("HostName {host}"),
                format!("Port {port}"),
                format!("User \"{login}\""),
            ]
        };
        let the_bastion = "warpgate.example.com";
        let a_key_of_the_agents = ["IdentityFile none", "PreferredAuthentications publickey"];
        let on_its_port = [a_key_of_the_agents[0], a_key_of_the_agents[1], "Port 2222"];
        let nothing = Vec::<String>::new();

        // Two roles; a target that both reach is there once. The names come after the
        // servers, in the order of what the targets are called, and are said to be what
        // they are before the first of them.
        let roles = [
            ("DB Admins", Some("2026-11-20T12:00:00Z")),
            ("staging", None),
        ];
        let mut ready = bastion(2222, &roles);
        ready.roles[0].targets = Some(vec![
            reaches("db-1", "the primary"),
            reaches("db_2.internal", ""),
        ]);
        ready.roles[1].targets = Some(vec![reaches("App-1", ""), reaches("db-1", "the primary")]);
        let secrets = key(vec![target("plain.example.com", 22, "ssh-ed25519 CCCC")]);
        let keys = std::slice::from_ref(&secrets);
        let text = written(keys, &ready);
        assert_eq!(
            names(&text),
            [
                "plain.example.com",
                the_bastion,
                "App-1.warpgate",
                "db-1.warpgate",
                "db_2.internal.warpgate"
            ]
        );
        for name in ["App-1", "db-1", "db_2.internal"] {
            assert_eq!(
                said_of(&text, &format!("{name}.warpgate")),
                leads(the_bastion, 2222, &format!("mk.user.alice.dev:{name}"))
            );
        }
        assert_eq!(text.matches(THE_TARGETS).count(), 1, "{text}");
        let first = format!("  Port 2222\n{THE_TARGETS}\nHost App-1.warpgate\n");
        assert!(text.contains(&first), "{text}");
        // The servers are as they are without the targets, the bastion among them, and so
        // are the host keys: under the name of a target `ssh` is with the bastion, which
        // it knows by the bastion's own name.
        assert_eq!(said_of(&text, "plain.example.com"), nothing);
        assert_eq!(said_of(&text, the_bastion), on_its_port);
        let reaching_nothing = bastion(2222, &roles);
        assert!(
            text.starts_with(&written(keys, &reaching_nothing)),
            "{text}"
        );
        assert_eq!(
            known_hosts(keys, Some(&ready)),
            known_hosts(keys, Some(&reaching_nothing))
        );

        // Without a key to log in with at the moment, the names are there as the bastion
        // is.
        let mut waiting = ready.clone();
        waiting.public_key = None;
        waiting.problem = Some("not yet".into());
        assert_eq!(written(keys, &waiting), text);

        // On the port SSH has by itself, the port is said all the same under the name of
        // a target, where it is not said for the bastion: without it, the name would lead
        // where another line of the account's configuration says.
        let mut plain = bastion(22, &[("staging", None)]);
        plain.roles[0].targets = Some(vec![reaches("web-1", "")]);
        let text = written(&[], &plain);
        assert_eq!(
            said_of(&text, "web-1.warpgate"),
            leads(the_bastion, 22, "mk.user.alice.dev:web-1")
        );
        assert_eq!(said_of(&text, the_bastion), a_key_of_the_agents);

        // A role that reaches nothing, and one of which nobody can say what it reaches:
        // no names, and nothing said of any.
        let mut bare = bastion(2222, &roles);
        bare.roles[1].targets = None;
        let text = written(&[], &bare);
        assert_eq!(names(&text), [the_bastion]);
        assert!(!text.contains(THE_TARGETS), "{text}");

        // A target called what is no name to OpenSSH has none, and the others have
        // theirs; where none has one, nothing is said of any.
        let mut odd = bastion(2222, &[("staging", None)]);
        odd.roles[0].targets = Some(vec![
            reaches("it's", ""),
            reaches("trial#host", ""),
            reaches("two words", ""),
            reaches("web-1", ""),
        ]);
        assert_eq!(names(&written(&[], &odd)), [the_bastion, "web-1.warpgate"]);
        odd.roles[0].targets.as_mut().unwrap().pop();
        let text = written(&[], &odd);
        assert_eq!(names(&text), [the_bastion]);
        assert!(!text.contains(THE_TARGETS), "{text}");

        // A name that a server of the files is called is the server's, and no target's:
        // a server that a key of a set's logs in to, which is as it is without the target,
        let at_a_name = key(vec![target("db-1.warpgate", 22, "ssh-ed25519 DDDD")]);
        let text = written(std::slice::from_ref(&at_a_name), &ready);
        assert_eq!(
            names(&text),
            [
                "db-1.warpgate",
                the_bastion,
                "App-1.warpgate",
                "db_2.internal.warpgate"
            ]
        );
        assert_eq!(said_of(&text, "db-1.warpgate"), nothing);
        // and the bastion itself, which the other names lead to.
        let mut called_so = ready.clone();
        called_so.host = "db-1.warpgate".into();
        let text = written(&[], &called_so);
        assert_eq!(
            names(&text),
            ["db-1.warpgate", "App-1.warpgate", "db_2.internal.warpgate"]
        );
        assert_eq!(said_of(&text, "db-1.warpgate"), on_its_port);
        assert_eq!(
            said_of(&text, "App-1.warpgate"),
            leads("db-1.warpgate", 2222, "mk.user.alice.dev:App-1")
        );

        // Where the bastion's own name is none to write after `HostName`, no target has a
        // name. The bastion is a server of the files as far as its name stands in a line.
        let mut numbered = ready.clone();
        numbered.host = "fe80::1%eth0".into();
        assert_eq!(names(&written(&[], &numbered)), ["fe80::1%eth0"]);

        // A login is written as ProxyBox says it, in quotes; and one that not every
        // OpenSSH would read alike from the file is written for no name.
        let under = |login: &str| api::WarpgateTarget {
            login: login.into(),
            ..reaches("db-1", "")
        };
        let mut told = bastion(2222, &[("staging", None)]);
        told.roles[0].targets = Some(vec![under("mk.user two#db-1")]);
        assert_eq!(
            said_of(&written(&[], &told), "db-1.warpgate"),
            leads(the_bastion, 2222, "mk.user two#db-1")
        );
        told.roles[0].targets = Some(vec![under("mk.user.alice.dev:db-1\"\n  ProxyCommand x")]);
        let text = written(&[], &told);
        assert_eq!(names(&text), [the_bastion]);
        assert!(!text.contains("ProxyCommand"), "{text}");
    }

    /// Holds the names of the targets against the `ssh` of this machine: under each name
    /// the files give a target, `ssh` goes to the bastion under the target's login, asks
    /// the agent and knows the bastion by the written host keys, whatever the account's
    /// own configuration says after ours. Run with
    /// `cargo test -p mondenkind-cli the_ssh_of_this_machine -- --ignored --nocapture`.
    #[test]
    #[ignore = "needs OpenSSH's ssh"]
    fn under_the_name_of_a_target_the_ssh_of_this_machine_goes_to_the_bastion() {
        let mut ready = bastion(2222, &[("staging", None)]);
        let called = NAMED.iter().filter(|(name, _)| !name.is_empty());
        ready.roles[0].targets = Some(called.map(|(name, _)| reaches(name, "")).collect());
        let dir = std::env::temp_dir().join(format!("mondenkind-ssh-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config");
        let ours = config(&[], Some(&ready), Path::new("/s"), Path::new("/k"));
        let the_accounts = "\nHost *\n  User somebody\n  Port 2200\n";
        std::fs::write(&path, format!("{ours}{the_accounts}")).unwrap();
        let says = |host: &str| {
            let asked = std::process::Command::new("ssh")
                .arg("-F")
                .arg(&path)
                .args(["-G", host])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(
                asked.status.success(),
                "{host}: {}",
                String::from_utf8_lossy(&asked.stderr)
            );
            String::from_utf8(asked.stdout).unwrap()
        };
        let has = |said: &str, line: &str| said.lines().any(|said| said == line);
        let mut named = 0;
        for (name, _) in NAMED {
            let Some(alias) = alias_of(&reaches(name, "")) else {
                continue;
            };
            let said = says(&alias);
            for line in [
                "hostname warpgate.example.com".to_owned(),
                "port 2222".to_owned(),
                format!("user mk.user.alice.dev:{name}"),
                "identityagent /s".to_owned(),
                "userknownhostsfile /k".to_owned(),
                "stricthostkeychecking true".to_owned(),
                "preferredauthentications publickey".to_owned(),
                "identityfile none".to_owned(),
            ] {
                assert!(has(&said, &line), "{alias}: no {line:?} in\n{said}");
            }
            named += 1;
        }
        assert!(named > 0);
        // The bastion under its own name is under no login of ours, and a host that
        // nothing of ours names goes by the account's own lines: a name in other capitals
        // is such a host.
        let said = says("warpgate.example.com");
        assert!(
            has(&said, "user somebody") && has(&said, "port 2222"),
            "{said}"
        );
        let said = says("db-1.WARPGATE");
        assert!(
            has(&said, "user somebody") && has(&said, "port 2200"),
            "{said}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
        println!(
            "{named} names of targets, each leading this `ssh` to the bastion under the target's login"
        );
    }

    #[test]
    fn the_bastion_comes_after_the_keys_and_its_key_is_said_with_it_alone() {
        let secrets = key(vec![target("plain.example.com", 22, "ssh-ed25519 CCCC")]);
        let ready = bastion(2222, &[("staging", None)]);
        // The key for the bastion as it is among the keys, while logins are signed.
        let its_key = api::SshKey {
            secret: "warpgate:mk.user.alice.dev".into(),
            public_key: ready.public_key.clone(),
            targets: vec![target("warpgate.example.com", 2222, "ssh-ed25519 AAAA")],
        };
        let keys = [its_key.clone(), secrets.clone()];

        // Where ProxyBox keeps no users at a bastion, the keys are all there is to say.
        assert_eq!(render_with(&keys, None, ""), render(&keys));
        assert_eq!(
            render_with(&[], None, ""),
            "no SSH key is held by this environment\n"
        );
        // Where it does: the other keys, then the bastion, with its key said once.
        assert_eq!(
            render_with(&keys, Some(&ready), ""),
            format!(
                "{}\n{}",
                render(std::slice::from_ref(&secrets)),
                render_warpgate(&ready, "")
            )
        );
        // The bastion alone, where its key is the only one or there is none at all.
        assert_eq!(
            render_with(std::slice::from_ref(&its_key), Some(&ready), ""),
            render_warpgate(&ready, "")
        );
        let mut waiting = bastion(2222, &[("staging", None)]);
        waiting.public_key = None;
        waiting.problem = Some("not yet".into());
        assert_eq!(
            render_with(&[], Some(&waiting), ""),
            render_warpgate(&waiting, "")
        );
        // A key nobody made has no public half either, and is no key of the bastion's.
        let mut unmade = secrets.clone();
        unmade.public_key = None;
        let text = render_with(std::slice::from_ref(&unmade), Some(&waiting), "");
        assert!(
            text.starts_with("user:alice/bastion\n  not made yet"),
            "{text}"
        );
        assert!(text.ends_with(&render_warpgate(&waiting, "")), "{text}");
    }

    #[tokio::test]
    async fn the_agent_answers_a_client_with_the_keys_for_the_server_it_named() {
        let at = |host: &str, blob: &[u8]| {
            let host_key = format!("ssh-ed25519 {}", STANDARD.encode(blob));
            target(host, 22, &host_key)
        };
        let keys = [
            named(
                "user:alice/one",
                b"one",
                vec![at("a.example.com", b"host-a")],
            ),
            named(
                "user:alice/two",
                b"two",
                vec![at("b.example.com", b"host-b")],
            ),
        ];
        // A ProxyBox that lists those keys, and an SSH client's connection to the agent.
        let listed = serde_json::to_string(&keys).unwrap();
        let client = crate::client::tests::answering("200 OK", listed).await;
        let (mut ssh, agent) = UnixStream::pair().unwrap();
        tokio::spawn(async move { converse(&client, agent).await });
        async fn ask(ssh: &mut UnixStream, message: &[u8]) -> Vec<u8> {
            ssh.write_u32(message.len() as u32).await.unwrap();
            ssh.write_all(message).await.unwrap();
            let mut answer = vec![0; ssh.read_u32().await.unwrap() as usize];
            ssh.read_exact(&mut answer).await.unwrap();
            answer
        }

        // Asked which keys there are before it is told anything: every key.
        let which_keys = [REQUEST_IDENTITIES];
        assert_eq!(
            told(&ask(&mut ssh, &which_keys).await),
            ["user:alice/one", "user:alice/two"]
        );
        // Told which server the session is with, as OpenSSH tells it, and asked again: the
        // key that logs in there. And so for the server after.
        let with_b = bind(b"host-b", b"a-session", false);
        assert_eq!(ask(&mut ssh, &with_b).await, [SUCCESS]);
        assert_eq!(told(&ask(&mut ssh, &which_keys).await), ["user:alice/two"]);
        let with_a = bind(b"host-a", b"another-session", false);
        assert_eq!(ask(&mut ssh, &with_a).await, [SUCCESS]);
        assert_eq!(told(&ask(&mut ssh, &which_keys).await), ["user:alice/one"]);
    }

    #[tokio::test]
    async fn a_socket_nobody_answers_at_is_taken_over_and_a_live_one_is_not() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mondenkind-ssh-{}", uuid::Uuid::new_v4()));
        let path = dir.join("run").join(SOCKET_NAME);
        let first = listen(&path).await.unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        assert!(matches!(listen(&path).await, Err(AgentError::InUse { .. })));
        // Left behind by an agent that stopped: the file is there, nobody answers.
        drop(first);
        assert!(path.exists());
        // Another test starting a process holds a copy of the socket until it runs.
        let mut tries = 0;
        let second = loop {
            match listen(&path).await {
                Ok(listener) => break listener,
                Err(AgentError::InUse { .. }) if tries < 100 => tries += 1,
                Err(error) => panic!("{error}"),
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        let (stream, _) = tokio::join!(UnixStream::connect(&path), second.accept());
        assert!(is_mine(&stream.unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
