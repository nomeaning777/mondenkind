//! SSH with keys ProxyBox holds: an agent for the SSH clients of this environment, and the
//! files that lead OpenSSH to it.
//!
//! The agent has no key. Asked which keys there are, it answers with the public halves
//! ProxyBox lists (`GET /v1/ssh`); asked to sign, it passes the request on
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

/// The answer to "which keys are there": each key ProxyBox lists, named by its secret.
fn identities(keys: &[api::SshKey]) -> Vec<u8> {
    let keys: Vec<(Vec<u8>, &str)> = keys
        .iter()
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
                Ok(keys) => identities(&keys),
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

/// Each server once, with its port: a server named on two ports is two.
fn servers(keys: &[api::SshKey]) -> Vec<(&str, u16)> {
    let mut servers: Vec<(&str, u16)> = keys
        .iter()
        .flat_map(|key| &key.targets)
        .filter(|target| is_plain(&target.host) && !target.host.contains(char::is_whitespace))
        .map(|target| (target.host.as_str(), target.port))
        .collect();
    servers.sort();
    servers.dedup();
    servers
}

/// `ssh_known_hosts`: the host keys the sets say each server has.
pub fn known_hosts(keys: &[api::SshKey]) -> String {
    let mut lines: Vec<String> = Vec::new();
    for (host, port) in servers(keys) {
        let name = match port {
            22 => host.to_owned(),
            port => format!("[{host}]:{port}"),
        };
        for target in keys.iter().flat_map(|key| &key.targets) {
            if (target.host.as_str(), target.port) != (host, port) {
                continue;
            }
            for host_key in target.host_keys.iter().filter(|key| is_plain(key)) {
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

/// `ssh_config`: for each server, the agent to ask and the host keys to know it by, and
/// nothing else is trusted for it. The port is given where the server has one alone that
/// is not 22, so that `ssh user@host` reaches it.
pub fn config(keys: &[api::SshKey], socket: &Path, known_hosts: &Path) -> String {
    let servers = servers(keys);
    let mut text = String::from(
        "# Written by `mondenkind watch`: the servers an SSH key ProxyBox holds logs in to, as this\n# environment's permission sets say. The key stays with ProxyBox; the agent asks it to sign.\n",
    );
    let mut hosts: Vec<&str> = servers.iter().map(|(host, _)| *host).collect();
    hosts.dedup();
    for host in hosts {
        let ports: Vec<u16> = servers
            .iter()
            .filter(|(name, _)| *name == host)
            .map(|(_, port)| *port)
            .collect();
        text.push_str(&format!(
            "\nHost {host}\n  IdentityAgent \"{}\"\n  UserKnownHostsFile \"{}\"\n{ONLY_THESE_KEYS}",
            socket.display(),
            known_hosts.display()
        ));
        if let [port] = ports[..]
            && port != 22
        {
            text.push_str(&format!("  Port {port}\n"));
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
            // Not a line of its own: left out.
            target("bad.example.com\nHost *", 22, "ssh-ed25519 FFFF"),
        ])];
        assert_eq!(
            known_hosts(&keys)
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
                block("warpgate.example.com", "  Port 2222\n"),
            )
        );
        assert!(!config(&[], Path::new("/s"), Path::new("/k")).contains("Host "));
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
            known_hosts(std::slice::from_ref(&waiting))
                .contains("plain.example.com ssh-ed25519 CCCC")
        );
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
