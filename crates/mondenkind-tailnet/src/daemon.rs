//! The tsnet backend: nodes live in `mondenkind-tailnetd`, a Go process built on Tailscale's
//! own tsnet, which ProxyBox starts as its child and talks to over Unix sockets:
//!
//! - `control.sock`: HTTP/1.1 with JSON bodies, for joining and leaving nodes, listening on
//!   ports, and asking who is at an address or which names the tailnet's DNS takes care of.
//! - `dial.sock`: one connection per dial, headed by a line of JSON, then the bytes.
//! - `inbound.sock`, ProxyBox's own: the daemon connects once per connection a node
//!   accepted, says in a line of JSON which node and port it is for and whom it is from,
//!   and relays the bytes once ProxyBox has taken it.
//!
//! The daemon is supervised here: when it exits it is started again, the nodes are joined
//! again (their keys are in its state directory, so they come back as themselves) and the
//! ports are listened on again. While it is down the tailnet is simply out of reach; the
//! rest of ProxyBox goes on. The other side is `cmd/mondenkind-tailnetd` and
//! `internal/tailnetd` at the root of the repository.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::{Child, ChildStderr, Command};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::{
    ExitNodeState, Listener, Node, NodeConfig, Peer, Stream, Tailnet, TailnetError, Target,
};

/// How the daemon is started.
#[derive(Clone, Debug)]
pub struct Launch {
    /// The daemon's binary; a bare name is looked up on PATH.
    pub binary: PathBuf,
    /// Where the sockets live. Short: a Unix socket path is at most 108 bytes.
    pub socket_dir: PathBuf,
    /// Where the nodes keep their keys, one directory per node.
    pub state_dir: PathBuf,
    /// Whether what tsnet itself logs is forwarded, at debug level.
    pub verbose: bool,
    /// The nodes' tunnel MTU; tsnet's default, 1280, when `None`. Packets on the wire are
    /// 60 bytes larger, and a network on the way that carries less drops them.
    pub mtu: Option<u16>,
}

/// How long the daemon has to answer `/health` after it was started.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(20);
/// How long a control call may take; a join waits for the node to be running.
const CALL_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the other side has to send its header line.
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a dial may take before it is given up: a little more than the daemon's own.
const DIAL_TIMEOUT: Duration = Duration::from_secs(75);
/// Longest header line accepted.
const MAX_HEADER: usize = 4096;
/// Seconds between restarts, growing while the daemon keeps failing.
const RESTART_BACKOFF: [u64; 5] = [1, 2, 5, 10, 30];
/// Connections a listener may have waiting before the daemon is made to wait.
const LISTEN_QUEUE: usize = 64;

/// ProxyBox's side of the daemon: a handle, cheap to clone.
#[derive(Clone)]
pub struct Daemon {
    inner: Arc<Inner>,
}

struct Inner {
    control: PathBuf,
    dial: PathBuf,
    inbound: PathBuf,
    state: Mutex<State>,
}

/// What is re-established after the daemon restarts.
#[derive(Default)]
struct State {
    /// Nodes joined, by hostname, with what they were joined with (never the auth key).
    nodes: BTreeMap<String, JoinRequest>,
    /// Where connections to (node, port) are handed.
    listeners: HashMap<(String, u16), mpsc::Sender<Accepted>>,
    /// Of each egress node, whether the daemon that runs now joined it as one
    /// ([`EgressJoin`]): a daemon that does not know exit nodes joins an egress node as an
    /// ordinary one, and says nothing of one.
    egress: HashMap<String, Arc<AtomicU8>>,
}

/// Whether the daemon that runs now joined an egress node as one: what it answered the join
/// with says. Kept as an `AtomicU8` that the node's handles share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum EgressJoin {
    /// Not by the daemon that runs now: the one that did has exited, and this one has not
    /// joined the node back yet, or could not.
    Unconfirmed = 0,
    /// As an egress node: it said how the exit node stands.
    Confirmed = 1,
    /// As an ordinary node: it said nothing of an exit node, and would resolve and dial for
    /// the node over the host's network.
    Ordinary = 2,
}

impl EgressJoin {
    fn of(flag: &AtomicU8) -> Self {
        match flag.load(Ordering::SeqCst) {
            1 => Self::Confirmed,
            2 => Self::Ordinary,
            _ => Self::Unconfirmed,
        }
    }
}

type Accepted = (Stream, SocketAddr);

// The wire, as internal/tailnetd defines it.

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct JoinRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_key: Option<String>,
    ephemeral: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    udp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    static_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_node: Option<ExitNodeRequest>,
    /// The tags an environment's node is to carry and no others ([`NodeConfig::exact_tags`]):
    /// one that comes back as itself carrying others is logged out by the daemon, and the
    /// join answers not authorized, so that a key for these is minted; one that is up
    /// carrying others is refused. None for any other node, which comes back as it is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
}

impl JoinRequest {
    /// How `config` joins, with `auth_key` if there is one.
    fn of(config: &NodeConfig, auth_key: Option<String>) -> Self {
        Self {
            auth_key,
            ephemeral: config.ephemeral,
            control_url: config.control_url.as_ref().map(ToString::to_string),
            udp_port: config.udp_port,
            static_endpoints: config
                .static_endpoints
                .iter()
                .map(ToString::to_string)
                .collect(),
            exit_node: config.exit_node.as_ref().map(|exit| ExitNodeRequest {
                name: exit.name.clone(),
                tag: exit.tag.clone(),
            }),
            tags: if config.exact_tags {
                config.tags.clone()
            } else {
                Vec::new()
            },
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ExitNodeRequest {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NodeStatus {
    state: String,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
    #[serde(default)]
    exit_node: Option<ExitNodeStatus>,
}

#[derive(Debug, Deserialize)]
struct ExitNodeStatus {
    up: bool,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    fqdn: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Resolved {
    addresses: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    error: String,
    message: String,
    #[serde(default)]
    auth_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PeerInfo {
    node: PeerNode,
    #[serde(default)]
    user: Option<PeerUser>,
}

#[derive(Debug, Deserialize)]
struct PeerNode {
    hostname: String,
    #[serde(default)]
    fqdn: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    ipv6: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PeerUser {
    login: String,
}

#[derive(Debug, Deserialize)]
struct Suffixes {
    suffixes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DialHeader<'a> {
    node: &'a str,
    target: &'a str,
}

#[derive(Debug, Deserialize)]
struct InboundHeader {
    node: String,
    port: u16,
    peer: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StreamReply {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

impl StreamReply {
    fn ok() -> Self {
        Self {
            ok: true,
            ..Self::default()
        }
    }

    fn refused(code: &str, message: String) -> Self {
        Self {
            ok: false,
            error: Some(code.to_owned()),
            message: Some(message),
        }
    }
}

fn backend(error: impl std::fmt::Display) -> TailnetError {
    TailnetError::Backend(format!("tailnet daemon: {error}"))
}

impl Daemon {
    /// Starts the daemon and keeps it running. Returns once it answers.
    pub async fn spawn(launch: Launch) -> Result<Self, TailnetError> {
        make_private_dir(&launch.socket_dir)?;
        make_private_dir(&launch.state_dir)?;
        let daemon = Self::at(&launch.socket_dir);
        let listener = daemon.bind_inbound()?;
        tokio::spawn(serve_inbound(daemon.inner.clone(), listener));
        let child = start_child(&launch)?;
        daemon.wait_healthy().await?;
        tokio::spawn(supervise(daemon.clone(), launch, child));
        Ok(daemon)
    }

    /// Uses a daemon somebody else runs (a sidecar container, a systemd unit), whose
    /// sockets are in `socket_dir` and whose `--inbound-socket` is `inbound.sock` there.
    pub async fn connect(socket_dir: &Path) -> Result<Self, TailnetError> {
        make_private_dir(socket_dir)?;
        let daemon = Self::at(socket_dir);
        let listener = daemon.bind_inbound()?;
        tokio::spawn(serve_inbound(daemon.inner.clone(), listener));
        daemon.wait_healthy().await?;
        Ok(daemon)
    }

    fn at(socket_dir: &Path) -> Self {
        Self {
            inner: Arc::new(Inner {
                control: socket_dir.join("control.sock"),
                dial: socket_dir.join("dial.sock"),
                inbound: socket_dir.join("inbound.sock"),
                state: Mutex::new(State::default()),
            }),
        }
    }

    /// The daemon's sockets, for the record.
    pub fn socket_dir(&self) -> &Path {
        self.inner.control.parent().unwrap_or(Path::new("."))
    }

    fn bind_inbound(&self) -> Result<UnixListener, TailnetError> {
        let path = &self.inner.inbound;
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(backend(format!(
                    "removing stale {}: {error}",
                    path.display()
                )));
            }
        }
        let listener = UnixListener::bind(path)
            .map_err(|error| backend(format!("listening on {}: {error}", path.display())))?;
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .map_err(|error| backend(format!("chmod {}: {error}", path.display())))?;
        Ok(listener)
    }

    async fn wait_healthy(&self) -> Result<(), TailnetError> {
        let deadline = Instant::now() + HEALTH_TIMEOUT;
        loop {
            if let Ok((status, _)) = self.call::<()>(Method::GET, "/health", None).await
                && status.is_success()
            {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(backend("did not answer in time"));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// One control call: the status and the body.
    async fn call<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<(StatusCode, Bytes), TailnetError> {
        let call = async {
            let stream = UnixStream::connect(&self.inner.control)
                .await
                .map_err(backend)?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(backend)?;
            tokio::spawn(async move {
                if let Err(error) = connection.await {
                    debug!(%error, "control connection ended");
                }
            });
            let body = match body {
                Some(body) => Bytes::from(serde_json::to_vec(body).map_err(backend)?),
                None => Bytes::new(),
            };
            let request = http::Request::builder()
                .method(method)
                .uri(path)
                .header(http::header::HOST, "tailnetd")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(body))
                .map_err(backend)?;
            let response = sender.send_request(request).await.map_err(backend)?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(backend)?
                .to_bytes();
            Ok::<_, TailnetError>((status, bytes))
        };
        tokio::time::timeout(CALL_TIMEOUT, call)
            .await
            .map_err(|_elapsed| backend(format!("{path}: no answer in time")))?
    }

    /// A control call whose success is a JSON body.
    async fn call_json<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        context: &str,
    ) -> Result<T, TailnetError> {
        let (status, bytes) = self.call(method, path, body).await?;
        if !status.is_success() {
            return Err(error_from(status, &bytes, context));
        }
        serde_json::from_slice(&bytes)
            .map_err(|error| backend(format!("{context}: malformed answer: {error}")))
    }

    async fn put_node(
        &self,
        hostname: &str,
        request: &JoinRequest,
    ) -> Result<NodeStatus, TailnetError> {
        self.call_json(
            Method::PUT,
            &format!("/nodes/{hostname}"),
            Some(request),
            &format!("joining {hostname}"),
        )
        .await
    }

    async fn put_listen(&self, hostname: &str, port: u16) -> Result<(), TailnetError> {
        let (status, bytes) = self
            .call::<()>(
                Method::PUT,
                &format!("/nodes/{hostname}/listen/{port}"),
                None,
            )
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(error_from(
                status,
                &bytes,
                &format!("listening on {hostname}:{port}"),
            ))
        }
    }

    /// Stops listening on the port; the listener's channel is gone already.
    fn unlisten_later(&self, hostname: String, port: u16) {
        self.inner
            .state
            .lock()
            .unwrap()
            .listeners
            .remove(&(hostname.clone(), port));
        let daemon = self.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let path = format!("/nodes/{hostname}/listen/{port}");
                if let Err(error) = daemon.call::<()>(Method::DELETE, &path, None).await {
                    debug!(%hostname, port, %error, "could not stop listening");
                }
            });
        }
    }

    /// Joins the nodes and listens on the ports again, after the daemon came back.
    async fn rejoin(&self) {
        let (nodes, listeners) = {
            let state = self.inner.state.lock().unwrap();
            (
                state.nodes.clone(),
                state.listeners.keys().cloned().collect::<Vec<_>>(),
            )
        };
        for (hostname, request) in nodes {
            let joined = self.put_node(&hostname, &request).await;
            if request.exit_node.is_some() {
                self.egress_joined(&hostname, joined.as_ref().ok());
            }
            match joined {
                Ok(status) => info!(%hostname, state = %status.state, "node is back"),
                Err(error) => warn!(
                    %hostname, %error,
                    "the node did not come back; applying the definitions or restarting ProxyBox joins it again"
                ),
            }
        }
        for (hostname, port) in listeners {
            if let Err(error) = self.put_listen(&hostname, port).await {
                warn!(%hostname, port, %error, "the node does not listen again");
            }
        }
    }

    /// Notes whether the daemon took the egress node `hostname` as one, by what its join
    /// answered (`None` when it failed): it says how the exit node stands if it did. The
    /// node's flag, shared with its handles.
    fn egress_joined(&self, hostname: &str, status: Option<&NodeStatus>) -> Arc<AtomicU8> {
        let joined = match status {
            Some(status) if status.exit_node.is_some() => EgressJoin::Confirmed,
            Some(_) => {
                warn!(
                    %hostname,
                    "the tailnet daemon joined an egress node without its exit node: it does not know exit nodes, and may be older than ProxyBox; nothing goes out through the node"
                );
                EgressJoin::Ordinary
            }
            None => EgressJoin::Unconfirmed,
        };
        let flag = self
            .inner
            .state
            .lock()
            .unwrap()
            .egress
            .entry(hostname.to_owned())
            .or_default()
            .clone();
        flag.store(joined as u8, Ordering::SeqCst);
        flag
    }

    /// The daemon exited: what it joined the egress nodes as is nothing to go by any more.
    /// Until the next one joins each back as an egress node, nothing is resolved or dialed
    /// through them: the next one might be one that does not know exit nodes.
    fn daemon_exited(&self) {
        let state = self.inner.state.lock().unwrap();
        for flag in state.egress.values() {
            flag.store(EgressJoin::Unconfirmed as u8, Ordering::SeqCst);
        }
    }

    /// Opens a connection from `node` to `target` (host:port).
    async fn dial(&self, node: &str, target: &str) -> Result<Stream, TailnetError> {
        let stream = UnixStream::connect(&self.inner.dial)
            .await
            .map_err(backend)?;
        let mut stream = BufReader::with_capacity(MAX_HEADER, stream);
        write_line(stream.get_mut(), &DialHeader { node, target }).await?;
        let reply: StreamReply = read_line(&mut stream, DIAL_TIMEOUT).await?;
        if reply.ok {
            return Ok(Box::pin(stream));
        }
        let message = reply.message.unwrap_or_default();
        Err(match reply.error.as_deref() {
            Some("unknown_node") => TailnetError::UnknownPeer(node.to_owned()),
            Some("exit_node_not_up") => TailnetError::ExitNodeNotUp(message),
            _ => TailnetError::Backend(format!("dialing {target} from {node}: {message}")),
        })
    }
}

fn make_private_dir(path: &Path) -> Result<(), TailnetError> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| backend(format!("creating {}: {error}", path.display())))
}

fn error_from(status: StatusCode, body: &[u8], context: &str) -> TailnetError {
    match serde_json::from_slice::<ErrorResponse>(body) {
        Ok(error) => match error.error.as_str() {
            "not_authorized" => TailnetError::NotAuthorized(
                error
                    .auth_url
                    .unwrap_or_else(|| "(no URL: the login flow did not start)".to_owned()),
            ),
            "unknown_node" | "unknown_peer" => TailnetError::UnknownPeer(error.message),
            "exit_node_not_up" => TailnetError::ExitNodeNotUp(error.message),
            code => TailnetError::Backend(format!("{context}: {} ({code})", error.message)),
        },
        Err(_) => TailnetError::Backend(format!("{context}: the tailnet daemon answered {status}")),
    }
}

fn start_child(launch: &Launch) -> Result<Child, TailnetError> {
    let mut command = Command::new(&launch.binary);
    command
        .arg("--socket-dir")
        .arg(&launch.socket_dir)
        .arg("--state-dir")
        .arg(&launch.state_dir)
        .arg("--inbound-socket")
        .arg(launch.socket_dir.join("inbound.sock"))
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(mtu) = launch.mtu {
        command.arg("--mtu").arg(mtu.to_string());
    }
    if launch.verbose {
        command.arg("--verbose");
    }
    let mut child = command
        .spawn()
        .map_err(|error| backend(format!("starting {}: {error}", launch.binary.display())))?;
    if let Some(stderr) = child.stderr.take() {
        tokio::spawn(forward_logs(stderr));
    }
    info!(pid = child.id(), binary = %launch.binary.display(), "tailnet daemon started");
    Ok(child)
}

/// Starts the daemon again whenever it exits, and puts the nodes back.
async fn supervise(daemon: Daemon, launch: Launch, mut child: Child) {
    let mut failures = 0usize;
    loop {
        let status = child.wait().await;
        daemon.daemon_exited();
        warn!(?status, "the tailnet daemon exited; starting it again");
        let delay = RESTART_BACKOFF[failures.min(RESTART_BACKOFF.len() - 1)];
        failures += 1;
        tokio::time::sleep(Duration::from_secs(delay)).await;
        child = match start_child(&launch) {
            Ok(child) => child,
            Err(error) => {
                warn!(%error, "the tailnet daemon could not be started");
                // Nothing to wait for; around again after the next delay.
                continue;
            }
        };
        if let Err(error) = daemon.wait_healthy().await {
            warn!(%error, "the tailnet daemon did not come up");
            let _ = child.kill().await;
            continue;
        }
        daemon.rejoin().await;
        failures = 0;
    }
}

/// The daemon's log lines (JSON, from slog) become events here.
async fn forward_logs(stderr: ChildStderr) {
    let mut lines = BufReader::new(stderr).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let Ok(serde_json::Value::Object(record)) =
            serde_json::from_str::<serde_json::Value>(&line)
        else {
            info!(target: "tailnetd", "{line}");
            continue;
        };
        let level = record
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("INFO");
        let msg = record.get("msg").and_then(|v| v.as_str()).unwrap_or("");
        let fields = record
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "time" | "level" | "msg"))
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join(" ");
        match level {
            "DEBUG" => debug!(target: "tailnetd", "{msg} {fields}"),
            "WARN" => warn!(target: "tailnetd", "{msg} {fields}"),
            "ERROR" => tracing::error!(target: "tailnetd", "{msg} {fields}"),
            _ => info!(target: "tailnetd", "{msg} {fields}"),
        }
    }
}

/// Takes the connections the daemon hands over.
async fn serve_inbound(inner: Arc<Inner>, listener: UnixListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(hand_in(inner.clone(), stream));
            }
            Err(error) => {
                warn!(%error, "accepting on the inbound socket failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// One connection handed over: read where it is for, give it to that listener.
async fn hand_in(inner: Arc<Inner>, stream: UnixStream) {
    let mut stream = BufReader::with_capacity(MAX_HEADER, stream);
    let header: InboundHeader = match read_line(&mut stream, HEADER_TIMEOUT).await {
        Ok(header) => header,
        Err(error) => {
            debug!(%error, "a connection was handed over without a header");
            return;
        }
    };
    let Ok(peer) = header.peer.parse::<SocketAddr>() else {
        let _ = write_line(
            stream.get_mut(),
            &StreamReply::refused(
                "bad_request",
                format!("peer {:?} is not an address", header.peer),
            ),
        )
        .await;
        return;
    };
    let key = (header.node.clone(), header.port);
    let sender = inner.state.lock().unwrap().listeners.get(&key).cloned();
    let Some(sender) = sender else {
        let _ = write_line(
            stream.get_mut(),
            &StreamReply::refused(
                "unknown_listener",
                format!("nothing listens on {}:{}", header.node, header.port),
            ),
        )
        .await;
        return;
    };
    let Ok(permit) = sender.reserve().await else {
        inner.state.lock().unwrap().listeners.remove(&key);
        let _ = write_line(
            stream.get_mut(),
            &StreamReply::refused(
                "unknown_listener",
                format!("{}:{} stopped listening", header.node, header.port),
            ),
        )
        .await;
        return;
    };
    if write_line(stream.get_mut(), &StreamReply::ok())
        .await
        .is_err()
    {
        return;
    }
    permit.send((Box::pin(stream), peer));
}

/// Writes one line of JSON.
async fn write_line<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<(), TailnetError> {
    let mut line = serde_json::to_vec(value).map_err(backend)?;
    line.push(b'\n');
    stream.write_all(&line).await.map_err(backend)
}

/// Reads one line of JSON; what the reader buffered past it stays with the reader.
async fn read_line<T: DeserializeOwned, R: AsyncBufRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<T, TailnetError> {
    let mut line = Vec::new();
    let read = tokio::time::timeout(
        timeout,
        reader
            .take(MAX_HEADER as u64 + 1)
            .read_until(b'\n', &mut line),
    )
    .await
    .map_err(|_elapsed| backend("no header in time"))?
    .map_err(backend)?;
    if read == 0 || line.last() != Some(&b'\n') {
        return Err(backend(if line.len() > MAX_HEADER {
            "header too long"
        } else {
            "connection closed before a header"
        }));
    }
    serde_json::from_slice(&line).map_err(|error| backend(format!("malformed header: {error}")))
}

#[async_trait::async_trait]
impl Tailnet for Daemon {
    async fn join(
        &self,
        config: NodeConfig,
        auth_key: Option<String>,
    ) -> Result<Arc<dyn Node>, TailnetError> {
        let request = JoinRequest::of(&config, auth_key);
        let status = self.put_node(&config.hostname, &request).await?;
        let egress = request
            .exit_node
            .is_some()
            .then(|| self.egress_joined(&config.hostname, Some(&status)));
        self.inner.state.lock().unwrap().nodes.insert(
            config.hostname.clone(),
            JoinRequest {
                auth_key: None,
                ..request
            },
        );
        debug!(hostname = %config.hostname, state = %status.state, ipv4 = ?status.ipv4, "joined");
        Ok(Arc::new(DaemonNode {
            daemon: self.clone(),
            hostname: config.hostname,
            egress,
        }))
    }

    async fn leave(&self, config: &NodeConfig) -> Result<(), TailnetError> {
        let (status, bytes) = self
            .call::<()>(Method::DELETE, &format!("/nodes/{}", config.hostname), None)
            .await?;
        {
            let mut state = self.inner.state.lock().unwrap();
            state.nodes.remove(&config.hostname);
            if let Some(flag) = state.egress.remove(&config.hostname) {
                flag.store(EgressJoin::Unconfirmed as u8, Ordering::SeqCst);
            }
            state
                .listeners
                .retain(|(hostname, _), _| hostname != &config.hostname);
        }
        if status.is_success() {
            Ok(())
        } else {
            Err(error_from(
                status,
                &bytes,
                &format!("leaving {}", config.hostname),
            ))
        }
    }
}

/// A node the daemon runs.
struct DaemonNode {
    daemon: Daemon,
    hostname: String,
    /// For an egress node, whether the daemon that runs now joined it as one
    /// (`Daemon::egress_joined`); none for any other node.
    egress: Option<Arc<AtomicU8>>,
}

/// What an egress node that the daemon runs without its exit node is answered with.
const NOT_AN_EGRESS_NODE: &str =
    "the tailnet daemon runs this node without its exit node; it may be older than ProxyBox";
/// What an egress node is answered with between a daemon's exit and the next one joining it
/// back as one.
const NOT_JOINED_BACK: &str =
    "the tailnet daemon restarted, and has not joined this node back as an egress node yet";

impl DaemonNode {
    /// Refuses what an egress node must not do unless the daemon that runs now joined it as
    /// one: an older daemon would resolve and connect as for an ordinary node, over the
    /// host's network.
    fn check_egress(&self) -> Result<(), TailnetError> {
        let Some(flag) = &self.egress else {
            return Ok(());
        };
        match EgressJoin::of(flag) {
            EgressJoin::Confirmed => Ok(()),
            EgressJoin::Ordinary => Err(TailnetError::ExitNodeNotUp(NOT_AN_EGRESS_NODE.to_owned())),
            EgressJoin::Unconfirmed => Err(TailnetError::ExitNodeNotUp(NOT_JOINED_BACK.to_owned())),
        }
    }

    async fn status(&self) -> Result<NodeStatus, TailnetError> {
        self.daemon
            .call_json::<(), _>(
                Method::GET,
                &format!("/nodes/{}", self.hostname),
                None,
                &format!("status of {}", self.hostname),
            )
            .await
    }
}

fn parse_v4(address: Option<&str>) -> Option<Ipv4Addr> {
    address?.parse().ok()
}

fn parse_v6(address: Option<&str>) -> Option<Ipv6Addr> {
    address?.parse().ok()
}

#[async_trait::async_trait]
impl Node for DaemonNode {
    fn hostname(&self) -> &str {
        &self.hostname
    }

    async fn addresses(&self) -> Result<(Ipv4Addr, Ipv6Addr), TailnetError> {
        let status = self.status().await?;
        match (
            parse_v4(status.ipv4.as_deref()),
            parse_v6(status.ipv6.as_deref()),
        ) {
            (Some(v4), Some(v6)) => Ok((v4, v6)),
            _ => Err(TailnetError::Backend(format!(
                "node {} has no addresses yet (state {})",
                self.hostname, status.state
            ))),
        }
    }

    async fn listen(&self, port: u16) -> Result<Box<dyn Listener>, TailnetError> {
        let (sender, receiver) = mpsc::channel(LISTEN_QUEUE);
        let key = (self.hostname.clone(), port);
        self.daemon
            .inner
            .state
            .lock()
            .unwrap()
            .listeners
            .insert(key.clone(), sender);
        if let Err(error) = self.daemon.put_listen(&self.hostname, port).await {
            self.daemon
                .inner
                .state
                .lock()
                .unwrap()
                .listeners
                .remove(&key);
            return Err(error);
        }
        Ok(Box::new(DaemonListener {
            daemon: self.daemon.clone(),
            hostname: self.hostname.clone(),
            port,
            receiver: tokio::sync::Mutex::new(receiver),
        }))
    }

    async fn connect(&self, target: &Target, port: u16) -> Result<Stream, TailnetError> {
        self.check_egress()?;
        let target = match target {
            Target::Name(name) => format!("{name}:{port}"),
            Target::Address(address) => SocketAddr::new(*address, port).to_string(),
        };
        let stream = self.daemon.dial(&self.hostname, &target).await?;
        // A daemon that exited while the dial went on may have given way to one that joined
        // the node otherwise: nothing is sent over a connection it made.
        self.check_egress()?;
        Ok(stream)
    }

    async fn peer(&self, address: IpAddr) -> Result<Option<Peer>, TailnetError> {
        let path = format!("/nodes/{}/whois?addr={address}", self.hostname);
        let (status, bytes) = self.daemon.call::<()>(Method::GET, &path, None).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(error_from(status, &bytes, &format!("whois {address}")));
        }
        let info: PeerInfo = serde_json::from_slice(&bytes)
            .map_err(|error| backend(format!("whois: malformed answer: {error}")))?;
        Ok(Some(Peer {
            hostname: info.node.hostname,
            fqdn: info.node.fqdn,
            tags: info.node.tags,
            ipv4: parse_v4(info.node.ipv4.as_deref()).unwrap_or(Ipv4Addr::UNSPECIFIED),
            ipv6: parse_v6(info.node.ipv6.as_deref()).unwrap_or(Ipv6Addr::UNSPECIFIED),
            login: info.user.map(|user| user.login),
        }))
    }

    async fn dns_suffixes(&self) -> Result<Vec<String>, TailnetError> {
        let suffixes: Suffixes = self
            .daemon
            .call_json::<(), _>(
                Method::GET,
                &format!("/nodes/{}/dns", self.hostname),
                None,
                "dns suffixes",
            )
            .await?;
        Ok(suffixes.suffixes)
    }

    async fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, TailnetError> {
        self.check_egress()?;
        let name_query: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
        let resolved: Resolved = self
            .daemon
            .call_json::<(), _>(
                Method::GET,
                &format!("/nodes/{}/resolve?name={name_query}", self.hostname),
                None,
                &format!("resolving {name}"),
            )
            .await?;
        resolved
            .addresses
            .iter()
            .map(|address| {
                address.parse().map_err(|_| {
                    backend(format!("resolving {name}: {address:?} is not an address"))
                })
            })
            .collect()
    }

    async fn exit_node(&self) -> Result<Option<ExitNodeState>, TailnetError> {
        let status = self.status().await?;
        match (&self.egress, status.exit_node) {
            (_, Some(exit)) => Ok(Some(match self.check_egress() {
                Ok(()) => ExitNodeState {
                    up: exit.up,
                    reason: exit.reason.filter(|reason| !reason.is_empty()),
                    device: exit.fqdn.filter(|fqdn| !fqdn.is_empty()),
                },
                Err(TailnetError::ExitNodeNotUp(reason)) => ExitNodeState {
                    up: false,
                    reason: Some(reason),
                    device: exit.fqdn.filter(|fqdn| !fqdn.is_empty()),
                },
                Err(error) => ExitNodeState {
                    up: false,
                    reason: Some(error.to_string()),
                    device: None,
                },
            })),
            (Some(_), None) => Ok(Some(ExitNodeState {
                up: false,
                reason: Some(NOT_AN_EGRESS_NODE.to_owned()),
                device: None,
            })),
            (None, None) => Ok(None),
        }
    }

    /// The daemon keeps the node up; `leave` is what takes it down. ProxyBox's exit takes
    /// the daemon, and the nodes, with it.
    async fn shutdown(&self) {
        debug!(hostname = %self.hostname, "the node stays with the daemon");
    }
}

/// Connections to one port of a node, as the daemon hands them over.
struct DaemonListener {
    daemon: Daemon,
    hostname: String,
    port: u16,
    receiver: tokio::sync::Mutex<mpsc::Receiver<Accepted>>,
}

#[async_trait::async_trait]
impl Listener for DaemonListener {
    fn port(&self) -> u16 {
        self.port
    }

    async fn accept(&self) -> Result<(Stream, SocketAddr), TailnetError> {
        self.receiver
            .lock()
            .await
            .recv()
            .await
            .ok_or(TailnetError::Closed)
    }
}

impl Drop for DaemonListener {
    fn drop(&mut self) {
        self.daemon.unlisten_later(self.hostname.clone(), self.port);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use axum::Router;
    use axum::extract::{Path as UrlPath, State};
    use axum::routing::{get, put};

    use super::*;
    use crate::ExitNode;

    /// A stand-in for the daemon's control and dial sockets in `dir`. It answers every join
    /// and status with `exit_node`, when given; the joins it gets are counted, and held
    /// unanswered while `hold` says so; the dials it is asked for are counted.
    pub(super) struct StandIn {
        pub(super) dials: Arc<AtomicUsize>,
        pub(super) exit_node: Arc<Mutex<Option<serde_json::Value>>>,
        pub(super) joins: Arc<AtomicUsize>,
        pub(super) hold: Arc<std::sync::atomic::AtomicBool>,
    }

    /// What a daemon that knows exit nodes says of one that is up.
    pub(super) static EXIT_NODE_UP: std::sync::LazyLock<serde_json::Value> =
        std::sync::LazyLock::new(
            || serde_json::json!({"name": "jp-exit", "up": true, "fqdn": "jp-exit.tail1234.ts.net"}),
        );

    #[derive(Clone)]
    struct Answers {
        exit_node: Arc<Mutex<Option<serde_json::Value>>>,
        joins: Arc<AtomicUsize>,
        hold: Arc<std::sync::atomic::AtomicBool>,
    }

    fn node_status(answers: &Answers, hostname: &str) -> axum::Json<serde_json::Value> {
        let mut status = serde_json::json!({
            "hostname": hostname, "state": "Running",
            "ipv4": "100.64.0.9", "ipv6": "fd7a:115c:a1e0::9",
        });
        if let Some(exit) = answers.exit_node.lock().unwrap().clone() {
            status["exit_node"] = exit;
        }
        axum::Json(status)
    }

    pub(super) async fn stand_in(dir: &Path, exit_node: Option<serde_json::Value>) -> StandIn {
        let answers = Answers {
            exit_node: Arc::new(Mutex::new(exit_node)),
            joins: Arc::new(AtomicUsize::new(0)),
            hold: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let join = |State(answers): State<Answers>, UrlPath(hostname): UrlPath<String>| async move {
            answers.joins.fetch_add(1, Ordering::SeqCst);
            while answers.hold.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            node_status(&answers, &hostname)
        };
        let status = |State(answers): State<Answers>, UrlPath(hostname): UrlPath<String>| async move {
            node_status(&answers, &hostname)
        };
        let router = Router::new()
            .route("/health", get(|| async { axum::Json(serde_json::json!({"ok": true})) }))
            .route("/nodes/{hostname}", put(join).get(status))
            .route(
                "/nodes/{hostname}/resolve",
                get(|| async {
                    axum::Json(serde_json::json!({"name": "example.com", "addresses": ["93.184.216.34"], "routed": false}))
                }),
            )
            .with_state(answers.clone());
        let control = tokio::net::UnixListener::bind(dir.join("control.sock")).unwrap();
        tokio::spawn(async move { axum::serve(control, router).await.unwrap() });
        let dials = Arc::new(AtomicUsize::new(0));
        let dial = UnixListener::bind(dir.join("dial.sock")).unwrap();
        let counted = dials.clone();
        tokio::spawn(async move {
            while let Ok((_stream, _)) = dial.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
            }
        });
        StandIn {
            dials,
            exit_node: answers.exit_node,
            joins: answers.joins,
            hold: answers.hold,
        }
    }

    pub(super) fn egress_config() -> NodeConfig {
        NodeConfig {
            hostname: "mondenkind-egress-jp".to_owned(),
            tags: vec!["tag:mondenkind-egress".to_owned()],
            ephemeral: true,
            control_url: None,
            udp_port: None,
            static_endpoints: Vec::new(),
            exit_node: Some(ExitNode {
                name: "jp-exit".to_owned(),
                tag: None,
            }),
            exact_tags: false,
        }
    }

    #[test]
    fn an_environments_node_names_the_tags_it_is_to_carry_and_no_other_node_does() {
        let wire =
            |config: &NodeConfig| serde_json::to_value(JoinRequest::of(config, None)).unwrap();
        let environment = NodeConfig {
            hostname: "env-dev".to_owned(),
            tags: vec!["tag:mondenkind-env".to_owned(), "tag:team-a".to_owned()],
            exit_node: None,
            exact_tags: true,
            ..egress_config()
        };
        assert_eq!(
            wire(&environment)["tags"],
            serde_json::json!(["tag:mondenkind-env", "tag:team-a"])
        );
        // ProxyBox's own node, or an egress node: it comes back as it is, whatever it carries.
        assert!(wire(&egress_config()).get("tags").is_none());
        let own = NodeConfig {
            exact_tags: false,
            ..environment
        };
        assert!(wire(&own).get("tags").is_none());
    }

    #[tokio::test]
    async fn an_egress_node_a_daemon_joins_without_its_exit_node_goes_nowhere() {
        let dir = std::env::temp_dir().join(format!("mk-tailnetd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // A daemon from before egress nodes: it takes the join, says nothing of an exit node.
        let daemon_side = stand_in(&dir_made(&dir), None).await;
        let daemon = Daemon::connect(&dir).await.unwrap();
        let node = daemon.join(egress_config(), None).await.unwrap();

        // Nothing is resolved or dialed through it: the daemon would do both as an ordinary
        // node, over the host's network.
        let refused = |result: Result<(), TailnetError>| matches!(result, Err(TailnetError::ExitNodeNotUp(reason)) if reason == NOT_AN_EGRESS_NODE);
        assert!(refused(node.resolve("example.com").await.map(|_| ())));
        let public = Target::Address([93, 184, 216, 34].into());
        assert!(refused(node.connect(&public, 443).await.map(|_| ())));
        assert_eq!(daemon_side.dials.load(Ordering::SeqCst), 0);
        let state = node.exit_node().await.unwrap().unwrap();
        assert!(!state.up);
        assert_eq!(state.reason.as_deref(), Some(NOT_AN_EGRESS_NODE));

        // Joined again by a daemon that knows exit nodes: it is one.
        *daemon_side.exit_node.lock().unwrap() = Some(
            serde_json::json!({"name": "jp-exit", "up": true, "fqdn": "jp-exit.tail1234.ts.net"}),
        );
        daemon.join(egress_config(), None).await.unwrap();
        assert_eq!(
            node.resolve("example.com").await.unwrap(),
            [IpAddr::from([93, 184, 216, 34])]
        );
        assert!(node.exit_node().await.unwrap().unwrap().up);
        // And again, after the daemon restarted as the old one: the handle follows.
        *daemon_side.exit_node.lock().unwrap() = None;
        daemon.rejoin().await;
        assert!(refused(node.resolve("example.com").await.map(|_| ())));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn dir_made(dir: &Path) -> PathBuf {
        make_private_dir(dir).unwrap();
        dir.to_owned()
    }
}

/// The daemon restarted under a ProxyBox that supervises it.
#[cfg(test)]
mod restart {
    use std::os::unix::fs::PermissionsExt;

    use super::tests::{EXIT_NODE_UP, egress_config, stand_in};
    use super::*;

    #[tokio::test]
    async fn no_egress_node_dials_until_the_next_daemon_joined_it_back_as_one() {
        let dir = std::env::temp_dir().join(format!("mk-tailnetd-r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        make_private_dir(&dir).unwrap();
        // The daemon's process: the first exits a moment after it starts, as one that
        // crashes; the next stays. The sockets are the stand-in's, in this process.
        let marker = dir.join("started");
        let script = dir.join("tailnetd.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ -e {m} ]; then exec sleep 60; fi\ntouch {m}\nsleep 0.3\n",
                m = marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let daemon_side = stand_in(&dir, Some(EXIT_NODE_UP.clone())).await;
        let daemon = Daemon::spawn(Launch {
            binary: script,
            socket_dir: dir.clone(),
            state_dir: dir.join("state"),
            verbose: false,
            mtu: None,
        })
        .await
        .unwrap();
        let node = daemon.join(egress_config(), None).await.unwrap();
        node.resolve("example.com").await.unwrap();

        // The next daemon is to answer the rejoin as it likes, later.
        daemon_side.hold.store(true, Ordering::SeqCst);
        let joins = daemon_side.joins.load(Ordering::SeqCst);
        let public = Target::Address([93, 184, 216, 34].into());
        let refused = |result: Result<(), TailnetError>| matches!(result, Err(TailnetError::ExitNodeNotUp(reason)) if reason == NOT_JOINED_BACK);
        // Once the first has exited, nothing goes through the node...
        let deadline = Instant::now() + Duration::from_secs(10);
        while !refused(node.resolve("example.com").await.map(|_| ())) {
            assert!(
                Instant::now() < deadline,
                "still resolving after the daemon exited"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // ...while the next one joins it back and has not answered yet, either...
        while daemon_side.joins.load(Ordering::SeqCst) == joins {
            assert!(Instant::now() < deadline, "the node was not joined back");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(refused(node.connect(&public, 443).await.map(|_| ())));
        assert!(refused(node.resolve("example.com").await.map(|_| ())));
        assert_eq!(daemon_side.dials.load(Ordering::SeqCst), 0);
        let state = node.exit_node().await.unwrap().unwrap();
        assert!(!state.up);
        assert_eq!(state.reason.as_deref(), Some(NOT_JOINED_BACK));
        // ...and once it answered as one that knows exit nodes, it goes through again.
        daemon_side.hold.store(false, Ordering::SeqCst);
        while node.resolve("example.com").await.is_err() {
            assert!(Instant::now() < deadline, "the node never came back");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
