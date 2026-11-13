//! Socket Mode: Slack pushes interactions over a WebSocket the app opens, so nothing needs to
//! listen on the Internet.
//!
//! The app asks `apps.connections.open` for a URL, connects, and receives envelopes:
//! `{"envelope_id": ..., "type": "interactive", "payload": {...}}`. Each envelope must be
//! acknowledged within a few seconds with `{"envelope_id": ...}`, optionally carrying a payload
//! (how a modal submission is answered). Slack closes connections every few hours after a
//! `disconnect` message, and the app reconnects.
//!
//! A connection can also die without a word: a path in between forgets it, and nothing more
//! arrives, no error either. So the app pings, and a connection that has been silent for too
//! long is given up and opened anew; without that, buttons pressed in Slack would reach
//! nobody until the process is restarted.
//!
//! This module moves envelopes and acknowledgements; what an envelope means is the handler's
//! business.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};

use crate::web::{WebApi, WebApiError};

/// One interaction or event, as wrapped by Socket Mode.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Envelope {
    pub envelope_id: String,
    /// `interactive`, `events_api` or `slash_commands`.
    #[serde(rename = "type")]
    pub kind: String,
    pub payload: Value,
    /// Whether the acknowledgement may carry a payload.
    #[serde(default)]
    pub accepts_response_payload: bool,
}

/// Handles envelopes; the returned value, if any, goes into the acknowledgement.
///
/// Slack retries envelopes that are not acknowledged within about three seconds, so a handler
/// must return quickly and spawn anything slow.
pub trait EnvelopeHandler: Send + Sync + 'static {
    /// Whether the acknowledgement of `envelope` carries what `handle` returns, and so
    /// waits for it. An envelope answered with nothing is acknowledged as it arrives, and
    /// handled after: Slack marks a button as failed when the acknowledgement takes long.
    fn answers(&self, _envelope: &Envelope) -> bool {
        true
    }

    fn handle(&self, envelope: Envelope) -> impl Future<Output = Option<Value>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum SocketError {
    #[error("could not open a Socket Mode connection: {0}")]
    Open(#[from] WebApiError),
    #[error("WebSocket failure: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),
    #[error("Slack closed the connection")]
    Closed,
    #[error("nothing from Slack for {0:?}; the connection is taken for dead")]
    Silent(Duration),
    #[error("no connection within {0:?}")]
    ConnectTimeout(Duration),
}

/// Why a connection ended at Slack's request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disconnect {
    pub reason: String,
}

/// Longest wait between reconnection attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// How often the app pings Slack, which answers each one.
const PING_EVERY: Duration = Duration::from_secs(20);
/// How long nothing may arrive, pongs included, before the connection is taken for dead.
const SILENCE_LIMIT: Duration = Duration::from_secs(60);
/// How long opening a connection may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// A Socket Mode client for one app.
#[derive(Clone, Debug)]
pub struct SocketMode {
    /// Bound to the app-level token.
    app: WebApi,
    debug_reconnects: bool,
    ping_every: Duration,
    silence_limit: Duration,
}

#[derive(Deserialize)]
struct ConnectionOpened {
    url: String,
}

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

impl SocketMode {
    pub fn new(app: WebApi) -> Self {
        Self {
            app,
            debug_reconnects: false,
            ping_every: PING_EVERY,
            silence_limit: SILENCE_LIMIT,
        }
    }

    /// Asks Slack to close every connection after 360 seconds, to exercise reconnection.
    pub fn with_debug_reconnects(mut self, on: bool) -> Self {
        self.debug_reconnects = on;
        self
    }

    /// Pings every `ping_every`, and gives a connection up after `silence_limit` of nothing.
    pub fn with_liveness(mut self, ping_every: Duration, silence_limit: Duration) -> Self {
        self.ping_every = ping_every;
        self.silence_limit = silence_limit;
        self
    }

    /// Serves envelopes to `handler` forever, reconnecting whenever a connection ends.
    pub async fn run<H: EnvelopeHandler>(self, handler: Arc<H>) {
        let mut backoff = Duration::from_secs(1);
        loop {
            match self.serve_once(&handler).await {
                Ok(disconnect) => {
                    info!(reason = disconnect.reason, "Slack asked to reconnect");
                    backoff = Duration::from_secs(1);
                }
                Err(error) => {
                    warn!(%error, wait = ?backoff, "Socket Mode connection ended");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    /// Opens one connection and serves it until Slack ends it.
    pub async fn serve_once<H: EnvelopeHandler>(
        &self,
        handler: &Arc<H>,
    ) -> Result<Disconnect, SocketError> {
        let mut socket = tokio::time::timeout(CONNECT_TIMEOUT, self.connect())
            .await
            .map_err(|_| SocketError::ConnectTimeout(CONNECT_TIMEOUT))??;
        let (acks, mut pending_acks) = mpsc::unbounded_channel::<Value>();
        let mut heard = tokio::time::Instant::now();
        let mut ping = tokio::time::interval_at(heard + self.ping_every, self.ping_every);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ping.tick() => {
                    if heard.elapsed() >= self.silence_limit {
                        return Err(SocketError::Silent(self.silence_limit));
                    }
                    // Sending may block on a dead connection; the limit holds there too.
                    let left = self.silence_limit.saturating_sub(heard.elapsed());
                    tokio::time::timeout(left, socket.send(WsMessage::Ping(Default::default())))
                        .await
                        .map_err(|_| SocketError::Silent(self.silence_limit))??;
                }
                ack = pending_acks.recv() => {
                    let ack = ack.expect("the sender lives as long as this loop");
                    socket.send(WsMessage::text(ack.to_string())).await?;
                }
                incoming = socket.next() => {
                    let message = incoming.ok_or(SocketError::Closed)??;
                    // Anything at all, a pong included, says the connection lives.
                    heard = tokio::time::Instant::now();
                    let text = match message {
                        WsMessage::Text(text) => text,
                        WsMessage::Close(frame) => {
                            debug!(?frame, "close frame");
                            return Err(SocketError::Closed);
                        }
                        // Pings are answered by the library; anything else is noise.
                        _ => continue,
                    };
                    match parse(&text) {
                        Incoming::Hello => info!("Socket Mode connected"),
                        Incoming::Disconnect(disconnect) => return Ok(disconnect),
                        Incoming::Envelope(envelope) => {
                            let handler = handler.clone();
                            let acks = acks.clone();
                            let mut ack = json!({ "envelope_id": envelope.envelope_id });
                            if !handler.answers(&envelope) {
                                // Acknowledged now; whatever handling takes, Slack has its answer.
                                let _ = acks.send(ack);
                                tokio::spawn(async move {
                                    handler.handle(envelope).await;
                                });
                                continue;
                            }
                            tokio::spawn(async move {
                                if let Some(payload) = handler.handle(envelope).await {
                                    ack["payload"] = payload;
                                }
                                // The loop may be gone; nothing to acknowledge to then.
                                let _ = acks.send(ack);
                            });
                        }
                        Incoming::Unknown => debug!(%text, "ignoring unknown Socket Mode message"),
                    }
                }
            }
        }
    }

    async fn connect(&self) -> Result<Socket, SocketError> {
        let opened: ConnectionOpened = self.app.call("apps.connections.open", &json!({})).await?;
        let mut url = opened.url;
        if self.debug_reconnects {
            url.push_str("&debug_reconnects=true");
        }
        let (socket, _) = tokio_tungstenite::connect_async(&url).await?;
        Ok(socket)
    }
}

enum Incoming {
    Hello,
    Disconnect(Disconnect),
    Envelope(Envelope),
    Unknown,
}

fn parse(text: &str) -> Incoming {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return Incoming::Unknown;
    };
    match value.get("type").and_then(Value::as_str) {
        Some("hello") => Incoming::Hello,
        Some("disconnect") => Incoming::Disconnect(Disconnect {
            reason: value
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
        }),
        _ => match serde_json::from_value(value) {
            Ok(envelope) => Incoming::Envelope(envelope),
            Err(_) => Incoming::Unknown,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Mutex;

    use http::StatusCode;
    use tokio::net::TcpListener;

    use super::*;
    use crate::web::Token;
    use crate::web::tests::fake_slack;

    /// Answers `interactive` envelopes with a payload naming them, and ignores the rest.
    struct Recorder(Mutex<Vec<Envelope>>);

    impl EnvelopeHandler for Recorder {
        async fn handle(&self, envelope: Envelope) -> Option<Value> {
            let answer = (envelope.kind == "interactive")
                .then(|| json!({ "seen": envelope.payload["type"] }));
            self.0.lock().unwrap().push(envelope);
            answer
        }
    }

    /// A WebSocket server playing Slack: each accepted connection runs `script` with the
    /// messages to send and reads back what the client sends.
    async fn fake_socket(
        scripts: Vec<Vec<Value>>,
    ) -> (String, Arc<Mutex<Vec<Value>>>, Arc<Mutex<usize>>) {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let url = format!("ws://{}/link/?ticket=1", listener.local_addr().unwrap());
        let received = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(Mutex::new(0));
        let (received_, connections_) = (received.clone(), connections.clone());
        tokio::spawn(async move {
            for script in scripts {
                let (stream, _) = listener.accept().await.unwrap();
                *connections_.lock().unwrap() += 1;
                let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
                for message in script {
                    if message == json!("expect-ack") {
                        let Some(Ok(WsMessage::Text(text))) = socket.next().await else {
                            panic!("expected an ack");
                        };
                        received_
                            .lock()
                            .unwrap()
                            .push(serde_json::from_str(&text).unwrap());
                    } else {
                        socket
                            .send(WsMessage::text(message.to_string()))
                            .await
                            .unwrap();
                    }
                }
                socket.close(None).await.ok();
            }
        });
        (url, received, connections)
    }

    fn envelope(id: &str, kind: &str, payload: Value) -> Value {
        json!({
            "envelope_id": id,
            "type": kind,
            "payload": payload,
            "accepts_response_payload": true,
        })
    }

    #[tokio::test]
    async fn envelopes_are_handled_and_acknowledged_until_slack_disconnects() {
        let (url, received, _) = fake_socket(vec![vec![
            json!({"type": "hello", "num_connections": 1}),
            envelope("e1", "interactive", json!({"type": "block_actions"})),
            json!("expect-ack"),
            envelope("e2", "events_api", json!({"type": "event_callback"})),
            json!("expect-ack"),
            json!({"type": "disconnect", "reason": "refresh_requested"}),
        ]])
        .await;
        let (base, _) = fake_slack(StatusCode::OK, vec![], json!({"ok": true, "url": url})).await;
        let socket = SocketMode::new(
            WebApi::new(Token::new("xapp-test"))
                .unwrap()
                .with_base_url(base),
        );
        let handler = Arc::new(Recorder(Mutex::new(Vec::new())));

        let disconnect = socket.serve_once(&handler).await.unwrap();

        assert_eq!(disconnect.reason, "refresh_requested");
        assert_eq!(
            *received.lock().unwrap(),
            vec![
                json!({"envelope_id": "e1", "payload": {"seen": "block_actions"}}),
                json!({"envelope_id": "e2"}),
            ]
        );
        let seen = handler.0.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].envelope_id, "e1");
        assert!(seen[0].accepts_response_payload);
    }

    /// Takes its time, and answers nothing: acknowledged before it is done.
    struct Slow(Mutex<Vec<String>>);

    impl EnvelopeHandler for Slow {
        fn answers(&self, _envelope: &Envelope) -> bool {
            false
        }

        async fn handle(&self, envelope: Envelope) -> Option<Value> {
            tokio::time::sleep(Duration::from_millis(300)).await;
            self.0.lock().unwrap().push(envelope.envelope_id);
            None
        }
    }

    #[tokio::test]
    async fn an_envelope_answered_with_nothing_is_acknowledged_before_it_is_handled() {
        let (url, received, _) = fake_socket(vec![vec![
            envelope("e1", "interactive", json!({"type": "block_actions"})),
            json!("expect-ack"),
            json!({"type": "disconnect", "reason": "refresh_requested"}),
        ]])
        .await;
        let (base, _) = fake_slack(StatusCode::OK, vec![], json!({"ok": true, "url": url})).await;
        let socket = SocketMode::new(
            WebApi::new(Token::new("xapp-test"))
                .unwrap()
                .with_base_url(base),
        );
        let handler = Arc::new(Slow(Mutex::new(Vec::new())));

        socket.serve_once(&handler).await.unwrap();

        // Slack has its acknowledgement while the handler is still at it.
        assert_eq!(
            *received.lock().unwrap(),
            vec![json!({"envelope_id": "e1"})]
        );
        assert!(handler.0.lock().unwrap().is_empty());
        tokio::time::timeout(Duration::from_secs(5), async {
            while handler.0.lock().unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("handled after all");
    }

    #[tokio::test]
    async fn a_connection_that_falls_silent_is_given_up_and_a_living_one_is_kept() {
        // Slack accepts the connection and then says nothing, not even a pong.
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let url = format!("ws://{}/link/?ticket=1", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            std::future::pending::<()>().await;
        });
        let (base, _) = fake_slack(StatusCode::OK, vec![], json!({"ok": true, "url": url})).await;
        let socket = SocketMode::new(
            WebApi::new(Token::new("xapp-test"))
                .unwrap()
                .with_base_url(base),
        )
        .with_liveness(Duration::from_millis(50), Duration::from_millis(200));
        let handler = Arc::new(Recorder(Mutex::new(Vec::new())));
        let ended = tokio::time::timeout(Duration::from_secs(5), socket.serve_once(&handler))
            .await
            .expect("given up");
        assert!(matches!(ended, Err(SocketError::Silent(_))), "{ended:?}");

        // One that answers the pings outlives the limit many times over.
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let url = format!("ws://{}/link/?ticket=1", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            // Reading is what answers pings.
            let reading = async { while socket.next().await.is_some() {} };
            let _ = tokio::time::timeout(Duration::from_millis(800), reading).await;
            socket
                .send(WsMessage::text(
                    json!({"type": "disconnect", "reason": "refresh_requested"}).to_string(),
                ))
                .await
                .unwrap();
            while socket.next().await.is_some() {}
        });
        let (base, _) = fake_slack(StatusCode::OK, vec![], json!({"ok": true, "url": url})).await;
        let socket = SocketMode::new(
            WebApi::new(Token::new("xapp-test"))
                .unwrap()
                .with_base_url(base),
        )
        .with_liveness(Duration::from_millis(50), Duration::from_millis(200));
        let ended = tokio::time::timeout(Duration::from_secs(5), socket.serve_once(&handler))
            .await
            .expect("disconnected");
        assert_eq!(ended.unwrap().reason, "refresh_requested");
    }

    #[tokio::test]
    async fn run_reconnects_after_a_disconnect_and_after_a_dropped_connection() {
        let (url, _, connections) = fake_socket(vec![
            vec![json!({"type": "disconnect", "reason": "refresh_requested"})],
            vec![json!({"type": "hello"})], // then closed without a disconnect
            vec![json!({"type": "hello"})],
        ])
        .await;
        let (base, _) = fake_slack(StatusCode::OK, vec![], json!({"ok": true, "url": url})).await;
        let socket = SocketMode::new(
            WebApi::new(Token::new("xapp-test"))
                .unwrap()
                .with_base_url(base),
        );
        let handler = Arc::new(Recorder(Mutex::new(Vec::new())));

        let running = tokio::spawn(socket.run(handler));
        tokio::time::timeout(Duration::from_secs(5), async {
            while *connections.lock().unwrap() < 3 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("three connections");
        running.abort();
    }

    #[tokio::test]
    async fn a_failing_open_is_an_error() {
        let (base, _) = fake_slack(
            StatusCode::OK,
            vec![],
            json!({"ok": false, "error": "invalid_auth"}),
        )
        .await;
        let socket = SocketMode::new(
            WebApi::new(Token::new("xapp-bad"))
                .unwrap()
                .with_base_url(base),
        );
        let error = socket
            .serve_once(&Arc::new(Recorder(Mutex::new(Vec::new()))))
            .await
            .unwrap_err();
        assert!(matches!(error, SocketError::Open(_)), "{error}");
    }

    #[test]
    fn messages_are_classified() {
        assert!(matches!(parse(r#"{"type":"hello"}"#), Incoming::Hello));
        assert!(matches!(
            parse(r#"{"type":"disconnect","reason":"link_disabled"}"#),
            Incoming::Disconnect(Disconnect { reason }) if reason == "link_disabled"
        ));
        assert!(matches!(
            parse(r#"{"envelope_id":"e","type":"slash_commands","payload":{}}"#),
            Incoming::Envelope(Envelope { envelope_id, accepts_response_payload: false, .. }) if envelope_id == "e"
        ));
        assert!(matches!(parse("not json"), Incoming::Unknown));
        assert!(matches!(parse(r#"{"type":"mystery"}"#), Incoming::Unknown));
    }
}
