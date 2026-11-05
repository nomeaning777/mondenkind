//! DNS server based on `hickory-server` that invokes a [`QueryHandler`] for each query.

use std::iter;
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Header, HeaderCounts, Metadata, OpCode};
use hickory_server::Server;
use hickory_server::net::NetError;
use hickory_server::net::runtime::Time;
use hickory_server::net::xfer::Protocol;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tracing::{error, warn};

use crate::{QueryHandler, QueryRequest, QueryResponse, ResponseCode, Transport};

/// Largest UDP payload the server sends, regardless of what the client advertises.
///
/// This is the value recommended by DNS Flag Day 2020 to avoid IP fragmentation.
const MAX_UDP_PAYLOAD: u16 = 1232;
/// Number of outgoing responses buffered per TCP connection.
///
/// `hickory-server` handles the queries of a connection one at a time.
const TCP_RESPONSE_BUFFER: usize = 16;

/// Limits applied by [`HickoryServer`].
#[derive(Clone, Copy, Debug)]
pub struct ServerOptions {
    /// Time allowed for [`QueryHandler::handle`]. Slower queries are answered with `SERVFAIL`.
    pub query_timeout: Duration,
    /// Maximum number of queries handled at once. Excess queries are answered with `SERVFAIL`.
    pub max_concurrent_queries: usize,
    /// A TCP connection is closed if it sends no query for this long.
    pub tcp_idle_timeout: Duration,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            query_timeout: Duration::from_secs(10),
            max_concurrent_queries: 1024,
            tcp_idle_timeout: Duration::from_secs(10),
        }
    }
}

/// DNS server that answers UDP and TCP queries using a [`QueryHandler`].
///
/// The server rejects requests that are not a single standard query before they reach the handler,
/// and fills in the message-level fields of each response.
pub struct HickoryServer<H: QueryHandler> {
    inner: Server<ServerHandler<H>>,
    tcp_idle_timeout: Duration,
}

impl<H: QueryHandler> HickoryServer<H> {
    pub fn new(handler: H, options: ServerOptions) -> Self {
        let handler = ServerHandler {
            handler: Arc::new(handler),
            permits: Arc::new(Semaphore::new(options.max_concurrent_queries)),
            query_timeout: options.query_timeout,
        };
        Self {
            inner: Server::new(handler),
            tcp_idle_timeout: options.tcp_idle_timeout,
        }
    }

    /// Starts serving queries received on `socket`.
    pub fn register_udp_socket(&mut self, socket: UdpSocket) {
        self.inner.register_socket(socket);
    }

    /// Starts serving queries from connections accepted on `listener`.
    pub fn register_tcp_listener(&mut self, listener: TcpListener) {
        self.inner
            .register_listener(listener, self.tcp_idle_timeout, TCP_RESPONSE_BUFFER);
    }

    /// Runs until every registered socket and listener has stopped.
    pub async fn block_until_done(&mut self) -> Result<(), NetError> {
        self.inner.block_until_done().await
    }

    /// Stops accepting queries and waits for the registered sockets and listeners to stop.
    pub async fn shutdown_gracefully(&mut self) -> Result<(), NetError> {
        self.inner.shutdown_gracefully().await
    }
}

/// Adapts a [`QueryHandler`] to the per-request interface of `hickory-server`.
struct ServerHandler<H> {
    handler: Arc<H>,
    permits: Arc<Semaphore>,
    query_timeout: Duration,
}

#[async_trait::async_trait]
impl<H: QueryHandler> RequestHandler for ServerHandler<H> {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let response = self.respond(request).await;

        let mut metadata = Metadata::response_from_request(&request.metadata);
        metadata.recursion_available = true;
        metadata.response_code = response.rcode;

        let edns = request.edns.as_ref().map(|request_edns| {
            let mut edns = Edns::new();
            edns.set_max_payload(request_edns.max_payload().clamp(512, MAX_UDP_PAYLOAD));
            edns.set_rcode_high(response.rcode.high());
            edns
        });

        let message = MessageResponseBuilder::new(&request.queries, edns.as_ref()).build(
            metadata,
            response.answers.iter(),
            response.authority.iter(),
            iter::empty(),
            iter::empty(),
        );
        match response_handle.send_response(message).await {
            Ok(info) => info,
            Err(error) => {
                error!(%error, "failed to send response");
                metadata.response_code = ResponseCode::ServFail;
                ResponseInfo::from(Header {
                    metadata,
                    counts: HeaderCounts::default(),
                })
            }
        }
    }
}

impl<H: QueryHandler> ServerHandler<H> {
    async fn respond(&self, request: &Request) -> QueryResponse {
        match self.validate(request) {
            Ok(query_request) => self.dispatch(query_request).await,
            Err(rcode) => QueryResponse {
                rcode,
                ..Default::default()
            },
        }
    }

    fn validate(&self, request: &Request) -> Result<QueryRequest, ResponseCode> {
        if request.metadata.op_code != OpCode::Query {
            return Err(ResponseCode::NotImp);
        }
        if request.edns.as_ref().is_some_and(|edns| edns.version() > 0) {
            return Err(ResponseCode::BADVERS);
        }
        let transport = match request.protocol() {
            Protocol::Udp => Transport::Udp,
            Protocol::Tcp => Transport::Tcp,
            protocol => {
                error!(%protocol, "query received on an unsupported protocol");
                return Err(ResponseCode::NotImp);
            }
        };
        let info = request.request_info().map_err(|_| ResponseCode::FormErr)?;
        Ok(QueryRequest {
            query: info.query.original().clone(),
            peer: request.src(),
            transport,
        })
    }

    /// Runs the handler in its own task, so that a panic becomes a `SERVFAIL` response and the
    /// handler is aborted when the query times out.
    async fn dispatch(&self, request: QueryRequest) -> QueryResponse {
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            warn!(peer = %request.peer, "too many concurrent queries");
            return server_failure();
        };
        let peer = request.peer;

        let mut tasks = JoinSet::new();
        tasks.spawn(handle_query(self.handler.clone(), request, permit));

        match timeout(self.query_timeout, tasks.join_next()).await {
            Ok(Some(Ok(response))) => response,
            Ok(Some(Err(error))) => {
                error!(%peer, %error, "query handler failed");
                server_failure()
            }
            Ok(None) => unreachable!("a task was spawned above"),
            Err(_) => {
                warn!(%peer, "query handler timed out");
                server_failure()
            }
        }
    }
}

async fn handle_query<H: QueryHandler>(
    handler: Arc<H>,
    request: QueryRequest,
    _permit: OwnedSemaphorePermit,
) -> QueryResponse {
    handler.handle(request).await
}

fn server_failure() -> QueryResponse {
    QueryResponse {
        rcode: ResponseCode::ServFail,
        ..Default::default()
    }
}
