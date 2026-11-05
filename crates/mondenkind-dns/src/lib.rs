//! Mondenkind DNS
//!
//! This crate provides a DNS client and server implementation.

use std::error::Error;
use std::future::Future;
use std::net::SocketAddr;

pub use hickory_proto::op::{Query, ResponseCode};
pub use hickory_proto::rr::Record;

mod resolver;
mod server;

pub use resolver::HickoryResolver;
pub use server::{HickoryServer, ServerOptions};

/// Transport protocol a query was received on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Udp,
    Tcp,
}

/// A validated query passed from the server to a [`QueryHandler`].
#[derive(Clone, Debug)]
pub struct QueryRequest {
    /// The only question in the request.
    pub query: Query,
    /// Address of the client that sent the request.
    pub peer: SocketAddr,
    /// Transport the request was received on.
    pub transport: Transport,
}

/// Result of answering a [`Query`].
///
/// Negative answers such as `NXDOMAIN` are represented by `rcode`, not by an error.
/// Message-level fields (ID, question, flags, EDNS) are the responsibility of the server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryResponse {
    pub rcode: ResponseCode,
    /// Answer section, including any CNAME chain.
    pub answers: Vec<Record>,
    /// Authority section, including the SOA record used for negative caching.
    pub authority: Vec<Record>,
}

/// Callback invoked by the server for each query.
///
/// Implementations must be cancel safe: the server may drop the returned future when a query
/// times out.
pub trait QueryHandler: Send + Sync + 'static {
    fn handle(&self, request: QueryRequest) -> impl Future<Output = QueryResponse> + Send;
}

/// Resolves queries using an upstream source.
///
/// Implementations do not apply access control.
pub trait Resolver: Send + Sync + 'static {
    type Error: Error + Send + Sync + 'static;

    fn resolve(
        &self,
        query: &Query,
    ) -> impl Future<Output = Result<QueryResponse, Self::Error>> + Send;
}
