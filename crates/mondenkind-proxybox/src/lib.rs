//! Mondenkind ProxyBox
//!
//! The gateway process: wires the policy from `mondenkind-core` into the network components.

pub mod access;
pub mod api;
pub mod approval;
pub mod config;
pub mod dns;
pub mod duration;
pub mod http;
mod net;
pub mod notify;
pub mod resolve;

pub use access::SharedPolicy;
pub use net::is_public_address;
