//! Mondenkind ProxyBox
//!
//! The gateway process: wires the policy from `mondenkind-core` into the network components.

pub mod config;
pub mod dns;
mod net;

pub use net::is_public_address;
