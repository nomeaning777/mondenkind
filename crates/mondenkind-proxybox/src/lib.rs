//! Mondenkind ProxyBox
//!
//! The gateway process: wires the policy from `mondenkind-core` into the network components.

pub mod access;
pub mod addresses;
pub mod admin;
pub mod api;
pub mod approval;
pub mod audit;
pub mod builtin;
pub mod cloudsql;
pub mod config;
pub mod definitions;
pub mod dist;
pub mod dns;
pub mod duration;
pub mod egress;
pub mod env_log;
pub mod environment_names;
pub mod forward;
pub mod gcp;
pub mod github;
pub mod github_login;
pub mod github_user;
pub mod google;
pub mod google_login;
pub mod http;
pub mod identity;
pub mod inspect;
pub mod jwt;
pub mod kubernetes;
pub mod mcp;
mod net;
pub mod notify;
pub mod ntp;
mod oauth;
pub mod oidc;
pub mod pagerduty;
pub mod pagerduty_login;
pub mod private_names;
pub mod request_rules;
#[cfg(test)]
mod request_rules_tests;
pub mod resolve;
pub mod secrets;
pub mod service_accounts;
pub mod skills;
pub mod slack;
pub mod slack_login;
pub mod ssh;
pub mod state;
pub mod supplies;
pub mod tailnet;
#[cfg(test)]
mod temporary_tests;
#[cfg(test)]
mod test_log;
#[cfg(test)]
mod upstream_tests;
pub mod upstreams;
pub mod user_api;
pub mod warpgate;
pub mod warpgate_login;
pub mod warpgate_names;
pub mod warpgate_plan;
pub mod warpgate_round;
pub mod warpgate_sync;

pub use net::{
    AddressRefused, check_declared_tcp_address, check_requested_tcp_address, is_public_address,
};
pub use state::SharedPolicy;
