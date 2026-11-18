//! Mondenkind Warpgate
//!
//! What ProxyBox asks of a [Warpgate] bastion over its HTTP API: which release it is, and,
//! in time, the users, keys and role assignments ProxyBox keeps there for its environments.
//!
//! Nothing here knows of environments or permission sets. This is the bastion's side alone:
//! [`Api`] speaks to one Warpgate with one token, and [`Version`] says what a release does
//! by itself, which is what ProxyBox has to know before it leans on it.
//!
//! [Warpgate]: https://github.com/warp-tech/warpgate

mod api;
mod version;

pub use api::{Api, ApiError};
pub use version::Version;
