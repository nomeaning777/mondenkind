//! Mondenkind Warpgate
//!
//! What ProxyBox asks of a [Warpgate] bastion over its HTTP API: which release it is, what
//! its own token may do there, and the users it keeps there for its environments, with the
//! keys they log in with and the roles they hold.
//!
//! Nothing here knows of environments or permission sets. This is the bastion's side alone:
//! [`Api`] speaks to one Warpgate with one token, over connections it opens itself or that
//! a [`Dial`] opens, [`Version`] says what a release does by itself, [`Permissions`] what a
//! token may do against what the calls need, [`User`] is a user as Warpgate has one,
//! [`Username`] a name for one that a login can say, with the logins that say it,
//! [`PublicKey`] a key a user logs in with, [`Role`] what targets are attached to,
//! [`Assignment`] a role as a user holds it, and [`Target`] what a role reaches.
//!
//! [Warpgate]: https://github.com/warp-tech/warpgate

mod api;
mod dial;
mod key;
mod permissions;
mod role;
mod target;
mod user;
mod username;
mod version;

pub use api::{Api, ApiError, Told};
pub use dial::{Dial, Dialed, Dialing, Stream};
pub use key::{KeyId, PublicKey};
pub use permissions::Permissions;
pub use role::{Assignment, Role, RoleId, to_the_second};
pub use target::{Target, TargetKind};
pub use user::{User, UserId};
pub use username::{MAX_USERNAME_LEN, Username, UsernameError};
pub use version::Version;
