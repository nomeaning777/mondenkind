//! Mondenkind Core
//!
//! Domain model and policy evaluation shared by every component of mondenkind.
//! This crate performs no IO.

mod id;
mod principal;

pub use id::{EnvironmentId, GroupId, IdError, MAX_ID_LEN, UserId};
pub use principal::Principal;
