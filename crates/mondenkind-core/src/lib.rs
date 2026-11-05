//! Mondenkind Core
//!
//! Domain model and policy evaluation shared by every component of mondenkind.
//! This crate performs no IO.

mod domain;
mod environment;
mod grant;
mod id;
mod permission;
mod permission_set;
mod policy;
mod principal;
mod request;

pub use domain::{
    DomainError, DomainMatcher, DomainMatcherError, DomainName, DomainRegex, MAX_DOMAIN_LEN,
    MAX_LABEL_LEN, REGEX_PREFIX, SUFFIX_PREFIX,
};
pub use environment::IsolatedEnvironment;
pub use grant::{Grant, Provenance};
pub use id::{EnvironmentId, GroupId, IdError, MAX_ID_LEN, PermissionSetId, RequestId, UserId};
pub use permission::Permission;
pub use permission_set::PermissionSet;
pub use policy::{Attachment, Decision, DenyReason, Policy, PolicyError, RequestLimits};
pub use principal::Principal;
pub use request::{PermissionRequest, RequestError, RequestState, RequestedItem};
