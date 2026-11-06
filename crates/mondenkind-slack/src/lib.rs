//! Mondenkind Slack
//!
//! An approval channel over Slack: requests are posted to approvers as messages with buttons,
//! and the approvers' clicks come back over Socket Mode. The crate talks to Slack directly and
//! knows nothing about the policy; see `mondenkind-approval` for the seam it implements.

pub mod web;

pub use web::{Token, WebApi, WebApiError};
