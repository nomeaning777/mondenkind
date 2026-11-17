//! Mondenkind Slack
//!
//! An approval channel over Slack: requests are posted to approvers as messages with buttons,
//! and the approvers' clicks come back over Socket Mode. The crate talks to Slack directly and
//! knows nothing about the policy; see `mondenkind-approval` for the seam it implements.

pub mod channel;
pub mod interaction;
pub mod render;
pub mod socket;
pub mod web;

pub use channel::{CHANNEL_NAME, SlackChannel, is_channel_id};
pub use render::{Message, render};
pub use socket::{Envelope, EnvelopeHandler, SocketMode};
pub use web::{Token, WebApi, WebApiError};
