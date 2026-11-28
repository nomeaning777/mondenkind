//! Mondenkind Matrix
//!
//! An approval channel over Matrix: requests are posted to approvers in end-to-end encrypted
//! rooms, a direct chat with each approver or a group's room, and decided by reacting to the
//! post (✅ or ❌) or replying to it (`approve 2h`, `deny <reason>`). The crate talks to the
//! homeserver through `matrix-sdk` and knows nothing about the policy; see
//! `mondenkind-approval` for the seam it implements.

// The SDK's futures are deep: proving that one is `Send` takes more than the default.
#![recursion_limit = "256"]

pub mod channel;
pub mod ids;
pub mod inbound;
pub mod post;
pub mod render;
pub mod reply;
pub mod sdk;
#[cfg(test)]
mod size_tests;

pub use channel::{CHANNEL_NAME, Matrix, MatrixChannel};
pub use ids::{is_room_id, is_user_id};
pub use render::{Message, render};
pub use sdk::{Bot, Settings};
