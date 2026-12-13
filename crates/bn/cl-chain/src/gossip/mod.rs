//! Gossip validation in the chain core's service: `GossipService/Validate` ([`server`]) and the
//! validation of each message by its topic ([`dispatch`]).

pub mod dispatch;
pub mod server;

pub use dispatch::{Dispatch, VALIDATE_TIMEOUT};
pub use server::{GossipServer, MAX_BATCH_MESSAGES};
