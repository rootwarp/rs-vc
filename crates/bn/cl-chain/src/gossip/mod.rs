//! Gossip validation in the chain core's service: `GossipService/Validate` ([`server`]) and the
//! validation of each message by its topic ([`dispatch`], and `gossip/columns.rs` for a column), with the
//! import of the blocks that it accepts ([`imports`]), and `WatchSubscriptions` ([`subscriptions`]).

mod columns;
mod decoded;
pub mod dispatch;
pub mod imports;
pub mod server;
pub mod subscriptions;

pub use decoded::{MAX_ENVELOPE_DECODED_PER_BYTE, SMALL_OPERATION};
pub use dispatch::{Dispatch, VALIDATE_TIMEOUT};
pub use imports::MAX_GOSSIP_IMPORTS;
pub use server::{GossipServer, MAX_BATCH_MESSAGES};
