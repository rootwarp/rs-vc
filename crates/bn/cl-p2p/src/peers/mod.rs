//! What the probe records about its peers.
//!
//! - [`manager`]: the Goodbye ledger ([`manager::GoodbyeLedger`]), reason-3 Goodbyes from
//!   Status-valid peers per hour against a threshold, and the DA candidate cooldown
//!   ([`manager::DaCandidates`]).
//! - [`context`]: what is logged next to each reason-3 Goodbye.
//! - [`scoring`]: gossipsub's peer score: its parameters, its thresholds and the application
//!   score.

pub mod context;
pub mod da;
pub mod manager;
pub mod scoring;
