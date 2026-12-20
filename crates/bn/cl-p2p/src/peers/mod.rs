//! What the probe records about its peers.
//!
//! - [`manager`]: the Goodbye ledger ([`manager::GoodbyeLedger`]), reason-3 Goodbyes from
//!   Status-valid peers per hour against a threshold, the DA candidate cooldown
//!   ([`manager::DaCandidates`]), the disconnect of graylisted peers
//!   ([`manager::GraylistWatch`]), and the peer table of reserved outbound slots
//!   ([`manager::PeerTable`]).
//! - [`bans`]: the banned peers, the refusal of their connections, and their file.
//! - [`columns`]: what each peer did with our column requests, for the order of the next ones.
//! - [`context`]: what is logged next to each reason-3 Goodbye.
//! - [`ip_asn`]: the cap on the peers of one autonomous system, and its table.
//! - [`scoring`]: gossipsub's peer score: its parameters, its thresholds and the application
//!   score.

pub mod bans;
pub mod columns;
pub mod context;
pub mod da;
pub mod ip_asn;
pub mod manager;
pub mod scoring;
pub(crate) mod slots;
