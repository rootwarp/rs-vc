//! `cl-sync`: serves `ethswarm.sync.v1`, checkpoint, range and backfill sync.
//!
//! [`service`] is the process: its config ([`settings`]), its socket, its exit codes. [`server`]
//! answers the RPCs. [`sync_loop`] gives cl-chain an anchor if it has none, then the blocks up to the
//! head of the peers, and then those below the anchor.
//! `tests/contract.rs` runs the contract suite against the server, in process and over a Unix
//! socket. The parts:
//!
//! [`checkpoint`] is the checkpoint-sync anchor fetcher behind the `anchor-fetch` binary: one
//! finalized root agreed by two providers of different operators, the block and state fetched
//! by root, and every root checked before `anchor.json` is written.
//!
//! [`bootstrap`] hands that anchor to cl-chain.
//!
//! [`range`] downloads the blocks after the anchor from the peers of cl-p2p.
//!
//! [`envelopes`] asks for the payload envelopes of one block batch.
//!
//! [`backfill`] downloads the blocks below the anchor, and the custody columns of slots whose blocks
//! are already imported. The service fills those columns after the block window is complete, when
//! `[sync] node_id` names this node.

pub mod backfill;
pub mod bootstrap;
pub mod checkpoint;
pub mod envelopes;
mod import;
pub mod range;
pub mod server;
pub mod service;
pub mod settings;
pub mod sync_loop;
