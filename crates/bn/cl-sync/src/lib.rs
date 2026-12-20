//! `cl-sync`: serves `ethswarm.sync.v1`, checkpoint, range and backfill sync.
//!
//! [`service`] is the process: its config ([`settings`]), its socket, its exit codes. [`server`]
//! answers the RPCs. No sync runs in the service yet, and both RPCs say so.
//! `tests/contract.rs` runs the contract suite against the server, in process and over a Unix
//! socket. The parts that the service will run:
//!
//! [`checkpoint`] is the checkpoint-sync anchor fetcher behind the `anchor-fetch` binary: one
//! finalized root agreed by two providers of different operators, the block and state fetched
//! by root, and every root checked before `anchor.json` is written.
//!
//! [`bootstrap`] hands that anchor to cl-chain. No binary calls it yet.
//!
//! [`range`] downloads the blocks after the anchor from the peers of cl-p2p. No binary calls it yet.
//!
//! [`backfill`] downloads the blocks below the anchor, and the custody columns of slots whose blocks
//! are already imported. No binary calls it yet.

pub mod backfill;
pub mod bootstrap;
pub mod checkpoint;
pub mod range;
pub mod server;
pub mod service;
pub mod settings;
