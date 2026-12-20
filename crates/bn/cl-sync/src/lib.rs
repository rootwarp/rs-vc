//! `cl-sync`: serves `ethswarm.sync.v1`, checkpoint, range and backfill sync.
//!
//! [`service`] is the process: its config ([`settings`]), its socket, its exit codes. [`server`]
//! answers the RPCs. [`sync_loop`] gives cl-chain an anchor if it has none, and then the blocks up to the
//! finalized checkpoint of the peers. There is no sync to the head and no backfill in the service yet, and
//! the RPCs say so.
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
//! [`backfill`] downloads the blocks below the anchor, and the custody columns of slots whose blocks
//! are already imported. No binary calls it yet.

pub mod backfill;
pub mod bootstrap;
pub mod checkpoint;
mod import;
pub mod range;
pub mod server;
pub mod service;
pub mod settings;
pub mod sync_loop;
