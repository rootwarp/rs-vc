//! `cl-store`: serves `ethswarm.store.v1`, the read side of the store env cl-chain writes.
//!
//! - [`reader`]: the env opened read-only (`MDBX_RDONLY`). Every read is one read transaction
//!   that reads the stamp row with its data, under a per-call deadline; no stamp, no data.
//! - `ranges`: finalized block ranges ([`Reader::finalized_rows`], then
//!   [`Reader::finalized_block`] for each), under the same rules,
//!   from the finalized slot index cl-chain writes: any depth in one seek; and finalized blocks
//!   by root ([`Reader::blocks_by_root`]). Finalized column ranges (`ranges::columns`) read the
//!   column env the same way: at or below its watermark, refused below the custody claim.
//! - `envelopes`: payload envelopes of finalized blocks, by range ([`Reader::finalized_envelopes`])
//!   and by root ([`Reader::envelopes_by_root`]).
//! - [`server`]: the `StoreService`: `GetBlock`, `GetBlocksByRange`, `GetChainHead`,
//!   `GetBlocksByRoot`, `GetEnvelopesByRange`, `GetEnvelopesByRoot`, the streamed parent walk `GetBlocksByHead`, and `GetDataColumnsByRange`
//!   when the column env is attached ([`server::StoreServer::with_columns`]), behind the `ipc`
//!   contract layer and the method ACL ([`server::store_acl`]: cl-api, cl-sync, cl-p2p). The
//!   other RPCs run the contract checks and answer `UNIMPLEMENTED`. `GetState` serves a stored
//!   epoch snapshot as JSON; a snapshot the table does not hold is `NOT_FOUND`, and full SSZ is
//!   not a unary response. `GetValidators` streams an unfiltered validator list one chunk at a
//!   time from that snapshot. `GetStateSsz` streams the stored SSZ of that snapshot in chunks of
//!   at most `MAX_PAYLOAD_SIZE`. `tests/contract.rs` runs the contract suite against the server, in
//!   process and over a Unix socket.
//! - [`stamp`]: the client side every caller of cl-store uses: a response without its full
//!   `ReadMeta` stamp is refused.
//! - [`recover`]: an env as the server holds it ([`Recovering`]): the store env, and the column
//!   env ([`Columns`]). An env that wants recovery or does not open is `UNAVAILABLE` and is
//!   reopened read-only on a bounded backoff; cl-store never recovers it itself.
//! - [`follow`]: the chain.v1 events follower ([`Follower`]): liveness, `follower_lag` and the
//!   reopen hint. Never the stamp's source, and no read waits on it.
//! - [`settings`]: the `[store]` table (the two envs and cl-chain's events socket).
//! - [`service`]: the `cl-store` process: its config, the server behind the ACL, the follower,
//!   the drain on SIGTERM and the exit codes. `tests/service.rs` runs the real binary.

mod backoff;
mod columns;
mod envelopes;
#[cfg(any(test, feature = "test-hooks"))]
pub mod fixture;
pub mod follow;
mod ranges;
pub mod reader;
pub mod recover;
pub mod server;
pub mod service;
pub mod settings;
pub mod stamp;
mod state;
#[cfg(test)]
mod testkit;

pub use backoff::Backoff;
pub use columns::Columns;
pub use envelopes::{Envelopes, StoredEnvelope};
pub use follow::{Followed, Follower, CHAIN_METHODS};
pub use ranges::{AtRoot, FinalizedRow};
pub use reader::{BlockRef, Deadline, ReadError, Reader};
pub use recover::{Handle, Recovering};
pub use server::{store_acl, Callers, StoreServer};
