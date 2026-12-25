//! Capture and replay tooling for live-network runs.
//!
//! - [`archive`]: the block/column archiver. A capture writes gossip payloads exactly as the
//!   wire delivered them into `<network>/<slot_start>-<slot_end>/<topic>/<slot>_<root>.ssz_snappy`
//!   segments, each sealed by a `manifest.toml` with every file's sha256 and the fork digest
//!   schedule over its slot range; replay opens an archive only through
//!   [`archive::open_verified`], which refuses any mismatch, a fork digest that is not its
//!   slot's included.
//! - [`collector`]: the gossip/SSE arrival collector. Each arrival is stamped with a monotonic
//!   and a wall clock before anything decodes it; slot-relative and envelope-relative offsets
//!   are computed from the records afterwards.
//! - [`export_blocks`]: a devnet's blocks and roots from genesis to an export slot, plus its
//!   genesis state, read from a beacon API into an archive segment and an `export.toml` that
//!   [`export_blocks::open_export_pinned`] verifies (through [`archive::open_verified`]) against
//!   the `export_sha256` from the run log before replay.
//! - `replay` (feature `replay`): replay of that export from the genesis state. Each block runs
//!   `state_transition(..., validate_result = true)` on the in-process BLS backend, and the
//!   post-state root must equal `block.state_root`. The first mismatch writes the pre-state,
//!   the block and our post-state and stops. The feature is not default, so a dev-dependency
//!   on this crate does not link `crypto-bls/verify`.
//!
//! - `anchor` (feature `test-support`): the checked anchor (state and signed block) of an
//!   `anchor-fetch` output directory, with `anchor.json` as its commit marker. Only tests load
//!   an anchor this way, so a tool that links this crate without the feature does not link the
//!   loader.
//! - `checkpoint_server` (feature `checkpoint-server`): loopback checkpoint providers for tests,
//!   honest or with one fault.
//! - `da_peers` (feature `da-peers`): in-process data-availability peers. Each one serves
//!   p2p.v1 `RequestDataColumnsByRoot` and column gossip. Tests opt in.
//!
//! The crate never links `cl-sync`: replay reads `anchor-fetch`'s output directory instead.

#[cfg(feature = "test-support")]
pub mod anchor;
pub mod archive;
pub mod collector;
pub mod export_blocks;
pub mod gossip_replay;
#[cfg(feature = "replay")]
pub mod replay;

/// Scriptable, JWT-authenticated loopback Engine API fixture (dev-dependencies only).
#[cfg(feature = "mock-el")]
pub mod mock_el;

#[cfg(feature = "checkpoint-server")]
pub mod checkpoint_server;

/// In-process data-availability peers (feature `da-peers`).
#[cfg(feature = "da-peers")]
pub mod da_peers;

/// Sybil attackers from one /24, and the exit-1g saturation run (feature `sybil`).
#[cfg(feature = "sybil")]
pub mod sybil;

/// Epoch-aligned checkpoint comparison and soak records.
#[cfg(feature = "soak")]
pub mod root_diff;

/// Second-reference-CL adapter for the soak tool's chain.v1 reads, not a production chain.
#[cfg(feature = "soak")]
pub mod query_stub;

/// Slot-aligned head-lag samples and run-wide percentile/recovery computation.
#[cfg(feature = "soak")]
pub mod head_lag;
