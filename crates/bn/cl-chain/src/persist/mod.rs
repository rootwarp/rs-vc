//! cl-chain's own durable state outside MDBX.
//!
//! [`durable`] is the C4 file set under `<datadir>/durable/`: the anchor, the latest finalized
//! block and state, and the log of imported blocks, each written atomically (temp file, fsync,
//! rename, fsync dir) and versioned on its own. The bulk tables (blocks, states, columns) are
//! the MDBX env of `store-schema`.
//!
//! [`budget`] is the non-finality disk budget over that env: the caps on unfinalized data, the
//! reserved free-space floor and its import gate, the envelope window and their metrics.
//! [`state_snapshot`] writes one snappy-compressed post-state per epoch into the MDBX `states`
//! table, in the import transaction, and prunes it when finality moves or a new snapshot is stored.
//! [`fc_snapshot`] writes one fork-choice snapshot per epoch boundary into `fc_snapshot` in
//! that same transaction, and prunes it there to the last two epochs above finality plus the
//! finalized epoch. `deposit_verdicts` keeps the verdict of each deposit signature of an import,
//! in that same transaction. [`envelopes`] keeps the execution payload envelope of each imported
//! payload, and prunes it in the import transaction that moves finality. [`fc_restore`] reads those rows back at startup.
//! [`confirmed_root`] keeps the latest confirmed block of the fast confirmation rule.

pub(crate) mod atomic;
mod base;
pub mod budget;
pub mod confirmed_root;
mod crc32c;
pub(crate) mod deposit_verdicts;
mod dir;
pub mod durable;
pub mod envelopes;
pub mod fc_restore;
pub mod fc_snapshot;
mod import_log;
pub(crate) mod state_file;
pub mod state_snapshot;
#[cfg(test)]
pub(crate) mod verdict_frame;

pub use deposit_verdicts::decode as decode_deposit_verdict;
