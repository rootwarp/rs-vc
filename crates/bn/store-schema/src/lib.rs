//! The MDBX env cl-chain writes (ADR-008): its options, tables, keys and schema version, shared
//! by the one writer (cl-chain) and every reader (cl-store), so no two openers can disagree on
//! sync mode, `max_tables` or geometry (`MDBX_INCOMPATIBLE`).
//!
//! # Layout
//!
//! | table ([`tables`])  | key ([`keys`])                                  | value                       |
//! |---------------------|-------------------------------------------------|-----------------------------|
//! | `columns`           | `slot (u64 BE) ‖ block_root (32) ‖ column_index (u64 BE)` | SSZ `DataColumnSidecar` (cl-chain-columns) |
//! | `column_roots`      | `block_root (32)`                               | `slot (u64 BE)`             |
//! | `column_links`      | `block_root (32)`                               | cl-chain-columns' `BlockLink` |
//! | `meta`              | ASCII name                                      | per row, below              |
//! | `blocks`            | [`keys::slot_root_key`]: `slot (u64 BE) ‖ block_root (32)` | SSZ `SignedBeaconBlock` ([`blocks::put`]) |
//! | `block_index`       | `block_root (32)`                               | `slot (u64 BE)` ([`blocks::put`]) |
//! | `states`            | [`keys::epoch_state_key`]: `epoch (u64 BE) ‖ state_root (32)` | snappy-compressed SSZ `BeaconState` |
//! | `envelopes`         | [`keys::slot_root_key`] of its block            | SSZ `SignedExecutionPayloadEnvelope` ([`envelopes::put`]) |
//! | `fc_snapshot`       | [`keys::epoch_key`]: `epoch (u64 BE)`           | header and body, one row per epoch boundary |
//! | `finalized_slots`   | `slot (u64 BE)`                                 | the root of the stamp's finalized chain's block there ([`finalized`]) |
//! | `deposit_verdicts`  | [`keys::deposit_verdict_key`]: `signing_root (32) ‖ signature (96)` | 1 valid, 0 invalid (`u8`) |
//!
//! `meta` rows: [`keys::SCHEMA_VERSION_KEY`] (`u64 BE`, [`version`]); [`keys::STAMP_KEY`], the
//! head/finalized [`stamp`], 88 bytes, that every write transaction commits ([`txn::commit`]);
//! [`keys::FINALIZED_INDEX_FROM_KEY`], the lowest slot `finalized_slots` covers (`u64 BE`);
//! [`keys::CONFIRMED_ROOT_KEY`], the root of the latest confirmed block (32 bytes);
//! [`keys::ENVELOPES_SETTLED_KEY`], the slot that the prune of `envelopes` goes on from (`u64 BE`);
//! [`keys::OLDEST_SLOT_KEY`], the slot of the lowest stored block, and
//! [`keys::BACKFILL_COMPLETE_KEY`], the start of the serve window once its blocks are all there (each
//! `u64 BE`, [`backfill`]);
//! cl-chain-columns' custody and watermark rows (`cgc`, `finalized_slot`, ...); the
//! non-finality disk budget's counters ([`budget`]: `budget_<kind>`, 16 bytes). The version
//! check reads only its own row, so a new row never needs a migration.
//!
//! A block's root is `hash_tree_root(block.message)` and its slot the block's own, both from its
//! SSZ ([`blocks::put`]), and its `block_index` row is written in the same transaction. Every
//! write transaction commits through [`txn::commit`], which writes the stamp; before the first
//! stamp only the writer's open commits, through its own path, refused if a block is stored: a
//! reader's snapshot never holds a block newer than its stamp's head, nor a stamp whose blocks
//! are missing, nor blocks with no stamp.
//!
//! The column tables keep the names cl-chain-columns gave them (logically
//! `columns_unfinalized`): renaming them would rewrite every existing env. The C4 restart file
//! set (anchor, finalized pair, import log) is not in this env: it is cl-chain's
//! `persist::durable`.
//!
//! # Opening
//!
//! - [`env::open_writer`]: takes the writer guard (`writer.guard`, a tiny env opened
//!   `MDBX_EXCLUSIVE`; a live holder is [`Error::WriterHeld`]), opens the env read-write with
//!   `SyncMode::Durable` and `max_tables` = [`tables::MAX_TABLES`] set before any table is
//!   created, checks the requested geometry, then in one write transaction checks the schema
//!   version and the table names, creates every missing table (upgrading a version-1 or -2 env
//!   in place) and writes the version row. It does not fill the finalized slot index of an
//!   upgraded env ([`finalized`]). It owns the env's layout on disk:
//!   the directory 0750 (a setgid bit kept), `mdbx.dat` 0640, `mdbx.lck` 0660, whatever the
//!   umask, on every open; the files take the directory's group (the store group).
//! - [`env::open_reader`]: `MDBX_RDONLY` with the same options; it never opens or creates the
//!   writer guard, and refuses a version or a table name it does not know, as the writer does,
//!   and a version-1 or -2 env the writer has not upgraded yet.

pub mod backfill;
pub mod blocks;
pub mod budget;
pub mod env;
pub mod envelopes;
mod error;
pub mod finalized;
pub mod keys;
pub mod stamp;
pub mod tables;
pub mod txn;
pub mod version;

#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod testkit;

pub use error::{Error, Result};
