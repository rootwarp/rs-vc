//! Table names of the env. A name is part of the on-disk format: never rename one, add a table.

use libmdbx::{NoWriteMap, Transaction, TransactionKind};

use crate::{Error, Result};

/// Column sidecars by `slot ‖ block_root ‖ column_index` (cl-chain-columns).
pub const COLUMNS: &str = "columns";
/// Block root → the slot that prefixes its column keys (cl-chain-columns).
pub const COLUMN_ROOTS: &str = "column_roots";
/// Block root → how the block ties to the stored block before it (cl-chain-columns).
pub const COLUMN_LINKS: &str = "column_links";
/// Small named rows: the schema version, the stamp ([`crate::stamp`]) and cl-chain-columns'
/// rows ([`crate::keys`]).
pub const META: &str = "meta";
/// Imported blocks by [`crate::keys::slot_root_key`].
pub const BLOCKS: &str = "blocks";
/// Post-states by [`crate::keys::epoch_state_key`] (`epoch (u64 BE) ‖ state_root`). The value
/// is snappy-compressed SSZ of that post-state, written by cl-chain in the import transaction.
pub const STATES: &str = "states";
/// Block root → its slot (`u64 BE`), written with its `blocks` row ([`crate::blocks::put`]).
pub const BLOCK_INDEX: &str = "block_index";
/// Execution payload envelopes (Gloas) by [`crate::keys::slot_root_key`] of their block
/// ([`crate::envelopes`]), written by cl-chain once the payload is verified.
pub const ENVELOPES: &str = "envelopes";
/// Fork-choice snapshot by [`crate::keys::epoch_key`] (`epoch` u64 BE). One row per epoch
/// boundary. The value is the little-endian header and body, written by cl-chain in the
/// import transaction.
pub const FC_SNAPSHOT: &str = "fc_snapshot";
/// Slot (`u64 BE`) → the root of the stamp's finalized chain's block there
/// ([`crate::finalized`]), written with the stamp that finalizes it.
pub const FINALIZED_SLOTS: &str = "finalized_slots";
/// The verdict of one deposit signature by [`crate::keys::deposit_verdict_key`], one byte (1
/// valid, 0 invalid), written by cl-chain in the import transaction. Only cl-chain reads it.
pub const DEPOSIT_VERDICTS: &str = "deposit_verdicts";

/// Every table, in creation order: the four cl-chain-columns tables of before, then schema 1's,
/// then schema 2's, then schema 3's, then `deposit_verdicts`, which came with no new version
/// ([`crate::version`]). Any other named table in the env refuses every open
/// ([`Error::UnknownTable`]).
pub const TABLES: [&str; 11] = [
    COLUMNS,
    COLUMN_ROOTS,
    META,
    COLUMN_LINKS,
    BLOCKS,
    STATES,
    BLOCK_INDEX,
    ENVELOPES,
    FC_SNAPSHOT,
    FINALIZED_SLOTS,
    DEPOSIT_VERDICTS,
];

/// `max_tables` of every open, set before any table is created or opened (`None` makes every
/// named table `MDBX_DBS_FULL`). Leaves room for later tables without changing it.
pub const MAX_TABLES: u64 = 16;

const _: () = assert!(TABLES.len() as u64 + 4 <= MAX_TABLES);

/// Refuses any name in the main DB, the list of named tables, that is not in [`TABLES`].
pub(crate) fn check_known<K: TransactionKind>(txn: &Transaction<'_, K, NoWriteMap>) -> Result<()> {
    let main = txn.open_table(None)?;
    for row in txn.cursor(&main)?.iter::<Vec<u8>, ()>() {
        let (name, ()) = row?;
        if !TABLES.iter().any(|t| t.as_bytes() == name) {
            return Err(Error::UnknownTable { name: String::from_utf8_lossy(&name).into_owned() });
        }
    }
    Ok(())
}

/// Refuses a column store from before [`COLUMN_LINKS`].
pub(crate) fn check_links<K: TransactionKind>(txn: &Transaction<'_, K, NoWriteMap>) -> Result<()> {
    let has = |table| match txn.open_table(Some(table)) {
        Ok(_) => Ok(true),
        Err(libmdbx::Error::NotFound) => Ok(false),
        Err(e) => Err(Error::from(e)),
    };
    if has(COLUMNS)? && !has(COLUMN_LINKS)? {
        return Err(Error::NeedsColumnWriter);
    }
    Ok(())
}
