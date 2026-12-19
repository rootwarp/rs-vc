//! The deposit verdicts of the live imports, kept for a restart (`deposit_verdicts`).
//!
//! The import transaction writes each deposit verdict that its transition can have read, with the
//! block ([`put`]). So a recorded import has its verdicts on disk, and a restart that replays the
//! block reads them ([`get`]): it needs no cl-verify and does not wait for one. A verdict is a fact
//! about one signature, so the key has no block: a deposit of a later import is the same row.
//!
//! The rows stay as long as the `blocks` rows, which nothing prunes: a replay can start at the
//! durable anchor. A block adds at most one row for each of its builder deposit requests, and one for
//! each pending deposit of the epoch boundaries that it crosses.

use libmdbx::WriteFlags;
use state_transition::SignatureSet;
use store_schema::keys::deposit_verdict_key;
use store_schema::tables::DEPOSIT_VERDICTS;
use store_schema::txn::{ReadTxn, RwTxn};
use store_schema::Error;

const INVALID: [u8; 1] = [0];
const VALID: [u8; 1] = [1];

fn key(set: &SignatureSet) -> [u8; store_schema::keys::DEPOSIT_VERDICT_KEY_LEN] {
    deposit_verdict_key(&set.signing_root().0, set.signature())
}

/// Writes `verdicts` in `txn`, the transaction of the import that read them.
pub(crate) fn put(txn: &RwTxn<'_>, verdicts: &[(SignatureSet, bool)]) -> Result<(), Error> {
    if verdicts.is_empty() {
        return Ok(());
    }
    let table = txn.open_table(Some(DEPOSIT_VERDICTS))?;
    for (set, valid) in verdicts {
        let value = if *valid { VALID } else { INVALID };
        txn.put(&table, key(set), value, WriteFlags::UPSERT)?;
    }
    Ok(())
}

/// The stored verdict of `set`. `None` if no import stored one: the block of `set` was imported
/// before this table was there, or its transition did not need the verdict.
pub(crate) fn get(txn: &impl ReadTxn, set: &SignatureSet) -> Result<Option<bool>, Error> {
    let table = txn.open_table(Some(DEPOSIT_VERDICTS))?;
    txn.get::<Vec<u8>>(&table, &key(set))?
        .map(|value| decode(&value))
        .transpose()
}

/// The verdict that a `deposit_verdicts` value holds: one byte, 1 for valid and 0 for invalid.
///
/// It is public only for the fuzz target `store_values`. No other crate calls it. It is not behind
/// `test-hooks`, because that feature also has the crash points of the writer.
///
/// # Errors
///
/// [`Error::Corrupt`] for any other value.
pub fn decode(value: &[u8]) -> Result<bool, Error> {
    if value == VALID {
        Ok(true)
    } else if value == INVALID {
        Ok(false)
    } else {
        Err(Error::Corrupt {
            table: DEPOSIT_VERDICTS,
        })
    }
}
