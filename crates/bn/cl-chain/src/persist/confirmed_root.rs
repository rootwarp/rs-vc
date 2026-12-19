//! The root of the latest confirmed block of the fast confirmation rule
//! ([`fork_choice::fcr::FastConfirmationStore::confirmed_root`]), in one row of `meta`. A restart can
//! start the rule again from it.

use consensus_types::primitives::Root;
use libmdbx::WriteFlags;
use store_schema::env::WriterEnv;
use store_schema::keys::CONFIRMED_ROOT_KEY;
use store_schema::tables::META;
use store_schema::txn::{self, ReadTxn, Update};
use store_schema::Error;

/// The stored root. `None` if no block was confirmed yet.
///
/// # Errors
///
/// [`Error::Corrupt`] if the row is not 32 bytes.
pub fn read(txn: &impl ReadTxn) -> Result<Option<Root>, Error> {
    let meta = txn.open_table(Some(META))?;
    txn.get::<Vec<u8>>(&meta, CONFIRMED_ROOT_KEY)?
        .map(|row| {
            let root: [u8; 32] = row.try_into().map_err(|_| Error::Corrupt { table: META })?;
            Ok(Root::from(root))
        })
        .transpose()
}

/// Stores `root` in its own transaction, in place of the row of before.
pub(crate) fn write(env: &WriterEnv, root: Root) -> Result<(), Error> {
    let txn = txn::begin(env)?;
    let meta = txn.open_table(Some(META))?;
    txn.put(&meta, CONFIRMED_ROOT_KEY, root, WriteFlags::UPSERT)?;
    txn::commit(txn, Update::Carry)?;
    Ok(())
}
