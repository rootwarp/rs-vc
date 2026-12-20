use std::path::PathBuf;

use crate::keys::Root;

/// Errors from opening the env.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An MDBX call failed.
    #[error("mdbx: {0}")]
    Mdbx(#[from] libmdbx::Error),
    /// Creating the env directory failed (or an upgrade hook's own I/O).
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// The writer could not give the env directory or one of its files its mode in the env
    /// layout ([`DIR_MODE`](crate::env::DIR_MODE), [`DATA_MODE`](crate::env::DATA_MODE),
    /// [`LOCK_MODE`](crate::env::LOCK_MODE)): the chmod failed (the file is not the writer's,
    /// or a sandbox refuses a setgid bit) or did not hold (a setgid bit the kernel cleared:
    /// the writer is not in the directory's group). Nothing was written.
    #[error("env layout: {} wants mode {want:o}: {source}", path.display())]
    EnvMode {
        /// The directory or file.
        path: PathBuf,
        /// Its mode in the layout, special bits included.
        want: u32,
        /// Why it does not have it.
        source: std::io::Error,
    },
    /// The writer guard stayed `EAGAIN`/`EWOULDBLOCK` through the retry budget: another writer
    /// holds the env, in this process or another.
    ///
    /// The same errno also shows up for a moment after a writer is reaped: a `/proc` reader can
    /// keep the dead child's address space alive, and its mmaps pin the open-file description,
    /// so the OFD lock lingers with no fd holder. That case is retried; this error is what
    /// remains when the budget runs out.
    #[error("another writer holds the env at {}", path.display())]
    WriterHeld {
        /// The env directory.
        path: PathBuf,
    },
    /// `MDBX_BUSY` from the writer guard. Not the transient `EAGAIN` left after a writer is
    /// reaped, so it is not retried.
    #[error("the writer guard at {} returned MDBX_BUSY", path.display())]
    EnvBusy {
        /// The env directory.
        path: PathBuf,
    },
    /// [`WriterOptions::max_size`](crate::env::WriterOptions) is below
    /// [`MIN_MAX_SIZE`](crate::env::MIN_MAX_SIZE), not a multiple of
    /// [`MAX_SIZE_ALIGN`](crate::env::MAX_SIZE_ALIGN), or over `isize::MAX`.
    #[error(
        "map size {max_size} must be a multiple of 1 MiB, at least 256 MiB, at most isize::MAX"
    )]
    InvalidMaxSize {
        /// The size asked for.
        max_size: usize,
    },
    /// MDBX kept a different map size than requested: another process has the env open, so the
    /// size stored in the env wins, or the request is below the space already used. Reopen with
    /// `effective`, or restart with readers detached to resize.
    #[error("requested map size {requested} B, env has {effective} B")]
    GeometryMismatch {
        /// The size asked for.
        requested: usize,
        /// The size MDBX applied.
        effective: usize,
    },
    /// The env's schema version is not [`SCHEMA_VERSION`](crate::version::SCHEMA_VERSION): a
    /// newer cl-chain wrote it, or it was never a version. Nothing was written.
    #[error("env schema version {found}, this build reads only {supported}")]
    SchemaVersion {
        /// The stored version.
        found: u64,
        /// [`SCHEMA_VERSION`](crate::version::SCHEMA_VERSION).
        supported: u64,
    },
    /// The schema version row is not 8 bytes. Nothing was written.
    #[error("env schema version row is {len} bytes, not a u64")]
    MalformedSchemaVersion {
        /// Its length.
        len: usize,
    },
    /// A reader met a schema version only the writer's open upgrades (1 or 2). The reader opens
    /// once cl-chain has opened the env.
    #[error("env schema version {found} needs a writer upgrade")]
    NeedsUpgrade {
        /// The stored version.
        found: u64,
    },
    /// [`open_writer`](crate::env::open_writer) met a column store from before `column_links`.
    /// Open it with cl-chain-columns' `ColumnWriter` first, which migrates it. Nothing was written.
    #[error("the column store has no column_links table: open it with ColumnWriter first")]
    NeedsColumnWriter,
    /// The env holds a named table that is not in [`TABLES`](crate::tables::TABLES): a newer
    /// or foreign layout. Nothing was written.
    #[error("env holds table {name:?}, which this schema does not know")]
    UnknownTable {
        /// The table's name (lossy UTF-8).
        name: String,
    },
    /// The stamp row is not [`STAMP_LEN`](crate::stamp::STAMP_LEN) bytes.
    #[error("stamp row is {len} bytes, not 88")]
    MalformedStamp {
        /// Its length.
        len: usize,
    },
    /// The stamp's finalized slot is above its head slot.
    #[error("stamp finalized slot {finalized_slot} is above its head slot {head_slot}")]
    StampFinalizedAfterHead {
        /// The stamp's finalized slot.
        finalized_slot: u64,
        /// The stamp's head slot.
        head_slot: u64,
    },
    /// The stamp names a head or finalized block that has no `blocks` row.
    #[error("stamp names a block not stored: slot {slot}, root 0x{}", hex(.root))]
    StampBlockMissing {
        /// The block's slot in the stamp.
        slot: u64,
        /// The block's root in the stamp.
        root: Root,
    },
    /// The writer's open txn would commit while the env has no stamp yet and `blocks` or
    /// `block_index` holds rows (blocks with no head would be readable), or after it added a
    /// row to a table (its `upgrade` hook's included): rows that came with no stamp. Nothing
    /// was written.
    #[error("table {table} holds rows the env has no stamp for yet")]
    StampMissing {
        /// The first of `blocks`, `block_index` that holds a row, as the txn sees it; else the
        /// first table, in [`TABLES`](crate::tables::TABLES) order, the open added a row to.
        table: &'static str,
    },
    /// A [`Update::Carry`](crate::txn::Update::Carry) commit before the first stamp: there is
    /// no stamp to carry, whatever the txn wrote (a row of any table, custody's `meta` rows
    /// included, or none). Nothing was written; the first stamp is an `Update::New`.
    #[error("a Carry commit before the first stamp: the env has no stamp to carry")]
    CarryBeforeFirstStamp,
    /// `Update::New` would lower `head_seq` below the stored stamp's. Nothing was written.
    #[error("stamp head_seq {new} is below the stored {stored}")]
    StampSeqDecrease {
        /// The stored stamp's `head_seq`.
        stored: u64,
        /// The new stamp's `head_seq`.
        new: u64,
    },
    /// `Update::New` would reuse the stored stamp's `head_seq` with a different head root: one
    /// event sequence number naming two heads. Nothing was written.
    #[error("stamp head_seq {seq} is already stored with another head root")]
    StampSeqReused {
        /// The `head_seq` both stamps carry.
        seq: u64,
    },
    /// `Update::New` would lower the finalized slot below the stored stamp's. Nothing was
    /// written.
    #[error("stamp finalized slot {new} is below the stored {stored}")]
    StampFinalizedDecrease {
        /// The stored stamp's finalized slot.
        stored: u64,
        /// The new stamp's finalized slot.
        new: u64,
    },
    /// Block bytes that do not decode as a block of their slot's fork. Nothing was written.
    #[error("block: {0}")]
    Block(consensus_types::codec::DecodeError),
    /// A backfilled block that is not the parent of the lowest stored block. Nothing was written.
    #[error("block 0x{} at slot {slot} is not the next one below the stored chain", hex(.root))]
    Unlinked {
        /// The block's slot.
        slot: u64,
        /// The block's root.
        root: Root,
    },
    /// Bytes that are no execution payload envelope of a stored block. Nothing was written.
    #[error("envelope: {0}")]
    Envelope(&'static str),
    /// A row whose key does not have its table's layout ([`crate::keys`]).
    #[error("corrupt row in table {table}")]
    Corrupt {
        /// The table.
        table: &'static str,
    },
}

impl Error {
    /// Whether a write failed only because there is no room for it: the map is full, or the volume or
    /// the quota of its user is. What is stored is good, and the same write can pass later.
    #[must_use]
    pub fn is_full(&self) -> bool {
        use std::io::ErrorKind::{QuotaExceeded, StorageFull};
        match self {
            Self::Mdbx(libmdbx::Error::MapFull) => true,
            // MDBX gives the errno of the system as it is.
            Self::Mdbx(libmdbx::Error::Other(errno)) => {
                let kind = std::io::Error::from_raw_os_error(*errno).kind();
                matches!(kind, StorageFull | QuotaExceeded)
            }
            _ => false,
        }
    }
}

fn hex(root: &Root) -> String {
    root.iter().map(|b| format!("{b:02x}")).collect()
}

/// `Result` with [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_write_with_no_room_is_full() {
        const ENOSPC: i32 = 28;
        const EIO: i32 = 5;
        let errno = |code| Error::Mdbx(libmdbx::Error::from_err_code(code));
        assert!(Error::Mdbx(libmdbx::Error::MapFull).is_full());
        assert!(errno(ENOSPC).is_full());
        for other in
            [errno(EIO), Error::Mdbx(libmdbx::Error::Corrupted), Error::Corrupt { table: "meta" }]
        {
            assert!(!other.is_full(), "{other:?}");
        }
    }
}
