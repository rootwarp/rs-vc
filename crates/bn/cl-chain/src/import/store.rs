//! The disk writes of one block import: the `blocks` commit, then its `import.log` record
//! ([`super`] has the order of an import, and what a crash leaves).

use crate::persist::durable::{ElStatus, FileSet, ImportRecord, PayloadStatus};
use consensus_types::gloas::SignedBeaconBlock;
use consensus_types::primitives::Root;
use consensus_types::{EthSpec, ForkSchedule};
use ssz::Encode;
use std::fmt;
use std::sync::Arc;
use store_schema::env::WriterEnv;
use store_schema::txn::{self, Update};
use store_schema::{blocks, stamp};

/// Why an import is not on disk.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The env has no stamp: its anchor is not stored, and no commit can carry one.
    #[error("the env has no stamp: store the anchor first")]
    NoStamp,
    /// The `blocks` commit failed.
    #[error("the blocks commit: {0}")]
    Blocks(#[from] store_schema::Error),
    /// The stored bytes have another root than the imported block.
    #[error("the block was stored as {stored}, not {imported}")]
    OtherRoot {
        /// The root of the stored bytes.
        stored: Root,
        /// The root of the imported block.
        imported: Root,
    },
    /// The block is in `blocks`, but `import.log` does not record it.
    #[error("the import record: {0}")]
    Record(#[from] crate::persist::durable::Error),
    /// A test stopped the import before its `blocks` commit.
    #[cfg(feature = "test-hooks")]
    #[error("a test stopped the import before the blocks commit")]
    Stopped,
}

/// A hook before the `blocks` commit; `true` stops the import there.
#[cfg(feature = "test-hooks")]
type BeforeCommit = Box<dyn Fn() -> bool + Send>;

/// Where the chain core keeps its imports.
pub struct ImportStore {
    /// `None` only in a test ([`Self::memory_only`]).
    disk: Option<Disk>,
}

struct Disk {
    env: Arc<WriterEnv>,
    files: FileSet,
    schedule: ForkSchedule,
    #[cfg(feature = "test-hooks")]
    before_commit: Option<BeforeCommit>,
}

impl fmt::Debug for ImportStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImportStore")
            .field("on_disk", &self.disk.is_some())
            .finish_non_exhaustive()
    }
}

impl ImportStore {
    /// Keeps the blocks in `env`, decoded with `schedule`, and their records in `files`. The env
    /// is shared for its readers in this process, which cannot open it again.
    ///
    /// # Errors
    ///
    /// [`StoreError::NoStamp`] if the anchor is not stored in `env`.
    pub fn new(
        env: Arc<WriterEnv>,
        files: FileSet,
        schedule: ForkSchedule,
    ) -> Result<Self, StoreError> {
        stamp::read(&env.begin_ro_txn()?)?.ok_or(StoreError::NoStamp)?;
        Ok(Self {
            disk: Some(Disk {
                env,
                files,
                schedule,
                #[cfg(feature = "test-hooks")]
                before_commit: None,
            }),
        })
    }

    /// A store that keeps nothing, for the tests of a core whose imports need no disk.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn memory_only() -> Self {
        Self { disk: None }
    }

    /// The same store that runs `hook` after the rows of an import are in its transaction and
    /// before the commit. If it returns `true`, the import stops there.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_before_commit(mut self, hook: impl Fn() -> bool + Send + 'static) -> Self {
        if let Some(disk) = &mut self.disk {
            disk.before_commit = Some(Box::new(hook));
        }
        self
    }

    /// Writes `block`, whose root is `block_root`, and then its import record. Both are durable
    /// once it returns.
    pub(crate) fn write_block<E: EthSpec>(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
    ) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        // Each row of the import goes into this one transaction.
        let txn = txn::begin(&disk.env)?;
        let (slot, root) = blocks::put::<E>(&txn, &disk.schedule, &block.as_ssz_bytes())?;
        if root != block_root.0 {
            return Err(StoreError::OtherRoot {
                stored: Root::from(root),
                imported: block_root,
            });
        }
        #[cfg(feature = "test-hooks")]
        if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
            return Err(StoreError::Stopped);
        }
        txn::commit(txn, Update::Carry)?;
        // The payload comes later, in its envelope.
        disk.files.record_import(&ImportRecord {
            root,
            slot,
            payload_status: PayloadStatus::Pending,
            el_status: ElStatus::NotVerified,
        })?;
        Ok(())
    }
}
