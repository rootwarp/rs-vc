//! The disk writes of one block import: the `blocks` commit, then its `import.log` record
//! ([`super`] has the order of an import, and what a crash leaves).

use super::base::BaseWriter;
use crate::persist::budget::{charge_block, recount, stored, Branch, Budget, Kind};
use crate::persist::confirmed_root;
use crate::persist::deposit_verdicts;
use crate::persist::durable::{ElStatus, FileSet, ImportRecord, PayloadStatus};
use crate::persist::envelopes;
use crate::persist::fc_snapshot;
use crate::persist::state_snapshot::{self, Retain, KEPT_EPOCHS};
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::{EthSpec, ForkSchedule};
use ssz::Encode;
use state_transition::SignatureSet;
use std::fmt;
use std::sync::Arc;
use store_schema::backfill::{self, HashedBlock};
use store_schema::blocks;
use store_schema::env::WriterEnv;
use store_schema::stamp::{self, Stamp};
use store_schema::tables::BLOCKS;
use store_schema::txn::{self, Update};

/// The time from the start of a write of the restart base that fails to the next one \[est\]: 8 slots.
/// One write is a whole state.
pub(crate) const BASE_RETRY_MS: u64 = 96_000;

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
    /// The finalized block is not the restart base.
    #[error("the restart base: {0}")]
    Base(#[source] crate::persist::durable::Error),
    /// The epoch snapshot could not be encoded or stored. Nothing of this import is committed.
    #[error("the state snapshot: {0}")]
    Snapshot(#[from] crate::persist::state_snapshot::Error),
    /// The fork-choice snapshot could not be checked or stored. Nothing of this import is
    /// committed. A budget IGNORE is not this error: the block still commits.
    #[error("the fork-choice snapshot: {0}")]
    ForkChoice(#[from] crate::persist::fc_snapshot::Error),
    /// The confirmed root is not stored.
    #[error("the confirmed root: {0}")]
    ConfirmedRoot(#[source] store_schema::Error),
    /// Startup could not restore fork choice. A snapshot that fails its checks is not
    /// this error: startup replays onto the anchor store. No durable anchor is this error.
    #[error("fork choice was not restored: {0}")]
    Restore(String),
    /// A block that must be stored is not.
    #[error("block {0} is not stored")]
    NoBlock(Root),
    /// A test stopped the import before its `blocks` commit.
    #[cfg(feature = "test-hooks")]
    #[error("a test stopped the import before the blocks commit")]
    Stopped,
}

/// A hook before the `blocks` commit; `true` stops the import there.
#[cfg(feature = "test-hooks")]
type BeforeCommit = Box<dyn Fn() -> bool + Send>;

/// One fork-choice snapshot for the epoch that just ended.
#[derive(Clone, Copy)]
pub(crate) struct FcSnap<'a> {
    /// The boundary epoch (`block_epoch - 1`).
    pub epoch: u64,
    /// [`fork_choice::persist::encode_snapshot`], with the header epoch set to [`Self::epoch`].
    pub bytes: &'a [u8],
}

/// The post-state of one import, when the core has a disk budget.
///
/// `None` on [`ImportStore::write_block_with`] writes the block only.
pub(crate) struct EpochSnap<'a, E: EthSpec> {
    /// The block's post-state. The snapshot flushes its pending milhouse updates.
    pub state: &'a mut BeaconState<E>,
    /// Slot of the parent block. `None` opens the block's epoch (an anchor has no parent).
    pub parent_slot: Option<u64>,
    /// Slots in one epoch of this preset.
    pub slots_per_epoch: u64,
    /// Canonical or side, as the caller knows it. Finalized is never charged.
    pub branch: Branch,
    /// Charged the compressed size of a new snapshot, and the block.
    pub budget: &'a Budget,
    /// The fork-choice store's finalized epoch. A move past the last prune runs retention.
    pub finalized_epoch: u64,
    /// Epoch of the block that epoch's checkpoint root names.
    ///
    /// Below `finalized_epoch` when that epoch's boundary slot, or the whole epoch, is empty.
    /// Prune keeps the newest stored snapshot at or before this epoch.
    pub checkpoint_epoch: u64,
    /// The fork-choice snapshot of the epoch that just ended.
    ///
    /// `None` when this block stays in its parent's epoch. The fork-choice prune still runs
    /// when the core passed a budget.
    pub fc: Option<FcSnap<'a>>,
    /// Fork-choice anchor `(epoch, state_root)` that state prune must keep.
    ///
    /// Finality can move the kept epochs past that anchor. `None` keeps no extra key.
    pub trusted: Option<(u64, [u8; 32])>,
    /// Snapshots on each fork-choice leaf, as `(epoch, state_root)`.
    ///
    /// The prune keeps the newest 3 of each kept leaf. An empty list keeps only the
    /// finalized, checkpoint-floor and trusted rows.
    pub leaves: Vec<Vec<(u64, [u8; 32])>>,
    /// Which payload envelopes a prune keeps. `None` prunes none: the store does not know the
    /// finalized block.
    pub envelopes: Option<envelopes::Retain<'a>>,
}

/// Where the chain core keeps its imports.
pub struct ImportStore {
    /// `None` only in a test ([`Self::memory_only`]).
    disk: Option<Disk>,
}

struct Disk {
    env: Arc<WriterEnv>,
    files: FileSet,
    schedule: ForkSchedule,
    /// Finalized epoch of the last prune that committed. The next higher one prunes again.
    pruned_through: u64,
    /// The last stamp of [`ImportStore::put_stamp`].
    stamped: Option<Stamp>,
    /// The restart base, once this store wrote it or found it.
    base: Option<[u8; 32]>,
    /// The next one, while its write runs.
    base_writer: Option<BaseWriter>,
    /// The time before which no write of a base starts, in Unix milliseconds.
    base_not_before: u64,
    #[cfg(feature = "test-hooks")]
    before_commit: Option<BeforeCommit>,
    metrics: envelopes::EnvelopeMetrics,
}

impl Disk {
    /// Sets the counters of `budget` to what is on disk, after a transaction that did not commit:
    /// `admit` mirrors a charge before the commit. The columns are in an env of their own, so their
    /// counter stays.
    fn reload(&self, budget: &Budget) {
        let Ok(seen) = self.env.begin_ro_txn() else {
            return;
        };
        for kind in Kind::ALL.into_iter().filter(|kind| *kind != Kind::Columns) {
            if let Ok(usage) = stored(&seen, kind) {
                budget.set(kind, usage.unwrap_or_default());
            }
        }
    }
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
                pruned_through: 0,
                stamped: None,
                base: None,
                base_writer: None,
                base_not_before: 0,
                #[cfg(feature = "test-hooks")]
                before_commit: None,
                metrics: envelopes::EnvelopeMetrics::default(),
            }),
        })
    }

    /// Finalized epoch of the last committed finality prune. `0` when this store has no disk.
    pub(crate) fn pruned_through(&self) -> u64 {
        self.disk.as_ref().map_or(0, |disk| disk.pruned_through)
    }

    /// The env, the durable files and the fork schedule, when this store has a disk.
    pub(crate) fn disk_mut(&mut self) -> Option<(&Arc<WriterEnv>, &mut FileSet, &ForkSchedule)> {
        let disk = self.disk.as_mut()?;
        Some((&disk.env, &mut disk.files, &disk.schedule))
    }

    /// The env, a reader of the durable files, and the fork schedule, for a rebuild off the core.
    pub(crate) fn disk_reads(
        &self,
    ) -> Option<(
        Arc<WriterEnv>,
        crate::persist::durable::FileReads,
        ForkSchedule,
    )> {
        let disk = self.disk.as_ref()?;
        Some((Arc::clone(&disk.env), disk.files.reads(), disk.schedule))
    }

    /// Counts the envelope writes in `metrics`.
    pub(crate) fn set_envelope_metrics(&mut self, metrics: envelopes::EnvelopeMetrics) {
        if let Some(disk) = &mut self.disk {
            disk.metrics = metrics;
        }
    }

    /// The head stamp on disk.
    pub(crate) fn stamp(&self) -> Result<Option<Stamp>, StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(None);
        };
        Ok(stamp::read(&disk.env.begin_ro_txn()?)?)
    }

    /// Commits `stamp`, whose blocks are stored, in a transaction of its own. The same stamp again
    /// writes nothing.
    pub(crate) fn put_stamp(&mut self, stamp: Stamp) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        if disk.stamped != Some(stamp) {
            txn::commit(txn::begin(&disk.env)?, Update::New(stamp))?;
            disk.stamped = Some(stamp);
        }
        Ok(())
    }

    /// Ends a write of the restart base that is done, and gives the finalized block of the last
    /// [`Self::put_stamp`] if its write must start now ([`Self::start_base`]): it is not the base, no
    /// write runs, and [`BASE_RETRY_MS`] went by since the start of one that failed. `now_ms` is Unix
    /// time. `Err` tells the failure of a write one time.
    pub(crate) fn poll_base(&mut self, now_ms: u64) -> Result<Option<Root>, StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(None);
        };
        if disk.base_writer.as_ref().is_some_and(|w| !w.is_done()) {
            return Ok(None);
        }
        if let Some(writer) = disk.base_writer.take() {
            let (root, slot) = writer.finish().map_err(StoreError::Base)?;
            disk.base = Some(root.0);
            disk.base_not_before = 0;
            // A replay on the base needs no other record.
            let above = |record: &ImportRecord| record.slot > slot || record.root == root.0;
            if let Err(error) = disk.files.compact_log(above) {
                tracing::warn!(%error, "import.log keeps the records below the restart base");
            }
        }
        let finalized = disk.stamped.map(|stamp| stamp.finalized_root);
        let Some(root) = finalized.filter(|root| disk.base != Some(*root)) else {
            return Ok(None);
        };
        if now_ms < disk.base_not_before {
            return Ok(None);
        }
        disk.base_not_before = now_ms.saturating_add(BASE_RETRY_MS);
        match disk.files.base_root().map_err(StoreError::Base)? {
            Some((base, _)) if base != root => Ok(Some(Root::from(root))),
            // Without an anchor there is no base to advance.
            base => {
                disk.base = base.map(|(root, _)| root);
                disk.base_not_before = 0;
                Ok(None)
            }
        }
    }

    /// Starts the write that makes `root` the restart base. Call it only for a block of
    /// [`Self::poll_base`]: it is stored at `slot`, and `state` is its post-state. `is_on` tells if a block
    /// is on the chain of `root`.
    ///
    /// First the log loses each import above `slot` on another branch. Such a branch can leave the chain
    /// below the base before `root`, and a start on `root` does not walk that far.
    pub(crate) fn start_base<E: EthSpec>(
        &mut self,
        root: Root,
        slot: Slot,
        state: BeaconState<E>,
        is_on: impl Fn(Root) -> bool,
    ) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        let keep = |record: &ImportRecord| record.slot <= slot || is_on(Root::from(record.root));
        disk.files.compact_log(keep).map_err(StoreError::Base)?;
        let write = disk.files.begin_finality(root.0);
        let writer = write.and_then(|write| {
            let env = Arc::clone(&disk.env);
            Ok(BaseWriter::start(write, env, (root, slot), state)?)
        });
        disk.base_writer = Some(writer.map_err(StoreError::Base)?);
        Ok(())
    }

    /// Waits for the write that runs. `false` without one.
    #[cfg(test)]
    pub(crate) fn wait_base_for_test(&self) -> bool {
        let writer = self
            .disk
            .as_ref()
            .and_then(|disk| disk.base_writer.as_ref());
        while writer.is_some_and(|writer| !writer.is_done()) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        writer.is_some()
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
        self.set_before_commit(hook);
        self
    }

    /// Arms `hook` on a store the caller already holds. See [`Self::with_before_commit`].
    #[cfg(feature = "test-hooks")]
    pub fn set_before_commit(&mut self, hook: impl Fn() -> bool + Send + 'static) {
        if let Some(disk) = &mut self.disk {
            disk.before_commit = Some(Box::new(hook));
        }
    }

    /// Writes `block`, whose root is `block_root`, and then its import record. Both are durable
    /// once it returns. No epoch snapshot: the core calls [`Self::write_block_with`] when it has
    /// a disk budget.
    pub(crate) fn write_block<E: EthSpec>(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
        deposits: &[(SignatureSet, bool)],
    ) -> Result<(), StoreError> {
        self.write_block_with(block, block_root, deposits, None)
    }

    /// [`Self::write_block`], and the epoch snapshot when `snap` says this block opens its epoch.
    ///
    /// `deposits` are the deposit verdicts that the transition of the block can have read. A restart
    /// replays the block with them ([`deposit_verdicts`]).
    ///
    /// The verdicts, the snapshot and the block share one transaction. A budget IGNORE skips the
    /// snapshot and still commits the block, which is charged and never refused. Dropping the
    /// transaction, or the test hook stopping it, leaves neither. The stamp stays `Update::Carry`.
    ///
    /// Finality is the fork-choice epoch in `snap`: the prune runs in this transaction when that
    /// epoch moves, and also when this import stores a snapshot, so a stall still drops old
    /// rows. `pruned_through` advances only after a finality prune commits. The prune keeps the
    /// snapshot at or before the block named by `snap.checkpoint_epoch`, which is earlier than the
    /// checkpoint epoch when that epoch is empty.
    pub(crate) fn write_block_with<E: EthSpec>(
        &mut self,
        block: &SignedBeaconBlock<E>,
        block_root: Root,
        deposits: &[(SignatureSet, bool)],
        mut snap: Option<EpochSnap<'_, E>>,
    ) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        let wrote = (|| -> Result<Wrote, StoreError> {
            // Each row of the import goes into this one transaction.
            let txn = txn::begin(&disk.env)?;
            let ssz = block.as_ssz_bytes();
            if let Some(snap) = &snap {
                let (slot, len) = (block.message.slot, ssz.len() as u64);
                charge_block(&txn, snap.budget, slot, &block_root.0, len)?;
            }
            let (slot, root) = blocks::put::<E>(&txn, &disk.schedule, &ssz)?;
            if root != block_root.0 {
                return Err(StoreError::OtherRoot {
                    stored: Root::from(root),
                    imported: block_root,
                });
            }
            deposit_verdicts::put(&txn, deposits)?;
            let mut prune_at = None;
            if let Some(snap) = snap.as_mut() {
                let mut stored_snapshot = false;
                if let Some(epoch) = state_snapshot::opens_epoch(
                    snap.parent_slot,
                    block.message.slot,
                    snap.slots_per_epoch,
                ) {
                    // Stored and Ignored both keep the block. Only an encode or env error aborts.
                    let outcome =
                        state_snapshot::write(&txn, epoch, snap.state, snap.branch, snap.budget)?;
                    stored_snapshot = matches!(outcome, state_snapshot::Outcome::Stored { .. });
                }
                let finality_moved = snap.finalized_epoch > disk.pruned_through;
                // A stall does not move finality. A new snapshot still prunes, so each live
                // leaf keeps only its newest 3 rows. Tests that pass no leaves skip that prune.
                if finality_moved || (stored_snapshot && !snap.leaves.is_empty()) {
                    state_snapshot::prune(
                        &txn,
                        snap.budget,
                        &Retain {
                            finalized_epoch: snap.finalized_epoch,
                            checkpoint_epoch: snap.checkpoint_epoch,
                            keep_newest: KEPT_EPOCHS,
                            trusted: snap.trusted,
                            leaves: &snap.leaves,
                        },
                    )?;
                    if finality_moved {
                        prune_at = Some(snap.finalized_epoch);
                    }
                }
                if let Some(retain) = &snap.envelopes {
                    let (schedule, budget) = (&disk.schedule, snap.budget);
                    if finality_moved {
                        recount(&txn, budget, Kind::Blocks, BLOCKS, retain.finalized_slot)?;
                    }
                    envelopes::prune::<E>(&txn, schedule, budget, retain, finality_moved)?;
                }
            }
            // Copied out of `snap`: the bytes and the budget outlive this borrow.
            let fc = snap
                .as_ref()
                .map(|snap| (snap.fc, snap.branch, snap.budget, snap.finalized_epoch));
            if let Some((incoming, branch, budget, finalized_epoch)) = fc {
                if let Some(incoming) = incoming {
                    // Stored and Ignored both keep the block. A bad header aborts the import.
                    let _outcome = fc_snapshot::write(
                        &txn,
                        incoming.epoch,
                        incoming.bytes,
                        branch,
                        budget,
                        finalized_epoch,
                    )?;
                }
                fc_snapshot::prune(&txn, budget, finalized_epoch)?;
            }
            #[cfg(feature = "test-hooks")]
            if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
                return Err(StoreError::Stopped);
            }
            txn::commit(txn, Update::Carry)?;
            Ok(Wrote {
                slot,
                root,
                prune_at,
            })
        })();
        let wrote = match wrote {
            Ok(wrote) => wrote,
            Err(error) => {
                if let Some(snap) = snap.as_ref() {
                    disk.reload(snap.budget);
                }
                return Err(error);
            }
        };
        if let Some(epoch) = wrote.prune_at {
            disk.pruned_through = epoch;
        }
        // The payload comes later, in its envelope. That verdict is a second frame
        // ([`Self::record_payload`]), after the row of the envelope ([`Self::write_envelope`]).
        disk.files.record_import(&ImportRecord {
            root: wrote.root,
            slot: wrote.slot,
            payload_status: PayloadStatus::Pending,
            el_status: ElStatus::NotVerified,
        })?;
        Ok(())
    }

    /// Stores the envelope `ssz`, whose payload the EL permits, in a transaction of its own. It is
    /// durable once this returns. Call it before [`Self::record_payload`]. A refusal of `budget` is
    /// no error, and neither is a full map: the payload counts, and its envelope is not stored
    /// ([`envelopes`]).
    pub(crate) fn write_envelope(
        &mut self,
        ssz: &[u8],
        branch: Branch,
        budget: Option<&Budget>,
    ) -> Result<(), StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let start = std::time::Instant::now();
        let wrote = (|| {
            let txn = txn::begin(&disk.env)?;
            envelopes::write(&txn, ssz, branch, budget)?;
            #[cfg(feature = "test-hooks")]
            if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
                return Err(StoreError::Stopped);
            }
            txn::commit(txn, Update::Carry)?;
            Ok(())
        })();
        disk.metrics
            .write_seconds
            .observe(start.elapsed().as_secs_f64());
        if let (Err(_), Some(budget)) = (&wrote, budget) {
            disk.reload(budget);
        }
        if let Err(StoreError::Blocks(store_schema::Error::Mdbx(libmdbx::Error::MapFull))) = wrote {
            disk.metrics.map_full.inc();
            tracing::error!(
                bytes = ssz.len(),
                "the map of the store is full: the payload envelope is not stored, and soon no block \
                 can be. Raise [chain] store_map_gib, stop cl-store, and restart cl-chain"
            );
            return Ok(());
        }
        wrote
    }

    /// Stores `blocks`, newest first, below the lowest stored block, and the rows that say how far the
    /// blocks go down ([`backfill::extend`]), in one transaction. It is durable once this returns.
    pub(crate) fn write_backfill(
        &mut self,
        blocks: &[HashedBlock],
        envelopes: &[Vec<u8>],
        window_start: Slot,
    ) -> Result<(), StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let txn = txn::begin(&disk.env)?;
        let wrote_blocks = backfill::extend(&txn, blocks, window_start)?;
        let mut wrote_envelopes = false;
        for ssz in envelopes {
            let Some((_, root)) = store_schema::envelopes::slot_and_root(ssz) else {
                return Err(StoreError::Blocks(store_schema::Error::Envelope(
                    "not the SSZ of an envelope",
                )));
            };
            if store_schema::blocks::stored(&txn, &root)?.is_some() {
                store_schema::envelopes::put(&txn, ssz)?;
                wrote_envelopes = true;
            }
        }
        if !wrote_blocks && !wrote_envelopes {
            return Ok(());
        }
        #[cfg(feature = "test-hooks")]
        if disk.before_commit.as_ref().is_some_and(|stop| stop()) {
            return Err(StoreError::Stopped);
        }
        txn::commit(txn, Update::Carry)?;
        Ok(())
    }

    /// Deletes the envelopes above the slot `finalized` whose payload is not `verified` any more
    /// ([`envelopes::drop_unverified`]), in a transaction of its own.
    pub(crate) fn drop_envelopes(
        &mut self,
        finalized: u64,
        budget: Option<&Budget>,
        verified: impl Fn(&[u8; 32]) -> bool,
    ) -> Result<(), StoreError> {
        let Some(disk) = &self.disk else {
            return Ok(());
        };
        let dropped = (|| {
            let txn = txn::begin(&disk.env)?;
            if envelopes::drop_unverified(&txn, finalized, budget, verified)? > 0 {
                txn::commit(txn, Update::Carry)?;
            }
            Ok(())
        })();
        if let (Err(_), Some(budget)) = (&dropped, budget) {
            disk.reload(budget);
        }
        dropped
    }

    /// Appends the payload verdict of block `root`. Call it when the envelope's verdict is
    /// applied, after the block's own frame. A second frame does not import the block again.
    pub(crate) fn record_payload(
        &mut self,
        root: Root,
        slot: u64,
        el_status: ElStatus,
    ) -> Result<(), StoreError> {
        let Some(disk) = &mut self.disk else {
            return Ok(());
        };
        disk.files.record_import(&ImportRecord {
            root: root.0,
            slot,
            payload_status: PayloadStatus::Full,
            el_status,
        })?;
        Ok(())
    }

    /// Stores `root`, the latest confirmed block of the fast confirmation rule
    /// ([`confirmed_root`]). It is durable once this returns. Store only what
    /// [`fork_choice::fcr::FastConfirmation::confirmed_root`] gives: while that is `None`, the row still
    /// has the root of before the restart.
    ///
    /// # Errors
    ///
    /// [`StoreError::ConfirmedRoot`] if the commit failed. The row then has the root of before.
    pub fn record_confirmed_root(&mut self, root: Root) -> Result<(), StoreError> {
        match &self.disk {
            Some(disk) => confirmed_root::write(&disk.env, root).map_err(StoreError::ConfirmedRoot),
            None => Ok(()),
        }
    }
}

/// What one committed import wrote.
struct Wrote {
    slot: u64,
    root: [u8; 32],
    prune_at: Option<u64>,
}
