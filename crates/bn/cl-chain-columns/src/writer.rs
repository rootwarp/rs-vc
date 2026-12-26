#[cfg(test)]
use std::cell::Cell;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, VecDeque},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, PoisonError,
    },
    thread,
};

use libmdbx::{ObjectLength, WriteFlags};
use store_schema::{
    budget::{self, Branch, Budget, Caps, Kind, Usage},
    stamp::Stamp,
    txn::{ReadTxn, RwTxn, Update},
};

use crate::{
    env::{self, WriterOptions},
    error::{Error, Result},
    keys::{
        block_prefix, column_key, decode_column_key, BlockLink, BlockRoot, ADVERTISED_CGC_KEY,
        ATTNETS_KEY, BACKFILL_FROM_KEY, CGC_KEY, CGC_SET_SLOT_KEY, COLUMNS_TABLE,
        COMPLETE_THROUGH_KEY, CONFIGURED_SUPERNODE_KEY, CONTIGUOUS_FROM_KEY, CUSTODY_COLUMNS_KEY,
        FINALIZED_SLOT_KEY, FIRST_STORED_SLOT_KEY, INCOMPLETE_SLOT_KEY, LINKS_TABLE,
        METADATA_SEQ_KEY, META_TABLE, RETAINED_FROM_KEY, ROOTS_TABLE,
    },
    reader::{
        meta_u64, read_custody_columns, retained_from, scan_block, stored_link, stored_slot,
        ColumnReader, CustodyRecord, RangeBudget,
    },
    sched::{Priority, TxnScheduler},
    NUMBER_OF_COLUMNS, NUMBER_OF_CUSTODY_GROUPS,
};

/// Most columns one write transaction carries. MDBX runs one write txn at a time per env, so a
/// large txn stalls block import while it is open.
pub const MAX_COLUMNS_PER_TXN: usize = 16;

/// Most rows one prune transaction deletes. A block with more rows spans transactions; its
/// root and link stay until its last row is deleted, so a crash between transactions leaves a
/// prefix gone and the next prune finishes the block. One background transaction is this many
/// rows, so an import waits on at most one such chunk.
pub const MAX_ROWS_PER_PRUNE_TXN: u64 = MAX_COLUMNS_PER_TXN as u64;

/// Most orphan tombstones a writer keeps \[est\]: roots [`ColumnWriter::prune_orphaned`] pruned,
/// whose late columns [`ColumnWriter::write_columns`] refuses. A tombstone is forgotten once
/// finality covers its slot (the watermark refuses those writes from then on), or, oldest first,
/// once this many are kept. Reorgs orphan a block or two at a time, so this covers days of them.
pub const MAX_ORPHANED_ROOTS: usize = 1024;

/// Largest sidecar value accepted. A policy bound, not a type bound: the largest SSZ encoding of
/// a Fulu `DataColumnSidecar`, applied to both forks.
///
/// Fulu: `column`, `kzg_commitments` and `kzg_proofs` are lists capped at
/// `MAX_BLOB_COMMITMENTS_PER_BLOCK` (4096 in both presets). `index` 8 + three list offsets 12 +
/// `SignedBeaconBlockHeader` 208 + `kzg_commitments_inclusion_proof` 4 × 32 = 356 fixed bytes,
/// plus per blob one cell (`BYTES_PER_CELL` 2048), one commitment (48) and one proof (48):
/// 356 + 4096 × 2144 = 8,782,180 B. Exact for Fulu.
///
/// Gloas: `column` and `kzg_proofs` are `ProgressiveList`s with no type cap; the blob count is
/// bounded by `max_blobs_per_block` in `BLOB_SCHEDULE`. A Gloas sidecar is 56 fixed bytes
/// (`index`, two offsets, `slot`, `beacon_block_root`) + 2096 per blob, so this bound holds for
/// any schedule with `max_blobs_per_block` ≤ 4,189 (56 + 4189 × 2096 = 8,780,200 B), far above
/// any real schedule. Revisit if a `BLOB_SCHEDULE` entry or a later fork's sidecar layout could
/// exceed it: derive the cap from the schedule's maximum instead.
pub const MAX_SIDECAR_BYTES: usize = FULU_SIDECAR_FIXED_BYTES
    + MAX_BLOB_COMMITMENTS_PER_BLOCK * (BYTES_PER_CELL + 2 * BYTES_PER_KZG);

const FULU_SIDECAR_FIXED_BYTES: usize = 8 + 3 * 4 + 208 + 4 * 32;
const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;
const BYTES_PER_CELL: usize = 2048;
/// `KZGCommitment` and `KZGProof` are both 48-byte compressed G1 points.
const BYTES_PER_KZG: usize = 48;

/// One verified column sidecar to store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Column<'a> {
    pub index: u64,
    /// SSZ-encoded `DataColumnSidecar` of the block's fork; stored as is, never decoded here.
    pub ssz: &'a [u8],
}

/// What one [`ColumnWriter::write_columns`] call committed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteReport {
    pub columns: usize,
    pub transactions: usize,
    pub max_columns_per_txn: usize,
}

/// A [`ColumnWriter::write_block_columns_partial`] call that failed, and what it committed
/// before that: its first `committed.columns` columns, in the order given, are stored.
#[derive(Debug, thiserror::Error)]
#[error("{error} ({} columns committed before it)", committed.columns)]
pub struct WriteFailed {
    pub committed: WriteReport,
    pub error: Error,
}

/// What one prune call removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub columns: u64,
    pub blocks: u64,
}

/// Whether a write txn body wants its changes kept.
enum Commit<T> {
    Yes(T),
    /// Nothing changed: drop (abort) the txn and don't count it.
    No(T),
}

/// Orphan tombstones: roots pruned by [`ColumnWriter::prune_orphaned`], with their slot if any
/// column of them was stored, so no later write brings them back (see
/// [`MAX_ORPHANED_ROOTS`]). Kept in memory: a restart forgets them, and with them the columns
/// in flight that they guard against.
#[derive(Debug, Default)]
struct Orphans {
    slots: HashMap<BlockRoot, Option<u64>>,
    /// Insertion order of `slots`, oldest first.
    order: VecDeque<BlockRoot>,
    /// The blocks stored with [`BlockLink::Pending`], by the root they wait for, with their
    /// slots. Rebuilt from the links table at open.
    pending: HashMap<BlockRoot, Vec<(BlockRoot, u64)>>,
}

impl Orphans {
    fn contains(&self, block_root: &BlockRoot) -> bool {
        self.slots.contains_key(block_root)
    }

    /// Adds a tombstone for `block_root`, or fills in the slot of the one it has.
    fn insert(&mut self, block_root: BlockRoot, slot: Option<u64>) {
        if let Some(known) = self.slots.get_mut(&block_root) {
            if slot.is_some() {
                *known = slot;
            }
            return;
        }
        while self.slots.len() >= MAX_ORPHANED_ROOTS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.slots.remove(&oldest);
        }
        self.order.push_back(block_root);
        self.slots.insert(block_root, slot);
    }

    /// Forgets the tombstone of `block_root`.
    fn remove(&mut self, block_root: &BlockRoot) {
        if self.slots.remove(block_root).is_some() {
            self.order.retain(|root| root != block_root);
        }
    }

    /// Forgets the tombstones at or below `finalized_slot`.
    fn forget_finalized(&mut self, finalized_slot: u64) {
        self.slots.retain(|_, slot| slot.is_none_or(|slot| slot > finalized_slot));
        let slots = &self.slots;
        self.order.retain(|root| slots.contains_key(root));
    }
}

/// A hook run in each column write transaction after its puts and before its commit, with the
/// block's slot ([`ColumnWriter::set_before_commit`]).
#[cfg(feature = "test-hooks")]
pub type BeforeCommit = Box<dyn Fn(u64) + Send + Sync>;

/// The test hooks of a [`ColumnWriter`]: none in a build without the `test-hooks` feature.
#[derive(Default)]
struct Hooks {
    #[cfg(feature = "test-hooks")]
    before_commit: std::sync::OnceLock<BeforeCommit>,
    /// Runs at the start of each prune transaction. A test crashes the prune between chunks.
    #[cfg(feature = "test-hooks")]
    prune_fault: std::sync::OnceLock<BeforeCommit>,
}

impl std::fmt::Debug for Hooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hooks").finish_non_exhaustive()
    }
}

impl Hooks {
    /// Runs the before-commit hook, if one is set.
    fn before_commit(&self, _slot: u64) {
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = self.before_commit.get() {
            hook(_slot);
        }
    }

    /// Runs the prune-fault hook, if one is set. The slot is the one the prune was asked for.
    fn prune_fault(&self, _slot: u64) {
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = self.prune_fault.get() {
            hook(_slot);
        }
    }
}

/// The only handle that writes the column env. cl-chain owns it.
///
/// [`ColumnWriter::open`] takes the writer guard first, then the data env. `EAGAIN`/`EWOULDBLOCK`
/// from each of the two is retried for about a second ([`crate::WRITER_LOCK_ATTEMPTS`] attempts,
/// [`crate::WRITER_LOCK_RETRY_INTERVAL`] apart), so a restart can block for about two. A lock still held after that budget, including
/// a live writer in this process or another, fails with [`Error::WriterAlreadyOpen`].
/// `MDBX_BUSY` is [`Error::EnvBusy`] at once and is not retried. The type is neither
/// `Clone` nor constructible any other way, and readers ([`ColumnReader`]) have no write
/// methods. Methods take `&self`, so cl-chain shares one writer (e.g. in an `Arc`) between block
/// import and the low-priority column task.
///
/// Every write txn first takes a permit from one in-process scheduler. libmdbx 0.5.6 begins all
/// write txns on a single manager thread, and a begin that meets an open write txn gets
/// `MDBX_BUSY` and sleeps 250 ms before retrying, so letting two threads race for MDBX's own
/// lock costs import a quarter second per collision. The scheduler admits import-priority txns
/// ([`Self::set_cgc`]) ahead of queued background txns, so import waits at most for the one
/// chunk in flight, and admits one background txn after a bounded run of imports.
#[derive(Debug)]
pub struct ColumnWriter {
    /// Reads through the writer's env, which holds the writer guard
    /// ([`store_schema::env::WriterEnv`]).
    reader: ColumnReader,
    /// Serialises column writes and prunes, so a prune never lands between two chunks of one
    /// block's write and leaves the later chunks behind as orphans. Holds the orphan
    /// tombstones, checked by every write under the same lock.
    column_ops: Mutex<Orphans>,
    sched: TxnScheduler,
    rw_txns: AtomicU64,
    stamped_txns: AtomicU64,
    hooks: Hooks,
    /// Admits and charges the unfinalized column writes ([`Self::open_with_budget`]).
    budget: Arc<Budget>,
}

impl ColumnWriter {
    /// Opens or creates the column env at `path` with default [`WriterOptions`] and creates
    /// every table on first open.
    ///
    /// Blocking: an `EAGAIN` is retried for about a second on the writer guard, and then for about
    /// a second more on the data env ([`WRITER_LOCK_ATTEMPTS`](crate::WRITER_LOCK_ATTEMPTS) tries
    /// each, [`WRITER_LOCK_RETRY_INTERVAL`](crate::WRITER_LOCK_RETRY_INTERVAL) apart). So the
    /// calling thread can sleep for about two seconds. Call it at startup, or from async code through
    /// `tokio::task::spawn_blocking`, never directly on a runtime worker.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with(path, WriterOptions::default())
    }

    /// [`ColumnWriter::open`] with explicit options. Blocks the same way.
    pub fn open_with(path: impl AsRef<Path>, options: WriterOptions) -> Result<Self> {
        Self::open_with_budget(path, options, Arc::new(Budget::new(Caps::unlimited())))
    }

    /// [`Self::open_with`], the unfinalized column writes admitted and charged by `budget`
    /// ([`store_schema::budget`]), its columns counter loaded from the env. [`Self::open`] and
    /// [`Self::open_with`] count with no cap ([`Caps::unlimited`]). Blocks the same way.
    ///
    /// The columns counter is the bytes and rows of the columns above the finalized-slot
    /// watermark. An env written before the budget has no counter row: it is counted from those
    /// rows here, and the row is stored by the first write transaction.
    pub fn open_with_budget(
        path: impl AsRef<Path>,
        options: WriterOptions,
        budget: Arc<Budget>,
    ) -> Result<Self> {
        let path = path.as_ref();
        let db = env::open_rw(path, options)?;
        let pending = {
            let txn = db.begin_ro_txn()?;
            pending_links(&txn)?
        };
        Self {
            reader: ColumnReader::from_writer(db),
            column_ops: Mutex::new(Orphans { pending, ..Orphans::default() }),
            sched: TxnScheduler::default(),
            rw_txns: AtomicU64::new(0),
            stamped_txns: AtomicU64::new(0),
            hooks: Hooks::default(),
            budget,
        }
        .reload_budget()
    }

    /// The budget the writer's column writes are admitted by.
    #[must_use]
    pub fn budget(&self) -> &Arc<Budget> {
        &self.budget
    }

    /// Mirrors the env's columns counter into the budget: at open, and after a write transaction
    /// that did not commit. The counters of the other kinds can be those of another env.
    fn reload_budget(self) -> Result<Self> {
        self.load_budget()?;
        Ok(self)
    }

    fn load_budget(&self) -> Result<()> {
        let txn = self.reader.db.begin_ro_txn()?;
        self.budget.set(Kind::Columns, column_usage(&txn)?.0);
        Ok(())
    }

    /// The bytes of the free pages in the file of the env
    /// ([`store_schema::env::free_page_bytes`]). It can block on the disk.
    pub fn free_page_bytes(&self) -> Result<u64> {
        self.reader.db.free_page_bytes()
    }

    /// Read access through the writer's own env.
    #[must_use]
    pub fn reader(&self) -> &ColumnReader {
        &self.reader
    }

    /// Sets the hook every column write transaction runs after its puts and before its commit,
    /// with the block's slot; only the first call sets it. A crash-test seam: a hook that blocks
    /// holds the transaction open, uncommitted, for as long as it blocks.
    #[cfg(feature = "test-hooks")]
    pub fn set_before_commit(&self, hook: BeforeCommit) {
        let _ = self.hooks.before_commit.set(hook);
    }

    /// Runs `hook` at the start of each prune transaction, with the slot the prune was asked
    /// for. Only the first call sets it. A crash-test seam: the hook panics after one chunk has
    /// committed, and the open transaction aborts.
    #[cfg(feature = "test-hooks")]
    pub fn set_prune_fault(&self, hook: BeforeCommit) {
        let _ = self.hooks.prune_fault.set(hook);
    }

    /// Stores `child`'s link as a pending link on `target` in the layout stores wrote before
    /// pending links carried their target's slot (`3 ‖ root`), bypassing every rule. A seam for
    /// reading an env no writer has migrated yet: the next [`ColumnWriter::open`] migrates it.
    #[cfg(feature = "test-hooks")]
    pub fn put_legacy_pending_link(&self, child: &BlockRoot, target: &BlockRoot) -> Result<()> {
        let txn = self.reader.db.begin_rw_txn()?;
        let links = txn.open_table(Some(LINKS_TABLE))?;
        let mut value = vec![3];
        value.extend_from_slice(target);
        txn.put(&links, child, value, WriteFlags::UPSERT)?;
        store_schema::txn::commit(txn, Update::Carry)?;
        Ok(())
    }

    /// [`Self::open`], then [`Self::seed_stamp`]: a store as cl-chain leaves it once it has
    /// stamped it, for tests that write columns or custody. Test seam only (`test-hooks`).
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn open_seeded(path: impl AsRef<Path>) -> Result<Self> {
        let writer = Self::open(path)?;
        writer.seed_stamp()?;
        Ok(writer)
    }

    /// The env's first stamp, for a test, if it has none: a `blocks` row of opaque bytes (the
    /// stamp checks only that it is stored) and its `block_index` row at slot 0, named head and
    /// finalized at event 1, committed with `Update::New`, as cl-chain stamps a new store
    /// before its first write. Not counted in [`Self::rw_txns_committed`] and takes no
    /// scheduler permit: call it before any other write. Test seam only (`test-hooks`).
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn seed_stamp(&self) -> Result<()> {
        const ROOT: BlockRoot = [0x5e; 32];
        let txn = self.reader.db.begin_rw_txn()?;
        if store_schema::stamp::read(&txn)?.is_some() {
            return Ok(());
        }
        let blocks = txn.open_table(Some(store_schema::tables::BLOCKS))?;
        let key = store_schema::keys::slot_root_key(0, &ROOT);
        txn.put(&blocks, key, b"seed block", WriteFlags::UPSERT)?;
        let index = txn.open_table(Some(store_schema::tables::BLOCK_INDEX))?;
        txn.put(&index, ROOT, 0u64.to_be_bytes(), WriteFlags::UPSERT)?;
        let stamp = Stamp {
            head_seq: 1,
            head_root: ROOT,
            head_slot: 0,
            finalized_root: ROOT,
            finalized_slot: 0,
        };
        store_schema::txn::commit(txn, Update::New(stamp))?;
        Ok(())
    }

    /// Write transactions this handle has committed since [`ColumnWriter::open`] returned.
    #[must_use]
    pub fn rw_txns_committed(&self) -> u64 {
        self.rw_txns.load(Ordering::Relaxed)
    }

    /// Of [`Self::rw_txns_committed`], those that committed a stamp row ([`store_schema::stamp`]):
    /// every one, since none commits before the env's first stamp.
    #[must_use]
    pub fn stamped_txns_committed(&self) -> u64 {
        self.stamped_txns.load(Ordering::Relaxed)
    }

    /// The env's stamp: the one stored, or else its first, written in one import-priority write
    /// transaction. `body` puts the blocks the stamp names and returns it; it commits with
    /// `Update::New`. Before the first stamp no other write commits (no `Carry` with nothing to
    /// carry), so a new store is stamped this way first. With a stamp stored, `body` is not run
    /// and nothing is written. An error from `body` or the commit writes nothing.
    pub fn stamp_first<E: From<Error>>(
        &self,
        body: impl FnOnce(&RwTxn<'_>) -> std::result::Result<Stamp, E>,
    ) -> std::result::Result<Stamp, E> {
        let _permit = self.sched.acquire(Priority::Import);
        let txn = self.reader.db.begin_rw_txn()?;
        if let Some(stamp) = store_schema::stamp::read(&txn).map_err(Error::from)? {
            return Ok(stamp);
        }
        let stamp = body(&txn)?;
        store_schema::txn::commit(txn, Update::New(stamp)).map_err(Error::from)?;
        self.rw_txns.fetch_add(1, Ordering::Relaxed);
        self.stamped_txns.fetch_add(1, Ordering::Relaxed);
        Ok(stamp)
    }

    /// Stores verified, unfinalized columns of one block, at most [`MAX_COLUMNS_PER_TXN`] per
    /// write transaction. Between transactions it yields the thread and lets any waiting import
    /// txn go first. Call it from a low-priority (blocking) task, never from import itself.
    ///
    /// The batch is validated before the first transaction: at most [`NUMBER_OF_COLUMNS`]
    /// columns, each index below it and unique, each value non-empty and at most
    /// [`MAX_SIDECAR_BYTES`], and the slot above the finalized-slot watermark
    /// ([`Error::SlotFinalized`]), and the root not pruned as an orphan ([`Error::RootOrphaned`],
    /// [`Self::prune_orphaned`]). A column already stored under the same key is replaced. Each
    /// transaction that stores a column below the first stored slot
    /// ([`ColumnReader::first_stored_slot`]) also lowers it to `slot`.
    ///
    /// The block is stored with [`BlockLink::Gap`]: nothing is known of its chain
    /// ([`Self::write_block_columns`]). Its columns are charged on [`Branch::Side`]
    /// ([`Self::write_block_columns_partial`]).
    pub fn write_columns(
        &self,
        slot: u64,
        block_root: &BlockRoot,
        columns: &[Column<'_>],
    ) -> Result<WriteReport> {
        self.write_block_columns(slot, block_root, BlockLink::Gap, columns)
    }

    /// [`Self::write_columns`], the block stored with `link`, in the first transaction.
    ///
    /// - [`BlockLink::Pending`] of a root that is stored is [`BlockLink::Parent`] of it, and one
    ///   of a slot below the retained-from slot ([`ColumnReader::retained_from`]) is
    ///   [`BlockLink::Start`]: the target was pruned, and nothing before it is to be held.
    /// - A [`BlockLink::Gap`] or a pending link never replaces a [`BlockLink::Start`] or
    ///   [`BlockLink::Parent`] the block was stored with, a pending link never replaces a gap,
    ///   and a gap never replaces a pending link (a walk that failed once says nothing of the
    ///   target: [`Self::settle_pending`] decides). A [`BlockLink::Start`] or
    ///   [`BlockLink::Parent`] never replaces a stored [`BlockLink::Start`] or
    ///   [`BlockLink::Parent`]. Any other link replaces the stored one.
    /// - A gap that is kept raises the contiguous-from slot ([`ColumnReader::contiguous_from`])
    ///   to `slot` in the same transaction; a pending link raises nothing.
    /// - Every stored block pending on this block's root links to it, in the same transaction.
    pub fn write_block_columns(
        &self,
        slot: u64,
        block_root: &BlockRoot,
        link: BlockLink,
        columns: &[Column<'_>],
    ) -> Result<WriteReport> {
        self.write_block_columns_partial(slot, block_root, link, columns)
            .map_err(|failed| failed.error)
    }

    /// [`Self::write_block_columns`], and on a failure what was committed before it: the
    /// transactions before the one that failed stay committed, so their columns are stored.
    /// A batch refused before its first transaction committed nothing.
    ///
    /// The columns are charged on [`Branch::Side`]: nothing here says the block is canonical,
    /// so they never spend the canonical headroom ([`Self::write_block_columns_on`]).
    pub fn write_block_columns_partial(
        &self,
        slot: u64,
        block_root: &BlockRoot,
        link: BlockLink,
        columns: &[Column<'_>],
    ) -> std::result::Result<WriteReport, WriteFailed> {
        self.write_block_columns_on(slot, block_root, link, Branch::Side, columns)
    }

    /// [`Self::write_block_columns_partial`] on `branch`: each transaction's columns, net of
    /// the rows they replace, are admitted by the budget ([`Self::budget`]) and charged in it.
    /// [`Branch::Finalized`] is never refused, but it is charged until the watermark passes it.
    /// A transaction the budget ignores is [`Error::OverBudget`] and writes nothing. Only a
    /// caller that has established the block is on the canonical chain passes
    /// [`Branch::Canonical`]; columns of a block not known to be canonical go on
    /// [`Branch::Side`], which the other write methods use.
    pub fn write_block_columns_on(
        &self,
        slot: u64,
        block_root: &BlockRoot,
        link: BlockLink,
        branch: Branch,
        columns: &[Column<'_>],
    ) -> std::result::Result<WriteReport, WriteFailed> {
        self.write_columns_checked(slot, block_root, link, branch, columns, false)
    }

    pub fn write_retained_block_columns(
        &self,
        slot: u64,
        block_root: &BlockRoot,
        link: BlockLink,
        columns: &[Column<'_>],
    ) -> std::result::Result<WriteReport, WriteFailed> {
        self.write_columns_checked(slot, block_root, link, Branch::Finalized, columns, true)
    }

    /// Records the backfill floor at the start of the custody-complete prefix.
    /// The prefix does not cross a gap or a pending link. A later gap raises the floor, or
    /// clears it when the prefix above the gap is not custody-complete.
    pub fn note_backfill_floor(&self) -> Result<()> {
        let _ops = lock(&self.column_ops);
        self.write_txn(Priority::Background, |txn| {
            let Some(first) = meta_u64(txn, FIRST_STORED_SLOT_KEY)? else {
                return Ok(Commit::No(()));
            };
            let required = read_custody_columns(txn)?;
            if required.is_empty() {
                return Ok(Commit::No(()));
            }
            let barrier = link_barrier(txn)?;
            let start = barrier.map_or(first, |slot| first.max(slot));
            let current = meta_u64(txn, BACKFILL_FROM_KEY)?;
            if !custody_prefix(txn, start, &required)? {
                if let Some(held) = current {
                    if barrier.is_some_and(|slot| held < slot) {
                        del_meta(txn, BACKFILL_FROM_KEY)?;
                        return Ok(Commit::Yes(()));
                    }
                }
                return Ok(Commit::No(()));
            }
            // A verified floor already sits below this barrier. Raising the backfill key
            // would pin the serve range on a stale checkpoint gap.
            if meta_u64(txn, CONTIGUOUS_FROM_KEY)?.is_some_and(|from| from < start) {
                return Ok(Commit::No(()));
            }
            if current == Some(start) {
                return Ok(Commit::No(()));
            }
            put_meta_u64(txn, BACKFILL_FROM_KEY, start)?;
            Ok(Commit::Yes(()))
        })
    }

    /// Lowers the serving floor to `slot` after the caller has verified a contiguous
    /// custody-complete canonical prefix from `slot`. `links` replace a gap or a pending
    /// link on that finalized walk with [`BlockLink::Parent`] of the previous blob-carrying
    /// block. The lowest block stays [`BlockLink::Pending`] until its parent is stored.
    /// A link above the finalized slot is left unchanged.
    pub fn record_serving_floor(&self, slot: u64, links: &[(BlockRoot, BlockLink)]) -> Result<()> {
        let _ops = lock(&self.column_ops);
        self.write_txn(Priority::Background, |txn| {
            let required = read_custody_columns(txn)?;
            if required.is_empty() || !custody_prefix(txn, slot, &required)? {
                return Ok(Commit::No(()));
            }
            apply_finalized_links(txn, slot, links)?;
            let mut changed = false;
            if meta_u64(txn, BACKFILL_FROM_KEY)?.is_none_or(|held| slot < held) {
                put_meta_u64(txn, BACKFILL_FROM_KEY, slot)?;
                changed = true;
            }
            if meta_u64(txn, CONTIGUOUS_FROM_KEY)?.is_some_and(|from| slot < from) {
                put_meta_u64(txn, CONTIGUOUS_FROM_KEY, slot)?;
                changed = true;
            }
            Ok(if changed { Commit::Yes(()) } else { Commit::No(()) })
        })
    }

    fn write_columns_checked(
        &self,
        slot: u64,
        block_root: &BlockRoot,
        link: BlockLink,
        branch: Branch,
        columns: &[Column<'_>],
        retained: bool,
    ) -> std::result::Result<WriteReport, WriteFailed> {
        let refused = |error| WriteFailed { committed: WriteReport::default(), error };
        validate_batch(columns).map_err(refused)?;
        let mut orphans = lock(&self.column_ops);
        // Under `column_ops`, so no finality prune can move the watermark, and no reorg prune
        // can orphan the root, until this returns.
        let finalized_slot = self.reader.finalized_slot().map_err(refused)?;
        let finalized = finalized_slot.filter(|&finalized_slot| slot <= finalized_slot);
        let orphaned = orphans.contains(block_root);
        if orphaned {
            // A tombstone laid before any column of the root was stored learns its slot from
            // the first late write, before any other check, so finality forgets it in its turn;
            // at once if finality already covers that slot.
            if finalized.is_some() {
                orphans.remove(block_root);
            } else {
                orphans.insert(*block_root, Some(slot));
            }
        }
        if retained {
            if let Some(retained_from) = self.reader.retained_from().map_err(refused)? {
                if slot < retained_from {
                    return Err(refused(Error::SlotPruned { slot, retained_from }));
                }
            }
        } else if let Some(finalized_slot) = finalized {
            return Err(refused(Error::SlotFinalized { slot, finalized_slot }));
        }
        if orphaned {
            return Err(refused(Error::RootOrphaned));
        }
        commit_chunks(columns, |i, chunk| {
            let written = self.write_txn(Priority::Background, |txn| {
                charge_chunk(txn, &self.budget, branch, slot, block_root, chunk)?;
                write_chunk(txn, slot, block_root, chunk)?;
                note_coverage(txn, slot, block_root)?;
                if i == 0 {
                    write_link(txn, slot, block_root, link, &mut orphans.pending)?;
                }
                self.hooks.before_commit(slot);
                Ok(Commit::Yes(()))
            });
            if written.is_err() {
                // The pending index may have moved with a transaction that never committed.
                if let Ok(txn) = self.reader.db.begin_ro_txn() {
                    if let Ok(pending) = pending_links(&txn) {
                        orphans.pending = pending;
                    }
                }
            }
            written
        })
    }

    /// Reorg pruning: removes every column of each orphaned block root, at most
    /// [`MAX_ROWS_PER_PRUNE_TXN`] rows per write transaction, yielding between transactions,
    /// and leaves a tombstone for each root, stored or not: [`Self::write_columns`] refuses
    /// the root from then on ([`Error::RootOrphaned`]), so columns still in flight cannot bring it back. The
    /// tombstone is laid before the root's rows are removed, so it stands even if that fails.
    /// An orphaned root stays orphaned until finality covers its slot ([`MAX_ORPHANED_ROOTS`]):
    /// a reorg back to it does not re-admit its columns. Unknown roots have no rows to remove.
    pub fn prune_orphaned(&self, block_roots: &[BlockRoot]) -> Result<PruneReport> {
        let mut orphans = lock(&self.column_ops);
        let mut report = PruneReport::default();
        for (i, block_root) in block_roots.iter().enumerate() {
            if i > 0 {
                thread::yield_now();
            }
            orphans.insert(*block_root, None);
            loop {
                let removed = self.write_txn(Priority::Background, |txn| {
                    self.hooks.prune_fault(0);
                    Ok(match delete_chunk(txn, &self.budget, block_root)? {
                        Some(removed) => Commit::Yes(Some(removed)),
                        None => Commit::No(None),
                    })
                })?;
                let Some(removed) = removed else { break };
                orphans.insert(*block_root, Some(removed.slot));
                report.columns += removed.columns;
                if removed.done {
                    report.blocks += 1;
                    break;
                }
                thread::yield_now();
            }
        }
        Ok(report)
    }

    /// Finality and retention at once: removes every column at or below `finalized_slot`,
    /// at most [`MAX_ROWS_PER_PRUNE_TXN`] rows per write transaction, yielding between
    /// transactions. A block with more rows spans transactions. The first transaction also raises the
    /// finalized-slot watermark to `finalized_slot` and the retained-from slot to the slot after
    /// it (neither lowers), after which [`Self::write_columns`] refuses those slots. A store that
    /// keeps finalized columns for their retention window uses [`Self::finalize`] and
    /// [`Self::prune_before`] instead.
    pub fn prune_finalized(&self, finalized_slot: u64) -> Result<PruneReport> {
        let mut orphans = lock(&self.column_ops);
        let mut report = PruneReport::default();
        loop {
            let (batch, more) = self.write_txn(Priority::Background, |txn| {
                self.hooks.prune_fault(finalized_slot);
                let kept = raise_retained(txn, finalized_slot.saturating_add(1))?;
                let advanced = raise_watermark(txn, &self.budget, finalized_slot)? || kept;
                let (batch, more) = prune_finalized_batch(txn, &self.budget, finalized_slot)?;
                // A chunk that is not the block's last still deletes rows: `blocks` stays 0
                // until the root goes, and that chunk must commit or the next one repeats it.
                Ok(if advanced || batch.columns > 0 || batch.blocks > 0 {
                    Commit::Yes((batch, more))
                } else {
                    Commit::No((batch, more))
                })
            })?;
            report.columns += batch.columns;
            report.blocks += batch.blocks;
            if !more {
                // The watermark is raised by now, and refuses every write the tombstones at or
                // below it guard against.
                orphans.forget_finalized(finalized_slot);
                return Ok(report);
            }
            thread::yield_now();
        }
    }

    /// Finality that keeps the finalized chain. `canonical` holds the blocks of the finalized
    /// chain the caller knows, every one of them from `known_from` on (its record's first slot:
    /// a block there that is not in `canonical` is off the chain), and maybe only the top of
    /// it. The chain in the store is those that are stored above the watermark, and the stored
    /// blocks their [`BlockLink::Parent`] links lead down to, as far as the watermark. Of the
    /// stored blocks above the watermark and at or below `finalized_slot`:
    ///
    /// - a block on that chain stays: its columns are kept for their retention window
    ///   ([`Self::prune_before`]);
    /// - a block off it goes, in chunks of at most [`MAX_ROWS_PER_PRUNE_TXN`] rows, if the
    ///   chain is known down to the block's slot: the block is at or above `known_from`, or the links lead down to the
    ///   watermark, or to a [`BlockLink::Start`] or a parent that retention pruned, below which
    ///   the store holds no block of the chain;
    /// - a block below a link that breaks the chain ([`BlockLink::Gap`],
    ///   [`BlockLink::Pending`]), or any block with no block of the chain stored above the
    ///   watermark, cannot be placed: it stays, and the contiguous-from slot rises to the break
    ///   (the slot after `finalized_slot` with no block of the chain), so the store never claims
    ///   it as served.
    ///
    /// The watermark then rises to `finalized_slot` in a last transaction. So a reader that sees
    /// the new watermark sees every block at or below it, from the contiguous-from slot on, on
    /// the finalized chain. Writes at or below the watermark are refused from then on. A
    /// `finalized_slot` at or below the watermark does nothing.
    pub fn finalize(
        &self,
        finalized_slot: u64,
        canonical: &HashSet<BlockRoot>,
        known_from: u64,
    ) -> Result<PruneReport> {
        self.finalize_held(finalized_slot, canonical, known_from, 0)
    }

    /// [`Self::finalize`] for a caller that knows each block that must have columns: the store holds
    /// them from slot `held_from` on. The contiguous-from slot rises to it together with the watermark.
    pub fn finalize_held(
        &self,
        finalized_slot: u64,
        canonical: &HashSet<BlockRoot>,
        known_from: u64,
        held_from: u64,
    ) -> Result<PruneReport> {
        let mut orphans = lock(&self.column_ops);
        let watermark = self.reader.finalized_slot()?;
        if watermark.is_some_and(|w| w >= finalized_slot) {
            return Ok(PruneReport::default());
        }
        let from = watermark.map_or(0, |w| w.saturating_add(1));
        let (chain, placed_from) = {
            let snapshot = self.reader.snapshot()?;
            stored_chain(&snapshot, canonical, from, finalized_slot)?
        };
        // From the caller's first slot on, its chain places every block itself.
        let placed_from = placed_from.min(known_from.max(from));
        let blocks = self
            .reader
            .snapshot()?
            .columns_in_range(
                from,
                finalized_slot.saturating_add(1),
                |_| false,
                RangeBudget::unbounded(),
            )?
            .blocks;
        let off_chain = |b: &&crate::reader::RangeBlock| !chain.contains(&b.block_root);
        let unplaced = blocks.iter().filter(off_chain).any(|b| b.slot < placed_from);
        let off: Vec<_> =
            blocks.iter().filter(off_chain).filter(|b| b.slot >= placed_from).collect();
        let mut report = PruneReport::default();
        for (i, block) in off.iter().enumerate() {
            if i > 0 {
                thread::yield_now();
            }
            loop {
                let removed = self.write_txn(Priority::Background, |txn| {
                    self.hooks.prune_fault(finalized_slot);
                    Ok(match delete_chunk(txn, &self.budget, &block.block_root)? {
                        Some(removed) => Commit::Yes(Some(removed)),
                        None => Commit::No(None),
                    })
                })?;
                let Some(removed) = removed else { break };
                report.columns += removed.columns;
                if removed.done {
                    report.blocks += 1;
                    break;
                }
                thread::yield_now();
            }
        }
        self.write_txn(Priority::Background, |txn| {
            // Before the watermark moves, so an env without the key keeps what it pruned.
            keep_retained(txn)?;
            if unplaced {
                raise_contiguous(txn, placed_from)?;
            }
            if held_from > 0 {
                raise_contiguous(txn, held_from)?;
            }
            raise_watermark(txn, &self.budget, finalized_slot)?;
            Ok(Commit::Yes(()))
        })?;
        orphans.forget_finalized(finalized_slot);
        Ok(report)
    }

    /// Retention pruning: removes every column below `slot`, finalized or not, at most
    /// [`MAX_ROWS_PER_PRUNE_TXN`] rows per write transaction, yielding between transactions.
    /// A block with more rows spans transactions. The first transaction raises the retained-from
    /// slot to `slot` (it
    /// never lowers), so a reader never sees a pruned column claimed. A `slot` at or below the
    /// retained-from slot does nothing.
    pub fn prune_before(&self, slot: u64) -> Result<PruneReport> {
        let _ops = lock(&self.column_ops);
        let mut report = PruneReport::default();
        let Some(last) = slot.checked_sub(1) else {
            return Ok(report);
        };
        loop {
            let (batch, more) = self.write_txn(Priority::Background, |txn| {
                self.hooks.prune_fault(slot);
                let advanced = raise_retained(txn, slot)?;
                let (batch, more) = prune_finalized_batch(txn, &self.budget, last)?;
                // A chunk that is not the block's last still deletes rows: `blocks` stays 0
                // until the root goes, and that chunk must commit or the next one repeats it.
                Ok(if advanced || batch.columns > 0 || batch.blocks > 0 {
                    Commit::Yes((batch, more))
                } else {
                    Commit::No((batch, more))
                })
            })?;
            report.columns += batch.columns;
            report.blocks += batch.blocks;
            if !more {
                return Ok(report);
            }
            thread::yield_now();
        }
    }

    /// Settles every block stored [`BlockLink::Pending`] at a slot below `before_slot` whose
    /// root never came: a [`BlockLink::Start`] if the target's slot is below the retained-from
    /// slot by now (it was pruned, and nothing before it is to be held), else a
    /// [`BlockLink::Gap`], raising the contiguous-from slot to the block's slot. A target at or
    /// below the watermark that was never stored will never come: its writes are refused.
    /// Returns how many were settled.
    pub fn settle_pending(&self, before_slot: u64) -> Result<usize> {
        let mut orphans = lock(&self.column_ops);
        let due: Vec<(BlockRoot, BlockRoot, u64)> = orphans
            .pending
            .iter()
            .flat_map(|(target, children)| {
                children
                    .iter()
                    .filter(|(_, slot)| *slot < before_slot)
                    .map(move |(child, slot)| (*target, *child, *slot))
            })
            .collect();
        if due.is_empty() {
            return Ok(0);
        }
        let settled = self.write_txn(Priority::Background, |txn| {
            let retained = retained_from(txn)?;
            let mut settled = 0;
            for (target, child, slot) in &due {
                let Some(BlockLink::Pending(stored, target_slot)) = stored_link(txn, child)? else {
                    continue;
                };
                if stored != *target {
                    continue;
                }
                if retained.is_some_and(|r| target_slot < r) {
                    put_link(txn, child, BlockLink::Start)?;
                } else {
                    put_link(txn, child, BlockLink::Gap)?;
                    raise_contiguous(txn, *slot)?;
                }
                settled += 1;
            }
            Ok(Commit::Yes(settled))
        })?;
        for (target, child, _) in due {
            forget_pending(&mut orphans.pending, &target, &child);
        }
        Ok(settled)
    }

    /// Stores the node's custody group count. Runs at import priority. A count below the
    /// stored one is [`Error::CgcDecrease`] and writes nothing.
    pub fn set_cgc(&self, cgc: u64) -> Result<()> {
        check_cgc(cgc)?;
        self.write_txn(Priority::Import, |txn| {
            refuse_decrease(txn, cgc)?;
            let meta = txn.open_table(Some(META_TABLE))?;
            txn.put(&meta, CGC_KEY, cgc.to_be_bytes(), WriteFlags::UPSERT)?;
            Ok(Commit::Yes(()))
        })
    }

    /// Stores the whole custody record in one import-priority write transaction, so a crash
    /// leaves either the old record or the new one. The check against the stored count runs
    /// inside that transaction: a `cgc` below it is [`Error::CgcDecrease`] and writes nothing.
    /// `cgc` and `advertised_cgc` above [`NUMBER_OF_CUSTODY_GROUPS`] are
    /// [`Error::CgcOutOfRange`].
    pub fn set_custody(&self, record: &CustodyRecord) -> Result<()> {
        self.put_custody(record, None)
    }

    /// [`Self::set_custody`] and [`Self::set_custody_columns`] in one write transaction, so no reader
    /// sees the count of one with the columns or the incomplete slot of another. If the store has both
    /// already, it writes nothing. Only new indices look for the incomplete slot, which reads the keys of the
    /// stored columns from the highest slot down to the first block that lacks one.
    pub fn set_custody_with_columns(&self, record: &CustodyRecord, indices: &[u64]) -> Result<()> {
        self.put_custody(record, Some(indices))
    }

    fn put_custody(&self, record: &CustodyRecord, indices: Option<&[u64]>) -> Result<()> {
        check_cgc(record.cgc)?;
        check_cgc(record.advertised_cgc)?;
        let indices = indices.map(checked_indices).transpose()?;
        let is_held = {
            let held = self.reader.snapshot()?;
            held.custody()? == Some(*record)
                && match &indices {
                    Some(indices) => held.custody_columns()? == *indices,
                    None => true,
                }
        };
        if is_held {
            return Ok(());
        }
        self.write_txn(Priority::Import, |txn| {
            refuse_decrease(txn, record.cgc)?;
            let meta = txn.open_table(Some(META_TABLE))?;
            for (key, value) in [
                (CGC_KEY, record.cgc),
                (CGC_SET_SLOT_KEY, record.cgc_set_slot),
                (METADATA_SEQ_KEY, record.metadata_seq),
                (ADVERTISED_CGC_KEY, record.advertised_cgc),
                (ATTNETS_KEY, record.attnets),
                (CONFIGURED_SUPERNODE_KEY, u64::from(record.configured_supernode)),
            ] {
                txn.put(&meta, key, value.to_be_bytes(), WriteFlags::UPSERT)?;
            }
            if let Some(indices) = &indices {
                if read_custody_columns(txn)? != *indices {
                    write_custody_columns(txn, indices)?;
                }
            }
            Ok(Commit::Yes(()))
        })
    }

    /// Records the custody column indices the node must hold, and the highest slot that lacks
    /// one of them ([`ColumnReader::incomplete_slot`]). An empty list clears both. Indices must
    /// be below [`NUMBER_OF_COLUMNS`] and unique. Runs at import priority.
    pub fn set_custody_columns(&self, indices: &[u64]) -> Result<()> {
        let stored = checked_indices(indices)?;
        self.write_txn(Priority::Import, |txn| {
            write_custody_columns(txn, &stored)?;
            Ok(Commit::Yes(()))
        })
    }

    /// Runs `body` in one write txn under a scheduler permit and commits if it asks to, with
    /// the env's stamp carried ([`store_schema::txn::commit`]): a stamp that no longer checks
    /// out fails the commit, and nothing of the txn is written. The txn first stores the
    /// columns counter of an env written before the budget; one that fails reloads the
    /// budget's mirror of the counters.
    fn write_txn<T>(
        &self,
        priority: Priority,
        body: impl FnOnce(&RwTxn<'_>) -> Result<Commit<T>>,
    ) -> Result<T> {
        let _permit = self.sched.acquire(priority);
        let written = (|| {
            let txn = self.reader.db.begin_rw_txn()?;
            if let (usage, false) = column_usage(&txn)? {
                self.budget.charge(&txn, Kind::Columns, usage.bytes, usage.items)?;
            }
            match body(&txn)? {
                Commit::Yes(value) => {
                    let stamp = store_schema::txn::commit(txn, Update::Carry)?;
                    self.rw_txns.fetch_add(1, Ordering::Relaxed);
                    if stamp.is_some() {
                        self.stamped_txns.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(value)
                }
                Commit::No(value) => Ok(value),
            }
        })();
        if written.is_err() {
            let _ = self.load_budget();
        }
        written
    }
}

/// Every update of the guarded tombstones is one call that cannot panic halfway, so a panic
/// elsewhere cannot leave them inconsistent.
fn lock(mutex: &Mutex<Orphans>) -> MutexGuard<'_, Orphans> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Commits `columns` in chunks of at most [`MAX_COLUMNS_PER_TXN`] through `commit`, which gets
/// the chunk's number and the chunk, yielding the thread between chunks. Stops at the first
/// chunk that fails, with the report of the chunks committed before it.
fn commit_chunks(
    columns: &[Column<'_>],
    mut commit: impl FnMut(usize, &[Column<'_>]) -> Result<()>,
) -> std::result::Result<WriteReport, WriteFailed> {
    let mut report = WriteReport::default();
    for (i, chunk) in columns.chunks(MAX_COLUMNS_PER_TXN).enumerate() {
        if i > 0 {
            thread::yield_now();
        }
        if let Err(error) = commit(i, chunk) {
            return Err(WriteFailed { committed: report, error });
        }
        report.columns += chunk.len();
        report.transactions += 1;
        report.max_columns_per_txn = report.max_columns_per_txn.max(chunk.len());
    }
    Ok(report)
}

fn validate_batch(columns: &[Column<'_>]) -> Result<()> {
    if columns.len() > NUMBER_OF_COLUMNS as usize {
        return Err(Error::TooManyColumns { len: columns.len() });
    }
    let mut seen = [false; NUMBER_OF_COLUMNS as usize];
    for column in columns {
        let index = column.index;
        let slot = usize::try_from(index)
            .ok()
            .and_then(|i| seen.get_mut(i))
            .ok_or(Error::ColumnIndexOutOfRange { index })?;
        if std::mem::replace(slot, true) {
            return Err(Error::DuplicateColumn { index });
        }
        if column.ssz.is_empty() {
            return Err(Error::EmptySidecar { index });
        }
        if column.ssz.len() > MAX_SIDECAR_BYTES {
            return Err(Error::SidecarTooLarge { index, len: column.ssz.len() });
        }
    }
    Ok(())
}

fn check_cgc(cgc: u64) -> Result<()> {
    if cgc > NUMBER_OF_CUSTODY_GROUPS {
        return Err(Error::CgcOutOfRange(cgc));
    }
    Ok(())
}

/// [`Error::CgcDecrease`] if `cgc` is below the stored count; the txn is then dropped.
fn refuse_decrease(txn: &RwTxn<'_>, cgc: u64) -> Result<()> {
    match meta_u64(txn, CGC_KEY)? {
        Some(stored) if cgc < stored => Err(Error::CgcDecrease { stored, requested: cgc }),
        _ => Ok(()),
    }
}

/// The blocks of the finalized chain stored at or above `from` (see
/// [`ColumnWriter::finalize`]): those of `canonical`, and the stored blocks their parent links
/// lead down to. Also the slot from which every block of the chain up to `finalized_slot` is
/// known: `from` if the links lead down to the watermark, a [`BlockLink::Start`] or a parent no
/// longer stored; the slot of the block whose link breaks the chain; or the slot after
/// `finalized_slot` with no block of the chain stored at or above `from`.
fn stored_chain(
    snapshot: &crate::reader::Snapshot<'_>,
    canonical: &HashSet<BlockRoot>,
    from: u64,
    finalized_slot: u64,
) -> Result<(HashSet<BlockRoot>, u64)> {
    let mut chain = HashSet::new();
    let mut lowest: Option<(u64, BlockRoot)> = None;
    for root in canonical {
        if let Some(slot) = snapshot.slot_of(root)?.filter(|&slot| slot >= from) {
            chain.insert(*root);
            if lowest.is_none_or(|(low, _)| slot < low) {
                lowest = Some((slot, *root));
            }
        }
    }
    let Some((mut slot, mut root)) = lowest else {
        return Ok((chain, finalized_slot.saturating_add(1)));
    };
    loop {
        match snapshot.link_of(&root)? {
            Some(BlockLink::Parent(parent)) => match snapshot.slot_of(&parent)? {
                Some(parent_slot) if parent_slot >= from && parent_slot < slot => {
                    chain.insert(parent);
                    (slot, root) = (parent_slot, parent);
                }
                // At or below the watermark, or pruned by retention.
                Some(parent_slot) if parent_slot < from => return Ok((chain, from)),
                None => return Ok((chain, from)),
                // A parent at or above its child: the links are not to be followed.
                Some(_) => return Ok((chain, slot)),
            },
            Some(BlockLink::Start) => return Ok((chain, from)),
            Some(BlockLink::Gap | BlockLink::Pending(..)) | None => return Ok((chain, slot)),
        }
    }
}

/// Writes the retained-from slot as the env reads it now ([`retained_from`]: for an env without
/// the key, the slot after its watermark), or 0 with nothing pruned yet, if the key is absent;
/// returns whether it wrote it.
fn keep_retained(txn: &RwTxn<'_>) -> Result<bool> {
    if meta_u64(txn, RETAINED_FROM_KEY)?.is_some() {
        return Ok(false);
    }
    let slot = retained_from(txn)?.unwrap_or(0);
    let meta = txn.open_table(Some(META_TABLE))?;
    txn.put(&meta, RETAINED_FROM_KEY, slot.to_be_bytes(), WriteFlags::UPSERT)?;
    Ok(true)
}

/// Raises the retained-from slot to `slot` (it never lowers), writing the key if it is absent;
/// returns whether it wrote it.
fn raise_retained(txn: &RwTxn<'_>, slot: u64) -> Result<bool> {
    let current = retained_from(txn)?;
    let target = current.map_or(slot, |current| current.max(slot));
    if current == Some(target) && meta_u64(txn, RETAINED_FROM_KEY)?.is_some() {
        return Ok(false);
    }
    let meta = txn.open_table(Some(META_TABLE))?;
    txn.put(&meta, RETAINED_FROM_KEY, target.to_be_bytes(), WriteFlags::UPSERT)?;
    Ok(true)
}

/// Raises the finalized-slot watermark to `finalized_slot`, releasing the columns it passes
/// from the budget (they are finalized now); returns whether it moved.
fn raise_watermark(txn: &RwTxn<'_>, budget: &Budget, finalized_slot: u64) -> Result<bool> {
    let current = meta_u64(txn, FINALIZED_SLOT_KEY)?;
    if current.is_some_and(|current| current >= finalized_slot) {
        return Ok(false);
    }
    let passed = rows_in(txn, current.map_or(0, |c| c + 1), finalized_slot)?;
    budget.release(txn, Kind::Columns, passed.bytes, passed.items)?;
    let meta = txn.open_table(Some(META_TABLE))?;
    txn.put(&meta, FINALIZED_SLOT_KEY, finalized_slot.to_be_bytes(), WriteFlags::UPSERT)?;
    Ok(true)
}

fn write_chunk(
    txn: &RwTxn<'_>,
    slot: u64,
    block_root: &BlockRoot,
    chunk: &[Column<'_>],
) -> Result<()> {
    match stored_slot(txn, block_root)? {
        Some(stored) if stored != slot => return Err(Error::SlotMismatch { stored, given: slot }),
        Some(_) => {}
        None => {
            let roots = txn.open_table(Some(ROOTS_TABLE))?;
            txn.put(&roots, block_root, slot.to_be_bytes(), WriteFlags::UPSERT)?;
        }
    }
    let columns = txn.open_table(Some(COLUMNS_TABLE))?;
    for column in chunk {
        let key = column_key(slot, block_root, column.index);
        txn.put(&columns, key, column.ssz, WriteFlags::UPSERT)?;
    }
    if !chunk.is_empty() && meta_u64(txn, FIRST_STORED_SLOT_KEY)?.is_none_or(|first| slot < first) {
        let meta = txn.open_table(Some(META_TABLE))?;
        txn.put(&meta, FIRST_STORED_SLOT_KEY, slot.to_be_bytes(), WriteFlags::UPSERT)?;
    }
    Ok(())
}

/// Stores `link` for `block_root` at `slot`, and links the blocks pending on it (see
/// [`ColumnWriter::write_block_columns`]).
fn write_link(
    txn: &RwTxn<'_>,
    slot: u64,
    block_root: &BlockRoot,
    link: BlockLink,
    pending: &mut HashMap<BlockRoot, Vec<(BlockRoot, u64)>>,
) -> Result<()> {
    let retained = retained_from(txn)?;
    let link = match link {
        BlockLink::Pending(target, _) if stored_slot(txn, &target)?.is_some() => {
            BlockLink::Parent(target)
        }
        BlockLink::Pending(_, target_slot) if retained.is_some_and(|r| target_slot < r) => {
            BlockLink::Start
        }
        other => other,
    };
    let stored = stored_link(txn, block_root)?;
    let linked = |l: BlockLink| matches!(l, BlockLink::Start | BlockLink::Parent(_));
    let keep = match (stored, link) {
        (Some(s), BlockLink::Gap | BlockLink::Pending(..)) if linked(s) => true,
        (Some(s), new) if linked(s) && linked(new) => true,
        (Some(BlockLink::Gap), BlockLink::Pending(..))
        | (Some(BlockLink::Pending(..)), BlockLink::Gap) => true,
        _ => false,
    };
    if !keep {
        put_link(txn, block_root, link)?;
        if link == BlockLink::Gap {
            raise_contiguous(txn, slot)?;
        }
        if let Some(BlockLink::Pending(old, _)) = stored {
            forget_pending(pending, &old, block_root);
        }
        if let BlockLink::Pending(target, _) = link {
            let children = pending.entry(target).or_default();
            if !children.iter().any(|(c, _)| c == block_root) {
                children.push((*block_root, slot));
            }
        }
    }
    for (child, _) in pending.remove(block_root).unwrap_or_default() {
        if matches!(stored_link(txn, &child)?, Some(BlockLink::Pending(t, _)) if t == *block_root) {
            put_link(txn, &child, BlockLink::Parent(*block_root))?;
        }
    }
    Ok(())
}

/// Takes `child` off the blocks pending on `target`, and `target` off the index once none is.
fn forget_pending(
    pending: &mut HashMap<BlockRoot, Vec<(BlockRoot, u64)>>,
    target: &BlockRoot,
    child: &BlockRoot,
) {
    if let Some(children) = pending.get_mut(target) {
        children.retain(|(c, _)| c != child);
        if children.is_empty() {
            pending.remove(target);
        }
    }
}

pub(crate) fn put_link(txn: &RwTxn<'_>, block_root: &BlockRoot, link: BlockLink) -> Result<()> {
    let links = txn.open_table(Some(LINKS_TABLE))?;
    txn.put(&links, block_root, link.encode(), WriteFlags::UPSERT)?;
    Ok(())
}

/// Raises the contiguous-from slot to `slot`; it never goes down.
pub(crate) fn raise_contiguous(txn: &RwTxn<'_>, slot: u64) -> Result<()> {
    if meta_u64(txn, CONTIGUOUS_FROM_KEY)?.is_none_or(|from| slot > from) {
        let meta = txn.open_table(Some(META_TABLE))?;
        txn.put(&meta, CONTIGUOUS_FROM_KEY, slot.to_be_bytes(), WriteFlags::UPSERT)?;
    }
    Ok(())
}

/// Every stored block's pending link, by the root it waits for.
fn pending_links(txn: &impl ReadTxn) -> Result<HashMap<BlockRoot, Vec<(BlockRoot, u64)>>> {
    let links = txn.open_table(Some(LINKS_TABLE))?;
    let mut cursor = txn.cursor(&links)?;
    let mut out: HashMap<BlockRoot, Vec<(BlockRoot, u64)>> = HashMap::new();
    let mut row = cursor.first::<Vec<u8>, Vec<u8>>()?;
    while let Some((key, value)) = row {
        if let Some(BlockLink::Pending(target, _)) = BlockLink::decode(&value) {
            let child: BlockRoot =
                key.as_slice().try_into().map_err(|_| Error::Corrupt { table: LINKS_TABLE })?;
            if let Some(slot) = stored_slot(txn, &child)? {
                out.entry(target).or_default().push((child, slot));
            }
        }
        row = cursor.next::<Vec<u8>, Vec<u8>>()?;
    }
    Ok(out)
}

/// Rewrites every pending link stored without its target's slot, as stores wrote them before
/// ([`BlockLink::legacy_pending_target`]): [`BlockLink::Parent`] if the target is stored, else
/// [`BlockLink::Gap`], raising the contiguous-from slot to the block's slot, since the slot a
/// range answer must not pass is unknown. In the transaction `txn` the writer opens the env
/// with; a second run finds nothing to rewrite. Returns how many were rewritten.
pub(crate) fn migrate_legacy_pending(txn: &RwTxn<'_>) -> Result<usize> {
    let links = txn.open_table(Some(LINKS_TABLE))?;
    let mut legacy = Vec::new();
    {
        let mut cursor = txn.cursor(&links)?;
        let mut row = cursor.first::<Vec<u8>, Vec<u8>>()?;
        while let Some((key, value)) = row {
            if let Some(target) = BlockLink::legacy_pending_target(&value) {
                let child: BlockRoot =
                    key.as_slice().try_into().map_err(|_| Error::Corrupt { table: LINKS_TABLE })?;
                legacy.push((child, target));
            }
            row = cursor.next::<Vec<u8>, Vec<u8>>()?;
        }
    }
    for (child, target) in &legacy {
        if stored_slot(txn, target)?.is_some() {
            put_link(txn, child, BlockLink::Parent(*target))?;
        } else {
            put_link(txn, child, BlockLink::Gap)?;
            if let Some(slot) = stored_slot(txn, child)? {
                raise_contiguous(txn, slot)?;
            }
        }
    }
    Ok(legacy.len())
}

/// Makes the env look as one written before the links table existed: drops the table and the
/// contiguous-from slot.
#[cfg(test)]
#[allow(unsafe_code)]
pub(crate) fn make_legacy_for_test(writer: &ColumnWriter) {
    let txn = writer.reader.db.begin_rw_txn().unwrap();
    let links = txn.open_table(Some(LINKS_TABLE)).unwrap();
    // SAFETY: no other handle of the table is open in this test.
    unsafe { txn.raw_txn().drop_table(links).unwrap() };
    let meta = txn.open_table(Some(META_TABLE)).unwrap();
    let _ = txn.del(&meta, CONTIGUOUS_FROM_KEY, None);
    store_schema::txn::commit(txn, Update::Carry).unwrap();
}

/// Removes `block_root`'s link, if it has one.
fn del_link(txn: &RwTxn<'_>, block_root: &BlockRoot) -> Result<()> {
    let links = txn.open_table(Some(LINKS_TABLE))?;
    match txn.del(&links, block_root, None) {
        Ok(_) | Err(libmdbx::Error::NotFound) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// One prune chunk of a block: at most [`MAX_ROWS_PER_PRUNE_TXN`] columns, released in this
/// transaction. `done` once the root and the link are gone with the last column.
struct Chunk {
    slot: u64,
    columns: u64,
    done: bool,
}

/// Deletes at most [`MAX_ROWS_PER_PRUNE_TXN`] columns of `block_root`. `None` if it is not
/// stored. The root and the link stay while a column remains.
fn delete_chunk(txn: &RwTxn<'_>, budget: &Budget, block_root: &BlockRoot) -> Result<Option<Chunk>> {
    let Some(slot) = stored_slot(txn, block_root)? else {
        return Ok(None);
    };
    let (take, done) = {
        let columns = txn.open_table(Some(COLUMNS_TABLE))?;
        let rows = scan_block::<_, ObjectLength>(txn, &columns, &block_prefix(slot, block_root))?;
        let take = rows.len().min(MAX_ROWS_PER_PRUNE_TXN as usize);
        let chunk = &rows[..take];
        release_rows(txn, budget, slot, chunk)?;
        for (key, _) in chunk {
            txn.del(&columns, key, None)?;
        }
        let done = take == rows.len();
        if done {
            let roots = txn.open_table(Some(ROOTS_TABLE))?;
            txn.del(&roots, block_root, None)?;
            del_link(txn, block_root)?;
        }
        (take, done)
    };
    note_coverage(txn, slot, block_root)?;
    Ok(Some(Chunk { slot, columns: take as u64, done }))
}

/// The first column key, when the table holds one.
fn first_column_key(txn: &RwTxn<'_>) -> Result<Option<Vec<u8>>> {
    let columns = txn.open_table(Some(COLUMNS_TABLE))?;
    Ok(txn.cursor(&columns)?.first::<Vec<u8>, ()>()?.map(|(key, ())| key))
}

/// One retention or finality-prune transaction: at most [`MAX_ROWS_PER_PRUNE_TXN`] rows of the
/// first block at or below `finalized_slot`. Returns whether rows at or below it remain.
fn prune_finalized_batch(
    txn: &RwTxn<'_>,
    budget: &Budget,
    finalized_slot: u64,
) -> Result<(PruneReport, bool)> {
    let Some(key) = first_column_key(txn)? else {
        return Ok((PruneReport::default(), false));
    };
    let (slot, block_root, _) =
        decode_column_key(&key).ok_or(Error::Corrupt { table: COLUMNS_TABLE })?;
    if slot > finalized_slot {
        return Ok((PruneReport::default(), false));
    }
    let Some(chunk) = delete_chunk(txn, budget, &block_root)? else {
        return Ok((PruneReport::default(), false));
    };
    let report = PruneReport { columns: chunk.columns, blocks: u64::from(chunk.done) };
    if !chunk.done {
        return Ok((report, true));
    }
    let more = match first_column_key(txn)? {
        Some(key) => {
            let (slot, ..) =
                decode_column_key(&key).ok_or(Error::Corrupt { table: COLUMNS_TABLE })?;
            slot <= finalized_slot
        }
        None => false,
    };
    Ok((report, more))
}

/// Rejects an index past [`NUMBER_OF_COLUMNS`] or a duplicate, and returns the list to store.
fn checked_indices(indices: &[u64]) -> Result<Vec<u64>> {
    if indices.len() > NUMBER_OF_COLUMNS as usize {
        return Err(Error::TooManyColumns { len: indices.len() });
    }
    let mut seen = [false; NUMBER_OF_COLUMNS as usize];
    for &index in indices {
        let slot = usize::try_from(index)
            .ok()
            .and_then(|i| seen.get_mut(i))
            .ok_or(Error::ColumnIndexOutOfRange { index })?;
        if std::mem::replace(slot, true) {
            return Err(Error::DuplicateColumn { index });
        }
    }
    Ok(indices.to_vec())
}

/// Stores `indices` and recomputes [`INCOMPLETE_SLOT_KEY`]. An empty list clears both.
fn write_custody_columns(txn: &RwTxn<'_>, indices: &[u64]) -> Result<()> {
    if indices.is_empty() {
        del_meta(txn, CUSTODY_COLUMNS_KEY)?;
        del_meta(txn, INCOMPLETE_SLOT_KEY)?;
        del_meta(txn, COMPLETE_THROUGH_KEY)?;
        return Ok(());
    }
    {
        let meta = txn.open_table(Some(META_TABLE))?;
        let mut bytes = Vec::with_capacity(indices.len() * 8);
        for index in indices {
            bytes.extend(index.to_be_bytes());
        }
        txn.put(&meta, CUSTODY_COLUMNS_KEY, bytes, WriteFlags::UPSERT)?;
    }
    match highest_incomplete(txn, indices)? {
        Some(slot) => {
            put_meta_u64(txn, INCOMPLETE_SLOT_KEY, slot)?;
            // The scan stops at this slot, so the complete prefix below it is not known.
            del_meta(txn, COMPLETE_THROUGH_KEY)?;
        }
        None => {
            del_meta(txn, INCOMPLETE_SLOT_KEY)?;
            put_meta_u64(txn, COMPLETE_THROUGH_KEY, last_stored_slot(txn)?.unwrap_or(0))?;
        }
    }
    Ok(())
}

/// Moves [`INCOMPLETE_SLOT_KEY`] for the block `root` at `slot` after a write or a prune of it.
/// Does nothing until custody columns are recorded.
fn note_coverage(txn: &RwTxn<'_>, slot: u64, root: &BlockRoot) -> Result<()> {
    let required = read_custody_columns(txn)?;
    if required.is_empty() {
        return Ok(());
    }
    let present = stored_slot(txn, root)?.is_some();
    let complete = present && covers(txn, slot, root, &required)?;
    let current = meta_u64(txn, INCOMPLETE_SLOT_KEY)?;
    if present && !complete {
        let next = current.map_or(slot, |held| held.max(slot));
        if current != Some(next) {
            put_meta_u64(txn, INCOMPLETE_SLOT_KEY, next)?;
        }
        lower_complete_through(txn, slot)?;
        return Ok(());
    }
    if current == Some(slot) {
        let floor = meta_u64(txn, COMPLETE_THROUGH_KEY)?;
        match highest_incomplete_above(txn, &required, floor)? {
            Some(found) => put_meta_u64(txn, INCOMPLETE_SLOT_KEY, found)?,
            None => {
                del_meta(txn, INCOMPLETE_SLOT_KEY)?;
                raise_complete_through(txn, slot)?;
            }
        }
        return Ok(());
    }
    if complete && current.is_none() {
        raise_complete_through(txn, slot)?;
    }
    Ok(())
}

/// Records that every stored block at or below `slot` holds the custody columns, when that
/// slot is above the stored bound.
fn raise_complete_through(txn: &RwTxn<'_>, slot: u64) -> Result<()> {
    match meta_u64(txn, COMPLETE_THROUGH_KEY)? {
        Some(through) if slot <= through => Ok(()),
        _ => put_meta_u64(txn, COMPLETE_THROUGH_KEY, slot),
    }
}

/// Drops [`COMPLETE_THROUGH_KEY`] below `slot` when that slot is inside the complete prefix.
fn lower_complete_through(txn: &RwTxn<'_>, slot: u64) -> Result<()> {
    let Some(through) = meta_u64(txn, COMPLETE_THROUGH_KEY)? else {
        return Ok(());
    };
    if slot > through {
        return Ok(());
    }
    if slot == 0 {
        del_meta(txn, COMPLETE_THROUGH_KEY)
    } else {
        put_meta_u64(txn, COMPLETE_THROUGH_KEY, slot - 1)
    }
}

/// The slot of the last column key, or `None` when the table is empty.
fn last_stored_slot(txn: &impl ReadTxn) -> Result<Option<u64>> {
    let columns = txn.open_table(Some(COLUMNS_TABLE))?;
    let Some((key, ())) = txn.cursor(&columns)?.last::<Vec<u8>, ()>()? else {
        return Ok(None);
    };
    let (slot, ..) = decode_column_key(&key).ok_or(Error::Corrupt { table: COLUMNS_TABLE })?;
    Ok(Some(slot))
}

/// Replaces a gap or pending link on the verified finalized walk.
/// A block above the finalized slot keeps its link.
fn apply_finalized_links(
    txn: &RwTxn<'_>,
    floor: u64,
    links: &[(BlockRoot, BlockLink)],
) -> Result<()> {
    let Some(finalized) = meta_u64(txn, FINALIZED_SLOT_KEY)? else {
        return Ok(());
    };
    for (root, link) in links {
        let Some(slot) = stored_slot(txn, root)? else {
            continue;
        };
        if slot < floor || slot > finalized {
            continue;
        }
        if matches!(stored_link(txn, root)?, Some(BlockLink::Gap | BlockLink::Pending(..))) {
            put_link(txn, root, *link)?;
        }
    }
    Ok(())
}

/// The highest slot of a stored block whose link is a gap or pending.
fn link_barrier(txn: &impl ReadTxn) -> Result<Option<u64>> {
    let links = txn.open_table(Some(LINKS_TABLE))?;
    let mut cursor = txn.cursor(&links)?;
    let mut barrier = None;
    let mut row = cursor.first::<Vec<u8>, Vec<u8>>()?;
    while let Some((key, _)) = row {
        let root: BlockRoot =
            key.as_slice().try_into().map_err(|_| Error::Corrupt { table: LINKS_TABLE })?;
        if let Some(BlockLink::Gap | BlockLink::Pending(..)) = stored_link(txn, &root)? {
            if let Some(slot) = stored_slot(txn, &root)? {
                barrier = Some(barrier.map_or(slot, |held: u64| held.max(slot)));
            }
        }
        row = cursor.next::<Vec<u8>, Vec<u8>>()?;
    }
    Ok(barrier)
}

fn custody_prefix(txn: &impl ReadTxn, first: u64, required: &[u64]) -> Result<bool> {
    let stop = meta_u64(txn, INCOMPLETE_SLOT_KEY)?;
    if stop == Some(first) {
        return Ok(false);
    }
    let roots = txn.open_table(Some(ROOTS_TABLE))?;
    let mut cursor = txn.cursor(&roots)?;
    let mut row = cursor.first::<Vec<u8>, Vec<u8>>()?;
    while let Some((root, slot_bytes)) = row {
        let corrupt = || Error::Corrupt { table: ROOTS_TABLE };
        let slot = u64::from_be_bytes(slot_bytes.as_slice().try_into().map_err(|_| corrupt())?);
        let root: BlockRoot = root.as_slice().try_into().map_err(|_| corrupt())?;
        if slot >= first
            && stop.is_none_or(|hole| slot < hole)
            && !covers(txn, slot, &root, required)?
        {
            return Ok(false);
        }
        row = cursor.next::<Vec<u8>, Vec<u8>>()?;
    }
    Ok(true)
}

/// Whether `root` at `slot` holds every index in `required`.
fn covers(txn: &impl ReadTxn, slot: u64, root: &BlockRoot, required: &[u64]) -> Result<bool> {
    let columns = txn.open_table(Some(COLUMNS_TABLE))?;
    let rows = scan_block::<_, ObjectLength>(txn, &columns, &block_prefix(slot, root))?;
    let mut have = [false; NUMBER_OF_COLUMNS as usize];
    for (key, _) in &rows {
        let (_, _, index) =
            decode_column_key(key).ok_or(Error::Corrupt { table: COLUMNS_TABLE })?;
        if let Some(flag) = usize::try_from(index).ok().and_then(|i| have.get_mut(i)) {
            *flag = true;
        }
    }
    Ok(required.iter().all(|index| {
        usize::try_from(*index).ok().and_then(|i| have.get(i).copied()).unwrap_or(false)
    }))
}

// Column keys that `highest_incomplete_above` read on this thread. The tests of
// `note_coverage` use this count.
#[cfg(test)]
thread_local! {
    static COVERAGE_KEYS_READ: Cell<u64> = const { Cell::new(0) };
}

#[cfg(test)]
fn coverage_keys_read() -> u64 {
    COVERAGE_KEYS_READ.with(Cell::get)
}

#[cfg(test)]
fn reset_coverage_keys_read() {
    COVERAGE_KEYS_READ.with(|count| count.set(0));
}

#[cfg(test)]
fn note_coverage_key() {
    COVERAGE_KEYS_READ.with(|count| count.set(count.get() + 1));
}

/// The highest slot of a stored block that lacks one of `required`. The column keys are in slot order, so it
/// reads them from the last one to the first one after such a block. It reads them all if there is none.
fn highest_incomplete(txn: &impl ReadTxn, required: &[u64]) -> Result<Option<u64>> {
    highest_incomplete_above(txn, required, None)
}

/// As [`highest_incomplete`], and stops at `floor`: each stored block at or below `floor` holds
/// `required`. `None` reads every remaining key.
fn highest_incomplete_above(
    txn: &impl ReadTxn,
    required: &[u64],
    floor: Option<u64>,
) -> Result<Option<u64>> {
    let mut needed = [false; NUMBER_OF_COLUMNS as usize];
    for &index in required {
        let flag = usize::try_from(index).ok().and_then(|i| needed.get_mut(i));
        *flag.ok_or(Error::ColumnIndexOutOfRange { index })? = true;
    }
    let columns = txn.open_table(Some(COLUMNS_TABLE))?;
    let mut cursor = txn.cursor(&columns)?;
    let mut row = cursor.last::<Cow<'_, [u8]>, ()>()?;
    let mut block = None;
    let mut missing = needed;
    loop {
        let key = row.map(|(key, ())| {
            decode_column_key(&key).ok_or(Error::Corrupt { table: COLUMNS_TABLE })
        });
        let key = key.transpose()?;
        #[cfg(test)]
        if key.is_some() {
            note_coverage_key();
        }
        let next = key.map(|(slot, root, _)| (slot, root));
        if next != block {
            if let Some((slot, _)) = block.filter(|_| missing.contains(&true)) {
                return Ok(Some(slot));
            }
            if next.is_some_and(|(slot, _)| floor.is_some_and(|floor| slot <= floor)) {
                return Ok(None);
            }
            (block, missing) = (next, needed);
        }
        let Some((.., index)) = key else {
            return Ok(None);
        };
        if let Some(flag) = usize::try_from(index).ok().and_then(|i| missing.get_mut(i)) {
            *flag = false;
        }
        row = cursor.prev::<Cow<'_, [u8]>, ()>()?;
    }
}

fn put_meta_u64(txn: &RwTxn<'_>, key: &[u8], value: u64) -> Result<()> {
    let meta = txn.open_table(Some(META_TABLE))?;
    txn.put(&meta, key, value.to_be_bytes(), WriteFlags::UPSERT)?;
    Ok(())
}

fn del_meta(txn: &RwTxn<'_>, key: &[u8]) -> Result<()> {
    let meta = txn.open_table(Some(META_TABLE))?;
    match txn.del(&meta, key, None) {
        Ok(_) | Err(libmdbx::Error::NotFound) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The columns counter `txn` holds, and `true`; for an env written before the budget, which
/// holds none, the bytes and rows above the finalized-slot watermark, and `false`.
fn column_usage(txn: &impl ReadTxn) -> Result<(Usage, bool)> {
    if let Some(usage) = budget::stored(txn, Kind::Columns)? {
        return Ok((usage, true));
    }
    let from = meta_u64(txn, FINALIZED_SLOT_KEY)?.map_or(0, |w| w.saturating_add(1));
    Ok((rows_in(txn, from, u64::MAX)?, false))
}

/// The bytes and rows of the columns stored from slot `from` through `to`.
fn rows_in(txn: &impl ReadTxn, from: u64, to: u64) -> Result<Usage> {
    let columns = txn.open_table(Some(COLUMNS_TABLE))?;
    let mut cursor = txn.cursor(&columns)?;
    let mut usage = Usage::default();
    let mut row = cursor.set_range::<Vec<u8>, ObjectLength>(&from.to_be_bytes())?;
    while let Some((key, len)) = row {
        let (slot, ..) = decode_column_key(&key).ok_or(Error::Corrupt { table: COLUMNS_TABLE })?;
        if slot > to {
            break;
        }
        usage.bytes = usage.bytes.saturating_add(*len as u64);
        usage.items += 1;
        row = cursor.next::<Vec<u8>, ObjectLength>()?;
    }
    Ok(usage)
}

/// Releases a block's `rows` at `slot` from the budget, if the slot is above the watermark:
/// below it they were released when it passed them.
fn release_rows(
    txn: &RwTxn<'_>,
    budget: &Budget,
    slot: u64,
    rows: &[(Vec<u8>, ObjectLength)],
) -> Result<()> {
    if meta_u64(txn, FINALIZED_SLOT_KEY)?.is_none_or(|watermark| slot > watermark) {
        let bytes = rows.iter().map(|(_, len)| **len as u64).sum();
        budget.release(txn, Kind::Columns, bytes, rows.len() as u64)?;
    }
    Ok(())
}

/// Charges `chunk`, net of the stored rows it replaces, to the budget on `branch`
/// ([`ColumnWriter::write_block_columns_on`]): [`Error::OverBudget`] if the budget ignores it.
/// A chunk that adds bytes or rows is decided on; one that adds neither always passes.
/// [`Branch::Finalized`] is charged with no decision: the counter holds every row above the
/// watermark, and [`raise_watermark`] releases them as it passes them.
fn charge_chunk(
    txn: &RwTxn<'_>,
    budget: &Budget,
    branch: Branch,
    slot: u64,
    block_root: &BlockRoot,
    chunk: &[Column<'_>],
) -> Result<()> {
    let columns = txn.open_table(Some(COLUMNS_TABLE))?;
    let (mut new, mut old, mut items) = (0u64, 0u64, 0u64);
    for column in chunk {
        new += column.ssz.len() as u64;
        let key = column_key(slot, block_root, column.index);
        match txn.get::<ObjectLength>(&columns, &key)? {
            Some(len) => old += *len as u64,
            None => items += 1,
        }
    }
    let (grown, freed) = (new.saturating_sub(old), old.saturating_sub(new));
    if freed > 0 {
        budget.release(txn, Kind::Columns, freed, 0)?;
    }
    if branch == Branch::Finalized || (grown == 0 && items == 0) {
        budget.charge(txn, Kind::Columns, grown, items)?;
    } else if !budget.admit(txn, Kind::Columns, branch, grown, items)?.admitted() {
        return Err(Error::OverBudget { branch });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::MIN_MAX_SIZE;
    use crate::sched::Priority;
    use crate::{keys::TABLES, Error, NUMBER_OF_COLUMNS, NUMBER_OF_CUSTODY_GROUPS};
    use std::collections::HashSet;
    use store_schema::{stamp::Stamp, txn::Update};

    #[test]
    #[allow(unsafe_code)]
    fn env_opens_with_max_tables() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let env = writer.reader.db.raw().ptr().0;

        let mut flags = 0;
        assert_eq!(unsafe { mdbx_sys::mdbx_env_get_flags(env, &mut flags) }, 0);
        let no_sync =
            mdbx_sys::MDBX_NOMETASYNC | mdbx_sys::MDBX_SAFE_NOSYNC | mdbx_sys::MDBX_UTTERLY_NOSYNC;
        assert_eq!(flags & no_sync, 0, "env must be SyncMode::Durable");
        assert_eq!(flags & mdbx_sys::MDBX_RDONLY, 0);

        let mut max_tables = 0;
        let rc = unsafe {
            mdbx_sys::mdbx_env_get_option(env, mdbx_sys::MDBX_opt_max_db, &mut max_tables)
        };
        assert_eq!(rc, 0);
        assert_eq!(max_tables, store_schema::tables::MAX_TABLES);

        let txn = writer.reader.db.begin_ro_txn().unwrap();
        for table in TABLES {
            txn.open_table(Some(table))
                .unwrap_or_else(|e| panic!("table {table} missing on first open: {e}"));
        }
    }

    /// The column env is store-schema's env: every store-schema table and the version row are
    /// there after the first open, and a newer schema version refuses the writer and readers.
    #[test]
    fn the_column_env_is_the_store_schema_env() {
        use store_schema::{keys::SCHEMA_VERSION_KEY, version::SCHEMA_VERSION};
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        {
            let txn = writer.reader.db.raw().begin_rw_txn().unwrap();
            for table in store_schema::tables::TABLES {
                txn.open_table(Some(table))
                    .unwrap_or_else(|e| panic!("table {table} missing: {e}"));
            }
            let meta = txn.open_table(Some(META_TABLE)).unwrap();
            assert_eq!(
                txn.get::<Vec<u8>>(&meta, SCHEMA_VERSION_KEY).unwrap(),
                Some(SCHEMA_VERSION.to_be_bytes().to_vec())
            );
            txn.put(
                &meta,
                SCHEMA_VERSION_KEY,
                (SCHEMA_VERSION + 1).to_be_bytes(),
                WriteFlags::UPSERT,
            )
            .unwrap();
            txn.commit().unwrap();
        }
        drop(writer);
        let newer = |err: &Error| {
            matches!(err, Error::Schema(store_schema::Error::SchemaVersion { found, supported })
                if *found == SCHEMA_VERSION + 1 && *supported == SCHEMA_VERSION)
        };
        let err = ColumnWriter::open_seeded(dir.path()).unwrap_err();
        assert!(newer(&err), "{err:?}");
        let err = ColumnReader::open(dir.path()).unwrap_err();
        assert!(newer(&err), "{err:?}");
    }

    const ROOT_A: BlockRoot = [0xaa; 32];
    const ROOT_B: BlockRoot = [0xbb; 32];

    fn sidecar(slot: u64, index: u64) -> Vec<u8> {
        format!("sidecar {slot}/{index}").into_bytes()
    }

    fn write_block(
        writer: &ColumnWriter,
        slot: u64,
        root: &BlockRoot,
        indices: &[u64],
    ) -> WriteReport {
        let bytes: Vec<Vec<u8>> = indices.iter().map(|&i| sidecar(slot, i)).collect();
        let columns: Vec<Column<'_>> =
            indices.iter().zip(&bytes).map(|(&index, ssz)| Column { index, ssz }).collect();
        writer.write_columns(slot, root, &columns).unwrap()
    }

    /// [`write_block`], the block a start: nothing before it is to be held.
    fn write_start(writer: &ColumnWriter, slot: u64, root: &BlockRoot, indices: &[u64]) {
        let bytes: Vec<Vec<u8>> = indices.iter().map(|&i| sidecar(slot, i)).collect();
        let columns: Vec<Column<'_>> =
            indices.iter().zip(&bytes).map(|(&index, ssz)| Column { index, ssz }).collect();
        writer.write_block_columns(slot, root, BlockLink::Start, &columns).unwrap();
    }

    fn write_linked(writer: &ColumnWriter, slot: u64, root: &BlockRoot, link: BlockLink) {
        let ssz = sidecar(slot, 1);
        writer.write_block_columns(slot, root, link, &[Column { index: 1, ssz: &ssz }]).unwrap();
    }

    #[test]
    fn a_block_keeps_its_link_and_a_gap_raises_the_contiguous_slot() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        assert_eq!(reader.contiguous_from().unwrap(), None);
        write_linked(&writer, 10, &ROOT_A, BlockLink::Start);
        assert_eq!(reader.link_of(&ROOT_A).unwrap(), Some(BlockLink::Start));
        assert_eq!(reader.contiguous_from().unwrap(), None, "a start is no gap");
        write_linked(&writer, 12, &ROOT_B, BlockLink::Parent(ROOT_A));
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Parent(ROOT_A)));
        write_linked(&writer, 12, &ROOT_B, BlockLink::Parent([0xee; 32]));
        assert_eq!(
            reader.link_of(&ROOT_B).unwrap(),
            Some(BlockLink::Parent(ROOT_A)),
            "a stored parent link stays"
        );
        write_linked(&writer, 10, &ROOT_A, BlockLink::Parent(ROOT_B));
        assert_eq!(
            reader.link_of(&ROOT_A).unwrap(),
            Some(BlockLink::Start),
            "a stored start link stays"
        );
        // A gap moves the contiguous slot up to the block's slot, never down.
        write_linked(&writer, 20, &[0xcc; 32], BlockLink::Gap);
        assert_eq!(reader.contiguous_from().unwrap(), Some(20));
        write_linked(&writer, 15, &[0xdd; 32], BlockLink::Gap);
        assert_eq!(reader.contiguous_from().unwrap(), Some(20));
        // A later write of a linked block never turns it into a gap; a gap block learns a link.
        write_linked(&writer, 12, &ROOT_B, BlockLink::Gap);
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Parent(ROOT_A)));
        write_linked(&writer, 20, &[0xcc; 32], BlockLink::Parent(ROOT_B));
        assert_eq!(reader.link_of(&[0xcc; 32]).unwrap(), Some(BlockLink::Parent(ROOT_B)));
        assert_eq!(reader.contiguous_from().unwrap(), Some(20));
        // `write_columns` knows no link: a gap.
        write_block(&writer, 30, &[0xee; 32], &[1]);
        assert_eq!(reader.link_of(&[0xee; 32]).unwrap(), Some(BlockLink::Gap));
        assert_eq!(reader.contiguous_from().unwrap(), Some(30));
        assert_eq!(reader.link_of(&[0x11; 32]).unwrap(), None);
    }

    /// A child written before its parent waits for it without raising the contiguous slot, and
    /// links once the parent is written; one whose parent never comes is settled as a gap.
    #[test]
    fn a_pending_link_resolves_when_its_target_is_written_or_settles_as_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        write_linked(&writer, 12, &ROOT_B, BlockLink::Pending(ROOT_A, 10));
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Pending(ROOT_A, 10)));
        assert_eq!(reader.contiguous_from().unwrap(), None);
        write_linked(&writer, 10, &ROOT_A, BlockLink::Start);
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Parent(ROOT_A)));
        // A target already stored: linked at once.
        write_linked(&writer, 14, &[0xcc; 32], BlockLink::Pending(ROOT_B, 12));
        assert_eq!(reader.link_of(&[0xcc; 32]).unwrap(), Some(BlockLink::Parent(ROOT_B)));
        // A target that never comes: pending until settled, then a gap at its slot.
        write_linked(&writer, 20, &[0xdd; 32], BlockLink::Pending([0x99; 32], 19));
        assert_eq!(writer.settle_pending(20).unwrap(), 0, "not before its slot");
        assert_eq!(reader.contiguous_from().unwrap(), None);
        // The pending index survives a reopen.
        drop(writer);
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert_eq!(writer.settle_pending(21).unwrap(), 1);
        assert_eq!(writer.reader().link_of(&[0xdd; 32]).unwrap(), Some(BlockLink::Gap));
        assert_eq!(writer.reader().contiguous_from().unwrap(), Some(20));
        // A gap block never goes back to pending; a pending one learns its link later.
        write_linked(&writer, 20, &[0xdd; 32], BlockLink::Pending([0x99; 32], 19));
        assert_eq!(writer.reader().link_of(&[0xdd; 32]).unwrap(), Some(BlockLink::Gap));
    }

    /// BUG-008: a pending target that finality covers, pruned or refused, holds nothing the
    /// store must have: its child is a start, at write time or when settled, and raises nothing.
    #[test]
    fn a_pending_target_finality_covers_is_a_start_not_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        // The target was stored when the link was found, and pruned before the write.
        writer.prune_finalized(10).unwrap();
        write_linked(&writer, 12, &ROOT_B, BlockLink::Pending(ROOT_A, 10));
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Start));
        // Finality passes the target while the child waits for it.
        write_linked(&writer, 14, &[0xcc; 32], BlockLink::Pending([0x11; 32], 13));
        write_linked(&writer, 15, &[0xdd; 32], BlockLink::Pending([0x22; 32], 14));
        writer.prune_finalized(13).unwrap();
        assert_eq!(writer.settle_pending(100).unwrap(), 2);
        assert_eq!(reader.link_of(&[0xcc; 32]).unwrap(), Some(BlockLink::Start));
        // One whose target is still above finality is a gap.
        assert_eq!(reader.link_of(&[0xdd; 32]).unwrap(), Some(BlockLink::Gap));
        assert_eq!(reader.contiguous_from().unwrap(), Some(15));
        assert!(lock(&writer.column_ops).pending.is_empty());
    }

    /// BUG-009: a walk that failed once (a gap) does not overwrite a block waiting for its
    /// target, nor raise the contiguous slot; settlement decides.
    #[test]
    fn a_gap_never_replaces_a_pending_link() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        write_linked(&writer, 12, &ROOT_B, BlockLink::Pending(ROOT_A, 11));
        write_linked(&writer, 12, &ROOT_B, BlockLink::Gap);
        write_block(&writer, 12, &ROOT_B, &[2]);
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Pending(ROOT_A, 11)));
        assert_eq!(reader.contiguous_from().unwrap(), None);
        // The target still links it.
        write_linked(&writer, 11, &ROOT_A, BlockLink::Start);
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Parent(ROOT_A)));
    }

    /// CR-006: a pending block that links elsewhere leaves no entry behind for its old target.
    #[test]
    fn relinking_a_pending_block_forgets_its_old_target() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_linked(&writer, 12, &ROOT_B, BlockLink::Pending(ROOT_A, 11));
        write_linked(&writer, 12, &ROOT_B, BlockLink::Pending([0x77; 32], 10));
        {
            let ops = lock(&writer.column_ops);
            assert!(!ops.pending.contains_key(&ROOT_A), "{:?}", ops.pending);
            assert_eq!(ops.pending[&[0x77; 32]], [(ROOT_B, 12)]);
        }
        write_linked(&writer, 12, &ROOT_B, BlockLink::Start);
        assert!(lock(&writer.column_ops).pending.is_empty());
        assert_eq!(writer.settle_pending(100).unwrap(), 0);
    }

    /// Stores `link` for `root` as it is, bypassing every rule: rows of an older schema.
    fn put_raw_link(writer: &ColumnWriter, root: &BlockRoot, value: &[u8]) {
        let txn = writer.reader.db.raw().begin_rw_txn().unwrap();
        let links = txn.open_table(Some(LINKS_TABLE)).unwrap();
        txn.put(&links, root, value, WriteFlags::UPSERT).unwrap();
        txn.commit().unwrap();
    }

    /// The previous schema stored a pending link without its target's slot (`3 ‖ root`). A
    /// writer opening such an env migrates every one in its open transaction: a parent link if
    /// the target is stored, else a gap that raises the contiguous slot; a reader before that
    /// reads it as a gap, and a second open finds nothing left to migrate.
    #[test]
    fn pending_links_of_the_previous_schema_are_migrated_once() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = |target: &BlockRoot| {
            let mut value = vec![3];
            value.extend_from_slice(target);
            value
        };
        {
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            write_linked(&writer, 10, &ROOT_A, BlockLink::Start);
            write_linked(&writer, 12, &ROOT_B, BlockLink::Start);
            write_linked(&writer, 14, &[0xcc; 32], BlockLink::Start);
            put_raw_link(&writer, &ROOT_B, &legacy(&ROOT_A));
            put_raw_link(&writer, &[0xcc; 32], &legacy(&[0x99; 32]));
        }
        {
            let reader = ColumnReader::open(dir.path()).unwrap();
            assert_eq!(reader.link_of(&[0xcc; 32]).unwrap(), Some(BlockLink::Gap));
            assert_eq!(reader.contiguous_from().unwrap(), None, "not migrated yet");
        }
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Parent(ROOT_A)));
        assert_eq!(reader.link_of(&[0xcc; 32]).unwrap(), Some(BlockLink::Gap));
        assert_eq!(reader.contiguous_from().unwrap(), Some(14));
        assert!(lock(&writer.column_ops).pending.is_empty());
        {
            let txn = writer.reader.db.begin_rw_txn().unwrap();
            assert_eq!(migrate_legacy_pending(&txn).unwrap(), 0, "nothing left");
        }
        drop(writer);
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert_eq!(writer.reader().link_of(&ROOT_B).unwrap(), Some(BlockLink::Parent(ROOT_A)));
        assert_eq!(writer.reader().contiguous_from().unwrap(), Some(14));
        // A link of today's schema is never taken for an old one.
        write_linked(&writer, 16, &[0xdd; 32], BlockLink::Pending([0x98; 32], 15));
        drop(writer);
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert_eq!(
            writer.reader().link_of(&[0xdd; 32]).unwrap(),
            Some(BlockLink::Pending([0x98; 32], 15))
        );
        assert_eq!(writer.settle_pending(100).unwrap(), 1, "still indexed");
    }

    #[test]
    fn pruning_removes_the_links_of_the_blocks_it_removes() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_linked(&writer, 10, &ROOT_A, BlockLink::Start);
        write_linked(&writer, 12, &ROOT_B, BlockLink::Parent(ROOT_A));
        writer.prune_orphaned(&[ROOT_B]).unwrap();
        assert_eq!(writer.reader().link_of(&ROOT_B).unwrap(), None);
        writer.prune_finalized(10).unwrap();
        assert_eq!(writer.reader().link_of(&ROOT_A).unwrap(), None);
    }

    #[test]
    fn written_columns_read_back_by_root() {
        // kat_exempt: reads columns back by a block root key, not a container hash_tree_root
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_block(&writer, 5, &ROOT_A, &[9, 0, 127]);

        let reader = writer.reader();
        assert_eq!(reader.slot_of(&ROOT_A).unwrap(), Some(5));
        assert_eq!(reader.get(&ROOT_A, 9).unwrap(), Some(sidecar(5, 9)));
        assert_eq!(reader.get(&ROOT_A, 1).unwrap(), None);
        assert_eq!(reader.get(&ROOT_B, 9).unwrap(), None);
        assert_eq!(
            reader.columns_for_root(&ROOT_A).unwrap(),
            vec![(0, sidecar(5, 0)), (9, sidecar(5, 9)), (127, sidecar(5, 127))]
        );
        assert_eq!(reader.columns_for_root(&ROOT_B).unwrap(), vec![]);
        assert_eq!(reader.column_count().unwrap(), 3);
        assert_eq!(reader.block_count().unwrap(), 1);
    }

    #[test]
    fn rewriting_a_column_replaces_it() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_block(&writer, 5, &ROOT_A, &[3]);
        writer.write_columns(5, &ROOT_A, &[Column { index: 3, ssz: b"new" }]).unwrap();
        assert_eq!(writer.reader().get(&ROOT_A, 3).unwrap(), Some(b"new".to_vec()));
        assert_eq!(writer.reader().column_count().unwrap(), 1);
    }

    #[test]
    fn invalid_columns_are_rejected_before_any_write() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let mut columns: Vec<Column<'_>> =
            (0..20).map(|index| Column { index, ssz: b"x" }).collect();
        columns.push(Column { index: NUMBER_OF_COLUMNS, ssz: b"x" });
        assert!(matches!(
            writer.write_columns(1, &ROOT_A, &columns),
            Err(Error::ColumnIndexOutOfRange { index: NUMBER_OF_COLUMNS })
        ));
        assert!(matches!(
            writer.write_columns(1, &ROOT_A, &[Column { index: 4, ssz: b"" }]),
            Err(Error::EmptySidecar { index: 4 })
        ));
        assert_eq!(writer.rw_txns_committed(), 0);
        assert_eq!(writer.reader().column_count().unwrap(), 0);
        assert_eq!(writer.reader().block_count().unwrap(), 0);
    }

    #[test]
    fn a_block_root_cannot_move_to_another_slot() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_block(&writer, 5, &ROOT_A, &[0]);
        assert!(matches!(
            writer.write_columns(6, &ROOT_A, &[Column { index: 1, ssz: b"x" }]),
            Err(Error::SlotMismatch { stored: 5, given: 6 })
        ));
        assert_eq!(writer.reader().columns_for_root(&ROOT_A).unwrap().len(), 1);
    }

    /// A retained write stores a column at a finalized slot. A slot below retained-from is refused.
    #[test]
    fn a_retained_write_stores_a_finalized_slot_inside_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_start(&writer, 3, &ROOT_A, &[0]);
        writer.finalize(3, &HashSet::from([ROOT_A]), 0).unwrap();
        let ssz = sidecar(3, 1);
        writer
            .write_retained_block_columns(
                3,
                &ROOT_A,
                BlockLink::Start,
                &[Column { index: 1, ssz: &ssz }],
            )
            .unwrap();
        assert_eq!(
            writer.reader().get(&ROOT_A, 1).unwrap().as_deref(),
            Some(ssz.as_slice()),
            "the retained write stores the missing custody column"
        );
        writer.prune_before(4).unwrap();
        let err = writer
            .write_retained_block_columns(
                3,
                &ROOT_A,
                BlockLink::Start,
                &[Column { index: 1, ssz: &ssz }],
            )
            .unwrap_err();
        assert!(
            matches!(err.error, Error::SlotPruned { slot: 3, retained_from: 4 }),
            "a slot below retained-from is refused: {err:?}"
        );
    }

    #[test]
    fn a_later_gap_raises_the_backfill_floor() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody_columns(&[1]).unwrap();
        write_start(&writer, 10, &ROOT_A, &[1]);
        write_linked(&writer, 11, &ROOT_B, BlockLink::Parent(ROOT_A));
        writer.note_backfill_floor().unwrap();
        assert_eq!(writer.reader().backfill_from().unwrap(), Some(10));
        write_linked(&writer, 20, &[0xcc; 32], BlockLink::Gap);
        writer.note_backfill_floor().unwrap();
        let floor = writer.reader().backfill_from().unwrap();
        assert!(
            floor.is_none_or(|slot| slot >= 20),
            "a later gap raises the backfill floor: {floor:?}"
        );
        assert_eq!(
            writer.reader().contiguous_from().unwrap(),
            Some(20),
            "the contiguous slot stays at the gap"
        );
    }

    #[test]
    fn a_later_incomplete_slot_still_records_the_backfill_floor() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody_columns(&[0, 1]).unwrap();
        write_start(&writer, 3, &ROOT_A, &[0, 1]);
        write_linked(&writer, 4, &ROOT_B, BlockLink::Parent(ROOT_A));
        assert_eq!(writer.reader().incomplete_slot().unwrap(), Some(4));
        writer.note_backfill_floor().unwrap();
        assert_eq!(
            writer.reader().backfill_from().unwrap(),
            Some(3),
            "the complete prefix from the first stored slot is the backfill floor"
        );
    }

    #[test]
    fn a_failed_chunk_reports_the_chunks_committed_before_it() {
        let bytes: Vec<Vec<u8>> = (0..40).map(|i| sidecar(9, i)).collect();
        let columns: Vec<Column<'_>> =
            (0..40).zip(&bytes).map(|(index, ssz)| Column { index, ssz }).collect();
        // The first chunk commits; the second fails, so the third is never tried.
        let mut tried = Vec::new();
        let failed = commit_chunks(&columns, |i, chunk| {
            tried.push((i, chunk.len()));
            if i == 1 {
                Err(Error::MapFull)
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(tried, [(0, 16), (1, 16)]);
        assert!(matches!(failed.error, Error::MapFull));
        assert_eq!(
            failed.committed,
            WriteReport { columns: 16, transactions: 1, max_columns_per_txn: 16 }
        );
        assert!(failed.to_string().contains("16 columns"), "{failed}");
        // Every chunk commits: the whole report.
        let report = commit_chunks(&columns, |_, _| Ok(())).unwrap();
        assert_eq!((report.columns, report.transactions), (40, 3));
    }

    #[test]
    fn a_write_refused_before_its_first_chunk_reports_nothing_committed() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.prune_finalized(20).unwrap();
        let ssz = sidecar(9, 1);
        let column = Column { index: 1, ssz: &ssz };
        let failed =
            writer.write_block_columns_partial(9, &ROOT_A, BlockLink::Gap, &[column]).unwrap_err();
        assert!(matches!(failed.error, Error::SlotFinalized { .. }));
        assert_eq!(failed.committed, WriteReport::default());
        let written = writer.write_block_columns_partial(21, &ROOT_A, BlockLink::Gap, &[column]);
        assert_eq!(written.unwrap().columns, 1);
    }

    #[test]
    fn empty_write_opens_no_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let report = writer.write_columns(1, &ROOT_A, &[]).unwrap();
        assert_eq!(report, WriteReport::default());
        assert_eq!(writer.rw_txns_committed(), 0);
        assert_eq!(writer.reader().slot_of(&ROOT_A).unwrap(), None);
    }

    /// Stores a block row at `slot` (opaque: the stamp checks only that it exists) and a
    /// stamp with that block as head and finalized, as cl-chain's import commits them.
    fn stamp_block(writer: &ColumnWriter, slot: u64, root: &BlockRoot) -> Stamp {
        let txn = writer.reader.db.begin_rw_txn().unwrap();
        let blocks = txn.open_table(Some(store_schema::tables::BLOCKS)).unwrap();
        let key = store_schema::keys::slot_root_key(slot, root);
        txn.put(&blocks, key, b"block", WriteFlags::UPSERT).unwrap();
        let stamp = Stamp {
            head_seq: slot,
            head_root: *root,
            head_slot: slot,
            finalized_root: *root,
            finalized_slot: slot,
        };
        assert_eq!(store_schema::txn::commit(txn, Update::New(stamp)).unwrap(), Some(stamp));
        stamp
    }

    /// The stamp row as stored.
    fn stamp_row(writer: &ColumnWriter) -> Option<Vec<u8>> {
        let txn = writer.reader.db.begin_ro_txn().unwrap();
        let meta = txn.open_table(Some(META_TABLE)).unwrap();
        txn.get::<Vec<u8>>(&meta, store_schema::keys::STAMP_KEY).unwrap()
    }

    /// C2: every column write txn commits through `store_schema::txn::commit` with
    /// `Update::Carry`: one stamp row, unchanged, in each chunk txn and each other write txn;
    /// before the first stamp none commits (nothing to carry), and a stamp that does not
    /// validate fails the commit.
    #[test]
    fn every_chunk_txn_carries_the_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open(dir.path()).unwrap();
        let all: Vec<u64> = (0..NUMBER_OF_COLUMNS).collect();
        let root_c: BlockRoot = [0xcc; 32];

        // Before the first stamp: the first chunk txn is refused, and so is any other write
        // txn. Nothing is stored.
        let unstamped: Vec<Column<'_>> =
            all.iter().map(|&index| Column { index, ssz: b"x" }).collect();
        for err in [
            writer.write_columns(3, &ROOT_A, &unstamped).unwrap_err(),
            writer.set_cgc(4).unwrap_err(),
        ] {
            assert!(
                matches!(err, Error::Schema(store_schema::Error::CarryBeforeFirstStamp)),
                "{err:?}"
            );
        }
        assert_eq!(writer.rw_txns_committed(), 0);
        assert_eq!(writer.reader().columns_for_root(&ROOT_A).unwrap(), vec![]);
        assert_eq!(writer.reader().cgc().unwrap(), None);
        assert_eq!(stamp_row(&writer), None);

        let stamp = stamp_block(&writer, 6, &[0xee; 32]);
        let row = stamp_row(&writer).unwrap();
        assert_eq!(row, stamp.encode());
        write_block(&writer, 3, &ROOT_A, &all);
        let (txns, stamped) = (writer.rw_txns_committed(), writer.stamped_txns_committed());
        write_block(&writer, 7, &ROOT_B, &all);
        assert_eq!(writer.rw_txns_committed() - txns, 8);
        assert_eq!(writer.stamped_txns_committed() - stamped, 8, "one stamp row in each chunk txn");
        assert_eq!(stamp_row(&writer).unwrap(), row);

        // Every other write txn carries it too.
        writer.set_cgc(4).unwrap();
        writer.prune_orphaned(&[ROOT_A]).unwrap();
        writer.prune_finalized(5).unwrap();
        writer.finalize(6, &HashSet::new(), 0).unwrap();
        let committed = writer.rw_txns_committed() - txns;
        assert!(committed > 8);
        assert_eq!(writer.stamped_txns_committed() - stamped, committed);
        assert_eq!(stamp_row(&writer).unwrap(), row);

        // The stamp's head block gone: the stamp no longer validates, so the chunk txn fails
        // and stores nothing.
        {
            let txn = writer.reader.db.raw().begin_rw_txn().unwrap();
            let blocks = txn.open_table(Some(store_schema::tables::BLOCKS)).unwrap();
            let key = store_schema::keys::slot_root_key(6, &[0xee; 32]);
            txn.del(&blocks, key, None).unwrap();
            txn.commit().unwrap();
        }
        let txns = writer.rw_txns_committed();
        let columns: Vec<Column<'_>> = (0..16).map(|index| Column { index, ssz: b"x" }).collect();
        let err = writer.write_columns(8, &root_c, &columns).unwrap_err();
        assert!(
            matches!(err, Error::Schema(store_schema::Error::StampBlockMissing { slot: 6, .. })),
            "{err:?}"
        );
        assert_eq!(writer.rw_txns_committed(), txns);
        assert_eq!(writer.reader().columns_for_root(&root_c).unwrap(), vec![]);
        assert_eq!(writer.reader().slot_of(&root_c).unwrap(), None);
    }

    /// V3: `column_index < NUMBER_OF_COLUMNS` is checked before any write: a batch holding one
    /// index out of range commits no txn, no column, no block and no stamp.
    #[test]
    fn column_index_out_of_range_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        stamp_block(&writer, 6, &[0xee; 32]);
        let row = stamp_row(&writer);
        for bad in [NUMBER_OF_COLUMNS, NUMBER_OF_COLUMNS + 1, u64::MAX] {
            let mut columns: Vec<Column<'_>> =
                (0..20).map(|index| Column { index, ssz: b"x" }).collect();
            columns.push(Column { index: bad, ssz: b"x" });
            let err = writer.write_columns(7, &ROOT_A, &columns).unwrap_err();
            assert!(
                matches!(err, Error::ColumnIndexOutOfRange { index } if index == bad),
                "{err:?}"
            );
        }
        assert_eq!(writer.rw_txns_committed(), 0);
        assert_eq!(writer.stamped_txns_committed(), 0);
        assert_eq!(writer.reader().column_count().unwrap(), 0);
        assert_eq!(writer.reader().block_count().unwrap(), 0);
        assert_eq!(writer.reader().first_stored_slot().unwrap(), None);
        assert_eq!(stamp_row(&writer), row);
    }

    #[test]
    fn chunks_le_16() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let all: Vec<u64> = (0..NUMBER_OF_COLUMNS).collect();
        stamp_block(&writer, 6, &[0xee; 32]);

        let before = writer.rw_txns_committed();
        let stamped = writer.stamped_txns_committed();
        let report = write_block(&writer, 7, &ROOT_A, &all);
        assert_eq!(writer.rw_txns_committed() - before, 8);
        assert_eq!(
            writer.stamped_txns_committed() - stamped,
            8,
            "each of the 8 txns carries one stamp row"
        );
        assert_eq!(report.transactions, 8);
        assert_eq!(report.columns, 128);
        assert!(report.max_columns_per_txn <= MAX_COLUMNS_PER_TXN);
        assert_eq!(MAX_COLUMNS_PER_TXN, 16);
        assert_eq!(writer.reader().columns_for_root(&ROOT_A).unwrap().len(), 128);

        // A sibling at the same slot survives the reorg; the orphaned block leaves no row.
        write_block(&writer, 7, &ROOT_B, &[0, 1]);
        let pruned = writer.prune_orphaned(&[ROOT_A]).unwrap();
        assert_eq!(pruned, PruneReport { columns: 128, blocks: 1 });
        let reader = writer.reader();
        assert_eq!(reader.columns_for_root(&ROOT_A).unwrap(), vec![]);
        assert_eq!(reader.slot_of(&ROOT_A).unwrap(), None);
        assert_eq!(reader.column_count().unwrap(), 2);
        assert_eq!(reader.block_count().unwrap(), 1);
    }

    #[test]
    fn finality_prunes_every_column_at_or_below_the_finalized_slot() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let root_c: BlockRoot = [0xcc; 32];
        let root_d: BlockRoot = [0xdd; 32];
        write_block(&writer, 3, &ROOT_A, &[0, 1]);
        write_block(&writer, 4, &ROOT_B, &[5]);
        write_block(&writer, 4, &root_c, &[6, 7, 8]);
        write_block(&writer, 5, &root_d, &[0]);

        let pruned = writer.prune_finalized(4).unwrap();
        assert_eq!(pruned, PruneReport { columns: 6, blocks: 3 });
        let reader = writer.reader();
        for root in [ROOT_A, ROOT_B, root_c] {
            assert_eq!(reader.slot_of(&root).unwrap(), None);
            assert_eq!(reader.columns_for_root(&root).unwrap(), vec![]);
        }
        assert_eq!(reader.columns_for_root(&root_d).unwrap(), vec![(0, sidecar(5, 0))]);
        assert_eq!(reader.column_count().unwrap(), 1);
        assert_eq!(reader.block_count().unwrap(), 1);
    }

    /// Finality keeps the finalized chain: only the blocks at or below the finalized slot that
    /// are off it go, and the watermark rises over what is left.
    #[test]
    fn finalize_removes_only_the_blocks_off_the_finalized_chain() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        let (root_c, root_d) = ([0xcc; 32], [0xdd; 32]);
        write_start(&writer, 3, &ROOT_A, &[0, 1]);
        write_start(&writer, 4, &ROOT_B, &[5]);
        write_start(&writer, 4, &root_c, &[6, 7]);
        write_start(&writer, 5, &root_d, &[0]);
        let canonical = HashSet::from([ROOT_A, root_c]);
        let report = writer.finalize(4, &canonical, 5).unwrap();
        assert_eq!(report, PruneReport { columns: 1, blocks: 1 });
        assert_eq!(reader.slot_of(&ROOT_B).unwrap(), None);
        for (root, slot) in [(ROOT_A, 3), (root_c, 4), (root_d, 5)] {
            assert_eq!(reader.slot_of(&root).unwrap(), Some(slot));
        }
        assert_eq!(reader.finalized_slot().unwrap(), Some(4));
        // Nothing was pruned for retention: canonical columns stay servable.
        assert_eq!(reader.retained_from().unwrap(), Some(0));
        assert_eq!(reader.contiguous_from().unwrap(), None);
        // Writes at or below the watermark are refused, and finality never goes back.
        let ssz = sidecar(4, 9);
        let late = [Column { index: 9, ssz: &ssz }];
        assert!(matches!(
            writer.write_columns(4, &[0xee; 32], &late),
            Err(Error::SlotFinalized { .. })
        ));
        assert_eq!(writer.finalize(4, &HashSet::new(), 5).unwrap(), PruneReport::default());
        assert_eq!(reader.slot_of(&ROOT_A).unwrap(), Some(3));
    }

    /// The caller may know only the top of the finalized chain (a record that starts above the
    /// watermark): the stored links lead from it down to the watermark, and every block on them
    /// stays. Below a link that breaks the chain (a gap) the place of a block is not known: it
    /// stays too, and the store claims nothing before the break. With no block of the chain
    /// stored above the watermark, nothing can be placed, and nothing goes.
    #[test]
    fn finalize_keeps_the_stored_chain_below_the_blocks_it_was_given() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        let root = |n: u8| [n; 32];
        write_linked(&writer, 3, &root(3), BlockLink::Start);
        write_linked(&writer, 4, &root(4), BlockLink::Parent(root(3)));
        write_linked(&writer, 5, &root(5), BlockLink::Parent(root(4)));
        write_linked(&writer, 6, &root(6), BlockLink::Parent(root(5)));
        // An orphan on 4, and one that starts a chain of its own.
        write_linked(&writer, 5, &root(0x50), BlockLink::Parent(root(4)));
        write_linked(&writer, 4, &root(0x40), BlockLink::Start);
        let report = writer.finalize(6, &HashSet::from([root(6)]), 6).unwrap();
        assert_eq!(report.blocks, 2);
        for n in [3, 4, 5, 6] {
            assert_eq!(reader.slot_of(&root(n)).unwrap(), Some(u64::from(n)), "{n}");
        }
        for orphan in [root(0x50), root(0x40)] {
            assert_eq!(reader.slot_of(&orphan).unwrap(), None);
        }
        assert_eq!(reader.contiguous_from().unwrap(), None);
        // Above the watermark: a gap at 9, and a block at 8 that is off the chain above the gap
        // or on it below the gap; nobody can tell.
        write_linked(&writer, 8, &root(8), BlockLink::Start);
        write_linked(&writer, 9, &root(9), BlockLink::Gap);
        write_linked(&writer, 10, &root(10), BlockLink::Parent(root(9)));
        writer.finalize(10, &HashSet::from([root(10)]), 10).unwrap();
        assert_eq!(reader.slot_of(&root(8)).unwrap(), Some(8), "kept");
        assert_eq!(reader.contiguous_from().unwrap(), Some(9));
        assert_eq!(reader.finalized_slot().unwrap(), Some(10));
        // No block of the chain stored above the watermark: the block at 12 stays, and the
        // store claims nothing up to the finalized slot.
        write_linked(&writer, 12, &root(12), BlockLink::Start);
        writer.finalize(13, &HashSet::from([root(0x77)]), 14).unwrap();
        assert_eq!(reader.slot_of(&root(12)).unwrap(), Some(12), "kept");
        assert_eq!(reader.contiguous_from().unwrap(), Some(14));
    }

    /// A caller whose chain covers every slot from `known_from` places every block there: a
    /// stored block at or above it off its chain is off the finalized chain, whether or not a
    /// block of the chain is stored near it. So an orphan among canonical slots without
    /// columns never raises the contiguous-from slot past the retained finalized history.
    #[test]
    fn finalize_places_every_block_from_the_callers_first_slot() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        let root = |n: u8| [n; 32];
        write_linked(&writer, 3, &root(3), BlockLink::Start);
        for n in 4..=9 {
            write_linked(&writer, u64::from(n), &root(n), BlockLink::Parent(root(n - 1)));
        }
        writer.finalize(9, &(3..=9).map(root).collect(), 3).unwrap();
        // Slots 10 to 30 of the chain carry no blobs: none is stored. An orphan with blobs at 20.
        let record: HashSet<BlockRoot> = (10..=30).map(|n| [0xa0 | (n & 0x1f); 32]).collect();
        write_linked(&writer, 20, &root(0x20), BlockLink::Start);
        writer.finalize(30, &record, 10).unwrap();
        assert_eq!(reader.slot_of(&root(0x20)).unwrap(), None, "off the chain");
        assert_eq!(reader.contiguous_from().unwrap(), None);
        for n in 3..=9 {
            assert_eq!(reader.slot_of(&root(n)).unwrap(), Some(u64::from(n)), "{n}");
        }
        // The chain's lowest stored block waits for its ancestor: the record still places the
        // blocks from its first slot.
        write_linked(&writer, 35, &root(0x35), BlockLink::Pending(root(0x34), 34));
        write_linked(&writer, 33, &root(0x33), BlockLink::Start);
        writer.finalize(36, &HashSet::from([root(0x35), root(0x34)]), 31).unwrap();
        assert_eq!(reader.slot_of(&root(0x33)).unwrap(), None, "off the chain");
        assert_eq!(reader.slot_of(&root(0x35)).unwrap(), Some(35));
        assert_eq!(reader.contiguous_from().unwrap(), None);
    }

    /// A block that was never stored leaves no trace here. The caller says from where each one is held.
    #[test]
    fn finalize_takes_the_slot_from_which_the_caller_holds_each_block() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        let root = |n: u8| [n; 32];
        write_linked(&writer, 3, &root(3), BlockLink::Start);
        writer.finalize_held(5, &HashSet::from([root(3)]), 3, 0).unwrap();
        assert_eq!(reader.contiguous_from().unwrap(), None);
        // The block at 6 is not stored.
        writer.finalize_held(8, &HashSet::from([root(6)]), 6, 7).unwrap();
        assert_eq!(reader.contiguous_from().unwrap(), Some(7));
        writer.finalize_held(9, &HashSet::new(), 9, 2).unwrap();
        assert_eq!(reader.contiguous_from().unwrap(), Some(7), "it never goes down");
    }

    /// Each way the stored links end, with nothing placed by the caller: a block waiting for
    /// its ancestor, a parent that retention pruned, and a parent at or above its child.
    #[test]
    fn finalize_follows_each_kind_of_link() {
        let root = |n: u8| [n; 32];
        let open = || {
            let dir = tempfile::tempdir().unwrap();
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            (dir, writer)
        };
        // Pending: below the waiting block nothing is placed; the orphan stays, unclaimed.
        let (_dir, writer) = open();
        write_linked(&writer, 3, &root(3), BlockLink::Start);
        write_linked(&writer, 5, &root(5), BlockLink::Pending(root(4), 4));
        writer.finalize(5, &HashSet::from([root(5)]), 6).unwrap();
        assert_eq!(writer.reader().slot_of(&root(3)).unwrap(), Some(3), "kept");
        assert_eq!(writer.reader().contiguous_from().unwrap(), Some(5));
        // A parent that retention pruned: nothing of the chain is held below it, and the
        // orphan above it goes.
        let (_dir, writer) = open();
        write_linked(&writer, 3, &root(3), BlockLink::Start);
        write_linked(&writer, 5, &root(5), BlockLink::Parent(root(3)));
        writer.prune_before(4).unwrap();
        write_linked(&writer, 4, &root(0x40), BlockLink::Start);
        writer.finalize(5, &HashSet::from([root(5)]), 6).unwrap();
        assert_eq!(writer.reader().slot_of(&root(0x40)).unwrap(), None, "off the chain");
        assert_eq!(writer.reader().slot_of(&root(5)).unwrap(), Some(5));
        // A parent at or above its child: the links are not followed, and nothing below the
        // child is placed.
        let (_dir, writer) = open();
        write_linked(&writer, 6, &root(6), BlockLink::Start);
        write_linked(&writer, 5, &root(5), BlockLink::Parent(root(6)));
        write_linked(&writer, 4, &root(0x40), BlockLink::Start);
        writer.finalize(5, &HashSet::from([root(5)]), 6).unwrap();
        assert_eq!(writer.reader().slot_of(&root(0x40)).unwrap(), Some(4), "kept");
        assert_eq!(writer.reader().contiguous_from().unwrap(), Some(5));
    }

    /// Retention pruning removes every column below a slot, finalized or not, and records the
    /// slot it keeps from in its first transaction.
    #[test]
    fn prune_before_removes_the_slots_out_of_retention() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        write_block(&writer, 3, &ROOT_A, &[0, 1]);
        write_block(&writer, 4, &ROOT_B, &[5]);
        write_block(&writer, 5, &[0xcc; 32], &[0]);
        writer.finalize(4, &HashSet::from([ROOT_A, ROOT_B]), 5).unwrap();
        let report = writer.prune_before(5).unwrap();
        assert_eq!(report, PruneReport { columns: 3, blocks: 2 });
        assert_eq!(reader.retained_from().unwrap(), Some(5));
        assert_eq!(reader.column_count().unwrap(), 1);
        assert_eq!(reader.first_stored_slot().unwrap(), Some(3), "a historical minimum");
        // It never goes back.
        assert_eq!(writer.prune_before(4).unwrap(), PruneReport::default());
        assert_eq!(reader.retained_from().unwrap(), Some(5));
        // Finality prunes everything at or below its slot and keeps from the slot after it.
        writer.prune_finalized(9).unwrap();
        assert_eq!(reader.retained_from().unwrap(), Some(10));
    }

    /// A pending target pruned for retention starts the chain; one at or below the finality
    /// watermark that was never stored will never come, since its writes are refused: a gap.
    #[test]
    fn a_pending_target_kept_by_finality_but_never_stored_is_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        writer.finalize(10, &HashSet::new(), 11).unwrap();
        write_linked(&writer, 12, &ROOT_B, BlockLink::Pending(ROOT_A, 10));
        assert_eq!(writer.settle_pending(100).unwrap(), 1);
        assert_eq!(reader.link_of(&ROOT_B).unwrap(), Some(BlockLink::Gap));
        assert_eq!(reader.contiguous_from().unwrap(), Some(12));
        writer.prune_before(11).unwrap();
        write_linked(&writer, 14, &[0xcc; 32], BlockLink::Pending([0x11; 32], 10));
        assert_eq!(reader.link_of(&[0xcc; 32]).unwrap(), Some(BlockLink::Start));
    }

    /// An env whose watermark was written before the retention slot was recorded pruned every
    /// column at or below it: it is retained from the slot after it, and stays so once finality
    /// moves on.
    #[test]
    fn an_env_finalized_before_retention_was_recorded_keeps_from_the_slot_after() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let reader = writer.reader();
        {
            let txn = writer.reader.db.begin_rw_txn().unwrap();
            raise_watermark(&txn, &writer.budget, 10).unwrap();
            store_schema::txn::commit(txn, Update::Carry).unwrap();
        }
        assert_eq!(reader.retained_from().unwrap(), Some(11));
        writer.finalize(12, &HashSet::new(), 13).unwrap();
        assert_eq!(reader.finalized_slot().unwrap(), Some(12));
        assert_eq!(reader.retained_from().unwrap(), Some(11));
    }

    #[test]
    fn the_first_stored_slot_is_the_lowest_slot_ever_written() {
        let dir = tempfile::tempdir().unwrap();
        {
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            assert_eq!(writer.reader().first_stored_slot().unwrap(), None);
            // An empty write stores nothing, so it sets nothing.
            writer.write_columns(30, &ROOT_A, &[]).unwrap();
            assert_eq!(writer.reader().first_stored_slot().unwrap(), None);
            write_block(&writer, 20, &ROOT_A, &[1]);
            assert_eq!(writer.reader().first_stored_slot().unwrap(), Some(20));
            // A later slot leaves it; a refused write (another slot for a stored root) too.
            write_block(&writer, 25, &ROOT_B, &[1, 2]);
            assert!(writer.write_columns(3, &ROOT_A, &[Column { index: 2, ssz: b"x" }]).is_err());
            assert_eq!(writer.reader().first_stored_slot().unwrap(), Some(20));
            // A late column of an earlier slot lowers it, in the transaction that stores it.
            let before = writer.rw_txns_committed();
            write_block(&writer, 18, &[0xcc; 32], &[4]);
            assert_eq!(writer.rw_txns_committed(), before + 1);
            assert_eq!(writer.reader().first_stored_slot().unwrap(), Some(18));
            // Pruning removes columns, never the record of where storing began.
            writer.prune_finalized(20).unwrap();
            writer.prune_orphaned(&[ROOT_B]).unwrap();
            assert_eq!(writer.reader().column_count().unwrap(), 0);
            assert_eq!(writer.reader().first_stored_slot().unwrap(), Some(18));
        }
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert_eq!(writer.reader().first_stored_slot().unwrap(), Some(18));
    }

    #[test]
    fn finality_prune_with_nothing_to_remove_only_advances_the_watermark() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_block(&writer, 10, &ROOT_A, &[0]);

        let before = writer.rw_txns_committed();
        assert_eq!(writer.prune_finalized(9).unwrap(), PruneReport::default());
        assert_eq!(writer.rw_txns_committed(), before + 1);
        assert_eq!(writer.reader().finalized_slot().unwrap(), Some(9));

        // Same or older finality: nothing to delete and nothing to advance.
        assert_eq!(writer.prune_finalized(9).unwrap(), PruneReport::default());
        assert_eq!(writer.prune_finalized(2).unwrap(), PruneReport::default());
        assert_eq!(writer.rw_txns_committed(), before + 1);
        assert_eq!(writer.reader().finalized_slot().unwrap(), Some(9));
        assert_eq!(writer.reader().column_count().unwrap(), 1);
    }

    #[test]
    fn a_late_write_cannot_undo_a_finality_prune() {
        let dir = tempfile::tempdir().unwrap();
        {
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            assert_eq!(writer.reader().finalized_slot().unwrap(), None);
            write_block(&writer, 5, &ROOT_A, &[0]);
            writer.prune_finalized(5).unwrap();
            let before = writer.rw_txns_committed();
            for slot in [5, 4, 0] {
                assert!(matches!(
                    writer.write_columns(slot, &ROOT_B, &[Column { index: 1, ssz: b"x" }]),
                    Err(Error::SlotFinalized { slot: s, finalized_slot: 5 }) if s == slot
                ));
            }
            assert!(matches!(
                writer.write_columns(5, &ROOT_B, &[]),
                Err(Error::SlotFinalized { .. })
            ));
            assert_eq!(writer.rw_txns_committed(), before);
            assert_eq!(writer.reader().column_count().unwrap(), 0);
        }
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert_eq!(writer.reader().finalized_slot().unwrap(), Some(5));
        assert!(writer.write_columns(4, &ROOT_B, &[Column { index: 1, ssz: b"x" }]).is_err());
        write_block(&writer, 6, &ROOT_B, &[1]);
        assert_eq!(writer.reader().column_count().unwrap(), 1);
    }

    #[test]
    fn batches_with_too_many_or_duplicate_columns_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let mut columns: Vec<Column<'_>> =
            (0..NUMBER_OF_COLUMNS).map(|index| Column { index, ssz: b"x" }).collect();
        columns.push(Column { index: 0, ssz: b"x" });
        assert!(matches!(
            writer.write_columns(1, &ROOT_A, &columns),
            Err(Error::TooManyColumns { len: 129 })
        ));
        let duplicate = [3, 5, 3].map(|index| Column { index, ssz: b"x" });
        assert!(matches!(
            writer.write_columns(1, &ROOT_A, &duplicate),
            Err(Error::DuplicateColumn { index: 3 })
        ));
        assert_eq!(writer.rw_txns_committed(), 0);
        assert_eq!(writer.reader().column_count().unwrap(), 0);
    }

    #[test]
    fn sidecar_size_cap_is_the_largest_encodable_fulu_sidecar() {
        // 4096 cells of 2048 B, 4096 commitments and 4096 proofs of 48 B, plus index, three list
        // offsets, signed header and 4-deep inclusion proof.
        assert_eq!(MAX_SIDECAR_BYTES, 356 + 4096 * (2048 + 48 + 48));
        assert_eq!(MAX_SIDECAR_BYTES, 8_782_180);
        // Gloas sidecars (56 fixed + 2096 per blob) fit up to 4,189 blobs per block.
        let gloas = |blobs: usize| 56 + blobs * (2048 + 48);
        assert!(gloas(4189) <= MAX_SIDECAR_BYTES);
        assert!(gloas(4190) > MAX_SIDECAR_BYTES);

        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let largest = vec![1u8; MAX_SIDECAR_BYTES];
        let too_large = vec![1u8; MAX_SIDECAR_BYTES + 1];
        assert!(matches!(
            writer.write_columns(1, &ROOT_A, &[Column { index: 2, ssz: &too_large }]),
            Err(Error::SidecarTooLarge { index: 2, len }) if len == MAX_SIDECAR_BYTES + 1
        ));
        writer.write_columns(1, &ROOT_A, &[Column { index: 2, ssz: &largest }]).unwrap();
        assert_eq!(
            writer.reader().get(&ROOT_A, 2).unwrap().map(|v| v.len()),
            Some(MAX_SIDECAR_BYTES)
        );
    }

    #[test]
    fn a_full_map_is_a_typed_error() {
        let dir = tempfile::tempdir().unwrap();
        let options = WriterOptions { max_size: MIN_MAX_SIZE };
        let writer = ColumnWriter::open_with(dir.path(), options).unwrap();
        writer.seed_stamp().unwrap();
        // Two 16-column chunks of the largest sidecar need ~281 MB; the map holds 256 MiB.
        let ssz = vec![9u8; MAX_SIDECAR_BYTES];
        let columns: Vec<Column<'_>> = (0..32).map(|index| Column { index, ssz: &ssz }).collect();
        assert!(matches!(writer.write_columns(1, &ROOT_A, &columns), Err(Error::MapFull)));
        assert_eq!(writer.reader().column_count().unwrap(), 16);
    }

    #[test]
    fn writer_options_default_and_validate_the_map_size() {
        assert_eq!(WriterOptions::default().max_size, 256 << 30);
        assert_eq!(MIN_MAX_SIZE, 256 << 20);
        let dir = tempfile::tempdir().unwrap();
        for max_size in [0, 1 << 20, MIN_MAX_SIZE - (1 << 20), MIN_MAX_SIZE + 1, usize::MAX] {
            assert!(
                matches!(
                    ColumnWriter::open_with(dir.path(), WriterOptions { max_size }),
                    Err(Error::InvalidMaxSize { max_size: m }) if m == max_size
                ),
                "max_size {max_size} accepted"
            );
        }
        let writer =
            ColumnWriter::open_with(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap();
        assert_eq!(writer.reader().db.raw().info().unwrap().map_size(), MIN_MAX_SIZE);
    }

    #[test]
    fn reopening_alone_applies_a_new_map_size() {
        let dir = tempfile::tempdir().unwrap();
        let small = WriterOptions { max_size: MIN_MAX_SIZE };
        let large = WriterOptions { max_size: 2 * MIN_MAX_SIZE };
        drop(ColumnWriter::open_with(dir.path(), small).unwrap());
        let writer = ColumnWriter::open_with(dir.path(), large).unwrap();
        assert_eq!(writer.reader().db.raw().info().unwrap().map_size(), 2 * MIN_MAX_SIZE);
    }

    #[test]
    fn a_corrupt_cgc_value_is_reported_not_decoded() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer
            .write_txn(Priority::Import, |txn| {
                let meta = txn.open_table(Some(META_TABLE))?;
                txn.put(&meta, CGC_KEY, [1, 2, 3], WriteFlags::UPSERT)?;
                Ok(Commit::Yes(()))
            })
            .unwrap();
        assert!(matches!(writer.reader().cgc(), Err(Error::Corrupt { table: META_TABLE })));
    }

    /// The `store_values` fuzz crash of #1615: 2 was read as true, which is stored as 1.
    #[test]
    fn a_configured_supernode_flag_over_1_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody(&custody(128, 10, 7)).unwrap();
        for value in [2, u64::MAX] {
            writer
                .write_txn(Priority::Import, |txn| {
                    let meta = txn.open_table(Some(META_TABLE))?;
                    let value = value.to_be_bytes();
                    txn.put(&meta, CONFIGURED_SUPERNODE_KEY, value, WriteFlags::UPSERT)?;
                    Ok(Commit::Yes(()))
                })
                .unwrap();
            let read = writer.reader().custody();
            assert!(matches!(read, Err(Error::Corrupt { table: META_TABLE })), "{value}: {read:?}");
        }
    }

    #[test]
    fn finality_prune_deletes_at_most_sixteen_rows_per_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let all: Vec<u64> = (0..NUMBER_OF_COLUMNS).collect();
        for slot in 1..=3u64 {
            write_block(&writer, slot, &[slot as u8; 32], &all);
        }
        for slot in 4..=23u64 {
            write_block(&writer, slot, &[slot as u8; 32], &[0, 1, 2, 3, 4]);
        }

        let before = writer.rw_txns_committed();
        let pruned = writer.prune_finalized(23).unwrap();
        assert_eq!(pruned, PruneReport { columns: 3 * 128 + 100, blocks: 23 });
        // Three full blocks take eight transactions each (128 / 16). Each of the twenty
        // 5-column blocks takes one. The watermark rises inside the first of those.
        assert_eq!(writer.rw_txns_committed() - before, 3 * 8 + 20);
        assert_eq!(writer.reader().column_count().unwrap(), 0);
        assert_eq!(writer.reader().block_count().unwrap(), 0);
    }

    #[test]
    fn a_write_cannot_bring_back_an_orphaned_root() {
        // kat_exempt: an orphaned block-root key stays refused, not a container hash_tree_root
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_block(&writer, 5, &ROOT_A, &[0, 1]);
        writer.prune_orphaned(&[ROOT_A]).unwrap();
        // Columns of the orphan that were still in flight when it was pruned.
        let late = [Column { index: 2, ssz: b"x" }];
        assert!(matches!(writer.write_columns(5, &ROOT_A, &late), Err(Error::RootOrphaned)));
        // A root pruned before any column of it was stored is refused too.
        writer.prune_orphaned(&[ROOT_B]).unwrap();
        assert!(matches!(writer.write_columns(6, &ROOT_B, &late), Err(Error::RootOrphaned)));
        let reader = writer.reader();
        assert_eq!(reader.slot_of(&ROOT_A).unwrap(), None);
        assert_eq!(reader.slot_of(&ROOT_B).unwrap(), None);
        assert_eq!(reader.column_count().unwrap(), 0);
        // Other roots, at the same slots, still store.
        write_block(&writer, 5, &[0xcc; 32], &[2]);
        assert_eq!(reader.column_count().unwrap(), 1);
    }

    #[test]
    fn a_slotless_tombstone_whose_late_write_is_finalized_is_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.prune_orphaned(&[ROOT_B]).unwrap();
        writer.prune_finalized(10).unwrap();
        assert!(lock(&writer.column_ops).contains(&ROOT_B), "no slot: kept");
        // Its first late write lands after finality: refused by the watermark, which refuses
        // the root's slot from now on, so the tombstone is no longer needed.
        let late = [Column { index: 2, ssz: b"x" }];
        assert!(matches!(
            writer.write_columns(5, &ROOT_B, &late),
            Err(Error::SlotFinalized { slot: 5, .. })
        ));
        assert!(!lock(&writer.column_ops).contains(&ROOT_B));
        assert_eq!(lock(&writer.column_ops).order.len(), 0);
    }

    #[test]
    fn a_tombstone_learns_its_slot_from_a_refused_write() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        // Pruned before any column of it was stored: no slot yet.
        writer.prune_orphaned(&[ROOT_B]).unwrap();
        assert_eq!(lock(&writer.column_ops).slots.get(&ROOT_B), Some(&None));
        let late = [Column { index: 2, ssz: b"x" }];
        assert!(matches!(writer.write_columns(6, &ROOT_B, &late), Err(Error::RootOrphaned)));
        assert_eq!(lock(&writer.column_ops).slots.get(&ROOT_B), Some(&Some(6)));
        // So finality at its slot forgets it.
        writer.prune_finalized(6).unwrap();
        assert!(!lock(&writer.column_ops).contains(&ROOT_B));
    }

    #[test]
    fn orphan_tombstones_are_bounded_and_forgotten_once_finalized() {
        let mut orphans = Orphans::default();
        let root = |i: usize| {
            let mut root = [0u8; 32];
            root[..8].copy_from_slice(&(i as u64).to_be_bytes());
            root
        };
        for i in 0..=MAX_ORPHANED_ROOTS {
            orphans.insert(root(i), Some(i as u64));
        }
        assert_eq!(orphans.slots.len(), MAX_ORPHANED_ROOTS);
        assert!(!orphans.contains(&root(0)), "the oldest is forgotten");
        assert!(orphans.contains(&root(1)));
        // A root pruned again keeps its place; its slot is filled in once known.
        orphans.insert(root(7), None);
        orphans.insert([0xee; 32], None);
        orphans.insert([0xee; 32], Some(3));
        // Finality forgets the tombstones it covers: the watermark refuses those slots anyway.
        orphans.forget_finalized(500);
        assert!(!orphans.contains(&root(500)) && !orphans.contains(&[0xee; 32]));
        assert!(!orphans.contains(&root(7)), "pruned again, it kept its known slot");
        assert!(orphans.contains(&root(501)));
        assert_eq!(orphans.order.len(), orphans.slots.len());
        // A tombstone with no slot is kept until it is evicted.
        orphans.insert([0xdd; 32], None);
        orphans.forget_finalized(u64::MAX);
        assert!(orphans.contains(&[0xdd; 32]));
        assert_eq!(orphans.slots.len(), 1);
    }

    #[test]
    fn prune_orphaned_skips_unknown_roots() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        write_block(&writer, 1, &ROOT_A, &[0]);
        let before = writer.rw_txns_committed();
        assert_eq!(writer.prune_orphaned(&[ROOT_B]).unwrap(), PruneReport::default());
        assert_eq!(writer.rw_txns_committed(), before);
        assert_eq!(writer.reader().column_count().unwrap(), 1);
    }

    #[test]
    fn cgc_round_trips_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            assert_eq!(writer.reader().cgc().unwrap(), None);
            writer.set_cgc(4).unwrap();
            writer.set_cgc(NUMBER_OF_CUSTODY_GROUPS).unwrap();
            assert!(matches!(
                writer.set_cgc(NUMBER_OF_CUSTODY_GROUPS + 1),
                Err(Error::CgcOutOfRange(129))
            ));
            write_block(&writer, 1, &ROOT_A, &[2]);
        }
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert_eq!(writer.reader().cgc().unwrap(), Some(NUMBER_OF_CUSTODY_GROUPS));
        assert_eq!(writer.reader().get(&ROOT_A, 2).unwrap(), Some(sidecar(1, 2)));
    }

    fn custody(cgc: u64, cgc_set_slot: u64, metadata_seq: u64) -> CustodyRecord {
        CustodyRecord {
            cgc,
            cgc_set_slot,
            metadata_seq,
            advertised_cgc: cgc,
            attnets: 3 << 62,
            configured_supernode: false,
        }
    }

    #[test]
    fn the_custody_record_round_trips_and_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        {
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            assert_eq!(writer.reader().custody().unwrap(), None);
            let before = writer.rw_txns_committed();
            writer.set_custody(&custody(4, 10, 1)).unwrap();
            writer.set_custody(&custody(8, 20, 2)).unwrap();
            // One write transaction each: the values move together.
            assert_eq!(writer.rw_txns_committed() - before, 2);
            assert_eq!(writer.reader().custody().unwrap(), Some(custody(8, 20, 2)));
        }
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert_eq!(writer.reader().custody().unwrap(), Some(custody(8, 20, 2)));
        assert_eq!(writer.reader().cgc().unwrap(), Some(8));
    }

    fn incomplete(writer: &ColumnWriter) -> Option<u64> {
        writer.reader().incomplete_slot().unwrap()
    }

    /// New indices find the highest slot of a block that lacks one, from the order of the keys.
    #[test]
    fn the_incomplete_slot_is_the_highest_one_of_a_block_without_a_column() {
        type Stored = &'static [(u64, u8, &'static [u64])];
        let stores: [(Stored, Option<u64>); 9] = [
            (&[], None),
            (&[(9, 1, &[])], None),
            (&[(5, 1, &[1, 2]), (6, 2, &[1, 2, 3])], None),
            (&[(5, 1, &[1, 2]), (6, 2, &[1]), (7, 3, &[1, 2])], Some(6)),
            (&[(5, 1, &[1]), (6, 2, &[1, 2]), (7, 3, &[2, 3])], Some(7)),
            (&[(5, 1, &[3]), (300, 2, &[1, 2])], Some(5)),
            // Two blocks at one slot: the last key is of a complete one, then of the other one.
            (&[(5, 1, &[1]), (5, 2, &[1, 2])], Some(5)),
            (&[(5, 1, &[1, 2]), (5, 2, &[2])], Some(5)),
            // The two together have each column.
            (&[(5, 1, &[1]), (5, 2, &[2]), (6, 3, &[1, 2])], Some(5)),
        ];
        for (blocks, want) in stores {
            let dir = tempfile::tempdir().unwrap();
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            for (slot, root, indices) in blocks {
                write_block(&writer, *slot, &[*root; 32], indices);
            }
            writer.set_custody_with_columns(&custody(4, 10, 1), &[1, 2]).unwrap();
            assert_eq!(incomplete(&writer), want, "{blocks:?}");
        }
    }

    /// An unchanged record with unchanged columns is not written, also after a reopen. A new record with the
    /// same columns does not look for the incomplete slot: a value put there by hand stays. New columns do
    /// look, and they stop after the first incomplete block: a bad key further down is not read.
    #[test]
    fn an_unchanged_custody_is_not_written_and_not_scanned_for() {
        let dir = tempfile::tempdir().unwrap();
        let columns = [1, 2];
        {
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            write_block(&writer, 4, &ROOT_B, &columns);
            write_block(&writer, 5, &ROOT_A, &columns);
            writer.set_custody_with_columns(&custody(4, 10, 1), &columns).unwrap();
        }
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let before = writer.rw_txns_committed();
        writer.set_custody_with_columns(&custody(4, 10, 1), &columns).unwrap();
        writer.set_custody(&custody(4, 10, 1)).unwrap();
        assert_eq!(writer.rw_txns_committed(), before);
        // The same record with the columns of another count is written.
        writer.set_custody_with_columns(&custody(4, 10, 1), &[1, 2, 3]).unwrap();
        assert_eq!(incomplete(&writer), Some(5));
        writer.set_custody_with_columns(&custody(4, 10, 1), &columns).unwrap();
        assert_eq!((incomplete(&writer), writer.rw_txns_committed()), (None, before + 2));

        let txn = writer.reader.db.raw().begin_rw_txn().unwrap();
        let meta = txn.open_table(Some(META_TABLE)).unwrap();
        txn.put(&meta, INCOMPLETE_SLOT_KEY, 3u64.to_be_bytes(), WriteFlags::UPSERT).unwrap();
        let table = txn.open_table(Some(COLUMNS_TABLE)).unwrap();
        txn.put(&table, [0u8], b"not a column key", WriteFlags::UPSERT).unwrap();
        txn.commit().unwrap();
        writer.set_custody_with_columns(&custody(4, 10, 2), &columns).unwrap();
        assert_eq!(writer.rw_txns_committed(), before + 3);
        assert_eq!(incomplete(&writer), Some(3));
        writer.set_custody_with_columns(&custody(5, 10, 3), &[1, 2, 3]).unwrap();
        assert_eq!(incomplete(&writer), Some(5));
    }

    /// The store holds many complete blocks and one incomplete block at the highest slot.
    /// The last custody column of that block is stored. The write must not read the keys of
    /// the complete blocks to learn that no incomplete slot remains.
    #[test]
    fn completing_a_block_does_not_read_the_keys_of_the_complete_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let columns = [1, 2];
        writer.set_custody_columns(&columns).unwrap();
        const COMPLETE_BLOCKS: u64 = 32;
        for slot in 1..=COMPLETE_BLOCKS {
            let mut root = [0u8; 32];
            root[..8].copy_from_slice(&slot.to_be_bytes());
            write_block(&writer, slot, &root, &columns);
        }
        write_block(&writer, COMPLETE_BLOCKS + 1, &ROOT_A, &[1]);
        assert_eq!(incomplete(&writer), Some(COMPLETE_BLOCKS + 1));

        reset_coverage_keys_read();
        write_block(&writer, COMPLETE_BLOCKS + 1, &ROOT_A, &[2]);
        let keys_read = coverage_keys_read();
        assert_eq!(incomplete(&writer), None);
        assert!(
            keys_read < 8,
            "the write read {keys_read} column keys; the complete blocks hold {} keys",
            COMPLETE_BLOCKS * columns.len() as u64
        );
    }

    /// Slot 5 lacks a custody column. Slot 6 is complete. Slot 7 gets its last custody column.
    /// The incomplete slot stays 5.
    #[test]
    fn completing_the_newest_block_keeps_an_older_incomplete_slot() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody_columns(&[1, 2]).unwrap();
        write_block(&writer, 5, &ROOT_A, &[1]);
        write_block(&writer, 6, &ROOT_B, &[1, 2]);
        let root_c = [0xcc; 32];
        write_block(&writer, 7, &root_c, &[1]);
        assert_eq!(incomplete(&writer), Some(7));
        write_block(&writer, 7, &root_c, &[2]);
        assert_eq!(incomplete(&writer), Some(5));
        write_block(&writer, 5, &ROOT_A, &[2]);
        assert_eq!(incomplete(&writer), None);
    }

    /// Two blocks share slot 5. One of them gets its last custody column. The other still
    /// lacks a column, so the incomplete slot stays 5.
    #[test]
    fn completing_one_block_keeps_an_incomplete_sibling_at_the_same_slot() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody_columns(&[1, 2]).unwrap();
        let root_c = [0xcc; 32];
        write_block(&writer, 4, &root_c, &[1, 2]);
        write_block(&writer, 5, &ROOT_A, &[1]);
        write_block(&writer, 5, &ROOT_B, &[1]);
        write_block(&writer, 5, &ROOT_A, &[2]);
        assert_eq!(incomplete(&writer), Some(5));
        write_block(&writer, 5, &ROOT_B, &[2]);
        assert_eq!(incomplete(&writer), None);
    }

    /// A store from before the complete-through bound has no such row. The last custody
    /// column of the newest block still clears the incomplete slot, and a later block uses
    /// the bound.
    #[test]
    fn a_store_without_the_complete_through_bound_still_finds_the_incomplete_slot() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody_columns(&[1, 2]).unwrap();
        write_block(&writer, 1, &ROOT_A, &[1, 2]);
        write_block(&writer, 2, &ROOT_B, &[1]);
        let txn = writer.reader.db.raw().begin_rw_txn().unwrap();
        let meta = txn.open_table(Some(META_TABLE)).unwrap();
        txn.del(&meta, COMPLETE_THROUGH_KEY, None).unwrap();
        txn.commit().unwrap();
        write_block(&writer, 2, &ROOT_B, &[2]);
        assert_eq!(incomplete(&writer), None);
        let root_c = [0xcc; 32];
        write_block(&writer, 3, &root_c, &[1]);
        write_block(&writer, 3, &root_c, &[2]);
        assert_eq!(incomplete(&writer), None);
    }

    /// A prune that leaves a stored block without a custody column makes that slot incomplete.
    /// Filling the column clears it. A prune that removes the whole block does not.
    #[test]
    fn a_prune_that_drops_a_custody_column_moves_the_incomplete_slot() {
        let wide: Vec<u64> = (0..=MAX_ROWS_PER_PRUNE_TXN).collect();

        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody_columns(&[1, 2]).unwrap();
        write_block(&writer, 5, &ROOT_A, &wide);
        write_block(&writer, 6, &ROOT_B, &[1, 2]);
        assert_eq!(incomplete(&writer), None);
        writer.prune_orphaned(&[ROOT_A]).unwrap();
        assert_eq!(writer.reader().slot_of(&ROOT_A).unwrap(), None);
        assert_eq!(incomplete(&writer), None);

        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody_columns(&[1, 2]).unwrap();
        write_block(&writer, 5, &ROOT_A, &wide);
        write_block(&writer, 6, &ROOT_B, &[1, 2]);
        // One prune transaction deletes the first 16 columns and leaves the block stored.
        writer
            .write_txn(Priority::Background, |txn| {
                delete_chunk(txn, &writer.budget, &ROOT_A)?;
                Ok(Commit::Yes(()))
            })
            .unwrap();
        assert_eq!(writer.reader().slot_of(&ROOT_A).unwrap(), Some(5));
        assert_eq!(incomplete(&writer), Some(5));
        write_block(&writer, 5, &ROOT_A, &[1, 2]);
        assert_eq!(incomplete(&writer), None);
    }

    #[test]
    fn a_lower_cgc_is_refused_and_the_stored_record_stays() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody(&custody(4, 10, 1)).unwrap();
        let before = writer.rw_txns_committed();
        assert!(matches!(
            writer.set_custody(&custody(2, 11, 2)),
            Err(Error::CgcDecrease { stored: 4, requested: 2 })
        ));
        assert!(matches!(writer.set_cgc(3), Err(Error::CgcDecrease { stored: 4, requested: 3 })));
        assert_eq!(writer.rw_txns_committed(), before);
        assert_eq!(writer.reader().custody().unwrap(), Some(custody(4, 10, 1)));
        // The same count again is not a decrease: the other values may still move.
        writer.set_custody(&custody(4, 12, 2)).unwrap();
        assert_eq!(writer.reader().custody().unwrap(), Some(custody(4, 12, 2)));
    }

    #[test]
    fn custody_counts_past_the_group_count_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        assert!(matches!(
            writer.set_custody(&custody(NUMBER_OF_CUSTODY_GROUPS + 1, 0, 0)),
            Err(Error::CgcOutOfRange(129))
        ));
        let mut record = custody(4, 0, 0);
        record.advertised_cgc = NUMBER_OF_CUSTODY_GROUPS + 1;
        assert!(matches!(writer.set_custody(&record), Err(Error::CgcOutOfRange(129))));
        assert_eq!(writer.reader().custody().unwrap(), None);
    }

    /// A count stored by `set_cgc` alone reads back with the other values at 0.
    #[test]
    fn a_cgc_without_the_rest_of_the_record_reads_as_zeros() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_cgc(4).unwrap();
        assert_eq!(
            writer.reader().custody().unwrap(),
            Some(CustodyRecord { cgc: 4, ..CustodyRecord::default() })
        );
    }

    /// A record written before [`ATTNETS_KEY`] existed has the other four rows. It reads with no
    /// attestation subnet and its own values, and the next record adds the row.
    #[test]
    fn a_record_from_before_the_attnets_reads_without_subnets() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer.set_custody(&custody(4, 10, 7)).unwrap();
        let txn = writer.reader.db.raw().begin_rw_txn().unwrap();
        let meta = txn.open_table(Some(META_TABLE)).unwrap();
        assert!(txn.del(&meta, ATTNETS_KEY, None).unwrap());
        txn.commit().unwrap();
        let old = CustodyRecord { attnets: 0, ..custody(4, 10, 7) };
        assert_eq!(writer.reader().custody().unwrap(), Some(old));
        writer.set_custody(&custody(4, 10, 8)).unwrap();
        assert_eq!(writer.reader().custody().unwrap(), Some(custody(4, 10, 8)));
    }

    /// A record written before [`CONFIGURED_SUPERNODE_KEY`] existed has no such row. It reads as
    /// false, so a restart of a node whose validators raised `cgc` to 128 still starts.
    #[test]
    fn a_record_from_before_the_configured_supernode_flag_reads_as_false() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        writer
            .set_custody(&CustodyRecord { configured_supernode: true, ..custody(128, 10, 7) })
            .unwrap();
        let txn = writer.reader.db.raw().begin_rw_txn().unwrap();
        let meta = txn.open_table(Some(META_TABLE)).unwrap();
        assert!(txn.del(&meta, CONFIGURED_SUPERNODE_KEY, None).unwrap());
        txn.commit().unwrap();
        let old = custody(128, 10, 7);
        assert_eq!(writer.reader().custody().unwrap(), Some(old));
        writer.set_custody(&old).unwrap();
        assert_eq!(writer.reader().custody().unwrap(), Some(old));
    }

    #[test]
    fn import_goes_ahead_of_a_queued_column_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let writer = std::sync::Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let held = writer.sched.acquire(Priority::Background);

        let columns = {
            let writer = writer.clone();
            std::thread::spawn(move || {
                writer.write_columns(1, &ROOT_A, &[Column { index: 0, ssz: b"x" }]).unwrap()
            })
        };
        crate::sched::tests::wait_for_queue(&writer.sched, 0, 1);
        let import = {
            let writer = writer.clone();
            std::thread::spawn(move || writer.set_cgc(4).unwrap())
        };
        crate::sched::tests::wait_for_queue(&writer.sched, 1, 1);

        drop(held);
        import.join().unwrap();
        columns.join().unwrap();
        assert_eq!(
            writer.sched.grants(),
            vec![Priority::Background, Priority::Import, Priority::Background]
        );
        assert_eq!(writer.reader().cgc().unwrap(), Some(4));
        assert_eq!(writer.reader().column_count().unwrap(), 1);
    }

    /// Wall-clock check of the same property against real MDBX: without the scheduler, a
    /// collision costs libmdbx's 250 ms `MDBX_BUSY` retry. Timing-based, so not in the default
    /// run; `examples/write_bench.rs` measures the distribution.
    #[test]
    #[ignore = "wall-clock; run with --ignored"]
    fn priority_write_never_waits_out_a_busy_retry() {
        let dir = tempfile::tempdir().unwrap();
        let writer = std::sync::Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let background = {
            let (writer, done) = (writer.clone(), done.clone());
            std::thread::spawn(move || {
                let ssz = vec![7u8; 4096];
                let columns: Vec<Column<'_>> =
                    (0..NUMBER_OF_COLUMNS).map(|index| Column { index, ssz: &ssz }).collect();
                for slot in 0..48 {
                    writer.write_columns(slot, &[slot as u8; 32], &columns).unwrap();
                }
                done.store(true, Ordering::Relaxed);
            })
        };
        let mut worst = std::time::Duration::ZERO;
        let mut writes = 0;
        while !done.load(Ordering::Relaxed) {
            let start = std::time::Instant::now();
            writer.set_cgc(4).unwrap();
            worst = worst.max(start.elapsed());
            writes += 1;
            // Import commits in bursts, not back to back; a busy loop would starve the writer.
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        background.join().unwrap();
        assert!(writes > 10, "only {writes} priority writes overlapped the background writer");
        assert!(worst < std::time::Duration::from_millis(200), "priority write waited {worst:?}");
    }
}
