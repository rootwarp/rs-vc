//! The fetch of the custody columns of each imported block: gossip first, then
//! `DataColumnSidecarsByRoot` for what is missing.
//!
//! # A job
//!
//! [`ColumnFetch::committed`] tells the fetcher of each block that the chain core committed. A
//! block whose bid has blob commitments gets one `ColumnJob`. A root that no committed block has
//! never gets one, so made-up roots cost nothing.
//!
//! `AwaitGossip -> ByRoot{attempt} -> Complete | GaveUp`
//!
//! - **`AwaitGossip`** lasts until the payload of the slot is due ([`until_payload_due`]). The
//!   builder sends the columns with the payload, so before that time no peer has them and a request
//!   only uses up a peer. A block of an earlier slot does not wait.
//! - **`ByRoot`** asks one peer after the other for the columns still missing, at most
//!   [`FetchLimits::max_attempts`] (3), each another peer. A timeout, a short answer and a bad
//!   column all go to the next peer.
//! - If no peer was asked (cl-p2p is overloaded, away, or has no peer with the columns), the same
//!   attempt is tried again after [`FetchLimits::retry_every`]. Hostile peers that do not answer can
//!   hold all the bytes that cl-p2p has for columns for up to 10 s, so this is normal under attack.
//! - Each job has one absolute deadline ([`FetchLimits::job_time`] after the gossip wait), so no job
//!   lives for ever. It has room for 10 s of overload and then three silent peers.
//!
//! # What counts
//!
//! The columns wanted are those of the custody groups that cl-chain publishes **now**
//! ([`Inputs::custody`]). If the set grows during a job, the job wants the new columns too. A block
//! whose result is out is not opened again: the columns of a new group for earlier blocks are for
//! the backfill.
//!
//! A column counts once it is stored. What cl-p2p gives is unverified, so each check is here that
//! `RequestDataColumnsByRootResponseBody` (`network.proto`) leaves to the caller in Gloas:
//!
//! - the core verified its block, and its slot is the slot of that block;
//! - it has as many cells and proofs as the bid has commitments: at least one, or there is no job,
//!   and within the blob limit, which the core checked for the bid;
//! - cl-verify says that its KZG proofs are valid for the commitments of the bid.
//!
//! The header and the inclusion proof are of Fulu, and no Fulu block is imported. A gossip column
//! passed all of it already ([`ColumnFetch::gossip`]). It counts during a request too: the next
//! request leaves it out, a copy from the peer is dropped, and the last one ends the job at once.
//!
//! # The result
//!
//! The block is imported before its job starts, and nothing of it waits for the job.
//! [`ColumnFetch::results`] holds [`FetchResult`] for each block whose fetch ended, for the data
//! availability check of the payload. A block without commitments is `Complete` at once. A column
//! that comes after `GaveUp` is stored too, and can still make the result `Complete`.
//!
//! # A full table
//!
//! At most [`FetchLimits::max_jobs`] jobs run. Past it a new block gets no job, and its result is
//! `GaveUp`. The head is the exception: it takes the place of the job with the oldest slot. The
//! head is read when the table is full, and again at each change of the head, so a block that
//! becomes the head later gets its job then.
//!
//! # Finality and restart
//!
//! A job at or before the finalized slot ends without a result, as does one whose root the store
//! refuses as pruned. Jobs are only in memory. The core holds only its anchor after a restart, so
//! cl-sync sends the blocks after it again, and each job starts from the columns in the store.
//!
//! # Links
//!
//! The columns of a block are stored with a link to the block with columns before it
//! ([`BlockLink`]), found through the blocks told before. Past a block that is neither told nor
//! stored the link is a gap, so the node never advertises a slot that it cannot serve.
//!
//! # Faults
//!
//! A column that breaks a rule of its block, or whose proofs are invalid, goes to the hook of
//! [`Fetcher::on_bad_column`] with the peer that sent it (#1590 cuts that peer). A missing column, a
//! timeout, or no verdict from cl-verify is no fault of the peer.
//!
//! # What calls it
//!
//! [`ImportServer::with_column_fetch`](crate::import::service::ImportServer::with_column_fetch)
//! tells it of each imported block: `ImportBatch` is the only way a block reaches the core today.
//! No gossip column comes yet: the validation of that topic calls [`ColumnFetch::gossip`].

use crate::da::source::{ColumnSource, Fetched};
use crate::persist::budget::Branch;
use crate::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::{BlockLink, Column, ColumnWriter, Error as StoreError};
use consensus_types::gloas::{DataColumnSidecar, SignedBeaconBlock};
use consensus_types::primitives::{ColumnIndex, KZGCommitment, Root, Slot};
use consensus_types::EthSpec;
use ethswarm_proto::verify::KzgCellProof;
use fork_choice::PAYLOAD_ATTESTATION_DUE_BPS;
use ssz::Decode;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// Committed blocks, and gossip columns, that wait for the fetcher \[est\].
const QUEUE: usize = 256;

/// Gossip columns kept for a block that the fetcher does not know yet \[est\]: the column can pass
/// the block on its way from the core.
const MAX_EARLY_COLUMNS: usize = 128;

/// The most blocks without commitments between a block and the one its columns link to \[est\].
const MAX_LINK_WALK: usize = 64;

/// How many slots past a block with a pending link the link is settled \[est\]: longer than a job
/// takes ([`FetchLimits`]), so the columns of the block before it came by then or never will.
const PENDING_LINK_SLOTS: u64 = 8;

/// How much longer than cl-p2p the fetcher waits for an answer \[est\]: the answer of cl-p2p at the
/// end of its time names the silent peer, which the next attempt must leave out.
const ANSWER_GRACE: Duration = Duration::from_secs(1);

/// The time cl-verify has for one column \[est\].
const VERIFY_TIME: Duration = Duration::from_secs(2);

/// The bounds of the fetcher.
#[derive(Debug, Clone, Copy)]
pub struct FetchLimits {
    /// Jobs at once \[est\].
    pub max_jobs: usize,
    /// Blocks remembered, for their results and their links \[est\].
    pub max_blocks: usize,
    /// Peers asked for one block.
    pub max_attempts: usize,
    /// The time of one request: `RESP_TIMEOUT`.
    pub request_time: Duration,
    /// The time of a job after its gossip wait \[est\]: 12 s of retries, and 3 attempts of 11 s.
    pub job_time: Duration,
    /// The wait before an attempt that asked no peer is tried again \[est\].
    pub retry_every: Duration,
}

impl Default for FetchLimits {
    fn default() -> Self {
        Self {
            max_jobs: 32,
            max_blocks: 256,
            max_attempts: 3,
            request_time: Duration::from_secs(10),
            job_time: Duration::from_secs(45),
            retry_every: Duration::from_millis(500),
        }
    }
}

/// The time from `now_ms` until the payload of `slot` is due: `PAYLOAD_ATTESTATION_DUE_BPS` of the
/// slot, when the PTC votes on the payload and its data. Zero once it is past.
#[must_use]
pub fn until_payload_due(genesis_ms: u64, slot_ms: u64, slot: Slot, now_ms: u64) -> Duration {
    let due = slot_ms.saturating_mul(PAYLOAD_ATTESTATION_DUE_BPS) / 10_000;
    let start = genesis_ms.saturating_add(slot.saturating_mul(slot_ms));
    Duration::from_millis(start.saturating_add(due).saturating_sub(now_ms))
}

/// The gossip wait of a block of a slot, from now.
pub type GossipWait = Arc<dyn Fn(Slot) -> Duration + Send + Sync>;

/// What the fetcher follows of the node.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// The custody columns that cl-chain publishes. While it is empty no job ends as complete.
    pub custody: watch::Receiver<BTreeSet<ColumnIndex>>,
    /// The root of the head.
    pub head: watch::Receiver<Option<Root>>,
    /// The finalized slot.
    pub finalized: watch::Receiver<Slot>,
}

/// How the fetch of a block ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchResult {
    /// Each custody column of the block is stored.
    Complete,
    /// Some did not come. This says nothing about the block.
    GaveUp,
}

/// The results, by block root.
pub type FetchResults = HashMap<Root, FetchResult>;

/// A column that the peer `peer` sent, and that is proven bad.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadColumn {
    /// The libp2p peer ID, base58.
    pub peer: String,
    /// The block it was asked for.
    pub block_root: Root,
    /// Why, for the log.
    pub why: String,
}

/// A committed block, as far as the fetcher needs it.
#[derive(Debug, Clone)]
pub struct CommittedBlock {
    /// `hash_tree_root(block)`.
    pub root: Root,
    /// `block.parent_root`.
    pub parent: Root,
    /// `block.slot`.
    pub slot: Slot,
    /// `bid.blob_kzg_commitments`.
    pub commitments: Arc<[KZGCommitment]>,
}

impl CommittedBlock {
    /// The block `block`, whose root is `root`.
    #[must_use]
    pub fn new<E: EthSpec>(root: Root, block: &SignedBeaconBlock<E>) -> Self {
        let message = &block.message;
        let bid = &message.body.signed_execution_payload_bid.message;
        Self {
            root,
            parent: message.parent_root,
            slot: message.slot,
            commitments: bid.blob_kzg_commitments.iter().copied().collect(),
        }
    }
}

/// A column from gossip that passed each check, its KZG proofs included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GossipColumn {
    /// `sidecar.beacon_block_root`.
    pub block_root: Root,
    /// `sidecar.index`.
    pub index: ColumnIndex,
    /// The SSZ of the sidecar.
    pub ssz: Vec<u8>,
}

/// The fetcher, for the rest of cl-chain. The fetcher ends with the last clone.
#[derive(Debug, Clone)]
pub struct ColumnFetch {
    blocks: mpsc::Sender<CommittedBlock>,
    columns: mpsc::Sender<GossipColumn>,
    results: watch::Receiver<FetchResults>,
}

impl ColumnFetch {
    /// The core committed `block`. A block told before changes nothing. Never waits: past the
    /// queue the block gets no job.
    pub fn committed(&self, block: CommittedBlock) {
        let slot = block.slot;
        if let Err(e) = self.blocks.try_send(block) {
            tracing::warn!(slot, error = %e, "no column fetch for a block");
        }
    }

    /// Gossip brought `column`, and it is valid. Never waits: past the queue it is dropped.
    pub fn gossip(&self, column: GossipColumn) {
        if let Err(e) = self.columns.try_send(column) {
            tracing::debug!(error = %e, "a gossip column is dropped");
        }
    }

    /// The result of each block whose fetch ended.
    #[must_use]
    pub fn results(&self) -> watch::Receiver<FetchResults> {
        self.results.clone()
    }
}

/// Where a job is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Gossip has until then.
    AwaitGossip(Instant),
    /// The request of an attempt, or the check of its answer, runs.
    ByRoot,
    /// No peer was asked: the attempt is tried again then.
    Retry(Instant),
}

/// The fetch of one block.
#[derive(Debug)]
struct ColumnJob {
    /// Tells this job from an earlier one of the same block.
    id: u64,
    wanted: BTreeSet<ColumnIndex>,
    deadline: Instant,
    attempts: usize,
    peers_tried: Vec<String>,
    phase: Phase,
}

/// The stored columns of a block. The check of an answer reads it too, to skip a column that gossip
/// brought meanwhile.
#[derive(Debug, Clone)]
struct Have(Arc<Mutex<BTreeSet<ColumnIndex>>>);

impl Have {
    fn with<T>(&self, read: impl FnOnce(&mut BTreeSet<ColumnIndex>) -> T) -> T {
        read(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn missing(&self, wanted: &BTreeSet<ColumnIndex>) -> BTreeSet<ColumnIndex> {
        self.with(|have| wanted.difference(have).copied().collect())
    }
}

/// A block that the fetcher was told of.
#[derive(Debug)]
struct Block {
    parent: Root,
    slot: Slot,
    commitments: Arc<[KZGCommitment]>,
    /// The columns stored.
    have: Have,
    job: Option<ColumnJob>,
    /// No job starts again: one ran to its end, or the block is final.
    closed: bool,
}

/// What a task of the fetcher brings back for a block.
enum Done {
    /// The answer to the request of this job; `None` if cl-p2p itself was silent.
    Answer(Root, u64, Option<Fetched>),
    /// The columns stored, for the attempt of this job, or `None` for a gossip column.
    Stored(Root, Option<u64>, Vec<ColumnIndex>, Option<StoreError>),
}

/// The task that owns every job and the clock.
pub struct Fetcher<E, S, V> {
    source: Arc<S>,
    verifier: Arc<V>,
    store: Arc<ColumnWriter>,
    inputs: Inputs,
    gossip_wait: GossipWait,
    limits: FetchLimits,
    on_bad_column: Arc<dyn Fn(BadColumn) + Send + Sync>,
    blocks: HashMap<Root, Block>,
    early: VecDeque<GossipColumn>,
    tasks: JoinSet<Done>,
    next_job: u64,
    results: watch::Sender<FetchResults>,
    _spec: PhantomData<fn() -> E>,
}

impl<E, S, V> Fetcher<E, S, V>
where
    E: EthSpec,
    S: ColumnSource + 'static,
    V: KzgVerifier + 'static,
{
    /// A fetcher that asks `source`, checks with `verifier` and writes to `store`.
    #[must_use]
    pub fn new(
        source: Arc<S>,
        verifier: Arc<V>,
        store: Arc<ColumnWriter>,
        inputs: Inputs,
        gossip_wait: GossipWait,
    ) -> Self {
        Self {
            source,
            verifier,
            store,
            inputs,
            gossip_wait,
            limits: FetchLimits::default(),
            on_bad_column: Arc::new(|bad| tracing::warn!(?bad, "a peer sent a bad column")),
            blocks: HashMap::new(),
            early: VecDeque::new(),
            tasks: JoinSet::new(),
            next_job: 0,
            results: watch::channel(FetchResults::new()).0,
            _spec: PhantomData,
        }
    }

    /// The same fetcher under `limits`.
    #[must_use]
    pub fn with_limits(mut self, limits: FetchLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The same fetcher, with `hook` called for each column proven bad in place of a log line.
    #[must_use]
    pub fn on_bad_column(mut self, hook: impl Fn(BadColumn) + Send + Sync + 'static) -> Self {
        self.on_bad_column = Arc::new(hook);
        self
    }

    /// Starts the task.
    #[must_use]
    pub fn spawn(self) -> ColumnFetch {
        let (blocks, blocks_rx) = mpsc::channel(QUEUE);
        let (columns, columns_rx) = mpsc::channel(QUEUE);
        let results = self.results.subscribe();
        ipc::spawn_in_span(self.run(blocks_rx, columns_rx));
        ColumnFetch {
            blocks,
            columns,
            results,
        }
    }

    async fn run(
        mut self,
        mut blocks: mpsc::Receiver<CommittedBlock>,
        mut columns: mpsc::Receiver<GossipColumn>,
    ) {
        loop {
            let timer = tokio::time::sleep_until(self.next_due());
            tokio::select! {
                block = blocks.recv() => match block {
                    Some(block) => self.on_committed(block),
                    None => return,
                },
                Some(column) = columns.recv() => self.on_gossip(column),
                Some(done) = self.tasks.join_next() => match done {
                    Ok(Done::Answer(root, job, answer)) => self.on_answer(root, job, answer),
                    Ok(Done::Stored(root, job, new, e)) => self.on_stored(root, job, &new, e),
                    Err(e) => tracing::error!(error = %e, "a column fetch task failed"),
                },
                Ok(()) = self.inputs.custody.changed() => self.on_custody(),
                Ok(()) = self.inputs.head.changed() => self.on_head(),
                Ok(()) = self.inputs.finalized.changed() => self.on_finalized(),
                () = timer => self.on_timer(),
            }
        }
    }

    /// When the next job has something to do; some later time without a job.
    fn next_due(&self) -> Instant {
        let jobs = self.blocks.values().filter_map(|block| block.job.as_ref());
        jobs.map(|job| match job.phase {
            Phase::AwaitGossip(at) | Phase::Retry(at) => at.min(job.deadline),
            Phase::ByRoot => job.deadline,
        })
        .min()
        .unwrap_or_else(|| Instant::now() + self.limits.job_time)
    }

    fn on_committed(&mut self, block: CommittedBlock) {
        let root = block.root;
        if self.blocks.contains_key(&root) {
            return;
        }
        let have = match self.store.reader().columns_for_root(&root.0) {
            Ok(columns) => columns.into_iter().map(|(index, _)| index).collect(),
            Err(e) => {
                tracing::warn!(error = %e, "the stored columns of a block are not read");
                BTreeSet::new()
            }
        };
        let no_blobs = block.commitments.is_empty();
        let finalized = block.slot <= *self.inputs.finalized.borrow();
        self.make_room();
        self.blocks.insert(
            root,
            Block {
                parent: block.parent,
                slot: block.slot,
                commitments: block.commitments,
                have: Have(Arc::new(Mutex::new(have))),
                job: None,
                closed: no_blobs || finalized,
            },
        );
        if finalized {
            return;
        }
        if no_blobs {
            self.publish(root, Some(FetchResult::Complete));
            return;
        }
        self.start(root);
        // Those of other blocks go back to the queue.
        for column in std::mem::take(&mut self.early) {
            self.on_gossip(column);
        }
    }

    /// Forgets the oldest block without a job once [`FetchLimits::max_blocks`] are known.
    fn make_room(&mut self) {
        if self.blocks.len() < self.limits.max_blocks {
            return;
        }
        let idle = self.blocks.iter().filter(|(_, block)| block.job.is_none());
        if let Some(oldest) = idle.min_by_key(|(_, block)| block.slot).map(|(r, _)| *r) {
            self.blocks.remove(&oldest);
            self.publish(oldest, None);
        }
    }

    /// Starts the job of `root`, if it has a place (see the module docs, "A full table").
    fn start(&mut self, root: Root) {
        let running = || self.blocks.iter().filter(|(_, block)| block.job.is_some());
        if running().count() >= self.limits.max_jobs {
            let oldest = running().min_by_key(|(_, block)| block.slot);
            let oldest = oldest.map(|(root, _)| *root);
            let is_head = *self.inputs.head.borrow() == Some(root);
            let Some(oldest) = oldest.filter(|_| is_head) else {
                tracing::debug!(%root, "the column fetch table is full: a block is ignored");
                self.publish(root, Some(FetchResult::GaveUp));
                return;
            };
            if let Some(block) = self.blocks.get_mut(&oldest) {
                block.job = None;
            }
            self.publish(oldest, Some(FetchResult::GaveUp));
        }
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        let until = Instant::now() + (self.gossip_wait)(block.slot);
        block.job = Some(ColumnJob {
            id: self.next_job,
            wanted: self.inputs.custody.borrow().clone(),
            deadline: until + self.limits.job_time,
            attempts: 0,
            peers_tried: Vec::new(),
            phase: Phase::AwaitGossip(until),
        });
        self.next_job += 1;
        self.publish(root, None);
        self.finish_if_complete(root);
    }

    /// Ends the job of `root` with `result`.
    fn finish(&mut self, root: Root, result: FetchResult) {
        if let Some(block) = self.blocks.get_mut(&root) {
            tracing::debug!(%root, slot = block.slot, ?result, "a column fetch ended");
            block.job = None;
            block.closed = true;
            self.publish(root, Some(result));
        }
    }

    fn publish(&self, root: Root, result: Option<FetchResult>) {
        self.results.send_if_modified(|results| {
            let before = match result {
                Some(result) => results.insert(root, result),
                None => results.remove(&root),
            };
            before != result
        });
    }

    /// Ends the fetch of `root` as complete if each wanted column is stored.
    fn finish_if_complete(&mut self, root: Root) -> bool {
        let Some(block) = self.blocks.get(&root) else {
            return false;
        };
        let custody = self.inputs.custody.borrow().clone();
        let wanted = block.job.as_ref().map_or(&custody, |job| &job.wanted);
        let complete = !wanted.is_empty() && block.have.missing(wanted).is_empty();
        if complete {
            self.finish(root, FetchResult::Complete);
        }
        complete
    }

    fn on_gossip(&mut self, column: GossipColumn) {
        let root = column.block_root;
        let Some(block) = self.blocks.get(&root) else {
            if self.early.len() >= MAX_EARLY_COLUMNS {
                self.early.pop_front();
            }
            self.early.push_back(column);
            return;
        };
        let wanted = self.inputs.custody.borrow().contains(&column.index);
        if !wanted || block.have.with(|have| have.contains(&column.index)) {
            return;
        }
        let (slot, place) = (block.slot, self.place(root));
        let store = Arc::clone(&self.store);
        let columns = vec![(column.index, column.ssz)];
        self.tasks
            .spawn(write(store, slot, root, None, place, columns));
    }

    fn on_custody(&mut self) {
        let custody = self.inputs.custody.borrow_and_update().clone();
        let running = self.blocks.iter_mut().filter_map(|(root, block)| {
            block.job.as_mut()?.wanted.clone_from(&custody);
            Some(*root)
        });
        for root in running.collect::<Vec<_>>() {
            self.finish_if_complete(root);
        }
    }

    /// The new head gets a job if it has none because the table was full.
    fn on_head(&mut self) {
        let Some(head) = *self.inputs.head.borrow_and_update() else {
            return;
        };
        let waits = |block: &Block| block.job.is_none() && !block.closed;
        if self.blocks.get(&head).is_some_and(waits) {
            self.start(head);
        }
    }

    fn on_finalized(&mut self) {
        let finalized = *self.inputs.finalized.borrow_and_update();
        for (root, block) in &mut self.blocks {
            if block.slot <= finalized {
                block.job = None;
                block.closed = true;
                self.results
                    .send_if_modified(|results| results.remove(root).is_some());
            }
        }
    }

    fn on_timer(&mut self) {
        let now = Instant::now();
        let (mut late, mut due) = (Vec::new(), Vec::new());
        for (root, block) in &self.blocks {
            match &block.job {
                Some(job) if job.deadline <= now => late.push(*root),
                Some(ColumnJob {
                    phase: Phase::AwaitGossip(at) | Phase::Retry(at),
                    ..
                }) if *at <= now => due.push(*root),
                _ => {}
            }
        }
        for root in late {
            self.finish(root, FetchResult::GaveUp);
        }
        for root in due {
            self.ask(root);
        }
    }

    /// The next attempt of the job of `root`, or its end.
    fn ask(&mut self, root: Root) {
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        let Some(job) = &mut block.job else {
            return;
        };
        if job.attempts >= self.limits.max_attempts {
            return self.finish(root, FetchResult::GaveUp);
        }
        let missing = block.have.missing(&job.wanted);
        if missing.is_empty() {
            // No custody set is published yet.
            job.phase = Phase::Retry(Instant::now() + self.limits.retry_every);
            return;
        }
        job.phase = Phase::ByRoot;
        let left = job.deadline.saturating_duration_since(Instant::now());
        let (id, exclude) = (job.id, job.peers_tried.clone());
        let (source, time) = (Arc::clone(&self.source), self.limits.request_time.min(left));
        self.tasks.spawn(async move {
            let request = source.by_root(root, missing, exclude, time);
            let answer = tokio::time::timeout(time + ANSWER_GRACE, request).await;
            Done::Answer(root, id, answer.ok())
        });
    }

    fn on_answer(&mut self, root: Root, id: u64, answer: Option<Fetched>) {
        let place = self.place(root);
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        let Some(job) = block.job.as_mut().filter(|job| job.id == id) else {
            return;
        };
        // cl-p2p itself is silent, so the peer, if any, is not known.
        let Some(Fetched { peer, columns }) = answer else {
            job.attempts += 1;
            return self.ask(root);
        };
        let Some(peer) = peer else {
            job.phase = Phase::Retry(Instant::now() + self.limits.retry_every);
            return;
        };
        job.attempts += 1;
        job.peers_tried.push(peer.clone());
        let (slot, deadline) = (block.slot, job.deadline);
        let (mut wanted, have) = (job.wanted.clone(), block.have.clone());
        let commitments = Arc::clone(&block.commitments);
        let (verifier, store) = (Arc::clone(&self.verifier), Arc::clone(&self.store));
        let on_bad = Arc::clone(&self.on_bad_column);
        self.tasks.spawn(async move {
            let mut valid = Vec::new();
            for ssz in columns {
                if Instant::now() >= deadline {
                    break;
                }
                let open = have.missing(&wanted);
                let checked = match check::<E>(root, slot, &commitments, &open, &ssz) {
                    Ok(None) => continue,
                    Ok(Some((index, cells))) => {
                        match verifier.verify_cells(cells, VERIFY_TIME).await {
                            KzgOutcome::Valid => Ok(index),
                            KzgOutcome::Invalid => Err(format!("column {index}: invalid KZG")),
                            KzgOutcome::NoVerdict(why) => {
                                tracing::warn!(index, why, "no KZG verdict for a column");
                                continue;
                            }
                        }
                    }
                    Err(why) => Err(why),
                };
                match checked {
                    Ok(index) => {
                        wanted.remove(&index);
                        valid.push((index, ssz));
                    }
                    Err(why) => on_bad(BadColumn {
                        peer: peer.clone(),
                        block_root: root,
                        why,
                    }),
                }
            }
            write(store, slot, root, Some(id), place, valid).await
        });
    }

    fn on_stored(
        &mut self,
        root: Root,
        id: Option<u64>,
        stored: &[ColumnIndex],
        error: Option<StoreError>,
    ) {
        let Some(block) = self.blocks.get_mut(&root) else {
            return;
        };
        block.have.with(|have| have.extend(stored));
        match &error {
            Some(StoreError::SlotFinalized { .. } | StoreError::RootOrphaned) => {
                block.job = None;
                block.closed = true;
                return self.publish(root, None);
            }
            Some(e) => tracing::warn!(%root, error = %e, "the columns of a block are not stored"),
            None => {}
        }
        if block.slot <= *self.inputs.finalized.borrow() || self.finish_if_complete(root) {
            return;
        }
        let job = self.blocks.get(&root).and_then(|block| block.job.as_ref());
        if id.is_some() && job.map(|job| job.id) == id {
            self.ask(root);
        }
    }

    /// How the columns of `root` are written: the link to the block before it, which the writer
    /// resolves, and the branch they are charged on. Only the head is known to be canonical.
    fn place(&self, root: Root) -> (BlockLink, Branch) {
        let branch = if *self.inputs.head.borrow() == Some(root) {
            Branch::Canonical
        } else {
            Branch::Side
        };
        let mut parent = self.blocks.get(&root).map(|block| block.parent);
        for _ in 0..MAX_LINK_WALK {
            let Some(at) = parent else { break };
            match self.blocks.get(&at) {
                Some(block) if block.commitments.is_empty() => parent = Some(block.parent),
                Some(block) => return (BlockLink::Pending(at.0, block.slot), branch),
                None => {
                    let stored = self.store.reader().slot_of(&at.0).ok().flatten();
                    let link = stored.map_or(BlockLink::Gap, |slot| BlockLink::Pending(at.0, slot));
                    return (link, branch);
                }
            }
        }
        (BlockLink::Gap, branch)
    }
}

/// The column of `ssz` and its cells for cl-verify, if it is a column of the block that is in
/// `open`: the checks of `verify_data_column_sidecar` (`gloas/p2p-interface.md`) with the
/// commitments of the bid. `None` for a column that is not open any more. `Err` says what is wrong.
fn check<E: EthSpec>(
    root: Root,
    slot: Slot,
    commitments: &[KZGCommitment],
    open: &BTreeSet<ColumnIndex>,
    ssz: &[u8],
) -> Result<Option<(ColumnIndex, Vec<KzgCellProof>)>, String> {
    let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(ssz).map_err(|e| format!("{e:?}"))?;
    let index = sidecar.index;
    if sidecar.beacon_block_root != root || sidecar.slot != slot {
        return Err(format!("column {index} names another block or slot"));
    }
    if !open.contains(&index) {
        return Ok(None);
    }
    let (cells, proofs) = (&sidecar.column, &sidecar.kzg_proofs);
    let (n, have) = (commitments.len(), (cells.len(), proofs.len()));
    if have != (n, n) {
        return Err(format!(
            "column {index}: {have:?} cells and proofs, not {n}"
        ));
    }
    let contents = cells.iter().zip(proofs.iter());
    let rows = commitments.iter().zip(contents);
    let rows = rows.map(|(commitment, (cell, proof))| KzgCellProof {
        commitment: commitment.to_vec(),
        cell_index: index,
        cell: cell.to_vec(),
        proof: proof.to_vec(),
    });
    Ok(Some((index, rows.collect())))
}

/// Writes `columns` at the low priority, in transactions of at most 16, off the async threads.
async fn write(
    store: Arc<ColumnWriter>,
    slot: Slot,
    root: Root,
    job: Option<u64>,
    (link, branch): (BlockLink, Branch),
    columns: Vec<(ColumnIndex, Vec<u8>)>,
) -> Done {
    if columns.is_empty() {
        return Done::Stored(root, job, Vec::new(), None);
    }
    let written = tokio::task::spawn_blocking(move || {
        let rows: Vec<_> = columns
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        let written = store.write_block_columns_on(slot, &root.0, link, branch, &rows);
        if let Err(e) = store.settle_pending(slot.saturating_sub(PENDING_LINK_SLOTS)) {
            tracing::warn!(error = %e, "pending column links not settled");
        }
        let mut stored: Vec<_> = rows.iter().map(|column| column.index).collect();
        let error = written.err().map(|failed| {
            stored.truncate(failed.committed.columns);
            failed.error
        });
        (stored, error)
    });
    let (stored, error) = written.await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "a column write failed");
        (Vec::new(), None)
    });
    Done::Stored(root, job, stored, error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{blobs, ClVerify};
    use consensus_types::das::custody_columns;
    use consensus_types::primitives::U256;
    use consensus_types::Minimal;
    use ssz::Encode;

    const ROOT: Root = Root::repeat_byte(7);
    const SLOT: Slot = 9;

    /// A peer with each column of the fixture blobs.
    struct Peer;

    impl ColumnSource for Peer {
        async fn by_root(
            &self,
            root: Root,
            columns: BTreeSet<ColumnIndex>,
            _: Vec<String>,
            _: Duration,
        ) -> Fetched {
            let cell = |blob, i| blobs().cell(blob, i).to_vec().try_into().unwrap();
            let sidecar = |index| DataColumnSidecar::<Minimal> {
                index,
                column: vec![cell(0, index), cell(1, index)].try_into().unwrap(),
                kzg_proofs: vec![blobs().proof(0, index), blobs().proof(1, index)]
                    .try_into()
                    .unwrap(),
                slot: SLOT,
                beacon_block_root: root,
            };
            let columns = columns.into_iter().map(|i| sidecar(i).as_ssz_bytes());
            Fetched {
                peer: Some("peer".into()),
                columns: columns.collect(),
            }
        }
    }

    /// The columns of the 4 custody groups of a node come from a peer, and cl-verify (the real
    /// one, with the pinned trusted setup) checks their proofs. Against other commitments the same
    /// columns are bad, and none is stored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_four_custody_groups_are_fetched_and_verified_by_cl_verify() {
        let custody = BTreeSet::from_iter(custody_columns(U256::MAX, 4).unwrap());
        assert_eq!(custody.len(), 4);
        let served = ClVerify::start();
        let verifier = Arc::new(served.kzg_client().await);
        let mut commitments = blobs().commitments.clone();
        for (want, bad) in [(FetchResult::Complete, 0), (FetchResult::GaveUp, 4)] {
            let dir = tempfile::tempdir().unwrap();
            let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
            let inputs = Inputs {
                custody: watch::channel(custody.clone()).1,
                head: watch::channel(None).1,
                finalized: watch::channel(0).1,
            };
            let (hook, mut found) = mpsc::unbounded_channel();
            let fetch = Fetcher::<Minimal, _, _>::new(
                Arc::new(Peer),
                Arc::clone(&verifier),
                Arc::clone(&store),
                inputs,
                Arc::new(|_| Duration::ZERO),
            )
            .with_limits(FetchLimits {
                max_attempts: 1,
                ..FetchLimits::default()
            })
            .on_bad_column(move |column| hook.send(column).unwrap())
            .spawn();
            fetch.committed(CommittedBlock {
                root: ROOT,
                parent: Root::ZERO,
                slot: SLOT,
                commitments: commitments.iter().copied().collect(),
            });

            let mut results = fetch.results();
            let result = results.wait_for(|results| results.contains_key(&ROOT));
            assert_eq!(result.await.unwrap()[&ROOT], want);
            let stored = store.reader().columns_for_root(&ROOT.0).unwrap();
            assert_eq!(stored.len(), custody.len() - bad);
            for _ in 0..bad {
                assert!(found.recv().await.unwrap().why.contains("invalid KZG"));
            }
            assert!(found.try_recv().is_err());
            commitments.reverse();
        }
    }
}
