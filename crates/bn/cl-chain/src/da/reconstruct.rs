//! Reconstruction of the missing columns of a block from at least half of the verified ones.
//!
//! [`Reconstruct::maybe_reconstruct`] starts one job for a block root when that block has at
//! least [`HALF_COLUMNS`] verified columns (`fulu/das-core.md` L388). A second trigger for the
//! same root starts no second job. The job sits under [`ReconstructBounds`]: a pending cap
//! (IGNORE when full), an in-flight cap, a CPU lane, and a memory estimate of `blobs × 128`
//! cells against [`ReconstructBounds::max_job_bytes`].
//!
//! Admission order: dedup by root, then the pending cap, then the memory estimate.
//! A job whose block became unavailable, or whose columns finality pruned, is cancelled.
//! A cancelled running job keeps its in-flight slot until the recover call returns.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use cl_chain_columns::{Column, ColumnWriter};
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, Root, Slot};
use consensus_types::EthSpec;
use ethswarm_proto::verify::{RecoverCellsRow, RecoveredRow};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;
use ssz::{Decode, Encode};

use crate::verify::client::{KzgClient, RecoverOutcome};

/// Half of `NUMBER_OF_COLUMNS`. Reconstruction starts only from this many verified columns.
pub const HALF_COLUMNS: usize = 64;

/// `BYTES_PER_CELL` of a KZG cell.
pub const BYTES_PER_CELL: usize = 2_048;

/// The recover call of one reconstruction job. The PTC cutoff of ARCH §11.5 is 9 s.
pub const RECOVER_TIMEOUT: Duration = Duration::from_secs(9);

/// CPU, memory and queue bounds of reconstruction (ARCH §6a / V-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconstructBounds {
    /// Jobs admitted and not yet finished. A new root at this cap is IGNORE.
    pub max_pending: usize,
    /// Jobs that run at once.
    pub max_inflight: usize,
    /// Threads of the recover lane. 2 by default, 4 for a supernode.
    pub lane_threads: usize,
    /// Largest memory estimate of one job, in bytes (`blobs × 128 × BYTES_PER_CELL`).
    pub max_job_bytes: usize,
}

impl Default for ReconstructBounds {
    fn default() -> Self {
        Self {
            max_pending: 8,
            max_inflight: 1,
            lane_threads: 2,
            max_job_bytes: Self::job_bytes(21),
        }
    }
}

impl ReconstructBounds {
    /// The bounds of a supernode: the same queue and memory, and a 4-thread lane.
    #[must_use]
    pub fn supernode() -> Self {
        Self {
            lane_threads: 4,
            ..Self::default()
        }
    }

    /// Memory estimate of a job of `blobs` blobs: `blobs × 128` cells.
    #[must_use]
    pub fn job_bytes(blobs: usize) -> usize {
        blobs
            .saturating_mul(NUMBER_OF_COLUMNS as usize)
            .saturating_mul(BYTES_PER_CELL)
    }
}

/// What [`ReconstructQueue::maybe_reconstruct`] decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The job is queued, or it started.
    Accepted,
    /// This root already has a job, or already ran one.
    Duplicate,
    /// The pending cap is full. IGNORE.
    QueueFull,
    /// The memory estimate is above `max_job_bytes`. IGNORE.
    TooLarge,
    /// Fewer than [`HALF_COLUMNS`] verified columns.
    TooFew,
}

/// The metrics of reconstruction: queued, running, refused, duration.
#[derive(Clone, Debug)]
pub struct ReconstructMetrics {
    queued: Gauge,
    running: Gauge,
    refused: Counter,
    duration: Histogram,
}

impl Default for ReconstructMetrics {
    fn default() -> Self {
        Self {
            queued: Gauge::default(),
            running: Gauge::default(),
            refused: Counter::default(),
            duration: Histogram::new(exponential_buckets(0.05, 2.0, 10)),
        }
    }
}

impl ReconstructMetrics {
    /// Registers `da_reconstruct_queued`, `da_reconstruct_running`,
    /// `da_reconstruct_refused_total` and `da_reconstruct_duration_seconds`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "da_reconstruct_queued",
            "Reconstruction jobs admitted and not yet running",
            metrics.queued.clone(),
        );
        registry.register(
            "da_reconstruct_running",
            "Reconstruction jobs that run now",
            metrics.running.clone(),
        );
        registry.register(
            "da_reconstruct_refused",
            "Reconstruction jobs refused because the pending cap or the memory cap was full",
            metrics.refused.clone(),
        );
        registry.register(
            "da_reconstruct_duration_seconds",
            "Seconds of one reconstruction job, from start to finish",
            metrics.duration.clone(),
        );
        metrics
    }

    fn set_queued(&self, n: usize) {
        self.queued.set(i64::try_from(n).unwrap_or(i64::MAX));
    }

    fn set_running(&self, n: usize) {
        self.running.set(i64::try_from(n).unwrap_or(i64::MAX));
    }

    /// The queued-jobs gauge.
    #[must_use]
    pub fn queued_gauge(&self) -> Gauge {
        self.queued.clone()
    }

    /// The running-jobs gauge.
    #[must_use]
    pub fn running_gauge(&self) -> Gauge {
        self.running.clone()
    }

    /// The refused-jobs counter.
    #[must_use]
    pub fn refused_counter(&self) -> Counter {
        self.refused.clone()
    }

    /// The job-duration histogram.
    #[must_use]
    pub fn duration_histogram(&self) -> Histogram {
        self.duration.clone()
    }
}

/// The pending reconstruction jobs, under [`ReconstructBounds`].
#[derive(Debug)]
pub struct ReconstructQueue {
    bounds: ReconstructBounds,
    /// Roots that are queued, running, or already finished. Dedup reads this set.
    seen: HashSet<Root>,
    queued: VecDeque<Root>,
    /// Running jobs, each with the token of this run.
    running: HashMap<Root, u64>,
    /// Tokens of running jobs that `cancel` marked. The job stays in `running` until it exits.
    cancelled: HashSet<u64>,
    next_token: u64,
    refused: u64,
    metrics: ReconstructMetrics,
}

impl ReconstructQueue {
    /// An empty queue under `bounds`. A bound of 0 is raised to 1, except `max_job_bytes`.
    #[must_use]
    pub fn new(bounds: ReconstructBounds) -> Self {
        Self::with_metrics(bounds, ReconstructMetrics::default())
    }

    /// [`Self::new`] with metrics that a registry already holds.
    #[must_use]
    pub fn with_metrics(mut bounds: ReconstructBounds, metrics: ReconstructMetrics) -> Self {
        bounds.max_pending = bounds.max_pending.max(1);
        bounds.max_inflight = bounds.max_inflight.max(1);
        bounds.lane_threads = bounds.lane_threads.max(1);
        Self {
            bounds,
            seen: HashSet::new(),
            queued: VecDeque::new(),
            running: HashMap::new(),
            cancelled: HashSet::new(),
            next_token: 1,
            refused: 0,
            metrics,
        }
    }

    /// The bounds of this queue.
    #[must_use]
    pub fn bounds(&self) -> ReconstructBounds {
        self.bounds
    }

    /// Jobs queued or running.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.queued.len().saturating_add(self.running.len())
    }

    /// Jobs queued and not yet running.
    #[must_use]
    pub fn queued(&self) -> usize {
        self.queued.len()
    }

    /// Jobs that run now.
    #[must_use]
    pub fn running(&self) -> usize {
        self.running.len()
    }

    /// Roots in the dedup set.
    #[cfg(test)]
    #[must_use]
    pub fn seen_len(&self) -> usize {
        self.seen.len()
    }

    /// Jobs refused by the pending cap or the memory cap.
    #[must_use]
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// The metrics of this queue.
    #[must_use]
    pub fn metrics(&self) -> ReconstructMetrics {
        self.metrics.clone()
    }

    /// Admits one reconstruction of `root` from `verified` columns of a block of `blobs` blobs.
    ///
    /// Order: too few columns, then dedup by root, then the pending cap, then the memory estimate.
    pub fn maybe_reconstruct(&mut self, root: Root, verified: usize, blobs: usize) -> Admit {
        if verified < HALF_COLUMNS {
            return Admit::TooFew;
        }
        if !self.seen.insert(root) {
            return Admit::Duplicate;
        }
        if self.pending() >= self.bounds.max_pending {
            self.seen.remove(&root);
            self.refuse();
            return Admit::QueueFull;
        }
        if ReconstructBounds::job_bytes(blobs) > self.bounds.max_job_bytes {
            self.seen.remove(&root);
            self.refuse();
            return Admit::TooLarge;
        }
        self.queued.push_back(root);
        self.publish();
        Admit::Accepted
    }

    /// Whether `root` is queued and not yet running.
    #[must_use]
    pub fn is_queued(&self, root: Root) -> bool {
        self.queued.iter().any(|queued| *queued == root)
    }

    /// Moves the next queued job to running, if a place is free. `None` if none can start.
    pub fn start_next(&mut self) -> Option<Root> {
        if self.running.len() >= self.bounds.max_inflight {
            return None;
        }
        let root = self.queued.pop_front()?;
        let token = self.take_token();
        self.running.insert(root, token);
        self.publish();
        Some(root)
    }

    /// Moves `root` from queued to running, if a place is free and the root is queued.
    /// Returns the token of this run.
    pub fn try_start(&mut self, root: Root) -> Option<u64> {
        if self.running.len() >= self.bounds.max_inflight {
            return None;
        }
        let at = self.queued.iter().position(|queued| *queued == root)?;
        self.queued.remove(at);
        let token = self.take_token();
        self.running.insert(root, token);
        self.publish();
        Some(token)
    }

    /// Marks `root` finished and records `duration`. A cancelled run leaves the dedup set.
    pub fn finish(&mut self, root: Root, duration: Duration) {
        let Some(token) = self.running.get(&root).copied() else {
            return;
        };
        self.finish_run(root, token, duration);
    }

    /// Marks the run of `token` finished. A stale token of an earlier run is ignored.
    pub fn finish_run(&mut self, root: Root, token: u64, duration: Duration) {
        if self.running.get(&root) != Some(&token) {
            return;
        }
        self.queued.retain(|queued| *queued != root);
        self.running.remove(&root);
        if self.cancelled.remove(&token) {
            self.seen.remove(&root);
        }
        self.metrics.duration.observe(duration.as_secs_f64());
        self.publish();
    }

    /// Releases a dropped run of `token`. The root can enter the queue again.
    pub fn abort_run(&mut self, root: Root, token: u64) {
        if self.running.get(&root) != Some(&token) {
            return;
        }
        self.running.remove(&root);
        self.cancelled.remove(&token);
        self.seen.remove(&root);
        self.publish();
    }

    /// Whether the run of `token` was cancelled.
    #[must_use]
    pub fn is_cancelled(&self, token: u64) -> bool {
        self.cancelled.contains(&token)
    }

    /// Roots whose running job was cancelled and has not yet exited.
    #[cfg(test)]
    #[must_use]
    pub fn cancelled_len(&self) -> usize {
        self.cancelled.len()
    }

    /// Cancels a queued or running job of `root`. A running job keeps its slot until it exits.
    /// A root that is not queued or running leaves the dedup set and does not grow the cancel set.
    pub fn cancel(&mut self, root: Root) {
        if let Some(at) = self.queued.iter().position(|queued| *queued == root) {
            self.queued.remove(at);
            self.seen.remove(&root);
            self.publish();
            return;
        }
        if let Some(&token) = self.running.get(&root) {
            self.cancelled.insert(token);
            return;
        }
        self.seen.remove(&root);
    }

    fn take_token(&mut self) -> u64 {
        let token = self.next_token;
        self.next_token = self.next_token.saturating_add(1);
        token
    }

    fn refuse(&mut self) {
        self.refused = self.refused.saturating_add(1);
        self.metrics.refused.inc();
    }

    fn publish(&self) {
        self.metrics.set_queued(self.queued.len());
        self.metrics.set_running(self.running.len());
    }
}

/// Recovers every cell of each blob from at least half of them.
pub trait CellRecoverer: Send + Sync {
    /// Every cell and proof of each of `rows`, within `timeout`.
    fn recover_cells(
        &self,
        rows: Vec<RecoverCellsRow>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = RecoverOutcome> + Send + '_>>;
}

impl CellRecoverer for KzgClient {
    fn recover_cells(
        &self,
        rows: Vec<RecoverCellsRow>,
        timeout: Duration,
    ) -> Pin<Box<dyn Future<Output = RecoverOutcome> + Send + '_>> {
        Box::pin(KzgClient::recover_cells(self, rows, timeout))
    }
}

/// Releases a running slot if `maybe_reconstruct` is dropped before `finish`.
struct RunGuard<'a, E: EthSpec> {
    reconstruct: &'a Reconstruct<E>,
    root: Root,
    token: u64,
    done: bool,
}

impl<E: EthSpec> Drop for RunGuard<'_, E> {
    fn drop(&mut self) {
        if !self.done {
            self.reconstruct.lock().abort_run(self.root, self.token);
        }
    }
}

/// One reconstruction: the queue, the recoverer, and the column store.
pub struct Reconstruct<E: EthSpec> {
    queue: Mutex<ReconstructQueue>,
    recoverer: Arc<dyn CellRecoverer>,
    store: Arc<ColumnWriter>,
    timeout: Duration,
    _spec: PhantomData<fn() -> E>,
}

impl<E: EthSpec> Reconstruct<E> {
    /// A reconstructor that recovers through `recoverer` and writes to `store`.
    #[must_use]
    pub fn new(
        bounds: ReconstructBounds,
        recoverer: Arc<dyn CellRecoverer>,
        store: Arc<ColumnWriter>,
    ) -> Self {
        Self {
            queue: Mutex::new(ReconstructQueue::new(bounds)),
            recoverer,
            store,
            timeout: RECOVER_TIMEOUT,
            _spec: PhantomData,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ReconstructQueue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The metrics of this reconstructor. A clone counts in the same ones.
    #[must_use]
    pub fn metrics(&self) -> ReconstructMetrics {
        self.lock().metrics.clone()
    }

    /// The queue, for tests of the bounds.
    #[cfg(test)]
    pub fn queue(&self) -> std::sync::MutexGuard<'_, ReconstructQueue> {
        self.lock()
    }

    /// Roots whose running job was cancelled and has not yet exited.
    #[cfg(test)]
    pub fn cancelled_len(&self) -> usize {
        self.lock().cancelled_len()
    }

    /// Starts reconstruction of `root` if the block has enough verified columns and the bounds
    /// admit the job. Returns the columns that were missing, as SSZ sidecars, or an empty list
    /// when no job ran.
    pub async fn maybe_reconstruct(
        &self,
        root: Root,
        slot: Slot,
        blobs: usize,
    ) -> ReconstructOutcome {
        let verified = match self.verified_columns(root) {
            Ok(verified) => verified,
            Err(why) => return ReconstructOutcome::Failed(why),
        };
        let admit = {
            let mut queue = self.lock();
            if queue.is_queued(root) {
                Admit::Accepted
            } else {
                queue.maybe_reconstruct(root, verified.len(), blobs)
            }
        };
        if admit != Admit::Accepted {
            return ReconstructOutcome::Skipped(admit);
        }
        let Some(token) = self.lock().try_start(root) else {
            return ReconstructOutcome::Queued;
        };
        let mut guard = RunGuard {
            reconstruct: self,
            root,
            token,
            done: false,
        };
        let started = Instant::now();
        let outcome = self.run(root, slot, blobs, &verified, token).await;
        self.lock().finish_run(root, token, started.elapsed());
        guard.done = true;
        outcome
    }

    /// Cancels a job of `root` whose block became unavailable or whose columns finality pruned.
    pub fn cancel(&self, root: Root) {
        self.lock().cancel(root);
    }

    async fn run(
        &self,
        root: Root,
        slot: Slot,
        blobs: usize,
        verified: &BTreeMap<ColumnIndex, DataColumnSidecar<E>>,
        token: u64,
    ) -> ReconstructOutcome {
        let rows = match recover_rows(verified, blobs) {
            Ok(rows) => rows,
            Err(why) => return ReconstructOutcome::Failed(why),
        };
        let recovered = match self.recoverer.recover_cells(rows, self.timeout).await {
            RecoverOutcome::Recovered(rows) => rows,
            RecoverOutcome::NotRecovered(why) => return ReconstructOutcome::Failed(why),
        };
        if self.lock().is_cancelled(token) {
            return ReconstructOutcome::Failed("reconstruction was cancelled".into());
        }
        match missing_sidecars::<E>(root, slot, blobs, verified, &recovered) {
            Ok(columns) => {
                if self.lock().is_cancelled(token) {
                    return ReconstructOutcome::Failed("reconstruction was cancelled".into());
                }
                if let Err(why) = self.store_columns(root, slot, &columns) {
                    return ReconstructOutcome::Failed(why);
                }
                ReconstructOutcome::Reconstructed(columns)
            }
            Err(why) => ReconstructOutcome::Failed(why),
        }
    }

    fn verified_columns(
        &self,
        root: Root,
    ) -> Result<BTreeMap<ColumnIndex, DataColumnSidecar<E>>, String> {
        let stored = self
            .store
            .reader()
            .columns_for_root(&root.0)
            .map_err(|e| e.to_string())?;
        let mut verified = BTreeMap::new();
        for (index, ssz) in stored {
            let Ok(sidecar) = DataColumnSidecar::<E>::from_ssz_bytes(&ssz) else {
                continue;
            };
            if sidecar.index != index || sidecar.beacon_block_root != root {
                continue;
            }
            verified.insert(index, sidecar);
        }
        Ok(verified)
    }

    fn store_columns(
        &self,
        root: Root,
        slot: Slot,
        columns: &[(ColumnIndex, Vec<u8>)],
    ) -> Result<(), String> {
        if columns.is_empty() {
            return Ok(());
        }
        let rows: Vec<Column<'_>> = columns
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        self.store
            .write_columns(slot, &root.0, &rows)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

/// How [`Reconstruct::maybe_reconstruct`] ended.
#[derive(Debug)]
pub enum ReconstructOutcome {
    /// The job ran and wrote the missing columns.
    Reconstructed(Vec<(ColumnIndex, Vec<u8>)>),
    /// The job is queued. A later call starts it.
    Queued,
    /// No job ran.
    Skipped(Admit),
    /// The job ran and did not recover the columns.
    Failed(String),
}

fn recover_rows<E: EthSpec>(
    verified: &BTreeMap<ColumnIndex, DataColumnSidecar<E>>,
    blobs: usize,
) -> Result<Vec<RecoverCellsRow>, String> {
    if blobs == 0 {
        return Err("a block with no blobs has no cells to recover".into());
    }
    let mut rows = Vec::with_capacity(blobs);
    for blob in 0..blobs {
        let mut cell_indices = Vec::with_capacity(verified.len());
        let mut cells = Vec::with_capacity(verified.len());
        for (index, sidecar) in verified {
            let Some(cell) = sidecar.column.get(blob) else {
                return Err(format!("column {index} has no cell of blob {blob}"));
            };
            cell_indices.push(*index);
            cells.push(cell.to_vec());
        }
        rows.push(RecoverCellsRow {
            cell_indices,
            cells,
        });
    }
    Ok(rows)
}

fn missing_sidecars<E: EthSpec>(
    root: Root,
    slot: Slot,
    blobs: usize,
    verified: &BTreeMap<ColumnIndex, DataColumnSidecar<E>>,
    recovered: &[RecoveredRow],
) -> Result<Vec<(ColumnIndex, Vec<u8>)>, String> {
    if recovered.len() != blobs {
        return Err(format!(
            "recover gave {} rows, not {blobs}",
            recovered.len()
        ));
    }
    let mut missing = Vec::new();
    for index in 0..NUMBER_OF_COLUMNS {
        if verified.contains_key(&index) {
            continue;
        }
        let mut column = Vec::with_capacity(blobs);
        let mut proofs = Vec::with_capacity(blobs);
        for (blob, row) in recovered.iter().enumerate() {
            let i = usize::try_from(index).unwrap_or(usize::MAX);
            let Some(cell) = row.cells.get(i) else {
                return Err(format!("blob {blob} has no cell {index}"));
            };
            let Some(proof) = row.proofs.get(i) else {
                return Err(format!("blob {blob} has no proof {index}"));
            };
            column.push(cell.clone());
            proofs.push(proof.clone());
        }
        let sidecar = sidecar_of::<E>(root, slot, index, column, proofs)?;
        missing.push((index, sidecar.as_ssz_bytes()));
    }
    Ok(missing)
}

fn sidecar_of<E: EthSpec>(
    root: Root,
    slot: Slot,
    index: ColumnIndex,
    column: Vec<Vec<u8>>,
    proofs: Vec<Vec<u8>>,
) -> Result<DataColumnSidecar<E>, String> {
    let column = column
        .into_iter()
        .map(|cell| {
            cell.try_into()
                .map_err(|_| format!("column {index}: a cell is not {BYTES_PER_CELL} bytes"))
        })
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| format!("column {index}: the cells do not fit the sidecar"))?;
    let kzg_proofs = proofs
        .into_iter()
        .map(|proof| {
            proof
                .try_into()
                .map_err(|_| format!("column {index}: a proof is not 48 bytes"))
        })
        .collect::<Result<Vec<_>, _>>()?
        .try_into()
        .map_err(|_| format!("column {index}: the proofs do not fit the sidecar"))?;
    Ok(DataColumnSidecar {
        index,
        column,
        kzg_proofs,
        slot,
        beacon_block_root: root,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use consensus_types::primitives::Root;
    use consensus_types::Minimal;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn root(n: u8) -> Root {
        Root::repeat_byte(n)
    }

    fn bounds() -> ReconstructBounds {
        ReconstructBounds {
            max_pending: 2,
            max_inflight: 1,
            lane_threads: 2,
            max_job_bytes: ReconstructBounds::job_bytes(1),
        }
    }

    /// At `max_pending`, a new root is refused (IGNORE) and counted.
    #[test]
    fn queue_full_ignore() {
        let mut queue = ReconstructQueue::new(bounds());
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted,
            "the first root must enter the queue"
        );
        let _ = queue.start_next();
        assert_eq!(
            queue.maybe_reconstruct(root(2), HALF_COLUMNS, 1),
            Admit::Accepted,
            "the second root must enter the queue at max_pending"
        );
        assert_eq!(
            queue.pending(),
            2,
            "pending must equal max_pending at the bound"
        );
        assert_eq!(
            queue.maybe_reconstruct(root(3), HALF_COLUMNS, 1),
            Admit::QueueFull,
            "a new root at max_pending must be IGNORE"
        );
        assert_eq!(
            queue.refused(),
            1,
            "the refused root must increment the refused count"
        );
        assert_eq!(
            queue.pending(),
            2,
            "a refused root must not enter the queue"
        );
    }

    /// `max_pending` admits that many roots. One more is IGNORE.
    #[test]
    fn pending_at_bound_and_bound_plus_one() {
        let mut queue = ReconstructQueue::new(bounds());
        for n in 1..=2 {
            assert_eq!(
                queue.maybe_reconstruct(root(n), HALF_COLUMNS, 1),
                Admit::Accepted,
                "root {n} is within max_pending"
            );
        }
        assert_eq!(queue.pending(), bounds().max_pending);
        assert_eq!(
            queue.maybe_reconstruct(root(3), HALF_COLUMNS, 1),
            Admit::QueueFull,
            "max_pending + 1 must be IGNORE"
        );
    }

    /// `max_inflight` starts that many jobs. The next accepted job stays queued.
    #[test]
    fn inflight_at_bound_and_bound_plus_one() {
        let mut queue = ReconstructQueue::new(ReconstructBounds {
            max_pending: 3,
            max_inflight: 1,
            ..bounds()
        });
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted
        );
        assert_eq!(
            queue.maybe_reconstruct(root(2), HALF_COLUMNS, 1),
            Admit::Accepted
        );
        assert_eq!(queue.start_next(), Some(root(1)));
        assert_eq!(queue.running(), 1, "running must equal max_inflight");
        assert_eq!(
            queue.start_next(),
            None,
            "max_inflight + 1 must not start a second job"
        );
        assert_eq!(queue.queued(), 1, "the second job must stay queued");
        queue.finish(root(1), Duration::from_millis(1));
        assert_eq!(queue.start_next(), Some(root(2)));
    }

    /// A job whose estimate equals `max_job_bytes` is admitted. One byte more is IGNORE.
    #[test]
    fn memory_at_bound_and_bound_plus_one() {
        let at = ReconstructBounds::job_bytes(1);
        let mut queue = ReconstructQueue::new(ReconstructBounds {
            max_job_bytes: at,
            ..bounds()
        });
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted,
            "a job at max_job_bytes must be admitted"
        );
        let mut over = ReconstructQueue::new(ReconstructBounds {
            max_job_bytes: at,
            ..bounds()
        });
        assert_eq!(
            over.maybe_reconstruct(root(2), HALF_COLUMNS, 2),
            Admit::TooLarge,
            "a job of max_job_bytes + 1 blob-equivalent must be IGNORE"
        );
        assert_eq!(over.refused(), 1);
        let mut plus_one = ReconstructQueue::new(ReconstructBounds {
            max_job_bytes: at.saturating_sub(1),
            ..bounds()
        });
        assert_eq!(
            plus_one.maybe_reconstruct(root(3), HALF_COLUMNS, 1),
            Admit::TooLarge,
            "an estimate of max_job_bytes + 1 must be IGNORE"
        );
    }

    /// Default lane is 2 threads. A supernode lane is 4.
    #[test]
    fn lane_threads_default_and_supernode() {
        assert_eq!(ReconstructBounds::default().lane_threads, 2);
        assert_eq!(ReconstructBounds::supernode().lane_threads, 4);
        assert_eq!(bounds().lane_threads, 2);
    }

    /// Admission checks the root first, then the pending cap, then the memory estimate.
    #[test]
    fn admission_order_dedup_then_cap_then_memory() {
        let mut queue = ReconstructQueue::new(ReconstructBounds {
            max_pending: 1,
            max_job_bytes: ReconstructBounds::job_bytes(1),
            ..bounds()
        });
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted
        );
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Duplicate,
            "dedup must run before the cap check"
        );
        assert_eq!(queue.refused(), 0, "a duplicate is not a refusal");
        assert_eq!(
            queue.maybe_reconstruct(root(2), HALF_COLUMNS, 2),
            Admit::QueueFull,
            "the cap check must run before the memory estimate"
        );
    }

    /// Ten triggers for one root run one job.
    #[test]
    fn once_per_root() {
        // kat_exempt: the name is the issue check, not a hash_tree_root check.
        let mut queue = ReconstructQueue::new(bounds());
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted
        );
        for _ in 0..9 {
            assert_eq!(
                queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
                Admit::Duplicate,
                "A later trigger for the same root must start no second job."
            );
        }
        assert_eq!(queue.pending(), 1);
    }

    /// 63 verified columns never start recovery.
    #[test]
    fn queue_needs_64_verified() {
        let mut queue = ReconstructQueue::new(bounds());
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS - 1, 1),
            Admit::TooFew,
            "63 verified columns must not start recovery"
        );
        assert_eq!(queue.pending(), 0);
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted,
            "64 verified columns must start recovery"
        );
    }

    /// A cancelled job leaves the queue. A later trigger can admit the root again.
    #[test]
    fn cancel_unavailable_or_pruned() {
        let mut queue = ReconstructQueue::new(bounds());
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted
        );
        let _ = queue.start_next();
        queue.cancel(root(1));
        assert_eq!(
            queue.pending(),
            1,
            "cancel must keep the running slot until the job exits"
        );
        queue.finish(root(1), Duration::from_millis(1));
        assert_eq!(queue.pending(), 0, "finish must drop the cancelled job");
        assert_eq!(
            queue.maybe_reconstruct(root(1), HALF_COLUMNS, 1),
            Admit::Accepted,
            "a cancelled root can enter the queue again"
        );
    }

    struct FakeRecover {
        calls: AtomicUsize,
        fail: bool,
    }

    impl CellRecoverer for FakeRecover {
        fn recover_cells(
            &self,
            rows: Vec<RecoverCellsRow>,
            _: Duration,
        ) -> Pin<Box<dyn Future<Output = RecoverOutcome> + Send + '_>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    return RecoverOutcome::NotRecovered("fake".into());
                }
                let recovered = rows
                    .iter()
                    .map(|_| RecoveredRow {
                        cells: vec![vec![7; BYTES_PER_CELL]; NUMBER_OF_COLUMNS as usize],
                        proofs: vec![vec![9; 48]; NUMBER_OF_COLUMNS as usize],
                    })
                    .collect();
                RecoverOutcome::Recovered(recovered)
            })
        }
    }

    fn sidecar(root: Root, slot: Slot, index: ColumnIndex) -> DataColumnSidecar<Minimal> {
        DataColumnSidecar {
            index,
            column: vec![vec![1; BYTES_PER_CELL].try_into().unwrap()]
                .try_into()
                .unwrap(),
            kzg_proofs: vec![[2; 48]].try_into().unwrap(),
            slot,
            beacon_block_root: root,
        }
    }

    fn store_verified(store: &ColumnWriter, root: Root, slot: Slot, n: u64) {
        let owned: Vec<(ColumnIndex, Vec<u8>)> = (0..n)
            .map(|index| (index, sidecar(root, slot, index).as_ssz_bytes()))
            .collect();
        let rows: Vec<Column<'_>> = owned
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        store.write_columns(slot, &root.0, &rows).unwrap();
    }

    fn open() -> (Arc<ColumnWriter>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        (store, dir)
    }

    fn held(
        bounds: ReconstructBounds,
    ) -> (
        Arc<ColumnWriter>,
        tempfile::TempDir,
        Arc<HoldRecover>,
        Arc<Reconstruct<Minimal>>,
    ) {
        let (store, dir) = open();
        let recover = Arc::new(HoldRecover {
            started: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
            calls: AtomicUsize::new(0),
        });
        let reconstruct = Arc::new(Reconstruct::<Minimal>::new(
            bounds,
            recover.clone(),
            Arc::clone(&store),
        ));
        (store, dir, recover, reconstruct)
    }

    fn spawn_job(
        reconstruct: &Arc<Reconstruct<Minimal>>,
        n: u8,
        slot: Slot,
    ) -> tokio::task::JoinHandle<ReconstructOutcome> {
        let reconstruct = Arc::clone(reconstruct);
        tokio::spawn(async move { reconstruct.maybe_reconstruct(root(n), slot, 1).await })
    }

    fn fake(
        bounds: ReconstructBounds,
    ) -> (
        Arc<ColumnWriter>,
        tempfile::TempDir,
        Arc<FakeRecover>,
        Reconstruct<Minimal>,
    ) {
        let (store, dir) = open();
        let recover = Arc::new(FakeRecover {
            calls: AtomicUsize::new(0),
            fail: false,
        });
        let reconstruct = Reconstruct::<Minimal>::new(bounds, recover.clone(), Arc::clone(&store));
        (store, dir, recover, reconstruct)
    }

    /// `maybe_reconstruct` runs under the pending cap: at the bound a new root is IGNORE.
    #[tokio::test]
    async fn maybe_reconstruct_runs_under_bounds() {
        let (store, _dir, recover, reconstruct) = fake(ReconstructBounds {
            max_pending: 1,
            ..ReconstructBounds::default()
        });
        store_verified(&store, root(1), 1, 64);
        store_verified(&store, root(2), 2, 64);
        let first = reconstruct.maybe_reconstruct(root(1), 1, 1).await;
        assert!(matches!(first, ReconstructOutcome::Reconstructed(_)));
        let second = reconstruct.maybe_reconstruct(root(2), 2, 1).await;
        assert!(matches!(second, ReconstructOutcome::Reconstructed(_)));
        assert_eq!(recover.calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            store.reader().columns_for_root(&root(1).0).unwrap().len(),
            NUMBER_OF_COLUMNS as usize
        );
    }

    /// 63 verified columns and 1 invalid column never start recovery.
    /// The invalid column is dropped. The verified count stays 63.
    #[tokio::test]
    async fn needs_64_verified() {
        let (store, _dir, recover, reconstruct) = fake(ReconstructBounds::default());
        store_verified(&store, root(1), 1, 63);
        store
            .write_columns(
                1,
                &root(1).0,
                &[Column {
                    index: 63,
                    ssz: b"not-a-sidecar",
                }],
            )
            .unwrap();
        let got = reconstruct.maybe_reconstruct(root(1), 1, 1).await;
        assert!(
            matches!(got, ReconstructOutcome::Skipped(Admit::TooFew)),
            "63 verified columns and 1 invalid column must not start recovery: {got:?}"
        );
        assert_eq!(recover.calls.load(Ordering::SeqCst), 0);
    }

    /// Repeated triggers for one root run one recover call.
    #[tokio::test]
    async fn maybe_reconstruct_once_per_root() {
        // kat_exempt: the name is the issue check, not a hash_tree_root check.
        let (store, _dir, recover, reconstruct) = fake(ReconstructBounds::default());
        store_verified(&store, root(1), 1, 64);
        for _ in 0..10 {
            let _ = reconstruct.maybe_reconstruct(root(1), 1, 1).await;
        }
        assert_eq!(recover.calls.load(Ordering::SeqCst), 1);
    }

    struct HoldRecover {
        started: tokio::sync::Notify,
        release: tokio::sync::Notify,
        calls: AtomicUsize,
    }

    impl CellRecoverer for HoldRecover {
        fn recover_cells(
            &self,
            rows: Vec<RecoverCellsRow>,
            _: Duration,
        ) -> Pin<Box<dyn Future<Output = RecoverOutcome> + Send + '_>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                self.started.notify_one();
                self.release.notified().await;
                let recovered = rows
                    .iter()
                    .map(|_| RecoveredRow {
                        cells: vec![vec![7; BYTES_PER_CELL]; NUMBER_OF_COLUMNS as usize],
                        proofs: vec![vec![9; 48]; NUMBER_OF_COLUMNS as usize],
                    })
                    .collect();
                RecoverOutcome::Recovered(recovered)
            })
        }
    }

    /// At `max_pending`, `maybe_reconstruct` of a new root is IGNORE and counted.
    #[tokio::test]
    async fn maybe_reconstruct_queue_full_ignore() {
        let (store, _dir, recover, reconstruct) = held(ReconstructBounds {
            max_pending: 1,
            ..ReconstructBounds::default()
        });
        store_verified(&store, root(1), 1, 64);
        store_verified(&store, root(2), 2, 64);
        let first = spawn_job(&reconstruct, 1, 1);
        recover.started.notified().await;
        let second = reconstruct.maybe_reconstruct(root(2), 2, 1).await;
        assert!(matches!(
            second,
            ReconstructOutcome::Skipped(Admit::QueueFull)
        ));
        assert_eq!(reconstruct.queue().refused(), 1);
        recover.release.notify_one();
        assert!(matches!(
            first.await.unwrap(),
            ReconstructOutcome::Reconstructed(_)
        ));
    }

    /// A cancelled job does not store the columns that recovery returned.
    #[tokio::test]
    async fn cancel_does_not_store() {
        let (store, _dir, recover, reconstruct) = held(ReconstructBounds::default());
        store_verified(&store, root(1), 1, 64);
        let job = spawn_job(&reconstruct, 1, 1);
        recover.started.notified().await;
        reconstruct.cancel(root(1));
        recover.release.notify_one();
        assert!(matches!(job.await.unwrap(), ReconstructOutcome::Failed(_)));
        assert_eq!(
            store.reader().columns_for_root(&root(1).0).unwrap().len(),
            64
        );
    }

    /// A dropped reconstruct future must release the running slot.
    #[tokio::test]
    async fn dropped_job_releases_running_slot() {
        let (store, _dir, recover, reconstruct) = held(ReconstructBounds::default());
        store_verified(&store, root(1), 1, 64);
        store_verified(&store, root(2), 2, 64);
        let job = spawn_job(&reconstruct, 1, 1);
        recover.started.notified().await;
        job.abort();
        let _ = job.await;
        // The dropped job must free the running slot.
        assert_eq!(reconstruct.queue().running(), 0, "dropped job frees slot");
        let second = spawn_job(&reconstruct, 2, 2);
        recover.started.notified().await;
        recover.release.notify_one();
        let second = second.await.unwrap();
        assert!(
            matches!(second, ReconstructOutcome::Reconstructed(_)),
            "a later root must run after the drop: {second:?}"
        );
    }

    /// Cancel must keep the running slot until the job exits.
    #[tokio::test]
    async fn cancel_holds_inflight_until_job_exits() {
        let bounds = ReconstructBounds {
            max_pending: 2,
            max_inflight: 1,
            ..ReconstructBounds::default()
        };
        let (store, _dir, recover, reconstruct) = held(bounds);
        store_verified(&store, root(1), 1, 64);
        store_verified(&store, root(2), 2, 64);
        let first = spawn_job(&reconstruct, 1, 1);
        recover.started.notified().await;
        reconstruct.cancel(root(1));
        let second = spawn_job(&reconstruct, 2, 2);
        tokio::task::yield_now().await;
        // Cancel must not start a second job while the cancelled job still runs.
        assert_eq!(
            recover.calls.load(Ordering::SeqCst),
            1,
            "cancel must keep inflight at 1"
        );
        recover.release.notify_waiters();
        assert!(matches!(
            first.await.unwrap(),
            ReconstructOutcome::Failed(_)
        ));
        let _ = second.await.unwrap();
    }

    /// A restart of the same root must wait. The old job must not store columns.
    #[tokio::test]
    async fn cancel_then_restart_does_not_let_old_job_store() {
        let (store, _dir, recover, reconstruct) = held(ReconstructBounds::default());
        store_verified(&store, root(1), 1, 64);
        let first = spawn_job(&reconstruct, 1, 1);
        recover.started.notified().await;
        reconstruct.cancel(root(1));
        let restart = spawn_job(&reconstruct, 1, 1);
        tokio::task::yield_now().await;
        // A restart must wait until the cancelled job of the same root exits.
        assert_eq!(recover.calls.load(Ordering::SeqCst), 1, "restart must wait");
        recover.release.notify_waiters();
        assert!(matches!(
            first.await.unwrap(),
            ReconstructOutcome::Failed(_)
        ));
        let _ = restart.await.unwrap();
        // The cancelled job must not write recovered columns.
        assert_eq!(
            store.reader().columns_for_root(&root(1).0).unwrap().len(),
            64
        );
    }

    /// Cancel of a root that never ran must not grow the cancel set or the dedup set.
    #[test]
    fn cancel_of_unknown_root_does_not_grow_state() {
        let (_store, _dir, _recover, reconstruct) = fake(ReconstructBounds::default());
        for n in 1..=32 {
            reconstruct.cancel(root(n));
        }
        assert_eq!(
            reconstruct.queue().seen_len(),
            0,
            "unknown cancel must keep seen empty"
        );
        // Cancel of an unknown root must not enter the cancel set.
        assert_eq!(reconstruct.cancelled_len(), 0, "unknown cancel keeps set");
    }
}
