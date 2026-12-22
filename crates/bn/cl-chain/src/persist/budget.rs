//! The non-finality disk budget: how much unfinalized data cl-chain keeps while finality
//! stalls, and the free space it never eats into.
//!
//! - **Admission and accounting** are [`store_schema::budget`]'s, re-exported here: the per-kind
//!   counters ([`Kind`]) as `meta` rows written in the transaction of the write they count, and
//!   the decision at the budget ([`decide`], [`Budget::admit`]): over a cap a side-branch write
//!   is IGNOREd, a canonical one admitted up to the canonical headroom. The column writer
//!   (`cl_chain_columns::ColumnWriter::open_with_budget`) enforces it for columns. A core that
//!   [`crate::import::install::arm_core`] starts loads the caller's account and charges epoch
//!   snapshots to states and fork-choice snapshots, payload envelopes to envelopes, and each block
//!   to blocks. A block is never refused: only the floor stops the import. Pending queues call
//!   [`Budget::admit`] when their writers land. Finalized data ([`Branch::Finalized`]) is never
//!   refused and [`Budget::admit`] never charges it; the column writer counts each row above its
//!   watermark, finalized or not, until the watermark passes it. The budget never deletes.
//! - **What it does not bound**: the counters hold value lengths, which undercount the MDBX
//!   pages behind them. The floor is what guards the volume. The caps hold for each env on its
//!   own: the store env and the column env.
//! - **Config** ([`DiskBudget`]): the `[chain.disk_budget]` table of `/etc/ethswarm/cl-chain.toml`
//!   (a table of `[chain]`, cl-chain's own). A missing key is its compiled-in default; an
//!   unknown key, or a per-type cap above the aggregate, fails the start.
//! - **The floor** ([`FloorWatcher`]): `statvfs` of the data directory once per slot
//!   ([`FloorWatcher::run`]) and before any write over the sync threshold
//!   ([`FloorWatcher::before_write`]). Below the reserved floor the [`ImportGate`] closes:
//!   import stops, finalized serving (cl-store, read-only) goes on. It opens again once free
//!   space is the hysteresis above the floor. `statvfs` is behind [`FsStats`], so tests use a
//!   fake. The node runs one ([`crate::node`]).
//! - **Envelopes** ([`keep_envelope`]): every unfinalized one is kept, a finalized one inside
//!   `[max(GLOAS_FORK_EPOCH, current - compute_min_epochs_for_block_requests()), current]`; older
//!   ones are prunable, the anchor's never ([`crate::persist::envelopes`]).
//! - **Metrics** ([`BudgetMetrics`]): `chain_disk_budget_bytes{kind}`,
//!   `chain_disk_budget_cap_bytes{kind}`, each with `kind="aggregate"` for each `env`,
//!   `chain_disk_budget_refusals_total{kind,branch}`,
//!   `chain_disk_budget_reached`, `chain_disk_free_bytes`, `chain_disk_floor_reached`. Reaching
//!   the budget or the floor, and leaving it, is logged once per transition.
//!   `chain_disk_budget_reached` is a latch, not the state of the caps now
//!   ([`Budget::reached`]). [`FreePages`] has `chain_env_free_page_bytes{env}`: what is free in
//!   the files, which `chain_disk_free_bytes` does not show.
//!
//! # Values
//!
//! The crate's `README.md` ("Non-finality disk budget") records them with their reasoning, and
//! says which ones the security review accepted and with what caveats;
//! `tests/fixtures/budget.toml` holds them as a config table.
//!
//! | value | default |
//! |---|---|
//! | aggregate unfinalized | 48 GiB |
//! | columns / states / fc_snapshots / envelopes / pending | 32 GiB / 8 GiB / 512 MiB / 4 GiB / 1 GiB |
//! | item caps | states: the newest 3 snapshots of each of at most 16 live leaves, plus finalized (a prune, not a cap; fixed, no key: [`KEPT_EPOCHS`](crate::persist::state_snapshot::KEPT_EPOCHS)); fc_snapshots: last 2 above finality (finalized is not charged); pending: 4,096, a quarter of them for the canonical chain only |
//! | canonical headroom | 10% over the aggregate |
//! | reserved free floor | max(10 GiB, 5% of the volume), reopening 1 GiB above it |
//! | synchronous `statvfs` | before writes over 16 MiB, else once per slot |

use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cl_chain_columns::ColumnWriter;
use libmdbx::ObjectLength;
use network_config::{window, ChainConfig, ConfigError, ForkName};
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::{ConstGauge, Gauge};
use prometheus_client::metrics::{counter::ConstCounter, MetricType};
use prometheus_client::registry::Registry;
use serde::Deserialize;
use store_schema::env::WriterEnv;
use store_schema::keys::{decode_slot_root_key, slot_root_key, Root};
use store_schema::tables::BLOCKS;
use store_schema::txn::RwTxn;
use store_schema::Error;

pub use store_schema::budget::{
    decide, stored, Branch, Budget, Caps, Decision, Kind, Observer, Usage, KINDS,
};

/// A mebibyte.
pub const MIB: u64 = 1 << 20;
/// A gibibyte.
pub const GIB: u64 = 1 << 30;

/// The `[chain.disk_budget]` table; sizes in MiB. Its default is the values of the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DiskBudget {
    /// All kinds' unfinalized bytes together.
    pub aggregate_mib: u64,
    pub columns_mib: u64,
    pub states_mib: u64,
    pub fc_snapshots_mib: u64,
    pub envelopes_mib: u64,
    pub pending_mib: u64,
    /// Rows in the pending queues.
    pub pending_items: u64,
    /// Of `pending_items`, the share only the canonical chain's rows may take.
    pub pending_canonical_percent: u64,
    /// Fork-choice snapshots kept above finality. At least 1: without one, a restart replays from the
    /// restart base.
    pub fc_snapshots_kept: u64,
    /// How far over the aggregate canonical writes are still admitted.
    pub canonical_headroom_percent: u64,
    /// The reserved free floor is the larger of this and `floor_percent` of the volume.
    pub floor_min_mib: u64,
    pub floor_percent: u64,
    /// The gate opens again this far above the floor.
    pub floor_hysteresis_mib: u64,
    /// A write over this looks at the free space first.
    pub sync_check_over_mib: u64,
}

impl Default for DiskBudget {
    fn default() -> Self {
        Self {
            aggregate_mib: 48 * 1024,
            columns_mib: 32 * 1024,
            states_mib: 8 * 1024,
            fc_snapshots_mib: 512,
            envelopes_mib: 4 * 1024,
            pending_mib: 1024,
            pending_items: 4096,
            pending_canonical_percent: 25,
            fc_snapshots_kept: 2,
            canonical_headroom_percent: 10,
            floor_min_mib: 10 * 1024,
            floor_percent: 5,
            floor_hysteresis_mib: 1024,
            sync_check_over_mib: 16,
        }
    }
}

impl DiskBudget {
    /// Why the table is refused at startup, if it is: a per-type cap above the aggregate, an
    /// aggregate of zero, no fork-choice snapshot, a percentage over 100, or a size over
    /// `u64::MAX` bytes. Names the keys, never the values.
    ///
    /// # Errors
    ///
    /// The first value refused.
    pub fn check(&self) -> Result<(), String> {
        let sizes = [
            ("aggregate_mib", self.aggregate_mib),
            ("columns_mib", self.columns_mib),
            ("states_mib", self.states_mib),
            ("fc_snapshots_mib", self.fc_snapshots_mib),
            ("envelopes_mib", self.envelopes_mib),
            ("pending_mib", self.pending_mib),
            ("floor_min_mib", self.floor_min_mib),
            ("floor_hysteresis_mib", self.floor_hysteresis_mib),
            ("sync_check_over_mib", self.sync_check_over_mib),
        ];
        if let Some((key, _)) = sizes.iter().find(|(_, mib)| mib.checked_mul(MIB).is_none()) {
            return Err(format!("{key} is over u64::MAX bytes"));
        }
        if self.aggregate_mib == 0 {
            return Err("aggregate_mib must be positive".into());
        }
        if self.fc_snapshots_kept == 0 {
            return Err("fc_snapshots_kept must be positive".into());
        }
        if let Some((key, _)) = sizes[1..6]
            .iter()
            .find(|(_, mib)| *mib > self.aggregate_mib)
        {
            return Err(format!("{key} is above aggregate_mib"));
        }
        for (key, percent) in [
            ("floor_percent", self.floor_percent),
            ("pending_canonical_percent", self.pending_canonical_percent),
            (
                "canonical_headroom_percent",
                self.canonical_headroom_percent,
            ),
        ] {
            if percent > 100 {
                return Err(format!("{key} is over 100"));
            }
        }
        Ok(())
    }

    /// The budget's caps, in bytes.
    #[must_use]
    pub fn caps(&self) -> Caps {
        let mut caps = Caps {
            aggregate: self.aggregate_mib.saturating_mul(MIB),
            headroom_percent: self.canonical_headroom_percent,
            ..Caps::unlimited()
        };
        for (kind, mib) in [
            (Kind::Columns, self.columns_mib),
            (Kind::States, self.states_mib),
            (Kind::FcSnapshots, self.fc_snapshots_mib),
            (Kind::Envelopes, self.envelopes_mib),
            (Kind::Pending, self.pending_mib),
        ] {
            caps.bytes[kind as usize] = Some(mib.saturating_mul(MIB));
        }
        caps.items[Kind::Pending as usize] = Some(self.pending_items);
        let kept = u128::from(self.pending_items) * u128::from(self.pending_canonical_percent);
        caps.canonical_items[Kind::Pending as usize] =
            u64::try_from(kept / 100).unwrap_or(u64::MAX);
        caps.items[Kind::FcSnapshots as usize] = Some(self.fc_snapshots_kept);
        caps
    }

    /// The free-space floor, in bytes.
    #[must_use]
    pub fn floor(&self) -> Floor {
        Floor {
            min_bytes: self.floor_min_mib.saturating_mul(MIB),
            percent: self.floor_percent,
            hysteresis_bytes: self.floor_hysteresis_mib.saturating_mul(MIB),
            sync_over_bytes: self.sync_check_over_mib.saturating_mul(MIB),
        }
    }
}

/// The reserved free-space floor ([`DiskBudget::floor`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floor {
    pub min_bytes: u64,
    pub percent: u64,
    pub hysteresis_bytes: u64,
    pub sync_over_bytes: u64,
}

impl Floor {
    /// The floor on a volume of `total` bytes: the larger of the minimum and the percentage.
    #[must_use]
    pub fn bytes(&self, total: u64) -> u64 {
        let share = u128::from(total) * u128::from(self.percent) / 100;
        self.min_bytes.max(u64::try_from(share).unwrap_or(u64::MAX))
    }
}

/// A volume's space, as an unprivileged process may use it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsSpace {
    /// Bytes free to unprivileged users (`f_bavail`).
    pub free: u64,
    /// The volume's size.
    pub total: u64,
}

/// Where the free space comes from: [`Statvfs`], or a test's fake.
pub trait FsStats: Send + Sync + std::fmt::Debug {
    /// The space of the volume `path` is on.
    ///
    /// # Errors
    ///
    /// The call failed.
    fn space(&self, path: &Path) -> io::Result<FsSpace>;
}

/// `statvfs(3)` through rustix.
#[derive(Clone, Copy, Debug, Default)]
pub struct Statvfs;

impl FsStats for Statvfs {
    fn space(&self, path: &Path) -> io::Result<FsSpace> {
        let stat = rustix::fs::statvfs(path)?;
        Ok(FsSpace {
            free: stat.f_bavail.saturating_mul(stat.f_frsize),
            total: stat.f_blocks.saturating_mul(stat.f_frsize),
        })
    }
}

/// Why a write may not go ahead for the floor.
#[derive(Debug, thiserror::Error)]
pub enum FloorError {
    /// The import gate is closed.
    #[error("free space is below the reserved floor: import is stopped")]
    Closed,
    /// The synchronous look at the free space failed.
    #[error("statvfs: {0}")]
    Stats(io::Error),
}

/// What the import core consults before it imports: closed below the floor. Readers never
/// consult it.
#[derive(Debug, Default)]
pub struct ImportGate {
    closed: AtomicBool,
}

impl ImportGate {
    /// Whether import may go on.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    /// `Ok` while the gate is open.
    ///
    /// # Errors
    ///
    /// [`FloorError::Closed`].
    pub fn check(&self) -> Result<(), FloorError> {
        self.is_open().then_some(()).ok_or(FloorError::Closed)
    }
}

/// The free-space floor's watcher: opens and closes its [`ImportGate`].
#[derive(Debug)]
pub struct FloorWatcher {
    dir: PathBuf,
    fs: Box<dyn FsStats>,
    floor: Floor,
    gate: Arc<ImportGate>,
    free: AtomicU64,
    /// The bytes of the parts since the last look of [`Self::before_part`].
    parts: AtomicU64,
}

impl FloorWatcher {
    /// A watcher of the volume of `dir`, its gate open until its first look.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>, fs: Box<dyn FsStats>, floor: Floor) -> Self {
        Self {
            dir: dir.into(),
            fs,
            floor,
            gate: Arc::default(),
            free: AtomicU64::new(0),
            parts: AtomicU64::new(0),
        }
    }

    /// The gate it opens and closes.
    #[must_use]
    pub fn gate(&self) -> Arc<ImportGate> {
        Arc::clone(&self.gate)
    }

    /// The free bytes it last saw.
    #[must_use]
    pub fn free_bytes(&self) -> u64 {
        self.free.load(Ordering::Relaxed)
    }

    /// One look at the free space: the gate closes below the floor and opens at the floor plus
    /// the hysteresis. Whether it is open after the look.
    ///
    /// # Errors
    ///
    /// The look failed: the gate stays as it was.
    pub fn tick(&self) -> io::Result<bool> {
        let space = self.fs.space(&self.dir)?;
        self.free.store(space.free, Ordering::Relaxed);
        let floor = self.floor.bytes(space.total);
        let open = self.gate.is_open();
        let now = if open {
            space.free >= floor
        } else {
            space.free >= floor.saturating_add(self.floor.hysteresis_bytes)
        };
        if now != open {
            self.gate.closed.store(!now, Ordering::Release);
            if now {
                tracing::info!(
                    free = space.free,
                    floor,
                    "disk_floor_reached cleared: import resumes"
                );
            } else {
                tracing::warn!(free = space.free, floor, "disk_floor_reached: import stops");
            }
        }
        Ok(now)
    }

    /// Before a write of `bytes`: over the sync threshold it looks at the free space first;
    /// then the gate must be open.
    ///
    /// It reserves nothing: the look is a snapshot of the free space, from which neither
    /// `bytes` nor other writes under way are taken off. Writes that pass together can go below
    /// the floor by their sum; the next look then closes the gate.
    ///
    /// # Errors
    ///
    /// [`FloorError::Stats`] if that look failed, [`FloorError::Closed`] below the floor.
    pub fn before_write(&self, bytes: u64) -> Result<(), FloorError> {
        if bytes > self.floor.sync_over_bytes {
            self.tick().map_err(FloorError::Stats)?;
        }
        self.gate.check()
    }

    /// [`Self::before_write`] for one part of `bytes` of a long write. It counts the parts together, so
    /// that many small ones do not go below the floor between two looks of [`Self::run`]: at most the
    /// sync threshold goes in before it looks again. One writer calls it.
    ///
    /// # Errors
    ///
    /// Those of [`Self::before_write`].
    pub fn before_part(&self, bytes: u64) -> Result<(), FloorError> {
        let mut parts = self.parts.load(Ordering::Relaxed).saturating_add(bytes);
        if parts > self.floor.sync_over_bytes {
            self.tick().map_err(FloorError::Stats)?;
            parts = bytes;
        }
        self.parts.store(parts, Ordering::Relaxed);
        self.gate.check()
    }

    /// Looks once every `every` (a slot) until the future is dropped. A failed look is logged
    /// and leaves the gate as it was.
    pub async fn run(self: Arc<Self>, every: Duration) {
        let mut ticks = tokio::time::interval(every);
        loop {
            ticks.tick().await;
            if let Err(e) = self.tick() {
                tracing::warn!(error = %e, dir = %self.dir.display(), "statvfs failed");
            }
        }
    }
}

/// The envelope window's inputs ([`keep_envelope`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeWindow {
    /// `GLOAS_FORK_EPOCH`; `u64::MAX` if Gloas is not scheduled.
    pub gloas_fork_epoch: u64,
    /// `compute_min_epochs_for_block_requests()` from Gloas on.
    pub min_epochs: u64,
    pub slots_per_epoch: u64,
    /// The anchor's slot: its envelope is never pruned.
    pub anchor_slot: u64,
}

impl EnvelopeWindow {
    /// The window of `config`.
    ///
    /// # Errors
    ///
    /// A config value it reads is missing or invalid.
    pub fn new(
        config: &ChainConfig,
        slots_per_epoch: u64,
        anchor_slot: u64,
    ) -> Result<Self, ConfigError> {
        let gloas_fork_epoch = config
            .fork_schedule()
            .fork_epoch(ForkName::Gloas)
            .unwrap_or(u64::MAX);
        Ok(Self {
            gloas_fork_epoch,
            min_epochs: window::min_epochs_for_block_requests(config, gloas_fork_epoch)?,
            slots_per_epoch,
            anchor_slot,
        })
    }
}

/// Whether the envelope at `slot` is kept: unfinalized (above `finalized_slot`), the anchor's,
/// or in an epoch from `max(GLOAS_FORK_EPOCH, current_epoch - min_epochs)` on. Any other is
/// prunable by the envelopes table's finality prune.
#[must_use]
pub fn keep_envelope(
    slot: u64,
    finalized_slot: u64,
    current_epoch: u64,
    window: &EnvelopeWindow,
) -> bool {
    let start = window
        .gloas_fork_epoch
        .max(current_epoch.saturating_sub(window.min_epochs));
    slot > finalized_slot
        || slot == window.anchor_slot
        || slot / window.slots_per_epoch.max(1) >= start
}

/// Charges the block `root` at `slot`, of `bytes`, in `txn`, with no decision. Call it before the write
/// of the block: one that is stored has its charge.
///
/// # Errors
///
/// The env's.
pub(crate) fn charge_block(
    txn: &RwTxn<'_>,
    budget: &Budget,
    slot: u64,
    root: &Root,
    bytes: u64,
) -> Result<(), Error> {
    let table = txn.open_table(Some(BLOCKS))?;
    let stored = txn.get::<ObjectLength>(&table, &slot_root_key(slot, root))?;
    if stored.is_none() {
        budget.charge(txn, Kind::Blocks, bytes, 1)?;
    }
    Ok(())
}

/// Sets the counter of `kind` to the rows of `table` above `finalized_slot`. What it was does not
/// matter: a finalized row was charged when it was written, and is not now.
///
/// # Errors
///
/// As [`each_row`].
pub(crate) fn recount(
    txn: &RwTxn<'_>,
    budget: &Budget,
    kind: Kind,
    table: &'static str,
    finalized_slot: u64,
) -> Result<(), Error> {
    let (mut bytes, mut items) = (0u64, 0u64);
    each_row(txn, table, finalized_slot.saturating_add(1), |_, _, len| {
        bytes = bytes.saturating_add(len);
        items += 1;
        ControlFlow::Continue(())
    })?;
    let was = stored(txn, kind)?.unwrap_or_default();
    if (was.bytes, was.items) != (bytes, items) {
        budget.release(txn, kind, was.bytes, was.items)?;
        budget.charge(txn, kind, bytes, items)?;
    }
    Ok(())
}

/// Shows `visit` the slot, the block and the length of each row of `table` from the slot `from` up,
/// until it breaks. The keys of `table` are `slot ‖ root`.
///
/// # Errors
///
/// The env's, or [`Error::Corrupt`] for a key that does not decode.
pub(crate) fn each_row(
    txn: &RwTxn<'_>,
    table: &'static str,
    from: u64,
    mut visit: impl FnMut(u64, Root, u64) -> ControlFlow<()>,
) -> Result<(), Error> {
    let handle = txn.open_table(Some(table))?;
    let mut cursor = txn.cursor(&handle)?;
    let mut next = cursor.set_range::<Vec<u8>, ObjectLength>(&from.to_be_bytes())?;
    while let Some((key, len)) = next {
        let (slot, root) = decode_slot_root_key(&key).ok_or(Error::Corrupt { table })?;
        if visit(slot, root, *len as u64).is_break() {
            break;
        }
        next = cursor.next()?;
    }
    Ok(())
}

/// The budget's and the floor's metrics, read at each scrape ([`Collector`]).
#[derive(Debug)]
pub struct BudgetMetrics {
    budget: Arc<Budget>,
    floor: Option<Arc<FloorWatcher>>,
}

impl BudgetMetrics {
    /// Registers them in `registry`, and logs the budget's transitions.
    pub fn register(
        registry: &mut Registry,
        budget: Arc<Budget>,
        floor: Option<Arc<FloorWatcher>>,
    ) {
        budget.on_transition(Box::new(|reached, kind, branch| {
            let (kind, branch) = (kind.name(), branch.name());
            if reached {
                tracing::warn!(
                    kind,
                    branch,
                    "disk_budget_reached: unfinalized writes ignored"
                );
            } else {
                tracing::info!(kind, branch, "disk_budget_reached cleared");
            }
        }));
        registry.register_collector(Box::new(Self { budget, floor }));
    }
}

/// `chain_env_free_page_bytes{env}`, the free pages in the file of the store env and of the column env.
/// Each look reads the whole list of them, so it is not done at a scrape.
#[derive(Clone, Debug)]
pub struct FreePages {
    store: Arc<WriterEnv>,
    columns: Arc<ColumnWriter>,
    bytes: Family<[(&'static str, &'static str); 1], Gauge<u64, AtomicU64>>,
}

impl FreePages {
    /// Registers the gauge in `registry`. It has no value until the first [`Self::look`].
    #[must_use]
    pub fn register(
        registry: &mut Registry,
        store: Arc<WriterEnv>,
        columns: Arc<ColumnWriter>,
    ) -> Self {
        let bytes = Family::default();
        registry.register(
            "chain_env_free_page_bytes",
            "Free pages in the file of each env, which new rows use before the file grows",
            bytes.clone(),
        );
        Self {
            store,
            columns,
            bytes,
        }
    }

    /// Reads the free pages of both envs. It blocks. A look that fails is logged and keeps the value.
    pub fn look(&self) {
        let store = self.store.free_page_bytes().map_err(|e| e.to_string());
        let columns = self.columns.free_page_bytes().map_err(|e| e.to_string());
        for (env, free) in [("store", store), ("columns", columns)] {
            match free {
                Ok(free) => {
                    self.bytes.get_or_create(&[("env", env)]).set(free);
                }
                Err(error) => tracing::warn!(env, error, "the free pages are not read"),
            }
        }
    }

    /// Looks once every `every` (a slot) until the future is dropped.
    pub async fn run(self, every: Duration) {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let pages = self.clone();
            if let Err(error) = tokio::task::spawn_blocking(move || pages.look()).await {
                tracing::warn!(%error, "the look at the free pages failed");
            }
        }
    }
}

/// One gauge with no label.
fn gauge(encoder: &mut DescriptorEncoder, name: &str, help: &str, value: u64) -> std::fmt::Result {
    ConstGauge::new(value).encode(encoder.encode_descriptor(name, help, None, MetricType::Gauge)?)
}

/// One gauge per label set.
fn gauges(
    encoder: &mut DescriptorEncoder,
    name: &str,
    help: &str,
    series: &[(Vec<(&'static str, &'static str)>, u64)],
) -> std::fmt::Result {
    let mut metric = encoder.encode_descriptor(name, help, None, MetricType::Gauge)?;
    for (labels, value) in series {
        ConstGauge::new(*value).encode(metric.encode_family(labels)?)?;
    }
    Ok(())
}

impl Collector for BudgetMetrics {
    fn encode(&self, mut encoder: DescriptorEncoder) -> std::fmt::Result {
        let budget = &self.budget;
        let caps = budget.caps();
        // The aggregate holds for each env: the column env has the columns, the store env the rest.
        let columns = budget.used(Kind::Columns).bytes;
        let store = (Kind::ALL.iter().filter(|kind| **kind != Kind::Columns))
            .fold(0_u64, |sum, kind| {
                sum.saturating_add(budget.used(*kind).bytes)
            });
        let of_env = |env| vec![("kind", "aggregate"), ("env", env)];
        let mut used = vec![(of_env("store"), store), (of_env("columns"), columns)];
        let mut capped = vec![
            (of_env("store"), caps.aggregate),
            (of_env("columns"), caps.aggregate),
        ];
        let mut refusals = Vec::new();
        for kind in Kind::ALL {
            used.push((vec![("kind", kind.name())], budget.used(kind).bytes));
            if let Some(cap) = caps.bytes[kind as usize] {
                capped.push((vec![("kind", kind.name())], cap));
            }
            for branch in [Branch::Canonical, Branch::Side] {
                let labels = [("kind", kind.name()), ("branch", branch.name())];
                refusals.push((labels, budget.refusals(kind, branch)));
            }
        }
        let e = &mut encoder;
        gauges(
            e,
            "chain_disk_budget_bytes",
            "Unfinalized bytes stored, by kind, and together for each env",
            &used,
        )?;
        gauges(
            e,
            "chain_disk_budget_cap_bytes",
            "Disk budget caps, by kind, and together for each env",
            &capped,
        )?;
        let help = "Unfinalized writes the disk budget ignored, by kind and branch";
        let mut metric = e.encode_descriptor(
            "chain_disk_budget_refusals",
            help,
            None,
            MetricType::Counter,
        )?;
        for (labels, value) in &refusals {
            ConstCounter::new(*value).encode(metric.encode_family(labels)?)?;
        }
        let reached = u64::from(budget.reached());
        gauge(
            e,
            "chain_disk_budget_reached",
            "Latch: 1 from a write the disk budget refused until one of any kind is admitted \
             within the caps",
            reached,
        )?;
        if let Some(floor) = &self.floor {
            let free = floor.free_bytes();
            gauge(
                e,
                "chain_disk_free_bytes",
                "Free bytes on the data volume",
                free,
            )?;
            let closed = u64::from(!floor.gate().is_open());
            gauge(
                e,
                "chain_disk_floor_reached",
                "1 while import is stopped",
                closed,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::ChainCore;
    use crate::persist::verdict_frame::{
        chained, child, clock_at, drive_and, restart, root_at, tip_root,
    };
    use crate::testing::Spec;
    use store_schema::{blocks, txn};
    use tree_hash::TreeHash;

    /// What `blocks` has above `slot`.
    fn blocks_above(env: &WriterEnv, slot: u64) -> Usage {
        let mut usage = Usage::default();
        let txn = txn::begin(env).unwrap();
        each_row(&txn, BLOCKS, slot + 1, |_, _, len| {
            usage.bytes += len;
            usage.items += 1;
            ControlFlow::Continue(())
        })
        .unwrap();
        usage
    }

    fn used(core: &ChainCore<Spec>) -> Usage {
        core.disk_budget_for_test().used(Kind::Blocks)
    }

    /// Each block of an import is charged one time, also if its write comes again. A restart loads the
    /// counter.
    #[test]
    fn an_imported_block_is_charged_one_time() {
        let mut want = Usage::default();
        let chain = drive_and(chained(&[8, 9], false, None), |core, millis, _| {
            let env = core.writer_env_for_test();
            assert_eq!(used(core).items, 2);
            assert_eq!(used(core), blocks_above(&env, 0));
            let config = clock_at(millis, 10);
            let (next, mut post) = child(core, 10, 9, &config);
            core.import_prepared_for_test(&next, &post, 9, None)
                .unwrap();
            want = blocks_above(&env, 0);
            assert_eq!(want.items, 3);
            assert_eq!(used(core), want);
            let root = next.message.tree_hash_root();
            core.keep_for_test(&next, root, &mut post, 9).unwrap();
            assert_eq!(used(core), want);
        });
        assert_eq!(used(&restart(&chain)), want);
    }

    /// The import that moves finality takes the finalized blocks off the counter.
    #[test]
    fn a_finalized_block_leaves_the_counter() {
        let spec = chained(&[8, 9, 16, 17], false, Some((16, 8)));
        drive_and(spec, |core, _, _| {
            let env = core.writer_env_for_test();
            assert_eq!(blocks_above(&env, 0).items, 4);
            assert_eq!(used(core).items, 3);
            assert_eq!(used(core), blocks_above(&env, 8));
        });
    }

    /// With no room in the budget a block is still stored and charged. Then another kind has no room.
    #[test]
    fn the_budget_never_refuses_a_block_and_the_other_kinds_get_less_room() {
        drive_and(chained(&[8, 9], false, None), |core, millis, _| {
            let env = core.writer_env_for_test();
            let before = used(core);
            core.set_disk_budget_for_test(Arc::new(Budget::new(Caps {
                aggregate: before.bytes,
                ..Caps::unlimited()
            })));
            let config = clock_at(millis, 10);
            let (next, post) = child(core, 10, 9, &config);
            core.import_prepared_for_test(&next, &post, 9, None)
                .unwrap();
            assert_eq!(
                root_at(core.fork_choice_store(), 10),
                next.message.tree_hash_root()
            );
            let root = tip_root(core.fork_choice_store());
            let seen = env.begin_ro_txn().unwrap();
            assert!(blocks::stored(&seen, &root.0).unwrap().is_some());
            drop(seen);
            let budget = core.disk_budget_for_test();
            assert!(budget.used(Kind::Blocks).bytes > before.bytes);
            for branch in [Branch::Canonical, Branch::Side] {
                assert_eq!(budget.refusals(Kind::Blocks, branch), 0);
                let txn = txn::begin(&env).unwrap();
                let states = budget.admit(&txn, Kind::States, branch, 1, 1).unwrap();
                assert_eq!(states, Decision::Ignore, "{branch:?}");
            }
        });
    }

    /// The run config and the compiled-in defaults are the ARCH §7a values. CI fails if they differ.
    #[test]
    fn values_match_arch() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let readme = std::fs::read_to_string(root.join("README.md")).expect("cl-chain README");
        let section = readme
            .split_once("## Non-finality disk budget")
            .expect("the README has the ARCH section")
            .1
            .split("\n## ")
            .next()
            .expect("the section ends");
        let fixture = std::fs::read_to_string(root.join("tests/fixtures/budget.toml"))
            .expect("the budget fixture");
        let run = std::fs::read_to_string(root.join("../../../testing/kurtosis/arch-7a.toml"))
            .expect("the ARCH §7a run config");
        let recorded = table_u64(&fixture);
        let config = table_u64(&run);
        let default = DiskBudget::default();
        let fields = [
            ("aggregate_mib", default.aggregate_mib),
            ("columns_mib", default.columns_mib),
            ("states_mib", default.states_mib),
            ("fc_snapshots_mib", default.fc_snapshots_mib),
            ("envelopes_mib", default.envelopes_mib),
            ("pending_mib", default.pending_mib),
            ("pending_items", default.pending_items),
            (
                "pending_canonical_percent",
                default.pending_canonical_percent,
            ),
            ("fc_snapshots_kept", default.fc_snapshots_kept),
            (
                "canonical_headroom_percent",
                default.canonical_headroom_percent,
            ),
            ("floor_min_mib", default.floor_min_mib),
            ("floor_percent", default.floor_percent),
            ("floor_hysteresis_mib", default.floor_hysteresis_mib),
            ("sync_check_over_mib", default.sync_check_over_mib),
        ];
        for (key, value) in fields {
            assert_eq!(
                recorded.get(key),
                Some(&value),
                "the fixture differs on {key}"
            );
            assert_eq!(
                config.get(key),
                Some(&value),
                "the run config differs on {key}"
            );
        }
        for needle in [
            "48 GiB", "32 GiB", "8 GiB", "512 MiB", "4 GiB", "1 GiB", "10 GiB", "5%",
        ] {
            assert!(section.contains(needle), "ARCH §7a names {needle}");
        }
        let commit = run
            .lines()
            .find_map(|line| line.strip_prefix("arch_7a_commit = "))
            .map(|raw| raw.trim().trim_matches('"'))
            .expect("the run config cites the ARCH §7a commit");
        assert_eq!(
            commit, "99dff6b4272b905dfcfe6c104f6b9bf7938701ed",
            "the run config cites the ARCH §7a commit"
        );
        assert!(run.contains("ARCH §7a"), "the run config cites ARCH §7a");
    }

    /// Import charges states, fork-choice snapshots and envelopes. Finality takes finalized
    /// blocks off the counter. Column rows leave the columns counter when the watermark passes
    /// them.
    #[test]
    fn snapshot_and_envelope_writes_are_charged_until_finality() {
        drive_and(chained(&[8, 9, 16], false, None), |core, _, _| {
            let budget = core.disk_budget_for_test();
            assert!(
                budget.used(Kind::States).items > 0,
                "an epoch snapshot is charged"
            );
            assert!(
                budget.used(Kind::FcSnapshots).items > 0,
                "a fork-choice snapshot above finality is charged"
            );
            assert!(
                budget.used(Kind::Envelopes).items > 0,
                "an envelope above finality is charged"
            );
        });
        drive_and(
            chained(&[8, 9, 16, 17], false, Some((16, 8))),
            |core, _, _| {
                let budget = core.disk_budget_for_test();
                assert_eq!(
                    budget.used(Kind::Blocks).items,
                    3,
                    "blocks at and below the finalized slot leave the counter"
                );
                assert!(
                    budget.used(Kind::Envelopes).items > 0,
                    "an unfinalized envelope stays charged"
                );
            },
        );
    }

    fn table_u64(text: &str) -> std::collections::BTreeMap<String, u64> {
        let mut values = std::collections::BTreeMap::new();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some((key, raw)) = line.split_once('=') else {
                continue;
            };
            if let Ok(value) = raw.trim().parse::<u64>() {
                values.insert(key.trim().to_owned(), value);
            }
        }
        values
    }

    /// A commit that fails leaves no charge. The counter of the columns, which are in another env, stays.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_failed_import_leaves_the_counters() {
        drive_and(chained(&[8, 9], false, None), |core, millis, _| {
            let before = used(core);
            let columns = Usage { bytes: 7, items: 1 };
            core.disk_budget_for_test().set(Kind::Columns, columns);
            core.fail_before_commit(|| true);
            let config = clock_at(millis, 10);
            let (next, post) = child(core, 10, 9, &config);
            core.import_prepared_for_test(&next, &post, 9, None)
                .unwrap_err();
            assert_eq!(used(core), before);
            let budget = core.disk_budget_for_test();
            assert_eq!(budget.used(Kind::Columns), columns);
        });
    }
}
