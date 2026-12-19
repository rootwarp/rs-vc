//! Restore fork choice from the newest snapshot that still checks out.
//!
//! The walk is newest `fc_snapshot` row, then the older rows, then the anchor store the
//! caller already built. A bad hash, a bad length, a parent walk that misses its anchor, a
//! finalized block that does not descend from that anchor, an anchor that does not descend
//! from the operator anchor, a missing block body, a missing state, or a corrupt state skips
//! that row and counts one fallback. A corrupt state also counts in its own alert counter: its
//! root is checked against the root it was stored under. A database error, a tick that fails, a
//! recorded import that will not replay, or no durable anchor fails the startup.
//!
//! No usable row still replays `import.log` onto that anchor store and ticks it to the wall
//! clock. [`restore_latest`] returns no store for that case. The caller runs `catch_up`.
//!
//! The snapshot has no block bodies and no states. Those come from `blocks`, from the
//! snappy `states` rows, and from the durable anchor when that anchor is still the
//! snapshot's anchor. Only a block that opens an epoch has a `states` row. The state of another
//! block is rebuilt: the stored blocks after the nearest row are replayed on it. The anchor, the
//! justified block, the parent of each replayed import, the head, and each block of the newest
//! three epochs of the snapshot get a state that way. With normal finality these are all its
//! blocks. A chain that does not finalize has older ones, and they stay without a state.
//!
//! A replay asks no cl-verify and waits for none. An invalid deposit signature does not make a block
//! invalid, so the replay skips the same deposits as the live import: it reads the verdicts that the
//! import stored with its block. The state root of a block proves them.
//!
//! The replay reads no envelope ([`crate::persist::envelopes`] stores them). A later `import.log`
//! frame records the payload verdict. `Valid` and
//! `Optimistic` both mark the payload verified, and the notes say which verdict it was. The anchor
//! payload can have no frame: a recorded import on it makes it `Optimistic`. The
//! proposer boost in the bytes is dropped. The clock is applied before replay, so a block after
//! the wall clock is an error, and again after.

use std::cell::Cell;
use std::fmt::Display;

use consensus_types::forked::SignedBeaconBlock as ForkedBlock;
use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Epoch, Hash32, Root, Slot};
use consensus_types::ForkSchedule;
use fork_choice::persist;
use fork_choice::{
    get_current_slot, get_head, insert_verified_payload, is_parent_node_full, is_payload_verified,
    on_block, on_tick, StateProvider, Store,
};
use network_config::ChainConfig;
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::{counter::ConstCounter, gauge::ConstGauge, MetricType};
use prometheus_client::registry::Registry as Metrics;
use state_transition::caches::TransitionCaches;
use state_transition::per_epoch::pending_deposit_signature_sets;
use state_transition::per_slot::process_slots_with;
use state_transition::{
    state_transition_with, BackendError, BlsContext, Preset, SignatureBackend, SignatureSet,
    SignerRef, StfError,
};
use store_schema::env::WriterEnv;
use store_schema::keys::{decode_epoch_key, epoch_state_key};
use store_schema::tables::{FC_SNAPSHOT, STATES};
use store_schema::txn::ReadTxn;
use tree_hash::TreeHash;

use crate::import::block::Aggregator;
use crate::persist::deposit_verdicts;
use crate::persist::durable::{Base, ElStatus, FileSet};
use crate::persist::state_snapshot::{self, DecodeError};

/// What startup should do with the anchor store.
#[derive(Debug)]
#[must_use]
pub struct Outcome<E: Preset> {
    /// `None` keeps the anchor store. The caller then runs `catch_up` on it.
    pub store: Option<Store<E>>,
    /// The gauges and the fallback counter.
    pub stats: RestoreStats,
    /// Payload verdicts replayed with the store. Empty when [`Self::store`] is `None`:
    /// `catch_up` returns those itself.
    pub(crate) payloads: Vec<PayloadNote>,
}

/// One payload verdict to record on the chain core. `hash` is the bid block hash.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PayloadNote {
    /// The payload `block_hash`.
    pub hash: Hash32,
    /// The payload `parent_block_hash`.
    pub parent: Hash32,
    /// `Optimistic` when the verdict was `SYNCING` or `ACCEPTED`.
    pub optimistic: bool,
}

/// Replay onto the anchor store when no snapshot was used.
#[derive(Debug)]
pub(crate) struct CaughtUp {
    /// The first replayed slot.
    pub replayed_from: Option<u64>,
    /// The last replayed slot.
    pub replayed_to: Option<u64>,
    /// Payload verdicts applied to `store`.
    pub payloads: Vec<PayloadNote>,
}

/// `chain_fc_restore_*`. Epoch 0 is a real snapshot, so a missing epoch stays unset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreStats {
    /// The epoch of the row that was used.
    pub snapshot_epoch: Option<u64>,
    /// The first replayed slot, or the snapshot tip when nothing was replayed.
    pub replayed_from_slot: Option<u64>,
    /// The last replayed slot, or the snapshot tip when nothing was replayed.
    pub replayed_to_slot: Option<u64>,
    /// Rows skipped before the one that was used, or every row when none was.
    pub fallbacks: u64,
    /// The [`Self::fallbacks`] whose cause was a corrupt stored state. Any is worth an alert.
    pub corrupt_states: u64,
}

impl RestoreStats {
    /// Registers the gauges and the fallback counter. The values are this copy.
    pub fn register(self, registry: &mut Metrics) {
        registry.register_collector(Box::new(self));
    }
}

/// Why a snapshot that decoded could not be applied, or the disk could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The env rejected a read.
    #[error(transparent)]
    Store(#[from] store_schema::Error),
    /// The durable anchor or `import.log` could not be read.
    #[error(transparent)]
    Files(#[from] crate::persist::durable::Error),
    /// A recorded import after the snapshot did not apply.
    #[error("replay: {0}")]
    Replay(String),
    /// The clock did not apply after a snapshot was accepted.
    #[error("tick: {0}")]
    Tick(String),
    /// The durable file set has no anchor.
    #[error("no durable anchor")]
    NoAnchor,
}

/// The newest snapshot that checks out, with imports after it replayed to `now_ms`.
///
/// `now_ms` is Unix milliseconds. The store clock does not move backward. No snapshot
/// rows, and every row failing its checks, returns [`Outcome::store`] `None`. `progress` runs at
/// each read of a block or of a state, so it stops when the restore hangs. The caller
/// replays the anchor store with `catch_up`. No durable anchor is [`Error::NoAnchor`].
///
/// # Errors
///
/// A database or file error, a tick failure, a replay failure, or no durable anchor. A row
/// that does not check out is a fallback, not an error.
pub fn restore_latest<E: Preset>(
    env: &WriterEnv,
    files: &mut FileSet,
    schedule: &ForkSchedule,
    config: &ChainConfig,
    now_ms: u64,
    progress: &dyn Fn(),
) -> Result<Outcome<E>, Error> {
    let Some(base) = files.current_base()? else {
        return Err(Error::NoAnchor);
    };
    let rows = snapshot_rows(env)?;
    if rows.is_empty() {
        return Ok(Outcome {
            store: None,
            stats: RestoreStats::default(),
            payloads: Vec::new(),
        });
    }
    let mut fallbacks = 0u64;
    let mut corrupt_states = 0u64;
    let txn = env.begin_ro_txn()?;
    let disk = Disk {
        txn: &txn,
        schedule,
        config,
        base: Some(&base),
        progress,
    };
    for (epoch, bytes) in rows {
        match apply_snapshot::<E, _>(&disk, files, now_ms, &base, &bytes) {
            Err(Refusal::Startup(err)) => return Err(err),
            Err(Refusal::Unusable | Refusal::NotReplayed(_)) => {
                fallbacks = fallbacks.saturating_add(1);
            }
            Err(Refusal::CorruptState(err)) => {
                tracing::error!(epoch, %err, "fork-choice snapshot skipped: corrupt state");
                fallbacks = fallbacks.saturating_add(1);
                corrupt_states = corrupt_states.saturating_add(1);
            }
            Ok(done) => {
                return Ok(Outcome {
                    store: Some(done.store),
                    stats: RestoreStats {
                        snapshot_epoch: Some(epoch),
                        replayed_from_slot: Some(
                            done.replayed.first().copied().unwrap_or(done.tip),
                        ),
                        replayed_to_slot: Some(done.replayed.last().copied().unwrap_or(done.tip)),
                        fallbacks,
                        corrupt_states,
                    },
                    payloads: done.payloads,
                });
            }
        }
    }
    Ok(Outcome {
        store: None,
        stats: RestoreStats {
            fallbacks,
            corrupt_states,
            ..RestoreStats::default()
        },
        payloads: Vec::new(),
    })
}

/// Replays `import.log` onto `store` and ticks it to `now_ms`. `store` is the anchor store.
///
/// # Errors
///
/// A database or file error, a tick failure, or a replay failure.
pub(crate) fn catch_up<E: Preset>(
    env: &WriterEnv,
    files: &mut FileSet,
    schedule: &ForkSchedule,
    config: &ChainConfig,
    store: &mut Store<E>,
    now_ms: u64,
    progress: &dyn Fn(),
) -> Result<CaughtUp, Error> {
    let tip = tip_slot(store);
    let now = now_ms.max(store.time_ms());
    let txn = env.begin_ro_txn()?;
    let disk = Disk {
        txn: &txn,
        schedule,
        config,
        base: None,
        progress,
    };
    let (replayed, payloads) =
        tick_and_replay(&disk, store, files, now, tip).map_err(|refusal| match refusal {
            Refusal::Startup(err) => err,
            Refusal::CorruptState(err) => Error::Replay(err.to_string()),
            Refusal::Unusable => Error::Replay("a block has no state".into()),
            Refusal::NotReplayed(why) => Error::Replay(why),
        })?;
    Ok(CaughtUp {
        replayed_from: replayed.first().copied(),
        replayed_to: replayed.last().copied(),
        payloads,
    })
}

fn descends<E: Preset>(store: &Store<E>, mut current: Root, ancestor: Root) -> bool {
    let mut slot = u64::MAX;
    loop {
        let Some(block) = store.block(current) else {
            return false;
        };
        if block.slot >= slot {
            return false;
        }
        slot = block.slot;
        if current == ancestor {
            return true;
        }
        current = block.parent_root;
    }
}

/// `current` descends from the anchor `operator`. Each block of the walk is a step: the walk gets longer
/// with the age of the node.
fn from_operator<E: Preset>(
    disk: &Disk<'_, impl ReadTxn>,
    store: &Store<E>,
    mut current: Root,
    operator: Root,
) -> Result<bool, Error> {
    let mut slot = u64::MAX;
    loop {
        if current == operator {
            return Ok(true);
        }
        (disk.progress)();
        let next = match store.block(current) {
            Some(block) => Some((block.parent_root, block.slot)),
            None => store_schema::blocks::stored(disk.txn, &current.0)?
                .map(|row| (Root::from(row.parent), row.slot)),
        };
        let Some((parent, at)) = next else {
            return Ok(false);
        };
        if at >= slot {
            return Ok(false);
        }
        slot = at;
        current = parent;
    }
}

struct Done<E: Preset> {
    store: Store<E>,
    replayed: Vec<u64>,
    tip: u64,
    payloads: Vec<PayloadNote>,
}

/// Why one snapshot was not restored. Only [`Refusal::Startup`] stops the walk.
enum Refusal {
    /// A check failed, or a block or a state is not stored.
    Unusable,
    /// A stored block did not replay. Why, which is in the log.
    NotReplayed(String),
    /// A stored state did not decode to its root.
    CorruptState(DecodeError),
    /// The startup fails.
    Startup(Error),
}

impl<T: Into<Error>> From<T> for Refusal {
    fn from(err: T) -> Self {
        Self::Startup(err.into())
    }
}

fn apply_snapshot<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    files: &mut FileSet,
    now_ms: u64,
    base: &Base,
    bytes: &[u8],
) -> Result<Done<E>, Refusal> {
    let mut store = persist::decode_snapshot::<E>(bytes).map_err(|_| Refusal::Unusable)?;
    let anchor = store.anchor_root();
    if !descends(&store, store.finalized_checkpoint().root, anchor)
        || persist::check_ancestry(&store).is_err()
        || !from_operator(disk, &store, anchor, Root::from(base.anchor.root))?
    {
        return Err(Refusal::Unusable);
    }
    install_bodies(disk, &mut store)?;
    install_states(disk, &mut store)?;
    persist::rebuild_indexes(&mut store).map_err(|_| Refusal::Unusable)?;
    persist::clear_proposer_boost(&mut store);
    let tip = tip_slot(&store);
    let now = now_ms.max(store.time_ms());
    let (replayed, payloads) = tick_and_replay(disk, &mut store, files, now, tip)?;
    let head = get_head(&store).map_err(|_| Refusal::Unusable)?.root;
    disk.ensure_state(&mut store, head)?;
    Ok(Done {
        store,
        replayed,
        tip,
        payloads,
    })
}

fn snapshot_rows(env: &WriterEnv) -> Result<Vec<(u64, Vec<u8>)>, Error> {
    let txn = env.begin_ro_txn()?;
    let table = txn
        .open_table(Some(FC_SNAPSHOT))
        .map_err(store_schema::Error::from)?;
    let mut rows = Vec::new();
    for row in txn
        .cursor(&table)
        .map_err(store_schema::Error::from)?
        .iter::<Vec<u8>, Vec<u8>>()
    {
        let (key, value) = row.map_err(store_schema::Error::from)?;
        let epoch =
            decode_epoch_key(&key).ok_or(store_schema::Error::Corrupt { table: FC_SNAPSHOT })?;
        rows.push((epoch, value));
    }
    rows.sort_by_key(|left| std::cmp::Reverse(left.0));
    Ok(rows)
}

/// Where the bodies and the states of a snapshot come from.
struct Disk<'a, T> {
    txn: &'a T,
    schedule: &'a ForkSchedule,
    config: &'a ChainConfig,
    /// The restart base: its state is a file, not a `states` row.
    base: Option<&'a Base>,
    /// Told of each read.
    progress: &'a dyn Fn(),
}

impl<T: ReadTxn> Disk<'_, T> {
    /// A block that is not stored, or is not a Gloas block, makes the snapshot unusable.
    fn block<E: Preset>(&self, root: Root) -> Result<SignedBeaconBlock<E>, Refusal> {
        (self.progress)();
        let stored = store_schema::blocks::stored(self.txn, &root.0)?.ok_or(Refusal::Unusable)?;
        match ForkedBlock::<E>::from_ssz_bytes_by_slot(&stored.ssz, self.schedule) {
            Ok(ForkedBlock::Gloas(signed)) => Ok(signed),
            _ => Err(Refusal::Unusable),
        }
    }

    /// The post-state of `block` from the restart base or from its `states` row, if it has one.
    fn state<E: Preset>(
        &self,
        root: Root,
        block: &BeaconBlock<E>,
    ) -> Result<Option<BeaconState<E>>, Refusal> {
        (self.progress)();
        let state_root = &block.state_root.0;
        if let Some(base) = self.base.filter(|base| base.root == root.0) {
            return state_snapshot::decode_ssz(state_root, &base.state)
                .map(Some)
                .map_err(Refusal::CorruptState);
        }
        let table = self
            .txn
            .open_table(Some(STATES))
            .map_err(store_schema::Error::from)?;
        let key = epoch_state_key(E::epoch_at_slot(block.slot), state_root);
        self.txn
            .get::<Vec<u8>>(&table, &key)
            .map_err(store_schema::Error::from)?
            .map(|value| state_snapshot::decode(state_root, &value))
            .transpose()
            .map_err(Refusal::CorruptState)
    }

    /// The post-state of block `root`: the one it has, or the one of its nearest ancestor that
    /// has one, with the stored blocks after it replayed. The transition checks each
    /// `block.state_root`. The ancestor can be below the anchor of `store`.
    fn rebuilt_state<E: Preset>(
        &self,
        store: &Store<E>,
        root: Root,
    ) -> Result<BeaconState<E>, Refusal> {
        // Roots only: without a near row the walk is long, and a body is large.
        let mut path = Vec::new();
        let mut at = root;
        let mut below = u64::MAX;
        let mut state = loop {
            if let Some(state) = store.block_state(at) {
                break state.clone();
            }
            let block = self.block::<E>(at)?.message;
            if block.slot >= below {
                return Err(Refusal::Unusable);
            }
            if let Some(state) = self.state(at, &block)? {
                break state;
            }
            below = block.slot;
            path.push(at);
            at = block.parent_root;
        };
        for root in path.into_iter().rev() {
            let block = self.block(root)?;
            let deposits = Stored::new(self.txn);
            transition(self.config, &deposits, &mut state, &block)
                .map_err(|err| deposits.not_replayed(block.message.slot, root, &err))?;
        }
        Ok(state)
    }

    /// Installs the rebuilt state of block `root` when it has none. A block that is not in `store`
    /// is refused before the disk is read.
    fn ensure_state<E: Preset>(&self, store: &mut Store<E>, root: Root) -> Result<(), Refusal> {
        if store.block_state(root).is_some() {
            return Ok(());
        }
        if store.block(root).is_none() {
            return Err(Refusal::Unusable);
        }
        let state = self.rebuilt_state(store, root)?;
        persist::install_block_state(store, root, state).map_err(|_| Refusal::Unusable)
    }

    /// Keeps the state of the justified checkpoint of `store`, which `get_head` reads, and the
    /// post-state of its block. Each step that can move the checkpoint needs it: `on_tick` and
    /// `on_block` do not make the state.
    fn keep_justified<E: Preset>(&self, store: &mut Store<E>) -> Result<(), Refusal> {
        let justified = store.justified_checkpoint().clone();
        if store.checkpoint_state(&justified).is_some() {
            return Ok(());
        }
        self.ensure_state(store, justified.root)?;
        let state = self.checkpoint_state(store, &justified)?;
        persist::install_checkpoint_state(store, justified.epoch, justified.root, state);
        Ok(())
    }

    /// The state of the block of `checkpoint` at the first slot of its epoch.
    ///
    /// The epoch boundary asks if the deposits of new keys are valid ([`Stored`]), and no state root
    /// covers this state. So with such a deposit, a stored block after the boundary must replay to
    /// its own state root on the result. Without such a block the state is refused.
    fn checkpoint_state<E: Preset>(
        &self,
        store: &Store<E>,
        checkpoint: &Checkpoint,
    ) -> Result<BeaconState<E>, Refusal> {
        let before = store
            .block_state(checkpoint.root)
            .ok_or(Refusal::Unusable)?;
        let mut state = before.clone();
        let start = E::start_slot_at_epoch(checkpoint.epoch);
        if state.slot >= start {
            return Ok(state);
        }
        let version = self.config.genesis_fork_version();
        let proof = if pending_deposit_signature_sets(&state, start, version).is_empty() {
            None
        } else {
            Some(child_after(store, checkpoint.root, start).ok_or(Refusal::Unusable)?)
        };
        let deposits = Stored::new(self.txn);
        run_with(self.config, &deposits, |bls| {
            process_slots_with(&mut state, start, bls, &mut TransitionCaches::default())
        })
        .map_err(|err| deposits.not_replayed(start, checkpoint.root, &err))?;
        if let Some(child) = proof {
            let block = self.block(child)?;
            transition(self.config, &deposits, &mut state.clone(), &block)
                .map_err(|err| deposits.not_replayed(block.message.slot, child, &err))?;
        }
        Ok(state)
    }
}

/// The child of block `root` after slot `start`, of the lowest slot and then of the lowest root.
fn child_after<E: Preset>(store: &Store<E>, root: Root, start: Slot) -> Option<Root> {
    store
        .block_roots()
        .filter_map(|child| store.block(child).map(|block| (block, child)))
        .filter(|(block, _)| block.parent_root == root && block.slot > start)
        .map(|(block, child)| (block.slot, child))
        .min()
        .map(|(_, child)| child)
}

fn install_bodies<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    store: &mut Store<E>,
) -> Result<(), Refusal> {
    let roots: Vec<Root> = store.block_roots().collect();
    for root in roots {
        let signed = disk.block(root)?;
        persist::install_block(store, root, signed.message).map_err(|_| Refusal::Unusable)?;
    }
    Ok(())
}

/// Installs each stored state of the snapshot's blocks, then rebuilds the ones that the restored
/// store reads and that have no row.
fn install_states<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    store: &mut Store<E>,
) -> Result<(), Refusal> {
    let mut blocks: Vec<(Slot, Root)> = store
        .block_roots()
        .filter_map(|root| store.block(root).map(|block| (block.slot, root)))
        .collect();
    blocks.sort_unstable();
    for (_, root) in &blocks {
        let Some(block) = store.block(*root) else {
            continue;
        };
        if let Some(state) = disk.state(*root, block)? {
            persist::install_block_state(store, *root, state).map_err(|_| Refusal::Unusable)?;
        }
    }
    disk.ensure_state(store, store.anchor_root())?;
    let newest = blocks.last().map_or(0, |(slot, _)| E::epoch_at_slot(*slot));
    let mut without = 0u64;
    for (slot, root) in blocks {
        match newest - E::epoch_at_slot(slot) {
            // `get_head` reads the state of a leaf of the current epoch, and the imports to
            // replay build on this epoch.
            0 => disk.ensure_state(store, root)?,
            // A later import can build on these. With finality they are all the other blocks.
            // Without it there is no bound on the older ones. A missing row is not walked past.
            1 | 2 if has_parent_state(store, root) => match disk.ensure_state(store, root) {
                Err(Refusal::Unusable | Refusal::NotReplayed(_)) => without += 1,
                done => done?,
            },
            _ => without += u64::from(store.block_state(root).is_none()),
        }
    }
    if without > 0 {
        tracing::warn!(
            without,
            "blocks of the fork-choice snapshot have no state: an import on one of them is ignored"
        );
    }
    disk.keep_justified(store)
}

fn has_parent_state<E: Preset>(store: &Store<E>, root: Root) -> bool {
    store
        .block(root)
        .is_some_and(|block| store.block_state(block.parent_root).is_some())
}

fn tip_slot<E: Preset>(store: &Store<E>) -> u64 {
    store
        .block(tip_root(store))
        .map(|block| block.slot)
        .unwrap_or(0)
}

fn tip_root<E: Preset>(store: &Store<E>) -> Root {
    store
        .block_roots()
        .filter_map(|root| store.block(root).map(|block| (block.slot, root)))
        .max_by_key(|(slot, root)| (*slot, *root))
        .map(|(_, root)| root)
        .unwrap_or_else(|| store.anchor_root())
}

/// `on_tick` to `now`, the imports after `tip`, and `on_tick` again for its prune. The clock is
/// first, so a block after the wall clock is an error.
fn tick_and_replay<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    store: &mut Store<E>,
    files: &mut FileSet,
    now: u64,
    tip: u64,
) -> Result<(Vec<u64>, Vec<PayloadNote>), Refusal> {
    let tick = |store: &mut Store<E>| {
        on_tick(store, now).map_err(|err| Error::Tick(err.to_string()))?;
        disk.ensure_state(store, store.anchor_root())?;
        disk.keep_justified(store)
    };
    tick(store)?;
    let replayed = replay(disk, store, files, tip)?;
    tick(store)?;
    Ok(replayed)
}

fn replay<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    store: &mut Store<E>,
    files: &mut FileSet,
    tip: u64,
) -> Result<(Vec<u64>, Vec<PayloadNote>), Refusal> {
    let records = files.read_imports()?;
    let wall = get_current_slot(store);
    let mut replayed = Vec::new();
    let mut payloads = Vec::new();
    for record in records {
        let root = Root::from(record.root);
        // A block the snapshot holds is not imported again. One at or before the tip that
        // the snapshot dropped stays out. A later block is imported once, on its first frame.
        if store.block(root).is_none() {
            if record.slot <= tip {
                continue;
            }
            if record.slot > wall {
                return Err(Refusal::Startup(Error::Replay(format!(
                    "slot {} is after the wall clock slot {wall}",
                    record.slot
                ))));
            }
            let Some(stored) = store_schema::blocks::stored(disk.txn, &record.root)? else {
                return Err(Refusal::Startup(Error::Replay(
                    "the import log names a block that is not stored".into(),
                )));
            };
            let ForkedBlock::Gloas(signed) =
                ForkedBlock::<E>::from_ssz_bytes_by_slot(&stored.ssz, disk.schedule)
                    .map_err(|err| Error::Replay(err.to_string()))?
            else {
                return Err(Refusal::Startup(Error::Replay(
                    "the stored block is not Gloas".into(),
                )));
            };
            if signed.message.tree_hash_root() != root {
                return Err(Refusal::Startup(Error::Replay(
                    "the stored block is not the one of its root".into(),
                )));
            }
            let parent = signed.message.parent_root;
            if store.block(parent).is_some() {
                disk.ensure_state(store, parent)?;
            }
            // The anchor envelope can have no verdict frame. The live `on_block` took this block
            // before the import was recorded, and it refuses a block on the FULL payload of a
            // parent that is not verified. Not `Valid`: the engine answers that again.
            if parent == store.anchor_root()
                && !is_payload_verified(store, parent)
                && is_parent_node_full(store, &signed.message)
                    .map_err(|err| Error::Replay(err.to_string()))?
            {
                insert_verified_payload(store, parent)
                    .map_err(|err| Error::Replay(err.to_string()))?;
                payloads.push(payload_note(store, parent, true)?);
            }
            let post = match disk.state(root, &signed.message) {
                Err(Refusal::CorruptState(err)) => {
                    tracing::error!(%root, %err, "stored state skipped: its block is replayed");
                    None
                }
                stored => stored?,
            };
            let provider = Replaying {
                config: disk.config,
                deposits: Stored::new(disk.txn),
                post,
            };
            on_block(store, &provider, &signed)
                .map_err(|err| Error::Replay(provider.deposits.explain(record.slot, root, &err)))?;
            disk.keep_justified(store)?;
            replayed.push(record.slot);
        }
        // A later frame carries the verdict, including for a block the snapshot holds.
        // Valid and Optimistic both make the node FULL.
        if matches!(record.el_status, ElStatus::Valid | ElStatus::Optimistic) {
            insert_verified_payload(store, root).map_err(|err| Error::Replay(err.to_string()))?;
            payloads.push(payload_note(
                store,
                root,
                record.el_status == ElStatus::Optimistic,
            )?);
        }
    }
    Ok((replayed, payloads))
}

fn payload_note<E: Preset>(
    store: &Store<E>,
    root: Root,
    optimistic: bool,
) -> Result<PayloadNote, Error> {
    let block = store
        .block(root)
        .ok_or_else(|| Error::Replay("the verified payload has no block in the store".into()))?;
    let bid = &block.body.signed_execution_payload_bid.message;
    Ok(PayloadNote {
        hash: bid.block_hash,
        parent: bid.parent_block_hash,
        optimistic,
    })
}

/// The signature checks of a replay. The import checked each signature before it recorded the
/// block, so each set accepts but a deposit, which can be invalid in a valid block: that one has the
/// verdict of the live import ([`deposit_verdicts`]).
///
/// A block that was imported before the verdicts were stored has none. Then this tries "valid".
/// That is no assumption: a state root of a block covers each result of this backend, so a wrong
/// verdict, also a damaged one, refuses the block ([`Disk::checkpoint_state`] asks for such a block).
struct Stored<'a, T> {
    txn: &'a T,
    /// The signing root of the first deposit with no stored verdict.
    missing: Cell<Option<Root>>,
}

impl<'a, T> Stored<'a, T> {
    fn new(txn: &'a T) -> Self {
        Self {
            txn,
            missing: Cell::new(None),
        }
    }

    /// Why block `root` did not replay at `slot`, for the operator. A verdict that was missing is
    /// the probable cause only: the deposit can be valid.
    fn explain(&self, slot: Slot, root: Root, err: &dyn Display) -> String {
        let why = format!("block {root} did not replay at slot {slot}: {err}");
        let Some(deposit) = self.missing.get() else {
            return why;
        };
        format!(
            "{why}. There is no stored verdict for the deposit with the signing root {deposit}. The \
             probable cause is that this deposit is invalid and was imported by a version that did \
             not store the verdict. Then each start on this data directory fails: start with a new \
             data directory from a checkpoint"
        )
    }

    /// Logs [`Self::explain`]: the walk goes on with an older snapshot.
    fn not_replayed(&self, slot: Slot, root: Root, err: &dyn Display) -> Refusal {
        let why = self.explain(slot, root, err);
        tracing::error!(%why, "a stored block was not replayed");
        Refusal::NotReplayed(why)
    }
}

impl<T: ReadTxn> SignatureBackend for Stored<'_, T> {
    fn verify_signature_sets(&self, sets: &[SignatureSet]) -> Result<bool, BackendError> {
        // A deposit set comes alone, and only it has a key of its own then.
        let [set] = sets else {
            return Ok(true);
        };
        if !matches!(set.signers(), [SignerRef::Inline(_)]) {
            return Ok(true);
        }
        let verdict =
            deposit_verdicts::get(self.txn, set).map_err(|err| BackendError(err.to_string()))?;
        if verdict.is_none() && self.missing.get().is_none() {
            self.missing.set(Some(set.signing_root()));
        }
        Ok(verdict.unwrap_or(true))
    }
}

/// The transition of a recorded import, or its stored post-state `post`.
struct Replaying<'a, E: Preset, T> {
    config: &'a ChainConfig,
    deposits: Stored<'a, T>,
    post: Option<BeaconState<E>>,
}

impl<E: Preset, T: ReadTxn> StateProvider<E> for Replaying<'_, E, T> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        if let Some(post) = &self.post {
            state.clone_from(post);
            return Ok(());
        }
        transition(self.config, &self.deposits, state, block)
    }

    /// `on_block` does not call it: see [`Disk::checkpoint_state`].
    fn process_slots(&self, _: &mut BeaconState<E>, _: Slot) -> Result<(), StfError> {
        Err(BackendError("no deposit verdicts for empty slots".into()).into())
    }
}

/// `state_transition` with the check of the state root.
fn transition<E: Preset>(
    config: &ChainConfig,
    backend: &dyn SignatureBackend,
    state: &mut BeaconState<E>,
    block: &SignedBeaconBlock<E>,
) -> Result<(), StfError> {
    run_with(config, backend, |bls| {
        state_transition_with(state, block, true, bls, &mut TransitionCaches::default())
    })
}

/// Runs `body` with `backend` and the production aggregator.
fn run_with<R>(
    config: &ChainConfig,
    backend: &dyn SignatureBackend,
    body: impl FnOnce(&BlsContext<'_>) -> Result<R, StfError>,
) -> Result<R, StfError> {
    let aggregator = Aggregator;
    let capella = config
        .capella_fork_version()
        .map_err(|err| BackendError(err.to_string()))?;
    let blobs = |epoch: Epoch| config.get_blob_parameters(epoch).max_blobs_per_block;
    let bls = BlsContext {
        backend,
        aggregator: &aggregator,
        genesis_fork_version: config.genesis_fork_version(),
        capella_fork_version: capella,
        blob_schedule: &blobs,
    };
    body(&bls)
}

fn gauge(
    encoder: &mut DescriptorEncoder<'_>,
    name: &str,
    help: &str,
    value: u64,
) -> std::fmt::Result {
    ConstGauge::new(value).encode(encoder.encode_descriptor(name, help, None, MetricType::Gauge)?)
}

impl Collector for RestoreStats {
    fn encode(&self, mut encoder: DescriptorEncoder) -> std::fmt::Result {
        if let Some(epoch) = self.snapshot_epoch {
            gauge(
                &mut encoder,
                "chain_fc_restore_snapshot_epoch",
                "Epoch of the fork-choice snapshot used at startup",
                epoch,
            )?;
        }
        if let Some(slot) = self.replayed_from_slot {
            gauge(
                &mut encoder,
                "chain_fc_restore_replayed_from_slot",
                "First slot replayed after the snapshot, or the snapshot tip",
                slot,
            )?;
        }
        if let Some(slot) = self.replayed_to_slot {
            gauge(
                &mut encoder,
                "chain_fc_restore_replayed_to_slot",
                "Last slot replayed after the snapshot, or the snapshot tip",
                slot,
            )?;
        }
        ConstCounter::new(self.fallbacks).encode(encoder.encode_descriptor(
            "chain_fc_restore_fallbacks",
            "Fork-choice snapshots skipped before the one used at startup",
            None,
            MetricType::Counter,
        )?)?;
        ConstCounter::new(self.corrupt_states).encode(encoder.encode_descriptor(
            "chain_fc_restore_corrupt_states",
            "Fork-choice snapshots skipped at startup because a stored state was corrupt",
            None,
            MetricType::Counter,
        )?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use consensus_types::common::PendingDeposit;
    use consensus_types::gloas::{BeaconState, Checkpoint, SignedBeaconBlock};
    use consensus_types::primitives::Root;
    use fork_choice::{get_head, get_parent_payload_status, is_payload_verified, ForkChoiceNode};
    use libmdbx::WriteFlags;
    use network_config::{ChainConfig, Network};
    use prometheus_client::encoding::text::encode;
    use prometheus_client::registry::Registry;
    use ssz::{Decode, Encode};
    use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
    use store_schema::keys::{epoch_key, epoch_state_key, slot_root_key};
    use store_schema::tables::{BLOCKS, DEPOSIT_VERDICTS, FC_SNAPSHOT, STATES};
    use store_schema::txn::{self, Update};
    use tree_hash::TreeHash;

    use super::{FileSet, RestoreStats};
    use crate::core::ChainCore;
    use crate::engine::verdict::ExecutionStatus;
    use crate::persist::durable::{self, BaseFiles, ElStatus, ImportRecord, PayloadStatus};
    use crate::persist::verdict_frame::{
        advanced, arm_at, arm_told, chained, child, clock_at, drive_and, drive_with_deposits,
        gloas_at_genesis, import_voting, restart, root_at, tip_root, Drive, Driven, GENESIS_TIME,
        INVALID_SIGNATURE,
    };
    use crate::testing::Spec;

    #[test]
    fn equals_live() {
        let chain = drive_with(Drive {
            slots: &[8, 16, 24, 25, 26],
            skip_last: false,
            optimistic: false,
            chain: true,
            finalize: Some((16, 8)),
        });
        let restored = restart(&chain);
        assert_eq!(chain.live.finalized_checkpoint().epoch, 1);
        assert_same(&chain.live, restored.fork_choice_store());
        let stats = restored.restore_stats();
        assert_eq!(stats.snapshot_epoch, Some(2));
        assert_eq!(stats.replayed_from_slot, Some(25));
        assert_eq!(stats.replayed_to_slot, Some(26));
        assert_eq!(stats.fallbacks, 0);
    }

    #[test]
    fn corrupt_newest_falls_back() {
        let chain = drive(&[8, 9]);
        plant_corrupt_newest(&chain.env);
        let restored = restart(&chain);
        assert_same(&chain.live, restored.fork_choice_store());
        let stats = restored.restore_stats();
        assert_eq!(stats.fallbacks, 1);
        assert_eq!(stats.snapshot_epoch, Some(0));
        assert_eq!(stats.replayed_from_slot, Some(9));
        assert_eq!(stats.replayed_to_slot, Some(9));
    }

    #[test]
    fn recorded_valid_verifies_without_the_engine() {
        let chain = drive(&[8, 9]);
        let root = tip_root(&chain.live);
        assert!(!is_payload_verified(&chain.live, root));
        rewrite_last(chain.dir.path(), ElStatus::Valid);
        let restored = restart(&chain);
        assert!(is_payload_verified(restored.fork_choice_store(), root));

        let chain = drive(&[8, 9]);
        let root = tip_root(&chain.live);
        rewrite_last(chain.dir.path(), ElStatus::Optimistic);
        let restored = restart(&chain);
        assert!(is_payload_verified(restored.fork_choice_store(), root));
        assert_eq!(
            status_of(&restored, root),
            Some(ExecutionStatus::Optimistic)
        );
    }

    #[test]
    fn optimistic_payload_replays_full_with_its_child() {
        let chain = drive_with(Drive {
            slots: &[8, 9],
            skip_last: false,
            optimistic: true,
            chain: true,
            finalize: None,
        });
        let restored = restart(&chain);
        assert_same(&chain.live, restored.fork_choice_store());
        let parent = root_at(restored.fork_choice_store(), 8);
        assert!(is_payload_verified(restored.fork_choice_store(), parent));
        assert_eq!(
            status_of(&restored, parent),
            Some(ExecutionStatus::Optimistic)
        );
    }

    #[test]
    fn no_snapshot_replays_after_the_anchor_and_ticks() {
        let chain = drive_with(Drive {
            slots: &[1],
            skip_last: false,
            optimistic: false,
            chain: false,
            finalize: None,
        });
        let restored = restart(&chain);
        assert_same(&chain.live, restored.fork_choice_store());
        assert_eq!(chain.live.time_ms(), restored.fork_choice_store().time_ms());
        let stats = restored.restore_stats();
        assert_eq!(stats.snapshot_epoch, None);
        assert_eq!(stats.replayed_from_slot, Some(1));
        assert_eq!(stats.replayed_to_slot, Some(1));
        assert_eq!(stats.fallbacks, 0);
    }

    #[test]
    fn corrupt_snapshot_replays_from_the_anchor_and_ticks() {
        let chain = drive_with(Drive {
            slots: &[1],
            skip_last: false,
            optimistic: false,
            chain: false,
            finalize: None,
        });
        plant_garbage(&chain.env);
        let restored = restart(&chain);
        assert_same(&chain.live, restored.fork_choice_store());
        assert_eq!(chain.live.time_ms(), restored.fork_choice_store().time_ms());
        let stats = restored.restore_stats();
        assert_eq!(stats.fallbacks, 1);
        assert_eq!(stats.snapshot_epoch, None);
        assert_eq!(stats.replayed_from_slot, Some(1));
        assert_eq!(stats.replayed_to_slot, Some(1));
    }

    /// Each replayed block is a step, from a snapshot and from the anchor, so a long replay is never
    /// silent.
    #[test]
    fn each_replayed_block_is_a_step() {
        let steps = |slots: &[u64]| {
            let chain = drive(slots);
            let steps = Arc::new(AtomicU64::new(0));
            let told = Arc::clone(&steps);
            let progress = Arc::new(move || {
                told.fetch_add(1, Ordering::Relaxed);
            });
            let restored = arm_told(&chain, *slots.last().unwrap(), progress).unwrap();
            let epoch = restored.restore_stats().snapshot_epoch;
            (steps.load(Ordering::Relaxed), epoch)
        };
        for (one, two, epoch) in [
            (&[1][..], &[1, 2][..], None),
            (&[8, 9], &[8, 9, 10], Some(0)),
        ] {
            let ((few, from), (more, also_from)) = (steps(one), steps(two));
            assert_eq!((from, also_from), (epoch, epoch));
            assert!(0 < few && few < more, "{few} and {more} steps");
        }
    }

    /// The walk from a snapshot down to the anchor of the operator tells each block.
    #[test]
    fn each_block_down_to_the_operator_is_a_step() {
        let chain = drive(&[1, 2, 3]);
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let steps = std::cell::Cell::new(0);
        let disk = super::Disk {
            txn: &chain.env.begin_ro_txn().unwrap(),
            schedule: &gloas_at_genesis(&config),
            config: &config,
            base: None,
            progress: &|| steps.set(steps.get() + 1),
        };
        let (tip, operator) = (tip_root(&chain.live), chain.live.anchor_root());
        assert!(super::from_operator(&disk, &chain.live, tip, operator).unwrap());
        assert_eq!(steps.get(), 3);
    }

    #[test]
    fn foreign_anchor_is_refused() {
        let chain = drive_with(chained(&[8, 16, 24], true, Some((16, 8))));
        let mut files = FileSet::open(chain.dir.path()).unwrap().0;
        files
            .install_anchor(
                durable::Checkpoint {
                    root: [0x99; 32],
                    epoch: 0,
                },
                &BaseFiles {
                    block: &[],
                    state: &[],
                    envelope: None,
                },
            )
            .unwrap();
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let now = GENESIS_TIME * 1000 + 24 * config.slot_duration_ms();
        let outcome = super::restore_latest::<Spec>(
            &chain.env,
            &mut files,
            &gloas_at_genesis(&config),
            &config,
            now,
            &|| (),
        )
        .unwrap();
        assert!(outcome.store.is_none());
        assert!(outcome.stats.fallbacks >= 1);
    }

    #[test]
    fn unpruned_finality_snapshot_is_restored() {
        let chain = drive_and(
            chained(&[8, 16], false, Some((16, 8))),
            |core, millis, _| {
                let config = clock_at(millis, 24);
                let parent = root_at(core.fork_choice_store(), 16);
                let (block, post) = child(core, 24, 16, &config);
                core.import_prepared_for_test(
                    &block,
                    &post,
                    16,
                    Some(Checkpoint {
                        epoch: 2,
                        root: parent,
                    }),
                )
                .unwrap();
                assert_ne!(
                    core.fork_choice_store().anchor_root(),
                    core.fork_choice_store().finalized_checkpoint().root
                );
            },
        );
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, Some(2));
        assert_eq!(restored.restore_stats().fallbacks, 0);
        assert_eq!(
            restored.fork_choice_store().finalized_checkpoint().root,
            root_at(&chain.live, 16)
        );
    }

    #[test]
    fn a_head_behind_the_tip_gets_its_state() {
        // Each block builds on the EMPTY payload of its parent, so the FULL payload of each block
        // is a leaf. Without a boost and votes, one of them is the head. Only slot 32 has a row, and
        // the other blocks are too old for the rebuild of the newest epochs.
        // No block is replayed: a replayed block of the current slot would get the boost.
        let chain = drive(&[1, 2, 3, 4, 5, 6, 7, 32]);
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, Some(3));
        let store = restored.fork_choice_store();
        let head = head(store).root;
        let slot = store.block(head).unwrap().slot;
        assert!((1..8).contains(&slot), "head slot {slot}");
        assert_own_state(store, head);
    }

    #[test]
    fn finality_at_an_empty_boundary_restores_the_snapshot() {
        // The state of the checkpoint block comes from the durable anchor (slot 7), or from the
        // row of the first block of its epoch (slot 15, from slot 8).
        for (slots, epoch, checkpoint_slot, next) in [
            (&[6, 7, 9, 10][..], 1, 7, 16),
            (&[7, 8, 9, 15, 17, 18][..], 2, 15, 24),
        ] {
            let chain = drive_and(chained(slots, false, None), |core, millis, _| {
                let root = root_at(core.fork_choice_store(), checkpoint_slot);
                core.finalize_for_test(Checkpoint { epoch, root }).unwrap();
                import_on(core, millis, next, *slots.last().unwrap());
                import_on(core, millis, next + 1, next);
            });
            let restored = restart(&chain);
            let stats = restored.restore_stats();
            assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(epoch), 0));
            let store = restored.fork_choice_store();
            let anchor = store.anchor_root();
            assert_eq!(anchor, root_at(store, checkpoint_slot));
            assert_own_state(store, anchor);
            assert_same(&chain.live, store);
            let justified = store.checkpoint_state(store.justified_checkpoint());
            assert_eq!(justified.map(|state| state.slot), Some(epoch * 8));
        }
    }

    #[test]
    fn a_late_first_block_of_an_epoch_keeps_the_newest_snapshot() {
        let chain = drive_and(chained(&[8, 15], false, None), |core, millis, _| {
            import_on(core, millis, 18, 15);
            import_on(core, millis, 19, 18);
            // Slot 17 opens epoch 2 too, so it writes the snapshot of epoch 1 again.
            import_on(core, millis, 17, 15);
        });
        let restored = restart(&chain);
        let stats = restored.restore_stats();
        assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(1), 0));
        let store = restored.fork_choice_store();
        assert_own_state(store, root_at(store, 19));
    }

    #[test]
    fn an_import_on_a_block_without_a_state_replays() {
        let mut before = Vec::new();
        let chain = drive_and(chained(&[8, 14, 15, 40], false, None), |core, millis, _| {
            before = fork_choice::persist::encode_snapshot(core.fork_choice_store());
            fork_choice::persist::set_header_epoch(&mut before, 4).unwrap();
            import_on(core, millis, 41, 14);
        });
        // As if the disk budget had refused the snapshot of slot 41, which is on a side branch.
        put_snapshot(&chain.env, 4, &before);
        let restored = restart(&chain);
        let stats = restored.restore_stats();
        assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(4), 0));
        assert_eq!(stats.replayed_from_slot, Some(41));
        let store = restored.fork_choice_store();
        assert_own_state(store, root_at(store, 14));
        assert_own_state(store, root_at(store, 41));
    }

    #[test]
    fn an_anchor_behind_the_justified_block_gets_its_state() {
        let slots = &[8, 15, 17, 24];
        let chain = drive_and(chained(slots, false, None), |core, millis, _| {
            let root = root_at(core.fork_choice_store(), 15);
            core.finalize_for_test(Checkpoint { epoch: 2, root })
                .unwrap();
            (25..32).for_each(|slot| import_voting(core, millis, slot));
            import_on(core, millis, 32, 31);
        });
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, Some(3));
        assert_justified(&restored, 3, 24);
        let store = restored.fork_choice_store();
        assert_eq!(store.anchor_root(), root_at(store, 15));
        assert_own_state(store, store.anchor_root());
    }

    /// The anchor envelope has no verdict frame. The import of the child is the evidence.
    #[test]
    fn a_full_child_of_the_anchor_replays_without_a_snapshot() {
        // No later verdict, which would make the anchor payload `Valid`.
        let chain = drive_with(chained(&[1], true, None));
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, None);
        assert_same(&chain.live, restored.fork_choice_store());
        let anchor = restored.fork_choice_store().anchor_root();
        assert_eq!(
            status_of(&restored, anchor),
            Some(ExecutionStatus::Optimistic)
        );
    }

    /// Only the anchor can lack a verdict frame: for another block the log lost one.
    #[test]
    fn a_lost_verdict_above_the_anchor_stops_the_startup() {
        let chain = drive_with(chained(&[1, 2], true, None));
        let path = chain.dir.path().join("durable").join("import.log");
        let log = std::fs::read(&path).unwrap();
        // The frames: the import of slot 1, its verdict, the import of slot 2.
        assert_eq!(log.len(), 3 * 50);
        std::fs::write(&path, [&log[..50], &log[100..]].concat()).unwrap();
        let err = arm_at(&chain, 2).err().expect("a lost verdict");
        assert!(err.contains("not verified"), "{err}");
    }

    #[test]
    fn a_tick_that_moves_the_justified_checkpoint_keeps_its_state() {
        for replayed in [false, true] {
            let mut before = Vec::new();
            let chain = drive_and(chained(&[8, 16], false, None), |core, millis, _| {
                let root = root_at(core.fork_choice_store(), 16);
                core.pull_unrealized_for_test(Checkpoint { epoch: 2, root });
                before = fork_choice::persist::encode_snapshot(core.fork_choice_store());
                fork_choice::persist::set_header_epoch(&mut before, 1).unwrap();
                if replayed {
                    import_on(core, millis, 17, 16);
                }
            });
            put_snapshot(&chain.env, 1, &before);
            let restored = arm_at(&chain, 24).unwrap();
            let stats = restored.restore_stats();
            assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(1), 0));
            assert_justified(&restored, 2, 16);
            let store = restored.fork_choice_store();
            assert_own_state(store, head(store).root);
            assert_own_state(store, tip_root(&chain.live));
        }
    }

    #[test]
    fn a_replayed_block_that_moves_the_justified_checkpoint_keeps_its_state() {
        for snapshot in [Some(1), None] {
            let chain = drive_and(chained(&[8, 16], false, None), |core, millis, _| {
                (17..24).for_each(|slot| import_voting(core, millis, slot));
            });
            assert_eq!(chain.live.justified_checkpoint().epoch, 0);
            if snapshot.is_none() {
                (0..2).for_each(|epoch| put_snapshot(&chain.env, epoch, &[0; 4]));
            }
            let restored = arm_at(&chain, 24).unwrap();
            assert_eq!(restored.restore_stats().snapshot_epoch, snapshot);
            assert_justified(&restored, 2, 16);
            assert_eq!(
                head(restored.fork_choice_store()).root,
                root_at(&chain.live, 23)
            );
        }
    }

    /// Slot 8 is empty, so the checkpoint state crosses the boundary that judges the deposits.
    #[test]
    fn an_invalid_deposit_stays_out_of_the_justified_state() {
        let deposits = vec![deposit(0xa1, INVALID_SIGNATURE), deposit(0xb2, [0x11; 96])];
        let chain = justified_at_an_empty_boundary(deposits);
        let restored = restart(&chain);
        let stats = restored.restore_stats();
        assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(2), 0));
        let store = restored.fork_choice_store();
        assert_justified(&restored, 1, 7);
        assert_own_state(store, root_at(store, 7));
        let mut want = advanced(chain.live.block_state(root_at(store, 7)).unwrap(), 8);
        assert_eq!(want.validators.len(), 65, "one deposit of the two");
        let mut got = store
            .checkpoint_state(store.justified_checkpoint())
            .unwrap()
            .clone();
        assert_eq!(
            state_transition::state_root(&mut got).unwrap(),
            state_transition::state_root(&mut want).unwrap()
        );
    }

    /// Two deposits of one key at one boundary: the registry does not say which one was valid.
    #[test]
    fn an_invalid_then_a_valid_deposit_of_one_key_restore_the_justified_state() {
        let mut deposits = vec![deposit(0xa1, INVALID_SIGNATURE), deposit(0xa1, [0x11; 96])];
        deposits[0].amount = 1_000_000_000;
        let chain = justified_at_an_empty_boundary(deposits);
        let restored = arm_at(&chain, 24).unwrap();
        let stats = restored.restore_stats();
        assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(2), 0));
        assert_live_justified(&chain, &restored, 1, 7);
    }

    /// One key with an invalid deposit at the boundary of epoch 1 and a valid one at the boundary of
    /// epoch 2. No block is between the boundaries, so no stored state is.
    #[test]
    fn deposits_of_one_key_at_two_empty_boundaries_restore_the_justified_state() {
        let chain = drive_with_deposits(
            deposits_at_two_boundaries(),
            chained(&[6, 7], false, None),
            |core, millis, _| {
                import_on(core, millis, 17, 7);
                (18..24).for_each(|slot| import_voting(core, millis, slot));
                import_on(core, millis, 24, 23);
                import_on(core, millis, 32, 24);
            },
        );
        let restored = arm_at(&chain, 32).unwrap();
        let stats = restored.restore_stats();
        assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(3), 0));
        assert_live_justified(&chain, &restored, 2, 7);
    }

    /// The same two deposits, with blocks between the boundaries and a side branch over both.
    #[test]
    fn deposits_of_one_key_at_two_boundaries_restore_the_justified_state() {
        let chain = drive_with_deposits(
            deposits_at_two_boundaries(),
            chained(&[6, 7], false, None),
            |core, millis, _| {
                (9..16).for_each(|slot| import_voting(core, millis, slot));
                import_on(core, millis, 16, 15);
                import_on(core, millis, 17, 7);
                import_on(core, millis, 18, 16);
                (19..25).for_each(|slot| import_on(core, millis, slot, slot - 1));
            },
        );
        let restored = arm_at(&chain, 24).unwrap();
        let stats = restored.restore_stats();
        assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(2), 0));
        assert_live_justified(&chain, &restored, 1, 7);
    }

    /// A block from before the verdicts were stored. A valid deposit replays, as the state root
    /// proves it. An invalid one, or a damaged verdict, gives another root and is refused: no guess.
    #[test]
    fn a_verdict_that_the_state_root_does_not_prove_is_refused() {
        let invalid = || justified_at_an_empty_boundary(vec![deposit(0xa1, INVALID_SIGNATURE)]);
        let valid = || justified_at_an_empty_boundary(vec![deposit(0xa1, [0x11; 96])]);
        for (what, chain, stored, starts) in [
            ("a missing valid verdict", valid(), None, true),
            ("a missing invalid verdict", invalid(), None, false),
            ("a wrong valid verdict", invalid(), Some(&[1][..]), false),
            ("a wrong invalid verdict", valid(), Some(&[0][..]), false),
            ("no verdict byte", valid(), Some(&[2][..]), false),
        ] {
            rewrite_verdicts(&chain.env, stored);
            assert_eq!(arm_at(&chain, 24).is_ok(), starts, "{what}");
        }
    }

    /// The operator reads what did not replay, the probable cause and the way out.
    #[test]
    fn a_missing_verdict_is_named_as_the_probable_cause() {
        let chain = justified_at_an_empty_boundary(vec![deposit(0xa1, INVALID_SIGNATURE)]);
        rewrite_verdicts(&chain.env, None);
        let parent = chain.live.block_state(root_at(&chain.live, 7)).unwrap();
        let version = ChainConfig::load(Network::Sepolia)
            .unwrap()
            .genesis_fork_version();
        let sets = super::pending_deposit_signature_sets(parent, 8, version);
        let err = arm_at(&chain, 24).err().expect("an unproven state");
        for part in [
            format!("block {} did not replay at slot 9", root_at(&chain.live, 9)),
            "state root mismatch".into(),
            format!(
                "no stored verdict for the deposit with the signing root {}",
                sets[0].signing_root()
            ),
            "The probable cause is".into(),
            "start with a new data directory from a checkpoint".into(),
        ] {
            assert!(err.contains(&part), "{part}: {err}");
        }
    }

    /// The log has the table of a damaged row, and no missing verdict is blamed for it.
    #[test]
    fn a_damaged_verdict_is_logged_with_its_table() {
        let chain = justified_at_an_empty_boundary(vec![deposit(0xa1, [0x11; 96])]);
        rewrite_verdicts(&chain.env, Some(&[2]));
        let log = Errors::default();
        let armed = tracing::subscriber::with_default(log.clone(), || arm_at(&chain, 24).err());
        let logged = log.0.lock().unwrap().join("\n");
        for text in [armed.expect("a damaged verdict"), logged] {
            assert!(
                text.contains("corrupt row in table deposit_verdicts"),
                "{text}"
            );
            assert!(!text.contains("probable cause"), "{text}");
        }
    }

    /// A replayed block that opens an epoch has a row, so its deposits need no verdict.
    #[test]
    fn a_replay_across_an_invalid_deposit_uses_the_stored_state() {
        let deposits = vec![deposit(0xa1, INVALID_SIGNATURE)];
        let chain = drive_with_deposits(deposits, chained(&[7, 9, 10], true, None), |_, _, _| {});
        put_snapshot(&chain.env, 0, &[0; 4]);
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, None);
        assert_same(&chain.live, restored.fork_choice_store());
    }

    /// Slot 8 has a row, so no transition sees its body.
    #[test]
    fn a_replayed_block_with_another_body_stops_the_startup() {
        let chain = drive_with(chained(&[1, 8], true, None));
        put_snapshot(&chain.env, 0, &[0; 4]);
        let root = root_at(&chain.live, 8);
        let txn = txn::begin(&chain.env).unwrap();
        let ssz = store_schema::blocks::stored(&txn, &root.0)
            .unwrap()
            .unwrap()
            .ssz
            .into_owned();
        let mut block = SignedBeaconBlock::<Spec>::from_ssz_bytes(&ssz).unwrap();
        block.message.body.graffiti.0[0] ^= 1;
        let table = txn.open_table(Some(BLOCKS)).unwrap();
        let key = slot_root_key(8, &root.0);
        txn.put(&table, key, block.as_ssz_bytes(), WriteFlags::UPSERT)
            .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let err = arm_at(&chain, 8).err().expect("another block");
        assert!(err.contains("not the one of its root"), "{err}");
    }

    #[test]
    fn a_reorg_of_one_slot_imports_after_a_restart() {
        let slots: Vec<u64> = (1..=16).collect();
        let chain = drive_with(chained(&slots, false, None));
        let mut restored = arm_at(&chain, 17).unwrap();
        assert_eq!(restored.restore_stats().snapshot_epoch, Some(1));
        let store = restored.fork_choice_store();
        for root in store.block_roots() {
            assert_own_state(store, root);
        }
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let (block, post) = child(&restored, 17, 15, &config);
        restored
            .import_prepared_for_test(&block, &post, 15, None)
            .unwrap();
    }

    /// Without finality the rebuild stops after three epochs.
    #[test]
    fn an_old_block_stays_without_a_state() {
        let slots: Vec<u64> = (1..=40).collect();
        let chain = drive_with(chained(&slots, false, None));
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, Some(4));
        let store = restored.fork_choice_store();
        for slot in 1..=40 {
            let state = store.block_state(root_at(store, slot));
            // Slots 8 and 16 have a row.
            assert_eq!(state.is_some(), slot >= 24 || slot % 8 == 0, "slot {slot}");
        }
    }

    #[test]
    fn a_justified_block_below_the_anchor_falls_back() {
        let (mut bytes, mut root) = (Vec::new(), Root::ZERO);
        let chain = drive_and(
            chained(&[1, 8, 16], false, Some((16, 8))),
            |core, millis, _| {
                let store = core.fork_choice_store();
                root = store.block(root_at(store, 8)).unwrap().parent_root;
                import_on(core, millis, 24, 16);
                let mut bad = core.fork_choice_store().clone();
                fork_choice::testing::set_justified_checkpoint(
                    &mut bad,
                    Checkpoint { epoch: 1, root },
                );
                bytes = fork_choice::persist::encode_snapshot(&bad);
                fork_choice::persist::set_header_epoch(&mut bytes, 3).unwrap();
            },
        );
        put_snapshot(&chain.env, 3, &bytes);
        // A row of a block that is not in the snapshot is not read, so a corrupt one is no alert.
        let txn = txn::begin(&chain.env).unwrap();
        let ssz = store_schema::blocks::stored(&txn, &root.0)
            .unwrap()
            .unwrap()
            .ssz
            .into_owned();
        let block = SignedBeaconBlock::<Spec>::from_ssz_bytes(&ssz).unwrap();
        let key = epoch_state_key(0, &block.message.state_root.0);
        let table = txn.open_table(Some(STATES)).unwrap();
        txn.put(&table, key, [0; 4], WriteFlags::UPSERT).unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let restored = arm_at(&chain, 24).unwrap();
        let stats = restored.restore_stats();
        assert_eq!((stats.snapshot_epoch, stats.fallbacks), (Some(2), 1));
        assert_eq!(stats.corrupt_states, 0);
    }

    #[test]
    fn missing_anchor_fails() {
        let dir = tempfile::tempdir().unwrap();
        let env = open_writer(
            &dir.path().join("env"),
            WriterOptions {
                max_size: MIN_MAX_SIZE,
            },
        )
        .unwrap();
        let mut files = FileSet::open(dir.path()).unwrap().0;
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let schedule = gloas_at_genesis(&config);
        let err = super::restore_latest::<Spec>(&env, &mut files, &schedule, &config, 1, &|| ())
            .expect_err("a missing anchor");
        assert!(err.to_string().contains("no durable anchor"), "{err}");
    }

    #[test]
    fn gauges_omit_an_unset_epoch_and_keep_epoch_zero() {
        let unset = encode_stats(RestoreStats::default());
        assert!(unset.contains("chain_fc_restore_fallbacks_total 0"));
        assert!(!unset.contains("chain_fc_restore_snapshot_epoch"));
        assert!(!unset.contains("chain_fc_restore_replayed_from_slot"));
        assert!(!unset.contains("chain_fc_restore_replayed_to_slot"));
        let used = encode_stats(RestoreStats {
            snapshot_epoch: Some(0),
            replayed_from_slot: Some(8),
            replayed_to_slot: Some(8),
            fallbacks: 2,
            corrupt_states: 1,
        });
        assert!(used.contains("chain_fc_restore_snapshot_epoch 0"));
        assert!(used.contains("chain_fc_restore_replayed_from_slot 8"));
        assert!(used.contains("chain_fc_restore_replayed_to_slot 8"));
        assert!(used.contains("chain_fc_restore_fallbacks_total 2"));
        assert!(used.contains("chain_fc_restore_corrupt_states_total 1"));
    }

    /// The fields of each error logged on the thread it is the default of.
    #[derive(Clone, Default)]
    struct Errors(Arc<Mutex<Vec<String>>>);

    impl tracing::Subscriber for Errors {
        fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
            *metadata.level() == tracing::Level::ERROR
        }

        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut text = String::new();
            event.record(
                &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                    text.push_str(&format!("{}={value:?} ", field.name()));
                },
            );
            self.0.lock().unwrap().push(text);
        }

        fn enter(&self, _: &tracing::span::Id) {}

        fn exit(&self, _: &tracing::span::Id) {}
    }

    fn drive(slots: &[u64]) -> Driven {
        drive_with(Drive {
            slots,
            skip_last: true,
            optimistic: false,
            chain: false,
            finalize: None,
        })
    }

    fn drive_with(spec: Drive<'_>) -> Driven {
        drive_and(spec, |_, _, _| {})
    }

    fn assert_same(live: &fork_choice::Store<Spec>, restored: &fork_choice::Store<Spec>) {
        assert_eq!(live.proposer_boost_root(), restored.proposer_boost_root());
        assert_eq!(live.anchor_root(), restored.anchor_root());
        let anchor = live.anchor_root();
        assert_eq!(
            live.block_state(anchor).map(|state| state.slot),
            restored.block_state(anchor).map(|state| state.slot),
            "anchor state slot"
        );
        assert_eq!(head(live), head(restored));
        assert_eq!(live.justified_checkpoint(), restored.justified_checkpoint());
        assert_eq!(live.finalized_checkpoint(), restored.finalized_checkpoint());
        let mut roots: Vec<_> = live.block_roots().collect();
        roots.sort();
        let mut other: Vec<_> = restored.block_roots().collect();
        other.sort();
        assert_eq!(roots, other);
        for root in roots {
            assert_eq!(
                is_payload_verified(live, root),
                is_payload_verified(restored, root),
                "payload verified {root:?}"
            );
            if root == live.anchor_root() {
                continue;
            }
            let block = live.block(root).unwrap();
            let restored_block = restored.block(root).unwrap();
            assert_eq!(
                get_parent_payload_status(live, block).unwrap(),
                get_parent_payload_status(restored, restored_block).unwrap(),
                "payload status {root:?}"
            );
        }
    }

    fn status_of(core: &ChainCore<Spec>, root: Root) -> Option<ExecutionStatus> {
        let hash = core
            .fork_choice_store()
            .block(root)
            .expect("block")
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        core.execution_statuses().status(&hash)
    }

    fn head(store: &fork_choice::Store<Spec>) -> ForkChoiceNode {
        get_head(store).unwrap_or_else(|err| panic!("get_head: {err}"))
    }

    /// A deposit of a new key that the first epoch boundary takes from the queue.
    fn deposit(key: u8, signature: [u8; 96]) -> PendingDeposit {
        PendingDeposit {
            pubkey: [key; 48],
            withdrawal_credentials: Root::ZERO,
            amount: 32_000_000_000,
            signature,
            slot: 0,
        }
    }

    /// Votes justify epoch 1, whose first slot is empty. The newest snapshot is of epoch 2.
    fn justified_at_an_empty_boundary(deposits: Vec<PendingDeposit>) -> Driven {
        let chain = drive_with_deposits(
            deposits,
            chained(&[6, 7], false, None),
            |core, millis, _| {
                (9..16).for_each(|slot| import_voting(core, millis, slot));
                import_on(core, millis, 16, 15);
                import_on(core, millis, 24, 16);
            },
        );
        assert_eq!(chain.live.justified_checkpoint().epoch, 1);
        assert_eq!(chain.live.finalized_checkpoint().epoch, 0);
        chain
    }

    /// An invalid deposit of a key that the first epoch boundary takes, and a valid one that the
    /// second takes. One boundary takes 16 deposits.
    fn deposits_at_two_boundaries() -> Vec<PendingDeposit> {
        let mut deposits = vec![deposit(0xa1, INVALID_SIGNATURE)];
        deposits.extend((1..16).map(|key| deposit(key, INVALID_SIGNATURE)));
        deposits.push(deposit(0xa1, [0x11; 96]));
        for one in &mut deposits {
            one.amount = 1_000_000_000;
        }
        deposits
    }

    /// [`assert_justified`], and the state is the one that the live chain had there.
    fn assert_live_justified(chain: &Driven, core: &ChainCore<Spec>, epoch: u64, slot: u64) {
        assert_justified(core, epoch, slot);
        let checkpoint = core.fork_choice_store().justified_checkpoint();
        let got = core.fork_choice_store().checkpoint_state(checkpoint);
        let start = chain.live.block_state(checkpoint.root).unwrap();
        let root =
            |state: &BeaconState<Spec>| state_transition::state_root(&mut state.clone()).unwrap();
        assert_eq!(got.map(root), Some(root(&advanced(start, epoch * 8))));
    }

    /// Gives each stored deposit verdict the bytes `value`, or removes it.
    fn rewrite_verdicts(env: &store_schema::env::WriterEnv, value: Option<&[u8]>) {
        let txn = txn::begin(env).unwrap();
        let table = txn.open_table(Some(DEPOSIT_VERDICTS)).unwrap();
        let keys: Vec<Vec<u8>> = txn
            .cursor(&table)
            .unwrap()
            .iter::<Vec<u8>, Vec<u8>>()
            .map(|row| row.unwrap().0)
            .collect();
        assert!(!keys.is_empty());
        for key in keys {
            txn.del(&table, &key, None).unwrap();
            if let Some(value) = value {
                txn.put(&table, &key, value, WriteFlags::UPSERT).unwrap();
            }
        }
        txn::commit(txn, Update::Carry).unwrap();
    }

    /// The justified checkpoint is `epoch` with the block at `slot`, and it has its state.
    fn assert_justified(core: &ChainCore<Spec>, epoch: u64, slot: u64) {
        let store = core.fork_choice_store();
        let root = root_at(store, slot);
        assert_eq!(*store.justified_checkpoint(), Checkpoint { epoch, root });
        let state = store.checkpoint_state(store.justified_checkpoint());
        assert_eq!(state.map(|state| state.slot), Some(epoch * 8));
    }

    /// The state of `root` is the post-state of that block.
    fn assert_own_state(store: &fork_choice::Store<Spec>, root: Root) {
        let state_root = store
            .block_state(root)
            .map(|state| state_transition::state_root(&mut state.clone()).unwrap());
        assert_eq!(state_root, store.block(root).map(|block| block.state_root));
    }

    /// Imports a block at `slot` on the FULL payload of the block at `parent`, then its payload.
    fn import_on(core: &mut ChainCore<Spec>, millis: &AtomicU64, slot: u64, parent: u64) {
        // The clock does not go back for a late block.
        let newest = core
            .fork_choice_store()
            .block(tip_root(core.fork_choice_store()))
            .unwrap()
            .slot;
        let config = clock_at(millis, slot.max(newest));
        let (block, post) = child(core, slot, parent, &config);
        core.import_prepared_for_test(&block, &post, parent, None)
            .unwrap();
        core.note_payload_for_test(block.message.tree_hash_root(), false)
            .unwrap();
    }

    fn plant_garbage(env: &store_schema::env::WriterEnv) {
        put_snapshot(env, 0, &[0u8; 4]);
    }

    fn put_snapshot(env: &store_schema::env::WriterEnv, epoch: u64, bytes: &[u8]) {
        let txn = txn::begin(env).unwrap();
        let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
        txn.put(&table, epoch_key(epoch), bytes, WriteFlags::UPSERT)
            .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
    }

    fn plant_corrupt_newest(env: &store_schema::env::WriterEnv) {
        let txn = env.begin_ro_txn().unwrap();
        let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
        let mut bytes = None;
        for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
            let (key, value) = row.unwrap();
            if store_schema::keys::decode_epoch_key(&key) == Some(0) {
                bytes = Some(value);
            }
        }
        drop(txn);
        let mut bytes = bytes.expect("epoch 0 snapshot");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        put_snapshot(env, 1, &bytes);
    }

    fn rewrite_last(dir: &std::path::Path, el: ElStatus) {
        let path = dir.join("durable").join("import.log");
        let mut bytes = std::fs::read(&path).unwrap();
        let sample = super::super::import_log::frame(&ImportRecord {
            root: [0; 32],
            slot: 0,
            payload_status: PayloadStatus::Pending,
            el_status: ElStatus::NotVerified,
        });
        let start = bytes.len() - sample.len();
        let body = &bytes[start + 8..];
        let mut root = [0u8; 32];
        root.copy_from_slice(&body[..32]);
        let slot = u64::from_be_bytes(body[32..40].try_into().unwrap());
        let frame = super::super::import_log::frame(&ImportRecord {
            root,
            slot,
            payload_status: PayloadStatus::Pending,
            el_status: el,
        });
        bytes[start..].copy_from_slice(&frame);
        std::fs::write(path, bytes).unwrap();
    }

    fn encode_stats(stats: RestoreStats) -> String {
        let mut registry = Registry::default();
        stats.register(&mut registry);
        let mut text = String::new();
        encode(&mut text, &registry).unwrap();
        text
    }
}
