//! Restore fork choice from the newest snapshot that still checks out.
//!
//! The walk is newest `fc_snapshot` row, then the older rows, then the anchor store the
//! caller already built. A bad hash, a bad length, a parent walk that misses its anchor, a
//! finalized block that does not descend from that anchor, an anchor that does not descend
//! from the operator anchor, a missing block body, a missing state, or a corrupt state skips
//! that row, logs why, and counts one fallback. A corrupt state also counts in its own alert
//! counter: its root is checked against the root it was stored under. A database error, a tick that
//! fails, a recorded import that will not replay, or no durable anchor fails the startup.
//!
//! **The operator anchor.** The stored blocks must lead from the restart base down to the base before
//! it, which the base names: that one led to the anchor of the operator when it was the base. Each block
//! of the walk must have its root, and a lower slot than its child. Where they do not lead there, the
//! startup fails with [`Error::BrokenAncestry`]: the weak-subjectivity checkpoint says nothing about such
//! a chain. The replay takes only descendants of the base or of a snapshot on the chain of the base. A
//! recorded import on another branch, which finality left, is skipped. If a block of that branch is lost,
//! nothing says which branch it was, and the startup fails too.
//!
//! **The log.** `import.log` has no record at or below the slot of the base but those of the base
//! ([`super::durable`]). So a snapshot from before the base must have the block of the base.
//!
//! **The votes.** They come from the snapshot and from the attestations and the attester slashings of each
//! replayed block, as at its import. A vote of gossip that is in neither is lost.
//!
//! No usable row still replays `import.log` onto that anchor store and ticks it to the wall
//! clock. [`restore_latest`] returns no store for that case. The caller runs `catch_up`.
//!
//! The snapshot has no block bodies and no states. Those come from `blocks`, from the
//! snappy `states` rows, and from the files of the restart base and of the operator anchor. Only a
//! block that opens an epoch has a `states` row. The restore installs those rows and the files of
//! the bases. It rebuilds only the states that fork choice and the replay read: the anchor, the
//! justified block, each block of the current epoch, the parent and the attestation targets of
//! each replayed import, and the head. Another block without a state stays without one until the
//! core rebuilds it at the first use (`rebuild_missing_state`).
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
use std::collections::HashSet;
use std::fmt::Display;
use std::time::Instant;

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

use crate::core::{Committees, Votes};
use crate::import::block::Aggregator;
use crate::persist::deposit_verdicts;
use crate::persist::durable::{Base, BaseKind, ElStatus, FileReads, FileSet, ImportRecord};

/// The durable files a state rebuild reads. The core does not open a second [`FileSet`].
pub(crate) trait StateFiles {
    /// The base CURRENT names, or `None` before the first anchor.
    fn current_base(&self) -> Result<Option<Base>, crate::persist::durable::Error>;
    /// The SSZ of the state in `anchor-<root>/`.
    fn anchor_state(
        &self,
        root: [u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::persist::durable::Error>;
}

impl StateFiles for FileSet {
    fn current_base(&self) -> Result<Option<Base>, crate::persist::durable::Error> {
        FileSet::current_base(self)
    }

    fn anchor_state(
        &self,
        root: [u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::persist::durable::Error> {
        FileSet::anchor_state(self, root)
    }
}

impl StateFiles for FileReads {
    fn current_base(&self) -> Result<Option<Base>, crate::persist::durable::Error> {
        FileReads::current_base(self)
    }

    fn anchor_state(
        &self,
        root: [u8; 32],
    ) -> Result<Option<Vec<u8>>, crate::persist::durable::Error> {
        FileReads::anchor_state(self, root)
    }
}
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
    /// States rebuilt while the imports after the base replayed.
    pub rebuilt_states: u64,
    /// Transitions that those rebuilds ran.
    pub rebuilt_transitions: u64,
}

/// `chain_fc_restore_*`. Epoch 0 is a real snapshot, so a missing epoch stays unset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestoreStats {
    /// The epoch of the row that was used.
    pub snapshot_epoch: Option<u64>,
    /// The slot of the newest block in that row. The replay starts after it.
    pub snapshot_slot: Option<u64>,
    /// The first replayed slot, or the snapshot tip when nothing was replayed.
    pub replayed_from_slot: Option<u64>,
    /// The last replayed slot, or the snapshot tip when nothing was replayed.
    pub replayed_to_slot: Option<u64>,
    /// Rows skipped before the one that was used, or every row when none was.
    pub fallbacks: u64,
    /// The [`Self::fallbacks`] whose cause was a corrupt stored state. Any is worth an alert.
    pub corrupt_states: u64,
    /// States that the restore rebuilt by running stored blocks, because they had no row.
    pub rebuilt_states: u64,
    /// Transitions that those rebuilds ran.
    pub rebuilt_transitions: u64,
    /// The time of `install_states`, in milliseconds.
    pub install_states_ms: u64,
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
    /// The stored blocks do not lead from the restart base to the base before it, or a block below a
    /// recorded import is lost.
    #[error(
        "block {from} does not lead to the operator anchor {operator}: a stored block is lost, or the \
         data directory was changed. Start with a new data directory from a checkpoint"
    )]
    BrokenAncestry {
        /// Where the walk started.
        from: Root,
        /// The anchor of the operator.
        operator: Root,
    },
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
/// A database or file error, a tick failure, a replay failure, no durable anchor, or a base or an
/// import that does not lead to the operator anchor. A row that does not check out is a fallback, not
/// an error.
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
    let records = files.read_imports()?;
    let mut fallbacks = 0u64;
    let mut corrupt_states = 0u64;
    let txn = env.begin_ro_txn()?;
    let disk = Disk {
        txn: &txn,
        schedule,
        config,
        files,
        operator: Root::from(base.anchor.root),
        before: Root::from(base.before),
        base: Some(&base),
        progress,
        rebuilt: Cell::new(0),
        transitions: Cell::new(0),
    };
    disk.check_base::<E>(&base)?;
    if rows.is_empty() {
        return Ok(Outcome {
            store: None,
            stats: RestoreStats::default(),
            payloads: Vec::new(),
        });
    }
    for (epoch, bytes) in rows {
        match apply_snapshot::<E, _>(&disk, &records, now_ms, &bytes) {
            Err(Refusal::Startup(err)) => return Err(err),
            Err(Refusal::Unusable(why) | Refusal::NotReplayed(why)) => {
                tracing::warn!(epoch, %why, "fork-choice snapshot skipped");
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
                        snapshot_slot: Some(done.tip),
                        replayed_from_slot: Some(
                            done.replayed.first().copied().unwrap_or(done.tip),
                        ),
                        replayed_to_slot: Some(done.replayed.last().copied().unwrap_or(done.tip)),
                        fallbacks,
                        corrupt_states,
                        rebuilt_states: done.rebuilt_states,
                        rebuilt_transitions: done.rebuilt_transitions,
                        install_states_ms: done.install_states_ms,
                    },
                    payloads: done.payloads,
                });
            }
        }
    }
    tracing::warn!(
        fallbacks,
        base = %Root::from(base.root),
        "no fork-choice snapshot is usable: the start replays from the restart base"
    );
    Ok(Outcome {
        store: None,
        stats: RestoreStats {
            fallbacks,
            corrupt_states,
            rebuilt_states: 0,
            rebuilt_transitions: 0,
            install_states_ms: 0,
            ..RestoreStats::default()
        },
        payloads: Vec::new(),
    })
}

/// Replays `import.log` onto `store` and ticks it to `now_ms`. `store` is the anchor store.
/// [`restore_latest`] checked the base of that store.
///
/// # Errors
///
/// A database or file error, a tick failure, a replay failure, no durable anchor, or an import that
/// does not lead to the operator anchor.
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
    let (anchor, before) = files.current_anchor()?.ok_or(Error::NoAnchor)?;
    let records = files.read_imports()?;
    let txn = env.begin_ro_txn()?;
    let disk = Disk {
        txn: &txn,
        schedule,
        config,
        files,
        operator: Root::from(anchor.root),
        before: Root::from(before),
        base: None,
        progress,
        rebuilt: Cell::new(0),
        transitions: Cell::new(0),
    };
    let (replayed, payloads) =
        tick_and_replay(&disk, store, &records, now, tip).map_err(|refusal| match refusal {
            Refusal::Startup(err) => err,
            Refusal::CorruptState(err) => Error::Replay(err.to_string()),
            Refusal::Unusable(why) | Refusal::NotReplayed(why) => Error::Replay(why),
        })?;
    Ok(CaughtUp {
        replayed_from: replayed.first().copied(),
        replayed_to: replayed.last().copied(),
        payloads,
        rebuilt_states: disk.rebuilt.get(),
        rebuilt_transitions: disk.transitions.get(),
    })
}

/// Rebuilds the post-state of block `root` from the nearest stored state, and installs it.
///
/// A block that already has a state, or that the store does not hold, is left as it is.
/// The walk is the one of a restore: at most one epoch of blocks while each epoch has a row.
///
/// # Errors
///
/// The disk could not be read, a stored state is corrupt, or a stored block did not replay.
pub(crate) fn rebuild_missing_state<E: Preset>(
    env: &WriterEnv,
    files: &FileSet,
    schedule: &ForkSchedule,
    config: &ChainConfig,
    store: &mut Store<E>,
    root: Root,
) -> Result<(), String> {
    if store.block_state(root).is_some() || store.block(root).is_none() {
        return Ok(());
    }
    let Some(base) = files.current_base().map_err(|err| err.to_string())? else {
        return Err("no durable anchor".into());
    };
    let txn = env.begin_ro_txn().map_err(|err| err.to_string())?;
    let disk = Disk {
        txn: &txn,
        schedule,
        config,
        files,
        operator: Root::from(base.anchor.root),
        before: Root::from(base.before),
        base: Some(&base),
        progress: &|| (),
        rebuilt: Cell::new(0),
        transitions: Cell::new(0),
    };
    disk.ensure_state(store, root)
        .map_err(|refusal| match refusal {
            Refusal::Startup(err) => err.to_string(),
            Refusal::CorruptState(err) => err.to_string(),
            Refusal::Unusable(why) | Refusal::NotReplayed(why) => why,
        })
}

/// The post-states of the walk to `root`, from the nearest stored state. The core installs them.
///
/// # Errors
///
/// The disk could not be read, a stored state is corrupt, or a stored block did not replay.
pub(crate) fn rebuild_walk<E: Preset>(
    env: &WriterEnv,
    files: &dyn StateFiles,
    schedule: &ForkSchedule,
    config: &ChainConfig,
    root: Root,
) -> Result<Vec<(Root, BeaconState<E>)>, String> {
    let Some(base) = files.current_base().map_err(|err| err.to_string())? else {
        return Err("no durable anchor".into());
    };
    let txn = env.begin_ro_txn().map_err(|err| err.to_string())?;
    let disk = Disk {
        txn: &txn,
        schedule,
        config,
        files,
        operator: Root::from(base.anchor.root),
        before: Root::from(base.before),
        base: Some(&base),
        progress: &|| (),
        rebuilt: Cell::new(0),
        transitions: Cell::new(0),
    };
    disk.walked(root).map_err(|refusal| match refusal {
        Refusal::Startup(err) => err.to_string(),
        Refusal::CorruptState(err) => err.to_string(),
        Refusal::Unusable(why) | Refusal::NotReplayed(why) => why,
    })
}

/// The blocks of `store` lead from `current` to `ancestor`.
pub(crate) fn descends<E: Preset>(store: &Store<E>, mut current: Root, ancestor: Root) -> bool {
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

/// The anchor of the snapshot `store` is on the chain of `base`, and the store has each block that
/// `import.log` lost when `base` became the restart base.
fn is_on_chain_of<E: Preset>(
    disk: &Disk<'_, impl ReadTxn>,
    store: &Store<E>,
    base: &Base,
) -> Result<bool, Error> {
    let (base, anchor) = (Root::from(base.root), store.anchor_root());
    let (Some((base_slot, _)), Some(block)) = (disk.header::<E>(base)?, store.block(anchor)) else {
        return Ok(false);
    };
    let (from, to, floor) = if block.slot > base_slot {
        (anchor, base, base_slot)
    } else if store.block(base).is_some() {
        (base, anchor, block.slot)
    } else {
        return Ok(false);
    };
    let end = disk.walk_down::<E>(from, floor, |root| root == to)?;
    Ok(matches!(end, WalkEnd::Met(_)))
}

struct Done<E: Preset> {
    store: Store<E>,
    replayed: Vec<u64>,
    tip: u64,
    payloads: Vec<PayloadNote>,
    rebuilt_states: u64,
    rebuilt_transitions: u64,
    install_states_ms: u64,
}

/// Why one snapshot was not restored. Only [`Refusal::Startup`] stops the walk.
enum Refusal {
    /// A check failed, or a block or a state is not stored. Why, which the walk logs.
    Unusable(String),
    /// A stored block did not replay. Why, which is in the log.
    NotReplayed(String),
    /// A stored state did not decode to its root.
    CorruptState(DecodeError),
    /// The startup fails.
    Startup(Error),
}

impl Refusal {
    fn unusable(why: impl Display) -> Self {
        Self::Unusable(why.to_string())
    }
}

impl<T: Into<Error>> From<T> for Refusal {
    fn from(err: T) -> Self {
        Self::Startup(err.into())
    }
}

fn apply_snapshot<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    records: &[ImportRecord],
    now_ms: u64,
    bytes: &[u8],
) -> Result<Done<E>, Refusal> {
    let mut store = persist::decode_snapshot::<E>(bytes).map_err(Refusal::unusable)?;
    let base = disk
        .base
        .ok_or_else(|| Refusal::unusable("there is no restart base"))?;
    let (finalized, anchor) = (store.finalized_checkpoint().root, store.anchor_root());
    if !descends(&store, finalized, anchor) {
        return Err(Refusal::unusable(format!(
            "its finalized block {finalized} does not descend from its anchor {anchor}"
        )));
    }
    persist::check_ancestry(&store).map_err(Refusal::unusable)?;
    if !is_on_chain_of(disk, &store, base)? {
        return Err(Refusal::unusable(format!(
            "its anchor {anchor} is not on the chain of the restart base {}, or it does not have that \
             block",
            Root::from(base.root)
        )));
    }
    install_bodies(disk, &mut store)?;
    let begun = Instant::now();
    install_states(disk, &mut store)?;
    let install_states_ms = u64::try_from(begun.elapsed().as_millis()).unwrap_or(u64::MAX);
    persist::rebuild_indexes(&mut store).map_err(Refusal::unusable)?;
    persist::clear_proposer_boost(&mut store);
    let tip = tip_slot(&store);
    let now = now_ms.max(store.time_ms());
    let (replayed, payloads) = tick_and_replay(disk, &mut store, records, now, tip)?;
    let head = get_head(&store).map_err(Refusal::unusable)?.root;
    disk.ensure_state(&mut store, head)?;
    disk.ensure_current_epoch(&mut store)?;
    Ok(Done {
        store,
        replayed,
        tip,
        payloads,
        rebuilt_states: disk.rebuilt.get(),
        rebuilt_transitions: disk.transitions.get(),
        install_states_ms,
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
    files: &'a dyn StateFiles,
    /// The anchor of the operator.
    operator: Root,
    /// The base before the restart base, where each walk ends. Of an operator anchor: itself.
    before: Root,
    /// The restart base: its state is a file, not a `states` row. `None` if the store has it already.
    base: Option<&'a Base>,
    /// Told of each read.
    progress: &'a dyn Fn(),
    /// States rebuilt in this restore.
    rebuilt: Cell<u64>,
    /// Transitions run to rebuild those states.
    transitions: Cell<u64>,
}

/// How [`Disk::walk_down`] ends.
enum WalkEnd {
    /// At this block, which it looks for.
    Met(Root),
    /// At the floor or below it.
    Passed,
    /// A block is not stored, its bytes have another root, or its slot is not below the one of its child.
    Broken,
}

impl<T: ReadTxn> Disk<'_, T> {
    /// The slot and the parent of the stored block `root`, from its bytes. `None` if it is not stored, or
    /// if the bytes have another root.
    fn header<E: Preset>(&self, root: Root) -> Result<Option<(Slot, Root)>, Error> {
        let Some(stored) = store_schema::blocks::stored(self.txn, &root.0)? else {
            return Ok(None);
        };
        let block = ForkedBlock::<E>::from_ssz_bytes_by_slot(&stored.ssz, self.schedule);
        let block = block.ok().filter(|block| block.message_root() == root);
        Ok(block.map(|block| (block.slot(), Root::from(stored.parent))))
    }

    /// Walks the stored blocks from `from` down, to the first one that `is_end` takes, and not below the
    /// slot `floor`. Each block is a step: without finality the walk is long.
    fn walk_down<E: Preset>(
        &self,
        from: Root,
        floor: Slot,
        is_end: impl Fn(Root) -> bool,
    ) -> Result<WalkEnd, Error> {
        let (mut at, mut below) = (from, Slot::MAX);
        loop {
            (self.progress)();
            let Some((slot, parent)) = self.header::<E>(at)?.filter(|(slot, _)| *slot < below)
            else {
                return Ok(WalkEnd::Broken);
            };
            if is_end(at) {
                return Ok(WalkEnd::Met(at));
            }
            if slot <= floor {
                return Ok(WalkEnd::Passed);
            }
            (at, below) = (parent, slot);
        }
    }

    fn broken(&self, from: Root) -> Error {
        Error::BrokenAncestry {
            from,
            operator: self.operator,
        }
    }

    /// The stored blocks lead from `base` to the base before it. The anchor of the operator is the first
    /// base.
    fn check_base<E: Preset>(&self, base: &Base) -> Result<(), Error> {
        if base.kind == BaseKind::Anchor {
            return Ok(());
        }
        self.walk_to_before::<E>(Root::from(base.root), |_| false)?;
        Ok(())
    }

    /// Walks from `from` down to the first block that `is_end` takes, or to the base before the restart
    /// base. Gives the block where it ends, or the error that it meets none of them.
    fn walk_to_before<E: Preset>(
        &self,
        from: Root,
        is_end: impl Fn(Root) -> bool,
    ) -> Result<Root, Error> {
        let Some((floor, _)) = self.header::<E>(self.before)? else {
            return Err(self.broken(from));
        };
        match self.walk_down::<E>(from, floor, |at| at == self.before || is_end(at))? {
            WalkEnd::Met(at) => Ok(at),
            WalkEnd::Passed | WalkEnd::Broken => Err(self.broken(from)),
        }
    }

    /// `true` if finality left the branch of block `root`, which is not in `store`: it meets no block of
    /// `store`, and it leads to the base before the restart base. `false` if it meets one, so the log lost an
    /// import between the two. A branch that leads to neither is an error: finality leaves no branch below
    /// the anchor of the operator.
    fn is_left<E: Preset>(&self, store: &Store<E>, root: Root) -> Result<bool, Error> {
        let end = self.walk_to_before::<E>(root, |at| store.block(at).is_some())?;
        Ok(store.block(end).is_none())
    }

    /// A block that is not stored, or is not a Gloas block, makes the snapshot unusable.
    fn block<E: Preset>(&self, root: Root) -> Result<SignedBeaconBlock<E>, Refusal> {
        (self.progress)();
        let stored = store_schema::blocks::stored(self.txn, &root.0)?
            .ok_or_else(|| Refusal::unusable(format!("block {root} is not stored")))?;
        match ForkedBlock::<E>::from_ssz_bytes_by_slot(&stored.ssz, self.schedule) {
            Ok(ForkedBlock::Gloas(signed)) => Ok(signed),
            _ => Err(Refusal::unusable(format!(
                "block {root} does not decode as a Gloas block"
            ))),
        }
    }

    /// The post-state of `block` from the restart base, from the operator anchor beside it, or from its
    /// `states` row, if it has one.
    fn state<E: Preset>(
        &self,
        root: Root,
        block: &BeaconBlock<E>,
    ) -> Result<Option<BeaconState<E>>, Refusal> {
        (self.progress)();
        let state_root = &block.state_root.0;
        let decoded = |ssz: &[u8]| {
            state_snapshot::decode_ssz(state_root, ssz)
                .map(Some)
                .map_err(Refusal::CorruptState)
        };
        if let Some(base) = self.base {
            if base.root == root.0 {
                return decoded(&base.state);
            }
            if self.operator == root {
                if let Some(ssz) = self.files.anchor_state(root.0)? {
                    return decoded(&ssz);
                }
            }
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
        store: &mut Store<E>,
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
                return Err(Refusal::unusable(format!(
                    "block {at} is not at a lower slot than its child"
                )));
            }
            if let Some(state) = self.state(at, &block)? {
                break state;
            }
            below = block.slot;
            path.push(at);
            at = block.parent_root;
        };
        let mut caches = TransitionCaches::default();
        for root in path.into_iter().rev() {
            let block = self.block(root)?;
            let deposits = Stored::new(self.txn);
            transition(self.config, &deposits, &mut state, &block, &mut caches)
                .map_err(|err| deposits.not_replayed(block.message.slot, root, &err))?;
            self.transitions
                .set(self.transitions.get().saturating_add(1));
            // A pruned ancestor can still be on the walk. The store holds only its descendants.
            if store.block(root).is_some() {
                persist::install_block_state(store, root, state.clone())
                    .map_err(Refusal::unusable)?;
                self.rebuilt.set(self.rebuilt.get().saturating_add(1));
            }
        }
        Ok(state)
    }

    /// The post-states from the nearest stored state up to `root`. One [`TransitionCaches`]
    /// covers the walk. The walk does not read the fork-choice store.
    fn walked<E: Preset>(&self, root: Root) -> Result<Vec<(Root, BeaconState<E>)>, Refusal> {
        let mut path = Vec::new();
        let mut at = root;
        let mut below = u64::MAX;
        let mut state = loop {
            let block = self.block::<E>(at)?.message;
            if block.slot >= below {
                return Err(Refusal::unusable(format!(
                    "block {at} is not at a lower slot than its child"
                )));
            }
            if let Some(state) = self.state(at, &block)? {
                break state;
            }
            below = block.slot;
            path.push(at);
            at = block.parent_root;
        };
        if path.is_empty() {
            return Ok(vec![(root, state)]);
        }
        let mut states = Vec::with_capacity(path.len());
        let mut caches = TransitionCaches::default();
        for root in path.into_iter().rev() {
            let block = self.block(root)?;
            let deposits = Stored::new(self.txn);
            transition(self.config, &deposits, &mut state, &block, &mut caches)
                .map_err(|err| deposits.not_replayed(block.message.slot, root, &err))?;
            states.push((root, state.clone()));
        }
        Ok(states)
    }

    /// Installs the rebuilt state of block `root` when it has none. A block that is not in `store`
    /// is refused before the disk is read.
    fn ensure_state<E: Preset>(&self, store: &mut Store<E>, root: Root) -> Result<(), Refusal> {
        if store.block_state(root).is_some() {
            return Ok(());
        }
        if store.block(root).is_none() {
            return Err(Refusal::unusable(format!(
                "fork choice has no block {root}"
            )));
        }
        let state = self.rebuilt_state(store, root)?;
        if store.block_state(root).is_none() {
            persist::install_block_state(store, root, state).map_err(Refusal::unusable)?;
        }
        Ok(())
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

    /// The replay of a block gives its votes to fork choice, which reads the state of each
    /// attestation target. A target the store does not hold, or a walk that cannot rebuild it,
    /// leaves that vote as it is.
    fn ensure_vote_targets<E: Preset>(
        &self,
        store: &mut Store<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), Refusal> {
        for attestation in block.message.body.attestations.iter() {
            let target = attestation.data.target.root;
            if store.block(target).is_none() || store.block_state(target).is_some() {
                continue;
            }
            match self.ensure_state(store, target) {
                Ok(()) => {}
                Err(Refusal::Unusable(_) | Refusal::NotReplayed(_)) => {}
                Err(refusal) => return Err(refusal),
            }
        }
        Ok(())
    }

    /// `get_head` reads the state of each current-epoch block whose EMPTY or FULL node is a
    /// leaf (`get_voting_source`). A verified payload makes one of those nodes a leaf even when
    /// the block has a child.
    fn ensure_current_epoch<E: Preset>(&self, store: &mut Store<E>) -> Result<(), Refusal> {
        let epoch = fork_choice::get_current_store_epoch(store);
        let roots: Vec<Root> = store
            .block_roots()
            .filter(|root| {
                store
                    .block(*root)
                    .is_some_and(|block| E::epoch_at_slot(block.slot) == epoch)
            })
            .collect();
        for root in roots {
            self.ensure_state(store, root)?;
        }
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
            .ok_or_else(|| Refusal::unusable(format!("block {} has no state", checkpoint.root)))?;
        let mut state = before.clone();
        let start = E::start_slot_at_epoch(checkpoint.epoch);
        if state.slot >= start {
            return Ok(state);
        }
        let version = self.config.genesis_fork_version();
        let proof = if pending_deposit_signature_sets(&state, start, version).is_empty() {
            None
        } else {
            let child = child_after(store, checkpoint.root, start);
            Some(child.ok_or_else(|| {
                Refusal::unusable(format!(
                    "no block after slot {start} proves the deposits of checkpoint block {}",
                    checkpoint.root
                ))
            })?)
        };
        let deposits = Stored::new(self.txn);
        run_with(self.config, &deposits, |bls| {
            process_slots_with(&mut state, start, bls, &mut TransitionCaches::default())
        })
        .map_err(|err| deposits.not_replayed(start, checkpoint.root, &err))?;
        if let Some(child) = proof {
            let block = self.block(child)?;
            transition(
                self.config,
                &deposits,
                &mut state.clone(),
                &block,
                &mut TransitionCaches::default(),
            )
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
        persist::install_block(store, root, signed.message).map_err(Refusal::unusable)?;
    }
    Ok(())
}

/// Installs each stored state of the snapshot's blocks, then rebuilds only the states that
/// fork choice reads before the first live import: the anchor, the justified block, and each
/// block of the current epoch.
fn install_states<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    store: &mut Store<E>,
) -> Result<(), Refusal> {
    let roots: Vec<Root> = store.block_roots().collect();
    for root in roots {
        let Some(block) = store.block(root) else {
            continue;
        };
        if let Some(state) = disk.state(root, block)? {
            persist::install_block_state(store, root, state).map_err(Refusal::unusable)?;
        }
    }
    disk.ensure_state(store, store.anchor_root())?;
    disk.ensure_current_epoch(store)?;
    disk.keep_justified(store)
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
    records: &[ImportRecord],
    now: u64,
    tip: u64,
) -> Result<(Vec<u64>, Vec<PayloadNote>), Refusal> {
    let tick = |store: &mut Store<E>| {
        on_tick(store, now).map_err(|err| Error::Tick(err.to_string()))?;
        disk.ensure_state(store, store.anchor_root())?;
        disk.keep_justified(store)
    };
    tick(store)?;
    disk.ensure_current_epoch(store)?;
    let replayed = replay(disk, store, records, tip)?;
    tick(store)?;
    disk.ensure_current_epoch(store)?;
    Ok(replayed)
}

fn replay<E: Preset, T: ReadTxn>(
    disk: &Disk<'_, T>,
    store: &mut Store<E>,
    records: &[ImportRecord],
    tip: u64,
) -> Result<(Vec<u64>, Vec<PayloadNote>), Refusal> {
    let wall = get_current_slot(store);
    // The imports on a branch that finality left.
    let mut left = HashSet::new();
    let (mut votes, mut committees) = (Votes::default(), Committees::default());
    let mut replayed = Vec::new();
    let mut payloads = Vec::new();
    for record in records {
        let root = Root::from(record.root);
        // A block the snapshot holds is not imported again. One at or before the tip that
        // the snapshot dropped stays out. A later block is imported once, on its first frame.
        if store.block(root).is_none() {
            if record.slot <= tip || left.contains(&root) {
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
            } else if left.contains(&parent) || disk.is_left(store, parent)? {
                tracing::debug!(%root, slot = record.slot, "finality left the branch of an import");
                left.insert(root);
                continue;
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
            disk.ensure_vote_targets(store, &signed)?;
            votes.take_block(&mut committees, store, &signed, root);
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
        transition(
            self.config,
            &self.deposits,
            state,
            block,
            &mut TransitionCaches::default(),
        )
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
    caches: &mut TransitionCaches,
) -> Result<(), StfError> {
    run_with(config, backend, |bls| {
        state_transition_with(state, block, true, bls, caches)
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
        if let Some(slot) = self.snapshot_slot {
            gauge(
                &mut encoder,
                "chain_fc_restore_snapshot_slot",
                "Slot of the newest block in the fork-choice snapshot used at startup",
                slot,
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
        )?)?;
        gauge(
            &mut encoder,
            "chain_fc_restore_rebuilt_states",
            "States rebuilt at startup because they had no stored row",
            self.rebuilt_states,
        )?;
        gauge(
            &mut encoder,
            "chain_fc_restore_install_states_ms",
            "Time of install_states at startup, in milliseconds",
            self.install_states_ms,
        )
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    #[cfg(feature = "test-hooks")]
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::{AtomicU64, Ordering};
    #[cfg(feature = "test-hooks")]
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};

    use consensus_types::common::{AttestationData, PendingDeposit, SingleAttestation};
    use consensus_types::gloas::{AttesterSlashing, IndexedAttestation};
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
    #[cfg(feature = "test-hooks")]
    use store_schema::stamp;
    use store_schema::tables::{BLOCKS, BLOCK_INDEX, DEPOSIT_VERDICTS, FC_SNAPSHOT, STATES};
    use store_schema::txn::{self, Update};
    use tree_hash::TreeHash;

    use super::{FileSet, RestoreStats};
    use crate::core::publish::Publisher;
    use crate::core::{queue, ChainCore, Operation, Outcome};
    use crate::engine::verdict::ExecutionStatus;
    use crate::events::ChainEvents;
    use crate::import::block::PermitAll;
    #[cfg(feature = "test-hooks")]
    use crate::import::store::BASE_RETRY_MS;
    #[cfg(feature = "test-hooks")]
    use crate::persist::durable::Step;
    use crate::persist::durable::{
        self, BaseFiles, BaseKind, ElStatus, ImportRecord, PayloadStatus,
    };
    use crate::persist::envelopes::envelope_of;
    use crate::persist::verdict_frame::{
        advanced, arm_at, arm_told, arm_with, chained, child, clock_at, drive_and,
        drive_with_deposits, gloas_at_genesis, import_voting, produce, restart, root_at, tip_root,
        Drive, Driven, Errors, GENESIS_TIME, INVALID_SIGNATURE,
    };
    use crate::testing::Spec;
    use crate::verify::client::{BlsOutcome, BlsVerifier};
    use ethswarm_proto::verify::BlsSet;
    use state_transition::caches::CommitteeCache;
    use tokio::time::Instant;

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
        assert_eq!(stats.snapshot_slot, Some(24));
        assert_eq!(stats.replayed_from_slot, Some(25));
        assert_eq!(stats.replayed_to_slot, Some(26));
        assert_eq!(stats.fallbacks, 0);
        assert!(
            stats.install_states_ms < 60_000,
            "install_states took {} ms",
            stats.install_states_ms
        );
    }

    /// The restore stats count each state that `install_states` rebuilds, and the time of that step.
    #[test]
    fn restore_stats_count_the_rebuilt_states() {
        let slots: Vec<u64> = (1..=16).collect();
        let chain = drive_with(chained(&slots, false, None));
        let restored = restart(&chain);
        let stats = restored.restore_stats();
        assert_eq!(stats.snapshot_epoch, Some(1), "the snapshot of slot 8");
        assert!(
            stats.install_states_ms < 60_000,
            "install_states took {} ms",
            stats.install_states_ms
        );
        let text = encode_stats(stats);
        assert!(
            text.contains("chain_fc_restore_rebuilt_states"),
            "the metrics miss the rebuilt states: {text}"
        );
        assert!(
            text.contains("chain_fc_restore_install_states_ms"),
            "the metrics miss the time of install_states: {text}"
        );
    }

    #[test]
    fn corrupt_newest_falls_back() {
        let chain = drive(&[8, 9]);
        plant_corrupt_newest(&chain.env);
        let log = Errors::default();
        let restored = tracing::subscriber::with_default(log.clone(), || restart(&chain));
        let logged = log.0.lock().unwrap().join("\n");
        for text in ["snapshot skipped", "epoch=1", "does not match the header"] {
            assert!(logged.contains(text), "{text}: {logged}");
        }
        assert!(!logged.contains("from the restart base"), "{logged}");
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
        assert_eq!((stats.snapshot_epoch, stats.snapshot_slot), (None, None));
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
        let log = Errors::default();
        let restored = tracing::subscriber::with_default(log.clone(), || restart(&chain));
        let logged = log.0.lock().unwrap().join("\n");
        for text in [
            "snapshot skipped",
            "shorter than the header",
            "replays from the restart base",
        ] {
            assert!(logged.contains(text), "{text}: {logged}");
        }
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

    /// The walk down the stored blocks tells each block.
    #[test]
    fn each_block_of_a_walk_is_a_step() {
        let chain = drive(&[1, 2, 3]);
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let steps = std::cell::Cell::new(0);
        let disk = super::Disk {
            txn: &chain.env.begin_ro_txn().unwrap(),
            schedule: &gloas_at_genesis(&config),
            config: &config,
            files: &FileSet::open(chain.dir.path()).unwrap().0,
            operator: chain.live.anchor_root(),
            before: chain.live.anchor_root(),
            base: None,
            progress: &|| steps.set(steps.get() + 1),
            rebuilt: std::cell::Cell::new(0),
            transitions: std::cell::Cell::new(0),
        };
        let tip = tip_root(&chain.live);
        let end = disk.walk_down::<Spec>(tip, 0, |root| root == disk.operator);
        assert!(matches!(end, Ok(super::WalkEnd::Met(at)) if at == disk.operator));
        assert_eq!(steps.get(), 4);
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

    /// The base that `CURRENT` names.
    fn base_of(chain: &Driven) -> durable::Base {
        let base = FileSet::open(chain.dir.path()).unwrap().1.base;
        base.expect("a base")
    }

    fn publisher() -> Publisher {
        Publisher::new(ChainEvents::new(8)).0
    }

    /// A chain with full votes to slot 33, so that slot 16 is finalized. The core does not publish, so
    /// the base is the anchor.
    fn voted() -> Driven {
        let chain = drive_and(chained(&[1], false, None), |core, millis, _| {
            (2..34).for_each(|slot| import_voting(core, millis, slot));
        });
        assert_eq!(base_of(&chain).kind, BaseKind::Anchor);
        chain
    }

    /// The chain of [`voted`] and then `more`, with a core that publishes, so it moved the restart base.
    fn finalized_and(more: impl FnOnce(&mut ChainCore<Spec>, &AtomicU64)) -> Driven {
        drive_and(chained(&[1], false, None), |core, millis, _| {
            (2..34).for_each(|slot| import_voting(core, millis, slot));
            core.publish_for_test(publisher());
            core.settle_base_for_test().unwrap();
            more(core, millis);
        })
    }

    fn finalized() -> Driven {
        let chain = finalized_and(|_, _| {});
        let root = chain.live.finalized_checkpoint().root;
        assert_eq!(chain.live.block(root).unwrap().slot, 16);
        let base = base_of(&chain);
        assert_eq!((base.kind, base.root), (BaseKind::Finalized, root.0));
        assert_eq!(base.anchor.root, operator(&chain).0);
        chain
    }

    /// The anchor that [`drive_and`] installs, whose block is at slot 0.
    fn operator(chain: &Driven) -> Root {
        let names = std::fs::read_dir(chain.dir.path().join("durable")).unwrap();
        let names = names.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let anchors: Vec<_> = names
            .filter_map(|name| name.strip_prefix("anchor-").map(str::to_owned))
            .collect();
        assert_eq!(anchors.len(), 1, "{anchors:?}");
        Root::from_slice(&hex::decode(&anchors[0]).unwrap())
    }

    /// No snapshot of the chain is good, so the base is what a restart has.
    fn spoil_snapshots(chain: &Driven) {
        (0..5).for_each(|epoch| put_snapshot(&chain.env, epoch, &[0; 4]));
    }

    /// A restart on the finalized base gives the live chain with a snapshot and without one, and then it
    /// replays only what is above the base.
    #[test]
    fn a_finalized_base_restores_the_live_chain() {
        let chain = finalized();
        let base = base_of(&chain);
        let root = Root::from(base.root);
        assert_eq!(base.before, operator(&chain).0);
        // The log lost the records that no replay on this base needs.
        let log = FileSet::open(chain.dir.path()).unwrap().1.imports;
        assert!(log.iter().any(|record| record.root == base.root));
        assert!(log.iter().all(|r| r.slot > 16 || r.root == base.root));

        for with_snapshot in [true, false] {
            if !with_snapshot {
                spoil_snapshots(&chain);
            }
            let restored = restart(&chain);
            let stats = restored.restore_stats();
            assert_eq!(stats.snapshot_epoch.is_some(), with_snapshot);
            if !with_snapshot {
                assert_eq!(stats.replayed_from_slot, Some(17));
            }
            let (store, live) = (restored.fork_choice_store(), &chain.live);
            assert_eq!(head(store).root, head(live).root);
            assert_eq!(store.finalized_checkpoint(), live.finalized_checkpoint());
            assert_eq!(store.justified_checkpoint(), live.justified_checkpoint());
            assert_own_state(store, head(store).root);
            assert!(is_payload_verified(store, root));
        }
    }

    /// The status and the envelopes of the disk follow the anchor of the operator, not the base.
    #[test]
    fn the_operator_anchor_survives_a_restart_on_a_finalized_base() {
        let chain = finalized();
        let (publisher, views) = Publisher::new(ChainEvents::new(8));
        let _core = restart(&chain).with_publisher(publisher).unwrap();
        let view = views.borrow().clone().expect("a view");
        assert_eq!((view.anchor_slot, view.finalized_slot), (0, 16));
    }

    /// A crash between the stamp and the base leaves the old base. The next start moves it.
    #[test]
    fn a_start_moves_a_base_that_a_crash_left_behind() {
        let chain = voted();
        let mut core = restart(&chain).with_publisher(publisher()).unwrap();
        core.settle_base_for_test().unwrap();
        let finalized = core.fork_choice_store().finalized_checkpoint().root;
        drop(core);
        assert_eq!(base_of(&chain).root, finalized.0);
    }

    /// The imports go on while a base is written, and only the newest finalized block waits for it. The
    /// stamp that names a base finalized is on disk before its write ends.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn imports_go_on_while_a_base_is_written() {
        let chain = voted();
        let (reached, at_state) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();
        let held = Mutex::new(held);
        let swapped = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&swapped);
        let files = FileSet::open_crashing(chain.dir.path(), move |step, name| {
            match (step, name) {
                (Step::Written, "state.ssz") => {
                    let _ = reached.send(());
                    // Until the test drops the sender, also in a panic.
                    let _ = held.lock().unwrap().recv();
                }
                (Step::Swapped, _) => seen.lock().unwrap().push(name.to_owned()),
                _ => {}
            }
            false
        });
        let millis = Arc::new(AtomicU64::new(0));
        clock_at(&millis, 33);
        let core = arm_with(&chain, files.unwrap(), Arc::clone(&millis), Arc::new(|| ()));
        let mut core = core.unwrap().with_publisher(publisher()).unwrap();
        // Dropped before the core, which waits for the write.
        let let_go = release;

        at_state.recv().unwrap();
        let first = root_at(core.fork_choice_store(), 16);
        let stamp = stamp::read(&chain.env.begin_ro_txn().unwrap()).unwrap();
        assert_eq!(stamp.unwrap().finalized_root, first.0);
        for slot in 34..50 {
            import_voting(&mut core, &millis, slot);
            core.refresh_for_test();
        }
        let store = core.fork_choice_store();
        assert_eq!(store.block(core.head().block_root).unwrap().slot, 49);
        let last = store.finalized_checkpoint().root;
        assert_eq!(store.block(last).unwrap().slot, 32);
        assert!(swapped.lock().unwrap().is_empty());

        drop(let_go);
        core.settle_base_for_test().unwrap();
        let names = [first, last].map(|root| format!("finalized-{}", hex::encode(root.0)));
        assert_eq!(*swapped.lock().unwrap(), names);
        drop(core);
        let base = base_of(&chain);
        assert_eq!((base.root, base.before), (last.0, first.0));
    }

    /// A write that fails is in the log, and comes again after a pause for the same finalized block.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_failed_write_of_a_base_is_tried_again() {
        let chain = voted();
        let failed = AtomicBool::new(false);
        let files = FileSet::open_crashing(chain.dir.path(), move |step, name| {
            (step, name) == (Step::Written, "state.ssz") && !failed.swap(true, Ordering::Relaxed)
        });
        let millis = Arc::new(AtomicU64::new(0));
        let slot_ms = clock_at(&millis, 33).slot_duration_ms();
        let core = arm_with(&chain, files.unwrap(), Arc::clone(&millis), Arc::new(|| ()));
        let mut core = core.unwrap().with_publisher(publisher()).unwrap();
        let finalized = core.fork_choice_store().finalized_checkpoint().clone();

        assert!(core.wait_base_for_test());
        let log = Errors::default();
        tracing::subscriber::with_default(log.clone(), || core.refresh_for_test());
        let logged = log.0.lock().unwrap().join("\n");
        for text in ["is not the restart base yet", "injected crash"] {
            assert!(logged.contains(text), "{logged}");
        }
        core.refresh_for_test();
        assert!(!core.wait_base_for_test(), "no pause");

        clock_at(&millis, 34 + BASE_RETRY_MS / slot_ms);
        core.refresh_for_test();
        core.settle_base_for_test().unwrap();
        assert_eq!(*core.fork_choice_store().finalized_checkpoint(), finalized);
        drop(core);
        assert_eq!(base_of(&chain).root, finalized.root.0);
    }

    /// Two branches above the finalized block, and only the votes in the blocks decide between them: a
    /// restart without a snapshot has the same head.
    #[test]
    fn the_votes_of_the_replayed_blocks_give_the_same_head() {
        let mut roots = Vec::new();
        let chain = finalized_and(|core, millis| {
            let one = import_from(core, millis, (34, 33), true);
            let other = import_from(core, millis, (35, 33), false);
            // Without votes the higher root wins, so the votes are for the lower one.
            let (voted_for, higher) = if one < other { (34, other) } else { (35, one) };
            import_from(core, millis, (36, voted_for), true);
            import_from(core, millis, (37, 36), true);
            let tip = import_from(core, millis, (38, 37), true);
            roots = vec![tip, higher];
        });
        assert_eq!(head(&chain.live).root, roots[0]);
        spoil_snapshots(&chain);
        // No block of the replay is in the current slot, so none has the proposer boost.
        let restored = arm_at(&chain, 39).unwrap();
        assert_eq!(restored.restore_stats().snapshot_epoch, None);
        let store = restored.fork_choice_store();
        assert!(store.block(roots[1]).is_some(), "both branches are there");
        assert_eq!(head(store).root, roots[0]);
    }

    /// A chain on a finalized base, whose only good snapshot is the one of `slot`.
    fn with_early_snapshot(slot: u64) -> Driven {
        let mut early = Vec::new();
        let chain = drive_and(chained(&[1], false, None), |core, millis, _| {
            (2..=slot).for_each(|slot| import_voting(core, millis, slot));
            early = fork_choice::persist::encode_snapshot(core.fork_choice_store());
            fork_choice::persist::set_header_epoch(&mut early, 0).unwrap();
            (slot + 1..34).for_each(|slot| import_voting(core, millis, slot));
            core.publish_for_test(publisher());
            core.settle_base_for_test().unwrap();
        });
        spoil_snapshots(&chain);
        put_snapshot(&chain.env, 0, &early);
        chain
    }

    /// A snapshot from before the first finality builds on the state of the operator anchor, which has
    /// no row. Its dir is kept beside the finalized base. The snapshot has the block of that base.
    #[test]
    fn a_snapshot_on_the_operator_anchor_reads_the_kept_anchor() {
        let chain = with_early_snapshot(20);
        assert_eq!(base_of(&chain).kind, BaseKind::Finalized);
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, Some(0));
        let store = restored.fork_choice_store();
        assert_eq!(head(store).root, head(&chain.live).root);
    }

    /// A chain with two imports on a branch that forks below slot 16, which is the restart base, and then
    /// `more`. Gives their slots and roots. Each slot that the chain skips loses votes: with one more in an
    /// epoch, finality stops.
    fn left_by_finality(
        more: impl FnOnce(&mut ChainCore<Spec>, &AtomicU64),
    ) -> (Driven, Vec<(u64, Root)>) {
        let mut beside = Vec::new();
        let chain = drive_and(chained(&[1], false, None), |core, millis, _| {
            (2..20).for_each(|slot| import_voting(core, millis, slot));
            beside.push((20, import_from(core, millis, (20, 14), false)));
            import_from(core, millis, (21, 19), true);
            (22..28).for_each(|slot| import_voting(core, millis, slot));
            beside.push((28, import_from(core, millis, (28, 20), false)));
            import_from(core, millis, (29, 27), true);
            (30..34).for_each(|slot| import_voting(core, millis, slot));
            core.publish_for_test(publisher());
            core.settle_base_for_test().unwrap();
            more(core, millis);
        });
        spoil_snapshots(&chain);
        (chain, beside)
    }

    /// The advance takes the imports of the other branches out of the log. A log that has them still is no
    /// error.
    #[test]
    fn an_import_that_finality_left_is_not_replayed() {
        let (chain, beside) = left_by_finality(|_, _| {});
        assert_eq!(base_of(&chain).root, root_at(&chain.live, 16).0);
        let loaded = FileSet::open(chain.dir.path()).unwrap().1;
        assert!(beside.iter().all(|(_, root)| !loaded.is_imported(&root.0)));
        for (slot, root) in &beside {
            record(&chain, *slot, *root);
        }
        let restored = restart(&chain);
        let store = restored.fork_choice_store();
        assert_eq!(head(store).root, head(&chain.live).root);
        assert!(beside.iter().all(|(_, root)| store.block(*root).is_none()));
    }

    /// The block of slot 28 is above the base, and its branch forks below the base before that one.
    #[test]
    fn a_branch_from_below_the_base_before_does_not_stop_a_start() {
        let mut before = Root::ZERO;
        let (chain, _) = left_by_finality(|core, millis| {
            before = root_at(core.fork_choice_store(), 16);
            (34..42).for_each(|slot| import_voting(core, millis, slot));
            core.refresh_for_test();
            core.settle_base_for_test().unwrap();
        });
        let base = base_of(&chain);
        let want = (root_at(&chain.live, 24).0, before.0);
        assert_eq!((base.root, base.before), want);
        let restored = arm_at(&chain, 41).unwrap();
        assert_eq!(restored.restore_stats().snapshot_epoch, None);
        let store = restored.fork_choice_store();
        assert_eq!(head(store).root, head(&chain.live).root);
    }

    /// The stored parent of an import is at the slot of the anchor or of the base, and it leads nowhere.
    #[test]
    fn an_import_on_a_foreign_block_stops_the_start() {
        for (chain, slot) in [(voted(), 0), (finalized(), 16), (finalized(), 0)] {
            spoil_snapshots(&chain);
            let foreign = copy_on(&chain, slot, Root::repeat_byte(0x77));
            record(&chain, 33, copy_on(&chain, 33, foreign));
            let err = arm_at(&chain, 33).err().unwrap();
            let want = super::Error::BrokenAncestry {
                from: foreign,
                operator: operator(&chain),
            };
            assert!(err.contains(&want.to_string()), "slot {slot}: {err}");
        }
    }

    /// Stores the head block of `chain` again, at `slot` and on `parent`. Gives its root.
    fn copy_on(chain: &Driven, slot: u64, parent: Root) -> Root {
        let mut message = chain.live.block(head(&chain.live).root).unwrap().clone();
        (message.slot, message.parent_root) = (slot, parent);
        let signature = [0; 96];
        let ssz = SignedBeaconBlock { message, signature }.as_ssz_bytes();
        let schedule = gloas_at_genesis(&ChainConfig::load(Network::Sepolia).unwrap());
        let txn = txn::begin(&chain.env).unwrap();
        let (_, root) = store_schema::blocks::put::<Spec>(&txn, &schedule, &ssz).unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        Root::from(root)
    }

    fn record(chain: &Driven, slot: u64, root: Root) {
        let record = ImportRecord {
            root: root.0,
            slot,
            payload_status: PayloadStatus::Pending,
            el_status: ElStatus::NotVerified,
        };
        let mut files = FileSet::open(chain.dir.path()).unwrap().0;
        files.record_import(&record).unwrap();
    }

    /// A snapshot without the block of the base is not used: the log lost the imports between them.
    #[test]
    fn a_snapshot_from_before_the_base_is_not_used() {
        let chain = with_early_snapshot(8);
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, None);
        let store = restored.fork_choice_store();
        assert_eq!(head(store).root, head(&chain.live).root);
    }

    /// A start checks the blocks from the base down to the base before it, and none below. Each must have
    /// its root.
    #[test]
    fn a_start_walks_to_the_base_before() {
        let chain = finalized_and(|core, millis| {
            (34..42).for_each(|slot| import_voting(core, millis, slot));
            core.refresh_for_test();
            core.settle_base_for_test().unwrap();
        });
        spoil_snapshots(&chain);
        let base = base_of(&chain);
        assert_eq!(base.root, root_at(&chain.live, 24).0);
        let between = parent_of(&chain, base.root);
        let below = parent_of(&chain, base.before);

        let txn = txn::begin(&chain.env).unwrap();
        let table = txn.open_table(Some(BLOCK_INDEX)).unwrap();
        assert!(txn.del(&table, below, None).unwrap());
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(arm_at(&chain, 41).err(), None);

        let txn = txn::begin(&chain.env).unwrap();
        let table = txn.open_table(Some(BLOCKS)).unwrap();
        let key = slot_root_key(23, &between);
        let ssz = txn.get::<Vec<u8>>(&table, &key).unwrap().unwrap();
        let mut block = SignedBeaconBlock::<Spec>::from_ssz_bytes(&ssz).unwrap();
        block.message.proposer_index += 1;
        txn.put(&table, key, block.as_ssz_bytes(), WriteFlags::UPSERT)
            .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let err = arm_at(&chain, 41).err().expect("a start on a broken chain");
        let want = super::Error::BrokenAncestry {
            from: Root::from(base.root),
            operator: operator(&chain),
        };
        assert!(err.contains(&want.to_string()), "{err}");
    }

    /// The walk from the base to the operator anchor needs each block between them.
    #[test]
    fn a_base_that_does_not_lead_to_the_operator_anchor_is_refused() {
        let chain = finalized();
        let base = Root::from(base_of(&chain).root);
        assert!(arm_at(&chain, 33).is_ok());
        let parent = parent_of(&chain, base.0);
        let txn = txn::begin(&chain.env).unwrap();
        let table = txn.open_table(Some(BLOCK_INDEX)).unwrap();
        assert!(txn.del(&table, parent, None).unwrap());
        txn::commit(txn, Update::Carry).unwrap();
        let err = arm_at(&chain, 33).err().unwrap();
        let want = super::Error::BrokenAncestry {
            from: base,
            operator: operator(&chain),
        };
        assert!(err.contains(&want.to_string()), "{err}");
    }

    fn parent_of(chain: &Driven, root: [u8; 32]) -> [u8; 32] {
        let txn = chain.env.begin_ro_txn().unwrap();
        let stored = store_schema::blocks::stored(&txn, &root).unwrap();
        stored.unwrap().parent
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
        // is a leaf. Without a boost and votes, one of them is the head. Only slot 32 has a row.
        // The restore rebuilds the state of the head.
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
        let parent = root_at(restored.fork_choice_store(), 15);
        restored
            .ensure_block_state_for_test(parent)
            .expect("the parent of the reorg");
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let (block, post) = child(&restored, 17, 15, &config);
        restored
            .import_prepared_for_test(&block, &post, 15, None)
            .unwrap();
    }

    /// Without finality a block that has no row and is not a leaf of the current epoch stays
    /// without a state.
    #[test]
    fn an_old_block_stays_without_a_state() {
        let slots: Vec<u64> = (1..=40).collect();
        let chain = drive_with(chained(&slots, false, None));
        let restored = restart(&chain);
        assert_eq!(restored.restore_stats().snapshot_epoch, Some(4));
        let store = restored.fork_choice_store();
        for slot in 1..=40 {
            let state = store.block_state(root_at(store, slot));
            // A stall prune keeps the newest 3 snapshots, at slots 24, 32 and 40.
            // The restore does not rebuild the other blocks of those epochs.
            assert_eq!(state.is_some(), slot >= 24 && slot % 8 == 0, "slot {slot}");
        }
    }

    /// Finality stays at epoch 0. Slot 32 is empty, so the checkpoint of epoch 4 is slot 31.
    /// Votes justify epoch 4, the node restarts at slot 40, and the next import succeeds.
    #[test]
    fn a_stall_restart_justifies_an_empty_boundary_after_prune() {
        let slots: Vec<u64> = (1..=31).collect();
        let chain = drive_and(chained(&slots, false, None), |core, millis, _| {
            (33..=40).for_each(|slot| import_voting(core, millis, slot));
        });
        assert_eq!(chain.live.finalized_checkpoint().epoch, 0);
        assert_eq!(chain.live.justified_checkpoint().epoch, 4);
        let files = FileSet::open(chain.dir.path()).unwrap();
        let millis = Arc::new(AtomicU64::new(0));
        clock_at(&millis, 40);
        let mut restored = arm_with(&chain, files, Arc::clone(&millis), Arc::new(|| ())).unwrap();
        let store = restored.fork_choice_store();
        assert!(
            store.block_state(root_at(store, 31)).is_some(),
            "slot 31 has no state after the restart"
        );
        assert_justified(&restored, 4, 31);
        import_voting(&mut restored, &millis, 41);
        let _ = head(restored.fork_choice_store());
    }

    /// A block that stays in its epoch and does not move finality does not walk leaf chains.
    #[test]
    fn a_block_that_opens_no_epoch_does_not_walk_leaves() {
        let chain = drive_and(chained(&[8], false, None), |core, millis, _| {
            crate::persist::state_snapshot::LEAF_WALKS.store(0, Ordering::Relaxed);
            import_on(core, millis, 9, 8);
            assert_eq!(
                crate::persist::state_snapshot::LEAF_WALKS.load(Ordering::Relaxed),
                0,
                "a block that opens no epoch walked leaf chains"
            );
        });
        let _ = chain;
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
        assert!(!unset.contains("chain_fc_restore_snapshot_slot"));
        assert!(!unset.contains("chain_fc_restore_replayed_from_slot"));
        assert!(!unset.contains("chain_fc_restore_replayed_to_slot"));
        let used = encode_stats(RestoreStats {
            snapshot_epoch: Some(0),
            snapshot_slot: Some(7),
            replayed_from_slot: Some(8),
            replayed_to_slot: Some(8),
            fallbacks: 2,
            corrupt_states: 1,
            ..RestoreStats::default()
        });
        assert!(used.contains("chain_fc_restore_snapshot_epoch 0"));
        assert!(used.contains("chain_fc_restore_snapshot_slot 7"));
        assert!(used.contains("chain_fc_restore_replayed_from_slot 8"));
        assert!(used.contains("chain_fc_restore_replayed_to_slot 8"));
        assert!(used.contains("chain_fc_restore_fallbacks_total 2"));
        assert!(used.contains("chain_fc_restore_corrupt_states_total 1"));
        assert!(used.contains("chain_fc_restore_rebuilt_states 0"));
        assert!(used.contains("chain_fc_restore_install_states_ms 0"));
        let counted = encode_stats(RestoreStats {
            rebuilt_states: 3,
            install_states_ms: 12,
            ..RestoreStats::default()
        });
        assert!(counted.contains("chain_fc_restore_rebuilt_states 3"));
        assert!(counted.contains("chain_fc_restore_install_states_ms 12"));
    }

    /// After a restart, a block that has no `states` row has no state until a use rebuilds it.
    #[test]
    fn a_restart_leaves_a_block_without_a_row_without_a_state() {
        let slots: Vec<u64> = (1..=16).collect();
        let chain = drive_with(chained(&slots, false, None));
        let restored = restart(&chain);
        let store = restored.fork_choice_store();
        let mid = root_at(store, 7);
        assert!(
            store.block_state(mid).is_none(),
            "slot 7 has no row, so the restore does not rebuild its state"
        );
        assert_own_state(store, root_at(store, 8));
        assert_own_state(store, root_at(store, 16));
    }

    /// A child of a block that has no stored state imports after a restart, as it does without one.
    #[test]
    fn a_block_on_a_parent_without_a_stored_state_imports_after_a_restart() {
        let slots: Vec<u64> = (1..=16).collect();
        let chain = drive_with(chained(&slots, false, None));
        let live_parent = chain
            .live
            .block_state(root_at(&chain.live, 7))
            .unwrap()
            .clone();
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let hash = live_parent.latest_execution_payload_bid.block_hash;
        let (block, post) = produce(&live_parent, 17, &config, hash, false);
        let mut restored = arm_at(&chain, 17).unwrap();
        restored
            .import_prepared_for_test(&block, &post, 7, None)
            .expect("the parent state is rebuilt at the import");
        let root = block.message.tree_hash_root();
        assert_own_state(restored.fork_choice_store(), root);
        assert_eq!(
            restored
                .fork_choice_store()
                .block_state(root)
                .map(|state| state.slot),
            Some(17)
        );
    }

    /// The first use of a block without a stored state rebuilds the same post-state as the live chain.
    #[test]
    fn a_missing_state_rebuilds_to_the_live_post_state() {
        let slots: Vec<u64> = (1..=16).collect();
        let chain = drive_with(chained(&slots, false, None));
        let live = chain
            .live
            .block_state(root_at(&chain.live, 7))
            .unwrap()
            .clone();
        let mut restored = restart(&chain);
        let root = root_at(restored.fork_choice_store(), 7);
        restored
            .ensure_block_state_for_test(root)
            .expect("the core rebuilds the state");
        let got = restored
            .fork_choice_store()
            .block_state(root)
            .expect("the rebuilt state");
        assert_eq!(got.slot, live.slot);
        assert_eq!(
            state_transition::state_root(&mut got.clone()).unwrap(),
            state_transition::state_root(&mut live.clone()).unwrap()
        );
    }

    /// After a restart, an envelope of a block without a stored state has the same gossip result
    /// as without the restart.
    #[test]
    fn an_envelope_of_a_block_without_a_stored_state_matches_the_live_check() {
        let slots: Vec<u64> = (1..=16).collect();
        let mut live = None;
        let mut envelope = None;
        let chain = drive_and(
            Drive {
                slots: &slots,
                skip_last: false,
                optimistic: true,
                chain: true,
                finalize: None,
            },
            |core, _, _| {
                let root = root_at(core.fork_choice_store(), 7);
                let block = core.fork_choice_store().block(root).unwrap();
                let signed = envelope_of(block, root, 0);
                live = Some(core.check_envelope_for_test(&signed));
                envelope = Some(signed);
            },
        );
        let envelope = envelope.expect("the live envelope");
        let mut restored = restart(&chain);
        let root = root_at(restored.fork_choice_store(), 7);
        assert!(
            restored.fork_choice_store().block_state(root).is_none(),
            "slot 7 has no stored state after the restart"
        );
        let got = restored.check_envelope_for_test(&envelope);
        assert_eq!(got, live.expect("the live check"), "envelope of slot 7");
        assert!(
            restored.fork_choice_store().block_state(root).is_some(),
            "the check rebuilds the state of slot 7"
        );
    }

    /// After a restart, an attestation that names a block without a stored state has the same
    /// gossip result as without the restart.
    #[test]
    fn an_attestation_of_a_block_without_a_stored_state_matches_the_live_check() {
        let slots: Vec<u64> = (1..=16).collect();
        let mut live = None;
        let mut vote = None;
        let chain = drive_and(chained(&slots, false, None), |core, _, _| {
            let store = core.fork_choice_store();
            let root = root_at(store, 7);
            let state = store.block_state(root).unwrap().clone();
            let target_state = store.block_state(root_at(store, 8)).unwrap().clone();
            let source = state.current_justified_checkpoint.clone();
            let anchor = store.anchor_root();
            core.keep_committees_for_test(&target_state, 0);
            let cache = CommitteeCache::new(&state, 0).unwrap();
            let attestation = SingleAttestation {
                committee_index: 0,
                attester_index: cache.committee(7, 0).unwrap()[0],
                data: AttestationData {
                    slot: 7,
                    index: 0,
                    beacon_block_root: root,
                    source,
                    target: consensus_types::gloas::Checkpoint {
                        epoch: 0,
                        root: anchor,
                    },
                },
                signature: [0x33; 96],
            };
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let operation = Operation::Attestation {
                attestation: Box::new(attestation.clone()),
                subnet_id: 0,
            };
            live = Some(core.check_operation_for_test(operation, runtime.handle()));
            vote = Some(attestation);
        });
        let attestation = vote.expect("the live attestation");
        let mut restored = restart(&chain);
        let store = restored.fork_choice_store();
        let root = root_at(store, 7);
        assert!(
            store.block_state(root).is_none(),
            "slot 7 has no stored state after the restart"
        );
        let target_state = store.block_state(root_at(store, 8)).unwrap().clone();
        restored.keep_committees_for_test(&target_state, 0);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let got = restored.check_operation_for_test(
            Operation::Attestation {
                attestation: Box::new(attestation),
                subnet_id: 0,
            },
            runtime.handle(),
        );
        assert_eq!(got, live.expect("the live check"), "attestation of slot 7");
        assert!(
            restored.fork_choice_store().block_state(root).is_some(),
            "the check rebuilds the state of slot 7"
        );
    }

    /// A restart keeps the votes of the replayed blocks when the first slot of an epoch is empty.
    #[test]
    fn a_restart_keeps_the_votes_of_replayed_blocks_when_an_epoch_starts_empty() {
        let slots: Vec<u64> = (1..=15).collect();
        let chain = drive_and(chained(&slots, false, None), |core, millis, _| {
            import_from(core, millis, (17, 15), true);
            (18..=23).for_each(|slot| {
                import_from(core, millis, (slot, slot - 1), true);
            });
        });
        let restored = restart(&chain);
        let live = &chain.live;
        let store = restored.fork_choice_store();
        assert_eq!(
            restored.restore_stats().fallbacks,
            0,
            "the restart refused the snapshot"
        );
        assert_eq!(head(store).root, head(live).root, "the head changed");
        for index in 0..64 {
            assert_eq!(
                store.latest_message(index),
                live.latest_message(index),
                "validator {index} has another latest message"
            );
        }
    }

    /// A cl-verify that answers VALID. The live import does not need a real signature.
    struct AlwaysValid;

    impl BlsVerifier for AlwaysValid {
        async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
            BlsOutcome::Valid
        }
    }

    /// After a restart, a live import rebuilds the justified state that the restore left out.
    /// Each later block then commits, and the head reaches the last of those blocks.
    #[test]
    fn a_live_import_rebuilds_the_justified_state_that_a_restart_left_out() {
        let slots: Vec<u64> = (1..=15).collect();
        let chain = drive_and(
            Drive {
                slots: &slots,
                skip_last: false,
                optimistic: false,
                chain: false,
                finalize: None,
            },
            |core, millis, _| {
                let config = clock_at(millis, 17);
                let parent = root_at(core.fork_choice_store(), 15);
                let state = core.fork_choice_store().block_state(parent).unwrap();
                let (block, post) = produce(state, 17, &config, Root::ZERO, false);
                core.import_prepared_for_test(&block, &post, 15, None)
                    .unwrap();
                core.note_payload_for_test(block.message.tree_hash_root(), false)
                    .unwrap();
            },
        );
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let mut state = chain
            .live
            .block_state(root_at(&chain.live, 17))
            .unwrap()
            .clone();
        let mut blocks = Vec::new();
        for slot in 18..=40 {
            let (block, post) = produce(&state, slot, &config, Root::ZERO, true);
            blocks.push(block);
            state = post;
        }

        let restored = arm_at(&chain, 60).unwrap();
        let target = root_at(restored.fork_choice_store(), 15);
        assert_eq!(
            restored.restore_stats().fallbacks,
            0,
            "the restart refused the snapshot"
        );
        assert!(
            restored.fork_choice_store().block_state(target).is_none(),
            "slot 15 has a state after the restart"
        );
        assert_eq!(
            restored.fork_choice_store().justified_checkpoint().epoch,
            0,
            "the restart moved the justified checkpoint"
        );

        let core = restored.with_payload_gate(PermitAll);
        let (sender, items) = queue::<Spec>(8);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let writer = core
            .spawn(items, Arc::new(AlwaysValid), runtime.handle().clone())
            .unwrap();
        let outcomes = runtime.block_on(async {
            let mut outcomes = Vec::new();
            for block in blocks {
                let served = sender
                    .import(block)
                    .expect("the import queue has a place")
                    .await
                    .expect("the core answers the import");
                outcomes.push(served.outcome);
            }
            outcomes
        });
        drop(sender);
        let core = writer.join().expect("the core thread does not panic");
        for (slot, outcome) in (18..=40).zip(&outcomes) {
            assert!(
                matches!(outcome, Outcome::Committed { .. }),
                "slot {slot} does not commit: {outcome:?}"
            );
        }
        let store = core.fork_choice_store();
        let head = head(store);
        assert_eq!(
            store.block(head.root).map(|block| block.slot),
            Some(40),
            "the head is not the block of slot 40"
        );
    }

    /// A snapshot that holds an interior block of the current epoch still restores.
    #[test]
    fn a_snapshot_with_an_interior_block_of_the_current_epoch_restores() {
        let slots: Vec<u64> = (1..=18).collect();
        let chain = drive_and(chained(&slots, false, None), |core, millis, _| {
            import_on(core, millis, 19, 15);
        });
        let restored = restart(&chain);
        assert_eq!(
            restored.restore_stats().fallbacks,
            0,
            "the restart refused the snapshot"
        );
        let store = restored.fork_choice_store();
        assert_eq!(head(store).root, head(&chain.live).root, "the head changed");
        assert_own_state(store, root_at(store, 17));
    }

    /// An attestation of slot 7, and the live gossip answer of that attestation.
    fn slot_7_attestation(core: &mut ChainCore<Spec>) -> (SingleAttestation, GossipAnswer) {
        let store = core.fork_choice_store();
        let root = root_at(store, 7);
        let state = store.block_state(root).unwrap().clone();
        let target_state = store.block_state(root_at(store, 8)).unwrap().clone();
        let source = state.current_justified_checkpoint.clone();
        let anchor = store.anchor_root();
        core.keep_committees_for_test(&target_state, 0);
        let cache = CommitteeCache::new(&state, 0).unwrap();
        let attestation = SingleAttestation {
            committee_index: 0,
            attester_index: cache.committee(7, 0).unwrap()[0],
            data: AttestationData {
                slot: 7,
                index: 0,
                beacon_block_root: root,
                source,
                target: Checkpoint {
                    epoch: 0,
                    root: anchor,
                },
            },
            signature: [0x33; 96],
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let live = core.check_operation_for_test(
            Operation::Attestation {
                attestation: Box::new(attestation.clone()),
                subnet_id: 0,
            },
            runtime.handle(),
        );
        (attestation, live)
    }

    /// The gossip answer type of the core.
    type GossipAnswer = crate::core::actor::GossipAnswer;

    /// Unsigned gossip ignores a message while the state rebuild runs off the core.
    #[test]
    fn an_unsigned_gossip_rebuild_runs_off_the_core() {
        let slots: Vec<u64> = (1..=16).collect();
        let mut live = None;
        let mut vote = None;
        let chain = drive_and(chained(&slots, false, None), |core, _, _| {
            let (attestation, answer) = slot_7_attestation(core);
            live = Some(answer);
            vote = Some(attestation);
        });
        let attestation = vote.expect("the live attestation is missing");
        let mut restored = restart(&chain);
        let root = root_at(restored.fork_choice_store(), 7);
        assert!(
            restored.fork_choice_store().block_state(root).is_none(),
            "slot 7 has a state after the restart"
        );
        let target_state = restored
            .fork_choice_store()
            .block_state(root_at(restored.fork_choice_store(), 8))
            .unwrap()
            .clone();
        restored.keep_committees_for_test(&target_state, 0);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let done = restored.watch_rebuilds_for_test();
        let _open = restored.hold_rebuilds_for_test();
        let mut cheap = attestation.clone();
        cheap.data.index = 2;
        let cheap_answer = restored.serve_operation_for_test(
            Operation::Attestation {
                attestation: Box::new(cheap),
                subnet_id: 0,
            },
            runtime.handle(),
        );
        assert_ne!(
            cheap_answer,
            Err("the core has no state of the block that the message names"),
            "the cheap check waited for a state"
        );
        assert_eq!(
            restored.rebuilds_started_for_test(),
            0,
            "the cheap check started a rebuild"
        );
        let slashing = AttesterSlashing {
            attestation_1: IndexedAttestation {
                attesting_indices: vec![2, 1].try_into().unwrap(),
                data: attestation.data.clone(),
                signature: [1; 96],
            },
            attestation_2: IndexedAttestation {
                attesting_indices: vec![1].try_into().unwrap(),
                data: attestation.data.clone(),
                signature: [2; 96],
            },
        };
        let _ = restored.serve_operation_for_test(
            Operation::AttesterSlashing(std::sync::Arc::new(slashing)),
            runtime.handle(),
        );
        assert_eq!(
            restored.rebuilds_started_for_test(),
            0,
            "the attester slashing started a rebuild"
        );
        assert!(
            restored.fork_choice_store().block_state(root).is_none(),
            "the attester slashing installed a state"
        );
        let first = restored.serve_operation_for_test(
            Operation::Attestation {
                attestation: Box::new(attestation.clone()),
                subnet_id: 0,
            },
            runtime.handle(),
        );
        assert_eq!(
            first,
            Err("the core has no state of the block that the message names"),
            "the first check did not ignore the attestation"
        );
        assert!(
            restored.fork_choice_store().block_state(root).is_none(),
            "the core installed the state before the rebuild finished"
        );
        assert_eq!(
            restored.rebuilds_started_for_test(),
            1,
            "the missing state started no rebuild"
        );
        restored.open_rebuilds_for_test();
        done.recv().expect("the rebuild did not finish");
        restored.install_rebuilds_for_test(runtime.handle());
        let store = restored.fork_choice_store();
        assert!(
            store.block_state(root_at(store, 6)).is_some(),
            "slot 6 has no state after the walk to slot 7"
        );
        let second = restored.serve_operation_for_test(
            Operation::Attestation {
                attestation: Box::new(attestation),
                subnet_id: 0,
            },
            runtime.handle(),
        );
        assert_eq!(
            second,
            live.expect("the live check is missing"),
            "the check after the rebuild differs from the live check"
        );
    }

    /// A failed rebuild of a root is remembered, and a later message does not walk it again.
    #[test]
    fn a_failed_gossip_rebuild_is_not_tried_again() {
        let slots: Vec<u64> = (1..=16).collect();
        let mut vote = None;
        let chain = drive_and(chained(&slots, false, None), |core, _, _| {
            let (attestation, _) = slot_7_attestation(core);
            vote = Some(attestation);
        });
        let attestation = vote.expect("the live attestation is missing");
        let mut restored = restart(&chain);
        let root = root_at(restored.fork_choice_store(), 7);
        std::fs::remove_file(chain.dir.path().join("durable/CURRENT"))
            .expect("CURRENT is still on disk");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _open = restored.hold_rebuilds_for_test();
        let done = restored.watch_rebuilds_for_test();
        let first = restored.serve_operation_for_test(
            Operation::Attestation {
                attestation: Box::new(attestation.clone()),
                subnet_id: 0,
            },
            runtime.handle(),
        );
        assert_eq!(
            first,
            Err("the core has no state of the block that the message names"),
            "the first check did not ignore the attestation"
        );
        restored.open_rebuilds_for_test();
        done.recv().expect("the rebuild did not finish");
        restored.install_rebuilds_for_test(runtime.handle());
        assert!(
            restored.rebuild_failed_for_test(root),
            "the failed root is not remembered"
        );
        assert_eq!(
            restored.rebuilds_started_for_test(),
            1,
            "the failed rebuild did not start"
        );
        let _ = restored.serve_operation_for_test(
            Operation::Attestation {
                attestation: Box::new(attestation),
                subnet_id: 0,
            },
            runtime.handle(),
        );
        assert_eq!(
            restored.rebuilds_started_for_test(),
            1,
            "the failed root started another rebuild"
        );
    }

    /// A rebuild of one block installs the states of the blocks on the walk.
    #[test]
    fn a_rebuild_installs_the_states_of_the_walk() {
        let slots: Vec<u64> = (1..=16).collect();
        let chain = drive_with(chained(&slots, false, None));
        let mut restored = restart(&chain);
        let root = root_at(restored.fork_choice_store(), 6);
        restored
            .ensure_block_state_for_test(root)
            .expect("slot 6 has no rebuilt state");
        let store = restored.fork_choice_store();
        assert!(
            store.block_state(root_at(store, 5)).is_some(),
            "slot 5 has no state after the walk to slot 6"
        );
    }

    /// With a block in each slot, a restart at the last slot of an epoch runs at most one epoch
    /// of transitions, replayed and rebuilt ones.
    #[test]
    fn a_restart_at_the_end_of_an_epoch_runs_at_most_one_epoch_of_transitions() {
        let slots: Vec<u64> = (1..=16).collect();
        let chain = drive_with(chained(&slots, false, Some((16, 8))));
        let restored = restart(&chain);
        let stats = restored.restore_stats();
        let replayed = stats
            .replayed_to_slot
            .unwrap_or(0)
            .saturating_sub(stats.snapshot_slot.unwrap_or(0));
        let ran = replayed.saturating_add(stats.rebuilt_transitions);
        assert!(
            ran <= 8,
            "the restart ran {ran} transitions, replayed {replayed} and rebuilt {}",
            stats.rebuilt_transitions
        );
    }

    /// The last frame of `import.log` is whole and its CRC is bad: the cut is in the log, with its place.
    #[test]
    fn a_cut_import_record_is_in_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut files = FileSet::open(dir.path()).unwrap().0;
        for slot in [1, 2] {
            let record = ImportRecord {
                root: [7; 32],
                slot,
                payload_status: PayloadStatus::Full,
                el_status: ElStatus::Valid,
            };
            files.record_import(&record).unwrap();
        }
        drop(files);
        let path = dir.path().join("durable/import.log");
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &bytes).unwrap();

        let log = Errors::default();
        let open = || FileSet::open(dir.path()).unwrap().1;
        let loaded = tracing::subscriber::with_default(log.clone(), open);
        assert_eq!(loaded.imports.len(), 1);
        let logged = log.0.lock().unwrap().join("\n");
        assert!(logged.contains("offset=50 bytes=50"), "{logged}");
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
        import_from(core, millis, (slot, parent), false);
    }

    /// [`import_on`], with the votes of the slot before if `voting`. Gives the root.
    fn import_from(
        core: &mut ChainCore<Spec>,
        millis: &AtomicU64,
        (slot, parent): (u64, u64),
        voting: bool,
    ) -> Root {
        let store = core.fork_choice_store();
        // The clock does not go back for a late block.
        let newest = store.block(tip_root(store)).unwrap().slot;
        let config = clock_at(millis, slot.max(newest));
        let state = store.block_state(root_at(store, parent)).unwrap();
        let hash = state.latest_execution_payload_bid.block_hash;
        let (block, post) = produce(state, slot, &config, hash, voting);
        core.import_prepared_for_test(&block, &post, parent, None)
            .unwrap();
        let root = block.message.tree_hash_root();
        core.note_payload_for_test(root, false).unwrap();
        root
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
