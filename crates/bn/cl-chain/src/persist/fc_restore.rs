//! Restore fork choice from the newest snapshot that still checks out.
//!
//! The walk is newest `fc_snapshot` row, then the older rows, then the anchor store the
//! caller already built. A bad hash, a bad length, a parent walk that misses its anchor, a
//! finalized block that does not descend from that anchor, an anchor that does not descend
//! from the operator anchor, a missing block body, or a missing state skips that row and
//! counts one fallback. A database error, a tick that fails, a recorded import that will
//! not replay, or no durable anchor fails the startup.
//!
//! No usable row still replays `import.log` onto that anchor store and ticks it to the wall
//! clock. [`restore_latest`] returns no store for that case. The caller runs `catch_up`.
//!
//! The snapshot has no block bodies and no states. Those come from `blocks`, from the
//! snappy `states` rows, and from the durable anchor when that anchor is still the
//! snapshot's anchor. Envelopes are not stored. A later `import.log` frame records the
//! payload verdict. `Valid` and `Optimistic` both mark the payload verified, and the notes
//! say which verdict it was. The proposer boost in the bytes is dropped. The clock is
//! applied before replay, so a block after the wall clock is an error, and again after.

use consensus_types::forked::SignedBeaconBlock as ForkedBlock;
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Epoch, Hash32, Root, Slot};
use consensus_types::ForkSchedule;
use fork_choice::persist;
use fork_choice::{
    get_current_slot, insert_verified_payload, on_block, on_tick, StateProvider, Store,
};
use network_config::ChainConfig;
use prometheus_client::collector::Collector;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::{counter::ConstCounter, gauge::ConstGauge, MetricType};
use prometheus_client::registry::Registry;
use ssz::Decode;
use state_transition::caches::TransitionCaches;
use state_transition::per_slot::process_slots_with;
use state_transition::{
    state_transition_with, BackendError, BlsContext, Preset, SignatureBackend, SignatureSet,
    StfError,
};
use store_schema::env::WriterEnv;
use store_schema::keys::{decode_epoch_key, decode_epoch_state_key};
use store_schema::tables::{FC_SNAPSHOT, STATES};
use store_schema::txn::ReadTxn;

use crate::import::block::Aggregator;
use crate::persist::durable::{Base, ElStatus, FileSet};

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
}

impl RestoreStats {
    /// Registers the gauges and the fallback counter. The values are this copy.
    pub fn register(self, registry: &mut Registry) {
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
/// rows, and every row failing its checks, returns [`Outcome::store`] `None`. The caller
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
    for (epoch, bytes) in rows {
        match apply_snapshot::<E>(env, files, schedule, config, now_ms, &base, &bytes)? {
            None => fallbacks = fallbacks.saturating_add(1),
            Some(done) => {
                return Ok(Outcome {
                    store: Some(done.store),
                    stats: RestoreStats {
                        snapshot_epoch: Some(epoch),
                        replayed_from_slot: Some(
                            done.replayed.first().copied().unwrap_or(done.tip),
                        ),
                        replayed_to_slot: Some(done.replayed.last().copied().unwrap_or(done.tip)),
                        fallbacks,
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
) -> Result<CaughtUp, Error> {
    let tip = tip_slot(store);
    let now = now_ms.max(store.time_ms());
    on_tick(store, now).map_err(|err| Error::Tick(err.to_string()))?;
    let (replayed, payloads) = replay(env, store, files, schedule, config, tip)?;
    on_tick(store, now).map_err(|err| Error::Tick(err.to_string()))?;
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

fn from_operator<E: Preset>(
    store: &Store<E>,
    txn: &impl ReadTxn,
    mut current: Root,
    operator: Root,
) -> Result<bool, Error> {
    let mut slot = u64::MAX;
    loop {
        if current == operator {
            return Ok(true);
        }
        let next = match store.block(current) {
            Some(block) => Some((block.parent_root, block.slot)),
            None => store_schema::blocks::stored(txn, &current.0)?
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

fn apply_snapshot<E: Preset>(
    env: &WriterEnv,
    files: &mut FileSet,
    schedule: &ForkSchedule,
    config: &ChainConfig,
    now_ms: u64,
    base: &Base,
    bytes: &[u8],
) -> Result<Option<Done<E>>, Error> {
    let mut store = match persist::decode_snapshot::<E>(bytes) {
        Ok(store) => store,
        Err(_) => return Ok(None),
    };
    let anchor = store.anchor_root();
    if !descends(&store, store.finalized_checkpoint().root, anchor)
        || persist::check_ancestry(&store).is_err()
    {
        return Ok(None);
    }
    let txn = env.begin_ro_txn()?;
    if !from_operator(&store, &txn, anchor, Root::from(base.anchor.root))? {
        return Ok(None);
    }
    if !install_bodies::<E>(&txn, schedule, &mut store)?
        || !install_states::<E>(&txn, base, &mut store)?
    {
        return Ok(None);
    }
    drop(txn);
    if persist::rebuild_indexes(&mut store).is_err() {
        return Ok(None);
    }
    persist::clear_proposer_boost(&mut store);
    let tip = tip_slot(&store);
    let now = now_ms.max(store.time_ms());
    on_tick(&mut store, now).map_err(|err| Error::Tick(err.to_string()))?;
    let (replayed, payloads) = replay::<E>(env, &mut store, files, schedule, config, tip)?;
    on_tick(&mut store, now).map_err(|err| Error::Tick(err.to_string()))?;
    Ok(Some(Done {
        store,
        replayed,
        tip,
        payloads,
    }))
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

/// `false` skips the snapshot. A missing or undecodable body is a skip. An env error is not.
fn install_bodies<E: Preset>(
    txn: &impl ReadTxn,
    schedule: &ForkSchedule,
    store: &mut Store<E>,
) -> Result<bool, Error> {
    let roots: Vec<Root> = store.block_roots().collect();
    for root in roots {
        let Some(stored) = store_schema::blocks::stored(txn, &root.0)? else {
            return Ok(false);
        };
        let Ok(ForkedBlock::Gloas(signed)) =
            ForkedBlock::<E>::from_ssz_bytes_by_slot(&stored.ssz, schedule)
        else {
            return Ok(false);
        };
        if persist::install_block(store, root, signed.message).is_err() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `false` when the anchor state, the justified state, or the tip state is not available.
fn install_states<E: Preset>(
    txn: &impl ReadTxn,
    base: &Base,
    store: &mut Store<E>,
) -> Result<bool, Error> {
    let table = txn
        .open_table(Some(STATES))
        .map_err(store_schema::Error::from)?;
    for row in txn
        .cursor(&table)
        .map_err(store_schema::Error::from)?
        .iter::<Vec<u8>, Vec<u8>>()
    {
        let (key, value) = row.map_err(store_schema::Error::from)?;
        let Some((_epoch, state_root)) = decode_epoch_state_key(&key) else {
            return Err(store_schema::Error::Corrupt { table: STATES }.into());
        };
        let Some(block_root) = block_with_state(store, &state_root) else {
            continue;
        };
        let Some(state) = decompress_state::<E>(&value) else {
            return Ok(false);
        };
        if persist::install_block_state(store, block_root, state).is_err() {
            return Ok(false);
        }
    }
    // `base.state` is the state of the restart base. That base stays the operator
    // anchor after finality advances, so its state belongs at `base.root` only.
    // A later anchor's state is the one the states table just installed.
    let anchor = store.anchor_root();
    let anchor_state = if base.root == anchor.0 {
        let Some(decoded) = BeaconState::<E>::from_ssz_bytes(&base.state).ok() else {
            return Ok(false);
        };
        if persist::install_block_state(store, anchor, decoded.clone()).is_err() {
            return Ok(false);
        }
        decoded
    } else {
        let Some(state) = store.block_state(anchor).cloned() else {
            return Ok(false);
        };
        state
    };
    let justified = store.justified_checkpoint().clone();
    let Some(state) = justified_state(store, &justified.root, anchor_state) else {
        return Ok(false);
    };
    persist::install_checkpoint_state(store, justified.epoch, justified.root, state);
    let tip = tip_root(store);
    Ok(store.block_state(tip).is_some())
}

fn justified_state<E: Preset>(
    store: &Store<E>,
    root: &Root,
    anchor_state: BeaconState<E>,
) -> Option<BeaconState<E>> {
    if *root == store.anchor_root() {
        Some(anchor_state)
    } else {
        store.block_state(*root).cloned()
    }
}

fn block_with_state<E: Preset>(store: &Store<E>, state_root: &[u8; 32]) -> Option<Root> {
    store.block_roots().find(|root| {
        store
            .block(*root)
            .is_some_and(|block| block.state_root.0 == *state_root)
    })
}

fn decompress_state<E: Preset>(bytes: &[u8]) -> Option<BeaconState<E>> {
    let raw = snap::raw::Decoder::new().decompress_vec(bytes).ok()?;
    BeaconState::<E>::from_ssz_bytes(&raw).ok()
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

fn replay<E: Preset>(
    env: &WriterEnv,
    store: &mut Store<E>,
    files: &mut FileSet,
    schedule: &ForkSchedule,
    config: &ChainConfig,
    tip: u64,
) -> Result<(Vec<u64>, Vec<PayloadNote>), Error> {
    let records = files.read_imports()?;
    let txn = env.begin_ro_txn()?;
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
                return Err(Error::Replay(format!(
                    "slot {} is after the wall clock slot {wall}",
                    record.slot
                )));
            }
            let Some(stored) = store_schema::blocks::stored(&txn, &record.root)? else {
                return Err(Error::Replay(
                    "the import log names a block that is not stored".into(),
                ));
            };
            let ForkedBlock::Gloas(signed) =
                ForkedBlock::<E>::from_ssz_bytes_by_slot(&stored.ssz, schedule)
                    .map_err(|err| Error::Replay(err.to_string()))?
            else {
                return Err(Error::Replay("the stored block is not Gloas".into()));
            };
            on_block(store, &Replaying { config }, &signed)
                .map_err(|err| Error::Replay(err.to_string()))?;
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

/// Signature checks accept. The aggregator is the production one. Epoch-crossing replay
/// of a test chain whose keys are not BLS still fails in `process_epoch`, so a test
/// replays only inside an epoch.
struct Accepting;

impl SignatureBackend for Accepting {
    fn verify_signature_sets(&self, _sets: &[SignatureSet]) -> Result<bool, BackendError> {
        Ok(true)
    }
}

struct Replaying<'a> {
    config: &'a ChainConfig,
}

impl<E: Preset> StateProvider<E> for Replaying<'_> {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        run_with_accepting(self.config, |bls| {
            state_transition_with(state, block, true, bls, &mut TransitionCaches::default())
        })
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        run_with_accepting(self.config, |bls| {
            process_slots_with(state, slot, bls, &mut TransitionCaches::default())
        })
    }
}

fn run_with_accepting<R>(
    config: &ChainConfig,
    body: impl FnOnce(&BlsContext<'_>) -> Result<R, StfError>,
) -> Result<R, StfError> {
    let backend = Accepting;
    let aggregator = Aggregator;
    let capella = config
        .capella_fork_version()
        .map_err(|err| BackendError(err.to_string()))?;
    let blobs = |epoch: Epoch| config.get_blob_parameters(epoch).max_blobs_per_block;
    let bls = BlsContext {
        backend: &backend,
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
        )?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use std::sync::Arc;

    use consensus_types::primitives::Root;
    use fork_choice::{get_head, get_parent_payload_status, is_payload_verified, ForkChoiceNode};
    use libmdbx::WriteFlags;
    use network_config::{ChainConfig, Network};
    use prometheus_client::encoding::text::encode;
    use prometheus_client::registry::Registry;
    use ssz::Decode;
    use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
    use store_schema::keys::epoch_key;
    use store_schema::tables::FC_SNAPSHOT;
    use store_schema::txn::{self, Update};

    use super::{FileSet, RestoreStats};
    use crate::core::ChainCore;
    use crate::engine::verdict::ExecutionStatus;
    use crate::import::install::arm_core;
    use crate::import::store::ImportStore;
    use crate::persist::budget::{Budget, Caps};
    use crate::persist::durable::{BaseFiles, Checkpoint, ElStatus, ImportRecord, PayloadStatus};
    use crate::persist::verdict_frame::{
        chained, child, clock_at, clock_of, drive_and, gloas_at_genesis, root_at, tip_root, Drive,
        Driven, GENESIS_TIME,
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

    #[test]
    fn foreign_anchor_is_refused() {
        let chain = drive_with(chained(&[8, 16, 24], true, Some((16, 8))));
        let mut files = FileSet::open(chain.dir.path()).unwrap().0;
        files
            .install_anchor(
                Checkpoint {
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
                    Some(consensus_types::gloas::Checkpoint {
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
        let err = super::restore_latest::<Spec>(&env, &mut files, &schedule, &config, 1)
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
            fallbacks: 1,
        });
        assert!(used.contains("chain_fc_restore_snapshot_epoch 0"));
        assert!(used.contains("chain_fc_restore_replayed_from_slot 8"));
        assert!(used.contains("chain_fc_restore_replayed_to_slot 8"));
        assert!(used.contains("chain_fc_restore_fallbacks_total 1"));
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

    fn restart(chain: &Driven) -> ChainCore<Spec> {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let schedule = gloas_at_genesis(&config);
        let (files, loaded) = FileSet::open(chain.dir.path()).unwrap();
        let base = loaded.base.expect("anchor base");
        let anchor = consensus_types::gloas::SignedBeaconBlock::<Spec>::from_ssz_bytes(&base.block)
            .expect("anchor block");
        let state = consensus_types::gloas::BeaconState::<Spec>::from_ssz_bytes(&base.state)
            .expect("anchor state");
        let imports = ImportStore::new(Arc::clone(&chain.env), files, schedule).unwrap();
        let genesis_ms = GENESIS_TIME.saturating_mul(1000);
        let slot_ms = config.slot_duration_ms();
        let tip = chain
            .live
            .block_roots()
            .filter_map(|root| chain.live.block(root).map(|block| block.slot))
            .max()
            .unwrap_or(0);
        let millis = Arc::new(std::sync::atomic::AtomicU64::new(
            genesis_ms + tip * slot_ms,
        ));
        let core = ChainCore::from_anchor(state, anchor, config)
            .unwrap()
            .with_clock(clock_of(millis));
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        arm_core(core, imports, &chain.env, budget).unwrap()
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

    fn plant_garbage(env: &store_schema::env::WriterEnv) {
        let txn = txn::begin(env).unwrap();
        let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
        txn.put(&table, epoch_key(0), [0u8; 4], WriteFlags::UPSERT)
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
        let txn = txn::begin(env).unwrap();
        let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
        txn.put(&table, epoch_key(1), &bytes, WriteFlags::UPSERT)
            .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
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
