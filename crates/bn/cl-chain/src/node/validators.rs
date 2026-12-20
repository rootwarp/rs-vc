//! The validators of this node, and the custody group count that they need.
//!
//! The beacon node learns an index from the proposer preparation and from the committee
//! subscriptions of the Beacon API. Each index stays. The balances come from the latest
//! finalized state (`fulu/validator.md`). An index that is not in that state adds no balance.
//! [`NodeCustody::raise`] takes the larger of `[chain] custody_groups` and
//! `get_validators_custody_requirement`. The count never goes down, also when a validator leaves.

use super::custody::NodeCustody;
use crate::persist::state_snapshot;
use consensus_types::das::{self, CUSTODY_REQUIREMENT, NUMBER_OF_CUSTODY_GROUPS};
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::Slot;
use consensus_types::EthSpec;
use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use store_schema::env::WriterEnv;
use store_schema::keys::epoch_state_key;
use store_schema::tables::STATES;
use store_schema::{blocks, stamp};
use tokio::sync::watch;

/// `state_root` of a signed beacon block, in its SSZ.
const STATE_ROOT_AT: usize = 148;
/// `VALIDATOR_REGISTRY_LIMIT` of both presets.
const REGISTRY_LIMIT: u64 = 1 << 40;
/// The most indices kept before the registry length of a state is known.
const UNBOUND_CAP: usize = 1 << 20;

/// The validator indices of this node, and a wake when the set grows.
#[derive(Debug)]
pub struct NodeValidators {
    indices: Mutex<BTreeSet<u64>>,
    changed: watch::Sender<()>,
    registry_limit: AtomicU64,
    cap: AtomicUsize,
}

impl NodeValidators {
    /// A node with no validator yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            indices: Mutex::new(BTreeSet::new()),
            changed: watch::Sender::new(()),
            registry_limit: AtomicU64::new(REGISTRY_LIMIT),
            cap: AtomicUsize::new(UNBOUND_CAP),
        }
    }

    /// Drops each index that is not below `len`, and stops the set at `len`.
    pub(crate) fn bound_registry(&self, len: u64) {
        let len = len.min(REGISTRY_LIMIT);
        self.registry_limit.store(len, Ordering::Relaxed);
        self.cap.store(
            usize::try_from(len).unwrap_or(usize::MAX),
            Ordering::Relaxed,
        );
        let mut set = self.indices.lock().unwrap_or_else(PoisonError::into_inner);
        set.retain(|&index| index < len);
    }

    /// Adds `indices`. A known index stays. An index outside the registry is dropped. Returns
    /// whether the set grew.
    pub fn note(&self, indices: impl IntoIterator<Item = u64>) -> bool {
        let limit = self.registry_limit.load(Ordering::Relaxed);
        let cap = self.cap.load(Ordering::Relaxed);
        let mut set = self.indices.lock().unwrap_or_else(PoisonError::into_inner);
        let before = set.len();
        for index in indices {
            if index >= limit {
                continue;
            }
            if set.len() >= cap && !set.contains(&index) {
                continue;
            }
            set.insert(index);
        }
        let grew = set.len() > before;
        drop(set);
        if grew {
            self.changed.send_replace(());
        }
        grew
    }

    /// The indices of now.
    #[must_use]
    pub fn indices(&self) -> BTreeSet<u64> {
        self.with_indices(Clone::clone)
    }

    /// Runs `f` on the indices of now.
    fn with_indices<R>(&self, f: impl FnOnce(&BTreeSet<u64>) -> R) -> R {
        f(&self.indices.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Wakes when [`Self::note`] adds an index.
    pub(crate) fn changes(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }
}

impl Default for NodeValidators {
    fn default() -> Self {
        Self::new()
    }
}

/// The custody group count that `setting` and the validators need.
///
/// With no validator, the setting counts. With a validator, the result is the larger of the
/// setting and `get_validators_custody_requirement`. An index that is not in `state` adds no
/// balance.
pub(crate) fn wanted_groups<E: EthSpec>(
    setting: u64,
    indices: &BTreeSet<u64>,
    state: &BeaconState<E>,
) -> u64 {
    if indices.is_empty() {
        return setting.max(CUSTODY_REQUIREMENT);
    }
    let balances = indices.iter().filter_map(|&index| {
        let index = usize::try_from(index).ok()?;
        state
            .validators
            .get(index)
            .map(|validator| validator.effective_balance)
    });
    setting.max(das::get_validators_custody_requirement(balances))
}

/// The wanted count when the finalized state is missing. Each unknown index adds no balance.
#[cfg(test)]
pub(crate) fn wanted_without_state(setting: u64, indices: &BTreeSet<u64>) -> u64 {
    if indices.is_empty() {
        setting.max(CUSTODY_REQUIREMENT)
    } else {
        setting.max(consensus_types::das::VALIDATOR_CUSTODY_REQUIREMENT)
    }
}

/// The wanted count from cached effective balances.
fn wanted_from_balances(setting: u64, indices: &BTreeSet<u64>, balances: &[u64]) -> u64 {
    if indices.is_empty() {
        return setting.max(CUSTODY_REQUIREMENT);
    }
    let found = indices.iter().filter_map(|&index| {
        let index = usize::try_from(index).ok()?;
        balances.get(index).copied()
    });
    setting.max(das::get_validators_custody_requirement(found))
}

/// Effective balances of one finalized root.
#[derive(Clone, Debug)]
pub(crate) struct BalanceCache {
    finalized_root: [u8; 32],
    balances: Vec<u64>,
}

impl BalanceCache {
    fn from_state<E: EthSpec>(finalized_root: [u8; 32], state: &BeaconState<E>) -> Self {
        let mut balances = Vec::with_capacity(state.validators.len());
        for index in 0..state.validators.len() {
            let balance = state
                .validators
                .get(index)
                .map(|validator| validator.effective_balance)
                .unwrap_or(0);
            balances.push(balance);
        }
        Self {
            finalized_root,
            balances,
        }
    }
}

/// The result of one raise from the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Raise {
    /// The count went up.
    Raised,
    /// The count stayed.
    Unchanged,
    /// The finalized state is missing. The caller tries again.
    Miss,
}

#[derive(Debug)]
enum LoadFail {
    Store(store_schema::Error),
    Other(String),
}

impl From<store_schema::Error> for LoadFail {
    fn from(err: store_schema::Error) -> Self {
        Self::Store(err)
    }
}

impl LoadFail {
    fn into_string(self) -> String {
        match self {
            Self::Store(err) => err.to_string(),
            Self::Other(err) => err,
        }
    }
}

/// The latest finalized state of `env`, or `None` when no snapshot and no durable state is there.
///
/// A `STATES` row is written only for a block that opens its epoch. The load walks the canonical
/// chain from the finalized block and takes the newest row at or before it. If no row is there,
/// it reads the restart base or the operator anchor under `data_dir`.
#[cfg(test)]
pub(crate) fn load_finalized_state<E: EthSpec>(
    env: &WriterEnv,
    data_dir: Option<&Path>,
) -> Result<Option<BeaconState<E>>, String> {
    load_finalized::<E>(env, data_dir)
        .map(|loaded| loaded.map(|loaded| loaded.state))
        .map_err(LoadFail::into_string)
}

/// The finalized root and the state that the custody count uses.
struct FinalizedState<E: EthSpec> {
    root: [u8; 32],
    state: BeaconState<E>,
}

fn load_finalized<E: EthSpec>(
    env: &WriterEnv,
    data_dir: Option<&Path>,
) -> Result<Option<FinalizedState<E>>, LoadFail> {
    let txn = env.begin_ro_txn().map_err(LoadFail::Store)?;
    let Some(stamp) = stamp::read(&txn)? else {
        return Ok(None);
    };
    let table = txn
        .open_table(Some(STATES))
        .map_err(|err| LoadFail::Store(store_schema::Error::from(err)))?;
    let mut found = None;
    blocks::walk::<_, LoadFail>(&txn, stamp.finalized_root, 0, |slot, root, ssz| {
        if found.is_some() {
            return Ok(ControlFlow::Break(()));
        }
        let Some(state_root) = block_state_root(ssz) else {
            return Ok(ControlFlow::Continue(()));
        };
        let epoch = slot / E::slots_per_epoch().max(1);
        let key = epoch_state_key(epoch, &state_root);
        if let Some(value) = txn
            .get::<Vec<u8>>(&table, &key)
            .map_err(|err| LoadFail::Store(store_schema::Error::from(err)))?
        {
            let state = state_snapshot::decode::<E>(&state_root, &value)
                .map_err(|err| LoadFail::Other(err.to_string()))?;
            found = Some(FinalizedState {
                root: stamp.finalized_root,
                state,
            });
            return Ok(ControlFlow::Break(()));
        }
        if let Some(data_dir) = data_dir {
            if let Some(state) = durable_state::<E>(data_dir, &root, &state_root)? {
                found = Some(FinalizedState {
                    root: stamp.finalized_root,
                    state,
                });
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(found)
}

fn durable_state<E: EthSpec>(
    data_dir: &Path,
    block_root: &[u8; 32],
    state_root: &[u8; 32],
) -> Result<Option<BeaconState<E>>, LoadFail> {
    let durable = data_dir.join("durable");
    let hex = hex::encode(block_root);
    for kind in ["finalized", "anchor"] {
        let path = durable.join(format!("{kind}-{hex}")).join("state.ssz");
        let Ok(ssz) = std::fs::read(&path) else {
            continue;
        };
        return state_snapshot::decode_ssz::<E>(state_root, &ssz)
            .map(Some)
            .map_err(|err| LoadFail::Other(err.to_string()));
    }
    Ok(None)
}

fn block_state_root(ssz: &[u8]) -> Option<[u8; 32]> {
    ssz.get(STATE_ROOT_AT..STATE_ROOT_AT + 32)?.try_into().ok()
}

fn finalized_root(env: &WriterEnv) -> Result<Option<[u8; 32]>, String> {
    let txn = env.begin_ro_txn().map_err(|err| err.to_string())?;
    Ok(stamp::read(&txn)
        .map_err(|err| err.to_string())?
        .map(|stamp| stamp.finalized_root))
}

/// Loads the finalized balances and raises `custody`. A miss does not raise the count.
pub(in crate::node) fn raise_from_store<E: EthSpec>(
    custody: &NodeCustody,
    setting: u64,
    indices: &BTreeSet<u64>,
    env: &WriterEnv,
    data_dir: Option<&Path>,
    slot: Slot,
    cache: Option<&mut Option<BalanceCache>>,
) -> Result<Raise, String> {
    if custody.now().cgc() >= NUMBER_OF_CUSTODY_GROUPS {
        return Ok(Raise::Unchanged);
    }
    let root = finalized_root(env)?;
    if let (Some(cache), Some(root)) = (cache.as_ref(), root) {
        if let Some(hit) = cache.as_ref().filter(|hit| hit.finalized_root == root) {
            let groups = wanted_from_balances(setting, indices, &hit.balances);
            return raise_to(custody, groups, slot);
        }
    }
    match load_finalized::<E>(env, data_dir).map_err(LoadFail::into_string)? {
        Some(FinalizedState { root, state }) => {
            if let Some(cache) = cache {
                *cache = Some(BalanceCache::from_state(root, &state));
            }
            let groups = wanted_groups(setting, indices, &state);
            raise_to(custody, groups, slot)
        }
        None => {
            tracing::warn!("the finalized state of the validators is missing");
            Ok(Raise::Miss)
        }
    }
}

fn raise_to(custody: &NodeCustody, groups: u64, slot: Slot) -> Result<Raise, String> {
    if custody.raise(groups, slot).map_err(|err| err.to_string())? {
        Ok(Raise::Raised)
    } else {
        Ok(Raise::Unchanged)
    }
}

/// Follows noted indices and finality, and raises the custody group count. It never lowers it.
pub(in crate::node) async fn follow<E: EthSpec>(
    env: Arc<WriterEnv>,
    custody: Arc<NodeCustody>,
    validators: SharedValidators,
    setting: u64,
    data_dir: PathBuf,
    mut views: crate::core::publish::ChainViews,
    mut stop: watch::Receiver<bool>,
) {
    let mut noted = validators.changes();
    let mut last_finalized = None;
    let mut raise_now = true;
    let mut missed = false;
    let mut cache = None;
    loop {
        if raise_now {
            raise_now = false;
            if custody.now().cgc() >= NUMBER_OF_CUSTODY_GROUPS {
                missed = false;
            } else {
                let view = views.borrow().clone();
                if let Some(view) = view {
                    let indices = validators.indices();
                    let slot = view.head.slot;
                    let env = Arc::clone(&env);
                    let custody = Arc::clone(&custody);
                    let data_dir = data_dir.clone();
                    let cache_in = cache.take();
                    let raised = tokio::task::spawn_blocking(move || {
                        let mut cache = cache_in;
                        let raised = raise_from_store::<E>(
                            &custody,
                            setting,
                            &indices,
                            &env,
                            Some(data_dir.as_path()),
                            slot,
                            Some(&mut cache),
                        )?;
                        Ok::<_, String>((raised, cache))
                    })
                    .await;
                    match raised {
                        Ok(Ok((Raise::Miss, kept))) => {
                            cache = kept;
                            missed = true;
                        }
                        Ok(Ok((_, kept))) => {
                            cache = kept;
                            missed = false;
                            last_finalized = Some(view.finalized.root);
                            if let Some(hit) = &cache {
                                validators.bound_registry(hit.balances.len() as u64);
                            }
                        }
                        Ok(Err(err)) => {
                            tracing::warn!(%err, "the custody group count of the validators was not raised");
                            missed = true;
                        }
                        Err(err) => {
                            tracing::warn!(%err, "the raise of the validator custody count panicked");
                            missed = true;
                        }
                    }
                }
            }
        }
        tokio::select! {
            changed = noted.changed() => {
                if changed.is_err() {
                    return;
                }
                raise_now = true;
            }
            changed = views.changed() => {
                if changed.is_err() {
                    return;
                }
                let finalized = views.borrow().clone().map(|view| view.finalized.root);
                if finalized != last_finalized || missed {
                    raise_now = true;
                }
            }
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
            }
        }
    }
}

/// Shared handle of [`NodeValidators`].
pub type SharedValidators = Arc<NodeValidators>;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::network::testkit::devnet;
    use crate::persist::budget::{Branch, Budget, Caps};
    use crate::persist::state_snapshot;
    use crate::store_dir::{stamp_from_anchor, Anchor};
    use cl_chain_columns::ColumnWriter;
    use consensus_types::common::Validator;
    use consensus_types::das::{
        get_validators_custody_requirement, BALANCE_PER_ADDITIONAL_CUSTODY_GROUP,
        NUMBER_OF_CUSTODY_GROUPS, VALIDATOR_CUSTODY_REQUIREMENT,
    };
    use consensus_types::primitives::U256;
    use consensus_types::Minimal;
    use ssz::Encode as _;
    use store_schema::txn::{self, Update};
    use tree_hash::TreeHash as _;

    const ETH: u64 = BALANCE_PER_ADDITIONAL_CUSTODY_GROUP;

    fn validator(effective_balance: u64) -> Validator {
        Validator {
            pubkey: [1; 48],
            withdrawal_credentials: Default::default(),
            effective_balance,
            slashed: false,
            activation_eligibility_epoch: 0,
            activation_epoch: 0,
            exit_epoch: u64::MAX,
            withdrawable_epoch: u64::MAX,
        }
    }

    fn state_with(balances: &[u64]) -> BeaconState<Minimal> {
        let mut state = BeaconState::<Minimal>::default();
        for &balance in balances {
            state.validators.push(validator(balance)).unwrap();
        }
        state.apply_updates().unwrap();
        state
    }

    fn indices(list: &[u64]) -> BTreeSet<u64> {
        list.iter().copied().collect()
    }

    /// The wanted count is the larger of the setting and the requirement of the spec.
    #[test]
    fn the_wanted_count_is_the_larger_of_the_setting_and_the_spec() {
        let nine = state_with(&[ETH; 9]);
        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            get_validators_custody_requirement([ETH; 9]),
            9,
            "9 validators of 32 ETH need 9 groups"
        );
        assert_eq!(wanted_groups(4, &BTreeSet::new(), &nine), 4);
        assert_eq!(wanted_groups(4, &attached, &nine), 9);
        assert_eq!(wanted_groups(16, &attached, &nine), 16);
        assert_eq!(wanted_groups(4, &indices(&[0]), &nine), 8);
        let unknown = indices(&[0, 99]);
        assert_eq!(
            wanted_groups(4, &unknown, &nine),
            VALIDATOR_CUSTODY_REQUIREMENT,
            "an index that is not in the state adds no balance"
        );
        let many = state_with(&[ETH; 129]);
        let all: BTreeSet<u64> = (0..129).collect();
        assert_eq!(wanted_groups(4, &all, &many), NUMBER_OF_CUSTODY_GROUPS);
    }

    /// The node keeps each index. A later note of a known index does not grow the set.
    #[test]
    fn noted_indices_stay_and_a_repeat_does_not_grow_the_set() {
        let validators = NodeValidators::new();
        let mut wakes = validators.changes();
        assert!(validators.note([1, 2]));
        assert!(wakes.has_changed().unwrap());
        wakes.mark_unchanged();
        assert!(!validators.note([2, 1]));
        assert!(!wakes.has_changed().unwrap());
        assert!(validators.note([3]));
        assert_eq!(validators.indices(), indices(&[1, 2, 3]));
        wakes.mark_unchanged();
        assert!(validators.note([4]));
        assert!(validators.note([5]));
        assert!(
            wakes.has_changed().unwrap(),
            "two notes before the next wait are one wake"
        );
        wakes.mark_unchanged();
        assert!(!wakes.has_changed().unwrap());
    }

    fn stamp(writer: &ColumnWriter) {
        let block = p2p_wire::testkit::fulu_block::<Minimal>(8);
        let anchor = Anchor {
            root: block.message.tree_hash_root().0,
            ssz: block.as_ssz_bytes(),
        };
        stamp_from_anchor::<Minimal>(writer, devnet().config().fork_schedule(), &anchor).unwrap();
    }

    fn seed_finalized(env: &store_schema::env::WriterEnv, state: &mut BeaconState<Minimal>) {
        let schedule = *devnet().config().fork_schedule();
        let mut block = p2p_wire::testkit::fulu_block::<Minimal>(8);
        state.apply_updates().unwrap();
        block.message.state_root = state.tree_hash_root();
        let txn = txn::begin(env).unwrap();
        let (slot, root) =
            store_schema::blocks::put::<Minimal>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
        let budget = Budget::new(Caps::unlimited());
        let _ = state_snapshot::write(
            &txn,
            slot / Minimal::slots_per_epoch(),
            state,
            Branch::Finalized,
            &budget,
        )
        .unwrap();
        txn::commit(
            txn,
            Update::New(store_schema::stamp::Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            }),
        )
        .unwrap();
    }

    /// The balances come from the finalized state. An index that is not in that state adds none.
    #[test]
    fn the_finalized_state_gives_the_balances_of_the_noted_indices() {
        let dir = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(dir.path()).unwrap();
        let mut state = state_with(&[ETH; 9]);
        seed_finalized(&env, &mut state);
        let loaded = load_finalized_state::<Minimal>(&env, None)
            .unwrap()
            .expect("the finalized snapshot");
        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(wanted_groups(4, &attached, &loaded), 9);
        assert_eq!(
            wanted_groups(4, &indices(&[0, 99]), &loaded),
            VALIDATOR_CUSTODY_REQUIREMENT
        );
        let empty = tempfile::tempdir().unwrap();
        let empty_env = store_schema::env::test_writer(empty.path()).unwrap();
        assert!(
            load_finalized_state::<Minimal>(&empty_env, None)
                .unwrap()
                .is_none(),
            "a store with no stamp has no finalized state"
        );
        assert_eq!(wanted_without_state(4, &attached), 8);
        assert_eq!(wanted_without_state(16, &attached), 16);
        assert_eq!(wanted_without_state(4, &BTreeSet::new()), 4);
    }

    /// Validators raise the count. A later empty set, or a lower requirement, does not lower it.
    #[test]
    fn validators_raise_the_count_and_the_count_never_goes_down() {
        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
        let custody = NodeCustody::open(Arc::clone(&writer), U256::from(7u64)).unwrap();
        stamp(&writer);
        custody.write(4, 8).unwrap();
        assert_eq!(custody.now().cgc(), 4);

        let nine = state_with(&[ETH; 9]);
        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(custody
            .raise(wanted_groups(4, &attached, &nine), 16)
            .unwrap());
        assert_eq!(custody.now().cgc(), 9);
        assert_eq!(custody.now().cgc_set_slot(), 16);

        assert!(!custody
            .raise(wanted_groups(4, &BTreeSet::new(), &nine), 24)
            .unwrap());
        assert_eq!(
            custody.now().cgc(),
            9,
            "the count stays when the validators leave"
        );

        let one = indices(&[0]);
        assert!(!custody.raise(wanted_groups(4, &one, &nine), 32).unwrap());
        assert_eq!(custody.now().cgc(), 9);

        assert!(custody.raise(wanted_groups(16, &one, &nine), 40).unwrap());
        assert_eq!(custody.now().cgc(), 16);
    }

    /// Nine validators of 32 ETH in the finalized state raise the count from 4 to 9.
    #[test]
    fn the_finalized_balances_raise_the_count_to_the_spec_value() {
        let store = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(store.path()).unwrap();
        let mut state = state_with(&[ETH; 9]);
        seed_finalized(&env, &mut state);

        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
        let custody = NodeCustody::open(Arc::clone(&writer), U256::from(7u64)).unwrap();
        stamp(&writer);
        custody.write(4, 8).unwrap();

        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            raise_from_store::<Minimal>(&custody, 4, &attached, &env, None, 16, None).unwrap(),
            Raise::Raised
        );
        assert_eq!(custody.now().cgc(), 9);
        assert_eq!(
            raise_from_store::<Minimal>(&custody, 4, &BTreeSet::new(), &env, None, 24, None)
                .unwrap(),
            Raise::Unchanged
        );
        assert_eq!(
            custody.now().cgc(),
            9,
            "the count stays when the validators leave"
        );
    }

    fn put_block(
        txn: &store_schema::txn::RwTxn<'_>,
        slot: u64,
        parent: [u8; 32],
        state: &mut BeaconState<Minimal>,
    ) -> [u8; 32] {
        let schedule = *devnet().config().fork_schedule();
        state.slot = slot;
        state.apply_updates().unwrap();
        let mut block = p2p_wire::testkit::fulu_block::<Minimal>(slot);
        block.message.parent_root = parent.into();
        block.message.state_root = state.tree_hash_root();
        let (_, root) =
            store_schema::blocks::put::<Minimal>(txn, &schedule, &block.as_ssz_bytes()).unwrap();
        root
    }

    fn stamp_finalized(txn: store_schema::txn::RwTxn<'_>, root: [u8; 32], slot: u64) {
        txn::commit(
            txn,
            Update::New(store_schema::stamp::Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            }),
        )
        .unwrap();
    }

    /// An empty epoch boundary has no `STATES` row of its own. The load takes the newest row
    /// at or before that block.
    #[test]
    fn an_empty_boundary_slot_loads_the_snapshot_of_the_epoch_open() {
        let dir = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(dir.path()).unwrap();
        let mut state = state_with(&[ETH; 9]);
        let txn = txn::begin(&env).unwrap();
        let open_root = put_block(&txn, 8, [0; 32], &mut state);
        let budget = Budget::new(Caps::unlimited());
        let _ = state_snapshot::write(
            &txn,
            8 / Minimal::slots_per_epoch(),
            &mut state,
            Branch::Finalized,
            &budget,
        )
        .unwrap();
        let mut later = state.clone();
        let later_root = put_block(&txn, 9, open_root, &mut later);
        stamp_finalized(txn, later_root, 9);

        let loaded = load_finalized_state::<Minimal>(&env, None)
            .unwrap()
            .expect("the snapshot of the epoch open");
        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(wanted_groups(4, &attached, &loaded), 9);
    }

    fn write_anchor_state(
        data_dir: &std::path::Path,
        root: [u8; 32],
        state: &BeaconState<Minimal>,
    ) {
        let durable = data_dir.join("durable");
        let name = format!("anchor-{}", hex::encode(root));
        std::fs::create_dir_all(durable.join(&name)).unwrap();
        std::fs::write(durable.join("CURRENT"), format!("{name}\n")).unwrap();
        std::fs::write(durable.join(name).join("state.ssz"), state.as_ssz_bytes()).unwrap();
    }

    /// A fresh anchor has a stamp and a block, and no `STATES` row. The load reads the durable
    /// state of that anchor.
    #[test]
    fn a_fresh_anchor_loads_the_durable_state() {
        let store = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(store.path()).unwrap();
        let mut state = state_with(&[ETH; 9]);
        let txn = txn::begin(&env).unwrap();
        let root = put_block(&txn, 8, [0; 32], &mut state);
        stamp_finalized(txn, root, 8);

        let data = tempfile::tempdir().unwrap();
        write_anchor_state(data.path(), root, &state);
        let loaded = load_finalized_state::<Minimal>(&env, Some(data.path()))
            .unwrap()
            .expect("the durable state of the anchor");
        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(wanted_groups(4, &attached, &loaded), 9);
    }

    /// A miss does not raise the count to 8. The caller tries again later.
    #[test]
    fn a_miss_does_not_raise_the_count_without_the_finalized_state() {
        let store = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(store.path()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
        let custody = NodeCustody::open(Arc::clone(&writer), U256::from(7u64)).unwrap();
        stamp(&writer);
        custody.write(4, 8).unwrap();
        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        let raised = raise_from_store::<Minimal>(&custody, 4, &attached, &env, None, 16, None);
        assert!(matches!(raised, Ok(Raise::Miss)));
        assert_eq!(custody.now().cgc(), 4);
    }

    /// An index that is not below the registry length is dropped. The set stops at the cap.
    #[test]
    fn an_index_outside_the_registry_is_dropped_and_the_set_stops_at_the_cap() {
        let validators = NodeValidators::new();
        validators.bound_registry(3);
        assert!(validators.note([0, 1, 99, u64::MAX]));
        assert_eq!(validators.indices(), indices(&[0, 1]));
        assert!(validators.note([2, 3]));
        assert_eq!(validators.indices(), indices(&[0, 1, 2]));
        assert!(!validators.note([4]));
        assert_eq!(validators.indices().len(), 3);
    }

    /// At 128 groups the raise does not decode the finalized state.
    #[test]
    fn a_count_of_128_does_not_decode_the_finalized_state() {
        let store = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(store.path()).unwrap();
        let mut state = state_with(&[ETH; 9]);
        seed_finalized(&env, &mut state);
        let txn = txn::begin(&env).unwrap();
        let table = txn.open_table(Some(store_schema::tables::STATES)).unwrap();
        let checkpoint = store_schema::stamp::read(&txn).unwrap().unwrap();
        let block = store_schema::blocks::stored(&txn, &checkpoint.finalized_root)
            .unwrap()
            .unwrap();
        let state_root = block_state_root(&block.ssz).unwrap();
        let key = store_schema::keys::epoch_state_key(
            checkpoint.finalized_slot / Minimal::slots_per_epoch(),
            &state_root,
        );
        txn.put(&table, key, b"not-a-snapshot", libmdbx::WriteFlags::UPSERT)
            .unwrap();
        txn::commit(txn, Update::Carry).unwrap();

        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
        let custody = NodeCustody::open(Arc::clone(&writer), U256::from(7u64)).unwrap();
        stamp(&writer);
        custody.write(NUMBER_OF_CUSTODY_GROUPS, 8).unwrap();
        let attached = indices(&[0]);
        assert!(matches!(
            raise_from_store::<Minimal>(&custody, 4, &attached, &env, None, 16, None),
            Ok(Raise::Unchanged)
        ));
        assert_eq!(custody.now().cgc(), NUMBER_OF_CUSTODY_GROUPS);
    }

    /// A second raise of the same finalized root uses the cached balances.
    #[test]
    fn the_cached_balances_raise_without_a_second_state_load() {
        let store = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(store.path()).unwrap();
        let mut state = state_with(&[ETH; 9]);
        seed_finalized(&env, &mut state);

        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
        let custody = NodeCustody::open(Arc::clone(&writer), U256::from(7u64)).unwrap();
        stamp(&writer);
        custody.write(4, 8).unwrap();

        let mut cache = None;
        assert!(matches!(
            raise_from_store::<Minimal>(
                &custody,
                4,
                &BTreeSet::new(),
                &env,
                None,
                16,
                Some(&mut cache)
            ),
            Ok(Raise::Unchanged)
        ));
        assert!(cache.is_some(), "the first load fills the cache");

        let txn = txn::begin(&env).unwrap();
        let table = txn.open_table(Some(store_schema::tables::STATES)).unwrap();
        let checkpoint = store_schema::stamp::read(&txn).unwrap().unwrap();
        let block = store_schema::blocks::stored(&txn, &checkpoint.finalized_root)
            .unwrap()
            .unwrap();
        let state_root = block_state_root(&block.ssz).unwrap();
        let key = store_schema::keys::epoch_state_key(
            checkpoint.finalized_slot / Minimal::slots_per_epoch(),
            &state_root,
        );
        assert!(txn.del(&table, key, None).unwrap());
        txn::commit(txn, Update::Carry).unwrap();

        let attached = indices(&[0, 1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(matches!(
            raise_from_store::<Minimal>(&custody, 4, &attached, &env, None, 24, Some(&mut cache)),
            Ok(Raise::Raised)
        ));
        assert_eq!(custody.now().cgc(), 9);
    }
}
