//! Payload-verdict frames on `import.log`, and the chain a test drives to write one.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use consensus_types::common::{AttestationData, PendingDeposit};
use consensus_types::gloas::{Attestation, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Epoch, Root};
use consensus_types::EthSpec;
use fork_choice::is_payload_verified;
use network_config::{ChainConfig, ForkName, Network, ScheduledFork};
use ssz::{BitVector, Decode, Encode, ProgressiveBitList};

use state_transition::accessors::{get_block_root, get_block_root_at_slot};
use state_transition::caches::{CommitteeCache, TransitionCaches};
use state_transition::per_slot::process_slots_with;
use state_transition::preset::BUILDER_INDEX_SELF_BUILD;
use state_transition::testing::{
    bid_for_state, block_at_state_slot, genesis_state, signed_block, XorAggregator,
};
use state_transition::{
    state_root, state_transition_with, BackendError, BlsContext, SignatureBackend, SignatureSet,
};
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use tree_hash::TreeHash;

use crate::core::ChainCore;
use crate::core::{Outcome, Progress};
use crate::engine::client::FcuOutcome;
use crate::engine::fcu::{ForkchoiceArgs, ForkchoiceSink};
use crate::import::install::arm_core;
use crate::import::store::ImportStore;
use crate::persist::budget::{Budget, Caps};
use crate::persist::durable::{BaseFiles, Checkpoint, FileSet, Loaded, PayloadStatus};
use crate::testing::Spec;
use crate::verify::client::UnixClock;

pub(crate) const VALIDATORS: usize = 64;
pub(crate) const BALANCE: u64 = 32_000_000_000;
pub(crate) const GENESIS_TIME: u64 = 1_700_000_000;

/// The one signature that the chain of a test finds invalid.
pub(crate) const INVALID_SIGNATURE: [u8; 96] = [0xee; 96];

struct Accepting;

impl SignatureBackend for Accepting {
    fn verify_signature_sets(&self, sets: &[SignatureSet]) -> Result<bool, BackendError> {
        Ok(sets.iter().all(|set| *set.signature() != INVALID_SIGNATURE))
    }
}

pub(crate) struct Driven {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) env: Arc<store_schema::env::WriterEnv>,
    pub(crate) live: fork_choice::Store<Spec>,
}

/// The fields of each error and warning logged on the thread it is the default of.
#[derive(Clone, Default)]
pub(crate) struct Errors(pub(crate) Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Errors {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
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

#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<ForkchoiceArgs>>>);

impl Sent {
    fn args(&self) -> Vec<ForkchoiceArgs> {
        self.0.lock().expect("sent").clone()
    }
}

impl ForkchoiceSink for Sent {
    fn send(&self, args: ForkchoiceArgs) {
        self.0.lock().expect("sent").push(args);
    }

    fn take_outcome(&self) -> Option<FcuOutcome> {
        None
    }

    fn halt(&self) {}
}

#[cfg(feature = "test-hooks")]
#[test]
fn verdict_io_error_drops_the_full_mark() {
    let chain = drive_and(chained(&[8, 9], true, None), |core, _, dir| {
        let sent = Sent::default();
        core.set_forkchoice_sink_for_test(sent.clone());
        core.fail_next_verdict_for_test();
        let root = tip_root(core.fork_choice_store());
        let full_hash = core
            .fork_choice_store()
            .block(root)
            .expect("block")
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        let outcome = core.apply_verdict_for_test(root);
        assert_not_full(core, dir, root, outcome);
        assert_ne!(core.head().payload_status, PayloadStatus::Full);
        assert!(
            sent.args()
                .iter()
                .all(|args| args.head_block_hash != full_hash),
            "a FULL forkchoiceUpdated was sent: {:?}",
            sent.args()
        );
    });
    assert!(chain
        .dir
        .path()
        .join("durable")
        .join("import.log")
        .is_file());
    assert!(chain.live.block(chain.live.anchor_root()).is_some());
}

/// The store has no block of its finalized checkpoint. The core sends no forkchoiceUpdated for its
/// head: a zero finalized hash would tell the EL that nothing is finalized. Once the store has the
/// block, the arguments go out.
#[test]
fn a_finalized_block_that_the_store_does_not_have_holds_the_forkchoice_update() {
    drive_and(chained(&[8, 9], false, None), |core, _, _| {
        let sent = Sent::default();
        core.set_forkchoice_sink_for_test(sent.clone());
        let known = core.fork_choice_store().finalized_checkpoint().clone();
        core.set_finalized_for_test(consensus_types::gloas::Checkpoint {
            root: Root::repeat_byte(0xfe),
            ..known.clone()
        });
        core.refresh_for_test();
        assert_eq!(sent.args(), [], "sent without the finalized block");
        assert_eq!(core.forkchoice_sent(), None);

        core.set_finalized_for_test(known);
        core.refresh_for_test();
        assert_eq!(sent.args().len(), 1, "{:?}", sent.args());
        assert_eq!(core.forkchoice_sent(), sent.args().first().copied());
    });
}

#[test]
fn off_chain_verdict_is_not_durable() {
    let chain = drive_and(chained(&[8], false, None), |core, millis, dir| {
        let config = clock_at(millis, 9);
        let (kept, post) = child(core, 9, 8, &config);
        let (mut other, _) = child(core, 9, 8, &config);
        other
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash = Root::from([9u8; 32]);
        core.import_prepared_for_test(&kept, &post, 8, None)
            .unwrap();
        core.import_prepared_for_test(&other, &post, 8, None)
            .unwrap();
        core.pull_unrealized_for_test(consensus_types::gloas::Checkpoint {
            epoch: 1,
            root: kept.message.tree_hash_root(),
        });
        clock_at(millis, 16);
        core.begin_turn_for_test();
        let root = other.message.tree_hash_root();
        let outcome = core.apply_verdict_for_test(root);
        assert_not_full(core, dir, root, outcome);
    });
    assert!(chain
        .dir
        .path()
        .join("durable")
        .join("import.log")
        .is_file());
    assert!(chain.live.block(chain.live.anchor_root()).is_some());
}

pub(crate) struct Drive<'a> {
    pub(crate) slots: &'a [u64],
    pub(crate) skip_last: bool,
    pub(crate) optimistic: bool,
    pub(crate) chain: bool,
    pub(crate) finalize: Option<(u64, u64)>,
}

pub(crate) fn chained<'a>(
    slots: &'a [u64],
    skip_last: bool,
    finalize: Option<(u64, u64)>,
) -> Drive<'a> {
    Drive {
        slots,
        skip_last,
        optimistic: false,
        chain: true,
        finalize,
    }
}

pub(crate) fn clock_at(millis: &AtomicU64, slot: u64) -> ChainConfig {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    millis.store(
        GENESIS_TIME * 1000 + slot * config.slot_duration_ms(),
        Ordering::Relaxed,
    );
    config
}

pub(crate) fn child(
    core: &ChainCore<Spec>,
    slot: u64,
    parent_slot: u64,
    config: &ChainConfig,
) -> (
    consensus_types::gloas::SignedBeaconBlock<Spec>,
    consensus_types::gloas::BeaconState<Spec>,
) {
    let parent = root_at(core.fork_choice_store(), parent_slot);
    let state = core
        .fork_choice_store()
        .block_state(parent)
        .unwrap()
        .clone();
    let hash = state.latest_execution_payload_bid.block_hash;
    produce(&state, slot, config, hash, false)
}

/// Imports a block at `slot` on the FULL payload of the tip, with the votes of each validator of
/// the slot before, then its payload.
pub(crate) fn import_voting(core: &mut ChainCore<Spec>, millis: &AtomicU64, slot: u64) {
    let config = clock_at(millis, slot);
    let store = core.fork_choice_store();
    let tip = tip_root(store);
    let parent_slot = store.block(tip).unwrap().slot;
    let state = store.block_state(tip).unwrap();
    let hash = state.latest_execution_payload_bid.block_hash;
    let (block, post) = produce(state, slot, &config, hash, true);
    core.import_prepared_for_test(&block, &post, parent_slot, None)
        .unwrap();
    core.note_payload_for_test(block.message.tree_hash_root(), false)
        .unwrap();
}

/// The vote of each validator of the slot before `state.slot`, for the chain of `state`.
fn votes(state: &BeaconState<Spec>) -> Attestation<Spec> {
    let slot = state.slot - 1;
    let epoch = Spec::epoch_at_slot(slot);
    let cache = CommitteeCache::new(state, epoch).unwrap();
    let mut committee_bits = BitVector::new();
    let mut voters = 0;
    for index in 0..cache.committees_per_slot() {
        committee_bits
            .set(usize::try_from(index).unwrap(), true)
            .unwrap();
        voters += cache.committee(slot, index).unwrap().len();
    }
    let mut aggregation_bits = ProgressiveBitList::with_capacity(voters);
    for voter in 0..voters {
        aggregation_bits.set(voter, true).unwrap();
    }
    let source = if epoch == Spec::epoch_at_slot(state.slot) {
        &state.current_justified_checkpoint
    } else {
        &state.previous_justified_checkpoint
    };
    Attestation {
        aggregation_bits,
        data: AttestationData {
            slot,
            index: 0,
            beacon_block_root: get_block_root_at_slot(state, slot).unwrap(),
            source: source.clone(),
            target: consensus_types::gloas::Checkpoint {
                epoch,
                root: get_block_root(state, epoch).unwrap(),
            },
        },
        signature: [0x33; 96],
        committee_bits,
    }
}

/// `state` at `slot`, over empty slots.
pub(crate) fn advanced(state: &BeaconState<Spec>, slot: u64) -> BeaconState<Spec> {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let mut state = state.clone();
    with_xor(&config, |bls| {
        process_slots_with(&mut state, slot, bls, &mut TransitionCaches::default())
            .unwrap_or_else(|err| panic!("process_slots to {slot}: {err}"));
    });
    state
}

fn assert_not_full(core: &ChainCore<Spec>, dir: &std::path::Path, root: Root, outcome: Outcome) {
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert!(!is_payload_verified(core.fork_choice_store(), root));
    assert!(!logged_full(dir, root));
}

pub(crate) fn drive_and(
    spec: Drive<'_>,
    and: impl FnOnce(&mut ChainCore<Spec>, &AtomicU64, &std::path::Path),
) -> Driven {
    drive_with_deposits(Vec::new(), spec, and)
}

/// [`drive_and`] from an anchor state whose queue holds `deposits`.
pub(crate) fn drive_with_deposits(
    deposits: Vec<PendingDeposit>,
    spec: Drive<'_>,
    and: impl FnOnce(&mut ChainCore<Spec>, &AtomicU64, &std::path::Path),
) -> Driven {
    let config = ChainConfig::load(Network::Sepolia).expect("sepolia config");
    let schedule = gloas_at_genesis(&config);
    let mut state = genesis_state::<Spec>(&[BALANCE; VALIDATORS]);
    for deposit in deposits {
        state.pending_deposits.push(deposit).unwrap();
    }
    state.genesis_time = GENESIS_TIME;
    let mut anchor = signed_block::<Spec>(0, 0);
    bind_anchor_bid(&mut anchor, &mut state, spec.chain);
    anchor.message.state_root = state_root(&mut state).expect("anchor state root");
    let anchor_state = state.clone();
    let anchor_root = anchor.message.tree_hash_root();

    let dir = tempfile::tempdir().unwrap();
    let env = Arc::new(
        open_writer(
            &dir.path().join("env"),
            WriterOptions {
                max_size: MIN_MAX_SIZE,
            },
        )
        .unwrap(),
    );
    stamp_anchor(&env, &schedule, &anchor);
    let mut files = FileSet::open(dir.path()).unwrap().0;
    let state_ssz = anchor_state.as_ssz_bytes();
    let block_ssz = anchor.as_ssz_bytes();
    files
        .install_anchor(
            Checkpoint {
                root: anchor_root.0,
                epoch: 0,
            },
            &BaseFiles {
                block: &block_ssz,
                state: &state_ssz,
                envelope: None,
            },
        )
        .unwrap();
    let imports = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
    let genesis_ms = GENESIS_TIME.saturating_mul(1000);
    let slot_ms = config.slot_duration_ms();
    let millis = Arc::new(AtomicU64::new(genesis_ms));
    let clock = clock_of(Arc::clone(&millis));
    let budget = Arc::new(Budget::new(Caps::unlimited()));
    let mut core = ChainCore::from_anchor(anchor_state.clone(), anchor.clone(), config.clone())
        .expect("anchor")
        .with_clock(Arc::clone(&clock))
        .with_import_store(imports)
        .with_disk_budget(Arc::clone(&budget));
    // A chained child builds on the anchor bid, so that payload is verified first.
    if spec.chain {
        core.mark_anchor_payload_for_test();
    }
    let mut parent_slot = 0u64;
    let mut previous = anchor
        .message
        .body
        .signed_execution_payload_bid
        .message
        .block_hash;
    let mut post = anchor_state;
    for (index, slot) in spec.slots.iter().copied().enumerate() {
        millis.store(genesis_ms + slot * slot_ms, Ordering::Relaxed);
        let parent_hash = if spec.chain { previous } else { Root::ZERO };
        let (block, next) = produce(&post, slot, &config, parent_hash, false);
        core.import_prepared_for_test(&block, &next, parent_slot, None)
            .unwrap_or_else(|err| panic!("slot {slot}: {err}"));
        let root = block.message.tree_hash_root();
        let last = index + 1 == spec.slots.len();
        if !(spec.skip_last && last) {
            core.note_payload_for_test(root, spec.optimistic)
                .unwrap_or_else(|err| panic!("verdict {slot}: {err}"));
        }
        if let Some((after, at)) = spec.finalize {
            if slot == after {
                finalize_at(&mut core, at);
            }
        }
        previous = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        parent_slot = slot;
        post = next;
    }
    and(&mut core, &millis, dir.path());
    let live = core.fork_choice_store().clone();
    drop(core);
    Driven { dir, env, live }
}

/// The core a new process arms on `chain`'s disk, at the wall clock of the live tip.
pub(crate) fn restart(chain: &Driven) -> ChainCore<Spec> {
    let tip = chain.live.block(tip_root(&chain.live)).unwrap().slot;
    let restored = arm_at(chain, tip);
    assert_eq!(restored.as_ref().err(), None);
    restored.unwrap()
}

/// The core a new process arms on `chain`'s disk, at the wall clock of `slot`.
pub(crate) fn arm_at(chain: &Driven, slot: u64) -> Result<ChainCore<Spec>, String> {
    arm_told(chain, slot, Arc::new(|| ()))
}

/// [`arm_at`] that tells `progress` of each step.
pub(crate) fn arm_told(
    chain: &Driven,
    slot: u64,
    progress: Progress,
) -> Result<ChainCore<Spec>, String> {
    let millis = Arc::new(AtomicU64::new(0));
    clock_at(&millis, slot);
    let files = FileSet::open(chain.dir.path()).unwrap();
    arm_with(chain, files, millis, progress)
}

/// [`arm_told`] on the open file set, with the clock `millis`.
pub(crate) fn arm_with(
    chain: &Driven,
    (files, loaded): (FileSet, Loaded),
    millis: Arc<AtomicU64>,
    progress: Progress,
) -> Result<ChainCore<Spec>, String> {
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let schedule = gloas_at_genesis(&config);
    let base = loaded.base.expect("anchor base");
    let anchor = SignedBeaconBlock::<Spec>::from_ssz_bytes(&base.block).expect("anchor block");
    let state = BeaconState::<Spec>::from_ssz_bytes(&base.state).expect("anchor state");
    let imports = ImportStore::new(Arc::clone(&chain.env), files, schedule).unwrap();
    let core = ChainCore::from_anchor(state, anchor, config)
        .unwrap()
        .with_restore_progress(progress)
        .with_clock(clock_of(millis));
    let budget = Arc::new(Budget::new(Caps::unlimited()));
    arm_core(core, imports, &chain.env, budget).map_err(|err| err.to_string())
}

pub(crate) fn clock_of(millis: Arc<AtomicU64>) -> UnixClock {
    Arc::new(move || u128::from(millis.load(Ordering::Relaxed)))
}

pub(crate) fn gloas_at_genesis(config: &ChainConfig) -> consensus_types::ForkSchedule {
    let schedule = config.fork_schedule();
    consensus_types::ForkSchedule::new(
        ScheduledFork {
            version: schedule.fork_version(ForkName::Fulu),
            epoch: 0,
        },
        ScheduledFork {
            version: schedule.fork_version(ForkName::Gloas),
            epoch: 0,
        },
    )
    .unwrap()
}

fn stamp_anchor(
    env: &WriterEnv,
    schedule: &consensus_types::ForkSchedule,
    anchor: &consensus_types::gloas::SignedBeaconBlock<Spec>,
) {
    let txn = txn::begin(env).unwrap();
    let (slot, root) =
        store_schema::blocks::put::<Spec>(&txn, schedule, &anchor.as_ssz_bytes()).unwrap();
    assert_eq!(slot, 0);
    txn::commit(
        txn,
        Update::New(Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: 0,
            finalized_root: root,
            finalized_slot: 0,
        }),
    )
    .unwrap();
}

pub(crate) fn bind_anchor_bid(
    anchor: &mut consensus_types::gloas::SignedBeaconBlock<Spec>,
    state: &mut consensus_types::gloas::BeaconState<Spec>,
    chain: bool,
) {
    let mut hash = [0u8; 32];
    hash[8] = 0xbb;
    let requests = anchor
        .message
        .body
        .parent_execution_requests
        .tree_hash_root();
    let bid = &mut anchor.message.body.signed_execution_payload_bid.message;
    bid.block_hash = Root::from(hash);
    bid.execution_requests_root = requests;
    let payload = bid.clone();
    state.latest_block_header.body_root = anchor.message.body.tree_hash_root();
    if chain {
        state.latest_block_hash = payload.block_hash;
        state.latest_execution_payload_bid = payload;
    } else {
        state.latest_block_hash = Root::ZERO;
        state.latest_execution_payload_bid.block_hash = Root::from(hash);
    }
}

fn finalize_at(core: &mut ChainCore<Spec>, slot: u64) {
    let root = root_at(core.fork_choice_store(), slot);
    // A block before an empty boundary is the checkpoint of the next epoch.
    let epoch = slot.div_ceil(Spec::slots_per_epoch());
    core.finalize_for_test(consensus_types::gloas::Checkpoint { epoch, root })
        .unwrap_or_else(|err| panic!("finalize slot {slot}: {err}"));
}

pub(crate) fn produce(
    state: &consensus_types::gloas::BeaconState<Spec>,
    slot: u64,
    config: &ChainConfig,
    parent_hash: Root,
    voting: bool,
) -> (
    consensus_types::gloas::SignedBeaconBlock<Spec>,
    consensus_types::gloas::BeaconState<Spec>,
) {
    let mut at = state.clone();
    with_xor(config, |bls| {
        process_slots_with(&mut at, slot, bls, &mut TransitionCaches::default())
            .unwrap_or_else(|err| panic!("process_slots to {slot}: {err}"));
    });
    let mut block = block_at_state_slot(&at);
    let mut bid = bid_for_state(&at, BUILDER_INDEX_SELF_BUILD, 0);
    let mut hash = [0u8; 32];
    hash[..8].copy_from_slice(&slot.to_le_bytes());
    hash[8] = 0xbb;
    bid.message.parent_block_hash = parent_hash;
    bid.message.block_hash = Root::from(hash);
    bid.message.execution_requests_root = block
        .message
        .body
        .parent_execution_requests
        .tree_hash_root();
    block.message.body.signed_execution_payload_bid = bid;
    if voting {
        block.message.body.attestations.push(votes(&at)).unwrap();
    }
    let mut post = state.clone();
    with_xor(config, |bls| {
        state_transition_with(
            &mut post,
            &block,
            false,
            bls,
            &mut TransitionCaches::default(),
        )
        .unwrap_or_else(|err| panic!("slot {slot} produce: {err}"));
    });
    block.message.state_root = state_root(&mut post).expect("post-state root");
    (block, post)
}

/// Runs one state transition of `block` from `state`, then hashes the post-state.
///
/// The hash must equal `block.state_root`. Signature checks stay off.
pub(crate) fn apply_block(
    state: &consensus_types::gloas::BeaconState<Spec>,
    block: &consensus_types::gloas::SignedBeaconBlock<Spec>,
    config: &ChainConfig,
) -> consensus_types::gloas::BeaconState<Spec> {
    let mut post = state.clone();
    with_xor(config, |bls| {
        state_transition_with(
            &mut post,
            block,
            false,
            bls,
            &mut TransitionCaches::default(),
        )
        .unwrap_or_else(|err| panic!("slot {} apply: {err}", block.message.slot));
    });
    let computed = state_root(&mut post).expect("post-state root");
    assert_eq!(
        computed, block.message.state_root,
        "the timed transition must match the block state root"
    );
    post
}

fn with_xor<R>(config: &ChainConfig, body: impl FnOnce(&BlsContext<'_>) -> R) -> R {
    let backend = Accepting;
    let aggregator = XorAggregator;
    let capella = config.capella_fork_version().expect("capella");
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

pub(crate) fn root_at(store: &fork_choice::Store<Spec>, slot: u64) -> Root {
    store
        .block_roots()
        .find(|root| store.block(*root).is_some_and(|block| block.slot == slot))
        .unwrap_or_else(|| panic!("slot {slot}"))
}

pub(crate) fn tip_root(store: &fork_choice::Store<Spec>) -> Root {
    store
        .block_roots()
        .filter_map(|root| store.block(root).map(|block| (block.slot, root)))
        .max_by_key(|(slot, root)| (*slot, *root))
        .map(|(_, root)| root)
        .expect("a block")
}

fn logged_full(dir: &std::path::Path, root: Root) -> bool {
    let bytes = std::fs::read(dir.join("durable").join("import.log")).unwrap_or_default();
    bytes.chunks(50).any(|frame| {
        frame.len() == 50 && frame[8..40] == root.0[..] && frame[48] == PayloadStatus::Full as u8
    })
}
