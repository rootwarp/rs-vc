//! The vote index against the spec-literal path ([`fork_choice::literal`]): after each step of
//! 10,000 random sequences, the head, the proposer head, the weight of each node and the
//! equivocators that `is_head_weak` counts are the same.
//!
//! The steps go through the handlers: blocks with their own registry, justified and finalized
//! checkpoints, attestations, attester slashings, envelopes, late engine answers, invalidated
//! payloads and ticks (a tick also prunes). Two steps use a test seam: a hostile latest message
//! of any validator, slot and root, and a pulled-up checkpoint, which a tick promotes.
//!
//! The post-state of a block is the parent state with the header and the bid of the block, and
//! the edits of the step. As on a real chain, it has the roots of the blocks before it, and an
//! activation or an exit does not change the active set of its epoch or of the next one, which an
//! earlier block decided. The registry has 16 validators, two for each slot of the minimal preset.
//! Genesis gives some of them another first and last epoch. The seeds are fixed, so each run has the
//! same sequences and a failure repeats. A failure prints the smallest sequence that proptest finds.

#![cfg(feature = "fc-index")]

use consensus_types::common::AttestationData;
use consensus_types::gloas::{
    Attestation, AttesterSlashing, BeaconBlock, BeaconBlockHeader, BeaconState, Checkpoint,
    ExecutionPayload, ExecutionPayloadEnvelope, IndexedAttestation, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Address, Epoch, Gwei, Root, Slot, ValidatorIndex, U256};
use consensus_types::Minimal;
use fork_choice::testing::{
    add_equivocating_index, remove_checkpoint_state, set_justified_checkpoint, set_latest_message,
    set_unrealized_finalized_checkpoint, set_unrealized_justified_checkpoint, slot_equivocators,
};
use fork_choice::{
    get_checkpoint_block, get_current_slot, get_forkchoice_store, get_head, get_proposer_head,
    get_weight, insert_verified_payload, invalidate_payloads, is_payload_verified, literal,
    on_attestation, on_attestation_with, on_attester_slashing, on_block,
    on_execution_payload_envelope, on_tick, store_target_checkpoint_state, DataAvailability,
    DataAvailabilityCheck, Error, ExecutionEngine, ForkChoiceNode, LatestMessage,
    NewPayloadRequestRef, PayloadImport, PayloadStatus, SignatureVerifier, StateProvider, Store,
};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use ssz::{BitVector, ProgressiveBitList};
use ssz_types::{FixedVector, ProgressiveVariableList};
use state_transition::accessors::get_active_validator_indices;
use state_transition::caches::CommitteeCache;
use state_transition::testing::{empty_requests, genesis_state, signed_block};
use state_transition::{state_root, BackendError, SignatureSet, StfError};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const VALIDATORS: usize = 16;
const ETH: Gwei = 1_000_000_000;
const SLOTS_PER_EPOCH: Slot = 8;
const STATUSES: [PayloadStatus; 3] = [
    PayloadStatus::Empty,
    PayloadStatus::Full,
    PayloadStatus::Pending,
];

/// A change of one validator in the post-state of a block.
#[derive(Debug, Clone)]
enum Edit {
    Balance(Gwei),
    Slashed,
    Activation(u64),
    Exit(u64),
}

#[derive(Debug, Clone)]
struct BlockStep {
    parent: Index,
    /// The empty slots between the parent and the block.
    gap: u64,
    full: bool,
    proposer: u64,
    edits: Vec<(usize, Edit)>,
    /// The post-state justifies the epoch of the block less this number.
    justify: Option<u64>,
    finalize: bool,
    /// Whether the store gets the state of a new justified checkpoint at once.
    keep_state: bool,
}

#[derive(Debug, Clone)]
struct AttestStep {
    block: Index,
    delay: u64,
    full: bool,
    bits: [bool; 2],
    is_from_block: bool,
    /// Whether the committees come from the caller (`on_attestation_with`).
    kept: bool,
}

#[derive(Debug, Clone)]
enum Step {
    Block(BlockStep),
    Attest(AttestStep),
    /// The validator, the block (`None` for an unknown root), the slot and `payload_present`.
    Message(ValidatorIndex, Option<Index>, Slot, bool),
    /// The block, and the validators of the two attestations as bits.
    Slash(Index, u16, u16),
    /// Whether the envelope is valid.
    Envelope(Index, bool),
    EngineAnswer(Index),
    Invalidate(Index),
    /// Whether the checkpoint is also finalized.
    PullUp(Index, bool),
    /// The slots and the milliseconds.
    Tick(u64, u64),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        4 => (0..2049u64).prop_map(|eth| Edit::Balance(eth * ETH)),
        1 => any::<u32>().prop_map(|gwei| Edit::Balance(gwei.into())),
        2 => Just(Edit::Slashed),
        1 => (0..6u64).prop_map(Edit::Activation),
        1 => (1..6u64).prop_map(Edit::Exit),
    ]
}

fn step() -> impl Strategy<Value = Step> {
    let index = any::<Index>;
    let block = (
        (index(), prop_oneof![3 => Just(0), 2 => 1..10u64]),
        any::<bool>(),
        0..3u64,
        prop::collection::vec((0..VALIDATORS, edit()), 0..3),
        prop::option::weighted(0.4, 0..2u64),
        any::<bool>(),
        prop::bool::weighted(0.8),
    )
        .prop_map(
            |((parent, gap), full, proposer, edits, justify, finalize, keep_state)| BlockStep {
                parent,
                gap,
                full,
                proposer,
                edits,
                justify,
                finalize,
                keep_state,
            },
        );
    let attest = (
        index(),
        0..4u64,
        any::<bool>(),
        any::<[bool; 2]>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(block, delay, full, bits, is_from_block, kept)| AttestStep {
                block,
                delay,
                full,
                bits,
                is_from_block,
                kept,
            },
        );
    let message = (
        0..VALIDATORS as u64 + 2,
        prop::option::weighted(0.95, index()),
        0..40u64,
        any::<bool>(),
    )
        .prop_map(|(validator, block, slot, full)| Step::Message(validator, block, slot, full));
    prop_oneof![
        8 => block.prop_map(Step::Block),
        6 => attest.prop_map(Step::Attest),
        6 => message,
        1 => (index(), any::<u16>(), any::<u16>())
            .prop_map(|(block, first, second)| Step::Slash(block, first, second)),
        3 => (index(), prop::bool::weighted(0.9))
            .prop_map(|(block, valid)| Step::Envelope(block, valid)),
        2 => index().prop_map(Step::EngineAnswer),
        2 => index().prop_map(Step::Invalidate),
        1 => (index(), any::<bool>())
            .prop_map(|(block, finalize)| Step::PullUp(block, finalize)),
        5 => (prop_oneof![2 => 0..3u64, 1 => 5..12u64], 0..SLOT_MS)
            .prop_map(|(slots, ms)| Step::Tick(slots, ms)),
    ]
}

/// The post-state of each block, and valid data, signatures and engine answers.
#[derive(Default)]
struct Hooks {
    post: BTreeMap<Root, BeaconState<E>>,
}

impl StateProvider<E> for Hooks {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        *state = self.post[&block.message.tree_hash_root()].clone();
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

impl SignatureVerifier<E> for Hooks {
    fn verify_signature_sets(
        &self,
        _: &BeaconState<E>,
        _: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        Ok(true)
    }
}

impl DataAvailabilityCheck for Hooks {
    fn is_data_available(&self, _: Root) -> DataAvailability {
        DataAvailability::Available
    }
}

impl ExecutionEngine<E> for Hooks {
    fn verify_and_notify_new_payload(&self, _: &NewPayloadRequestRef<'_, E>) -> PayloadImport {
        PayloadImport::Valid
    }
}

/// How often something happened in the sequences of one test.
type Counts = BTreeMap<&'static str, u64>;

struct World {
    store: Store<E>,
    hooks: Hooks,
    /// Each block that the store got and its root, also after a prune, with the anchor first.
    blocks: Vec<(Root, BeaconBlock<E>)>,
}

fn time_at(slot: Slot) -> u64 {
    GENESIS_TIME * 1000 + slot * SLOT_MS
}

fn anchor() -> (BeaconState<E>, BeaconBlock<E>) {
    let mut state = genesis_state::<E>(&[32 * ETH; VALIDATORS]);
    state.genesis_time = GENESIS_TIME;
    let mut block = signed_block::<E>(0, 0).message;
    block.state_root = state_root(&mut state).unwrap();
    (state, block)
}

/// [`anchor`] with other first or last epochs of some validators. Genesis decides them, so they can
/// be in any epoch.
fn anchor_with(
    (mut state, mut block): (BeaconState<E>, BeaconBlock<E>),
    active: &[(usize, Epoch, Epoch)],
) -> (BeaconState<E>, BeaconBlock<E>) {
    for (index, activation, epochs) in active {
        let validator = state.validators.get_mut(*index).unwrap();
        validator.activation_epoch = *activation;
        validator.exit_epoch = activation + epochs;
    }
    block.state_root = state_root(&mut state).unwrap();
    (state, block)
}

fn store_of(state: BeaconState<E>, block: BeaconBlock<E>) -> Store<E> {
    let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
    get_forkchoice_store(state, block, slot_duration).unwrap()
}

impl World {
    fn new((state, block): (BeaconState<E>, BeaconBlock<E>)) -> Self {
        let mut store = store_of(state, block.clone());
        on_tick(&mut store, time_at(SLOTS_PER_EPOCH + 1)).unwrap();
        Self {
            store,
            hooks: Hooks::default(),
            blocks: vec![(block.tree_hash_root(), block)],
        }
    }

    fn pick(&self, index: &Index) -> (Root, &BeaconBlock<E>) {
        // The last blocks, so that a long sequence builds a tree and not a comb.
        let recent = &self.blocks[self.blocks.len().saturating_sub(6)..];
        let (root, block) = index.get(recent);
        (*root, block)
    }

    fn apply(&mut self, step: &Step, counts: &mut Counts) {
        let mut count = |name, happened: bool| *counts.entry(name).or_default() += happened as u64;
        // The state that a block with `keep_state: false` left out.
        let justified = self.store.justified_checkpoint().clone();
        let _ = store_target_checkpoint_state(&mut self.store, &self.hooks, &justified);
        let before = self.store.clone();
        let now = get_current_slot(&self.store);
        match step {
            Step::Block(step) => {
                let Some((block, root)) = self.block(step, now) else {
                    return;
                };
                let result = on_block(&mut self.store, &self.hooks, &block);
                count("block", result.is_ok());
                if result.is_err() {
                    assert!(self.store == before, "{result:?}");
                    return;
                }
                let is_other = |state: &BeaconState<E>| {
                    let active = |epoch| get_active_validator_indices(state, epoch);
                    active(state.slot / SLOTS_PER_EPOCH) != active(0)
                };
                let post = self.store.block_state_or_dropped(root);
                count("another active set", post.is_some_and(is_other));
                if self.store.block(root).is_some() && before.block(root).is_none() {
                    self.blocks.push((root, block.message));
                }
                let justified = self.store.justified_checkpoint().clone();
                let moved = &justified != before.justified_checkpoint();
                count("justified by a block", moved);
                if step.keep_state {
                    let _ = store_target_checkpoint_state(&mut self.store, &self.hooks, &justified);
                }
            }
            Step::Attest(step) => {
                let Some(attestation) = self.attestation(step) else {
                    return;
                };
                let target = &attestation.data.target;
                let committees = self
                    .store
                    .committee_state(target)
                    .and_then(|state| CommitteeCache::new(state, target.epoch).ok())
                    .filter(|_| step.kept);
                let is_from_block = step.is_from_block;
                let store = &mut self.store;
                let result = match &committees {
                    Some(kept) => {
                        on_attestation_with(store, &self.hooks, &attestation, is_from_block, kept)
                    }
                    None => on_attestation(store, &self.hooks, &attestation, is_from_block),
                };
                let with_kept = result.is_ok() && committees.is_some();
                count("vote with kept committees", with_kept);
                count("attestation", result.is_ok());
                count("FULL vote", result.is_ok() && attestation.data.index == 1);
                assert!(result.is_ok() || self.store == before, "{result:?}");
            }
            Step::Message(validator, block, slot, full) => {
                let root = block.as_ref().map_or(Root::ZERO, |b| self.pick(b).0);
                let message = LatestMessage {
                    slot: *slot,
                    root,
                    payload_present: *full,
                };
                set_latest_message(&mut self.store, *validator, message);
            }
            Step::Slash(block, first, second) => {
                let root = self.pick(block).0;
                let indexed = |bits: u16, root| IndexedAttestation::<E> {
                    attesting_indices: ProgressiveVariableList::new(
                        (0..VALIDATORS as u64)
                            .filter(|v| bits & (1 << v) != 0)
                            .collect(),
                    )
                    .unwrap(),
                    data: self.data(now, root, false, before.justified_checkpoint()),
                    signature: [0; 96],
                };
                // Few validators in both attestations.
                let slashing = AttesterSlashing {
                    attestation_1: indexed(first & 0x1111, root),
                    attestation_2: indexed(*second, Root::ZERO),
                };
                let result = on_attester_slashing(&mut self.store, &self.hooks, &slashing);
                assert!(result.is_ok() || self.store == before, "{result:?}");
                let equivocating = self.store.equivocating_indices();
                let with_message = |v: &&u64| self.store.latest_message(**v).is_some();
                let new = equivocating
                    .difference(before.equivocating_indices())
                    .filter(with_message);
                count("equivocation of a voter", new.count() > 0);
            }
            Step::Envelope(block, valid) => {
                let Some(mut envelope) = self.envelope(self.pick(block).0) else {
                    return;
                };
                if !valid {
                    envelope.message.payload.gas_limit += 1;
                }
                let result = on_execution_payload_envelope(&mut self.store, &self.hooks, &envelope);
                assert_eq!(result.is_ok(), *valid, "{result:?}");
                count("envelope", result.is_ok());
                assert!(result.is_ok() || self.store == before, "{result:?}");
            }
            Step::EngineAnswer(block) => {
                let root = self.pick(block).0;
                let _ = insert_verified_payload(&mut self.store, root);
            }
            Step::Invalidate(block) => {
                let hash = block_hash(self.pick(block).1);
                let weights = literal_weights(&self.store);
                let left = invalidate_payloads(&mut self.store, |h| *h == hash);
                let lost = left && weights != literal_weights(&self.store);
                count("invalidated payload with weight", lost);
            }
            Step::PullUp(block, finalize) => {
                let root = self.pick(block).0;
                let epoch = now / SLOTS_PER_EPOCH;
                let Ok(root) = get_checkpoint_block(&self.store, root, epoch) else {
                    return;
                };
                let checkpoint = Checkpoint { epoch, root };
                if *finalize {
                    set_unrealized_finalized_checkpoint(&mut self.store, checkpoint.clone());
                }
                set_unrealized_justified_checkpoint(&mut self.store, checkpoint);
            }
            Step::Tick(slots, ms) => {
                let time = (time_at(now + slots) + ms).max(self.store.time_ms());
                on_tick(&mut self.store, time).unwrap();
                let moved = self.store.justified_checkpoint() != before.justified_checkpoint();
                count("justified by a tick", moved);
                let pruned = self.store.block_roots().count() < before.block_roots().count();
                count("prune", pruned);
            }
        }
        let verified = |root: &Root| {
            is_payload_verified(&self.store, *root) && !is_payload_verified(&before, *root)
        };
        count(
            "payload",
            self.blocks.iter().any(|(root, _)| verified(root)),
        );
    }

    fn block(&mut self, step: &BlockStep, now: Slot) -> Option<(SignedBeaconBlock<E>, Root)> {
        let (parent_root, parent) = self.pick(&step.parent);
        let slot = (parent.slot + 1 + step.gap).min(now.max(parent.slot + 1));
        let mut post = self.store.block_state_or_dropped(parent_root)?.clone();
        let mut block = signed_block::<E>(slot, step.proposer);
        block.message.parent_root = parent_root;
        block.message.body.graffiti = Root::left_padding_from(&self.blocks.len().to_be_bytes());
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = if step.full {
            block_hash(parent)
        } else {
            Root::repeat_byte(0xee)
        };
        bid.block_hash = Root::left_padding_from(&(self.blocks.len() + 1).to_be_bytes());
        bid.execution_requests_root = empty_requests::<E>().tree_hash_root();
        post.slot = slot;
        post.latest_block_header = BeaconBlockHeader {
            slot,
            proposer_index: step.proposer,
            parent_root,
            state_root: Root::ZERO,
            body_root: block.message.body.tree_hash_root(),
        };
        post.latest_execution_payload_bid = block
            .message
            .body
            .signed_execution_payload_bid
            .message
            .clone();
        for passed in parent.slot..slot {
            let at = passed as usize % post.block_roots.len();
            *post.block_roots.get_mut(at).unwrap() = parent_root;
        }
        // The first epoch whose active set this block can change.
        let open = slot / SLOTS_PER_EPOCH + 2;
        for (index, edit) in &step.edits {
            let validator = post.validators.get_mut(*index).unwrap();
            match edit {
                Edit::Balance(balance) => validator.effective_balance = *balance,
                Edit::Slashed => validator.slashed = true,
                Edit::Activation(epoch) if validator.activation_epoch >= open => {
                    validator.activation_epoch = open.max(*epoch);
                }
                Edit::Exit(epoch) if validator.exit_epoch >= open => {
                    validator.exit_epoch = open.max(*epoch);
                }
                Edit::Activation(_) | Edit::Exit(_) => {}
            }
        }
        if let Some(back) = step.justify {
            let epoch = (slot / SLOTS_PER_EPOCH).saturating_sub(back);
            let root = get_checkpoint_block(&self.store, parent_root, epoch).ok()?;
            let checkpoint = Checkpoint { epoch, root };
            if step.finalize {
                post.finalized_checkpoint = checkpoint.clone();
            }
            post.current_justified_checkpoint = checkpoint;
        }
        block.message.state_root = state_root(&mut post).unwrap();
        let root = block.message.tree_hash_root();
        self.hooks.post.insert(root, post);
        Some((block, root))
    }

    fn data(&self, slot: Slot, root: Root, full: bool, target: &Checkpoint) -> AttestationData {
        AttestationData {
            slot,
            index: full.into(),
            beacon_block_root: root,
            source: self.store.justified_checkpoint().clone(),
            target: target.clone(),
        }
    }

    fn attestation(&self, step: &AttestStep) -> Option<Attestation<E>> {
        let (root, block) = self.pick(&step.block);
        let slot = block.slot + step.delay;
        let epoch = slot / SLOTS_PER_EPOCH;
        let target = Checkpoint {
            epoch,
            root: get_checkpoint_block(&self.store, root, epoch).unwrap_or(root),
        };
        let mut state = self.store.block_state_or_dropped(target.root)?.clone();
        state.slot = state.slot.max(epoch * SLOTS_PER_EPOCH);
        let committees = CommitteeCache::new(&state, epoch).ok()?;
        let size = committees.committee(slot, 0).ok()?.len();
        let mut aggregation_bits = ProgressiveBitList::with_capacity(size);
        for (position, bit) in step.bits.iter().enumerate().take(size) {
            aggregation_bits.set(position, *bit).unwrap();
        }
        let mut committee_bits = BitVector::new();
        committee_bits.set(0, true).unwrap();
        Some(Attestation {
            aggregation_bits,
            data: self.data(slot, root, step.full, &target),
            signature: [0x22; 96],
            committee_bits,
        })
    }

    /// The envelope of block `root`, which every check accepts.
    fn envelope(&self, root: Root) -> Option<SignedExecutionPayloadEnvelope<E>> {
        let state = self.store.block_state_or_dropped(root)?;
        if root == self.blocks[0].0 {
            return None;
        }
        let bid = &state.latest_execution_payload_bid;
        let payload = ExecutionPayload {
            parent_hash: state.latest_block_hash,
            fee_recipient: Address::ZERO,
            state_root: Root::ZERO,
            receipts_root: Root::ZERO,
            logs_bloom: FixedVector::default(),
            prev_randao: bid.prev_randao,
            block_number: 1,
            gas_limit: bid.gas_limit,
            gas_used: 0,
            timestamp: time_at(state.slot) / 1000,
            extra_data: Default::default(),
            base_fee_per_gas: U256::from(7),
            block_hash: bid.block_hash,
            transactions: Default::default(),
            withdrawals: Default::default(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: Default::default(),
            slot_number: state.slot,
        };
        Some(SignedExecutionPayloadEnvelope {
            message: ExecutionPayloadEnvelope {
                payload,
                execution_requests: empty_requests(),
                builder_index: bid.builder_index,
                beacon_block_root: root,
                parent_beacon_block_root: state.latest_block_header.parent_root,
            },
            signature: [0x44; 96],
        })
    }
}

fn block_hash(block: &BeaconBlock<E>) -> Root {
    block.body.signed_execution_payload_bid.message.block_hash
}

fn nodes(store: &Store<E>) -> Vec<ForkChoiceNode> {
    let mut roots: Vec<Root> = store.block_roots().collect();
    roots.sort_unstable();
    let node = |root| {
        STATUSES.map(|payload_status| ForkChoiceNode {
            root,
            payload_status,
        })
    };
    roots.into_iter().flat_map(node).collect()
}

fn literal_weights(store: &Store<E>) -> Vec<(ForkChoiceNode, Result<Gwei, Error>)> {
    nodes(store)
        .into_iter()
        .map(|node| (node, literal::get_weight(store, &node)))
        .collect()
}

/// The two paths give the same equivocators for `is_head_weak`, for each block and back to the
/// first one: the index keeps those of the last epochs, so a key without the branch or without the
/// number of equivocating validators gives a wrong one here. Gives the number of equivocators.
fn compare_equivocators(store: &Store<E>) -> Result<usize, TestCaseError> {
    // Without one, both are empty, and a shuffle for each block makes the test much slower.
    if store.equivocating_indices().is_empty() {
        return Ok(0);
    }
    let mut roots: Vec<Root> = store.block_roots().collect();
    roots.sort_unstable();
    let mut found = 0;
    for root in roots.iter().chain(roots.first()) {
        let [indexed, want] = slot_equivocators(store, *root);
        prop_assert_eq!(&indexed, &want, "equivocators of {:?}", root);
        found += want.len();
    }
    Ok(found)
}

/// The two paths give the same head, proposer head and weight of each node, errors included.
/// Gives whether there is a head, and the number of nodes with a weight.
fn compare(store: &Store<E>) -> Result<(bool, usize), TestCaseError> {
    let want = literal_weights(store);
    for (node, want) in &want {
        prop_assert_eq!(&get_weight(store, node), want, "weight of {:?}", node);
    }
    let head = literal::get_head(store);
    prop_assert_eq!(&get_head(store), &head);
    if let Ok(head) = &head {
        let slot = get_current_slot(store);
        let want = literal::get_proposer_head(store, head, slot);
        prop_assert_eq!(get_proposer_head(store, head, slot), want);
    }
    let weighted = want.iter().filter(|(_, w)| matches!(w, Ok(1..))).count();
    Ok((head.is_ok(), weighted))
}

/// `cases` sequences from the seed `seed`.
fn run(seed: u8, cases: u32) {
    let config = Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]);
    let anchor = anchor();
    let counts = RefCell::new(Counts::new());
    let active = prop::collection::vec((0..VALIDATORS, 0..4u64, 1..4u64), 0..5);
    let sequence = (active, prop::collection::vec(step(), 10..32));
    TestRunner::new_with_rng(config, rng)
        .run(&sequence, |(active, steps)| {
            let mut world = World::new(anchor_with(anchor.clone(), &active));
            for (i, step) in steps.iter().enumerate() {
                let counts = &mut counts.borrow_mut();
                world.apply(step, counts);
                let found = compare_equivocators(&world.store)
                    .map_err(|e| TestCaseError::fail(format!("after step {i}: {e}")))?;
                *counts.entry("slot equivocators").or_default() += found as u64;
                let (has_head, weighted) = compare(&world.store)
                    .map_err(|e| TestCaseError::fail(format!("after step {i}: {e}")))?;
                *counts.entry("head").or_default() += u64::from(has_head);
                *counts.entry("no head").or_default() += u64::from(!has_head);
                *counts.entry("weighted nodes").or_default() += weighted as u64;
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    // A source of change that the sequences do not have would not be compared.
    let counts = counts.into_inner();
    println!("seed {seed}: {counts:?}");
    for (name, count) in &counts {
        assert!(*count >= u64::from(cases) / 50, "{name}: {counts:?}");
    }
    assert_eq!(counts.len(), 16, "{counts:?}");
}

/// Four tests of 2,500 sequences, so that nextest runs them at the same time.
macro_rules! sequences {
    ($($name:ident: $seed:literal,)*) => {$(
        #[test]
        fn $name() {
            run($seed, 2_500);
        }
    )*};
}

sequences! {
    random_sequences_give_the_head_and_the_weights_of_the_literal_path_1: 1,
    random_sequences_give_the_head_and_the_weights_of_the_literal_path_2: 2,
    random_sequences_give_the_head_and_the_weights_of_the_literal_path_3: 3,
    random_sequences_give_the_head_and_the_weights_of_the_literal_path_4: 4,
}

fn vote(store: &mut Store<E>, validator: ValidatorIndex, slot: Slot, root: Root) {
    let message = LatestMessage {
        slot,
        root,
        payload_present: false,
    };
    set_latest_message(store, validator, message);
}

/// The balances of a hostile state: a sum above `u64::MAX` fails as the literal path does, and the
/// index has the right sum again once the votes move away.
#[test]
fn a_sum_above_u64_max_is_the_error_of_the_literal_path_and_not_a_panic() {
    let (mut state, mut block) = anchor();
    for index in 0..3 {
        state.validators.get_mut(index).unwrap().effective_balance = u64::MAX / 2;
    }
    block.state_root = state_root(&mut state).unwrap();
    let root = block.tree_hash_root();
    let mut store = store_of(state, block);
    on_tick(&mut store, time_at(3)).unwrap();
    let pending = ForkChoiceNode {
        root,
        payload_status: PayloadStatus::Pending,
    };
    for validator in 0..3 {
        vote(&mut store, validator, 1, root);
        compare(&store).unwrap();
    }
    assert_eq!(get_weight(&store, &pending), Err(Error::Overflow));
    vote(&mut store, 2, 2, Root::ZERO);
    compare(&store).unwrap();
    assert_eq!(get_weight(&store, &pending), Ok(u64::MAX / 2 * 2));
    add_equivocating_index(&mut store, 0);
    add_equivocating_index(&mut store, 0);
    compare(&store).unwrap();
    assert_eq!(get_weight(&store, &pending), Ok(u64::MAX / 2));
}

/// A justified state that the store loses and gets again with other balances: the index takes the
/// new ones.
#[test]
fn a_new_state_of_the_justified_checkpoint_replaces_the_balances() {
    let (state, block) = anchor();
    let root = block.tree_hash_root();
    let mut store = store_of(state, block);
    on_tick(&mut store, time_at(9)).unwrap();
    vote(&mut store, 0, 1, root);
    let pending = ForkChoiceNode {
        root,
        payload_status: PayloadStatus::Pending,
    };
    assert_eq!(get_weight(&store, &pending), Ok(32 * ETH));
    let justified = store.justified_checkpoint().clone();
    remove_checkpoint_state(&mut store, &justified);
    let missing = Error::MissingCheckpointState { epoch: 0, root };
    assert_eq!(get_weight(&store, &pending), Err(missing));
    compare(&store).unwrap();
    // A vote while the store has no balances.
    vote(&mut store, 1, 1, root);
    set_justified_checkpoint(&mut store, justified);
    assert_eq!(get_weight(&store, &pending), Ok(64 * ETH));
    compare(&store).unwrap();
}
