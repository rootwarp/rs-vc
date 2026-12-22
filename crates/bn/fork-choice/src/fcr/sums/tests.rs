//! [`Sums`] against the functions of the spec, on random chains: after each slot, each sum and the
//! confirmed block are the same, errors included.
//!
//! In each slot there can be a block on the head or on another one, the committee of the slot votes,
//! mostly for the head, and then comes a hostile part: a latest message of any validator, slot and
//! root, an equivocation, or a payload that the engine finds invalid. A block can change the balance of a
//! validator, slash it, end its duty, and add a validator. It can justify a checkpoint of its chain,
//! and finalize one, so the next tick prunes. So the two balance sources and the state of the head have
//! other balances, and one can miss a validator with a message.
//!
//! The comparison calls the private functions of the fast way too. `attestation_score` returns the
//! error of the fast way. The other public sums call the function of the spec if the fast way fails.
//!
//! The test asserts that the chains have a vote for a dropped block, a vote for an unknown root, a
//! reorg, and an equivocator that voted before.

use super::*;
use crate::fcr::safety::{check_voters, one_confirmed};
use crate::fcr::{
    get_fast_confirmation_store, is_one_confirmed, on_fast_confirmation,
    update_fast_confirmation_variables, BalanceSources, ExecutionStatus, FastConfirmationStore,
};
use crate::handlers::StateProvider;
use crate::testing::{add_equivocating_index, mark_payload_verified, set_latest_message};
use crate::{
    get_current_slot, get_forkchoice_store, get_head, invalidate_payloads, is_ancestor, literal,
    on_block, on_tick, store_target_checkpoint_state, ForkChoiceNode, LatestMessage, PayloadStatus,
};
use consensus_types::gloas::{BeaconBlock, SignedBeaconBlock};
use consensus_types::Minimal;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use state_transition::state_root;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::StfError;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_TIME: u64 = 1_700_000_000;
const ETH: Gwei = 1_000_000_000;
/// Four for each slot.
const VALIDATORS: usize = 32;
const SLOTS_PER_EPOCH: Slot = 8;

/// A change of one validator in the post-state of a block.
#[derive(Debug, Clone)]
enum Edit {
    Balance(Gwei),
    Slashed,
    Exit,
    /// One more validator, active from the first epoch that can still change.
    New,
}

#[derive(Debug, Clone)]
struct BlockStep {
    /// The block that it builds on, if that is not the head.
    parent: Option<Index>,
    full: bool,
    /// Whether the payload of the block itself gets verified.
    verified: bool,
    edits: Vec<(Index, Edit)>,
    /// The post-state justifies the epoch of the block less this number.
    justify: Option<u64>,
    finalize: bool,
}

#[derive(Debug, Clone)]
enum Hostile {
    /// The validator, the block (`None` for an unknown root), the slot and `payload_present`.
    Message(Index, Option<Index>, Slot, bool),
    /// A message of a validator that the first states do not have.
    NewVoter(Index),
    Equivocate(Index),
    Invalidate(Index),
}

#[derive(Debug, Clone)]
struct SlotStep {
    block: Option<BlockStep>,
    /// The members of the committees of the slot that vote, as bits.
    votes: u32,
    /// The block that they vote for, if that is not the head.
    voted: Option<Index>,
    full: bool,
    hostile: Option<Hostile>,
    /// The end of a range of slots, from its start, and the start from the current slot.
    range: (Slot, Slot),
    /// The block without the status VALID.
    optimistic: Option<Index>,
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        6 => (1..2049u64).prop_map(|eth| Edit::Balance(eth * ETH)),
        2 => any::<u32>().prop_map(|gwei| Edit::Balance(gwei.into())),
        2 => Just(Edit::Slashed),
        1 => Just(Edit::Exit),
        1 => Just(Edit::New),
    ]
}

fn slot_step() -> impl Strategy<Value = SlotStep> {
    let index = any::<Index>;
    let block = (
        prop::option::weighted(0.15, index()),
        any::<bool>(),
        prop::bool::weighted(0.6),
        prop::collection::vec((index(), edit()), 0..2),
        prop::option::weighted(0.8, 0..2u64),
        prop::bool::weighted(0.5),
    )
        .prop_map(
            |(parent, full, verified, edits, justify, finalize)| BlockStep {
                parent,
                full,
                verified,
                edits,
                justify,
                finalize,
            },
        );
    let hostile = prop_oneof![
        4 => (index(), prop::option::weighted(0.9, index()), 0..48u64, any::<bool>())
            .prop_map(|(validator, block, slot, full)| Hostile::Message(validator, block, slot, full)),
        1 => index().prop_map(Hostile::NewVoter),
        3 => index().prop_map(Hostile::Equivocate),
        2 => index().prop_map(Hostile::Invalidate),
    ];
    (
        prop::option::weighted(0.8, block),
        prop_oneof![4 => Just(u32::MAX), 1 => any::<u32>()],
        prop::option::weighted(0.1, index()),
        any::<bool>(),
        prop::option::weighted(0.12, hostile),
        (0..14u64, 0..20u64),
        prop::option::weighted(0.05, index()),
    )
        .prop_map(
            |(block, votes, voted, full, hostile, range, optimistic)| SlotStep {
                block,
                votes,
                voted,
                full,
                hostile,
                range,
                optimistic,
            },
        )
}

/// The post-state of the next block.
#[derive(Default)]
struct Provider(RefCell<Option<BeaconState<E>>>);

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        _: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        *state = self.0.take().expect("a post-state");
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

/// How often something happened in the chains of one test.
type Counts = BTreeMap<&'static str, u64>;

struct World {
    store: Store<E>,
    fcr: FastConfirmationStore,
    provider: Provider,
    /// Each block that the store got and its root, also after a prune.
    blocks: Vec<(Root, BeaconBlock<E>)>,
}

fn block_hash(block: &BeaconBlock<E>) -> Root {
    block.body.signed_execution_payload_bid.message.block_hash
}

impl World {
    fn new(balances: &[Gwei]) -> Self {
        let mut state = genesis_state::<E>(balances);
        state.genesis_time = GENESIS_TIME;
        let mut block = signed_block::<E>(0, 0).message;
        block.state_root = state_root(&mut state).unwrap();
        let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
        let store = get_forkchoice_store(state, block.clone(), slot_duration).unwrap();
        Self {
            fcr: get_fast_confirmation_store(&store),
            store,
            provider: Provider::default(),
            blocks: vec![(block.tree_hash_root(), block)],
        }
    }

    fn pick(&self, index: &Index) -> &(Root, BeaconBlock<E>) {
        index.get(&self.blocks[self.blocks.len().saturating_sub(8)..])
    }

    /// The block at `index`, or the head, or the last block if there is no head.
    fn or_head(&self, index: Option<&Index>) -> (Root, BeaconBlock<E>) {
        let head = get_head(&self.store).map(|head| head.root);
        let of_head = || {
            self.blocks
                .iter()
                .find(|(root, _)| Ok(root) == head.as_ref())
        };
        match index {
            Some(index) => self.pick(index),
            None => of_head().unwrap_or(&self.blocks[self.blocks.len() - 1]),
        }
        .clone()
    }

    fn extend(&mut self, slot: Slot, step: &BlockStep, counts: &mut Counts) {
        let (parent_root, parent) = self.or_head(step.parent.as_ref());
        let Some(mut post) = self.store.block_state_or_dropped(parent_root).cloned() else {
            return;
        };
        let mut block = signed_block::<E>(slot, 1);
        block.message.parent_root = parent_root;
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = if step.full {
            block_hash(&parent)
        } else {
            Root::repeat_byte(0xee)
        };
        bid.block_hash = Root::left_padding_from(&(self.blocks.len() + 1).to_be_bytes());
        post.slot = slot;
        let epoch = slot / SLOTS_PER_EPOCH;
        for (index, edit) in &step.edits {
            let last = post.validators.len() - 1;
            let validator = post.validators.get_mut(index.index(last + 1)).unwrap();
            match edit {
                Edit::Balance(balance) => validator.effective_balance = *balance,
                Edit::Slashed => validator.slashed = true,
                Edit::Exit => validator.exit_epoch = validator.exit_epoch.min(epoch + 2),
                Edit::New => {
                    let mut new = validator.clone();
                    new.activation_epoch = epoch + 2;
                    post.validators.push(new).unwrap();
                }
            }
        }
        let checkpoint = |back: u64| {
            let epoch = epoch.checked_sub(back)?;
            get_checkpoint_for_block(&self.store, parent_root, epoch).ok()
        };
        if let Some(justified) = step.justify.and_then(checkpoint) {
            post.current_justified_checkpoint = justified;
        }
        if let Some(finalized) = checkpoint(2).filter(|_| step.finalize) {
            post.finalized_checkpoint = finalized;
        }
        self.provider.0.replace(Some(post));
        if on_block(&mut self.store, &self.provider, &block).is_err() {
            return;
        }
        *counts.entry("block").or_default() += 1;
        let root = block.message.tree_hash_root();
        if step.verified {
            mark_payload_verified(&mut self.store, root);
        }
        self.blocks.push((root, block.message));
        for justified in [
            self.store.justified_checkpoint().clone(),
            self.store.unrealized_justified_checkpoint().clone(),
        ] {
            let _ = store_target_checkpoint_state(&mut self.store, &self.provider, &justified);
        }
    }

    fn message(&mut self, validator: ValidatorIndex, slot: Slot, root: Root, full: bool) {
        let message = LatestMessage {
            slot,
            root,
            payload_present: full,
        };
        set_latest_message(&mut self.store, validator, message);
    }

    fn apply(&mut self, slot: Slot, step: &SlotStep, counts: &mut Counts) {
        let head_before = get_head(&self.store).ok().map(|head| head.root);
        if let Some(block) = &step.block {
            self.extend(slot, block, counts);
        }
        let (root, _) = self.or_head(step.voted.as_ref());
        let members = crate::fcr::get_slot_committee(&self.store, slot).unwrap_or_default();
        for (i, validator) in members.into_iter().enumerate() {
            if step.votes & (1 << (i % 32)) != 0 {
                self.message(validator, slot, root, step.full);
            }
        }
        match &step.hostile {
            Some(Hostile::Message(validator, block, slot, full)) => {
                let root = block
                    .as_ref()
                    .map_or(Root::ZERO, |block| self.pick(block).0);
                self.message(validator.index(VALIDATORS) as u64, *slot, root, *full);
            }
            Some(Hostile::NewVoter(index)) => {
                let voter = VALIDATORS + index.index(2);
                self.message(voter as u64, slot, root, false);
            }
            Some(Hostile::Equivocate(index)) => {
                let validator = index.index(VALIDATORS + 2) as u64;
                let voted_before = self.store.latest_message(validator).is_some();
                add_equivocating_index(&mut self.store, validator);
                *counts.entry("equivocator that voted before").or_default() +=
                    u64::from(voted_before);
            }
            Some(Hostile::Invalidate(index)) => {
                let hash = block_hash(&self.pick(index).1);
                invalidate_payloads(&mut self.store, |h| *h == hash);
            }
            None => {}
        }
        let before = self.store.block_roots().count();
        on_tick(&mut self.store, GENESIS_TIME * 1000 + (slot + 1) * SLOT_MS).unwrap();
        let pruned = self.store.block_roots().count() < before;
        *counts.entry("prune").or_default() += u64::from(pruned);
        self.note_votes(counts);
        if let (Some(before), Ok(after)) = (head_before, get_head(&self.store)) {
            let same_chain = is_ancestor(
                &self.store,
                ForkChoiceNode::new(after.root, PayloadStatus::Pending),
                ForkChoiceNode::new(before, PayloadStatus::Pending),
            )
            .unwrap_or(false);
            *counts.entry("reorg").or_default() += u64::from(!same_chain);
        }
    }

    /// A vote for a block that a prune dropped, and a vote for a root that the store never had.
    fn note_votes(&self, counts: &mut Counts) {
        let mut dropped = false;
        let mut unknown = false;
        for validator in 0..(VALIDATORS as u64 + 2) {
            let Some(message) = self.store.latest_message(validator) else {
                continue;
            };
            if self.store.block(message.root).is_some() {
                continue;
            }
            if self.blocks.iter().any(|(root, _)| *root == message.root) {
                dropped = true;
            } else if !self.store.is_known_block(message.root) {
                unknown = true;
            }
        }
        *counts.entry("vote for a dropped block").or_default() += u64::from(dropped);
        *counts.entry("vote for an unknown root").or_default() += u64::from(unknown);
    }

    /// The rule in the current slot gives the same block in the two ways.
    fn confirm(&mut self, step: &SlotStep, counts: &mut Counts) -> Result<(), TestCaseError> {
        let optimistic = step.optimistic.as_ref().map(|index| self.pick(index).0);
        let status = |root| {
            Some(if Some(root) == optimistic {
                ExecutionStatus::Optimistic
            } else {
                ExecutionStatus::Valid
            })
        };
        let mut fcr = self.fcr.clone();
        let want = update_fast_confirmation_variables(&self.store, &mut fcr).and_then(|()| {
            literal::get_latest_confirmed(
                &self.store,
                &mut TransitionCaches::default(),
                &fcr,
                &mut BalanceSources::default(),
                &self.provider,
                &status,
            )
        });
        let sources = &mut BalanceSources::default();
        let got = on_fast_confirmation(
            &self.store,
            &mut TransitionCaches::default(),
            &mut self.fcr,
            sources,
            &self.provider,
            &status,
        )
        .map(|()| self.fcr.confirmed_root());
        prop_assert_eq!(&got, &want);
        prop_assert!(sources.vote_passes() <= 1);
        let name = match got {
            Err(_) => "rule: error",
            Ok(root) if root == fcr.confirmed_root() => "rule: the same block",
            Ok(root) if root == self.store.finalized_checkpoint().root => "rule: back to finality",
            Ok(_) => "rule: another block",
        };
        *counts.entry(name).or_default() += 1;
        Ok(())
    }

    /// Each sum for each block and for the balances of some states, with one [`Sums`] for all of them.
    fn compare(&self, step: &SlotStep, counts: &mut Counts) -> Result<(), TestCaseError> {
        let store = &self.store;
        let mut count = |name, value: &Result<Gwei, Error>| {
            *counts.entry(name).or_default() += u64::from(matches!(value, Ok(1..)));
        };
        let (fast_caches, caches) = (
            &mut TransitionCaches::default(),
            &mut TransitionCaches::default(),
        );
        let sums = &mut Sums::new(store, fast_caches);
        let last = get_current_slot(store);
        let start = last.saturating_sub(step.range.1);
        let end = start + step.range.0;
        let valid = &|_| Some(ExecutionStatus::Valid);

        // The state of the anchor, of the last block and of the head.
        let head = self.or_head(None).0;
        let last_block = self.blocks[self.blocks.len() - 1].0;
        for root in [self.blocks[0].0, last_block, head] {
            let Some(state) = store.block_state_or_dropped(root) else {
                continue;
            };
            let source = BalanceSource::new(state).unwrap();
            let is_known = check_voters(store, state).is_ok();
            let scores = &mut None;
            let want = get_equivocation_score(store, caches, state, start, end);
            count("equivocation score", &want);
            prop_assert_eq!(sums.equivocation_score(&source, start, end), want);
            if is_known {
                // The fast way alone.
                let want = get_equivocation_score(store, caches, state, start, end);
                prop_assert_eq!(sums.equivocators_balance(&source, start, end), want);
            }
            for (root, _) in &self.blocks {
                if !is_known {
                    break;
                }
                let node = get_node_for_root(*root);
                let want = get_attestation_score(store, &node, state, &mut Default::default());
                count("attestation score", &want);
                let got = sums.attestation_score(scores, &source, *root);
                prop_assert_eq!(got, want, "score of {:?}", root);
            }
            // The last blocks, and an unknown one.
            let last = self.blocks.iter().rev().take(4).map(|(root, _)| *root);
            for root in last.chain([Root::ZERO]) {
                let want = is_one_confirmed(store, caches, &source, valid, root);
                let got = one_confirmed(sums, scores, &source, valid, root);
                prop_assert_eq!(got, want, "block {:?}", root);
                for payload_status in [
                    PayloadStatus::Empty,
                    PayloadStatus::Full,
                    PayloadStatus::Pending,
                ] {
                    let node = ForkChoiceNode::new(root, payload_status);
                    let want =
                        get_node_support_between_slots(store, caches, state, &node, start, end);
                    count(
                        if start / SLOTS_PER_EPOCH == end / SLOTS_PER_EPOCH {
                            "support in one epoch"
                        } else {
                            "support in many epochs"
                        },
                        &want,
                    );
                    let got = sums.node_support_between_slots(&source, &node, start, end);
                    prop_assert_eq!(&got, &want, "support of {:?}", node);
                    // The fast way alone. It fails for an unknown block, also without a vote.
                    if is_known && block(store, root).is_ok() {
                        let got = sums.node_support(&source, &node, start, end);
                        prop_assert_eq!(got, want, "fast support of {:?}", node);
                    }
                }
            }
        }
        if let Ok(target) = CurrentTarget::new(store, &self.provider) {
            let want = get_current_target_score(&target);
            count("target score", &want);
            prop_assert_eq!(&sums.current_target_score(&target), &want);
            match (sums.target_score(&target), want) {
                (Ok(got), want) => {
                    *counts.entry("fast target score").or_default() += u64::from(got > 0);
                    prop_assert_eq!(Ok(got), want);
                }
                (Err(_), _) => *counts.entry("target: error").or_default() += 1,
            }
        }
        Ok(())
    }
}

/// `cases` chains of five epochs from the seed `seed`.
fn run(seed: u8, cases: u32) {
    let config = Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]);
    let counts = RefCell::new(Counts::new());
    let balances = prop::collection::vec((16..65u64).prop_map(|eth| eth * ETH), VALIDATORS);
    let chain = (balances, prop::collection::vec(slot_step(), 40));
    TestRunner::new_with_rng(config, rng)
        .run(&chain, |(balances, steps)| {
            let counts = &mut counts.borrow_mut();
            let mut world = World::new(&balances);
            for (slot, step) in (0..).zip(&steps) {
                let at = |e| TestCaseError::fail(format!("after slot {slot}: {e}"));
                world.apply(slot, step, counts);
                world.compare(step, counts).map_err(at)?;
                world.confirm(step, counts).map_err(at)?;
            }
            Ok(())
        })
        .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    // Something that the chains do not have would not be compared.
    let counts = counts.into_inner();
    println!("seed {seed}: {counts:?}");
    for (name, count) in &counts {
        assert!(*count >= u64::from(cases) / 4, "{name}: {counts:?}");
    }
    assert_eq!(counts.len(), 17, "{counts:?}");
}

#[test]
fn random_chains_give_the_sums_and_the_confirmed_block_of_the_spec_1() {
    run(1, 60);
}

#[test]
fn random_chains_give_the_sums_and_the_confirmed_block_of_the_spec_2() {
    run(2, 60);
}

#[test]
fn a_range_in_one_epoch_adds_each_balance() {
    let mut balance = OncePerValidator::new::<E>(0, SLOTS_PER_EPOCH - 1, 8);
    balance.add(1, 10).unwrap();
    balance.add(1, 10).unwrap();
    assert_eq!(balance.sum, 20);
    assert!(balance.counted.is_none());
}

#[test]
fn a_range_over_an_epoch_boundary_counts_each_validator_once() {
    let mut balance = OncePerValidator::new::<E>(SLOTS_PER_EPOCH - 1, SLOTS_PER_EPOCH, 8);
    balance.add(1, 10).unwrap();
    balance.add(1, 10).unwrap();
    balance.add(2, 7).unwrap();
    assert_eq!(balance.sum, 17);
}

#[test]
fn a_range_over_an_epoch_boundary_keeps_counted_validators_in_a_bitmap() {
    let mut balance = OncePerValidator::new::<E>(SLOTS_PER_EPOCH - 1, SLOTS_PER_EPOCH, 128);
    for validator in 0..128 {
        balance.add(validator, 1).unwrap();
    }
    let words = balance.counted.as_ref().expect("a range over a boundary");
    assert_eq!(words.len(), 2);
    assert_eq!(words[0], u64::MAX);
    assert_eq!(words[1], u64::MAX);
    assert_eq!(balance.sum, 128);
}

#[test]
fn a_sum_over_an_epoch_boundary_fails_on_overflow() {
    let mut balance = OncePerValidator::new::<E>(SLOTS_PER_EPOCH - 1, SLOTS_PER_EPOCH, 2);
    balance.add(0, Gwei::MAX).unwrap();
    assert_eq!(balance.add(1, 1), Err(Error::Overflow));
}

#[test]
fn a_validator_outside_the_registry_is_an_error() {
    let mut balance = OncePerValidator::new::<E>(SLOTS_PER_EPOCH - 1, SLOTS_PER_EPOCH, 2);
    assert_eq!(
        balance.add(2, 1),
        Err(Error::Stf(StfError::UnknownValidator(2)))
    );
}
