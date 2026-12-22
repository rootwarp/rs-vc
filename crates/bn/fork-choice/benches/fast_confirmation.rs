//! `on_fast_confirmation` in the first slot of an epoch at its worst, mainnet preset, on one
//! thread.
//!
//! `cargo bench -p fork-choice --bench fast_confirmation`. Env: `FCR_BENCH_VALIDATORS` (1,664,885 by
//! default, the size of Hoodi) and `FCR_BENCH_SAMPLES`.
//!
//! The rule checks the blocks of the previous epoch two times in that slot. The last confirmed block
//! lost its votes, so the check of the confirmed chain passes each block before it and then fails. The
//! rule then starts again from the observed justified block, the first one of that epoch, and checks
//! the same blocks with the balances of another checkpoint.
//!
//! The other worst case has a block in that slot already. The confirmed chain is safe, and the block is
//! the first one of its epoch, so the rule also reads the state of the head and the votes for the
//! target of the epoch.
//!
//! Each validator votes in the slot of its committee for the last block at that slot. The cases are
//! a block in each slot, one in each second slot (the rule reads the committees of the empty slots),
//! 16 empty slots over an epoch boundary, the votes of a slot split over 2 roots and over 4 roots,
//! and the first one with 1, with 1,000 and with 100,000 equivocating validators (the rule looks for them in the
//! committees of each range of slots).
//!
//! The committees of the epoch and the balances of the older checkpoint are kept from the slot
//! before, as in a running node. The balances of the new checkpoint are not.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::Mainnet;
use fork_choice::fcr::{
    get_block_slot, get_checkpoint_for_block, get_fast_confirmation_store, on_fast_confirmation,
    BalanceSources, ExecutionStatus, FastConfirmationStore,
};
use fork_choice::testing::{
    add_equivocating_index, set_latest_message, set_unrealized_justified_checkpoint,
};
use fork_choice::{
    get_forkchoice_store, get_head, on_block, on_tick, store_target_checkpoint_state,
    LatestMessage, StateProvider, Store,
};
use state_transition::caches::{CommitteeCache, TransitionCaches};
use state_transition::testing::{registry_state, signed_block};
use state_transition::{state_root, StfError};
use std::cell::RefCell;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};
use tree_hash::TreeHash;

type E = Mainnet;

const SLOT_MS: u64 = 12_000;
const SLOTS_PER_EPOCH: Slot = 32;
/// The first slot of the epoch that the rule checks.
const PREVIOUS: Slot = 2 * SLOTS_PER_EPOCH;
/// The slot of the timed call.
const CURRENT: Slot = 3 * SLOTS_PER_EPOCH;

/// The post-state is the parent state at the slot of the block, with this justified checkpoint.
#[derive(Default)]
struct Provider(RefCell<Checkpoint>);

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        state.current_justified_checkpoint = self.0.borrow().clone();
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().expect("a number"))
}

fn tick(store: &mut Store<E>, slot: Slot) {
    on_tick(store, slot * SLOT_MS).expect("tick");
}

fn valid(_: Root) -> Option<ExecutionStatus> {
    Some(ExecutionStatus::Valid)
}

struct Node {
    store: Store<E>,
    fcr: FastConfirmationStore,
    sources: BalanceSources<E>,
    caches: TransitionCaches,
    provider: Provider,
    /// Whether the call keeps the confirmed block.
    is_safe: bool,
}

impl Node {
    /// A node in the first slot of an epoch, before the call. Each `step`-th slot has a block, and
    /// the current one if `with_head`: then the confirmed chain is safe.
    fn new(validators: usize, step: usize, with_head: bool) -> Self {
        Self::build(validators, step, with_head, None, 1)
    }

    /// A node with `empty` empty slots from `first_empty`, over an epoch boundary.
    /// The confirmed chain stays safe, so the timed call checks the block after the gap.
    fn with_empty_slots(validators: usize, first_empty: Slot, empty: Slot) -> Self {
        let node = Self::build(validators, 1, true, Some((first_empty, empty)), 1);
        node.assert_cross_epoch_empty_range(first_empty, empty);
        node
    }

    /// The timed call checks a range of empty slots that crosses an epoch boundary.
    fn assert_cross_epoch_empty_range(&self, first_empty: Slot, empty: Slot) {
        let last_empty = first_empty + empty - 1;
        assert_ne!(
            first_empty / SLOTS_PER_EPOCH,
            last_empty / SLOTS_PER_EPOCH,
            "the empty slots cross an epoch boundary"
        );
        let head = get_head(&self.store).expect("head").root;
        let after_gap = first_empty + empty;
        let mut after_root = head;
        loop {
            let block = self.store.block(after_root).expect("block");
            if block.slot == after_gap {
                break;
            }
            assert!(block.slot > after_gap, "a block after the empty slots");
            after_root = block.parent_root;
        }
        let parent = self.store.block(after_root).expect("block").parent_root;
        assert_eq!(
            get_block_slot(&self.store, parent).expect("parent"),
            first_empty - 1
        );
        let epoch = after_gap / SLOTS_PER_EPOCH;
        let spec = get_checkpoint_for_block(&self.store, head, epoch).expect("checkpoint");
        assert_eq!(
            spec.root, parent,
            "the spec checkpoint is the block before the gap"
        );
        assert_eq!(
            self.store.unrealized_justified_checkpoint(),
            &spec,
            "the justified checkpoint is the spec checkpoint"
        );
        assert!(
            self.confirmed_slot() >= after_gap,
            "the confirmed chain includes the block after the gap"
        );
    }

    /// A node whose votes of each slot go to `roots` blocks.
    fn with_split_votes(validators: usize, roots: usize) -> Self {
        Self::build(validators, 1, false, None, roots)
    }

    fn build(
        validators: usize,
        step: usize,
        with_head: bool,
        empty: Option<(Slot, Slot)>,
        vote_roots: usize,
    ) -> Self {
        let mut state =
            registry_state::<E>(&vec![32_000_000_000; validators], Root::repeat_byte(1));
        let mut anchor = signed_block::<E>(0, 0).message;
        anchor.state_root = state_root(&mut state).expect("state root");
        let slot_duration = NonZeroU64::new(SLOT_MS).expect("not zero");
        let store = get_forkchoice_store(state, anchor.clone(), slot_duration).expect("store");
        let mut node = Self {
            fcr: get_fast_confirmation_store(&store),
            store,
            sources: BalanceSources::default(),
            caches: TransitionCaches::default(),
            is_safe: with_head,
            provider: Provider(RefCell::new(Checkpoint {
                epoch: 0,
                root: anchor.tree_hash_root(),
            })),
        };
        let mut blocks = vec![(0, anchor.tree_hash_root())];
        let mut parent = anchor;
        let mut started_previous = false;
        for slot in (SLOTS_PER_EPOCH..CURRENT).step_by(step) {
            if empty.is_some_and(|(first, count)| slot >= first && slot < first + count) {
                continue;
            }
            // The rule starts from the justified block of the epoch before.
            if !started_previous && slot >= PREVIOUS {
                for slot in [PREVIOUS - 1, PREVIOUS] {
                    tick(&mut node.store, slot);
                    node.confirm();
                }
                started_previous = true;
            }
            parent = node.extend(&parent, slot);
            let root = parent.tree_hash_root();
            blocks.push((slot, root));
            let epoch = slot / SLOTS_PER_EPOCH;
            if slot % SLOTS_PER_EPOCH == 0
                || (slot > SLOTS_PER_EPOCH && epoch > parent_epoch_before(&blocks))
            {
                // A gap can skip the first slot of the epoch. The spec checkpoint is then the
                // last block at or before that slot.
                let checkpoint_root = blocks
                    .iter()
                    .rev()
                    .find(|(of, _)| *of <= epoch * SLOTS_PER_EPOCH)
                    .map(|(_, root)| *root)
                    .expect("a block at or before the first slot of the epoch");
                node.justify(epoch, checkpoint_root);
            }
        }
        node.vote(&blocks, CURRENT, vote_roots);
        tick(&mut node.store, CURRENT - 1);
        node.confirm();
        let confirmed = node.confirmed_slot();
        let gap = empty.map_or(step as Slot, |(_, count)| count.max(step as Slot));
        // Split votes can leave the later blocks below the confirmation threshold.
        let min_confirmed = if vote_roots > 1 {
            PREVIOUS
        } else {
            CURRENT - 1 - 2 * gap
        };
        assert!(confirmed >= min_confirmed, "{confirmed}");
        if with_head {
            node.extend(&parent, CURRENT);
        } else {
            // The votes of the last slots go to the block before the confirmed one.
            node.vote(&blocks, confirmed, vote_roots);
            tick(&mut node.store, CURRENT);
        }
        node
    }

    /// A block at `slot` on the EMPTY node of `parent`.
    fn extend(&mut self, parent: &BeaconBlock<E>, slot: Slot) -> BeaconBlock<E> {
        tick(&mut self.store, slot);
        let mut block = signed_block::<E>(slot, 0);
        block.message.parent_root = parent.tree_hash_root();
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = Root::repeat_byte(0xee);
        bid.block_hash = Root::left_padding_from(&slot.to_be_bytes());
        on_block(&mut self.store, &self.provider, &block).expect("block");
        block.message
    }

    /// The later blocks justify this checkpoint.
    fn justify(&mut self, epoch: u64, root: Root) {
        let checkpoint = Checkpoint { epoch, root };
        store_target_checkpoint_state(&mut self.store, &self.provider, &checkpoint)
            .expect("checkpoint state");
        set_unrealized_justified_checkpoint(&mut self.store, checkpoint.clone());
        self.provider.0.replace(checkpoint);
    }

    /// Each validator votes in its slot of the previous epoch. The votes of the slot go to the last
    /// `roots` of the `blocks` at that slot and before the slot `end`.
    fn vote(&mut self, blocks: &[(Slot, Root)], end: Slot, roots: usize) {
        let head = get_head(&self.store).expect("head").root;
        let state = self.store.block_state(head).expect("head state");
        let committees = CommitteeCache::new(state, PREVIOUS / SLOTS_PER_EPOCH).expect("shuffle");
        for slot in PREVIOUS..CURRENT {
            let voted = |(of, _): &&(Slot, Root)| *of <= slot && *of < end;
            let chosen: Vec<Root> = blocks
                .iter()
                .rev()
                .filter(voted)
                .take(roots.max(1))
                .map(|(_, root)| *root)
                .collect();
            assert!(!chosen.is_empty(), "a block");
            let mut at = 0usize;
            for index in 0..committees.committees_per_slot() {
                for validator in committees.committee(slot, index).expect("committee") {
                    let message = LatestMessage {
                        slot,
                        root: chosen[at % chosen.len()],
                        payload_present: false,
                    };
                    set_latest_message(&mut self.store, *validator, message);
                    at += 1;
                }
            }
        }
    }

    fn confirm(&mut self) {
        on_fast_confirmation(
            &self.store,
            &mut self.caches,
            &mut self.fcr,
            &mut self.sources,
            &self.provider,
            &valid,
        )
        .expect("confirmation");
    }

    fn confirmed_slot(&self) -> Slot {
        get_block_slot(&self.store, self.fcr.confirmed_root()).expect("block")
    }

    /// The call from the same state of the rule for each sample.
    fn bench(&mut self, name: &str, samples: u64) {
        let (fcr, sources) = (self.fcr.clone(), self.sources.clone());
        let before = self.confirmed_slot();
        let mut times: Vec<Duration> = (0..=samples)
            .map(|_| {
                (self.fcr, self.sources) = (fcr.clone(), sources.clone());
                let start = Instant::now();
                self.confirm();
                start.elapsed()
            })
            .skip(1)
            .collect();
        let after = self.confirmed_slot();
        assert!(
            after > PREVIOUS && (after == before) == self.is_safe,
            "{after} of {before}"
        );
        let head = get_head(&self.store).expect("head").root;
        let observed = self.fcr.current_epoch_observed_justified_checkpoint();
        assert_eq!(
            observed,
            &get_checkpoint_for_block(&self.store, head, observed.epoch).expect("checkpoint"),
            "the timed call uses the spec checkpoint"
        );
        (self.fcr, self.sources) = (fcr, sources);
        times.sort_unstable();
        println!(
            "{name}: p50 {:.3?}, max {:.3?} ({samples} samples, slot {before} to {after})",
            times[times.len() / 2],
            times[times.len() - 1],
        );
    }
}

/// The epoch of the block before the last one, or 0 if there is none.
fn parent_epoch_before(blocks: &[(Slot, Root)]) -> u64 {
    blocks
        .iter()
        .rev()
        .nth(1)
        .map_or(0, |(slot, _)| slot / SLOTS_PER_EPOCH)
}

fn main() {
    let validators = env("FCR_BENCH_VALIDATORS", 1_664_885);
    let samples = env("FCR_BENCH_SAMPLES", 20).max(1);
    println!("{validators} validators");
    let of = |step, with_head| Node::new(validators as usize, step, with_head);
    of(1, true).bench("the first block of the epoch", samples);
    of(2, false).bench("a block in each second slot", samples);
    let mut node = of(1, false);
    node.bench("a block in each slot", samples);
    // 16 empty slots from 56: they cover the boundary of epoch 1 and epoch 2.
    Node::with_empty_slots(validators as usize, 56, 16)
        .bench("16 empty slots over an epoch boundary", samples);
    Node::with_split_votes(validators as usize, 2)
        .bench("the votes of a slot over 2 roots", samples);
    Node::with_split_votes(validators as usize, 4)
        .bench("the votes of a slot over 4 roots", samples);
    for equivocating in [1, 1_000, 100_000] {
        let step = validators.div_ceil(equivocating) as usize;
        for validator in (0..validators).step_by(step) {
            add_equivocating_index(&mut node.store, validator);
        }
        let equivocating = node.store.equivocating_indices().len();
        node.bench(&format!("{equivocating} equivocating validators"), samples);
    }
}
