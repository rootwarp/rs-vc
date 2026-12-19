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
//! and the first one with 1, with 1,000 and with 100,000 equivocating validators (the rule looks for them in the
//! committees of each range of slots).
//!
//! The committees of the epoch and the balances of the older checkpoint are kept from the slot
//! before, as in a running node. The balances of the new checkpoint are not.

use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::Mainnet;
use fork_choice::fcr::{
    get_block_slot, get_fast_confirmation_store, on_fast_confirmation, BalanceSources,
    ExecutionStatus, FastConfirmationStore,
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
        for slot in (SLOTS_PER_EPOCH..CURRENT).step_by(step) {
            // The rule starts from the justified block of the epoch before.
            if slot == PREVIOUS {
                for slot in [slot - 1, slot] {
                    tick(&mut node.store, slot);
                    node.confirm();
                }
            }
            parent = node.extend(&parent, slot);
            let root = parent.tree_hash_root();
            blocks.push((slot, root));
            if slot % SLOTS_PER_EPOCH == 0 {
                node.justify(slot / SLOTS_PER_EPOCH, root);
            }
        }
        node.vote(&blocks, CURRENT);
        tick(&mut node.store, CURRENT - 1);
        node.confirm();
        let confirmed = node.confirmed_slot();
        assert!(confirmed + 2 * step as Slot >= CURRENT - 1, "{confirmed}");
        if with_head {
            node.extend(&parent, CURRENT);
        } else {
            // The votes of the last slots go to the block before the confirmed one.
            node.vote(&blocks, confirmed);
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

    /// Each validator votes in its slot of the previous epoch for the last of the `blocks` at that
    /// slot and before the slot `end`.
    fn vote(&mut self, blocks: &[(Slot, Root)], end: Slot) {
        let head = get_head(&self.store).expect("head").root;
        let state = self.store.block_state(head).expect("head state");
        let committees = CommitteeCache::new(state, PREVIOUS / SLOTS_PER_EPOCH).expect("shuffle");
        for slot in PREVIOUS..CURRENT {
            let voted = |(of, _): &&(Slot, Root)| *of <= slot && *of < end;
            let (_, root) = *blocks.iter().rev().find(voted).expect("a block");
            let message = LatestMessage {
                slot,
                root,
                payload_present: false,
            };
            for index in 0..committees.committees_per_slot() {
                for validator in committees.committee(slot, index).expect("committee") {
                    set_latest_message(&mut self.store, *validator, message);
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
        (self.fcr, self.sources) = (fcr, sources);
        times.sort_unstable();
        println!(
            "{name}: p50 {:.3?}, max {:.3?} ({samples} samples, slot {before} to {after})",
            times[times.len() / 2],
            times[times.len() - 1],
        );
    }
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
    for equivocating in [1, 1_000, 100_000] {
        let step = validators.div_ceil(equivocating) as usize;
        for validator in (0..validators).step_by(step) {
            add_equivocating_index(&mut node.store, validator);
        }
        let equivocating = node.store.equivocating_indices().len();
        node.bench(&format!("{equivocating} equivocating validators"), samples);
    }
}
