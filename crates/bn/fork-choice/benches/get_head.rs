//! `get_head` with the vote index at Hoodi scale (1,664,885 validators by default), mainnet preset,
//! on one thread.
//!
//! `cargo bench -p fork-choice --bench get_head`. Env: `GET_HEAD_BENCH_VALIDATORS` and
//! `GET_HEAD_BENCH_SLOTS` (the samples).
//!
//! The store has 64 blocks after the anchor: a chain of 48 slots with a second block at each third slot. The
//! last block has the proposer boost, and its parent is of the slot before, so `get_head` also
//! asks whether that parent is weak. In each sample the latest message of every validator moves to
//! another slot and block, which is 32 times the churn of a real slot. Most votes go to the last
//! blocks, and one in 16 to any block.
//!
//! It times the moves, `get_head` after them, and what a change of the justified checkpoint costs
//! (each validator and each message once). It also gives the size of the index. The votes come
//! through a test seam that calls the code of `on_attestation`, without its checks.
//!
//! It also times `is_one_confirmed` of the fast confirmation rule for each block of the chain. The rule
//! can call it for each block of two epochs in one slot.
//!
//! Once a validator has equivocated, the spec's `is_head_weak` reads the committees of the slot of
//! the parent. The last lines time `get_head` then: again for one head, and with a new block for
//! each call, which is the first call for a new head. Its maximum is the first call of an epoch, which
//! reads the registry.

use consensus_types::gloas::{BeaconBlock, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::Mainnet;
use fork_choice::fcr::{is_one_confirmed, BalanceSource, ExecutionStatus};
use fork_choice::testing::{
    add_equivocating_index, remove_checkpoint_state, set_justified_checkpoint, set_latest_message,
    vote_index_size,
};
use fork_choice::{
    get_forkchoice_store, get_head, on_block, on_tick, LatestMessage, StateProvider, Store,
};
use state_transition::caches::TransitionCaches;
use state_transition::testing::{registry_state, signed_block};
use state_transition::{state_root, StfError};
use std::num::NonZeroU64;
use std::time::{Duration, Instant};
use tree_hash::TreeHash;

type E = Mainnet;

const SLOT_MS: u64 = 12_000;
const BLOCKS: Slot = 48;

struct Provider;

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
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

fn child(parent: &BeaconBlock<E>, slot: Slot, proposer: u64) -> SignedBeaconBlock<E> {
    let mut block = signed_block::<E>(slot, proposer);
    block.message.parent_root = parent.tree_hash_root();
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = Root::repeat_byte(0xee);
    bid.block_hash = Root::left_padding_from(&(slot * 2 + proposer).to_be_bytes());
    block
}

/// The store, the blocks `(slot, root)` in the order of import, and the last block of the chain.
fn store(validators: usize) -> (Store<E>, Vec<(Slot, Root)>, BeaconBlock<E>) {
    let mut state = registry_state::<E>(&vec![32_000_000_000; validators], Root::repeat_byte(1));
    let mut parent = signed_block::<E>(0, 0).message;
    parent.state_root = state_root(&mut state).expect("state root");
    let mut blocks = vec![(0, parent.tree_hash_root())];
    let slot_duration = NonZeroU64::new(SLOT_MS).expect("not zero");
    let mut store = get_forkchoice_store(state, parent.clone(), slot_duration).expect("store");
    for slot in 1..=BLOCKS {
        on_tick(&mut store, slot * SLOT_MS).expect("tick");
        let block = child(&parent, slot, 0);
        let fork = (slot % 3 == 0).then(|| child(&parent, slot, 1));
        for block in [Some(&block), fork.as_ref()].into_iter().flatten() {
            on_block(&mut store, &Provider, block).expect("block");
            blocks.push((slot, block.message.tree_hash_root()));
        }
        parent = block.message;
    }
    assert_ne!(store.proposer_boost_root(), Root::ZERO);
    (store, blocks, parent)
}

/// A timely block on `parent` in the next slot, with the proposer boost.
fn extend(store: &mut Store<E>, parent: &BeaconBlock<E>) -> BeaconBlock<E> {
    let slot = parent.slot + 1;
    on_tick(store, slot * SLOT_MS).expect("tick");
    let block = child(parent, slot, 0);
    on_block(store, &Provider, &block).expect("block");
    assert_eq!(store.proposer_boost_root(), block.message.tree_hash_root());
    block.message
}

/// A step of splitmix64.
fn random(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Moves the latest message of every validator. Odd and even samples use other slots, so that
/// no message stays the same.
fn churn(store: &mut Store<E>, blocks: &[(Slot, Root)], validators: u64, sample: u64) {
    let mut seed = sample;
    for validator in 0..validators {
        let r = random(&mut seed);
        let window = if r.is_multiple_of(16) {
            blocks.len()
        } else {
            8
        };
        let (slot, root) = blocks[blocks.len() - 1 - (r >> 8) as usize % window];
        let message = LatestMessage {
            slot: slot + 2 * ((r >> 4) % 4) + sample % 2,
            root,
            payload_present: false,
        };
        set_latest_message(store, validator, message);
    }
}

fn timed<T>(f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let result = f();
    (result, start.elapsed())
}

fn report(name: &str, mut times: Vec<Duration>) {
    times.sort_unstable();
    let at = |percent: usize| times[(times.len() * percent).div_ceil(100) - 1];
    println!(
        "{name}: p50 {:.3?}, p99 {:.3?}, max {:.3?} ({} samples)",
        at(50),
        at(99),
        at(100),
        times.len()
    );
}

/// The times of `is_one_confirmed` for each block of the chain, at the slot after the last one.
fn confirmations(store: &mut Store<E>, blocks: &[(Slot, Root)]) -> Vec<Duration> {
    on_tick(store, (BLOCKS + 1) * SLOT_MS).expect("tick");
    let state = store
        .checkpoint_state(store.justified_checkpoint())
        .expect("justified state");
    let source = BalanceSource::new(state).expect("balances");
    let valid = |_| Some(ExecutionStatus::Valid);
    let caches = &mut TransitionCaches::default();
    let chain = blocks[1..].iter();
    chain
        .map(|(_, root)| {
            let (confirmed, time) =
                timed(|| is_one_confirmed(store, caches, &source, &valid, *root).expect("block"));
            std::hint::black_box(confirmed);
            time
        })
        .collect()
}

fn main() {
    let validators = env("GET_HEAD_BENCH_VALIDATORS", 1_664_885);
    let samples = env("GET_HEAD_BENCH_SLOTS", 300);
    let (mut store, blocks, mut parent) = store(validators as usize);
    println!("{validators} validators, {} blocks", blocks.len());

    let (mut moves, mut heads) = (Vec::new(), Vec::new());
    for sample in 0..samples {
        moves.push(timed(|| churn(&mut store, &blocks, validators, sample)).1);
        let (head, time) = timed(|| get_head(&store).expect("head"));
        std::hint::black_box(head);
        heads.push(time);
    }
    report("get_head", heads);
    report("move every vote", moves);
    report(
        "is_one_confirmed, for one block",
        confirmations(&mut store, &blocks),
    );

    let justified = store.justified_checkpoint().clone();
    let rebases = (0..20).map(|_| {
        remove_checkpoint_state(&mut store, &justified);
        timed(|| set_justified_checkpoint(&mut store, justified.clone())).1
    });
    report("change of the justified checkpoint", rebases.collect());
    let (balances, messages) = vote_index_size(&store);
    println!("index: balances {balances} bytes, {messages} distinct messages");

    for validator in (0..validators).step_by((validators / 1_000).max(1) as usize) {
        add_equivocating_index(&mut store, validator);
    }
    let equivocating = store.equivocating_indices().len();
    println!("with {equivocating} equivocating validators:");
    let mut first = Vec::new();
    for _ in 0..samples.min(50) {
        parent = extend(&mut store, &parent);
        first.push(timed(|| get_head(&store).expect("head")).1);
    }
    report("get_head, the first for a new head", first);
    let heads = (0..samples).map(|_| timed(|| get_head(&store).expect("head")).1);
    report("get_head, again for one head", heads.collect());
}
