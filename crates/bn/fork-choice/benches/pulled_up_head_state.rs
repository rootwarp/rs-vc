//! `get_pulled_up_head_state` and `is_one_confirmed` of the fast confirmation rule in the first slot of
//! an epoch, mainnet preset.
//!
//! `cargo bench -p fork-choice --bench pulled_up_head_state`. Env: `PULLED_UP_BENCH_VALIDATORS`
//! (1,664,885 by default, the size of Hoodi) and `PULLED_UP_BENCH_SAMPLES` (100 by default, the fewest
//! that give a p99 other than the maximum).
//!
//! The head is the block of the last slot of an epoch, and no block of the new epoch came yet. So the
//! state of the head goes through the start of the epoch with the real `process_slots`, each signature
//! check accepts, and nothing is in the deposit queue. The caches are those of
//! the call before, as in a node that made the committees ahead. One validator in 20 has no participation
//! flags.
//!
//! `is_one_confirmed` is for the head, which has the vote of each validator, with the balances of that
//! state. `balances` is the pass over the registry that it needs one time for each state.
//!
//! The times are only good on a host with a low load. `tests/pulled_up_bench.rs` runs this on a small
//! state in CI.

use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{ParticipationFlags, Root, Slot};
use consensus_types::Mainnet;
use fork_choice::fcr::{
    get_pulled_up_head_state, is_one_confirmed, BalanceSource, ExecutionStatus,
};
use fork_choice::testing::set_latest_message;
use fork_choice::{
    get_forkchoice_store, get_head, on_block, on_tick, LatestMessage, StateProvider, Store,
};
use milhouse::ProgressiveList;
use state_transition::caches::TransitionCaches;
use state_transition::per_slot::{process_slots, process_slots_with};
use state_transition::testing::{bls_context, genesis_state, signed_block};
use state_transition::{state_root, BackendError, SignatureBackend, SignatureSet, StfError};
use std::cell::RefCell;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};
use tree_hash::TreeHash;

type E = Mainnet;

const SLOT_MS: u64 = 12_000;
const ETH: u64 = 1_000_000_000;
/// The first slot of epoch 2.
const ANCHOR: Slot = 64;
/// The last slot of epoch 2, where the head is.
const HEAD: Slot = 95;

struct Accept;

impl SignatureBackend for Accept {
    fn verify_signature_sets(&self, _: &[SignatureSet]) -> Result<bool, BackendError> {
        Ok(true)
    }
}

struct Provider {
    /// The post-state of the head. That of the block before is the same one at its slot.
    post: BeaconState<E>,
    caches: RefCell<TransitionCaches>,
}

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        state.clone_from(&self.post);
        state.slot = block.message.slot;
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        let bls = bls_context(&Accept);
        process_slots_with(state, slot, &bls, &mut self.caches.borrow_mut())
    }
}

/// The store in the first slot of epoch 3, with the head at [`HEAD`], and its provider.
fn store(validators: usize) -> (Store<E>, Provider) {
    let bls = bls_context(&Accept);
    let mut state = genesis_state::<E>(&vec![32 * ETH; validators]);
    let flags = || {
        let flags = (0..validators).map(|i| if i % 20 == 7 { 0 } else { 0b111 });
        ProgressiveList::<ParticipationFlags>::try_from_iter(flags).expect("a list")
    };
    for end in [31, 63, ANCHOR] {
        process_slots(&mut state, end, &bls).expect("slots");
        state.previous_epoch_participation = flags();
        state.current_epoch_participation = flags();
    }
    let mut anchor = signed_block::<E>(ANCHOR, 0).message;
    anchor.state_root = state_root(&mut state).expect("a root");
    let mut post = state.clone();
    process_slots(&mut post, HEAD, &bls).expect("slots");
    state_root(&mut post).expect("a root");

    let slot_ms = NonZeroU64::new(SLOT_MS).expect("not zero");
    let genesis_ms = state.genesis_time * 1000;
    let mut head = anchor.tree_hash_root();
    let mut store = get_forkchoice_store(state, anchor, slot_ms).expect("a store");
    let provider = Provider {
        post,
        caches: RefCell::default(),
    };
    for slot in [HEAD - 1, HEAD] {
        let mut block = signed_block::<E>(slot, 0);
        block.message.parent_root = head;
        // On the EMPTY node of the parent.
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = Root::repeat_byte(0xee);
        bid.block_hash = Root::repeat_byte(0xef);
        head = block.message.tree_hash_root();
        on_tick(&mut store, genesis_ms + slot * SLOT_MS).expect("a tick");
        on_block(&mut store, &provider, &block).expect("a block");
    }
    let message = LatestMessage {
        slot: HEAD,
        root: head,
        payload_present: false,
    };
    for validator in 0..validators as u64 {
        set_latest_message(&mut store, validator, message);
    }
    on_tick(&mut store, genesis_ms + (HEAD + 1) * SLOT_MS).expect("a tick");
    (store, provider)
}

/// The times of one function, sorted.
pub struct Times(Vec<Duration>);

impl Times {
    fn of(samples: usize, mut run: impl FnMut()) -> Self {
        let mut times: Vec<Duration> = (0..=samples)
            .map(|_| {
                let start = Instant::now();
                run();
                start.elapsed()
            })
            .skip(1)
            .collect();
        times.sort_unstable();
        Self(times)
    }

    /// The smallest time that at least `percent` of the samples do not pass.
    fn percentile(&self, percent: usize) -> Duration {
        self.0[(self.0.len() * percent).div_ceil(100).max(1) - 1]
    }

    fn print(&self, name: &str) {
        println!(
            "{name:<24} p50 {:.3?}, p99 {:.3?}, max {:.3?} ({} samples)",
            self.percentile(50),
            self.percentile(99),
            self.percentile(100),
            self.0.len(),
        );
    }
}

/// Prints the times with `validators` validators, from `samples` calls of each function.
pub fn run(validators: usize, samples: usize) {
    println!("{validators} validators");
    let (store, provider) = store(validators);
    let head = get_head(&store).expect("a head").root;
    assert_eq!(store.block(head).expect("the head").slot, HEAD);
    let pull_up = || {
        let state = get_pulled_up_head_state(&store, &provider).expect("a state");
        assert_eq!(state.slot, HEAD + 1, "through the start of the epoch");
        state
    };
    Times::of(samples, || drop(pull_up())).print("get_pulled_up_head_state");
    let state = pull_up();
    Times::of(samples, || {
        BalanceSource::new(state.as_ref()).expect("balances");
    })
    .print("balances");
    let source = BalanceSource::new(state.as_ref()).expect("balances");
    let mut caches = TransitionCaches::default();
    let valid = |_| Some(ExecutionStatus::Valid);
    Times::of(samples, || {
        let is_confirmed = is_one_confirmed(&store, &mut caches, &source, &valid, head);
        assert_eq!(is_confirmed, Ok(true));
    })
    .print("is_one_confirmed");
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |v| v.parse().expect("a number"))
}

fn main() {
    let validators = env("PULLED_UP_BENCH_VALIDATORS", 1_664_885);
    run(validators, env("PULLED_UP_BENCH_SAMPLES", 100).max(1));
}
