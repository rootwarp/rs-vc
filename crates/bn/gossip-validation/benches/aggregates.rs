//! The cost of the aggregates of one slot at Hoodi scale (1,664,885 validators by default) on one
//! thread: mainnet preset, 64 committees, 16 aggregates with distinct bits for each.
//!
//! `cargo bench -p gossip-validation --bench aggregates`. Env: `AGGREGATES_BENCH_VALIDATORS` and
//! `AGGREGATES_BENCH_RUNS` (timed runs of each step).
//!
//! It times the work of the caller of this crate: the shuffle of `StoreView::committees`, the
//! validation up to `Verdict::Pending` with the committees at hand, the same for a copy, and
//! `Seen::resolve`. One run on an Apple M2 Pro with other work on it, so a rough number: shuffle
//! 1.9 s, validation 85 us, copy 4.5 us, resolve 4.6 us for each aggregate.
//!
//! This crate links no BLS library, so no signature is checked: that is the work
//! of cl-verify. It does not time fork choice, and it says nothing about the import p99.

use consensus_types::common::AttestationData;
use consensus_types::gloas::{
    AggregateAndProof, Attestation, BeaconBlock, BeaconState, Checkpoint, SignedAggregateAndProof,
};
use consensus_types::primitives::{Bytes32, Epoch, Root, Slot};
use consensus_types::Mainnet;
use fork_choice::{get_forkchoice_store, Store};
use gossip_validation::{
    validate_beacon_aggregate_and_proof_gossip, PayloadValidationStatus, RejectReason, Seen,
    StoreView, Verdict, TARGET_AGGREGATORS_PER_COMMITTEE,
};
use ssz::{BitVector, ProgressiveBitList};
use state_transition::caches::CommitteeCache;
use state_transition::state_root;
use state_transition::testing::{registry_state, signed_block};
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tree_hash::TreeHash;

type E = Mainnet;

const SLOT_MS: u64 = 12_000;
const SLOT: Slot = 1;

/// The store with the committees of epoch 0 at hand, as the core of cl-chain must have them.
struct View {
    store: Store<E>,
    committees: Arc<CommitteeCache>,
}

impl StoreView<E> for View {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        StoreView::block(&self.store, root)
    }
    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        StoreView::block_state(&self.store, root)
    }
    fn finalized_checkpoint(&self) -> &Checkpoint {
        self.store.finalized_checkpoint()
    }
    fn genesis_time_ms(&self) -> u64 {
        self.store.genesis_time_ms()
    }
    fn slot_duration_ms(&self) -> NonZeroU64 {
        self.store.slot_duration_ms()
    }
    fn head_state(&self) -> Option<&BeaconState<E>> {
        StoreView::head_state(&self.store)
    }
    fn time_ms(&self) -> u64 {
        self.store.time_ms()
    }
    fn is_payload_verified(&self, root: Root) -> bool {
        StoreView::is_payload_verified(&self.store, root)
    }
    fn target_state(&self, target: &Checkpoint) -> Option<&BeaconState<E>> {
        StoreView::target_state(&self.store, target)
    }
    fn committees(&self, _: &BeaconState<E>, _: Epoch) -> Option<Arc<CommitteeCache>> {
        Some(Arc::clone(&self.committees))
    }
}

impl View {
    fn validate(&self, seen: &Seen, message: &SignedAggregateAndProof<E>) -> Verdict {
        let now = self.store.genesis_time_ms() + SLOT * SLOT_MS + 8_000;
        let status = |_| PayloadValidationStatus::NotValidated;
        validate_beacon_aggregate_and_proof_gossip(seen, self, message, now, &status)
    }
}

/// The aggregate of `aggregator`, a position in committee `index`: each member votes but the one
/// after it, so no aggregate of the committee has the bits of another one.
fn aggregate(view: &View, root: Root, index: u64, aggregator: usize) -> SignedAggregateAndProof<E> {
    let committee = view.committees.committee(SLOT, index).expect("committee");
    let mut bits = ProgressiveBitList::with_capacity(committee.len());
    for position in (0..committee.len()).filter(|&position| position != aggregator + 1) {
        bits.set(position, true)
            .expect("a position in the committee");
    }
    let mut committee_bits = BitVector::new();
    committee_bits
        .set(index as usize, true)
        .expect("a committee");
    let checkpoint = Checkpoint { epoch: 0, root };
    let mut signed = SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: committee[aggregator],
            aggregate: Attestation {
                aggregation_bits: bits,
                data: AttestationData {
                    slot: SLOT,
                    index: 0,
                    beacon_block_root: root,
                    source: checkpoint.clone(),
                    target: checkpoint,
                },
                signature: [0; 96],
                committee_bits,
            },
            selection_proof: [0; 96],
        },
        signature: [0; 96],
    };
    // A proof that selects the aggregator. Nothing here checks it as a signature.
    let mut salt = 0_u64;
    while let Verdict::Reject(RejectReason::NotAggregator(_)) =
        view.validate(&Seen::default(), &signed)
    {
        salt += 1;
        signed.message.selection_proof[..8].copy_from_slice(&salt.to_le_bytes());
    }
    signed
}

fn env_or(name: &str, default: usize) -> usize {
    let value = std::env::var(name).ok();
    value.and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Prints the runs of a step over `count` objects.
fn summary(label: &str, count: usize, mut runs: Vec<Duration>) {
    runs.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let median = ms(runs[runs.len() / 2]);
    println!(
        "{label:<26} min {:>8.2} ms   median {median:>8.2} ms   max {:>8.2} ms   ({:>7.2} us each)",
        ms(runs[0]),
        ms(runs[runs.len() - 1]),
        median * 1e3 / count as f64,
    );
}

fn main() {
    let validators = env_or("AGGREGATES_BENCH_VALIDATORS", 1_664_885);
    let runs = env_or("AGGREGATES_BENCH_RUNS", 5).max(1);
    let balances = vec![32_000_000_000; validators];
    let mut state = registry_state::<E>(&balances, Bytes32::repeat_byte(0x5a));
    let mut anchor = signed_block::<E>(0, 0).message;
    anchor.state_root = state_root(&mut state).expect("state root");
    let root = anchor.tree_hash_root();

    let mut shuffles = vec![];
    let mut committees = None;
    for _ in 0..runs {
        let start = Instant::now();
        committees = Some(CommitteeCache::new(&state, 0).expect("committees"));
        shuffles.push(start.elapsed());
    }
    let slot_ms = NonZeroU64::new(SLOT_MS).expect("not zero");
    let view = View {
        store: get_forkchoice_store(state, anchor, slot_ms).expect("store"),
        committees: Arc::new(committees.expect("a run")),
    };
    let count = view.committees.committees_per_slot();
    let messages: Vec<_> = (0..count)
        .flat_map(|index| (0..TARGET_AGGREGATORS_PER_COMMITTEE).map(move |n| (index, n)))
        .map(|(index, n)| aggregate(&view, root, index, n))
        .collect();
    let committee = view.committees.committee(SLOT, 0).expect("committee").len();
    let n = messages.len();
    println!("aggregates bench: {validators} validators, {runs} runs");
    println!("{n} aggregates in the slot: {count} committees of about {committee}");
    summary("shuffle of one epoch", 1, shuffles);

    let [mut validate, mut resolve, mut copies] = [vec![], vec![], vec![]];
    for _ in 0..runs {
        let mut seen = Seen::default();
        let start = Instant::now();
        let pending: Vec<_> = messages.iter().map(|m| view.validate(&seen, m)).collect();
        validate.push(start.elapsed());

        let start = Instant::now();
        for verdict in pending {
            let Verdict::Pending { bls_sets, seen_key } = verdict else {
                panic!("not pending: {verdict:?}");
            };
            assert_eq!(black_box(bls_sets).len(), 3);
            assert_eq!(seen.resolve(seen_key, Ok(true)), Verdict::Accept);
        }
        resolve.push(start.elapsed());

        let start = Instant::now();
        for message in &messages {
            let verdict = view.validate(&seen, message);
            assert!(matches!(black_box(verdict), Verdict::Ignore(_)));
        }
        copies.push(start.elapsed());
    }
    summary("validate, to pending", n, validate);
    summary("resolve, to accept", n, resolve);
    summary("validate a copy", n, copies);
}
