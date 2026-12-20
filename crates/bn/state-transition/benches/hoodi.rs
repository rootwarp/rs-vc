//! The state transition at Hoodi scale (1,664,885 validators by default), mainnet preset.
//!
//! `cargo bench -p state-transition --features testing --bench hoodi`. Env:
//! `HOODI_BENCH_VALIDATORS` and `HOODI_BENCH_REPEATS` (5 by default).
//!
//! The state is synthetic, and each signature check accepts. All validators are active with 32 ETH.
//! One in 20 misses each vote. The queue has deposits for 8 new keys and 8 top-ups. Each block has
//! 8 attestations for the slot before: one of 15 in 16 of its voters, and 7 of 1 in 8.
//!
//! It times the import of the first block of an epoch, with the start of the epoch in it, and of
//! the three blocks after it: `state_transition` with the check of the state root. "kept" is with
//! the caches of the block before, and with the committees that another thread made ahead: what a
//! node has that follows the head. "alone" is without both.
//!
//! `wall` is the time that an import takes, and it needs a machine with a low load: the load is in
//! the first and the last line. The hashes of a state use more than one thread. `process` is the CPU
//! time of all threads, `thread` that of the calling thread. Each has the median, the worst, and the
//! p99. With 100 repeats the p99 is the second-worst time.
//!
//! The last lines are the resident memory with one state and the kept caches, with the state alone,
//! and with two branches from it, each past the start of the epoch. It needs `ps` and `uptime`.

use consensus_types::common::{AttestationData, Checkpoint, PendingDeposit};
use consensus_types::gloas::{Attestation, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Bytes32, ParticipationFlags};
use consensus_types::{EthSpec, Mainnet};
use milhouse::ProgressiveList;
use rustix::time::{clock_gettime, ClockId};
use ssz::{BitVector, ProgressiveBitList};
use state_transition::accessors::{
    get_block_root, get_block_root_at_slot, get_committee_count_per_slot, get_current_epoch,
};
use state_transition::caches::{CommitteeCache, TransitionCaches};
use state_transition::per_slot::{process_slots, process_slots_with};
use state_transition::preset::BUILDER_INDEX_SELF_BUILD;
use state_transition::testing::{bid_for_state, block_at_state_slot, bls_context, genesis_state};
use state_transition::{
    state_root, state_transition, state_transition_with, BackendError, SignatureBackend,
    SignatureSet,
};
use std::ops::RangeInclusive;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tree_hash::TreeHash;

type E = Mainnet;

const ETH: u64 = 1_000_000_000;
/// The last slot of epoch 2.
const LAST_SLOT: u64 = 95;
const BLOCKS: RangeInclusive<u64> = LAST_SLOT + 1..=LAST_SLOT + 4;

struct Accept;

impl SignatureBackend for Accept {
    fn verify_signature_sets(&self, _: &[SignatureSet]) -> Result<bool, BackendError> {
        Ok(true)
    }
}

fn cpu(clock: ClockId) -> Duration {
    Duration::try_from(clock_gettime(clock)).expect("a CPU time is not negative")
}

/// The times of the repeats of one case: wall, process and thread.
#[derive(Default)]
struct Times([Vec<Duration>; 3]);

impl Times {
    fn add(&mut self, run: impl FnOnce()) {
        let now = || [ClockId::ProcessCPUTime, ClockId::ThreadCPUTime].map(cpu);
        let (start, cpu_start) = (Instant::now(), now());
        run();
        let (wall, cpu_end) = (start.elapsed(), now());
        let [wall_times, process, thread] = &mut self.0;
        wall_times.push(wall);
        process.push(cpu_end[0] - cpu_start[0]);
        thread.push(cpu_end[1] - cpu_start[1]);
    }

    fn print(mut self, name: &str) {
        print!("{name:<26}");
        for (clock, times) in ["wall", "process", "thread"].iter().zip(&mut self.0) {
            times.sort_unstable();
            let (median, worst) = (times[times.len() / 2], times[times.len() - 1]);
            // Nearest-rank p99: index ceil(0.99 n) - 1.
            let p99 = times[(times.len() * 99).div_ceil(100).saturating_sub(1)];
            let ms = |time: Duration| time.as_secs_f64() * 1e3;
            print!(
                "{clock} {:>5.0} / {:>5.0} ms  p99 {:>5.0}   ",
                ms(median),
                ms(worst),
                ms(p99)
            );
        }
        println!();
    }
}

fn load() -> String {
    let uptime = Command::new("uptime").output().expect("uptime").stdout;
    let uptime = String::from_utf8(uptime).expect("text");
    let load = uptime.rsplit_once("load average");
    load.map_or(uptime.trim(), |(_, load)| {
        load.trim_start_matches('s').trim_start_matches(": ").trim()
    })
    .into()
}

/// The resident memory of this process in MB.
fn resident_mb() -> u64 {
    let pid = std::process::id().to_string();
    let ps = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output();
    let rss = String::from_utf8(ps.expect("ps").stdout).expect("text");
    rss.trim().parse::<u64>().expect("a number of KiB") * 1024 / 1_000_000
}

/// The votes of an epoch: one validator in 20 has none.
fn votes(validators: usize) -> ProgressiveList<ParticipationFlags> {
    let flags = (0..validators).map(|i| if i % 20 == 7 { 0 } else { 0b111 });
    ProgressiveList::try_from_iter(flags).expect("a list")
}

/// The state in the slot before [`LAST_SLOT`], where the voters of the last slot have no vote yet.
fn state(validators: usize) -> BeaconState<E> {
    let bls = bls_context(&Accept);
    let mut state = genesis_state::<E>(&vec![32 * ETH; validators]);
    for i in 0..512 {
        let member = state.validators.get((i * 7_919_113 + 13) % validators);
        let key = member.expect("a validator").pubkey;
        state.current_sync_committee.pubkeys[i] = key;
        state.next_sync_committee.pubkeys[i] = key;
    }
    for end in [31, 63, LAST_SLOT - 1] {
        process_slots(&mut state, end, &bls).expect("slots");
        state.previous_epoch_participation = votes(validators);
        state.current_epoch_participation = votes(validators);
    }
    for i in 0..16u8 {
        let known = state.validators.get(usize::from(i) * 100_003 % validators);
        let (pubkey, amount) = match i % 2 {
            0 => ([0xd0 + i; 48], 32 * ETH),
            _ => (known.expect("a validator").pubkey, ETH),
        };
        let deposit = PendingDeposit {
            pubkey,
            withdrawal_credentials: Bytes32::ZERO,
            amount,
            signature: [0x44; 96],
            slot: 0,
        };
        state.pending_deposits.push(deposit).expect("a deposit");
    }
    let committees = CommitteeCache::new(&state, 2).expect("committees");
    for index in 0..committees.committees_per_slot() {
        for voter in committees.committee(LAST_SLOT, index).expect("voters") {
            let flags = state.current_epoch_participation.get_mut(*voter as usize);
            *flags.expect("a validator") = 0;
        }
    }
    state_root(&mut state).expect("a root");
    state
}

/// The block at `slot` on `parent`, and its post-state, both without kept caches.
fn next(parent: &BeaconState<E>, slot: u64) -> (SignedBeaconBlock<E>, BeaconState<E>) {
    let bls = bls_context(&Accept);
    let mut at_slot = parent.clone();
    process_slots(&mut at_slot, slot, &bls).expect("slots");
    let mut block = block(&at_slot);
    let mut post = parent.clone();
    state_transition(&mut post, &block, false, &bls).expect("a block");
    block.message.state_root = state_root(&mut post).expect("a root");
    (block, post)
}

/// A block at the slot of `state` with the votes of the slot before.
fn block(state: &BeaconState<E>) -> SignedBeaconBlock<E> {
    let mut block = block_at_state_slot(state);
    let body = &mut block.message.body;
    body.signed_execution_payload_bid = bid_for_state(state, BUILDER_INDEX_SELF_BUILD, 0);
    let slot = state.slot - 1;
    let epoch = E::epoch_at_slot(slot);
    let committees = CommitteeCache::new(state, epoch).expect("committees");
    let (mut committee_bits, mut voters) = (BitVector::new(), 0);
    for index in 0..get_committee_count_per_slot(state, epoch) {
        committee_bits.set(index as usize, true).expect("a bit");
        voters += committees.committee(slot, index).expect("voters").len();
    }
    let source = if epoch == get_current_epoch(state) {
        &state.current_justified_checkpoint
    } else {
        &state.previous_justified_checkpoint
    };
    let data = AttestationData {
        slot,
        index: 0,
        beacon_block_root: get_block_root_at_slot(state, slot).expect("a root"),
        source: source.clone(),
        target: Checkpoint {
            epoch,
            root: get_block_root(state, epoch).expect("a root"),
        },
    };
    for part in 0..8 {
        let mut aggregation_bits = ProgressiveBitList::with_capacity(voters);
        for voter in 0..voters {
            let votes = if part == 0 {
                voter % 16 != 0
            } else {
                voter % 8 == part
            };
            aggregation_bits.set(voter, votes).expect("a bit");
        }
        let attestation = Attestation {
            aggregation_bits,
            data: data.clone(),
            signature: [0x33; 96],
            committee_bits: committee_bits.clone(),
        };
        body.attestations.push(attestation).expect("a place");
    }
    block
}

fn env(name: &str, default: usize) -> usize {
    std::env::var(name).map_or(default, |n| n.parse().expect("a number"))
}

fn main() {
    let validators = env("HOODI_BENCH_VALIDATORS", 1_664_885);
    let repeats = env("HOODI_BENCH_REPEATS", 5);
    let bls = bls_context(&Accept);
    let before = state(validators);
    let (last_block, head) = next(&before, LAST_SLOT);
    println!(
        "{validators} validators, {repeats} repeats, median / worst, load {}",
        load()
    );

    let committees = [1, 2, 3].map(|epoch| CommitteeCache::new(&head, epoch).expect("committees"));
    let root = last_block.message.tree_hash_root();
    let ahead = CommitteeCache::new_after(&head, 4, Some(root)).expect("committees");
    let (committees, ahead) = (committees.map(Arc::new), Arc::new(ahead));

    let mut chain = vec![head.clone()];
    let mut blocks = Vec::new();
    for slot in BLOCKS {
        let (block, post) = next(&chain[chain.len() - 1], slot);
        blocks.push(block);
        chain.push(post);
    }

    let mut kept: Vec<Times> = BLOCKS.map(|_| Times::default()).collect();
    let mut alone: Vec<Times> = BLOCKS.map(|_| Times::default()).collect();
    // One set of caches for all repeats, as a node has. The first start of an epoch, which fills it,
    // is not timed.
    let mut caches = TransitionCaches::default();
    let mut warm = before.clone();
    process_slots_with(&mut warm, LAST_SLOT + 1, &bls, &mut caches).expect("slots");
    drop(warm);
    let warm_shuffles = caches.shuffles();
    for _ in 0..repeats {
        // The caches after the import of the last block of the epoch.
        committees
            .iter()
            .for_each(|committees| caches.offer(Arc::clone(committees)));
        let mut post = before.clone();
        state_transition_with(&mut post, &last_block, true, &bls, &mut caches).expect("a block");
        caches.offer(Arc::clone(&ahead));
        for (i, block) in blocks.iter().enumerate() {
            let mut state = chain[i].clone();
            kept[i].add(|| {
                state_transition_with(&mut state, block, true, &bls, &mut caches).expect("a block");
            });
            let mut state = chain[i].clone();
            alone[i].add(|| {
                state_transition(&mut state, block, true, &bls).expect("a block");
            });
        }
        assert_eq!(caches.shuffles(), warm_shuffles);
    }
    for (name, times) in [("kept", kept), ("alone", alone)] {
        for (slot, times) in BLOCKS.zip(times) {
            times.print(&format!("block at slot {slot}, {name}"));
        }
    }
    println!("load {}", load());
    drop((before, chain, blocks, committees, ahead));

    println!("one state and the kept caches: {} MB", resident_mb());
    drop(caches);

    println!("one state: {} MB", resident_mb());
    let mut branches = vec![head];
    for mix in 1..3u8 {
        let mut branch = branches[0].clone();
        *branch.randao_mixes.get_mut(2).expect("a mix") = Bytes32::repeat_byte(mix);
        process_slots(&mut branch, LAST_SLOT + 1, &bls).expect("slots");
        state_root(&mut branch).expect("a root");
        branches.push(branch);
        println!("{} states: {} MB", branches.len(), resident_mb());
    }
}
