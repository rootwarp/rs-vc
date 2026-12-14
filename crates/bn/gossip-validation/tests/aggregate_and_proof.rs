//! `validate_beacon_aggregate_and_proof_gossip` (`gloas/p2p-interface.md` L681-808) with
//! `verify_attestation_payload_status` (L429-464), and `Seen::resolve` after the signature check.
//! There is one test for each `GossipIgnore` and each `GossipReject`, named `ignore_*` and
//! `reject_*`, in spec order ([`raise_sites`] and [`payload_status_vote_checked`]).
//!
//! The chain has the anchor `a` at slot 0, and on it `b` at slot 8, the first slot of epoch 1,
//! then `c` at slot 10. `f` at slot 9 is on `a` too. The post-states of `b` and `c` have other
//! seeds for epoch 1, so a test can tell which state gave a committee. The aggregate of a test is
//! the one of committee 1 at slot 10 for `c`, with the target `b`, unless the test says another.
//!
//! This crate links no BLS library. A test gives the BLS verdict of the pending sets itself. The
//! official vectors with `bls_setting: 1` check the real signatures.

use consensus_types::common::AttestationData;
use consensus_types::gloas::{
    AggregateAndProof, Attestation, BeaconBlock, BeaconState, Checkpoint, SignedAggregateAndProof,
};
use consensus_types::primitives::{Bytes32, Epoch, Root, Slot, ValidatorIndex};
use consensus_types::signing::{
    compute_domain, compute_signing_root, SignatureSet, SignerRef, DOMAIN_AGGREGATE_AND_PROOF,
    DOMAIN_BEACON_ATTESTER, DOMAIN_SELECTION_PROOF,
};
use consensus_types::Minimal;
use fork_choice::{get_forkchoice_store, store_target_checkpoint_state, StateProvider};
use gossip_validation::{
    validate_beacon_aggregate_and_proof_gossip, IgnoreReason, PayloadValidationStatus,
    RejectReason, Seen, SeenKey, StoreView, Verdict,
};
use ssz::{BitVector, ProgressiveBitList};
use state_transition::caches::CommitteeCache;
use state_transition::per_slot::process_slots;
use state_transition::testing::{genesis_state, no_bls, signed_block};
use state_transition::{state_root, BackendError, StfError};
use std::cell::Cell;
use std::collections::HashMap;
use std::num::NonZeroU64;
use std::sync::Arc;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6000;
const GENESIS_MS: u64 = 1_700_000_000_000;
/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (`phase0/p2p-interface.md` L303).
const DISPARITY_MS: u64 = 500;
/// `SLOTS_PER_EPOCH` of the minimal preset.
const SPE: u64 = 8;
/// The slot of `c` and of the aggregates.
const SLOT: Slot = 10;
const COMMITTEE: usize = 1;
/// The fork versions before epoch 1 and from it.
const VERSIONS: [[u8; 4]; 2] = [[7; 4], [8; 4]];
/// `genesis_validators_root` of `genesis_state`.
const GENESIS_VALIDATORS_ROOT: Root = Root::repeat_byte(0x42);
/// `sha256([n; 96])[0..8]` (Python `hashlib`) is even as a little-endian integer for the first,
/// and odd for the second. As a big-endian integer each is the other way round.
const SELECTED: [u8; 96] = [0x37; 96];
const NOT_SELECTED: [u8; 96] = [0x31; 96];

struct World {
    blocks: HashMap<Root, BeaconBlock<E>>,
    states: HashMap<Root, BeaconState<E>>,
    checkpoint_states: HashMap<(Epoch, Root), BeaconState<E>>,
    finalized: Checkpoint,
    verified: Vec<Root>,
    statuses: HashMap<Root, PayloadValidationStatus>,
    /// How often a check asked for the committees.
    shuffles: Cell<usize>,
    /// The committees that the view gives, in place of the right ones.
    other_committees: Option<Arc<CommitteeCache>>,
    b: Root,
    c: Root,
    f: Root,
}

impl StoreView<E> for World {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        self.blocks.get(&root)
    }
    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        self.states.get(&root)
    }
    fn finalized_checkpoint(&self) -> &Checkpoint {
        &self.finalized
    }
    fn genesis_time_ms(&self) -> u64 {
        GENESIS_MS
    }
    fn slot_duration_ms(&self) -> NonZeroU64 {
        NonZeroU64::new(SLOT_MS).unwrap()
    }
    fn head_state(&self) -> Option<&BeaconState<E>> {
        panic!("the committees are the ones of the target, not of the head")
    }
    fn time_ms(&self) -> u64 {
        panic!("the time of the store is not the time of the message")
    }
    fn is_payload_verified(&self, root: Root) -> bool {
        self.verified.contains(&root)
    }
    fn target_state(&self, target: &Checkpoint) -> Option<&BeaconState<E>> {
        self.checkpoint_states.get(&(target.epoch, target.root))
    }
    fn committees(&self, state: &BeaconState<E>, epoch: Epoch) -> Option<Arc<CommitteeCache>> {
        self.shuffles.set(self.shuffles.get() + 1);
        if let Some(other) = &self.other_committees {
            return Some(Arc::clone(other));
        }
        CommitteeCache::new(state, epoch).ok().map(Arc::new)
    }
}

/// A registry of `validators`, with the RANDAO mix `mix` for the seed of epoch 1.
fn state_at(slot: Slot, validators: usize, mix: u8) -> BeaconState<E> {
    let mut state = genesis_state::<E>(&vec![32_000_000_000; validators]);
    state.fork.previous_version = VERSIONS[0];
    state.fork.current_version = VERSIONS[1];
    state.fork.epoch = 1;
    state.slot = slot;
    // `get_seed` of epoch 1 reads the mix of epoch -1, modulo `EPOCHS_PER_HISTORICAL_VECTOR`.
    *state.randao_mixes.get_mut(63).unwrap() = Bytes32::repeat_byte(mix);
    state.apply_updates().unwrap();
    state
}

fn world() -> World {
    world_of(64)
}

fn world_of(validators: usize) -> World {
    let mut w = World {
        blocks: HashMap::new(),
        states: HashMap::new(),
        checkpoint_states: HashMap::new(),
        finalized: checkpoint(0, Root::ZERO),
        verified: vec![],
        statuses: HashMap::new(),
        shuffles: Cell::new(0),
        other_committees: None,
        b: Root::ZERO,
        c: Root::ZERO,
        f: Root::ZERO,
    };
    let mut add = |slot: Slot, parent: Root| {
        let mut block = signed_block::<E>(slot, 1).message;
        block.parent_root = parent;
        let root = block.tree_hash_root();
        w.blocks.insert(root, block);
        w.states
            .insert(root, state_at(slot, validators, slot as u8));
        root
    };
    let a = add(0, Root::repeat_byte(0xaa));
    w.b = add(8, a);
    w.f = add(9, a);
    w.c = add(SLOT, w.b);
    w.finalized = checkpoint(0, a);
    w.checkpoint_states.insert((1, w.b), w.states[&w.b].clone());
    w
}

fn checkpoint(epoch: Epoch, root: Root) -> Checkpoint {
    Checkpoint { epoch, root }
}

fn time_at(slot: Slot) -> u64 {
    GENESIS_MS + slot * SLOT_MS
}

fn bits(len: usize, set: &[usize]) -> ProgressiveBitList {
    let mut bits = ProgressiveBitList::with_capacity(len);
    for &position in set {
        bits.set(position, true).unwrap();
    }
    bits
}

impl World {
    /// The committee `index` of `slot` on the state of the target `b`.
    fn committee(&self, slot: Slot, index: usize) -> Vec<ValidatorIndex> {
        let cache = CommitteeCache::new(&self.states[&self.b], slot / SPE).unwrap();
        cache.committee(slot, index as u64).unwrap().to_vec()
    }

    /// An aggregate of committee `index` at `slot` for `root` with the target `b`, where the
    /// members at `positions` vote and the one at `aggregator` aggregates.
    fn aggregate_of(
        &self,
        slot: Slot,
        index: usize,
        root: Root,
        positions: &[usize],
        aggregator: usize,
    ) -> SignedAggregateAndProof<E> {
        let committee = self.committee(slot, index);
        let mut committee_bits = BitVector::new();
        committee_bits.set(index, true).unwrap();
        SignedAggregateAndProof {
            message: AggregateAndProof {
                aggregator_index: committee[aggregator],
                aggregate: Attestation {
                    aggregation_bits: bits(committee.len(), positions),
                    data: AttestationData {
                        slot,
                        index: 0,
                        beacon_block_root: root,
                        source: checkpoint(0, Root::ZERO),
                        target: checkpoint(1, self.b),
                    },
                    signature: [0xc3; 96],
                    committee_bits,
                },
                selection_proof: SELECTED,
            },
            signature: [0xb2; 96],
        }
    }

    /// Two votes for `c` in its own slot.
    fn aggregate(&self, positions: &[usize], aggregator: usize) -> SignedAggregateAndProof<E> {
        self.aggregate_of(SLOT, COMMITTEE, self.c, positions, aggregator)
    }

    fn valid(&self) -> SignedAggregateAndProof<E> {
        self.aggregate(&[0, 2], 0)
    }

    /// A vote at the slot after `c` for the payload of `c`.
    fn payload_vote(&self) -> SignedAggregateAndProof<E> {
        let mut vote = self.aggregate_of(SLOT + 1, COMMITTEE, self.c, &[0, 2], 0);
        vote.message.aggregate.data.index = 1;
        vote
    }

    fn validate_at(&self, seen: &Seen, m: &SignedAggregateAndProof<E>, time_ms: u64) -> Verdict {
        let status = |root| {
            let status = self.statuses.get(&root).copied();
            status.unwrap_or(PayloadValidationStatus::NotValidated)
        };
        validate_beacon_aggregate_and_proof_gossip(seen, self, m, time_ms, &status)
    }

    /// The verdict before the signature check, in the last third of the slot of the aggregate.
    fn validate(&self, seen: &Seen, m: &SignedAggregateAndProof<E>) -> Verdict {
        self.validate_at(seen, m, time_at(m.message.aggregate.data.slot) + 4000)
    }

    fn pending(&self, seen: &Seen, m: &SignedAggregateAndProof<E>) -> (Vec<SignatureSet>, SeenKey) {
        match self.validate(seen, m) {
            Verdict::Pending { bls_sets, seen_key } => (bls_sets, seen_key),
            other => panic!("not pending: {other:?}"),
        }
    }

    fn resolve(
        &self,
        seen: &mut Seen,
        m: &SignedAggregateAndProof<E>,
        signatures: Result<bool, BackendError>,
    ) -> Verdict {
        let (_, key) = self.pending(seen, m);
        seen.resolve(key, signatures)
    }

    /// `Seen` after a valid copy of `m`.
    fn accept(&self, seen: &mut Seen, m: &SignedAggregateAndProof<E>) {
        assert_eq!(self.resolve(seen, m, Ok(true)), Verdict::Accept);
    }

    /// The valid aggregate with `edit` gives `want` before its signature check.
    #[track_caller]
    fn assert_raises(&self, edit: impl Fn(&mut SignedAggregateAndProof<E>), want: Verdict) {
        let mut m = self.valid();
        self.pending(&Seen::default(), &m);
        edit(&mut m);
        assert_eq!(self.validate(&Seen::default(), &m), want);
    }

    /// `m` gives `want` once its signatures are valid, REJECT if one is not, and IGNORE without a
    /// verdict on them. `Seen` does not change.
    #[track_caller]
    fn assert_after_signatures(&self, m: &SignedAggregateAndProof<E>, want: Verdict) {
        let mut seen = Seen::default();
        assert_eq!(self.resolve(&mut seen, m, Ok(true)), want);
        assert_eq!(
            self.resolve(&mut seen, m, Ok(false)),
            reject(RejectReason::InvalidSignature)
        );
        assert_eq!(
            self.resolve(&mut seen, m, no_verdict()),
            ignore(IgnoreReason::NoSignatureVerdict)
        );
        assert_eq!(seen, Seen::default());
    }

    /// Set `n` of the valid aggregate is the one of `signers` on `object` in `domain_type` at the
    /// target epoch, and an INVALID verdict is REJECT.
    #[track_caller]
    fn assert_signature_checked<T: TreeHash>(
        &self,
        n: usize,
        signers: &[ValidatorIndex],
        object: &T,
        domain_type: [u8; 4],
        signature: [u8; 96],
    ) {
        let (m, mut seen) = (self.valid(), Seen::default());
        let (sets, _) = self.pending(&seen, &m);
        assert_eq!(sets.len(), 3);
        let domain = compute_domain(domain_type, VERSIONS[1], GENESIS_VALIDATORS_ROOT);
        let signers = signers.iter().map(|&v| SignerRef::Validator(v)).collect();
        let root = compute_signing_root(object, domain);
        let want = SignatureSet::aggregate(signers, root, signature).unwrap();
        assert_eq!(sets[n], want);
        let verdict = self.resolve(&mut seen, &m, Ok(false));
        assert_eq!(verdict, reject(RejectReason::InvalidSignature));
        assert_eq!(seen, Seen::default());
    }
}

fn no_verdict() -> Result<bool, BackendError> {
    Err(BackendError("verify.v1 timed out".into()))
}

fn ignore(reason: IgnoreReason) -> Verdict {
    Verdict::Ignore(reason)
}

fn reject(reason: RejectReason) -> Verdict {
    Verdict::Reject(reason)
}

fn data_seen(m: &SignedAggregateAndProof<E>) -> Verdict {
    ignore(IgnoreReason::AggregateAlreadySeen {
        data_root: m.message.aggregate.data.tree_hash_root(),
        committee_index: COMMITTEE as u64,
    })
}

fn aggregator_seen(m: &SignedAggregateAndProof<E>) -> Verdict {
    ignore(IgnoreReason::AggregatorAlreadySeen {
        epoch: 1,
        aggregator_index: m.message.aggregator_index,
    })
}

#[test]
fn a_valid_aggregate_waits_for_its_signatures_and_then_accepts() {
    let (w, mut seen) = (world(), Seen::default());
    let m = w.valid();
    let (_, key) = w.pending(&seen, &m);
    assert_eq!(seen, Seen::default());
    assert_eq!(seen.resolve(key, Ok(true)), Verdict::Accept);
    assert!(seen.has_aggregator(1, m.message.aggregator_index));
    assert_eq!(seen.aggregate_counts(), (1, 1));
}

/// The 6 `GossipIgnore` and the 13 `GossipReject` of
/// `validate_beacon_aggregate_and_proof_gossip`.
mod raise_sites {
    use super::*;

    /// L698-700.
    #[test]
    fn reject_a_data_index_past_one() {
        world().assert_raises(
            |m| m.message.aggregate.data.index = 2,
            reject(RejectReason::AggregateDataIndex(2)),
        );
    }

    /// L702-705.
    #[test]
    fn reject_committee_bits_that_do_not_name_one_committee() {
        let w = world();
        for (committee, set, count) in [(COMMITTEE, false, 0), (0, true, 2)] {
            w.assert_raises(
                |m| {
                    let bits = &mut m.message.aggregate.committee_bits;
                    bits.set(committee, set).unwrap();
                },
                reject(RejectReason::NotOneCommittee(count)),
            );
        }
    }

    /// L708-714. Equal bits or fewer are seen. One more bit, or another committee, is not.
    #[test]
    fn ignore_an_aggregate_whose_bits_a_seen_one_has() {
        let (w, mut seen) = (world(), Seen::default());
        w.accept(&mut seen, &w.aggregate(&[0, 2], 0));
        for positions in [&[0, 2][..], &[0], &[2]] {
            let m = w.aggregate(positions, 1);
            assert_eq!(w.validate(&seen, &m), data_seen(&m), "{positions:?}");
        }
        for positions in [&[0, 1, 2][..], &[1]] {
            w.pending(&seen, &w.aggregate(positions, 1));
        }
        w.pending(&seen, &w.aggregate_of(SLOT, 0, w.c, &[0, 2], 1));
    }

    /// L716-721.
    #[test]
    fn ignore_a_second_aggregate_of_the_epoch_and_aggregator() {
        let (w, mut seen) = (world(), Seen::default());
        w.accept(&mut seen, &w.aggregate(&[0], 0));
        let m = w.aggregate(&[0, 1, 2], 0);
        assert_eq!(w.validate(&seen, &m), aggregator_seen(&m));
    }

    /// L723-727.
    #[test]
    fn ignore_a_vote_for_a_block_that_is_not_seen() {
        let root = Root::repeat_byte(0x42);
        world().assert_raises(
            |m| m.message.aggregate.data.beacon_block_root = root,
            ignore(IgnoreReason::UnknownBlock(root)),
        );
    }

    /// L729-731.
    #[test]
    fn reject_a_vote_for_a_block_that_failed_validation() {
        let mut w = world();
        w.states.remove(&w.c);
        let verdict = w.validate(&Seen::default(), &w.valid());
        assert_eq!(verdict, reject(RejectReason::BlockNotValid(w.c)));
    }

    /// L735-738.
    #[test]
    fn reject_a_committee_index_past_the_committees_of_the_slot() {
        world().assert_raises(
            |m| {
                let bits = &mut m.message.aggregate.committee_bits;
                bits.set(COMMITTEE, false).unwrap();
                bits.set(2, true).unwrap();
            },
            reject(RejectReason::CommitteeOutOfRange { index: 2, count: 2 }),
        );
    }

    /// L740-743.
    #[test]
    fn ignore_an_aggregate_of_a_future_slot() {
        let (w, seen) = (world(), Seen::default());
        let (m, edge) = (w.valid(), time_at(SLOT) - DISPARITY_MS);
        let want = ignore(IgnoreReason::FutureSlot(SLOT));
        assert_eq!(w.validate_at(&seen, &m, edge - 1), want);
        let verdict = w.validate_at(&seen, &m, edge);
        assert!(matches!(verdict, Verdict::Pending { .. }), "{verdict:?}");
    }

    /// L745-748. Epoch 1 is the previous epoch until the end of epoch 2.
    #[test]
    fn ignore_an_aggregate_of_an_epoch_before_the_previous_one() {
        let (w, seen) = (world(), Seen::default());
        let (m, edge) = (w.valid(), time_at(3 * SPE) + DISPARITY_MS);
        let verdict = w.validate_at(&seen, &m, edge);
        assert!(matches!(verdict, Verdict::Pending { .. }), "{verdict:?}");
        let want = ignore(IgnoreReason::NotCurrentOrPreviousEpoch(1));
        assert_eq!(w.validate_at(&seen, &m, edge + 1), want);
    }

    /// L750-752.
    #[test]
    fn reject_a_target_of_another_epoch_than_the_slot() {
        for target in [0, 2] {
            world().assert_raises(
                |m| m.message.aggregate.data.target.epoch = target,
                reject(RejectReason::TargetEpochMismatch { target, slot: SLOT }),
            );
        }
    }

    /// L754-757.
    #[test]
    fn reject_aggregation_bits_of_another_length_than_the_committee() {
        for len in [3, 5] {
            world().assert_raises(
                |m| m.message.aggregate.aggregation_bits = bits(len, &[0, 2]),
                reject(RejectReason::AggregationBitsLength {
                    bits: len,
                    committee: 4,
                }),
            );
        }
    }

    /// L759-762.
    #[test]
    fn reject_an_aggregate_without_participants() {
        world().assert_raises(
            |m| m.message.aggregate.aggregation_bits = bits(4, &[]),
            reject(RejectReason::NoParticipants),
        );
    }

    /// L764-766. A committee of 32 has the modulo 2. The committees of the other tests are small,
    /// so each member is an aggregator.
    #[test]
    fn reject_a_validator_that_the_selection_proof_does_not_select() {
        let w = world_of(1024);
        assert_eq!(w.committee(SLOT, COMMITTEE).len(), 32);
        let aggregator = w.valid().message.aggregator_index;
        w.assert_raises(
            |m| m.message.selection_proof = NOT_SELECTED,
            reject(RejectReason::NotAggregator(aggregator)),
        );
    }

    /// L768-770. Also an index past the registry.
    #[test]
    fn reject_an_aggregator_outside_the_committee() {
        let w = world();
        let other = w.committee(SLOT, 0)[0];
        for index in [other, 64, u64::MAX] {
            w.assert_raises(
                |m| m.message.aggregator_index = index,
                reject(RejectReason::NotInCommittee(index)),
            );
        }
    }

    /// L772-777.
    #[test]
    fn reject_an_invalid_selection_proof() {
        let w = world();
        let signer = [w.committee(SLOT, COMMITTEE)[0]];
        w.assert_signature_checked(0, &signer, &SLOT, DOMAIN_SELECTION_PROOF, SELECTED);
    }

    /// L779-783.
    #[test]
    fn reject_an_invalid_aggregator_signature() {
        let w = world();
        let signer = [w.committee(SLOT, COMMITTEE)[0]];
        let object = w.valid().message;
        w.assert_signature_checked(1, &signer, &object, DOMAIN_AGGREGATE_AND_PROOF, [0xb2; 96]);
    }

    /// L785-787. The signers are the members whose bits are set, in the order of their indices.
    #[test]
    fn reject_an_invalid_aggregate_signature() {
        let w = world();
        let committee = w.committee(SLOT, COMMITTEE);
        let mut signers = [committee[0], committee[2]];
        signers.sort_unstable();
        let data = w.valid().message.aggregate.data;
        w.assert_signature_checked(2, &signers, &data, DOMAIN_BEACON_ATTESTER, [0xc3; 96]);
    }

    /// L789-792. The target of a vote for `f` is `a`, and an unknown root is no target of `c`.
    #[test]
    fn reject_a_target_that_is_not_the_checkpoint_block_of_the_vote() {
        let w = world();
        let (a, unknown) = (w.finalized.root, Root::repeat_byte(0x42));
        for (root, target, checkpoint_block) in [(w.f, w.b, a), (w.c, unknown, w.b), (w.c, a, w.b)]
        {
            w.assert_raises(
                |m| {
                    let data = &mut m.message.aggregate.data;
                    data.beacon_block_root = root;
                    data.target.root = target;
                },
                reject(RejectReason::TargetNotAncestor {
                    target,
                    checkpoint_block,
                }),
            );
        }
    }

    /// L794-798.
    #[test]
    fn ignore_a_vote_for_a_block_that_does_not_descend_from_the_finalized_block() {
        let mut w = world();
        w.finalized = checkpoint(1, w.f);
        let want = IgnoreReason::FinalizedNotAncestor {
            finalized: w.f,
            checkpoint_block: w.b,
        };
        w.assert_after_signatures(&w.valid(), ignore(want));
    }
}

/// The 2 `GossipReject` and the 2 `GossipIgnore` of `verify_attestation_payload_status`.
mod payload_status_vote_checked {
    use super::*;
    use PayloadValidationStatus::{Invalidated, NotValidated, Valid};

    /// L441-443. A verified and valid payload changes nothing.
    #[test]
    fn reject_a_vote_for_the_payload_of_a_block_of_the_same_slot() {
        let mut w = world();
        w.verified.push(w.c);
        w.statuses.insert(w.c, Valid);
        let mut m = w.valid();
        m.message.aggregate.data.index = 1;
        w.assert_after_signatures(&m, reject(RejectReason::SameSlotPayloadVote(w.c)));
    }

    /// L448-453. The status alone does not verify the payload.
    #[test]
    fn ignore_a_vote_for_a_payload_that_is_not_verified() {
        let mut w = world();
        for status in [Valid, Invalidated] {
            w.statuses.insert(w.c, status);
            let want = ignore(IgnoreReason::PayloadNotVerified(w.c));
            w.assert_after_signatures(&w.payload_vote(), want);
        }
    }

    /// L455-458. No status is NOT_VALIDATED.
    #[test]
    fn ignore_a_vote_for_an_optimistic_payload() {
        let mut w = world();
        w.verified.push(w.c);
        let want = ignore(IgnoreReason::PayloadOptimistic(w.c));
        w.assert_after_signatures(&w.payload_vote(), want.clone());
        w.statuses.insert(w.c, NotValidated);
        w.assert_after_signatures(&w.payload_vote(), want);
    }

    /// L460-462.
    #[test]
    fn reject_a_vote_for_an_invalid_payload() {
        let mut w = world();
        w.verified.push(w.c);
        w.statuses.insert(w.c, Invalidated);
        let want = reject(RejectReason::PayloadInvalid(w.c));
        w.assert_after_signatures(&w.payload_vote(), want);
    }

    /// A vote for a valid payload, and a vote for the EMPTY block (index 0) with no payload.
    #[test]
    fn a_consistent_vote_accepts() {
        let mut w = world();
        let mut empty = w.payload_vote();
        empty.message.aggregate.data.index = 0;
        w.accept(&mut Seen::default(), &empty);
        w.verified.push(w.c);
        w.statuses.insert(w.c, Valid);
        w.accept(&mut Seen::default(), &w.payload_vote());
    }
}

/// Which state gives the committees.
mod target_state {
    use super::*;

    /// The state of the target, not the one of the block of the vote: `c` has another seed.
    #[test]
    fn no_state_of_the_target_is_ignore() {
        let mut w = world();
        w.checkpoint_states.clear();
        let want = IgnoreReason::NoTargetState {
            epoch: 1,
            root: w.b,
        };
        assert_eq!(w.validate(&Seen::default(), &w.valid()), ignore(want));
        assert_eq!(w.shuffles.get(), 0);
    }

    /// Committees of another seed, of another registry or of another epoch prove nothing, also
    /// against an aggregate that is wrong on each of them.
    #[test]
    fn committees_of_another_state_are_ignore() {
        let mut w = world();
        let (good, mut wrong) = (w.valid(), w.valid());
        wrong.message.aggregate.aggregation_bits = bits(1, &[0]);
        let states = [
            (&w.states[&w.c], 1),
            (&state_at(8, 72, 8), 1),
            (&w.states[&w.b], 0),
        ];
        let caches = states.map(|(state, epoch)| CommitteeCache::new(state, epoch).unwrap());
        for cache in caches {
            w.other_committees = Some(Arc::new(cache));
            for m in [&good, &wrong] {
                let verdict = w.validate(&Seen::default(), m);
                let ignored = matches!(verdict, Verdict::Ignore(IgnoreReason::NotChecked(_)));
                assert!(ignored, "{verdict:?}");
            }
        }
    }

    struct Slots;

    impl StateProvider<E> for Slots {
        fn state_transition(
            &self,
            _: &mut BeaconState<E>,
            _: &consensus_types::gloas::SignedBeaconBlock<E>,
        ) -> Result<(), StfError> {
            panic!("no block goes to the store")
        }
        fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
            process_slots(state, slot, &no_bls())
        }
    }

    /// The post-state of the target block gives the committees of its epoch and of the next one,
    /// as the state that `process_slots` advances to the target does, also with a validator that
    /// becomes active and one that exits. Two epochs later the seed is another one: no state,
    /// until fork choice keeps the state of the checkpoint.
    #[test]
    fn the_store_gives_the_post_state_of_the_target_for_one_epoch() {
        let mut state = genesis_state::<E>(&[32_000_000_000; 72]);
        state.validators.get_mut(3).unwrap().activation_epoch = 1;
        state.validators.get_mut(4).unwrap().exit_epoch = 1;
        // The mix that the block of the target revealed: the seed of epoch 2 reads it.
        *state.randao_mixes.get_mut(0).unwrap() = Bytes32::repeat_byte(9);
        let mut block = signed_block::<E>(0, 0).message;
        block.state_root = state_root(&mut state).unwrap();
        let root = block.tree_hash_root();
        let slot_ms = NonZeroU64::new(SLOT_MS).unwrap();
        let mut store = get_forkchoice_store(state.clone(), block, slot_ms).unwrap();

        for epoch in [0, 1] {
            let early = StoreView::target_state(&store, &checkpoint(epoch, root)).unwrap();
            let early = store.committees(early, epoch).unwrap();
            if epoch > 0 {
                Slots.process_slots(&mut state, epoch * SPE).unwrap();
            }
            assert_eq!(*early, CommitteeCache::new(&state, epoch).unwrap());
        }
        let later = checkpoint(2, root);
        assert!(StoreView::target_state(&store, &later).is_none());
        store_target_checkpoint_state(&mut store, &Slots, &later).unwrap();
        let kept = StoreView::target_state(&store, &later).unwrap();
        assert_eq!(kept.slot, 2 * SPE);
        assert!(StoreView::target_state(&store, &checkpoint(0, Root::ZERO)).is_none());
    }

    /// The post-state of a block of epoch 1 is no state of a target of epoch 0: its block is after
    /// the first slot of that epoch.
    #[test]
    fn the_store_gives_no_state_for_an_epoch_before_the_block() {
        let mut state = genesis_state::<E>(&[32_000_000_000; 64]);
        state.slot = SPE;
        let mut block = signed_block::<E>(SPE, 0).message;
        block.state_root = state_root(&mut state).unwrap();
        let root = block.tree_hash_root();
        let slot_ms = NonZeroU64::new(SLOT_MS).unwrap();
        let store = get_forkchoice_store(state, block, slot_ms).unwrap();
        let given = |epoch| StoreView::target_state(&store, &checkpoint(epoch, root)).is_some();
        assert_eq!([0, 1, 2, 3].map(given), [false, true, true, false]);
    }
}

/// `Seen`: one ACCEPT for each key, and a bounded number of keys.
mod seen {
    use super::*;

    /// Two copies are both pending. Then two aggregators with the same votes, and one aggregator
    /// with two aggregates.
    #[test]
    fn of_two_pending_aggregates_with_one_key_one_accepts() {
        let w = world();
        let first = w.valid();
        let (same_bits, same_aggregator) = (w.aggregate(&[0], 1), w.aggregate(&[1], 0));
        for (second, want) in [
            (&first, data_seen(&first)),
            (&same_bits, data_seen(&same_bits)),
            (&same_aggregator, aggregator_seen(&same_aggregator)),
        ] {
            let mut seen = Seen::default();
            let keys = [&first, second].map(|m| w.pending(&seen, m).1);
            let verdicts = keys.map(|key| seen.resolve(key, Ok(true)));
            assert_eq!(verdicts, [Verdict::Accept, want]);
            assert_eq!(seen.aggregate_counts(), (1, 1));
        }
    }

    /// A list of bits goes when one with all its bits comes: it can hide nothing more.
    #[test]
    fn bits_that_a_later_aggregate_has_too_take_no_memory() {
        let (w, mut seen) = (world(), Seen::default());
        w.accept(&mut seen, &w.aggregate(&[0], 0));
        w.accept(&mut seen, &w.aggregate(&[1], 1));
        assert_eq!(seen.aggregate_counts(), (2, 2));
        w.accept(&mut seen, &w.aggregate(&[0, 1, 2], 2));
        assert_eq!(seen.aggregate_counts(), (3, 1));
        for positions in [&[0][..], &[1], &[0, 1]] {
            let m = w.aggregate(positions, 3);
            assert_eq!(w.validate(&seen, &m), data_seen(&m));
        }
    }

    /// A valid aggregate removes each epoch that no message can pass any more. A pending one of
    /// such an epoch is not ACCEPT, and a clock that goes back does not bring the epoch back.
    #[test]
    fn an_epoch_that_is_over_leaves_seen_and_accepts_nothing() {
        let (mut w, mut seen) = (world(), Seen::default());
        w.accept(&mut seen, &w.valid());
        let (_, late) = w.pending(&seen, &w.aggregate(&[1], 1));
        assert_eq!(seen.min_aggregate_epoch(), 0);

        let target = (3, w.c);
        w.checkpoint_states.insert(target, state_at(3 * SPE, 64, 1));
        let mut m = w.aggregate_of(3 * SPE, 0, w.c, &[0], 0);
        m.message.aggregate.data.target = checkpoint(target.0, target.1);
        let cache = CommitteeCache::new(&w.checkpoint_states[&target], 3).unwrap();
        m.message.aggregator_index = cache.committee(3 * SPE, 0).unwrap()[0];
        w.accept(&mut seen, &m);

        assert_eq!(seen.min_aggregate_epoch(), 2);
        assert_eq!(seen.aggregate_counts(), (1, 1));
        let over = ignore(IgnoreReason::NotCurrentOrPreviousEpoch(1));
        assert_eq!(seen.resolve(late, Ok(true)), over);
        assert_eq!(w.validate(&seen, &w.valid()), over);
        assert_eq!(seen.aggregate_counts(), (1, 1));
    }
}

/// A message that fails a check without a committee asks for none: the shuffle is the expensive
/// part, and no signature is checked yet.
#[test]
fn a_cheap_failure_asks_for_no_committees() {
    let (w, mut seen) = (world(), Seen::default());
    w.accept(&mut seen, &w.valid());
    w.shuffles.set(0);
    let (seen_vote, seen_aggregator) = (w.aggregate(&[0], 1), w.aggregate(&[1], 0));
    let mut two_committees = w.aggregate(&[1], 1);
    let bits = &mut two_committees.message.aggregate.committee_bits;
    bits.set(0, true).unwrap();
    let mut unknown_target = w.aggregate(&[1], 1);
    unknown_target.message.aggregate.data.target.root = Root::ZERO;
    for m in [
        &seen_vote,
        &seen_aggregator,
        &two_committees,
        &unknown_target,
    ] {
        let verdict = w.validate(&seen, m);
        assert!(!matches!(verdict, Verdict::Pending { .. }), "{verdict:?}");
    }
    let future = w.aggregate(&[1], 1);
    w.validate_at(&seen, &future, time_at(SLOT) - DISPARITY_MS - 1);
    w.validate_at(&seen, &future, time_at(4 * SPE));
    assert_eq!(w.shuffles.get(), 0);
    w.pending(&seen, &future);
    assert_eq!(w.shuffles.get(), 1);
}
