//! One test for each `GossipIgnore` and each `GossipReject` ([`raise_sites`], in spec order), the
//! payload status of the vote, and [`Seen`] after the signature check.
//!
//! The chain has the anchor `a` at slot 0, and on it `b` at slot 8, the first slot of epoch 1, then
//! `c` at slot 10. `f` at slot 9 is on `a` too. The post-state of each block has another seed for
//! epoch 1, so a test can tell which state gave a committee. The attestation of a test is the one of
//! the first member of committee 1 at slot 10 for `c`, with the target `b`, unless the test says
//! another. A test gives the BLS verdict itself. The official vectors check the real signatures.

use super::*;
use consensus_types::common::{AttestationData, Checkpoint};
use consensus_types::gloas::{BeaconBlock, BeaconState};
use consensus_types::primitives::{Bytes32, Epoch, Slot, ValidatorIndex};
use consensus_types::signing::compute_domain;
use consensus_types::Minimal;
use state_transition::caches::CommitteeCache;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::BackendError;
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
/// The slot of `c` and of the attestations.
const SLOT: Slot = 10;
const COMMITTEE: u64 = 1;
/// The subnet of committee 1 of the third slot of an epoch with 2 committees in each slot.
const SUBNET: u64 = 5;
/// The fork versions before epoch 1 and from it.
const VERSIONS: [[u8; 4]; 2] = [[7; 4], [8; 4]];
/// `genesis_validators_root` of `genesis_state`.
const GENESIS_VALIDATORS_ROOT: Root = Root::repeat_byte(0x42);

struct World {
    blocks: HashMap<Root, BeaconBlock<E>>,
    states: HashMap<Root, BeaconState<E>>,
    /// The states of the targets.
    targets: HashMap<(Epoch, Root), BeaconState<E>>,
    finalized: Checkpoint,
    verified: Vec<Root>,
    statuses: HashMap<Root, PayloadValidationStatus>,
    /// How often a check asked for the committees.
    shuffles: Cell<usize>,
    a: Root,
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
        self.targets.get(&(target.epoch, target.root))
    }
    fn committees(&self, state: &BeaconState<E>, epoch: Epoch) -> Option<Arc<CommitteeCache>> {
        self.shuffles.set(self.shuffles.get() + 1);
        CommitteeCache::new(state, epoch).ok().map(Arc::new)
    }
}

/// A state of 64 validators: 2 committees of 4 in each slot, from the RANDAO mix `mix` in epoch 1.
fn state_at(slot: Slot, mix: u8) -> BeaconState<E> {
    let mut state = genesis_state::<E>(&[32_000_000_000; 64]);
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
    let (mut blocks, mut states) = (HashMap::new(), HashMap::new());
    let mut add = |slot: Slot, parent: Root| {
        let mut block = signed_block::<E>(slot, 1).message;
        block.parent_root = parent;
        let root = block.tree_hash_root();
        blocks.insert(root, block);
        states.insert(root, state_at(slot, slot as u8));
        root
    };
    let a = add(0, Root::repeat_byte(0xaa));
    let b = add(8, a);
    let (f, c) = (add(9, a), add(SLOT, b));
    World {
        targets: HashMap::from([((1, b), states[&b].clone())]),
        blocks,
        states,
        finalized: checkpoint(0, a),
        verified: vec![],
        statuses: HashMap::new(),
        shuffles: Cell::new(0),
        a,
        b,
        c,
        f,
    }
}

fn checkpoint(epoch: Epoch, root: Root) -> Checkpoint {
    Checkpoint { epoch, root }
}

fn time_at(slot: Slot) -> u64 {
    GENESIS_MS + slot * SLOT_MS
}

impl World {
    /// The committee `index` of `slot` on the state of the target `b`.
    fn committee(&self, slot: Slot, index: u64) -> Vec<ValidatorIndex> {
        let cache = CommitteeCache::new(&self.states[&self.b], slot / SPE).unwrap();
        cache.committee(slot, index).unwrap().to_vec()
    }

    /// The attestation of member `member` of committee 1 at slot 10.
    fn vote_of(&self, member: usize) -> SingleAttestation {
        SingleAttestation {
            committee_index: COMMITTEE,
            attester_index: self.committee(SLOT, COMMITTEE)[member],
            data: AttestationData {
                slot: SLOT,
                index: 0,
                beacon_block_root: self.c,
                source: checkpoint(0, Root::ZERO),
                target: checkpoint(1, self.b),
            },
            signature: [0xc3; 96],
        }
    }

    fn valid(&self) -> SingleAttestation {
        self.vote_of(0)
    }

    /// A vote at the slot after `c` for the payload of `c`, and its subnet.
    fn payload_vote(&self) -> (SingleAttestation, u64) {
        let mut vote = self.valid();
        vote.attester_index = self.committee(SLOT + 1, COMMITTEE)[0];
        vote.data.slot = SLOT + 1;
        vote.data.index = 1;
        (vote, SUBNET + 2)
    }

    fn validate_at(
        &self,
        seen: &Seen,
        m: &SingleAttestation,
        time_ms: u64,
        subnet: u64,
    ) -> Verdict {
        let status = |root| {
            let status = self.statuses.get(&root).copied();
            status.unwrap_or(PayloadValidationStatus::NotValidated)
        };
        validate_beacon_attestation_gossip(seen, self, m, time_ms, subnet, &status)
    }

    /// The verdict before the signature check, in the last third of slot 10.
    fn validate(&self, seen: &Seen, m: &SingleAttestation) -> Verdict {
        self.validate_at(seen, m, time_at(SLOT) + 4000, SUBNET)
    }

    /// `Seen` after a valid copy of `m`.
    fn accept(&self, seen: &mut Seen, m: &SingleAttestation) {
        let (_, key) = pending(self.validate(seen, m));
        assert_eq!(seen.resolve(key, Ok(true)), Verdict::Accept);
    }

    /// The valid attestation with `edit` gives `want` before its signature check.
    #[track_caller]
    fn assert_raises(&self, edit: impl Fn(&mut SingleAttestation), want: Verdict) {
        let mut m = self.valid();
        pending(self.validate(&Seen::default(), &m));
        edit(&mut m);
        assert_eq!(self.validate(&Seen::default(), &m), want);
    }

    /// `m` gives `want` once its signature is valid, REJECT if it is not, and IGNORE without a
    /// verdict on it. `Seen` does not change.
    #[track_caller]
    fn assert_after_signature(&self, (m, subnet): &(SingleAttestation, u64), want: Verdict) {
        let invalid = reject(RejectReason::InvalidSignature);
        let no_verdict = Err(BackendError("verify.v1 timed out".into()));
        for (signature, want) in [
            (Ok(true), want),
            (Ok(false), invalid),
            (no_verdict, ignore(IgnoreReason::NoSignatureVerdict)),
        ] {
            let mut seen = Seen::default();
            let time = time_at(m.data.slot) + 4000;
            let (_, key) = pending(self.validate_at(&seen, m, time, *subnet));
            assert_eq!(seen.resolve(key, signature), want);
            assert_eq!(seen, Seen::default());
        }
    }
}

#[track_caller]
fn pending(verdict: Verdict) -> (Vec<SignatureSet>, SeenKey) {
    match verdict {
        Verdict::Pending { bls_sets, seen_key } => (bls_sets, seen_key),
        other => panic!("not pending: {other:?}"),
    }
}

fn ignore(reason: IgnoreReason) -> Verdict {
    Verdict::Ignore(reason)
}

fn reject(reason: RejectReason) -> Verdict {
    Verdict::Reject(reason)
}

fn already_seen(m: &SingleAttestation) -> Verdict {
    ignore(IgnoreReason::AttestationAlreadySeen {
        epoch: 1,
        validator_index: m.attester_index,
    })
}

/// The 5 `GossipIgnore` and the 8 `GossipReject` of `validate_beacon_attestation_gossip`.
mod raise_sites {
    use super::*;

    /// L1205-1208. Also for another vote of the validator. Another member is not seen.
    #[test]
    fn ignore_a_second_attestation_of_the_epoch_and_validator() {
        let (w, mut seen) = (world(), Seen::default());
        w.accept(&mut seen, &w.valid());
        let mut other = w.valid();
        other.data.source.root = w.a;
        for m in [w.valid(), other] {
            assert_eq!(w.validate(&seen, &m), already_seen(&m));
        }
        pending(w.validate(&seen, &w.vote_of(1)));
    }

    /// L1211-1213.
    #[test]
    fn reject_a_data_index_past_one() {
        world().assert_raises(
            |m| m.data.index = 2,
            reject(RejectReason::AttestationDataIndex(2)),
        );
    }

    /// L1215-1219.
    #[test]
    fn ignore_a_vote_for_a_block_that_is_not_seen() {
        let root = Root::repeat_byte(0x42);
        world().assert_raises(
            |m| m.data.beacon_block_root = root,
            ignore(IgnoreReason::UnknownBlock(root)),
        );
    }

    /// L1221-1223.
    #[test]
    fn reject_a_vote_for_a_block_that_failed_validation() {
        let mut w = world();
        w.states.remove(&w.c);
        let verdict = w.validate(&Seen::default(), &w.valid());
        assert_eq!(verdict, reject(RejectReason::BlockNotValid(w.c)));
    }

    /// L1227-1230.
    #[test]
    fn reject_a_committee_index_past_the_committees_of_the_slot() {
        for index in [2, u64::MAX] {
            world().assert_raises(
                |m| m.committee_index = index,
                reject(RejectReason::CommitteeOutOfRange { index, count: 2 }),
            );
        }
    }

    /// L1232-1237.
    #[test]
    fn reject_an_attestation_on_another_subnet() {
        let (w, seen) = (world(), Seen::default());
        for subnet_id in [0, SUBNET - 1, SUBNET + 1, SUBNET + 64] {
            let verdict = w.validate_at(&seen, &w.valid(), time_at(SLOT), subnet_id);
            let expected = SUBNET;
            let want = RejectReason::WrongSubnet {
                subnet_id,
                expected,
            };
            assert_eq!(verdict, reject(want));
        }
    }

    /// L1239-1242.
    #[test]
    fn ignore_an_attestation_of_a_future_slot() {
        let (w, seen) = (world(), Seen::default());
        let (m, edge) = (w.valid(), time_at(SLOT) - DISPARITY_MS);
        let want = ignore(IgnoreReason::FutureSlot(SLOT));
        assert_eq!(w.validate_at(&seen, &m, edge - 1, SUBNET), want);
        pending(w.validate_at(&seen, &m, edge, SUBNET));
    }

    /// L1244-1247. Epoch 1 is the previous epoch until the end of epoch 2.
    #[test]
    fn ignore_an_attestation_of_an_epoch_before_the_previous_one() {
        let (w, seen) = (world(), Seen::default());
        let (m, edge) = (w.valid(), time_at(3 * SPE) + DISPARITY_MS);
        pending(w.validate_at(&seen, &m, edge, SUBNET));
        let want = ignore(IgnoreReason::NotCurrentOrPreviousEpoch(1));
        assert_eq!(w.validate_at(&seen, &m, edge + 1, SUBNET), want);
    }

    /// L1249-1251.
    #[test]
    fn reject_a_target_of_another_epoch_than_the_slot() {
        for target in [0, 2] {
            world().assert_raises(
                |m| m.data.target.epoch = target,
                reject(RejectReason::TargetEpochMismatch { target, slot: SLOT }),
            );
        }
    }

    /// L1253-1256. A member of the other committee of the slot, and an index past the registry.
    #[test]
    fn reject_an_attester_outside_the_committee() {
        let w = world();
        for index in [w.committee(SLOT, 0)[0], 64, u64::MAX] {
            w.assert_raises(
                |m| m.attester_index = index,
                reject(RejectReason::NotInCommittee(index)),
            );
        }
    }

    /// L1258-1263. The one set is the one of the attester on the data, at the fork of the target.
    #[test]
    fn reject_an_invalid_signature() {
        let (w, mut seen) = (world(), Seen::default());
        let m = w.valid();
        let (sets, key) = pending(w.validate(&seen, &m));
        let domain = compute_domain(DOMAIN_BEACON_ATTESTER, VERSIONS[1], GENESIS_VALIDATORS_ROOT);
        let signer = SignerRef::Validator(w.committee(SLOT, COMMITTEE)[0]);
        let root = compute_signing_root(&m.data, domain);
        assert_eq!(sets, [SignatureSet::single(signer, root, [0xc3; 96])]);
        let verdict = seen.resolve(key, Ok(false));
        assert_eq!(verdict, reject(RejectReason::InvalidSignature));
    }

    /// L1265-1268. The target of a vote for `f` is `a`, and an unknown root is no target of `c`.
    #[test]
    fn reject_a_target_that_is_not_the_checkpoint_block_of_the_vote() {
        let w = world();
        let unknown = Root::repeat_byte(0x42);
        for (root, target, checkpoint_block) in
            [(w.f, w.b, w.a), (w.c, unknown, w.b), (w.c, w.a, w.b)]
        {
            w.assert_raises(
                |m| {
                    m.data.beacon_block_root = root;
                    m.data.target.root = target;
                },
                reject(RejectReason::TargetNotAncestor {
                    target,
                    checkpoint_block,
                }),
            );
        }
    }

    /// L1270-1274.
    #[test]
    fn ignore_a_vote_for_a_block_that_does_not_descend_from_the_finalized_block() {
        let mut w = world();
        w.finalized = checkpoint(1, w.f);
        let want = IgnoreReason::FinalizedNotAncestor {
            finalized: w.f,
            checkpoint_block: w.b,
        };
        w.assert_after_signature(&(w.valid(), SUBNET), ignore(want));
    }
}

/// `verify_attestation_payload_status` (L429-464) is the last check: each of its four raise sites,
/// and the vote that passes.
#[test]
fn the_payload_status_of_the_vote_is_checked_after_the_signature() {
    use PayloadValidationStatus::{Invalidated, NotValidated, Valid};
    let mut w = world();
    let (c, vote) = (w.c, w.payload_vote());
    let mut same_slot = w.valid();
    same_slot.data.index = 1;
    let want = reject(RejectReason::SameSlotPayloadVote(c));
    w.assert_after_signature(&(same_slot, SUBNET), want);
    w.statuses.insert(c, Valid);
    let want = ignore(IgnoreReason::PayloadNotVerified(c));
    w.assert_after_signature(&vote, want);
    w.verified.push(c);
    for (status, want) in [
        (NotValidated, ignore(IgnoreReason::PayloadOptimistic(c))),
        (Invalidated, reject(RejectReason::PayloadInvalid(c))),
    ] {
        w.statuses.insert(c, status);
        w.assert_after_signature(&vote, want);
    }
    w.statuses.insert(c, Valid);
    let mut seen = Seen::default();
    let (m, subnet) = &vote;
    let (_, key) = pending(w.validate_at(&seen, m, time_at(SLOT + 1), *subnet));
    assert_eq!(seen.resolve(key, Ok(true)), Verdict::Accept);
}

/// Only a VALID verdict adds the key. After an INVALID one or none, the valid copy is ACCEPT.
#[test]
fn seen_after_valid_only() {
    let w = world();
    let (m, mut seen) = (w.valid(), Seen::default());
    let no_verdict = || Err(BackendError("verify.v1 timed out".into()));
    for (signature, want) in [
        (Ok(false), reject(RejectReason::InvalidSignature)),
        (no_verdict(), ignore(IgnoreReason::NoSignatureVerdict)),
    ] {
        let (_, key) = pending(w.validate(&seen, &m));
        assert_eq!(seen.resolve(key, signature), want);
        assert_eq!(seen, Seen::default());
    }
    w.accept(&mut seen, &m);
    assert!(seen.has_attestation(1, m.attester_index));
    assert_eq!(seen.attestation_count(), 1);
}

/// Two copies, or two votes of one validator, can be pending at the same time.
#[test]
fn of_two_pending_attestations_of_a_validator_one_accepts() {
    let (w, mut seen) = (world(), Seen::default());
    let mut other = w.valid();
    other.data.beacon_block_root = w.b;
    let keys = [w.valid(), other].map(|m| pending(w.validate(&seen, &m)).1);
    let verdicts = keys.map(|key| seen.resolve(key, Ok(true)));
    assert_eq!(verdicts, [Verdict::Accept, already_seen(&w.valid())]);
    assert_eq!(seen.attestation_count(), 1);
}

/// A valid attestation removes each epoch that no message can pass any more. A pending one of such
/// an epoch is not ACCEPT, and a clock that goes back does not bring the epoch back.
#[test]
fn an_epoch_that_is_over_leaves_seen_and_accepts_nothing() {
    let (mut w, mut seen) = (world(), Seen::default());
    w.accept(&mut seen, &w.valid());
    let (_, late) = pending(w.validate(&seen, &w.vote_of(1)));
    assert_eq!(seen.min_attestation_epoch(), 0);

    let state = state_at(3 * SPE, 1);
    let cache = CommitteeCache::new(&state, 3).unwrap();
    w.targets.insert((3, w.c), state);
    let mut m = w.valid();
    m.committee_index = 0;
    m.attester_index = cache.committee(3 * SPE, 0).unwrap()[0];
    (m.data.slot, m.data.target) = (3 * SPE, checkpoint(3, w.c));
    let (_, key) = pending(w.validate_at(&seen, &m, time_at(3 * SPE) + 4000, 0));
    assert_eq!(seen.resolve(key, Ok(true)), Verdict::Accept);

    assert_eq!(seen.min_attestation_epoch(), 2);
    assert_eq!(
        seen.min_aggregate_epoch(),
        0,
        "each topic has its own floor"
    );
    assert_eq!(seen.attestation_count(), 1);
    let over = ignore(IgnoreReason::NotCurrentOrPreviousEpoch(1));
    assert_eq!(seen.resolve(late, Ok(true)), over);
    assert_eq!(w.validate(&seen, &w.valid()), over);
    assert_eq!(seen.attestation_count(), 1);
}

/// Without a state of the target no committee proves anything: IGNORE, and no shuffle. A message
/// that fails a check without a committee asks for none either.
#[test]
fn a_check_without_a_committee_asks_for_none() {
    let (mut w, mut seen) = (world(), Seen::default());
    w.accept(&mut seen, &w.valid());
    w.shuffles.set(0);
    let mut unknown_target = w.vote_of(1);
    unknown_target.data.target.root = Root::ZERO;
    let mut data_index = w.vote_of(1);
    data_index.data.index = 2;
    for m in [w.valid(), unknown_target, data_index] {
        let verdict = w.validate(&seen, &m);
        assert!(!matches!(verdict, Verdict::Pending { .. }), "{verdict:?}");
    }
    let early = time_at(SLOT) - DISPARITY_MS - 1;
    w.validate_at(&seen, &w.vote_of(1), early, SUBNET);
    w.validate_at(&seen, &w.vote_of(1), time_at(4 * SPE), SUBNET);
    w.targets.clear();
    let (epoch, root) = (1, w.b);
    let want = ignore(IgnoreReason::NoTargetState { epoch, root });
    assert_eq!(w.validate(&seen, &w.vote_of(1)), want);
    assert_eq!(w.shuffles.get(), 0);
}
