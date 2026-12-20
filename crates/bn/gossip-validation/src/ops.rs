//! The operation topics: `voluntary_exit` (`deneb/p2p-interface.md` L529-581),
//! `proposer_slashing` and `attester_slashing` (`phase0/p2p-interface.md` L882-932 and
//! L941-995). Gloas changes none of the three functions, only the size bound of an attester
//! slashing (`gloas/p2p-interface.md` L77).
//!
//! # Which state
//!
//! Each check reads the head state ([`StoreView::head_state`]), and its epoch is the current epoch
//! of the checks. An operation has no block slot: the slot of a slashed header, the target of an
//! attestation and the epoch of an exit are content, and can be years old. They select the domain
//! of a signature of a slashing. They never select the SSZ schema. That is the fork of the digest
//! that the message came under, which the caller decodes by before it calls this module.
//!
//! The domain of an exit has the fork version of Capella for each epoch (EIP-7044).
//!
//! # The cost before the signature check
//!
//! An attester slashing has at most `MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT`
//! indices in each attestation (131,072 in the mainnet preset). The checks read each list a fixed
//! number of times. They sort no list, compute no shuffling and read no block. The signature sets come
//! last, after each check that needs no BLS.
//!
//! # Deviations
//!
//! - The spec checks the signature of the first attestation before the indices of the second one,
//!   and both before a slashable validator. Here the signatures are last. Each of these checks is
//!   REJECT, so the verdict is the same.
//! - A list of indices that is not sorted and unique is REJECT before the IGNORE for validators that are
//!   already seen. The spec has the IGNORE first, and rejects such a list only for a new validator. The
//!   list proves the attestation invalid on each state, so no node that follows the spec forwards it.
//! - A store without its head state ([`IgnoreReason::NoHeadState`]) proves nothing against the
//!   message: IGNORE.

use crate::payload_attestation::MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS;
use crate::seen::{Seen, SeenKey};
use crate::verdict::{Failure, IgnoreReason, RejectReason, Verdict};
use crate::StoreView;
use consensus_types::common::{ProposerSlashing, SignedVoluntaryExit};
use consensus_types::gloas::AttesterSlashing;
use consensus_types::primitives::{Epoch, ValidatorIndex, Version, FAR_FUTURE_EPOCH};
use state_transition::accessors::{get_current_epoch, is_active_validator};
use state_transition::per_block::slashings::{check_attester_slashing, is_slashable_validator};
use state_transition::signatures::{
    attester_slashing_signature_sets, proposer_slashing_signature_sets,
    voluntary_exit_signature_set,
};
use state_transition::{Preset, StfError};

/// `validate_voluntary_exit_gossip` (`deneb/p2p-interface.md` L529-581) up to its signature check.
///
/// It runs the checks in spec order and gives the first that fails, else [`Verdict::Pending`] with
/// the signature set and the key. The caller must verify the set and give the result to
/// [`Seen::resolve`]. `capella_fork_version` is `CAPELLA_FORK_VERSION` of the network.
pub fn validate_voluntary_exit_gossip<E, S>(
    seen: &Seen,
    store: &S,
    signed_voluntary_exit: &SignedVoluntaryExit,
    current_time_ms: u64,
    capella_fork_version: Version,
) -> Verdict
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let check = || -> Result<Verdict, Failure> {
        let exit = &signed_voluntary_exit.message;
        let index = exit.validator_index;
        // [IGNORE] The voluntary exit is the first valid voluntary exit received for the validator
        if seen.has_voluntary_exit(index) {
            return Err(IgnoreReason::VoluntaryExitAlreadySeen(index).into());
        }
        // [IGNORE] The voluntary exit epoch is not in the future
        if is_future_epoch(store, exit.epoch, current_time_ms) {
            return Err(IgnoreReason::FutureEpoch(exit.epoch).into());
        }
        let state = store.head_state().ok_or(IgnoreReason::NoHeadState)?;
        // [REJECT] The validator index is valid
        let validator = usize::try_from(index)
            .ok()
            .and_then(|index| state.validators.get(index))
            .ok_or_else(|| failure(StfError::UnknownValidator(index)))?;
        // [IGNORE] The validator has not already initiated exit
        if validator.exit_epoch != FAR_FUTURE_EPOCH {
            return Err(IgnoreReason::ExitAlreadyInitiated(index).into());
        }
        // [REJECT] The validator is active
        let current_epoch = get_current_epoch(state);
        if !is_active_validator(validator, current_epoch) {
            return Err(failure(StfError::ExitNotActive(index)));
        }
        // [REJECT] The validator has been active long enough. An active validator has an
        // activation epoch of at most the current one, so the sum does not saturate.
        let earliest_epoch = validator
            .activation_epoch
            .saturating_add(E::SHARD_COMMITTEE_PERIOD);
        if current_epoch < earliest_epoch {
            return Err(failure(StfError::ExitTooEarly {
                index,
                earliest_epoch,
                current_epoch,
            }));
        }
        // [REJECT] The signature is valid
        let set = voluntary_exit_signature_set(state, signed_voluntary_exit, capella_fork_version)
            .map_err(failure)?;
        Ok(Verdict::Pending {
            bls_sets: vec![set],
            seen_key: SeenKey::voluntary_exit(index),
        })
    };
    check().unwrap_or_else(Verdict::from)
}

/// `validate_proposer_slashing_gossip` (`phase0/p2p-interface.md` L882-932) up to its signature
/// checks, as [`validate_voluntary_exit_gossip`].
pub fn validate_proposer_slashing_gossip<E, S>(
    seen: &Seen,
    store: &S,
    proposer_slashing: &ProposerSlashing,
) -> Verdict
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let check = || -> Result<Verdict, Failure> {
        // [IGNORE] The proposer slashing is the first valid one received for the proposer
        let index = proposer_slashing.signed_header_1.message.proposer_index;
        if seen.has_proposer_slashing(index) {
            return Err(IgnoreReason::ProposerSlashingAlreadySeen(index).into());
        }
        let state = store.head_state().ok_or(IgnoreReason::NoHeadState)?;
        // [REJECT] The slots and the proposers match, the headers differ, the index is valid and
        // the proposer is slashable. Then the sets of [REJECT] The signatures are valid.
        let sets = proposer_slashing_signature_sets(state, proposer_slashing).map_err(failure)?;
        Ok(Verdict::Pending {
            bls_sets: sets.into(),
            seen_key: SeenKey::proposer_slashing(index),
        })
    };
    check().unwrap_or_else(Verdict::from)
}

/// `validate_attester_slashing_gossip` (`phase0/p2p-interface.md` L941-995) up to its signature
/// checks, as [`validate_voluntary_exit_gossip`]. The key has each validator that is in both
/// attestations, also one that is not slashable, as the spec marks them.
pub fn validate_attester_slashing_gossip<E, S>(
    seen: &Seen,
    store: &S,
    attester_slashing: &AttesterSlashing<E>,
) -> Verdict
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let check = || -> Result<Verdict, Failure> {
        let first = &attester_slashing.attestation_1.attesting_indices;
        let second = &attester_slashing.attestation_2.attesting_indices;
        // [REJECT] The indices of each attestation are sorted and unique (see the module docs)
        if !is_sorted_and_unique(first) || !is_sorted_and_unique(second) {
            return Err(failure(StfError::InvalidIndexedAttestation));
        }
        // [IGNORE] At least one index in the intersection has not yet been seen. This is also the
        // verdict for an empty intersection.
        let slashable_indices = intersection(first, second);
        if seen.has_attester_slashing_of_all(&slashable_indices) {
            return Err(IgnoreReason::AttesterSlashingAlreadySeen.into());
        }
        let state = store.head_state().ok_or(IgnoreReason::NoHeadState)?;
        // [REJECT] The data is slashable, and the indices of each attestation are valid
        check_attester_slashing(state, attester_slashing).map_err(failure)?;
        // [REJECT] At least one validator in the intersection is slashable
        let current_epoch = get_current_epoch(state);
        let slashable = |&index: &ValidatorIndex| {
            let validator = state.validators.get(index as usize);
            validator.is_some_and(|v| is_slashable_validator(v, current_epoch))
        };
        if !slashable_indices.iter().any(slashable) {
            return Err(failure(StfError::NoValidatorSlashed));
        }
        // [REJECT] The signature of each attestation is valid
        let sets = attester_slashing_signature_sets(state, attester_slashing).map_err(failure)?;
        Ok(Verdict::Pending {
            bls_sets: sets.into(),
            seen_key: SeenKey::attester_slashing(slashable_indices),
        })
    };
    check().unwrap_or_else(Verdict::from)
}

/// The verdict of a failed check: REJECT only if it proves the operation invalid.
fn failure(error: StfError) -> Failure {
    if error.proves_invalid() {
        RejectReason::InvalidOperation(error).into()
    } else {
        IgnoreReason::NotChecked(error).into()
    }
}

/// `is_future_epoch` (`phase0/p2p-interface.md` L377-389): the first slot of `epoch` is after the
/// current time with the disparity. The times are in 128 bits, so no value can overflow.
fn is_future_epoch<E, S>(store: &S, epoch: Epoch, current_time_ms: u64) -> bool
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let slot = u128::from(epoch) * u128::from(E::slots_per_epoch());
    let epoch_time_ms = slot
        .saturating_mul(u128::from(store.slot_duration_ms().get()))
        .saturating_add(u128::from(store.genesis_time_ms()));
    u128::from(current_time_ms) + u128::from(MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS) < epoch_time_ms
}

fn is_sorted_and_unique(indices: &[ValidatorIndex]) -> bool {
    indices.windows(2).all(|pair| pair[0] < pair[1])
}

/// `set(first).intersection(set(second))`, sorted, for two lists that are sorted and unique: one walk
/// over both, with no copy of a list.
///
/// ```
/// use gossip_validation::ops::intersection;
///
/// assert_eq!(intersection(&[1, 2, 5], &[2, 3, 5]), [2, 5]);
/// ```
pub fn intersection(first: &[ValidatorIndex], second: &[ValidatorIndex]) -> Vec<ValidatorIndex> {
    let mut second = second.iter().copied().peekable();
    let mut both = Vec::new();
    for &index in first {
        while second.next_if(|other| *other < index).is_some() {}
        if second.next_if_eq(&index).is_some() {
            both.push(index);
        }
    }
    both
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::common::{
        AttestationData, BeaconBlockHeader, Checkpoint, SignedBeaconBlockHeader, VoluntaryExit,
    };
    use consensus_types::gloas::{BeaconBlock, BeaconState, IndexedAttestation};
    use consensus_types::primitives::{Root, Slot};
    use consensus_types::signing::{
        compute_domain, compute_signing_root, SignatureSet, SignerRef, DOMAIN_BEACON_ATTESTER,
        DOMAIN_BEACON_PROPOSER, DOMAIN_VOLUNTARY_EXIT,
    };
    use consensus_types::{EthSpec, Minimal};
    use state_transition::accessors::get_domain;
    use state_transition::testing::genesis_state;
    use state_transition::BackendError;
    use std::num::NonZeroU64;

    type E = Minimal;

    const SLOT_MS: u64 = 6000;
    const GENESIS_MS: u64 = 1_700_000_000_000;
    /// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (`phase0/p2p-interface.md` L303).
    const DISPARITY_MS: u64 = 500;
    /// `SHARD_COMMITTEE_PERIOD` of the minimal config.
    const PERIOD: Epoch = 64;
    /// The epoch of the head state: the first one in which a genesis validator can exit.
    const EPOCH: Epoch = PERIOD;
    const CAPELLA: Version = [3, 0, 0, 1];
    /// The size of the registry.
    const VALIDATORS: u64 = 64;

    /// A store with a head state only: an operation reads nothing else.
    struct Head(Option<BeaconState<E>>);

    impl StoreView<E> for Head {
        fn block(&self, _: Root) -> Option<&BeaconBlock<E>> {
            panic!("an operation reads no block")
        }
        fn block_state(&self, _: Root) -> Option<&BeaconState<E>> {
            panic!("an operation reads no state of a block")
        }
        fn finalized_checkpoint(&self) -> &Checkpoint {
            panic!("an operation reads no finalized checkpoint")
        }
        fn genesis_time_ms(&self) -> u64 {
            GENESIS_MS
        }
        fn slot_duration_ms(&self) -> NonZeroU64 {
            NonZeroU64::new(SLOT_MS).unwrap()
        }
        fn head_state(&self) -> Option<&BeaconState<E>> {
            self.0.as_ref()
        }
        fn time_ms(&self) -> u64 {
            panic!("the time of the store is not the time of the message")
        }
        fn is_payload_verified(&self, _: Root) -> bool {
            panic!("an operation reads no payload")
        }
    }

    /// A message of one of the three topics.
    #[derive(Clone)]
    enum Op {
        Exit(SignedVoluntaryExit),
        Proposer(ProposerSlashing),
        Attester(AttesterSlashing<E>),
    }

    impl Head {
        /// The head state in the last slot of [`EPOCH`], with fork versions of its own before and
        /// from that epoch.
        fn new() -> Self {
            let mut state = genesis_state::<E>(&[32_000_000_000; VALIDATORS as usize]);
            state.slot = E::start_slot_at_epoch(EPOCH + 1) - 1;
            state.fork.previous_version = [7; 4];
            state.fork.current_version = [8; 4];
            state.fork.epoch = EPOCH;
            Self(Some(state))
        }

        fn state(&self) -> &BeaconState<E> {
            self.0.as_ref().unwrap()
        }

        /// The same head with `edit` on validator `index`.
        fn with(
            mut self,
            index: usize,
            edit: impl Fn(&mut consensus_types::common::Validator),
        ) -> Self {
            let state = self.0.as_mut().unwrap();
            edit(state.validators.get_mut(index).unwrap());
            state.apply_updates().unwrap();
            self
        }

        fn validate_at(&self, seen: &Seen, op: &Op, time_ms: u64) -> Verdict {
            match op {
                Op::Exit(exit) => {
                    validate_voluntary_exit_gossip(seen, self, exit, time_ms, CAPELLA)
                }
                Op::Proposer(slashing) => validate_proposer_slashing_gossip(seen, self, slashing),
                Op::Attester(slashing) => validate_attester_slashing_gossip(seen, self, slashing),
            }
        }

        fn validate(&self, seen: &Seen, op: &Op) -> Verdict {
            self.validate_at(seen, op, time_at(self.0.as_ref().map_or(0, |s| s.slot)))
        }

        /// The signature sets and the key of `op`, which must pass each check before them.
        fn pending(&self, seen: &Seen, op: &Op) -> (Vec<SignatureSet>, SeenKey) {
            match self.validate(seen, op) {
                Verdict::Pending { bls_sets, seen_key } => (bls_sets, seen_key),
                other => panic!("not pending: {other:?}"),
            }
        }

        /// `seen` after a valid copy of `op`.
        fn accept(&self, seen: &mut Seen, op: &Op) {
            let (_, key) = self.pending(seen, op);
            assert_eq!(seen.resolve(key, Ok(true)), Verdict::Accept);
        }
    }

    fn time_at(slot: Slot) -> u64 {
        GENESIS_MS + slot * SLOT_MS
    }

    fn exit(validator_index: ValidatorIndex, epoch: Epoch) -> Op {
        Op::Exit(SignedVoluntaryExit {
            message: VoluntaryExit {
                epoch,
                validator_index,
            },
            signature: [0x33; 96],
        })
    }

    /// Two headers of slot 3 by `proposer_index`, with the signatures `[1; 96]` and `[2; 96]`.
    fn headers(proposer_index: ValidatorIndex) -> ProposerSlashing {
        let header = |n: u8| SignedBeaconBlockHeader {
            message: BeaconBlockHeader {
                slot: 3,
                proposer_index,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body_root: Root::repeat_byte(n),
            },
            signature: [n; 96],
        };
        ProposerSlashing {
            signed_header_1: header(1),
            signed_header_2: header(2),
        }
    }

    /// A double vote of target epoch 1: `first` and `second` attest to two blocks, with the
    /// signatures `[1; 96]` and `[2; 96]`.
    fn votes(first: &[ValidatorIndex], second: &[ValidatorIndex]) -> AttesterSlashing<E> {
        let vote = |indices: &[ValidatorIndex], n: u8| IndexedAttestation {
            attesting_indices: indices.to_vec().try_into().unwrap(),
            data: AttestationData {
                slot: E::start_slot_at_epoch(1),
                index: 0,
                beacon_block_root: Root::repeat_byte(n),
                source: checkpoint(0),
                target: checkpoint(1),
            },
            signature: [n; 96],
        };
        AttesterSlashing {
            attestation_1: vote(first, 1),
            attestation_2: vote(second, 2),
        }
    }

    fn checkpoint(epoch: Epoch) -> Checkpoint {
        Checkpoint {
            epoch,
            root: Root::ZERO,
        }
    }

    /// A valid message of each topic: validator 5 exits, proposes twice, and votes twice.
    fn valid() -> [Op; 3] {
        [
            exit(5, EPOCH),
            Op::Proposer(headers(5)),
            Op::Attester(votes(&[2, 5], &[5, 7])),
        ]
    }

    fn ignore(reason: IgnoreReason) -> Verdict {
        Verdict::Ignore(reason)
    }

    fn reject(reason: StfError) -> Verdict {
        Verdict::Reject(RejectReason::InvalidOperation(reason))
    }

    /// One test for each `GossipIgnore` and each `GossipReject` of the three functions, in spec
    /// order.
    mod raise_sites {
        use super::*;

        /// `op` gives `want` on `head` before its signature check.
        fn assert_raises(head: &Head, op: &Op, want: Verdict) {
            assert_eq!(head.validate(&Seen::default(), op), want);
        }

        /// A copy of `op` with a bad signature is REJECT and changes nothing. A later valid copy
        /// is ACCEPT.
        fn assert_signature_rejects(op: &Op) {
            let (head, mut seen) = (Head::new(), Seen::default());
            let (_, key) = head.pending(&seen, op);
            assert_eq!(
                seen.resolve(key, Ok(false)),
                Verdict::Reject(RejectReason::InvalidSignature)
            );
            assert_eq!(seen, Seen::default());
            head.accept(&mut seen, op);
        }

        #[test]
        fn exit_ignore_already_seen() {
            let (head, mut seen) = (Head::new(), Seen::default());
            head.accept(&mut seen, &exit(5, EPOCH));
            assert!(seen.has_voluntary_exit(5));
            // Also an exit of another epoch, and before any other check.
            for epoch in [0, EPOCH, u64::MAX] {
                assert_eq!(
                    head.validate(&seen, &exit(5, epoch)),
                    ignore(IgnoreReason::VoluntaryExitAlreadySeen(5))
                );
            }
            head.accept(&mut seen, &exit(6, EPOCH));
        }

        /// The clock gives the epoch, not the head state, which stays in [`EPOCH`] here.
        #[test]
        fn exit_ignore_future_epoch() {
            let (head, seen) = (Head::new(), Seen::default());
            let next = exit(5, EPOCH + 1);
            let edge = time_at(E::start_slot_at_epoch(EPOCH + 1)) - DISPARITY_MS;
            let future = |epoch| ignore(IgnoreReason::FutureEpoch(epoch));
            assert_eq!(head.validate_at(&seen, &next, edge - 1), future(EPOCH + 1));
            assert!(matches!(
                head.validate_at(&seen, &next, edge),
                Verdict::Pending { .. }
            ));
            let last = exit(5, u64::MAX);
            assert_eq!(head.validate_at(&seen, &last, u64::MAX), future(u64::MAX));
            // Before genesis the epoch is 0.
            assert_eq!(head.validate_at(&seen, &exit(5, 1), 0), future(1));
        }

        /// A builder does not exit with a voluntary exit in Gloas: its flagged index is no
        /// validator.
        #[test]
        fn exit_reject_index_out_of_range() {
            for index in [VALIDATORS, 1 << 40, u64::MAX] {
                assert_raises(
                    &Head::new(),
                    &exit(index, EPOCH),
                    reject(StfError::UnknownValidator(index)),
                );
            }
        }

        /// Also for a validator that already left: the IGNORE is before the activity check.
        #[test]
        fn exit_ignore_already_initiated() {
            for exit_epoch in [EPOCH + 5, EPOCH - 1] {
                assert_raises(
                    &Head::new().with(5, |v| v.exit_epoch = exit_epoch),
                    &exit(5, EPOCH),
                    ignore(IgnoreReason::ExitAlreadyInitiated(5)),
                );
            }
        }

        #[test]
        fn exit_reject_not_active() {
            for activation_epoch in [EPOCH + 1, FAR_FUTURE_EPOCH] {
                assert_raises(
                    &Head::new().with(5, |v| v.activation_epoch = activation_epoch),
                    &exit(5, EPOCH),
                    reject(StfError::ExitNotActive(5)),
                );
            }
        }

        #[test]
        fn exit_reject_not_active_long_enough() {
            assert_raises(
                &Head::new().with(5, |v| v.activation_epoch = 1),
                &exit(5, EPOCH),
                reject(StfError::ExitTooEarly {
                    index: 5,
                    earliest_epoch: PERIOD + 1,
                    current_epoch: EPOCH,
                }),
            );
        }

        #[test]
        fn exit_reject_invalid_signature() {
            assert_signature_rejects(&exit(5, EPOCH));
        }

        #[test]
        fn proposer_slashing_ignore_already_seen() {
            let (head, mut seen) = (Head::new(), Seen::default());
            head.accept(&mut seen, &Op::Proposer(headers(5)));
            assert!(seen.has_proposer_slashing(5));
            // Also headers that no slashing can have, so it is before any other check.
            let mut other = headers(5);
            other.signed_header_2 = other.signed_header_1.clone();
            for slashing in [headers(5), other] {
                assert_eq!(
                    head.validate(&seen, &Op::Proposer(slashing)),
                    ignore(IgnoreReason::ProposerSlashingAlreadySeen(5))
                );
            }
            head.accept(&mut seen, &Op::Proposer(headers(6)));
        }

        #[test]
        fn proposer_slashing_reject_other_slot() {
            let mut slashing = headers(5);
            slashing.signed_header_2.message.slot = 4;
            assert_raises(
                &Head::new(),
                &Op::Proposer(slashing),
                reject(StfError::ProposerSlashingSlots {
                    slot_1: 3,
                    slot_2: 4,
                }),
            );
        }

        #[test]
        fn proposer_slashing_reject_other_proposer() {
            let mut slashing = headers(5);
            slashing.signed_header_2.message.proposer_index = 6;
            assert_raises(
                &Head::new(),
                &Op::Proposer(slashing),
                reject(StfError::ProposerSlashingProposers {
                    proposer_1: 5,
                    proposer_2: 6,
                }),
            );
        }

        /// The headers are the same, and only the signatures differ.
        #[test]
        fn proposer_slashing_reject_same_header() {
            let mut slashing = headers(5);
            slashing.signed_header_2.message = slashing.signed_header_1.message.clone();
            assert_raises(
                &Head::new(),
                &Op::Proposer(slashing),
                reject(StfError::ProposerSlashingSameHeaders),
            );
        }

        #[test]
        fn proposer_slashing_reject_index_out_of_range() {
            for index in [VALIDATORS, u64::MAX] {
                assert_raises(
                    &Head::new(),
                    &Op::Proposer(headers(index)),
                    reject(StfError::UnknownValidator(index)),
                );
            }
        }

        #[test]
        fn proposer_slashing_reject_not_slashable() {
            assert_raises(
                &Head::new().with(5, |v| v.slashed = true),
                &Op::Proposer(headers(5)),
                reject(StfError::ValidatorNotSlashable(5)),
            );
        }

        #[test]
        fn proposer_slashing_reject_invalid_signature() {
            assert_signature_rejects(&Op::Proposer(headers(5)));
        }

        /// Only the validators of both attestations count. One new validator is enough.
        #[test]
        fn attester_slashing_ignore_already_seen() {
            let (head, mut seen) = (Head::new(), Seen::default());
            head.accept(&mut seen, &Op::Attester(votes(&[2, 5, 6], &[5, 6, 7])));
            for index in 0..VALIDATORS {
                assert_eq!(seen.has_attester_slashing(index), [5, 6].contains(&index));
            }
            let already = ignore(IgnoreReason::AttesterSlashingAlreadySeen);
            // 8 and 9 are in one attestation only. The check is before the check of the data, and it
            // holds for no validator in both.
            let mut same = votes(&[5], &[5]);
            same.attestation_2.data = same.attestation_1.data.clone();
            for slashing in [
                votes(&[5, 8], &[5, 9]),
                votes(&[], &[5]),
                votes(&[5], &[]),
                votes(&[8], &[9]),
                votes(&[0, 8, 63], &[1, 9, 62]),
                same,
            ] {
                assert_eq!(head.validate(&seen, &Op::Attester(slashing)), already);
            }
            head.accept(&mut seen, &Op::Attester(votes(&[5, 8], &[5, 8])));
            assert!(seen.has_attester_slashing(8));
        }

        #[test]
        fn attester_slashing_reject_data_not_slashable() {
            let mut same = votes(&[5], &[5]);
            same.attestation_2.data = same.attestation_1.data.clone();
            let mut later = votes(&[5], &[5]);
            later.attestation_2.data.target = checkpoint(2);
            for slashing in [same, later] {
                assert_raises(
                    &Head::new(),
                    &Op::Attester(slashing),
                    reject(StfError::NotSlashableAttestationData),
                );
            }
        }

        #[test]
        fn attester_slashing_reject_index_out_of_range_1() {
            assert_raises(
                &Head::new(),
                &Op::Attester(votes(&[5, VALIDATORS], &[5])),
                reject(StfError::UnknownValidator(VALIDATORS)),
            );
        }

        /// The indices that are not sorted and unique, then the signature.
        #[test]
        fn attester_slashing_reject_invalid_attestation_1() {
            for indices in [&[5, 2][..], &[5, 5]] {
                assert_raises(
                    &Head::new(),
                    &Op::Attester(votes(indices, &[5])),
                    reject(StfError::InvalidIndexedAttestation),
                );
            }
            assert_signature_rejects(&Op::Attester(votes(&[2, 5], &[5, 7])));
        }

        #[test]
        fn attester_slashing_reject_index_out_of_range_2() {
            assert_raises(
                &Head::new(),
                &Op::Attester(votes(&[5], &[5, u64::MAX])),
                reject(StfError::UnknownValidator(u64::MAX)),
            );
        }

        #[test]
        fn attester_slashing_reject_invalid_attestation_2() {
            for indices in [&[5, 2][..], &[5, 5]] {
                assert_raises(
                    &Head::new(),
                    &Op::Attester(votes(&[5], indices)),
                    reject(StfError::InvalidIndexedAttestation),
                );
            }
        }

        /// Also without a validator in both, and for validators that are already seen.
        #[test]
        fn attester_slashing_reject_unsorted_before_already_seen() {
            let (head, mut seen) = (Head::new(), Seen::default());
            head.accept(&mut seen, &Op::Attester(votes(&[5, 6], &[5, 6])));
            let invalid = reject(StfError::InvalidIndexedAttestation);
            for (first, second) in [
                (&[6, 5][..], &[5, 6][..]),
                (&[5, 6][..], &[5, 5, 6][..]),
                (&[9, 8][..], &[2][..]),
                (&[2][..], &[9, 8][..]),
            ] {
                let op = Op::Attester(votes(first, second));
                assert_eq!(head.validate(&seen, &op), invalid);
            }
        }

        /// Validator 2 is slashable, but is in one attestation only. One slashable validator of
        /// both is enough.
        #[test]
        fn attester_slashing_reject_no_slashable_validator() {
            let head = Head::new().with(5, |v| v.slashed = true);
            assert_raises(
                &head,
                &Op::Attester(votes(&[2, 5], &[5])),
                reject(StfError::NoValidatorSlashed),
            );
            head.accept(&mut Seen::default(), &Op::Attester(votes(&[5, 6], &[5, 6])));
        }
    }

    #[test]
    fn the_intersection_has_each_index_of_both_lists() {
        for (first, second, want) in [
            (&[][..], &[][..], &[][..]),
            (&[][..], &[1][..], &[][..]),
            (&[1, 3, 5][..], &[0, 2, 4, 6][..], &[][..]),
            (&[1, 2, 3][..], &[1, 2, 3][..], &[1, 2, 3][..]),
            (&[0, 4, 5, 9][..], &[1, 4, 9, 10][..], &[4, 9][..]),
            (&[7, u64::MAX][..], &[0, u64::MAX][..], &[u64::MAX][..]),
        ] {
            assert_eq!(intersection(first, second), want);
            assert_eq!(intersection(second, first), want);
        }
    }

    /// The signer, the domain and the signature of each set.
    #[test]
    fn the_signature_sets_are_those_of_the_spec() {
        let head = Head::new();
        let state = head.state();
        let [exit, proposer, attester] = valid();
        let sets = |op: &Op| head.pending(&Seen::default(), op).0;
        let signer = SignerRef::Validator;

        let Op::Exit(signed) = &exit else { panic!() };
        let domain = compute_domain(
            DOMAIN_VOLUNTARY_EXIT,
            CAPELLA,
            state.genesis_validators_root,
        );
        let root = compute_signing_root(&signed.message, domain);
        assert_eq!(
            sets(&exit),
            [SignatureSet::single(signer(5), root, [0x33; 96])]
        );

        let Op::Proposer(slashing) = &proposer else {
            panic!()
        };
        let domain = get_domain(state, DOMAIN_BEACON_PROPOSER, Some(0));
        let set = |header: &SignedBeaconBlockHeader| {
            let root = compute_signing_root(&header.message, domain);
            SignatureSet::single(signer(5), root, header.signature)
        };
        assert_eq!(
            sets(&proposer),
            [
                set(&slashing.signed_header_1),
                set(&slashing.signed_header_2)
            ]
        );

        let Op::Attester(slashing) = &attester else {
            panic!()
        };
        let domain = get_domain(state, DOMAIN_BEACON_ATTESTER, Some(1));
        let set = |attestation: &IndexedAttestation<E>, indices: [u64; 2]| {
            let root = compute_signing_root(&attestation.data, domain);
            let signers = indices.map(signer).to_vec();
            SignatureSet::aggregate(signers, root, attestation.signature).unwrap()
        };
        assert_eq!(
            sets(&attester),
            [
                set(&slashing.attestation_1, [2, 5]),
                set(&slashing.attestation_2, [5, 7])
            ]
        );
    }

    #[test]
    fn no_head_state_ignores() {
        for op in valid() {
            assert_eq!(
                Head(None).validate_at(&Seen::default(), &op, time_at(0) + u64::from(u32::MAX)),
                ignore(IgnoreReason::NoHeadState)
            );
        }
    }

    /// A verifier without a verdict is IGNORE, and the message can come again.
    #[test]
    fn no_signature_verdict_ignores_and_leaves_seen() {
        let head = Head::new();
        for op in valid() {
            let mut seen = Seen::default();
            let (_, key) = head.pending(&seen, &op);
            assert_eq!(
                seen.resolve(key, Err(BackendError("late".into()))),
                ignore(IgnoreReason::NoSignatureVerdict)
            );
            assert_eq!(seen, Seen::default());
            head.accept(&mut seen, &op);
        }
    }

    /// Two copies can wait for their signatures at the same time. Only one is ACCEPT.
    #[test]
    fn two_pending_copies_accept_only_one() {
        let head = Head::new();
        let already = [
            IgnoreReason::VoluntaryExitAlreadySeen(5),
            IgnoreReason::ProposerSlashingAlreadySeen(5),
            IgnoreReason::AttesterSlashingAlreadySeen,
        ];
        for (op, already) in valid().into_iter().zip(already) {
            let mut seen = Seen::default();
            let (_, second) = head.pending(&seen, &op);
            head.accept(&mut seen, &op);
            let before = seen.clone();
            assert_eq!(seen.resolve(second, Ok(true)), ignore(already));
            assert_eq!(seen, before);
        }
    }

    /// The set of a topic does not hide a message of another topic.
    #[test]
    fn the_topics_have_separate_seen_sets() {
        let (head, mut seen) = (Head::new(), Seen::default());
        for op in valid() {
            head.accept(&mut seen, &op);
        }
    }
}
