//! The `beacon_aggregate_and_proof` topic: `validate_beacon_aggregate_and_proof_gossip` (L681-808)
//! and `verify_attestation_payload_status` (L429-464).
//!
//! # Which state
//!
//! The spec reads the committees and the domains on the head state, as it is. Here they come from
//! the target of the aggregate ([`StoreView::target_state`]): a head that is an epoch behind, or on
//! another branch, has other committees, and would make an honest aggregate REJECT. The target is
//! the checkpoint block of the vote before anything reads its state. No `process_slots` runs for
//! an aggregate. Without `store.checkpoint_states[target]`, a `Store` gives the post-state of the
//! target block for its own epoch `e` and for `e + 1`, as it has for both:
//!
//! - the seed: `get_seed` of `e + 1` reads the RANDAO mix of `e - 1`, which is over
//!   (`MIN_SEED_LOOKAHEAD`);
//! - the active validators: an activation or an exit that a later block or epoch of `e` starts
//!   takes effect at `e + 1 + MAX_SEED_LOOKAHEAD` or later (`compute_activation_exit_epoch`);
//! - the fork: each state of the store is a Gloas state, and the caller decodes by the fork of
//!   `data.slot`, so it gives no aggregate of a later fork.
//!
//! # The cost before the signature check
//!
//! Each check that needs no committee comes first. Then come at most one [`StoreView::committees`],
//! one read of the one committee (at most `MAX_VALIDATORS_PER_COMMITTEE`, 2,048 members) and the
//! roots of the three sets. The walk to the target block passes at most the blocks of two epochs,
//! and the last walk the blocks since finality.
//!
//! # The signature sets
//!
//! An aggregate names one committee, so its set has at most 2,048 signers, and the other two have
//! one each. That is below the limits of one `VerifyBls` request of `verify.v1` (256 sets and
//! 131,072 signers). Only an attestation in a block can have the validators of a whole slot.
//!
//! # Deviations
//!
//! An aggregate that breaks more than one rule can get another verdict than in the spec. Each gives
//! IGNORE in place of REJECT, or REJECT for another reason:
//!
//! - The checks of the slot and the epoch come before the one of the committee index, and the
//!   check of the target block comes before each one that reads a committee.
//! - A target without a state ([`IgnoreReason::NoTargetState`]) and a vote block whose chain to the
//!   target the store does not have ([`IgnoreReason::UnknownAncestor`]) prove nothing: IGNORE.
//! - The spec compares aggregation bits with `zip(strict=True)`, which fails for another length.
//!   Here such bits are not seen, and the length check gives REJECT.
//!
//! The checks of the finalized block and of the payload status are after the signatures, as in the
//! spec: the [`SeenKey`] carries their result.

use crate::beacon_block::{checkpoint_block, is_future_slot};
use crate::payload_attestation::oldest_current_slot;
use crate::seen::{AggregateKey, Seen, SeenKey};
use crate::verdict::{Failure, IgnoreReason, RejectReason, Verdict};
use crate::StoreView;
use consensus_types::common::AttestationData;
use consensus_types::gloas::{BeaconState, SignedAggregateAndProof};
use consensus_types::primitives::{BLSSignature, Epoch, Root, Slot};
use consensus_types::signing::{
    compute_signing_root, SignatureSet, SignerRef, DOMAIN_AGGREGATE_AND_PROOF,
    DOMAIN_SELECTION_PROOF,
};
use state_transition::accessors::{get_committee_indices, get_domain};
use state_transition::caches::CommitteeCache;
use state_transition::per_block::attestation::get_indexed_attestation_with;
use state_transition::signatures::indexed_attestation_signature_set;
use state_transition::Preset;
use std::sync::Arc;
use tree_hash::TreeHash;

/// `TARGET_AGGREGATORS_PER_COMMITTEE` (`phase0/validator.md` L105).
pub const TARGET_AGGREGATORS_PER_COMMITTEE: usize = 16;

/// `PayloadValidationStatus`: the verdict of the execution layer on the payload of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadValidationStatus {
    /// `PAYLOAD_STATUS_VALID`.
    Valid,
    /// `PAYLOAD_STATUS_NOT_VALIDATED`: optimistic, or no verdict.
    NotValidated,
    /// `PAYLOAD_STATUS_INVALIDATED`.
    Invalidated,
}

/// `validate_beacon_aggregate_and_proof_gossip` (L681-808) up to its signature checks.
///
/// It gives the first check that fails (see the module documentation for the order), else
/// [`Verdict::Pending`] with the sets of the selection proof, of the aggregator and of the
/// aggregate, in that order, and the key. The caller must verify each set and give the result to
/// [`Seen::resolve`]. `block_payload_status` is `block_payload_statuses`, where a block without an
/// entry is [`PayloadValidationStatus::NotValidated`].
pub fn validate_beacon_aggregate_and_proof_gossip<E, S>(
    seen: &Seen,
    store: &S,
    signed_aggregate_and_proof: &SignedAggregateAndProof<E>,
    current_time_ms: u64,
    block_payload_status: &dyn Fn(Root) -> PayloadValidationStatus,
) -> Verdict
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let check = || -> Result<Verdict, Failure> {
        let aggregate_and_proof = &signed_aggregate_and_proof.message;
        let aggregate = &aggregate_and_proof.aggregate;
        let (data, bits) = (&aggregate.data, &aggregate.aggregation_bits);
        let (slot, epoch) = (data.slot, data.target.epoch);
        // [REJECT] The aggregate attestation's data index is 0 or 1
        if data.index > 1 {
            return Err(RejectReason::AggregateDataIndex(data.index).into());
        }
        // [REJECT] Exactly one committee is specified by the committee bits
        let committee_indices = get_committee_indices(&aggregate.committee_bits);
        let [index] = committee_indices[..] else {
            return Err(RejectReason::NotOneCommittee(committee_indices.len()).into());
        };
        // [IGNORE] A valid aggregate with a superset of aggregation bits has not already been seen
        // [IGNORE] This is the first valid aggregate for this epoch and aggregator
        let data_root = data.tree_hash_root();
        let aggregator_index = aggregate_and_proof.aggregator_index;
        seen.check_aggregate(epoch, aggregator_index, (data_root, index), bits)?;
        let Vote {
            state,
            committees,
            oldest_epoch,
        } = check_vote(store, data, current_time_ms, seen.min_aggregate_epoch())?;
        // [REJECT] The committee index is within the expected range
        let count = committees.committees_per_slot();
        if index >= count {
            return Err(RejectReason::CommitteeOutOfRange { index, count }.into());
        }
        // [REJECT] The number of aggregation bits matches the committee size
        let committee = committees
            .committee(slot, index)
            .map_err(IgnoreReason::NotChecked)?;
        if bits.len() != committee.len() {
            return Err(RejectReason::AggregationBitsLength {
                bits: bits.len(),
                committee: committee.len(),
            }
            .into());
        }
        // [REJECT] The aggregate attestation has participants
        if bits.is_zero() {
            return Err(RejectReason::NoParticipants.into());
        }
        // [REJECT] The selection proof selects the validator as an aggregator
        if !is_aggregator(committee.len(), &aggregate_and_proof.selection_proof) {
            return Err(RejectReason::NotAggregator(aggregator_index).into());
        }
        // [REJECT] The aggregator is a member of the committee
        if !committee.contains(&aggregator_index) {
            return Err(RejectReason::NotInCommittee(aggregator_index).into());
        }

        let by_aggregator = |domain_type, object_root: &dyn Fn(_) -> Root, signature| {
            let domain = get_domain(state, domain_type, Some(epoch));
            let signer = SignerRef::Validator(aggregator_index);
            SignatureSet::single(signer, object_root(domain), signature)
        };
        // The checks above leave only faults of our own state for an error here.
        let attestation = get_indexed_attestation_with(state, &committees, aggregate)
            .and_then(|indexed| indexed_attestation_signature_set(state, &indexed))
            .map_err(IgnoreReason::NotChecked)?;
        Ok(Verdict::Pending {
            bls_sets: vec![
                // [REJECT] The selection proof signature is valid
                by_aggregator(
                    DOMAIN_SELECTION_PROOF,
                    &|domain| compute_signing_root(&slot, domain),
                    aggregate_and_proof.selection_proof,
                ),
                // [REJECT] The aggregator signature is valid
                by_aggregator(
                    DOMAIN_AGGREGATE_AND_PROOF,
                    &|domain| compute_signing_root(aggregate_and_proof, domain),
                    signed_aggregate_and_proof.signature,
                ),
                // [REJECT] The aggregate signature is valid
                attestation,
            ],
            seen_key: SeenKey::aggregate(AggregateKey {
                epoch,
                aggregator_index,
                data: (data_root, index),
                bits: bits.clone(),
                prune_before: oldest_epoch,
                after_signatures: after_signatures(store, data, block_payload_status),
            }),
        })
    };
    check().unwrap_or_else(Verdict::from)
}

/// What [`check_vote`] gives for the checks of the committee.
pub(crate) struct Vote<'s, E: Preset> {
    /// The state of the target.
    pub(crate) state: &'s BeaconState<E>,
    /// The committees of the target epoch, which is the epoch of the slot.
    pub(crate) committees: Arc<CommitteeCache>,
    /// The oldest epoch that a vote can have at this time.
    pub(crate) oldest_epoch: Epoch,
}

/// The checks before the signature that both vote topics have and that read no committee: of the
/// block, the slot, the epoch and the target. Then the state and the committees of the target.
/// `min_epoch` is the floor of the topic in [`Seen`].
pub(crate) fn check_vote<'s, E, S>(
    store: &'s S,
    data: &AttestationData,
    current_time_ms: u64,
    min_epoch: Epoch,
) -> Result<Vote<'s, E>, Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let (slot, target) = (data.slot, &data.target);
    // [IGNORE] The block being voted for has been seen
    let block_root = data.beacon_block_root;
    if store.block(block_root).is_none() {
        return Err(IgnoreReason::UnknownBlock(block_root).into());
    }
    // [REJECT] The block being voted for passes validation
    if store.block_state(block_root).is_none() {
        return Err(RejectReason::BlockNotValid(block_root).into());
    }
    // [IGNORE] The attestation's slot is not from a future slot
    if is_future_slot(store, slot, current_time_ms) {
        return Err(IgnoreReason::FutureSlot(slot).into());
    }
    // [IGNORE] The attestation's epoch is either the current or previous epoch
    let epoch = E::epoch_at_slot(slot);
    let oldest_epoch = oldest_previous_epoch(store, current_time_ms);
    if epoch < oldest_epoch.max(min_epoch) {
        return Err(IgnoreReason::NotCurrentOrPreviousEpoch(epoch).into());
    }
    // [REJECT] The attestation's epoch matches its target
    if target.epoch != epoch {
        let target = target.epoch;
        return Err(RejectReason::TargetEpochMismatch { target, slot }.into());
    }
    // [REJECT] The target block is an ancestor of the LMD vote block
    let checkpoint_block = target_block(store, block_root, E::start_slot_at_epoch(epoch))?;
    if checkpoint_block != target.root {
        let target = target.root;
        return Err(RejectReason::TargetNotAncestor {
            target,
            checkpoint_block,
        }
        .into());
    }

    let no_state = || IgnoreReason::NoTargetState {
        epoch,
        root: target.root,
    };
    let state = store.target_state(target).ok_or_else(no_state)?;
    let committees = store.committees(state, epoch).ok_or_else(no_state)?;
    // Committees of another state would make an honest vote REJECT later.
    committees
        .check_state(state, slot)
        .map_err(IgnoreReason::NotChecked)?;
    Ok(Vote {
        state,
        committees,
        oldest_epoch,
    })
}

/// The checks after the signatures (L794-802), which both vote topics have.
pub(crate) fn after_signatures<E, S>(
    store: &S,
    data: &AttestationData,
    block_payload_status: &dyn Fn(Root) -> PayloadValidationStatus,
) -> Result<(), Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    // [IGNORE] The finalized checkpoint is an ancestor of the block
    let finalized = store.finalized_checkpoint();
    let finalized_slot = E::start_slot_at_epoch(finalized.epoch);
    let finalized = finalized.root;
    let checkpoint_block =
        checkpoint_block(store, data.beacon_block_root, finalized, finalized_slot)?;
    if checkpoint_block != finalized {
        return Err(IgnoreReason::FinalizedNotAncestor {
            finalized,
            checkpoint_block,
        }
        .into());
    }
    verify_attestation_payload_status(store, data, block_payload_status)
}

/// `verify_attestation_payload_status` (L429-464) for a vote whose block is seen.
fn verify_attestation_payload_status<E, S>(
    store: &S,
    data: &AttestationData,
    block_payload_status: &dyn Fn(Root) -> PayloadValidationStatus,
) -> Result<(), Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let root = data.beacon_block_root;
    let block = store.block(root).ok_or(IgnoreReason::UnknownBlock(root))?;
    // [REJECT] For same-slot attestations, the payload cannot yet be present
    if block.slot == data.slot && data.index != 0 {
        return Err(RejectReason::SameSlotPayloadVote(root).into());
    }
    if data.index != 1 {
        return Ok(());
    }
    // [IGNORE] The corresponding execution payload envelope has been seen and verified
    if !store.is_payload_verified(root) {
        return Err(IgnoreReason::PayloadNotVerified(root).into());
    }
    match block_payload_status(root) {
        PayloadValidationStatus::Valid => Ok(()),
        // [IGNORE] The attested execution payload is optimistic
        PayloadValidationStatus::NotValidated => Err(IgnoreReason::PayloadOptimistic(root).into()),
        // [REJECT] The attested execution payload is processed and invalid
        PayloadValidationStatus::Invalidated => Err(RejectReason::PayloadInvalid(root).into()),
    }
}

/// The oldest epoch for which `is_current_or_previous_epoch` (`deneb/p2p-interface.md` L226-237)
/// is true: the one before the epoch of the oldest current slot, as the end of an epoch is the end
/// of its last slot. An epoch after it fails that check only if its first slot is a future slot.
fn oldest_previous_epoch<E, S>(store: &S, current_time_ms: u64) -> Epoch
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    E::epoch_at_slot(oldest_current_slot(store, current_time_ms)).saturating_sub(1)
}

/// `get_checkpoint_block(store, root, epoch)` (`gloas/fork-choice.md` L421-428), where `first_slot`
/// is the first slot of the epoch. The walk goes on past the anchor of the store, whose parent is
/// unknown: a block after `first_slot` is not a checkpoint block, and proves nothing.
fn target_block<E, S>(store: &S, mut root: Root, first_slot: Slot) -> Result<Root, IgnoreReason>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    loop {
        let block = store
            .block(root)
            .ok_or(IgnoreReason::UnknownAncestor(root))?;
        if block.slot <= first_slot {
            return Ok(root);
        }
        root = block.parent_root;
    }
}

/// `is_aggregator` (`phase0/validator.md` L733-738) for a committee of `committee_len` members.
fn is_aggregator(committee_len: usize, slot_signature: &BLSSignature) -> bool {
    let modulo = (committee_len / TARGET_AGGREGATORS_PER_COMMITTEE).max(1) as u64;
    let digest = ethereum_hashing::hash_fixed(slot_signature);
    let mut first = [0; 8];
    first.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(first) % modulo == 0
}
