//! The `beacon_attestation_{subnet_id}` topics: `validate_beacon_attestation_gossip` (L1187-1281).
//!
//! The checks that the aggregate topic has too are those of [`crate::aggregate_and_proof`], with the
//! same choice of state: the committees and the domain come from the target of the attestation, not
//! from the head state. Its documentation gives the reasons.
//!
//! # The cost before the signature check
//!
//! Each check that needs no committee comes first. Then come at most one [`StoreView::committees`]
//! and one read of the one committee (at most `MAX_VALIDATORS_PER_COMMITTEE`, 2,048 members). The one
//! signature set has one signer. The walks are those of the aggregates.
//!
//! # Deviations
//!
//! An attestation that breaks more than one rule can get another verdict than in the spec: IGNORE in
//! place of REJECT, or REJECT for another reason.
//!
//! - The checks of the slot, of the epoch and of the target block come before each one that reads the
//!   committees: the range of the committee index, the subnet and the member of the committee.
//! - A target without a state ([`IgnoreReason::NoTargetState`]) and a vote block whose chain to the
//!   target the store does not have ([`IgnoreReason::UnknownAncestor`]) prove nothing: IGNORE.
//!
//! The checks of the finalized block and of the payload status are after the signature, as in the
//! spec: the [`SeenKey`] carries their result.

use crate::aggregate_and_proof::{after_signatures, check_vote, PayloadValidationStatus, Vote};
use crate::seen::{AttestationKey, Seen, SeenKey};
use crate::verdict::{Failure, IgnoreReason, RejectReason, Verdict};
use crate::StoreView;
use consensus_types::common::SingleAttestation;
use consensus_types::das::compute_subnet_for_attestation;
use consensus_types::primitives::Root;
use consensus_types::signing::{
    compute_signing_root, SignatureSet, SignerRef, DOMAIN_BEACON_ATTESTER,
};
use state_transition::accessors::get_domain;
use state_transition::Preset;

/// `validate_beacon_attestation_gossip` (L1187-1281) up to its signature check, for an attestation
/// that came on the subnet `subnet_id`.
///
/// It gives the first check that fails (see the module documentation for the order), else
/// [`Verdict::Pending`] with the set of the attester and the key. The caller must verify the set and
/// give the result to [`Seen::resolve`]. `block_payload_status` is `block_payload_statuses`, where a
/// block without an entry is [`PayloadValidationStatus::NotValidated`].
pub fn validate_beacon_attestation_gossip<E, S>(
    seen: &Seen,
    store: &S,
    attestation: &SingleAttestation,
    current_time_ms: u64,
    subnet_id: u64,
    block_payload_status: &dyn Fn(Root) -> PayloadValidationStatus,
) -> Verdict
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let check = || -> Result<Verdict, Failure> {
        let data = &attestation.data;
        let (slot, epoch) = (data.slot, data.target.epoch);
        let (index, attester) = (attestation.committee_index, attestation.attester_index);
        // [IGNORE] No other valid attestation seen for this target epoch and validator
        if seen.has_attestation(epoch, attester) {
            return Err(IgnoreReason::AttestationAlreadySeen {
                epoch,
                validator_index: attester,
            }
            .into());
        }
        // [REJECT] The attestation's data index is 0 or 1
        if data.index > 1 {
            return Err(RejectReason::AttestationDataIndex(data.index).into());
        }
        let Vote {
            state,
            committees,
            oldest_epoch,
        } = check_vote(store, data, current_time_ms, seen.min_attestation_epoch())?;
        // [REJECT] The committee index is within the expected range
        let count = committees.committees_per_slot();
        if index >= count {
            return Err(RejectReason::CommitteeOutOfRange { index, count }.into());
        }
        // [REJECT] The attestation is for the correct subnet
        let expected = compute_subnet_for_attestation::<E>(count, slot, index);
        if expected != subnet_id {
            return Err(RejectReason::WrongSubnet {
                subnet_id,
                expected,
            }
            .into());
        }
        // [REJECT] The attester is a member of the committee
        let committee = committees
            .committee(slot, index)
            .map_err(IgnoreReason::NotChecked)?;
        if !committee.contains(&attester) {
            return Err(RejectReason::NotInCommittee(attester).into());
        }
        let domain = get_domain(state, DOMAIN_BEACON_ATTESTER, Some(epoch));
        Ok(Verdict::Pending {
            // [REJECT] The attestation signature is valid
            bls_sets: vec![SignatureSet::single(
                SignerRef::Validator(attester),
                compute_signing_root(data, domain),
                attestation.signature,
            )],
            seen_key: SeenKey::attestation(AttestationKey {
                epoch,
                validator_index: attester,
                prune_before: oldest_epoch,
                after_signature: after_signatures(store, data, block_payload_status),
            }),
        })
    };
    check().unwrap_or_else(Verdict::from)
}

#[cfg(test)]
mod tests;
