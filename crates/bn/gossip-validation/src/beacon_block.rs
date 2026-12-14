//! The `beacon_block` topic: `validate_beacon_block_gossip` (L565-669) and
//! `verify_block_body_operation_limits` (L469-501).
//!
//! # The signature is in the middle of the checks
//!
//! The spec checks the proposer signature (L620-626) before seven other checks (L628-666). So
//! [`validate_beacon_block_gossip`] runs each check that needs no BLS against one view of the
//! store, and its [`SeenKey`] carries the result of the checks after the signature.
//! [`Seen::resolve`] gives that result only for a valid signature. Thus a block with an invalid
//! signature is REJECT also if the payload of its parent is not verified, as in the spec.
//!
//! # The state of the parent at the slot of the block
//!
//! The spec runs `process_slots` on the post-state of the parent, and reads two values of the
//! result (L655-666):
//!
//! - the proposer of the slot: [`StoreView::expected_proposer`]. The lookahead of the post-state
//!   has it for a slot in the epoch of the parent or in the next epoch, with no `process_slots`.
//! - `latest_block_hash`: `process_slots` does not change it (`gloas/beacon-chain.md` L1608-1622),
//!   only `process_parent_execution_payload` does (L1830). So the post-state has it.
//!
//! # Deviations
//!
//! Each gives IGNORE, and none gives ACCEPT or REJECT where the spec does not:
//!
//! - A block more than one epoch after its parent is IGNORE
//!   ([`IgnoreReason::NoExpectedProposer`]) if the view gives no proposer for it. Only a block
//!   with a valid signature gets this reason, so a caller can then advance the state with its
//!   own bounds, and validate the block again with a view that has the proposer.
//! - [`Seen`] keeps at most [`MAX_BEACON_BLOCK_SEEN_KEYS`](crate::MAX_BEACON_BLOCK_SEEN_KEYS)
//!   block keys. Past that, which needs days with no finality, the oldest slot goes, and a block
//!   of a removed slot is IGNORE ([`IgnoreReason::BeforeSeenFloor`]). A valid block also removes
//!   the keys up to the finalized slot, and no block of those slots passes the checks.
//! - A store without its head state ([`IgnoreReason::NoHeadState`]) or without an ancestor of the
//!   block ([`IgnoreReason::UnknownAncestor`]) proves nothing against the block.
//!
//! The SSZ types of `consensus_types::gloas` bound the operation and request lists, so a decoded
//! body can break only the deposit limit. A body past another limit fails at deserialization,
//! which the spec allows ("These checks MAY be performed when deserializing").

use crate::execution_payload::{verify_execution_requests_limits, RequestCounts};
use crate::payload_attestation::MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS;
use crate::seen::{Seen, SeenKey};
use crate::verdict::{Failure, IgnoreReason, OperationKind, RejectReason, Verdict};
use crate::StoreView;
use consensus_types::gloas::{BeaconBlock, BeaconBlockBody, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot, ValidatorIndex};
use consensus_types::signing::{
    compute_signing_root, SignatureSet, SignerRef, DOMAIN_BEACON_PROPOSER,
};
use consensus_types::EthSpec;
use ssz_types::typenum::{Unsigned, U0};
use state_transition::accessors::get_domain;
use state_transition::{BlobSchedule, Preset};

/// The lengths of the operation lists that `verify_block_body_operation_limits` bounds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BodyOperationCounts {
    /// `len(body.proposer_slashings)`.
    pub proposer_slashings: usize,
    /// `len(body.attester_slashings)`.
    pub attester_slashings: usize,
    /// `len(body.attestations)`.
    pub attestations: usize,
    /// `len(body.deposits)`.
    pub deposits: usize,
    /// `len(body.voluntary_exits)`.
    pub voluntary_exits: usize,
    /// `len(body.bls_to_execution_changes)`.
    pub bls_to_execution_changes: usize,
    /// `len(body.payload_attestations)`.
    pub payload_attestations: usize,
}

impl BodyOperationCounts {
    /// The counts of `body`.
    pub fn of<E: EthSpec>(body: &BeaconBlockBody<E>) -> Self {
        Self {
            proposer_slashings: body.proposer_slashings.len(),
            attester_slashings: body.attester_slashings.len(),
            attestations: body.attestations.len(),
            deposits: body.deposits.len(),
            voluntary_exits: body.voluntary_exits.len(),
            bls_to_execution_changes: body.bls_to_execution_changes.len(),
            payload_attestations: body.payload_attestations.len(),
        }
    }
}

/// The limits of the lists of a block body (L597-603), in spec order: the operations of the
/// body, then the requests of the parent.
pub fn verify_block_limits<E: EthSpec>(
    operations: &BodyOperationCounts,
    parent_execution_requests: &RequestCounts,
) -> Result<(), RejectReason> {
    verify_block_body_operation_limits::<E>(operations)?;
    verify_execution_requests_limits::<E>(parent_execution_requests)
}

/// `verify_block_body_operation_limits` (L469-501) on the counts of the operations, in spec
/// order.
fn verify_block_body_operation_limits<E: EthSpec>(
    counts: &BodyOperationCounts,
) -> Result<(), RejectReason> {
    use OperationKind as Kind;
    within::<E::MaxProposerSlashings>(Kind::ProposerSlashing, counts.proposer_slashings)?;
    within::<E::MaxAttesterSlashings>(Kind::AttesterSlashing, counts.attester_slashings)?;
    within::<E::MaxAttestations>(Kind::Attestation, counts.attestations)?;
    within::<U0>(Kind::Deposit, counts.deposits)?;
    within::<E::MaxVoluntaryExits>(Kind::VoluntaryExit, counts.voluntary_exits)?;
    within::<E::MaxBlsToExecutionChanges>(
        Kind::BlsToExecutionChange,
        counts.bls_to_execution_changes,
    )?;
    within::<E::MaxPayloadAttestations>(Kind::PayloadAttestation, counts.payload_attestations)
}

fn within<Limit: Unsigned>(kind: OperationKind, count: usize) -> Result<(), RejectReason> {
    let limit = Limit::to_usize();
    if count > limit {
        return Err(RejectReason::TooManyOperations { kind, count, limit });
    }
    Ok(())
}

/// The proposer of `slot` from the lookahead of `state`, a state of that slot or an earlier one:
/// `get_beacon_proposer_index` after `process_slots` to `slot`. The lookahead has the proposers
/// of the epoch of `state` and of the next epoch (`fulu/beacon-chain.md` L481-489). `None` for a
/// later slot, or if the entry is not in the registry, which is a fault of the state.
pub fn lookahead_proposer<E: Preset>(state: &BeaconState<E>, slot: Slot) -> Option<ValidatorIndex> {
    let epoch_start = state.slot - state.slot % E::slots_per_epoch();
    let entry = usize::try_from(slot.checked_sub(epoch_start)?).ok()?;
    let index = *state.proposer_lookahead.get(entry)?;
    usize::try_from(index)
        .is_ok_and(|i| i < state.validators.len())
        .then_some(index)
}

/// `is_future_slot` (`phase0/p2p-interface.md` L362-372). The times are in 128 bits, so no value
/// can overflow.
pub(crate) fn is_future_slot<E, S>(store: &S, slot: Slot, current_time_ms: u64) -> bool
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let slot_time_ms = u128::from(store.genesis_time_ms())
        + u128::from(slot) * u128::from(store.slot_duration_ms().get());
    u128::from(current_time_ms) + u128::from(MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS) < slot_time_ms
}

/// `validate_beacon_block_gossip` (L565-669) up to the result of the signature check.
///
/// It runs the checks before the signature in spec order, and gives the first that fails. If each
/// passes, it gives [`Verdict::Pending`] with the set of the proposer signature and the key of
/// the block, which carries the first failure of the checks after the signature (see the module
/// documentation). The caller must verify the set and give the result to [`Seen::resolve`].
///
/// The registry check, the domain of the signature and the key of the signer are of the head
/// state ([`StoreView::head_state`]).
///
/// `blob_schedule` is the config function `get_blob_parameters`.
pub fn validate_beacon_block_gossip<E, S>(
    seen: &Seen,
    store: &S,
    signed_beacon_block: &SignedBeaconBlock<E>,
    current_time_ms: u64,
    blob_schedule: &dyn BlobSchedule,
) -> Verdict
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let block = &signed_beacon_block.message;
    // `compute_start_slot_at_epoch`, saturating: an epoch past the last slot ignores each block,
    // never accepts one.
    let finalized_slot = E::start_slot_at_epoch(store.finalized_checkpoint().epoch);
    let parent = match before_parent_checks(seen, store, block, current_time_ms, finalized_slot)
        .and_then(|()| seen_parent(store, block.parent_root))
    {
        Ok(parent) => parent,
        Err(failure) => return failure.into(),
    };
    let Some(state) = store.head_state() else {
        return Verdict::Ignore(IgnoreReason::NoHeadState);
    };
    let in_registry =
        usize::try_from(block.proposer_index).is_ok_and(|i| i < state.validators.len());
    if !in_registry {
        return Verdict::Reject(RejectReason::UnknownValidator(block.proposer_index));
    }
    let epoch = E::epoch_at_slot(block.slot);
    let domain = get_domain(state, DOMAIN_BEACON_PROPOSER, Some(epoch));
    let set = SignatureSet::single(
        SignerRef::Validator(block.proposer_index),
        compute_signing_root(block, domain),
        signed_beacon_block.signature,
    );
    Verdict::Pending {
        bls_sets: vec![set],
        seen_key: SeenKey::beacon_block(
            block.slot,
            block.proposer_index,
            finalized_slot,
            after_signature(store, block, parent, finalized_slot, blob_schedule),
        ),
    }
}

/// The checks of L580-603.
fn before_parent_checks<E, S>(
    seen: &Seen,
    store: &S,
    block: &BeaconBlock<E>,
    current_time_ms: u64,
    finalized_slot: Slot,
) -> Result<(), Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let slot = block.slot;
    let proposer_index = block.proposer_index;
    if seen.has_beacon_block(slot, proposer_index) {
        return Err(IgnoreReason::BeaconBlockAlreadySeen {
            slot,
            proposer_index,
        }
        .into());
    }
    if is_future_slot(store, slot, current_time_ms) {
        return Err(IgnoreReason::FutureSlot(slot).into());
    }
    if slot <= finalized_slot {
        return Err(IgnoreReason::NotAfterFinalizedSlot {
            slot,
            finalized_slot,
        }
        .into());
    }
    // Not a spec check: `Seen` keeps no slot before its floor, so it cannot tell a duplicate
    // there.
    let floor = seen.min_beacon_block_slot();
    if slot < floor {
        return Err(IgnoreReason::BeforeSeenFloor { slot, floor }.into());
    }
    verify_block_limits::<E>(
        &BodyOperationCounts::of(&block.body),
        &RequestCounts::of(&block.body.parent_execution_requests),
    )?;
    Ok(())
}

/// The block and the post-state of a parent (L605-612).
type Parent<'a, E> = (&'a BeaconBlock<E>, &'a BeaconState<E>);

fn seen_parent<E, S>(store: &S, root: Root) -> Result<Parent<'_, E>, Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let parent = store.block(root).ok_or(IgnoreReason::UnknownParent(root))?;
    let state = store
        .block_state(root)
        .ok_or(RejectReason::ParentNotValid(root))?;
    Ok((parent, state))
}

/// The checks after the signature (L628-666), in spec order.
fn after_signature<E, S>(
    store: &S,
    block: &BeaconBlock<E>,
    (parent, parent_state): Parent<'_, E>,
    finalized_slot: Slot,
    blob_schedule: &dyn BlobSchedule,
) -> Result<(), Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let bid = &block.body.signed_execution_payload_bid.message;
    // `is_parent_node_full` (`gloas/fork-choice.md` L368-379).
    let parent_bid = &parent.body.signed_execution_payload_bid.message;
    let parent_is_full = bid.parent_block_hash == parent_bid.block_hash;
    if parent_is_full && !store.is_payload_verified(block.parent_root) {
        return Err(IgnoreReason::ParentPayloadNotVerified(block.parent_root).into());
    }
    if block.slot <= parent.slot {
        return Err(RejectReason::NotAfterParent {
            block: block.slot,
            parent: parent.slot,
        }
        .into());
    }
    let finalized = store.finalized_checkpoint().root;
    let checkpoint_block = checkpoint_block(store, block.parent_root, finalized, finalized_slot)?;
    if checkpoint_block != finalized {
        return Err(RejectReason::NotFinalizedDescendant {
            finalized,
            checkpoint_block,
        }
        .into());
    }
    let limit = blob_schedule.max_blobs_per_block(E::epoch_at_slot(block.slot));
    let count = bid.blob_kzg_commitments.len();
    if count as u64 > limit {
        return Err(RejectReason::TooManyBlobCommitments { count, limit }.into());
    }
    if bid.parent_block_root != block.parent_root {
        return Err(RejectReason::BidParentRootMismatch {
            bid: bid.parent_block_root,
            block: block.parent_root,
        }
        .into());
    }
    let expected = store
        .expected_proposer(block.parent_root, block.slot)
        .ok_or(IgnoreReason::NoExpectedProposer {
            parent_root: block.parent_root,
            slot: block.slot,
        })?;
    if block.proposer_index != expected {
        return Err(RejectReason::UnexpectedProposer {
            block: block.proposer_index,
            expected,
        }
        .into());
    }
    if !parent_is_full && bid.parent_block_hash != parent_state.latest_block_hash {
        return Err(RejectReason::BidParentHashMismatch {
            bid: bid.parent_block_hash,
            expected: parent_state.latest_block_hash,
        }
        .into());
    }
    Ok(())
}

/// `get_checkpoint_block(store, root, finalized_epoch)` (`gloas/fork-choice.md` L421-428), where
/// `finalized_slot` is the first slot of that epoch. It reads [`StoreView::block`], so it also
/// walks the blocks that a prune dropped and the store retains: such a block does not descend
/// from the finalized block.
///
/// The walk stops at the block `finalized` also if its slot is after `finalized_slot`. That is
/// the anchor of a checkpoint sync, and the store has no block below it, as in
/// [`fork_choice::get_ancestor`].
pub(crate) fn checkpoint_block<E, S>(
    store: &S,
    mut root: Root,
    finalized: Root,
    finalized_slot: Slot,
) -> Result<Root, IgnoreReason>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    while root != finalized {
        let block = store
            .block(root)
            .ok_or(IgnoreReason::UnknownAncestor(root))?;
        if block.slot <= finalized_slot {
            break;
        }
        root = block.parent_root;
    }
    Ok(root)
}
