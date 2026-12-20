//! [`on_fast_confirmation`]: [`update_fast_confirmation_variables`], then [`get_latest_confirmed`].

use super::ffg::{current_target_justified, no_conflicting_checkpoint, CurrentTarget};
use super::safety::{confirmed_chain_safe, one_confirmed, ExecutionStatus};
use super::store::{
    block, get_ancestor_roots, get_block_epoch, get_block_slot, get_node_for_root,
    is_start_slot_at_epoch, BalanceSources, FastConfirmationStore,
};
use super::sums::Sums;
use crate::handlers::StateProvider;
use crate::store::{get_current_slot, get_current_store_epoch, is_ancestor, Store};
use crate::weights::{get_head, get_voting_source};
use crate::Error;
use consensus_types::gloas::{BeaconBlock, Checkpoint};
use consensus_types::primitives::{Epoch, Hash32, Root};
use state_transition::caches::TransitionCaches;
use state_transition::Preset;

/// `update_fast_confirmation_variables` (FC L813-832).
///
/// Call it one time for each slot, after the attestations of the past slots are applied and
/// before the attestation deadline of the slot (FC L1088-1097).
///
/// # Errors
///
/// Those of [`get_head`]. The two heads then stay as they were, so the previous head of the next call
/// is older than one slot, and it still was the head at the start of an earlier slot. The checkpoints
/// have the values of this slot, because no later slot can take them: so do not call this again in the
/// same slot after an error.
pub fn update_fast_confirmation_variables<E: Preset>(
    store: &Store<E>,
    fcr_store: &mut FastConfirmationStore,
) -> Result<(), Error> {
    let current_slot = get_current_slot(store);
    let next_slot = current_slot.checked_add(1).ok_or(Error::Overflow)?;

    if is_start_slot_at_epoch::<E>(next_slot) {
        fcr_store.previous_epoch_greatest_unrealized_checkpoint =
            store.unrealized_justified_checkpoint().clone();
    }

    if is_start_slot_at_epoch::<E>(current_slot) {
        fcr_store.previous_epoch_observed_justified_checkpoint = fcr_store
            .current_epoch_observed_justified_checkpoint
            .clone();
        fcr_store.current_epoch_observed_justified_checkpoint = fcr_store
            .previous_epoch_greatest_unrealized_checkpoint
            .clone();
    }

    let head = get_head(store)?.root;
    fcr_store.previous_slot_head = fcr_store.current_slot_head;
    fcr_store.current_slot_head = head;
    Ok(())
}

/// `store.blocks[root]` for a block that the store keeps. `None` for one that a prune dropped: it is
/// not the finalized block or a descendant of it.
fn kept_block<E: Preset>(store: &Store<E>, root: Root) -> Result<Option<&BeaconBlock<E>>, Error> {
    match store.block(root) {
        None if !store.is_known_block(root) => Err(Error::UnknownBlock(root)),
        block => Ok(block),
    }
}

/// `store.unrealized_justifications[root]`.
fn unrealized_justification<E: Preset>(store: &Store<E>, root: Root) -> Result<&Checkpoint, Error> {
    store
        .unrealized_justifications
        .get(&root)
        .ok_or(Error::UnknownBlock(root))
}

/// The [`CurrentTarget`] of one call, made when a condition first reads it: it can run
/// `process_slots`.
fn current_target<'t, 's, E: Preset, P: StateProvider<E> + ?Sized>(
    target: &'t mut Option<CurrentTarget<'s, E>>,
    store: &'s Store<E>,
    provider: &P,
) -> Result<&'t CurrentTarget<'s, E>, Error> {
    match target {
        Some(target) => Ok(target),
        none => Ok(none.insert(CurrentTarget::new(store, provider)?)),
    }
}

/// `find_latest_confirmed_descendant` (FC L855-947): the latest confirmed block on the chain from
/// `latest_confirmed_root` to the head.
///
/// `latest_confirmed_root` must be a block of the canonical chain, of the previous or the current
/// epoch.
///
/// # Errors
///
/// Those of [`get_latest_confirmed`].
pub fn find_latest_confirmed_descendant<E: Preset, P: StateProvider<E> + ?Sized>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
    latest_confirmed_root: Root,
) -> Result<Root, Error> {
    latest_confirmed_descendant(
        &mut Sums::new(store, caches),
        fcr_store,
        sources,
        provider,
        execution_status,
        latest_confirmed_root,
    )
}

/// [`find_latest_confirmed_descendant`] with the sums of `sums`.
fn latest_confirmed_descendant<E: Preset, P: StateProvider<E> + ?Sized>(
    sums: &mut Sums<'_, '_, E>,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
    latest_confirmed_root: Root,
) -> Result<Root, Error> {
    let store = sums.store;
    // Those of the current balance source.
    let scores = &mut None;
    let head = get_head(store)?.root;
    let current_epoch = get_current_store_epoch(store);
    let is_epoch_start = is_start_slot_at_epoch::<E>(get_current_slot(store));
    let is_recent = |justified: &Checkpoint, epochs: Epoch| {
        justified.epoch.saturating_add(epochs) >= current_epoch
    };
    let is_head_justified_recent = is_recent(unrealized_justification(store, head)?, 1);
    let mut target = None;
    let mut confirmed_root = latest_confirmed_root;

    // Blocks of the previous epoch. A previous head that a prune dropped is before the finalized
    // block, and then its voting source is too old, or on another branch, and then no block here is
    // on its chain. So it confirms nothing.
    let previous_head = fcr_store.previous_slot_head;
    if get_block_epoch(store, confirmed_root)? + 1 == current_epoch
        && kept_block(store, previous_head)?.is_some()
        && is_recent(&get_voting_source(store, previous_head)?, 2)
        && (is_epoch_start
            || ((is_head_justified_recent
                || is_recent(unrealized_justification(store, previous_head)?, 1))
                && no_conflicting_checkpoint(current_target(&mut target, store, provider)?, sums)?))
    {
        let previous_node = get_node_for_root(previous_head);
        for root in get_ancestor_roots(store, head, confirmed_root)? {
            if get_block_epoch(store, root)? == current_epoch
                || !is_ancestor(store, previous_node, get_node_for_root(root))?
            {
                break;
            }
            let source = sources.current(store, fcr_store, provider)?;
            if !one_confirmed(sums, scores, &source, execution_status, root)? {
                break;
            }
            confirmed_root = root;
        }
    }

    if is_epoch_start || is_head_justified_recent {
        let mut tentative_root = confirmed_root;
        let mut tentative_epoch = get_block_epoch(store, tentative_root)?;
        for root in get_ancestor_roots(store, head, confirmed_root)? {
            let epoch = get_block_epoch(store, root)?;
            // True at most one time: for the first block of the current epoch.
            if epoch > tentative_epoch
                && !current_target_justified(current_target(&mut target, store, provider)?, sums)?
            {
                break;
            }
            let source = sources.current(store, fcr_store, provider)?;
            if !one_confirmed(sums, scores, &source, execution_status, root)? {
                break;
            }
            (tentative_root, tentative_epoch) = (root, epoch);
        }
        // No reorg can remove the block in this epoch or in the next one.
        if tentative_epoch == current_epoch
            || (is_recent(&get_voting_source(store, tentative_root)?, 2)
                && (is_epoch_start
                    || no_conflicting_checkpoint(
                        current_target(&mut target, store, provider)?,
                        sums,
                    )?))
        {
            confirmed_root = tentative_root;
        }
    }
    Ok(confirmed_root)
}

/// `get_latest_confirmed` (FC L976-1029): the latest confirmed block.
///
/// The rule goes back to the finalized block if the confirmed block is older than the previous epoch
/// or not canonical, or if its chain is not safe at the start of an epoch. The same is the result for
/// a confirmed block that a prune dropped. Such a block is on another branch than the finalized
/// block, or before it: the finalized epoch is at least two epochs old, so that block is older than
/// the previous epoch. The spec's store keeps it and gives the same result.
///
/// The spec checks the chain only in the first slot of an epoch. If that call had an error, the check
/// is still owed, and the first call of the epoch without an error runs it. The result is never a block
/// that the rule found from an unchecked one.
///
/// `execution_status` gives the status of a block by its root, for
/// [`is_one_confirmed`](super::safety::is_one_confirmed).
///
/// This does not change `fcr_store`. Only [`on_fast_confirmation`] stores the result.
///
/// # Errors
///
/// Those of [`is_one_confirmed`](super::safety::is_one_confirmed), of
/// [`is_confirmed_chain_safe`](super::safety::is_confirmed_chain_safe) and of the state transition of
/// `provider`. `UnknownBlock` for a confirmed block that the store never had. An error says nothing
/// about a block: the caller must not change its confirmed block.
pub fn get_latest_confirmed<E: Preset, P: StateProvider<E> + ?Sized>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
) -> Result<Root, Error> {
    let mut sums = Sums::new(store, caches);
    let confirmed_root =
        latest_confirmed(&mut sums, fcr_store, sources, provider, execution_status);
    sources.vote_passes += sums.vote_passes();
    confirmed_root
}

/// [`get_latest_confirmed`] with the sums of `sums`.
pub(crate) fn latest_confirmed<E: Preset, P: StateProvider<E> + ?Sized>(
    sums: &mut Sums<'_, '_, E>,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
) -> Result<Root, Error> {
    let store = sums.store;
    let head = get_head(store)?.root;
    let current_epoch = get_current_store_epoch(store);
    let is_epoch_start = is_start_slot_at_epoch::<E>(get_current_slot(store));
    let mut confirmed_root = fcr_store.confirmed_root;

    let is_still_confirmed = match kept_block(store, confirmed_root)? {
        None => false,
        Some(block) => {
            let (head, confirmed) = (get_node_for_root(head), get_node_for_root(confirmed_root));
            E::epoch_at_slot(block.slot) + 1 >= current_epoch
                && is_ancestor(store, head, confirmed)?
                && (!(is_epoch_start || fcr_store.reconfirmed_epoch < Some(current_epoch))
                    || confirmed_chain_safe(
                        sums,
                        fcr_store,
                        sources,
                        provider,
                        execution_status,
                        confirmed_root,
                    )?)
        }
    };
    if !is_still_confirmed {
        confirmed_root = store.finalized_checkpoint.root;
    }

    // Start again from the observed justified block, if it is later. One that a prune dropped is not
    // justified for the head, or it is before the finalized block.
    let observed = &fcr_store.current_epoch_observed_justified_checkpoint;
    if is_epoch_start && observed == unrealized_justification(store, head)? {
        if let Some(observed_block) = kept_block(store, observed.root)? {
            if E::epoch_at_slot(observed_block.slot) + 1 == current_epoch
                && get_block_slot(store, confirmed_root)? < observed_block.slot
            {
                confirmed_root = observed.root;
            }
        }
    }

    if get_block_epoch(store, confirmed_root)? + 1 < current_epoch {
        return Ok(confirmed_root);
    }
    latest_confirmed_descendant(
        sums,
        fcr_store,
        sources,
        provider,
        execution_status,
        confirmed_root,
    )
}

/// `on_fast_confirmation` (FC L1104-1106): [`update_fast_confirmation_variables`], then
/// [`get_latest_confirmed`]. Call it one time for each slot, at the time that
/// [`update_fast_confirmation_variables`] gives.
///
/// # Errors
///
/// Those of the two functions. An error leaves the confirmed block as it was. Do not call this again in
/// the same slot: the variables can have the values of this slot already. The call of the next slot
/// goes on, and it first runs a check of the confirmed chain that an error left owed.
pub fn on_fast_confirmation<E: Preset, P: StateProvider<E> + ?Sized>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    fcr_store: &mut FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
) -> Result<(), Error> {
    update_fast_confirmation_variables(store, fcr_store)?;
    fcr_store.confirmed_root = get_latest_confirmed(
        store,
        caches,
        fcr_store,
        sources,
        provider,
        execution_status,
    )?;
    fcr_store.reconfirmed_epoch = Some(get_current_store_epoch(store));
    Ok(())
}

/// `get_safe_execution_block_hash` (GFC L38-41): the payload that the confirmed block builds on. The
/// payload of the confirmed block itself is not safe yet.
///
/// # Errors
///
/// `UnknownBlock` if the store does not have the confirmed block, or if it forgot the block after a
/// prune. [`get_latest_confirmed`] gives no such block.
pub fn get_safe_execution_block_hash<E: Preset>(
    store: &Store<E>,
    fcr_store: &FastConfirmationStore,
) -> Result<Hash32, Error> {
    let body = &block(store, fcr_store.confirmed_root)?.body;
    Ok(body.signed_execution_payload_bid.message.parent_block_hash)
}
