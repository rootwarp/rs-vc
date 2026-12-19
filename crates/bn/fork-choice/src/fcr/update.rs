//! [`update_fast_confirmation_variables`].

use super::store::{is_start_slot_at_epoch, FastConfirmationStore};
use crate::store::{get_current_slot, Store};
use crate::weights::get_head;
use crate::Error;
use state_transition::Preset;

/// `update_fast_confirmation_variables` (FC L813-832).
///
/// Call it one time for each slot, after the attestations of the past slots are applied and
/// before the attestation deadline of the slot (FC L1088-1097). A failed call leaves `fcr_store`
/// as it was.
pub fn update_fast_confirmation_variables<E: Preset>(
    store: &Store<E>,
    fcr_store: &mut FastConfirmationStore,
) -> Result<(), Error> {
    let head = get_head(store)?.root;
    let current_slot = get_current_slot(store);
    let next_slot = current_slot.checked_add(1).ok_or(Error::Overflow)?;

    fcr_store.previous_slot_head = fcr_store.current_slot_head;
    fcr_store.current_slot_head = head;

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
    Ok(())
}
