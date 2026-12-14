//! The spec-literal path of the weight queries: the oracle of the differential tests of the vote
//! index (`tests/differential.rs`, and the `fork_choice` vectors of `spec-tests`).
//!
//! Each function reads each latest message for each node, with or without the feature `fc-index`,
//! and gives the result of the function of the same name in the crate root. At the size of a large
//! network one call takes minutes, so a service does not call this module.

use crate::proposer_head::proposer_head;
use crate::weights::{head, weight, Weigh};
use crate::{Error, ForkChoiceNode, Store};
use consensus_types::primitives::{Gwei, Slot};
use state_transition::Preset;

/// [`crate::get_head`].
pub fn get_head<E: Preset>(store: &Store<E>) -> Result<ForkChoiceNode, Error> {
    head(store, Weigh::literal())
}

/// [`crate::get_weight`].
pub fn get_weight<E: Preset>(store: &Store<E>, node: &ForkChoiceNode) -> Result<Gwei, Error> {
    weight(store, node, &mut Weigh::literal())
}

/// [`crate::get_proposer_head`].
pub fn get_proposer_head<E: Preset>(
    store: &Store<E>,
    head_node: &ForkChoiceNode,
    slot: Slot,
) -> Result<ForkChoiceNode, Error> {
    proposer_head(store, head_node, slot, Weigh::literal())
}
