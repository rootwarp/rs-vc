//! The spec-literal path of the weight queries and of the fast confirmation rule: the oracle of the
//! differential tests of the vote index (`tests/differential.rs`, and the `fork_choice` vectors of
//! `spec-tests`) and of the rule (`fcr::sums`).
//!
//! Each function reads each latest message for each node, with or without the feature `fc-index`,
//! and gives the result of the function of the same name in the crate root. At the size of a large
//! network one call takes minutes, so a service does not call this module.

use crate::fcr::sums::Sums;
use crate::fcr::update::latest_confirmed;
use crate::fcr::{BalanceSources, ExecutionStatus, FastConfirmationStore};
use crate::handlers::StateProvider;
use crate::proposer_head::proposer_head;
use crate::weights::{head, weight, Weigh};
use crate::{Error, ForkChoiceNode, Store};
use consensus_types::primitives::{Gwei, Root, Slot};
use state_transition::caches::TransitionCaches;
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

/// [`crate::fcr::get_latest_confirmed`] with the functions of the spec for each sum over the votes and
/// over the committees.
pub fn get_latest_confirmed<E: Preset, P: StateProvider<E> + ?Sized>(
    store: &Store<E>,
    caches: &mut TransitionCaches,
    fcr_store: &FastConfirmationStore,
    sources: &mut BalanceSources<E>,
    provider: &P,
    execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
) -> Result<Root, Error> {
    let sums = &mut Sums::literal(store, caches);
    latest_confirmed(sums, fcr_store, sources, provider, execution_status)
}
