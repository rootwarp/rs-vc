//! The fast confirmation rule (`specs/phase0/fast-confirmation.md` at consensus-specs
//! v1.7.0-beta.4, with the changes of `specs/gloas/fast-confirmation.md`), ported function by
//! function.
//!
//! - [`store`]: [`FastConfirmationStore`], [`get_fast_confirmation_store`], the misc helpers and
//!   the state helpers.
//! - [`support`]: the support of a node between two slots, and the weight that an adversary can have
//!   in the committees of those slots.
//! - [`safety`]: the safety threshold of a block, and whether a block or the confirmed chain is safe.
//! - [`ffg`]: whether the checkpoint of the current epoch, or one that conflicts with it, can be
//!   justified.
//! - [`update`]: [`on_fast_confirmation`], which moves [`FastConfirmationStore::confirmed_root`] one
//!   time for each slot, and [`get_safe_execution_block_hash`].
//! - [`restart`]: [`FastConfirmation`], the rule of a node that can restart.
//!
//! The private module `sums` has the sums over the votes and over the committees for one call of the
//! rule. A public helper of [`support`], [`safety`] and [`ffg`] for one block uses the sums of the spec,
//! which read each latest message again. [`crate::literal::get_latest_confirmed`] does that for the
//! whole rule, and the tests compare the two.
//!
//! The spec's `FastConfirmationStore` holds a reference to the fork choice `Store`. Here the
//! caller owns both, and each function takes the [`Store`](crate::Store) as an argument.
//!
//! Each ported function cites its spec lines: FC `phase0/fast-confirmation.md`, GFC
//! `gloas/fast-confirmation.md`.

pub mod ffg;
pub mod restart;
pub mod safety;
pub mod store;
pub(crate) mod sums;
pub mod support;
pub mod update;

pub use ffg::{
    compute_honest_ffg_support_for_current_target, get_current_target_score,
    will_current_target_be_justified, will_no_conflicting_checkpoint_be_justified, CurrentTarget,
};
pub use restart::{
    block_should_be_finalized, get_restart_resilient_confirmed_root, FastConfirmation, FcrState,
};
pub use safety::{
    compute_empty_slot_support_discount, compute_safety_threshold, get_support_discount,
    is_confirmed_chain_safe, is_one_confirmed, ExecutionStatus,
};
pub use store::{
    get_ancestor_roots, get_block_epoch, get_block_slot, get_checkpoint_for_block,
    get_current_balance_source, get_current_target, get_fast_confirmation_store, get_node_for_root,
    get_previous_balance_source, get_pulled_up_head_state, get_slot_committee,
    is_start_slot_at_epoch, BalanceSource, BalanceSources, FastConfirmationStore,
};
pub use support::{
    adjust_committee_weight_estimate_to_ensure_safety, compute_adversarial_weight,
    estimate_committee_weight_between_slots, get_adversarial_weight, get_equivocation_score,
    get_node_support_between_slots, is_full_validator_set_covered,
};
pub use update::{
    find_latest_confirmed_descendant, get_latest_confirmed, get_safe_execution_block_hash,
    on_fast_confirmation, update_fast_confirmation_variables,
};

/// `COMMITTEE_WEIGHT_ESTIMATION_ADJUSTMENT_FACTOR` (FC L75), per mille.
pub const COMMITTEE_WEIGHT_ESTIMATION_ADJUSTMENT_FACTOR: u64 = 5;
/// `CONFIRMATION_BYZANTINE_THRESHOLD` (FC L81, `configs/{minimal,mainnet}.yaml`, 25 in both), in
/// percent. 25 is also its maximum. A network config can leave it out
/// ([`crate::optional_config_values`]).
pub const CONFIRMATION_BYZANTINE_THRESHOLD: u64 = 25;
