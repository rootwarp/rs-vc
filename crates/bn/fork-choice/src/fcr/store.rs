//! [`FastConfirmationStore`], its start value, the misc helpers and the state helpers.

use crate::handlers::{target_checkpoint_state, StateProvider};
use crate::store::{
    compute_slots_since_epoch_start, compute_start_slot_at_epoch, get_current_store_epoch,
    ForkChoiceNode, PayloadStatus, Store,
};
use crate::weights::{committee_fraction, get_head};
use crate::{Error, PROPOSER_SCORE_BOOST};
use consensus_types::gloas::{BeaconBlock, BeaconState, Checkpoint};
use consensus_types::primitives::{Epoch, Gwei, Root, Slot, ValidatorIndex};
use state_transition::accessors::{get_current_epoch, is_active_validator};
use state_transition::caches::CommitteeCache;
use state_transition::preset::EFFECTIVE_BALANCE_INCREMENT;
use state_transition::{Preset, StfError};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

/// `FastConfirmationStore` (FC L105-113) without its `store` field: each function takes the
/// fork choice [`Store`] as an argument.
#[derive(Debug, Clone, PartialEq)]
pub struct FastConfirmationStore {
    pub(crate) confirmed_root: Root,
    pub(crate) previous_epoch_observed_justified_checkpoint: Checkpoint,
    pub(crate) current_epoch_observed_justified_checkpoint: Checkpoint,
    pub(crate) previous_epoch_greatest_unrealized_checkpoint: Checkpoint,
    pub(crate) previous_slot_head: Root,
    pub(crate) current_slot_head: Root,
    /// The last epoch whose reconfirmation is done: `is_confirmed_chain_safe` was true for
    /// `confirmed_root`, or the rule went back to the finalized block. The spec does not have this
    /// field, because its check at the start of an epoch always has a result. Here the check is still
    /// owed while this is before the current epoch, and `confirmed_root` does not advance. `None` after a
    /// restart put a stored root into `confirmed_root`: no epoch of this run has the check, also not
    /// epoch 0.
    pub(crate) reconfirmed_epoch: Option<Epoch>,
}

impl FastConfirmationStore {
    /// The root of the most recent confirmed block.
    pub fn confirmed_root(&self) -> Root {
        self.confirmed_root
    }

    /// The justified checkpoint that all honest nodes had at the start of the previous epoch, if
    /// the network was synchronous.
    pub fn previous_epoch_observed_justified_checkpoint(&self) -> &Checkpoint {
        &self.previous_epoch_observed_justified_checkpoint
    }

    /// The justified checkpoint that all honest nodes had at the start of the current epoch, if
    /// the network was synchronous.
    pub fn current_epoch_observed_justified_checkpoint(&self) -> &Checkpoint {
        &self.current_epoch_observed_justified_checkpoint
    }

    /// The greatest unrealized justified checkpoint of the local view at the start of the last
    /// slot of the previous epoch.
    pub fn previous_epoch_greatest_unrealized_checkpoint(&self) -> &Checkpoint {
        &self.previous_epoch_greatest_unrealized_checkpoint
    }

    /// The head at the start of the previous slot.
    pub fn previous_slot_head(&self) -> Root {
        self.previous_slot_head
    }

    /// The head at the start of the current slot.
    pub fn current_slot_head(&self) -> Root {
        self.current_slot_head
    }
}

/// `get_fast_confirmation_store` (FC L127-136). Make it together with the fork choice store.
pub fn get_fast_confirmation_store<E: Preset>(store: &Store<E>) -> FastConfirmationStore {
    let finalized = store.finalized_checkpoint();
    FastConfirmationStore {
        confirmed_root: finalized.root,
        previous_epoch_observed_justified_checkpoint: finalized.clone(),
        current_epoch_observed_justified_checkpoint: finalized.clone(),
        previous_epoch_greatest_unrealized_checkpoint: finalized.clone(),
        previous_slot_head: finalized.root,
        current_slot_head: finalized.root,
        reconfirmed_epoch: Some(get_current_store_epoch(store)),
    }
}

/// `get_node_for_root` (GFC L26-28): the PENDING node of the block.
pub fn get_node_for_root(block_root: Root) -> ForkChoiceNode {
    ForkChoiceNode::new(block_root, PayloadStatus::Pending)
}

/// `store.blocks[root]` as the spec's store has it. A confirmed or an observed block can be
/// below a new finalized block, and a prune then drops it.
pub(super) fn block<E: Preset>(store: &Store<E>, root: Root) -> Result<&BeaconBlock<E>, Error> {
    store
        .block_or_dropped(root)
        .ok_or(Error::UnknownBlock(root))
}

/// `get_block_slot` (FC L151-155).
pub fn get_block_slot<E: Preset>(store: &Store<E>, block_root: Root) -> Result<Slot, Error> {
    Ok(block(store, block_root)?.slot)
}

/// `get_block_epoch` (FC L161-165).
pub fn get_block_epoch<E: Preset>(store: &Store<E>, block_root: Root) -> Result<Epoch, Error> {
    Ok(E::epoch_at_slot(get_block_slot(store, block_root)?))
}

/// `get_checkpoint_for_block` (FC L171-175): the checkpoint of `epoch` in the chain of the block.
///
/// [`crate::get_checkpoint_block`] stops at the finalized block after a prune. This walk also
/// reads the dropped blocks, as the spec's store has them. It fails with [`Error::UnknownBlock`]
/// where the store does not have the parent: below the anchor of a checkpoint sync, where the spec
/// fails too, and at a dropped block that the store forgot.
pub fn get_checkpoint_for_block<E: Preset>(
    store: &Store<E>,
    block_root: Root,
    epoch: Epoch,
) -> Result<Checkpoint, Error> {
    let epoch_first_slot = compute_start_slot_at_epoch::<E>(epoch)?;
    let mut root = block_root;
    let mut ancestor = block(store, root)?;
    while ancestor.slot > epoch_first_slot {
        root = ancestor.parent_root;
        ancestor = block(store, root)?;
    }
    Ok(Checkpoint { epoch, root })
}

/// `get_current_target` (FC L181-187): the checkpoint of the current epoch in the chain of the
/// head.
pub fn get_current_target<E: Preset>(store: &Store<E>) -> Result<Checkpoint, Error> {
    let head = get_head(store)?.root;
    get_checkpoint_for_block(store, head, get_current_store_epoch(store))
}

/// `is_start_slot_at_epoch` (FC L193-197).
pub fn is_start_slot_at_epoch<E: Preset>(slot: Slot) -> bool {
    compute_slots_since_epoch_start::<E>(slot) == 0
}

/// `get_ancestor_roots` (FC L203-218): the chain from the child of `terminal_root` to
/// `block_root`, oldest first. Empty if `terminal_root` is not an earlier block of that chain.
pub fn get_ancestor_roots<E: Preset>(
    store: &Store<E>,
    block_root: Root,
    terminal_root: Root,
) -> Result<Vec<Root>, Error> {
    let terminal_slot = get_block_slot(store, terminal_root)?;
    let mut ancestor_roots = Vec::new();
    let mut root = block_root;
    let mut ancestor = block(store, root)?;
    while ancestor.slot > terminal_slot {
        ancestor_roots.push(root);
        root = ancestor.parent_root;
        if root == terminal_root {
            ancestor_roots.reverse();
            return Ok(ancestor_roots);
        }
        ancestor = block(store, root)?;
    }
    Ok(Vec::new())
}

/// `get_slot_committee` (FC L235-245): the members of each committee of `slot`, from the state
/// of the head.
///
/// Each call shuffles the registry for the epoch of `slot`. The functions of
/// [`support`](super::support) read the same committees from kept ones.
pub fn get_slot_committee<E: Preset>(
    store: &Store<E>,
    slot: Slot,
) -> Result<BTreeSet<ValidatorIndex>, Error> {
    let shuffling_source = store.get_block_state(get_head(store)?.root)?;
    let committees =
        CommitteeCache::new(shuffling_source, E::epoch_at_slot(slot)).map_err(Error::Stf)?;
    let mut participants = BTreeSet::new();
    for index in 0..committees.committees_per_slot() {
        participants.extend(committees.committee(slot, index).map_err(Error::Stf)?);
    }
    Ok(participants)
}

/// `get_pulled_up_head_state` (FC L251-262): the state of the head, advanced to the first slot of
/// the current epoch if it is of an earlier epoch.
pub fn get_pulled_up_head_state<'s, E: Preset, P: StateProvider<E> + ?Sized>(
    store: &'s Store<E>,
    provider: &P,
) -> Result<Cow<'s, BeaconState<E>>, Error> {
    let head_state = store.get_block_state(get_head(store)?.root)?;
    let epoch = get_current_store_epoch(store);
    if get_current_epoch(head_state) >= epoch {
        return Ok(Cow::Borrowed(head_state));
    }
    let mut pulled_up_state = head_state.clone();
    provider
        .process_slots(
            &mut pulled_up_state,
            compute_start_slot_at_epoch::<E>(epoch)?,
        )
        .map_err(Error::StateTransition)?;
    Ok(Cow::Owned(pulled_up_state))
}

/// `get_previous_balance_source` (FC L273-275).
///
/// A prune drops the checkpoint states before the finalized checkpoint, which the spec's store
/// keeps. The state is then made again from the block, which the store retains for that time.
pub fn get_previous_balance_source<'s, E: Preset, P: StateProvider<E> + ?Sized>(
    store: &'s Store<E>,
    fcr_store: &FastConfirmationStore,
    provider: &P,
) -> Result<Cow<'s, BeaconState<E>>, Error> {
    let checkpoint = &fcr_store.previous_epoch_observed_justified_checkpoint;
    checkpoint_state(store, checkpoint, provider)
}

/// `get_current_balance_source` (FC L281-283). See [`get_previous_balance_source`] for a state
/// that a prune dropped.
pub fn get_current_balance_source<'s, E: Preset, P: StateProvider<E> + ?Sized>(
    store: &'s Store<E>,
    fcr_store: &FastConfirmationStore,
    provider: &P,
) -> Result<Cow<'s, BeaconState<E>>, Error> {
    let checkpoint = &fcr_store.current_epoch_observed_justified_checkpoint;
    checkpoint_state(store, checkpoint, provider)
}

/// The balances of the registry of a state: the sums that a threshold needs for each block, and the
/// balance of each vote.
#[derive(Debug)]
pub(super) struct Balances {
    /// By validator: the effective balance, or zero if it is not active.
    of: Vec<Gwei>,
    /// By validator.
    is_slashed: Vec<bool>,
    /// The effective balances of the active validators.
    active: Gwei,
    /// The same without the slashed ones.
    unslashed: Gwei,
}

impl Balances {
    /// One pass over the registry of `state`.
    pub(super) fn new<E: Preset>(state: &BeaconState<E>) -> Result<Self, Error> {
        let epoch = get_current_epoch(state);
        let (mut active, mut slashed): (Gwei, Gwei) = (0, 0);
        let mut of = Vec::with_capacity(state.validators.len());
        let mut is_slashed = Vec::with_capacity(state.validators.len());
        for validator in state.validators.iter() {
            let balance = if is_active_validator(validator, epoch) {
                validator.effective_balance
            } else {
                0
            };
            active = active.checked_add(balance).ok_or(Error::Overflow)?;
            if validator.slashed {
                slashed = slashed.checked_add(balance).ok_or(Error::Overflow)?;
            }
            of.push(balance);
            is_slashed.push(validator.slashed);
        }
        let unslashed = active.checked_sub(slashed).ok_or(Error::Overflow)?;
        Ok(Self {
            of,
            is_slashed,
            active,
            unslashed,
        })
    }
}

/// A state that gives the balances, with the total balances of its registry. Each threshold reads
/// the totals, and the spec sums the registry again for each of them. They are always those of the
/// state, because nothing can change the state while this borrows it.
#[derive(Debug)]
pub struct BalanceSource<'s, E: Preset> {
    state: &'s BeaconState<E>,
    balances: Arc<Balances>,
}

impl<'s, E: Preset> BalanceSource<'s, E> {
    /// Reads the registry of `state` one time.
    ///
    /// # Errors
    ///
    /// [`Error::Overflow`] if the sum of the balances is not a `u64`.
    pub fn new(state: &'s BeaconState<E>) -> Result<Self, Error> {
        Ok(Self::with(state, Arc::new(Balances::new(state)?)))
    }

    /// `balances` must be those of `state`.
    pub(super) fn with(state: &'s BeaconState<E>, balances: Arc<Balances>) -> Self {
        Self { state, balances }
    }

    /// The weight of the vote of each validator, by index: the effective balance, or zero if it is not
    /// active or is slashed.
    pub(super) fn vote_weights(&self) -> impl Iterator<Item = Gwei> + '_ {
        let Balances { of, is_slashed, .. } = &*self.balances;
        of.iter()
            .zip(is_slashed)
            .map(|(balance, is_slashed)| if *is_slashed { 0 } else { *balance })
    }

    /// The effective balance of the validator, or zero if it is not active, and whether it is slashed.
    /// An index that the registry does not have is an error.
    pub(super) fn active_balance(&self, index: ValidatorIndex) -> Result<(Gwei, bool), Error> {
        let Balances { of, is_slashed, .. } = &*self.balances;
        usize::try_from(index)
            .ok()
            .and_then(|i| Some((*of.get(i)?, *is_slashed.get(i)?)))
            .ok_or(Error::Stf(StfError::UnknownValidator(index)))
    }

    /// The state.
    pub fn state(&self) -> &'s BeaconState<E> {
        self.state
    }

    /// `get_total_active_balance(state)`.
    pub fn total_active_balance(&self) -> Gwei {
        self.balances.active.max(EFFECTIVE_BALANCE_INCREMENT)
    }

    /// `compute_proposer_score(state)`.
    pub fn proposer_score(&self) -> Result<Gwei, Error> {
        let total = self.balances.unslashed.max(EFFECTIVE_BALANCE_INCREMENT);
        committee_fraction::<E>(total, PROPOSER_SCORE_BOOST)
    }
}

/// The balance sources for a caller that reads them many times, with their total balances.
///
/// [`get_previous_balance_source`] and [`get_current_balance_source`] make a state that a prune
/// dropped again on each call. This keeps such a state, and the totals of each source. An entry
/// leaves when its checkpoint is no longer one of the two observed checkpoints, so there are at most
/// two. Use one for each fork choice store.
#[derive(Debug, Clone)]
pub struct BalanceSources<E: Preset> {
    kept: Vec<KeptSource<E>>,
    scans: usize,
    pub(super) vote_passes: usize,
}

#[derive(Debug, Clone)]
struct KeptSource<E: Preset> {
    checkpoint: Checkpoint,
    /// The state, if a prune dropped it from the store.
    made: Option<BeaconState<E>>,
    balances: Option<Arc<Balances>>,
}

impl<E: Preset> Default for BalanceSources<E> {
    fn default() -> Self {
        Self {
            kept: Vec::new(),
            scans: 0,
            vote_passes: 0,
        }
    }
}

impl<E: Preset> BalanceSources<E> {
    /// The number of checkpoints that it keeps an entry for.
    pub fn kept(&self) -> usize {
        self.kept.len()
    }

    /// The number of states that it keeps.
    pub fn made(&self) -> usize {
        self.kept.iter().filter(|kept| kept.made.is_some()).count()
    }

    /// The number of times that it read a registry for the total balances.
    pub fn scans(&self) -> usize {
        self.scans
    }

    /// The number of times that [`get_latest_confirmed`](super::get_latest_confirmed) read the latest
    /// messages for the support of its blocks: at most one time for each call.
    pub fn vote_passes(&self) -> usize {
        self.vote_passes
    }

    /// [`get_previous_balance_source`].
    pub fn previous<'s, P: StateProvider<E> + ?Sized>(
        &'s mut self,
        store: &'s Store<E>,
        fcr_store: &FastConfirmationStore,
        provider: &P,
    ) -> Result<BalanceSource<'s, E>, Error> {
        let checkpoint = &fcr_store.previous_epoch_observed_justified_checkpoint;
        self.source(store, fcr_store, checkpoint, provider)
    }

    /// [`get_current_balance_source`].
    pub fn current<'s, P: StateProvider<E> + ?Sized>(
        &'s mut self,
        store: &'s Store<E>,
        fcr_store: &FastConfirmationStore,
        provider: &P,
    ) -> Result<BalanceSource<'s, E>, Error> {
        let checkpoint = &fcr_store.current_epoch_observed_justified_checkpoint;
        self.source(store, fcr_store, checkpoint, provider)
    }

    fn source<'s, P: StateProvider<E> + ?Sized>(
        &'s mut self,
        store: &'s Store<E>,
        fcr_store: &FastConfirmationStore,
        checkpoint: &Checkpoint,
        provider: &P,
    ) -> Result<BalanceSource<'s, E>, Error> {
        self.kept.retain(|kept| {
            kept.checkpoint == fcr_store.previous_epoch_observed_justified_checkpoint
                || kept.checkpoint == fcr_store.current_epoch_observed_justified_checkpoint
        });
        let at = match self.kept.iter().position(|k| k.checkpoint == *checkpoint) {
            Some(at) => at,
            None => {
                self.kept.push(KeptSource {
                    checkpoint: checkpoint.clone(),
                    made: None,
                    balances: None,
                });
                self.kept.len() - 1
            }
        };
        let KeptSource { made, balances, .. } = &mut self.kept[at];
        let state = match (store.checkpoint_state(checkpoint), made) {
            (Some(state), _) => state,
            (None, Some(made)) => made,
            (None, made) => {
                made.insert(checkpoint_state(store, checkpoint, provider)?.into_owned())
            }
        };
        let balances = match balances {
            Some(balances) => balances,
            None => {
                self.scans += 1;
                balances.insert(Arc::new(Balances::new(state)?))
            }
        };
        Ok(BalanceSource::with(state, Arc::clone(balances)))
    }
}

/// `store.checkpoint_states[checkpoint]` as the spec's store has it.
fn checkpoint_state<'s, E: Preset, P: StateProvider<E> + ?Sized>(
    store: &'s Store<E>,
    checkpoint: &Checkpoint,
    provider: &P,
) -> Result<Cow<'s, BeaconState<E>>, Error> {
    if let Some(state) = store.checkpoint_state(checkpoint) {
        return Ok(Cow::Borrowed(state));
    }
    target_checkpoint_state(store, provider, checkpoint)?
        .map(Cow::Owned)
        .ok_or(Error::MissingCheckpointState {
            epoch: checkpoint.epoch,
            root: checkpoint.root,
        })
}
