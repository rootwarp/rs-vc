//! The fast confirmation rule after a restart of the node, or after slots without an update: the
//! confirmed block of before the restart, and when a caller can use the rule again
//! ([`FastConfirmation`]).
//!
//! The variables of the rule are not on the disk, so the rule starts again from the finalized block.
//! Until its first full update, and until the chain of a restored block is checked, it gives no
//! confirmed block. The caller then uses the justified block.
//!
//! # An error at the start of an epoch
//!
//! The first update of an epoch checks the confirmed chain again. If it has an error, the check is owed,
//! and an update of a later slot runs it. Until then the confirmed block is not the safe one
//! ([`FastConfirmation::safe_root`]). An error in another slot leaves it the safe one.
//!
//! # A slot without an update
//!
//! The last and the first slot of an epoch move the checkpoints of the rule, and with them the balances.
//! If one of these two slots has no update, the checkpoints are those of an epoch before. So the rule
//! starts again from the finalized block. It gives a confirmed block again when the checkpoints of the
//! current and of the previous epoch both come from such updates: one in the last slot of an epoch, and
//! those in the first slots of the two epochs after it. An update of a node that is not synced does not
//! count, because its votes are old.
//!
//! A start of the node is different, as in the spec: the checkpoints are the finalized one of the first
//! update that is synced, and nothing has to fill them.
//!
//! Another slot without an update does no harm. Only the two heads move in such a slot, and the check of
//! the confirmed chain is not due in it. The next update has an older head as the head of the slot before.
//! The rule needs of that head only that each honest node has it at the start of the current slot. An
//! older one came earlier, so that is true for it too.

use super::safety::ExecutionStatus;
use super::store::{
    get_block_slot, get_fast_confirmation_store, get_node_for_root, is_start_slot_at_epoch,
    BalanceSources, FastConfirmationStore,
};
use super::update::on_fast_confirmation;
use crate::handlers::StateProvider;
use crate::store::{compute_start_slot_at_epoch, get_current_slot, is_ancestor, Store};
use crate::weights::get_head;
use crate::Error;
use consensus_types::primitives::{Root, Slot};
use state_transition::caches::TransitionCaches;
use state_transition::Preset;

/// `block_should_be_finalized` (FC L1042-1046): whether the first checkpoint at or after the block had
/// the two epochs that finality takes.
///
/// # Errors
///
/// `UnknownBlock` if the store does not have the block.
pub fn block_should_be_finalized<E: Preset>(
    store: &Store<E>,
    block_root: Root,
) -> Result<bool, Error> {
    let last_slot = get_block_slot(store, block_root)?
        .checked_add(E::slots_per_epoch() - 1)
        .ok_or(Error::Overflow)?;
    let finality_epoch = E::epoch_at_slot(last_slot)
        .checked_add(2)
        .ok_or(Error::Overflow)?;
    Ok(compute_start_slot_at_epoch::<E>(finality_epoch)? <= get_current_slot(store))
}

/// `get_restart_resilient_confirmed_root` (FC L1049-1070): `root_before_restart` if it is later than
/// the confirmed block, canonical, and too new to be finalized. Else the confirmed block.
///
/// Call it once the node is synced and [`on_fast_confirmation`] was called.
///
/// The spec's store has each block. Here a stored root can be of a block that the store does not keep:
/// one that a prune dropped, which is not canonical or not after the finalized block, or one that
/// never came back after the restart. The result is then the confirmed block too.
///
/// # Errors
///
/// Those of [`get_head`], and `UnknownBlock` if the store does not have the confirmed block.
pub fn get_restart_resilient_confirmed_root<E: Preset>(
    store: &Store<E>,
    fcr_store: &FastConfirmationStore,
    root_before_restart: Root,
) -> Result<Root, Error> {
    let confirmed_root = fcr_store.confirmed_root;
    let Some(before_restart) = store.block(root_before_restart) else {
        return Ok(confirmed_root);
    };
    if before_restart.slot <= get_block_slot(store, confirmed_root)?
        || block_should_be_finalized(store, root_before_restart)?
        || !is_ancestor(
            store,
            get_head(store)?,
            get_node_for_root(root_before_restart),
        )?
    {
        return Ok(confirmed_root);
    }
    Ok(root_before_restart)
}

/// Whether the rule can give the safe block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FcrState {
    /// Since the start of the node there was no full update, or the chain of a restored block is not
    /// checked yet, or the checkpoints are not filled again after a slot without an update.
    Rebuilding,
    /// The confirmed block comes from an update of this run of the node.
    Ready,
}

/// The checkpoint that needs an update next, after a slot that moves them had none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refill {
    /// The greatest unrealized one, in the last slot of an epoch.
    Greatest,
    /// The observed one of the current epoch, in the first slot of the next epoch.
    Current,
    /// The observed one of the previous epoch, in the first slot of the epoch after that.
    Previous,
}

/// The fast confirmation rule of a node that can restart. Make it together with the fork choice store,
/// also after the store came back from the disk.
#[derive(Debug, Clone)]
pub struct FastConfirmation {
    fcr_store: FastConfirmationStore,
    state: FcrState,
    /// The confirmed block of before the restart, until the rule took it or refused it.
    root_before_restart: Option<Root>,
    /// The last slot that had its update, or that gets none. `None` before the first synced update.
    settled: Option<Slot>,
    /// `None` if the checkpoints are those of the current epoch.
    refill: Option<Refill>,
}

impl FastConfirmation {
    /// Starts at the finalized block of `store`, [`FcrState::Rebuilding`]. `root_before_restart` is the
    /// confirmed root that the node stored last, if it stored one.
    pub fn new<E: Preset>(store: &Store<E>, root_before_restart: Option<Root>) -> Self {
        Self {
            fcr_store: get_fast_confirmation_store(store),
            state: FcrState::Rebuilding,
            root_before_restart,
            settled: None,
            refill: None,
        }
    }

    /// Each slot before `next` that had no update gets none. If one of them is the last or the first slot
    /// of an epoch, the state is [`FcrState::Rebuilding`] until the checkpoints are filled again (see the
    /// module docs). [`Self::on_slot`] calls this for the slots before its own.
    ///
    /// Before the first synced update it does nothing: that one starts from the finalized block of its time.
    pub fn skip_to<E: Preset>(&mut self, store: &Store<E>, next: Slot) {
        let Some(settled) = self.settled else {
            return;
        };
        if next <= settled.saturating_add(1) {
            return;
        }
        self.settled = Some(next - 1);
        // An epoch that starts after `settled` and not after `next`: its first slot or the slot before
        // it is one of the skipped slots.
        if E::epoch_at_slot(next) > E::epoch_at_slot(settled) {
            self.fcr_store = get_fast_confirmation_store(store);
            self.state = FcrState::Rebuilding;
            self.refill = Some(Refill::Greatest);
        }
    }

    /// Whether [`Self::confirmed_root`] gives a block.
    pub fn state(&self) -> FcrState {
        self.state
    }

    /// The store of the rule. While [`FcrState::Rebuilding`], its confirmed block is not checked.
    pub fn fcr_store(&self) -> &FastConfirmationStore {
        &self.fcr_store
    }

    /// [`on_fast_confirmation`], one time for each slot, at the time that it gives.
    ///
    /// The first call without an error on a synced node also looks at the confirmed root of before the
    /// restart ([`get_restart_resilient_confirmed_root`]). If it takes that root, the check of its chain
    /// is owed: nothing checked it in this run. The call of the next slot runs the check, and only then
    /// is the state [`FcrState::Ready`]. If not, it is so at once. After a skipped slot that moves the
    /// checkpoints, all this waits until they are filled again ([`Self::skip_to`]).
    ///
    /// `is_synced`: the node has the chain up to the current slot. Before that, the votes and the head
    /// are old, and the state does not change. What such a call filled does not count.
    ///
    /// # Errors
    ///
    /// Those of [`on_fast_confirmation`]. The state then stays as it was.
    pub fn on_slot<E: Preset, P: StateProvider<E> + ?Sized>(
        &mut self,
        store: &Store<E>,
        caches: &mut TransitionCaches,
        sources: &mut BalanceSources<E>,
        provider: &P,
        execution_status: &impl Fn(Root) -> Option<ExecutionStatus>,
        is_synced: bool,
    ) -> Result<(), Error> {
        let slot = get_current_slot(store);
        if self.settled.is_none() {
            self.fcr_store = get_fast_confirmation_store(store);
        }
        self.skip_to(store, slot);
        if is_synced || self.settled.is_some() {
            self.settled = Some(slot);
        }
        // Before the rule: the checkpoints move also if it has an error.
        let is_first = is_start_slot_at_epoch::<E>(slot);
        let is_last = is_start_slot_at_epoch::<E>(slot.saturating_add(1));
        self.refill = match self.refill {
            Some(_) if !is_synced && (is_first || is_last) => Some(Refill::Greatest),
            Some(Refill::Greatest) if is_last => Some(Refill::Current),
            Some(Refill::Current) if is_first => Some(Refill::Previous),
            Some(Refill::Previous) if is_first => None,
            other => other,
        };
        on_fast_confirmation(
            store,
            caches,
            &mut self.fcr_store,
            sources,
            provider,
            execution_status,
        )?;
        if self.state == FcrState::Ready || !is_synced || self.refill.is_some() {
            return Ok(());
        }
        if let Some(before_restart) = self.root_before_restart {
            let root =
                get_restart_resilient_confirmed_root(store, &self.fcr_store, before_restart)?;
            self.root_before_restart = None;
            if root != self.fcr_store.confirmed_root {
                self.fcr_store.confirmed_root = root;
                self.fcr_store.reconfirmed_epoch = None;
                return Ok(());
            }
        }
        self.state = FcrState::Ready;
        Ok(())
    }

    /// The safe block of a forkchoiceUpdated that names the block `head`: [`Self::confirmed_root`] if it
    /// is `head` or an ancestor of it. `None` if not: the head can go to another branch between two
    /// updates, and the EL refuses a safe block that is not on the chain of the head. `None` also while
    /// an error left the check of the confirmed chain owed for the epoch. The caller then uses the
    /// justified block, where each head starts.
    pub fn safe_root<E: Preset>(&self, store: &Store<E>, head: Root) -> Option<Root> {
        if self.is_check_owed::<E>() {
            return None;
        }
        let (head, confirmed) = (get_node_for_root(head), self.confirmed_root(store)?);
        let is_on_chain = is_ancestor(store, head, get_node_for_root(confirmed));
        (is_on_chain == Ok(true)).then_some(confirmed)
    }

    /// Whether the epoch of the last update did not get its check of the confirmed chain. `false` at the
    /// start of an epoch before its first update: that check is due, not owed.
    fn is_check_owed<E: Preset>(&self) -> bool {
        self.settled
            .is_some_and(|slot| self.fcr_store.reconfirmed_epoch < Some(E::epoch_at_slot(slot)))
    }

    /// The confirmed block, for the disk. For the EL, see [`Self::safe_root`]. `None` while
    /// [`FcrState::Rebuilding`]: the disk must then keep the root of before the restart.
    ///
    /// It is never before the finalized block of `store`. Finality can pass the confirmed block between
    /// two updates, or while the updates fail. The finalized block is then the result.
    pub fn confirmed_root<E: Preset>(&self, store: &Store<E>) -> Option<Root> {
        if self.state == FcrState::Rebuilding {
            return None;
        }
        let confirmed = self.fcr_store.confirmed_root;
        let finalized = store.finalized_checkpoint().root;
        let is_on_finalized = is_ancestor(
            store,
            get_node_for_root(confirmed),
            get_node_for_root(finalized),
        );
        Some(if is_on_finalized == Ok(true) {
            confirmed
        } else {
            finalized
        })
    }
}
