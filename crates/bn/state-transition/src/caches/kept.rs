//! What a caller keeps from one state transition to the next ([`TransitionCaches`]).

use crate::accessors::{shuffling_decision_root, TotalActiveBalanceCache};
use crate::caches::committee::fixed_decision_root;
use crate::caches::CommitteeCache;
use crate::per_block::sync_aggregate;
use crate::preset::GENESIS_EPOCH;
use crate::{Preset, StfError};
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Epoch, ParticipationFlags, Root, ValidatorIndex};
use milhouse::ProgressiveList;
use std::sync::Arc;

/// The most epochs of committees that [`TransitionCaches`] keeps. A block reads those of the
/// previous and the current epoch, and the start of an epoch makes those of the next one. One
/// more is for another branch. Each has 8 bytes for each active validator: 13 MB with 1,664,885
/// of them, so 53 MB in all.
pub const MAX_KEPT_COMMITTEES: usize = 4;

/// The values that stay the same over many blocks: the committees of an epoch, the indices of the
/// sync committee and the total active balance. Give the same caches to
/// [`crate::state_transition_with`] for each block, also for blocks of different branches.
///
/// The caches never change a result. Each value is used only for a state that it fits, and a state
/// that none fits gets its own:
///
/// - Committees: [`CommitteeCache::check_state`] accepts them.
/// - Sync committee indices: the registry has the key of each member at its index. A key is in the
///   registry one time, because a deposit for a key that is there is a top-up.
/// - Total active balance and effective balances: see [`TotalActiveBalanceCache`].
/// - A list of zeros, for the participation at the start of an epoch. A state of another length gets
///   its own.
///
/// With 1,664,885 validators that is at most 53 MB of committees, 13 MB of effective balances and the
/// small tree of the zeros, which the states share.
#[derive(Debug, Default)]
pub struct TransitionCaches {
    /// The one that was used last is the last one.
    committees: Vec<Arc<CommitteeCache>>,
    sync_committee: Vec<ValidatorIndex>,
    total_active_balance: TotalActiveBalanceCache,
    no_participation: ProgressiveList<ParticipationFlags>,
    shuffles: usize,
    #[cfg(test)]
    pub(crate) sync_index_scans: usize,
}

impl TransitionCaches {
    /// Keeps `committees`, for example from a shuffle on another thread. The committees that were
    /// not used for the longest time leave, if there are more than [`MAX_KEPT_COMMITTEES`].
    pub fn offer(&mut self, committees: Arc<CommitteeCache>) {
        let key = committees.shuffled_from();
        self.committees.retain(|kept| kept.shuffled_from() != key);
        self.committees.push(committees);
        if self.committees.len() > MAX_KEPT_COMMITTEES {
            self.committees.remove(0);
        }
    }

    /// The kept committees of `epoch` that fit `state`.
    pub fn kept<E: Preset>(
        &self,
        state: &BeaconState<E>,
        epoch: Epoch,
    ) -> Option<&Arc<CommitteeCache>> {
        let at = self.position(state, epoch, shuffling_decision_root(state, epoch))?;
        self.committees.get(at)
    }

    /// The number of shuffles that ran because no kept committees fitted.
    pub fn shuffles(&self) -> usize {
        self.shuffles
    }

    /// The committees of `epoch` on `state`: kept ones that fit, else of a new shuffle, which it
    /// keeps.
    pub(crate) fn committees<E: Preset>(
        &mut self,
        state: &BeaconState<E>,
        epoch: Epoch,
    ) -> Result<Arc<CommitteeCache>, StfError> {
        self.fitting(state, epoch, shuffling_decision_root(state, epoch))
    }

    /// The committees of `epoch` on `state`, also for an epoch that comes after the one of `state`:
    /// kept ones that fit, else of a new shuffle, which it keeps.
    ///
    /// It keeps none for an epoch more than `MAX_SEED_LOOKAHEAD` after that of `state`, whose active
    /// set can still change. Each call for such an epoch shuffles.
    pub fn committees_after<E: Preset>(
        &mut self,
        state: &BeaconState<E>,
        epoch: Epoch,
    ) -> Result<Arc<CommitteeCache>, StfError> {
        self.fitting(state, epoch, fixed_decision_root(state, epoch)?)
    }

    /// The committees of `epoch` on `state`, whose shuffling decision block is `decision_root`.
    fn fitting<E: Preset>(
        &mut self,
        state: &BeaconState<E>,
        epoch: Epoch,
        decision_root: Option<Root>,
    ) -> Result<Arc<CommitteeCache>, StfError> {
        let committees = match self.position(state, epoch, decision_root) {
            Some(at) => self.committees.remove(at),
            None => {
                self.shuffles += 1;
                Arc::new(CommitteeCache::shuffled(state, epoch, decision_root)?)
            }
        };
        if is_decided(epoch, decision_root) {
            self.offer(Arc::clone(&committees));
        }
        Ok(committees)
    }

    /// Where the committees of `epoch` are that fit `state`. `None` if nobody knows the decision
    /// block of an epoch that genesis does not decide: then two branches can look the same.
    fn position<E: Preset>(
        &self,
        state: &BeaconState<E>,
        epoch: Epoch,
        decision_root: Option<Root>,
    ) -> Option<usize> {
        if !is_decided(epoch, decision_root) {
            return None;
        }
        self.committees.iter().position(|kept| {
            kept.key().0 == epoch && kept.check_decision(state, decision_root).is_ok()
        })
    }

    /// The validator index of each member of `state.current_sync_committee`
    /// ([`sync_aggregate::sync_committee_indices`]).
    pub(crate) fn sync_committee_indices<E: Preset>(
        &mut self,
        state: &BeaconState<E>,
    ) -> Result<&[ValidatorIndex], StfError> {
        if !is_sync_committee(state, &self.sync_committee) {
            #[cfg(test)]
            {
                self.sync_index_scans += 1;
            }
            self.sync_committee = sync_aggregate::sync_committee_indices(state)?;
        }
        Ok(&self.sync_committee)
    }

    /// The participation of `len` validators at the start of an epoch, all without a flag. A state
    /// shares the tree of it, with the hashes.
    pub(crate) fn no_participation(
        &mut self,
        len: usize,
    ) -> Result<ProgressiveList<ParticipationFlags>, StfError> {
        let kept = self.no_participation.len();
        if kept > len {
            self.no_participation = ProgressiveList::empty();
        }
        if self.no_participation.is_empty() {
            self.no_participation = ProgressiveList::try_from_iter(std::iter::repeat_n(0, len))?;
        }
        for _ in self.no_participation.len()..len {
            self.no_participation.push(0)?;
        }
        self.no_participation.apply_updates()?;
        Ok(self.no_participation.clone())
    }

    /// The kept total active balance.
    pub(crate) fn total_active_balance(&mut self) -> &mut TotalActiveBalanceCache {
        &mut self.total_active_balance
    }
}

/// Whether the committees of `epoch` can be used for another state with the same `decision_root`.
fn is_decided(epoch: Epoch, decision_root: Option<Root>) -> bool {
    decision_root.is_some() || epoch <= GENESIS_EPOCH + 1
}

/// Whether the members of `state.current_sync_committee` are the validators `indices`.
fn is_sync_committee<E: Preset>(state: &BeaconState<E>, indices: &[ValidatorIndex]) -> bool {
    let members = &state.current_sync_committee.pubkeys;
    indices.len() == members.len()
        && indices.iter().zip(members.iter()).all(|(&index, key)| {
            let validator = state.validators.get(index as usize);
            validator.is_some_and(|validator| validator.pubkey == *key)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accessors::{
        get_block_root, get_block_root_at_slot, get_committee_count_per_slot, get_current_epoch,
    };
    use crate::per_slot::{process_slots, process_slots_with};
    use crate::preset::BUILDER_INDEX_SELF_BUILD;
    use crate::testing::{
        bid_for_state, block_at_state_slot, bls_context, genesis_state, ContractBackend,
    };
    use crate::{state_root, state_transition, state_transition_with};
    use consensus_types::common::{AttestationData, Checkpoint, PendingDeposit};
    use consensus_types::gloas::{Attestation, SignedBeaconBlock};
    use consensus_types::primitives::{Bytes32, Gwei, Slot};
    use consensus_types::Minimal;
    use ssz::{BitVector, ProgressiveBitList};

    type State = BeaconState<Minimal>;

    const ETH: Gwei = 1_000_000_000;
    const SPE: u64 = 8;

    fn genesis() -> State {
        genesis_state::<Minimal>(&[32 * ETH; 64])
    }

    /// The attestation of each validator of `slot`, for its block, on the chain of `state`.
    fn attestation(state: &State, slot: Slot) -> Attestation<Minimal> {
        let epoch = slot / SPE;
        let committees = CommitteeCache::new(state, epoch).unwrap();
        let mut committee_bits = BitVector::new();
        let mut size = 0;
        for index in 0..get_committee_count_per_slot(state, epoch) {
            committee_bits.set(index as usize, true).unwrap();
            size += committees.committee(slot, index).unwrap().len();
        }
        let mut aggregation_bits = ProgressiveBitList::with_capacity(size);
        (0..size).for_each(|bit| aggregation_bits.set(bit, true).unwrap());
        let source = if epoch == get_current_epoch(state) {
            &state.current_justified_checkpoint
        } else {
            &state.previous_justified_checkpoint
        };
        Attestation {
            aggregation_bits,
            data: AttestationData {
                slot,
                index: 0,
                beacon_block_root: get_block_root_at_slot(state, slot).unwrap(),
                source: source.clone(),
                target: Checkpoint {
                    epoch,
                    root: get_block_root(state, epoch).unwrap(),
                },
            },
            signature: [0x33; 96],
            committee_bits,
        }
    }

    /// A block at `slot` on `state` with the votes of the slot before and the RANDAO reveal
    /// `[reveal; 96]`, and its post-state, both without kept caches.
    fn next(state: &State, slot: Slot, reveal: u8) -> (SignedBeaconBlock<Minimal>, State) {
        let backend = ContractBackend::new([]);
        let bls = bls_context(&backend);
        let mut at_slot = state.clone();
        process_slots(&mut at_slot, slot, &bls).unwrap();
        let mut block = block_at_state_slot(&at_slot);
        let body = &mut block.message.body;
        body.randao_reveal = [reveal; 96];
        body.signed_execution_payload_bid = bid_for_state(&at_slot, BUILDER_INDEX_SELF_BUILD, 0);
        let vote = attestation(&at_slot, slot - 1);
        body.attestations.push(vote).unwrap();
        (0..32).for_each(|bit| {
            let bits = &mut body.sync_aggregate.sync_committee_bits;
            bits.set(bit, true).unwrap();
        });
        let mut post = state.clone();
        state_transition(&mut post, &block, false, &bls).unwrap();
        block.message.state_root = state_root(&mut post).unwrap();
        (block, post)
    }

    /// Imports [`next`] on `state` with `caches`: the post-state is the one without them.
    fn import(state: &mut State, caches: &mut TransitionCaches, slot: Slot, reveal: u8) {
        let (block, want) = next(state, slot, reveal);
        let backend = ContractBackend::new([]);
        let bls = bls_context(&backend);
        let result = state_transition_with(state, &block, true, &bls, caches);
        assert_eq!(result, Ok(()), "slot {slot}");
        assert!(*state == want, "slot {slot}");
        assert!(caches.committees.len() <= MAX_KEPT_COMMITTEES);
    }

    /// A deposit of a new key, which a start of an epoch applies once `slot` is finalized.
    fn deposit(key: u8, slot: Slot) -> PendingDeposit {
        PendingDeposit {
            pubkey: [key; 48],
            withdrawal_credentials: Bytes32::ZERO,
            amount: 32 * ETH,
            signature: [0x44; 96],
            slot,
        }
    }

    /// Each block of 12 epochs, with deposits that add a validator at many starts of an epoch. Each
    /// epoch has one shuffle, at the start of the epoch before the previous one.
    #[test]
    fn each_epoch_has_one_shuffle_also_if_the_registry_grows() {
        let (mut state, mut caches) = (genesis(), TransitionCaches::default());
        for key in 0..10 {
            let deposit = deposit(0xa0 + key, u64::from(key + 1) * SPE);
            state.pending_deposits.push(deposit).unwrap();
        }
        let mut lengths = vec![state.validators.len()];
        for slot in 1..12 * SPE {
            import(&mut state, &mut caches, slot, slot as u8);
            lengths.push(state.validators.len());
        }
        lengths.dedup();
        assert!(lengths.len() > 5, "{lengths:?}");
        // Epochs 0 to 12: the start of epoch 11 made those of epoch 12.
        assert_eq!(caches.shuffles, 13);
        // Genesis has the same sync committee for two periods of 8 epochs.
        assert_eq!(caches.sync_index_scans, 1);
    }

    /// The kept list of zeros has the length of each state, also after a state with a longer registry.
    #[test]
    fn no_participation_has_the_length_of_the_registry() {
        let mut caches = TransitionCaches::default();
        for len in [5, 40, 41, 80, 7, 0, 3] {
            let zeros = caches.no_participation(len).unwrap();
            assert_eq!(zeros.to_vec(), vec![0; len]);
            assert!(!zeros.has_pending_updates());
        }
    }

    /// Two branches from one block that share one set of caches, block by block. One has other
    /// RANDAO reveals, and has no block over a whole epoch.
    #[test]
    fn branches_share_the_caches() {
        let (mut ours, mut caches) = (genesis(), TransitionCaches::default());
        for slot in 1..=2 * SPE + 3 {
            import(&mut ours, &mut caches, slot, 1);
        }
        let mut theirs = ours.clone();
        for slot in ours.slot + 1..6 * SPE {
            import(&mut ours, &mut caches, slot, 1);
            if !(3 * SPE - 2..4 * SPE + 3).contains(&slot) {
                import(&mut theirs, &mut caches, slot, 2);
            }
        }
        assert_ne!(ours.ptc_window, theirs.ptc_window);
        // Alone, each branch needs one for each epoch. Four places are too few for both.
        assert!(caches.shuffles < 30, "{}", caches.shuffles);
    }

    /// Committees of another branch, with another seed or only another decision block, are not used,
    /// and they do not stop the state from its own.
    #[test]
    fn committees_that_do_not_fit_are_not_used() {
        let mut state = genesis();
        state.slot = 3 * SPE;
        let mut seed = state.clone();
        // The seed of epoch 3 is the mix of epoch 1.
        *seed.randao_mixes.get_mut(1).unwrap() = Bytes32::repeat_byte(9);
        let mut decision = state.clone();
        *decision.block_roots.get_mut(15).unwrap() = Root::repeat_byte(1);
        decision.validators.get_mut(5).unwrap().exit_epoch = 3;
        let mut caches = TransitionCaches::default();
        for other in [&seed, &decision] {
            caches.offer(Arc::new(CommitteeCache::new(other, 3).unwrap()));
        }
        assert_eq!(caches.kept(&state, 3), None);
        let want = CommitteeCache::new(&state, 3).unwrap();
        for _ in 0..2 {
            assert_eq!(caches.committees(&state, 3).as_deref(), Ok(&want));
            assert_eq!(caches.shuffles, 1);
        }
        assert_eq!(caches.kept(&state, 3).map(|kept| &**kept), Some(&want));
    }

    /// Two branches at the end of epoch 1, with equal seeds and registry lengths and another exit.
    /// No state can give the decision block of epoch 3 yet, so nothing tells the two apart.
    #[test]
    fn committees_without_a_decision_block_are_not_used_again() {
        let mut state = genesis();
        state.slot = 2 * SPE - 1;
        let mut other = state.clone();
        other.validators.get_mut(5).unwrap().exit_epoch = 3;
        let mut caches = TransitionCaches::default();
        for state in [&state, &other, &state] {
            let want = CommitteeCache::new(state, 3).unwrap();
            assert_eq!(shuffling_decision_root(state, 3), None);
            assert_eq!(caches.committees(state, 3).as_deref(), Ok(&want));
        }
        assert_eq!(caches.shuffles, 3);
        // Genesis decides epochs 0 and 1, so those are kept.
        for _ in 0..2 {
            caches.committees(&state, 1).unwrap();
        }
        assert_eq!(caches.shuffles, 4);
    }

    /// The committees of epoch `e + 2`, shuffled from the last block of `e` before the start of
    /// `e + 1`, serve that start, also if it adds a validator. Not if `e` gets one more block.
    #[test]
    fn the_start_of_an_epoch_uses_committees_that_were_made_ahead() {
        let backend = ContractBackend::new([]);
        let bls = bls_context(&backend);
        let mut state = genesis();
        for slot in 1..2 * SPE - 1 {
            state = next(&state, slot, 1).1;
        }
        state.pending_deposits.push(deposit(0xa0, 0)).unwrap();
        let last = next(&state, 2 * SPE - 1, 1).1;
        let ahead = |head: &State| {
            let mut header = head.latest_block_header.clone();
            header.state_root = state_root(&mut head.clone()).unwrap();
            let root = tree_hash::TreeHash::tree_hash_root(&header);
            Arc::new(CommitteeCache::new_after(head, 3, Some(root)).unwrap())
        };
        // No block in the last slot, one in it, and a late one after the shuffle.
        for (from, pre, shuffles) in [(&state, &state, 0), (&last, &last, 0), (&state, &last, 1)] {
            let mut caches = TransitionCaches::default();
            caches.offer(ahead(from));
            let (mut got, mut want) = (pre.clone(), pre.clone());
            process_slots(&mut want, 2 * SPE, &bls).unwrap();
            process_slots_with(&mut got, 2 * SPE, &bls, &mut caches).unwrap();
            assert!(got == want);
            assert_eq!(got.validators.len(), pre.validators.len() + 1);
            assert_eq!(caches.shuffles, shuffles);
            assert!(caches.kept(&got, 3).is_some());
        }
    }

    /// The root of the last block of `state`, whose post-state it is.
    fn head_root(state: &State) -> Root {
        let mut header = state.latest_block_header.clone();
        header.state_root = state_root(&mut state.clone()).unwrap();
        tree_hash::TreeHash::tree_hash_root(&header)
    }

    /// Nobody can make committees with the decision block of another chain, or with one for an epoch
    /// whose active set is not final.
    #[test]
    fn committees_with_a_wrong_decision_block_are_refused() {
        let state = next(&genesis(), SPE + 2, 1).1;
        let (root, other) = (head_root(&state), Root::repeat_byte(9));
        let known = shuffling_decision_root(&state, 2);
        assert!(known.is_some());
        let new = |epoch, root| CommitteeCache::new_after(&state, epoch, root).map(|_| ());
        let refused = |epoch, cache_root, state_root| {
            Err(StfError::CacheDecisionMismatch {
                epoch,
                cache_root,
                state_root,
            })
        };
        // Epoch 1 is the current one: epochs 3 to 5 have the head as the decision block so far.
        for (epoch, right) in [(2, known), (3, Some(root)), (5, Some(root))] {
            assert_eq!(new(epoch, right), Ok(()), "{epoch}");
            let got = new(epoch, Some(other));
            assert_eq!(got, refused(epoch, Some(other), right), "{epoch}");
        }
        // Genesis decides epoch 1, and no block decides epoch 6 yet.
        for epoch in [0, 1, 6] {
            assert_eq!(new(epoch, None), Ok(()), "{epoch}");
            let got = new(epoch, Some(root));
            assert_eq!(got, refused(epoch, Some(root), None), "{epoch}");
        }
    }

    /// The committees of an epoch that the state decides are kept with the root that the block roots
    /// have later. Those past the look-ahead are made for each call and never kept.
    #[test]
    fn committees_past_the_lookahead_are_not_kept() {
        let state = next(&genesis(), SPE + 2, 1).1;
        let mut later = state.clone();
        process_slots(&mut later, 5 * SPE, &bls_context(&ContractBackend::new([]))).unwrap();
        let mut caches = TransitionCaches::default();
        for epoch in [5, 6, 5, 6] {
            let want = CommitteeCache::new(&state, epoch).unwrap();
            let got = caches.committees_after(&state, epoch).unwrap();
            for slot in epoch * SPE..(epoch + 1) * SPE {
                assert_eq!(got.committee(slot, 0), want.committee(slot, 0));
            }
        }
        assert_eq!(caches.shuffles, 3);
        let kept = caches.committees.iter().map(|kept| kept.shuffled_from());
        let (epochs, roots): (Vec<_>, Vec<_>) = kept.map(|(e, _, root, _)| (e, root)).unzip();
        assert_eq!((epochs, roots), (vec![5], vec![Some(head_root(&state))]));
        assert_eq!(shuffling_decision_root(&later, 5), Some(head_root(&state)));
    }

    #[test]
    fn the_committees_that_were_used_last_stay() {
        let mut state = genesis();
        state.slot = 7 * SPE;
        let mut caches = TransitionCaches::default();
        let cache = |epoch| Arc::new(CommitteeCache::new(&state, epoch).unwrap());
        for epoch in [2, 3, 4, 5] {
            caches.offer(cache(epoch));
        }
        caches.committees(&state, 2).unwrap();
        caches.offer(cache(6));
        caches.offer(cache(6));
        let kept: Vec<_> = caches.committees.iter().map(|kept| kept.key().0).collect();
        assert_eq!(kept, [4, 5, 2, 6]);
        assert_eq!(caches.shuffles, 0);
    }
}
