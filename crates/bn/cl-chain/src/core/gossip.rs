//! What the gossip turns of the core need beside the actor ([`super::actor`]): the operations and
//! the aggregates that they check ([`Operation`]), the store that they read ([`HeadView`]), and the effect of a valid
//! attester slashing on fork choice ([`ValidSlashing`]).

use super::committees::{Committees, For};
use crate::engine::verdict::{ExecutionStatus, ExecutionStatuses};
use consensus_types::common::{ProposerSlashing, SignedVoluntaryExit};
use consensus_types::gloas::{
    AttesterSlashing, BeaconBlock, BeaconState, Checkpoint, SignedAggregateAndProof,
};
use consensus_types::primitives::{Epoch, Root, Version};
use fork_choice::{on_attester_slashing, SignatureVerifier, Store};
use gossip_validation::{
    validate_attester_slashing_gossip, validate_beacon_aggregate_and_proof_gossip,
    validate_proposer_slashing_gossip, validate_voluntary_exit_gossip, PayloadValidationStatus,
    Seen, StoreView, Verdict,
};
use state_transition::caches::CommitteeCache;
use state_transition::{BackendError, Preset, SignatureSet};
use std::cell::RefCell;
use std::num::NonZeroU64;
use std::sync::Arc;
use tokio::runtime::Handle;

/// An operation of the `voluntary_exit`, `proposer_slashing` or `attester_slashing` topic, or an
/// aggregate of the `beacon_aggregate_and_proof` topic.
pub(crate) enum Operation<E: Preset> {
    VoluntaryExit(SignedVoluntaryExit),
    ProposerSlashing(Box<ProposerSlashing>),
    /// Up to 2 MiB: its commit shares it ([`ValidSlashing`]).
    AttesterSlashing(Arc<AttesterSlashing<E>>),
    Aggregate(Box<SignedAggregateAndProof<E>>),
}

impl<E: Preset> Operation<E> {
    /// The checks that need no BLS. It changes nothing.
    pub(super) fn check(
        &self,
        seen: &Seen,
        store: &HeadView<'_, E>,
        now_ms: u64,
        capella_fork_version: Version,
    ) -> Verdict {
        match self {
            Self::VoluntaryExit(exit) => {
                validate_voluntary_exit_gossip(seen, store, exit, now_ms, capella_fork_version)
            }
            Self::ProposerSlashing(slashing) => {
                validate_proposer_slashing_gossip(seen, store, slashing)
            }
            Self::AttesterSlashing(slashing) => {
                validate_attester_slashing_gossip(seen, store, slashing)
            }
            Self::Aggregate(signed) => {
                let status = |root| store.payload_status(root);
                validate_beacon_aggregate_and_proof_gossip(seen, store, signed, now_ms, &status)
            }
        }
    }
}

/// The fork choice store with the head that the core keeps. The view of the store itself runs
/// `get_head` for each head state, which a peer could ask for with each unsigned message.
pub(super) struct HeadView<'a, E: Preset> {
    pub(super) store: &'a Store<E>,
    /// The block of the head of the core. The store can have dropped it, if `get_head` failed
    /// since: no head state then, which is IGNORE.
    pub(super) head: Root,
    pub(super) statuses: &'a ExecutionStatuses,
    pub(super) committees: RefCell<&'a mut Committees>,
    /// Where a shuffle runs.
    pub(super) runtime: &'a Handle,
}

impl<E: Preset> HeadView<'_, E> {
    /// The EL's verdict on the payload that the bid of block `root` commits to. Fork choice drops an
    /// invalidated payload, so a vote for one is already IGNORE as not verified.
    fn payload_status(&self, root: Root) -> PayloadValidationStatus {
        let block = StoreView::block(self.store, root);
        let status = block.and_then(|block| {
            let bid = &block.body.signed_execution_payload_bid.message;
            self.statuses.status(&bid.block_hash)
        });
        match status {
            Some(ExecutionStatus::Valid) => PayloadValidationStatus::Valid,
            Some(ExecutionStatus::Invalid) => PayloadValidationStatus::Invalidated,
            Some(ExecutionStatus::Optimistic) | None => PayloadValidationStatus::NotValidated,
        }
    }
}

impl<E: Preset> StoreView<E> for HeadView<'_, E> {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        StoreView::block(self.store, root)
    }

    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        StoreView::block_state(self.store, root)
    }

    fn finalized_checkpoint(&self) -> &Checkpoint {
        self.store.finalized_checkpoint()
    }

    fn genesis_time_ms(&self) -> u64 {
        self.store.genesis_time_ms()
    }

    fn slot_duration_ms(&self) -> NonZeroU64 {
        self.store.slot_duration_ms()
    }

    fn head_state(&self) -> Option<&BeaconState<E>> {
        Store::block_state(self.store, self.head)
    }

    fn time_ms(&self) -> u64 {
        self.store.time_ms()
    }

    fn is_payload_verified(&self, root: Root) -> bool {
        StoreView::is_payload_verified(self.store, root)
    }

    fn target_state(&self, target: &Checkpoint) -> Option<&BeaconState<E>> {
        StoreView::target_state(self.store, target)
    }

    /// Only kept committees: a shuffle runs on a thread of the runtime ([`super::committees`]).
    fn committees(&self, state: &BeaconState<E>, epoch: Epoch) -> Option<Arc<CommitteeCache>> {
        let mut committees = self.committees.borrow_mut();
        committees.get(state, epoch, For::Message, |shuffle| {
            self.runtime.spawn_blocking(shuffle);
        })
    }
}

/// An attester slashing, and its signature sets, each of which cl-verify found VALID.
pub(crate) struct ValidSlashing<E: Preset> {
    pub(crate) slashing: Arc<AttesterSlashing<E>>,
    pub(crate) sets: Vec<SignatureSet>,
}

impl<E: Preset> ValidSlashing<E> {
    /// `on_attester_slashing`: the validators of both attestations have no weight in `store` from
    /// now on. The gossip verdict was on the head state, and fork choice checks on the justified
    /// state. If that state cannot check the slashing, `store` does not change: no fault of the
    /// message, so it is logged only.
    pub(super) fn apply(&self, store: &mut Store<E>) {
        if let Err(error) = on_attester_slashing(store, self, &self.slashing) {
            tracing::warn!(%error, "a valid attester slashing did not reach fork choice");
        }
    }
}

/// The verdicts of cl-verify, for the same signers, root and signature only. Another set has no
/// verdict. cl-verify takes the key of a gossip signer from the finalized registry, so its index is
/// the same key in the head state and in the justified state.
impl<E: Preset> SignatureVerifier<E> for ValidSlashing<E> {
    fn verify_signature_sets(
        &self,
        _: &BeaconState<E>,
        sets: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        if sets.iter().all(|set| self.sets.contains(set)) {
            Ok(true)
        } else {
            Err(BackendError("cl-verify did not check this set".into()))
        }
    }
}
