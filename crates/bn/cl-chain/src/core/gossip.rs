//! What the gossip turns of the core need beside the actor ([`super::actor`]): the operations and
//! the votes that they check ([`Operation`]), the store that they read ([`HeadView`]), and the effect
//! on fork choice of a valid attester slashing ([`ValidSlashing`]) and of a valid payload attestation
//! ([`ValidPtcVote`]).

use super::actor::GossipAnswer;
use super::committees::{Committees, For};
use super::votes::{Checked, ValidVote};
use crate::engine::verdict::{ExecutionStatus, ExecutionStatuses};
use crate::verify::client::UnixClock;
use consensus_types::common::{ProposerSlashing, SignedVoluntaryExit, SingleAttestation};
use consensus_types::gloas::{
    AttesterSlashing, BeaconBlock, BeaconState, Checkpoint, DataColumnSidecar,
    PayloadAttestationMessage, SignedAggregateAndProof,
};
use consensus_types::primitives::{Epoch, KZGCommitment, Root, Slot, ValidatorIndex};
use consensus_types::ForkName;
use fork_choice::{on_attester_slashing, on_payload_attestation_message, SignatureVerifier, Store};
use gossip_validation::ops::intersection;
use gossip_validation::{
    validate_attester_slashing_gossip, validate_beacon_aggregate_and_proof_gossip,
    validate_beacon_attestation_gossip, validate_data_column_sidecar_gossip,
    validate_payload_attestation_message_gossip, validate_proposer_slashing_gossip,
    validate_voluntary_exit_gossip, FinalizedWalks, IgnoreReason, PayloadValidationStatus,
    PendingColumn, RejectReason, Seen, StoreView, Verdict, MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS,
};
use network_config::ChainConfig;
use state_transition::accessors::get_current_epoch;
use state_transition::caches::CommitteeCache;
use state_transition::per_block::slashings::is_slashable_validator;
use state_transition::{BackendError, Preset, SignatureSet, StfError};
use std::cell::RefCell;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::oneshot;

/// An operation of the `voluntary_exit`, `proposer_slashing` or `attester_slashing` topic, an
/// aggregate of the `beacon_aggregate_and_proof` topic, an attestation of a
/// `beacon_attestation_{subnet_id}` topic, or a message of the `payload_attestation_message` topic.
#[derive(Clone)]
pub(crate) enum Operation<E: Preset> {
    VoluntaryExit(SignedVoluntaryExit),
    ProposerSlashing(Box<ProposerSlashing>),
    /// Up to 2 MiB: its commit shares it ([`ValidSlashing`]).
    AttesterSlashing(Arc<AttesterSlashing<E>>),
    /// Its votes go to fork choice ([`ValidVote`]).
    Aggregate(Arc<SignedAggregateAndProof<E>>),
    /// Its vote goes to fork choice, as the votes of an aggregate do.
    Attestation {
        attestation: Box<SingleAttestation>,
        /// The subnet that it came on.
        subnet_id: u64,
    },
    /// Its vote goes to fork choice ([`ValidPtcVote`]).
    PayloadAttestation(Box<PayloadAttestationMessage>),
}

/// What an accepted message does to the chain.
pub(crate) enum Effect<E: Preset> {
    Import(AcceptedBlock),
    Slashing(ValidSlashing<E>),
    Vote(Box<ValidVote<E>>),
    SingleVote(Box<SingleAttestation>),
    PtcVote(ValidPtcVote),
}

/// A block that gossip judges, and the task that waits to queue its import
/// ([`crate::gossip::imports`]). Dropped without an ACCEPT, it ends that task.
pub(crate) struct AcceptedBlock {
    /// The slot of the block.
    pub(crate) slot: Slot,
    /// Gets the time from which the block can be imported.
    pub(crate) start: oneshot::Sender<SlotStart>,
}

/// The start of the slot of an accepted block, on the wall clock of the core.
pub(crate) struct SlotStart {
    start_ms: u128,
    clock: UnixClock,
}

impl SlotStart {
    /// The most that one timer waits before the clock is read again: how early gossip takes a block.
    const MAX_TIMER_MS: u128 = 500;

    /// The time `start_ms` on `clock`, in Unix milliseconds.
    pub(crate) fn new(start_ms: u128, clock: UnixClock) -> Self {
        Self { start_ms, clock }
    }

    /// Waits until the clock is there. The clock can go back during a timer, so only the clock ends
    /// the wait.
    pub(crate) async fn wait(self) {
        loop {
            let left = self.start_ms.saturating_sub((self.clock)());
            if left == 0 {
                return;
            }
            let timer = left.min(Self::MAX_TIMER_MS);
            tokio::time::sleep(Duration::from_millis(timer as u64)).await;
        }
    }
}

/// `answer`, or IGNORE if it says REJECT because the store has the block that the message names, and
/// not its post-state. The spec reads that as a block that failed its validation. This store takes
/// only blocks that passed it, and can be without the state of an old one after a restart
/// ([`crate::persist::fc_restore`]), so it proves nothing about the message.
pub(super) fn missing_state_ignores(answer: GossipAnswer) -> GossipAnswer {
    match answer {
        Ok(Verdict::Reject(RejectReason::ParentNotValid(_) | RejectReason::BlockNotValid(_))) => {
            Err("the core has no state of the block that the message names")
        }
        answer => answer,
    }
}

/// Whether the check behind `reason` reads the registry or the PTC of the head state. A later state can have
/// the validator, or have it as active. An exit that is too early has a rule of its own
/// ([`Operation::check`]).
fn is_from_head_state(reason: &RejectReason) -> bool {
    use StfError as Stf;
    matches!(
        reason,
        RejectReason::UnknownValidator(_)
            | RejectReason::NotInPtc { .. }
            | RejectReason::InvalidOperation(
                Stf::UnknownValidator(_)
                    | Stf::ExitNotActive(_)
                    | Stf::ValidatorNotSlashable(_)
                    | Stf::NoValidatorSlashed
            )
    )
}

/// The checks of `sidecar`, which came on `subnet_id`, but the one of its KZG proofs. If they are all that is
/// left, the answer is Pending, and `commitments` gets the commitments of the bid.
pub(super) fn check_column<E: Preset>(
    seen: &Seen,
    store: &HeadView<'_, E>,
    sidecar: &DataColumnSidecar<E>,
    (now_ms, subnet_id): (u64, u64),
    commitments: &Mutex<Vec<KZGCommitment>>,
) -> Verdict {
    match validate_data_column_sidecar_gossip(seen, store, sidecar, now_ms, subnet_id) {
        Ok(PendingColumn { kzg_set, seen_key }) => {
            let mut commitments = commitments.lock().unwrap_or_else(PoisonError::into_inner);
            *commitments = kzg_set.commitments().to_vec();
            Verdict::Pending {
                bls_sets: Vec::new(),
                seen_key,
            }
        }
        Err(failure) => failure.into(),
    }
}

impl<E: Preset> Operation<E> {
    /// The block that a vote names.
    pub(super) fn block(&self) -> Option<Root> {
        match self {
            Self::Aggregate(signed) => Some(signed.message.aggregate.data.beacon_block_root),
            Self::Attestation { attestation, .. } => Some(attestation.data.beacon_block_root),
            Self::PayloadAttestation(message) => Some(message.data.beacon_block_root),
            Self::VoluntaryExit(_) | Self::ProposerSlashing(_) | Self::AttesterSlashing(_) => None,
        }
    }

    /// The topic of this operation, for the drop metrics.
    pub(super) fn topic(&self) -> &'static str {
        match self {
            Self::VoluntaryExit(_) => "voluntary_exit",
            Self::ProposerSlashing(_) => "proposer_slashing",
            Self::AttesterSlashing(_) => "attester_slashing",
            Self::Aggregate(_) => "beacon_aggregate_and_proof",
            Self::Attestation { .. } => "beacon_attestation",
            Self::PayloadAttestation(_) => "payload_attestation_message",
        }
    }

    /// The blocks whose post-state a check of this message reads.
    /// An attester slashing reads the head state, so it names no block.
    pub(super) fn named_states(&self) -> Vec<Root> {
        match self {
            Self::Aggregate(signed) => {
                let data = &signed.message.aggregate.data;
                vec![data.beacon_block_root, data.target.root]
            }
            Self::Attestation { attestation, .. } => {
                vec![
                    attestation.data.beacon_block_root,
                    attestation.data.target.root,
                ]
            }
            Self::PayloadAttestation(message) => vec![message.data.beacon_block_root],
            Self::VoluntaryExit(_) | Self::ProposerSlashing(_) | Self::AttesterSlashing(_) => {
                Vec::new()
            }
        }
    }

    /// What the message does once it is ACCEPT, where cl-verify found each of `sets` VALID.
    pub(crate) fn effect(self, sets: Vec<SignatureSet>) -> Option<Effect<E>> {
        match self {
            Self::AttesterSlashing(slashing) => {
                Some(Effect::Slashing(ValidSlashing { slashing, sets }))
            }
            Self::Aggregate(signed) => Some(Effect::Vote(Box::new(ValidVote {
                attestation: Arc::unwrap_or_clone(signed).message.aggregate,
                checked: Checked::InGossip,
            }))),
            Self::Attestation { attestation, .. } => Some(Effect::SingleVote(attestation)),
            Self::PayloadAttestation(message) => {
                Some(Effect::PtcVote(ValidPtcVote { message, sets }))
            }
            Self::VoluntaryExit(_) | Self::ProposerSlashing(_) => None,
        }
    }

    /// The checks that need no BLS, on the network of `config`. It changes nothing.
    ///
    /// While the head is old ([`HeadView::is_old`]), a REJECT that comes from its state is IGNORE: a node
    /// that starts from an old checkpoint, or comes back after some time, has the chain behind it, and the
    /// state proves nothing about the message. A message that is wrong on each state stays REJECT.
    ///
    /// The epoch from which an active validator can exit does not change. So an exit that is too early on the
    /// head state is IGNORE if the clock is in that epoch, for a head of each age, and REJECT before it. A
    /// peer that has the first block of the epoch forwards the exit.
    ///
    /// The activation epoch of a validator does not change after it is set. So a slashing with no validator that
    /// is slashable on the head state is IGNORE if the clock is in a later epoch, in which one is slashable.
    pub(super) fn check(
        &self,
        seen: &Seen,
        store: &HeadView<'_, E>,
        now_ms: u64,
        config: &ChainConfig,
    ) -> GossipAnswer {
        let answer = self.check_on_head(seen, store, now_ms, config)?;
        match &answer {
            Verdict::Reject(RejectReason::InvalidOperation(StfError::ExitTooEarly {
                earliest_epoch,
                ..
            })) if *earliest_epoch <= store.epoch_at(now_ms) => {
                Err("the head is before the first epoch of the exit, and the clock is not")
            }
            Verdict::Reject(why) if is_from_head_state(why) && store.is_old(now_ms) => {
                Err("the head is more than an epoch behind the clock")
            }
            Verdict::Reject(RejectReason::InvalidOperation(
                StfError::ValidatorNotSlashable(_) | StfError::NoValidatorSlashed,
            )) if self.is_slashable_after_head(store, now_ms) => Err(
                "the head is before the activation of the slashed validator, and the clock is not",
            ),
            _ => Ok(answer),
        }
    }

    /// Whether the epoch of the clock at `now_ms` is after the one of the head state, and the registry of that
    /// state has a validator that this slashing can slash in the epoch of the clock. The index lists of an
    /// attester slashing must be sorted and unique: its check rejects another list before it reads a validator.
    fn is_slashable_after_head(&self, store: &HeadView<'_, E>, now_ms: u64) -> bool {
        let epoch = store.epoch_at(now_ms);
        let Some(state) = store.head_state() else {
            return false;
        };
        if epoch <= get_current_epoch(state) {
            return false;
        }
        let is_slashable = |index: ValidatorIndex| {
            let validator = state.validators.get(index as usize);
            validator.is_some_and(|validator| is_slashable_validator(validator, epoch))
        };
        match self {
            Self::ProposerSlashing(slashing) => {
                is_slashable(slashing.signed_header_1.message.proposer_index)
            }
            Self::AttesterSlashing(slashing) => {
                let first = &slashing.attestation_1.attesting_indices;
                let second = &slashing.attestation_2.attesting_indices;
                intersection(first, second).into_iter().any(is_slashable)
            }
            _ => false,
        }
    }

    /// The validation function of the topic, as the spec has it.
    fn check_on_head(
        &self,
        seen: &Seen,
        store: &HeadView<'_, E>,
        now_ms: u64,
        config: &ChainConfig,
    ) -> GossipAnswer {
        Ok(match self {
            Self::VoluntaryExit(exit) => {
                let version = config.capella_fork_version();
                let version = version.map_err(|_| "the config has no CAPELLA_FORK_VERSION")?;
                validate_voluntary_exit_gossip(seen, store, exit, now_ms, version)
            }
            Self::ProposerSlashing(slashing) => {
                validate_proposer_slashing_gossip(seen, store, slashing, config.fork_schedule())
            }
            Self::AttesterSlashing(slashing) => {
                validate_attester_slashing_gossip(seen, store, slashing, config.fork_schedule())
            }
            Self::Aggregate(signed) => {
                let status = |root| store.payload_status(root);
                validate_beacon_aggregate_and_proof_gossip(seen, store, signed, now_ms, &status)
            }
            Self::Attestation {
                attestation,
                subnet_id,
            } => {
                let status = |root| store.payload_status(root);
                let subnet = *subnet_id;
                validate_beacon_attestation_gossip(
                    seen,
                    store,
                    attestation,
                    now_ms,
                    subnet,
                    &status,
                )
            }
            Self::PayloadAttestation(message) => {
                let gloas = config.fork_schedule().fork_epoch(ForkName::Gloas);
                let gloas = gloas.ok_or("the config has no GLOAS_FORK_EPOCH")?;
                validate_payload_attestation_message_gossip(seen, store, message, now_ms, gloas)
            }
        })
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
    /// The ones of the core, for all messages: a copy of a message or a bad signature costs no walk.
    pub(super) walks: RefCell<&'a mut FinalizedWalks>,
    /// Where a shuffle runs.
    pub(super) runtime: &'a Handle,
}

impl<E: Preset> HeadView<'_, E> {
    /// The slot of `now_ms` (Unix milliseconds).
    fn slot_at(&self, now_ms: u64) -> Slot {
        now_ms.saturating_sub(self.genesis_time_ms()) / self.slot_duration_ms()
    }

    /// The last epoch that a peer can be in at `now_ms`: its clock can be ahead by the disparity.
    fn epoch_at(&self, now_ms: u64) -> Epoch {
        E::epoch_at_slot(self.slot_at(now_ms.saturating_add(MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS)))
    }

    /// Whether the head is more than an epoch behind the slot of `now_ms` (Unix milliseconds).
    fn is_old(&self, now_ms: u64) -> bool {
        let now = self.slot_at(now_ms);
        self.head_state()
            .is_some_and(|state| now > state.slot.saturating_add(E::slots_per_epoch()))
    }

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

    fn finalized_ancestor(&self, root: Root) -> Result<Root, IgnoreReason> {
        self.walks.borrow_mut().ancestor(self.store, root)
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
        if let Err(error) = on_attester_slashing(store, &CheckedSets(&self.sets), &self.slashing) {
            tracing::warn!(%error, "a valid attester slashing did not reach fork choice");
        }
    }
}

/// A payload attestation message, and its signature set, which cl-verify found VALID.
pub(crate) struct ValidPtcVote {
    message: Box<PayloadAttestationMessage>,
    sets: Vec<SignatureSet>,
}

impl ValidPtcVote {
    /// `on_payload_attestation_message` from the wire: the vote at each PTC position of the validator.
    /// `false` if fork choice refuses it, and then `store` does not change. This is no fault of the
    /// message: gossip takes it until 500 ms after its slot, where fork choice wants the current slot.
    /// Gossip also reads the PTC of the head state, and fork choice the one of the attested block.
    pub(super) fn apply<E: Preset>(&self, store: &mut Store<E>) -> bool {
        let checked = CheckedSets(&self.sets);
        let applied = on_payload_attestation_message(store, &checked, &self.message, false);
        if let Err(error) = &applied {
            tracing::debug!(%error, "fork choice refused a payload attestation");
        }
        applied.is_ok()
    }
}

/// The signature sets of one message that cl-verify found VALID, as the verdicts of fork choice: for
/// the same signers, root and signature only. Another set has no verdict. cl-verify takes the key of
/// a gossip signer from the finalized registry, so its index is the same key in the head state, in
/// the justified state and in the state of an attested block.
struct CheckedSets<'a>(&'a [SignatureSet]);

impl<E: Preset> SignatureVerifier<E> for CheckedSets<'_> {
    fn verify_signature_sets(
        &self,
        _: &BeaconState<E>,
        sets: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        if sets.iter().all(|set| self.0.contains(set)) {
            Ok(true)
        } else {
            Err(BackendError("cl-verify did not check this set".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::verdict::ElVerdict;
    use consensus_types::primitives::Hash32;
    use consensus_types::Minimal;
    use fork_choice::get_forkchoice_store;
    use state_transition::state_root;
    use state_transition::testing::{genesis_state, signed_block};
    use std::sync::atomic::{AtomicU64, Ordering};

    /// The status that the EL gave the payload of a block is the one of a vote for that payload.
    #[tokio::test]
    async fn the_payload_status_of_a_block_is_the_verdict_of_the_el() {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        let mut block = signed_block::<Minimal>(0, 0).message;
        let (hash, parent) = (Hash32::repeat_byte(2), Hash32::repeat_byte(1));
        block.body.signed_execution_payload_bid.message.block_hash = hash;
        block.state_root = state_root(&mut state).unwrap();
        let slot_ms = NonZeroU64::new(6_000).unwrap();
        let store = get_forkchoice_store(state, block, slot_ms).unwrap();
        let root = store.finalized_checkpoint().root;
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(parent),
        };
        for (verdict, want) in [
            (None, PayloadValidationStatus::NotValidated),
            (
                Some(ElVerdict::Optimistic),
                PayloadValidationStatus::NotValidated,
            ),
            (Some(ElVerdict::Valid), PayloadValidationStatus::Valid),
            (Some(invalid), PayloadValidationStatus::Invalidated),
        ] {
            let mut statuses = ExecutionStatuses::new();
            if let Some(verdict) = &verdict {
                statuses.record(hash, parent, verdict);
            }
            let mut committees = Committees::default();
            let mut walks = FinalizedWalks::default();
            let view = HeadView {
                store: &store,
                head: root,
                statuses: &statuses,
                committees: RefCell::new(&mut committees),
                walks: RefCell::new(&mut walks),
                runtime: &Handle::current(),
            };
            assert_eq!(view.payload_status(root), want, "{verdict:?}");
        }
    }

    /// Only what a later state can change. A vote reads the state of its target, not the head.
    #[test]
    fn a_fault_of_the_message_does_not_come_from_the_head_state() {
        let (index, slot) = (5, 1);
        for reason in [
            RejectReason::UnknownValidator(index),
            RejectReason::NotInPtc {
                validator_index: index,
                slot,
            },
            RejectReason::InvalidOperation(StfError::UnknownValidator(index)),
        ] {
            assert!(is_from_head_state(&reason), "{reason:?}");
        }
        for reason in [
            RejectReason::InvalidSignature,
            RejectReason::NotInCommittee(index),
            RejectReason::InvalidOperation(StfError::InvalidIndexedAttestation),
            RejectReason::InvalidOperation(StfError::NotSlashableAttestationData),
            RejectReason::InvalidOperation(StfError::ProposerSlashingSameHeaders),
        ] {
            assert!(!is_from_head_state(&reason), "{reason:?}");
        }
    }

    /// A clock that goes back during the timer gives the wait more time.
    #[tokio::test(start_paused = true)]
    async fn only_the_clock_ends_the_wait_for_a_slot() {
        let now = Arc::new(AtomicU64::new(1_000));
        let read = Arc::clone(&now);
        let clock: UnixClock = Arc::new(move || u128::from(read.load(Ordering::SeqCst)));
        let wait = tokio::spawn(SlotStart::new(1_300, clock).wait());
        tokio::task::yield_now().await;
        now.store(1_290, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(305)).await;
        assert!(!wait.is_finished(), "the clock is 10 ms before the slot");
        now.store(1_300, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(wait.is_finished());
    }
}
