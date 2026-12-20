//! What an import keeps while its signature sets are at cl-verify ([`Steps`]).
//!
//! The core does not wait for cl-verify on its own thread in an import of a block. The import starts a
//! call on the runtime and stops, and the core goes on with other work. With the answer, the import runs
//! again from its first check, so each check sees the state of the core at that time: a parent that
//! finality took, a verdict of the EL or a clock that moved. The steps that must not run two times, or
//! that cost much, are here: the verdicts of cl-verify, the charge of the walk, the state of the walk and
//! the transition.
//!
//! The post-state of the transition is only here until the block sets are VALID. The transition runs
//! while cl-verify checks them, so the two take no longer than the slower one. No verdict on the
//! transition comes before the one of cl-verify.

use super::actor::{now_on, verdict_by, NO_VERDICT_IN_TIME};
use crate::import::block::{Imported, NotImported};
use crate::verify::client::{BlsOutcome, BlsVerifier};
use consensus_types::gloas::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::Root;
use consensus_types::signing::SignatureSet;
use ethswarm_proto::verify::BlsSet;
use state_transition::{Preset, StfError};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::sync::Arc;
use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tree_hash::TreeHash;

/// Why an import stops for an answer of cl-verify. No caller sees it.
pub(super) const PAUSED: &str = "the import waits for cl-verify";

/// The answer to one call of an import.
pub(super) enum Answer {
    /// On the proposer set that was asked.
    Proposer(Vec<BlsSet>, BlsOutcome),
    Deposits(Vec<(SignatureSet, BlsOutcome)>),
    /// On the sets of the block.
    Block(BlsOutcome),
}

/// A call of an import. It ends with its drop.
pub(super) struct CallOut(JoinHandle<Answer>);

impl CallOut {
    /// The answer, one time. `Err` (why, for the log) if the call is lost.
    pub(super) async fn answer(&mut self) -> Result<Answer, String> {
        let answer = (&mut self.0).await;
        answer.map_err(|e| format!("the VerifyBls call failed: {e}"))
    }

    /// Ends the call before its answer, and waits for that. `BlsClient` closes the stream of such a call.
    /// No other call of the core is on it then, and the next one opens a new stream.
    pub(super) async fn end(&mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}

impl Drop for CallOut {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The steps of one import that are done (see the module docs).
pub(super) struct Steps<E: Preset> {
    /// Of each call of the import. A pause does not move it.
    deadline: Instant,
    root: Cell<Option<Root>>,
    /// The floor looked at the free space for this import.
    pub(super) looked: Cell<bool>,
    proposer: RefCell<Vec<(Vec<BlsSet>, BlsOutcome)>>,
    /// The deposit sets went to cl-verify. One time: a set can stay without a verdict.
    pub(super) deposits_asked: Cell<bool>,
    /// The admission budget has the charge of the walk.
    pub(super) charged: Cell<bool>,
    /// The state at the end of the walk.
    pub(super) walked: Cell<Option<BeaconState<E>>>,
    transition: Cell<Option<Result<Imported<E>, NotImported>>>,
    block: Cell<Option<BlsOutcome>>,
    /// The call that is out.
    call: RefCell<Option<CallOut>>,
}

impl<E: Preset> Steps<E> {
    pub(super) fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            root: Cell::new(None),
            looked: Cell::new(false),
            proposer: RefCell::default(),
            deposits_asked: Cell::new(false),
            charged: Cell::new(false),
            walked: Cell::new(None),
            transition: Cell::new(None),
            block: Cell::new(None),
            call: RefCell::new(None),
        }
    }

    pub(super) fn deadline(&self) -> Instant {
        self.deadline
    }

    /// The root of `block`, the block of this import.
    pub(super) fn root_of(&self, block: &SignedBeaconBlock<E>) -> Root {
        let root = self.root.get();
        let root = root.unwrap_or_else(|| block.message.tree_hash_root());
        self.root.set(Some(root));
        root
    }

    /// Starts `call`. The import must stop, and the core takes the call with [`Self::take_call`].
    pub(super) fn start(
        &self,
        runtime: &Handle,
        call: impl Future<Output = Answer> + Send + 'static,
    ) {
        *self.call.borrow_mut() = Some(CallOut(runtime.spawn(call)));
    }

    /// The call that this run of the import started. `None` if the import has its outcome.
    pub(super) fn take_call(&self) -> Option<CallOut> {
        self.call.borrow_mut().take()
    }

    /// The verdict on the proposer set `sets`, if cl-verify gave it already. Else the call for it starts.
    pub(super) fn proposer_verdict<V: BlsVerifier + 'static>(
        &self,
        sets: Vec<BlsSet>,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> BlsOutcome {
        let known = self.proposer.borrow();
        if let Some((_, outcome)) = known.iter().find(|(asked, _)| *asked == sets) {
            return outcome.clone();
        }
        let (verifier, deadline) = (Arc::clone(verifier), self.deadline);
        self.start(runtime, async move {
            let outcome = verdict_by(&*verifier, sets.clone(), deadline).await;
            Answer::Proposer(sets, outcome)
        });
        BlsOutcome::NoVerdict(PAUSED.into())
    }

    /// Starts the call for the block sets `sets`, and lets the transition go on as if they were VALID.
    /// Only the first batch of a transition: no rule of the spec has a second one, so it has no verdict.
    /// Past the deadline there is no call, and the transition stops here.
    pub(super) fn check_block<V: BlsVerifier + 'static>(
        &self,
        sets: Vec<BlsSet>,
        verifier: &Arc<V>,
        runtime: &Handle,
    ) -> BlsOutcome {
        if self.call.borrow().is_some() {
            return BlsOutcome::NoVerdict("a second batch of sets in one transition".into());
        }
        if now_on(runtime) >= self.deadline {
            return BlsOutcome::NoVerdict(format!("{NO_VERDICT_IN_TIME}: no time left"));
        }
        let (verifier, deadline) = (Arc::clone(verifier), self.deadline);
        self.start(runtime, async move {
            Answer::Block(verdict_by(&*verifier, sets, deadline).await)
        });
        BlsOutcome::Valid
    }

    /// Takes `imported`, what the transition gave. Gives it back if no call for the block sets is out:
    /// then it failed before them. A post-state without that call is no import.
    pub(super) fn keep_transition(
        &self,
        imported: Result<Imported<E>, NotImported>,
    ) -> Option<NotImported> {
        if self.call.borrow().is_some() {
            self.transition.set(Some(imported));
            return None;
        }
        Some(imported.err().unwrap_or_else(|| {
            NotImported::Ignored("the transition sent no signature set to cl-verify".into())
        }))
    }

    pub(super) fn add_proposer(&self, sets: Vec<BlsSet>, outcome: BlsOutcome) {
        self.proposer.borrow_mut().push((sets, outcome));
    }

    pub(super) fn add_block(&self, outcome: BlsOutcome) {
        self.block.set(Some(outcome));
    }

    /// What the block is, once the transition and the block sets have an answer. An INVALID set goes
    /// before an error of the transition, and without a verdict the error is no proof.
    pub(super) fn take_imported(&self) -> Option<Result<Imported<E>, NotImported>> {
        let outcome = self.block.take()?;
        let imported = self.transition.take()?;
        Some(match outcome {
            BlsOutcome::Valid => imported,
            BlsOutcome::Invalid => Err(NotImported::Invalid(StfError::InvalidBlockSignature)),
            BlsOutcome::NoVerdict(why) => Err(NotImported::Ignored(why)),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use consensus_types::Minimal;

    fn refused() -> Result<Imported<Minimal>, NotImported> {
        Err(NotImported::Invalid(StfError::UnknownValidator(7)))
    }

    /// The steps of an import whose call for the block sets is out, and its transition gave `refused`.
    async fn after_transition() -> Steps<Minimal> {
        let steps = Steps::new(Instant::now());
        steps.start(&Handle::current(), async {
            Answer::Block(BlsOutcome::Valid)
        });
        assert_eq!(steps.keep_transition(refused()), None);
        steps
    }

    /// An error of the transition is a proof only if the block sets are VALID.
    #[tokio::test]
    async fn the_verdict_of_the_block_sets_goes_before_the_transition() {
        let signature = NotImported::Invalid(StfError::InvalidBlockSignature);
        let late = || "late".to_owned();
        for (outcome, want) in [
            (BlsOutcome::Valid, refused().unwrap_err()),
            (BlsOutcome::Invalid, signature),
            (BlsOutcome::NoVerdict(late()), NotImported::Ignored(late())),
        ] {
            let steps = after_transition().await;
            assert!(steps.take_imported().is_none(), "no verdict yet");
            steps.add_block(outcome.clone());
            let imported = steps.take_imported();
            assert_eq!(imported.unwrap().unwrap_err(), want, "{outcome:?}");
        }
    }

    struct NoCall;

    impl BlsVerifier for NoCall {
        async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
            panic!("no time is left for a call")
        }
    }

    /// Past the deadline, the rest of the transition does not run for nothing.
    #[tokio::test]
    async fn the_block_sets_have_no_call_past_the_deadline() {
        let steps = Steps::<Minimal>::new(Instant::now());
        let outcome = steps.check_block(Vec::new(), &Arc::new(NoCall), &Handle::current());
        assert!(matches!(outcome, BlsOutcome::NoVerdict(_)), "{outcome:?}");
        assert!(steps.take_call().is_none());
    }

    /// A transition that stopped before its signature sets has its outcome at once.
    #[test]
    fn a_transition_without_a_call_has_its_outcome() {
        let steps = Steps::<Minimal>::new(Instant::now());
        assert_eq!(steps.keep_transition(refused()), refused().err());
        assert!(steps.take_call().is_none());
    }
}
