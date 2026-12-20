//! Whether the EL answers ([`ElReach`]), for `SyncStatus.el_offline`.
//!
//! The state comes from the results of the calls that cl-chain makes to cl-engine: newPayload and
//! forkchoiceUpdated. What each result says is in [`Heard`].
//!
//! - **The order** of two calls is the order of their places (session and `seq`) in cl-engine, which runs
//!   them one at a time. A call without a place yet has the order of its start.
//! - **Offline**: a call ended in silence, and no call after it had an answer.
//! - **A `TIMEOUT` of cl-engine** counts only if no call before it is in flight. cl-engine also gives it
//!   for a call that it held back for the one before and never sent. The end of that one then says if the
//!   EL answers. The first call in flight always counts, so an EL that hangs shows.
//! - **Online**: from the first answer of the EL, also SYNCING. Before the first call ends, the EL
//!   counts as online.
//! - **An idle node**: a node with no new head makes no call. So the
//!   [`FcuSender`](super::client::FcuSender) of a node repeats its last call when none of the two clients
//!   has a call in flight, and the last one ended one slot ago ([`ElReach::idle`]). An EL that stops
//!   answering shows after one slot and the end of that call: at most 22 s with slots of 12 s while
//!   cl-engine answers (10 s is [`FCU_CALL_TIMEOUT`](super::client::FCU_CALL_TIMEOUT)). A cl-engine that
//!   takes connections and hangs can add two [`CALL_TIMEOUT`](super::client::CALL_TIMEOUT), 12 s. An EL
//!   that is back shows at the next call: at most one slot, or the longest pause before a retry
//!   ([`BACKOFF_MAX`](super::client::BACKOFF_MAX)), and the time of that call.
//! - **A halted core** makes no call, so the state stays.
//! - **A limit**: an EL that is too slow for one call counts as offline until its next answer.

use ethswarm_proto::engine as pb;
use pb::{EngineErrorKind as Error, PayloadStatusKind as Kind};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

/// What the end of a call says of the EL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Heard {
    /// The EL answered: a status, or a JSON-RPC error.
    Answer,
    /// No answer of the EL: cl-engine cannot reach it, or it gave an HTTP error. Or cl-engine itself
    /// cannot be reached, or did not answer in time.
    Silence,
    /// cl-engine answered `TIMEOUT`: the EL was too slow, or the call was not sent to it.
    Timeout,
    /// Nothing of the EL: cl-engine refused the call, or its answer does not say.
    Nothing,
}

impl Heard {
    /// What cl-engine's `error` says. It puts the HTTP status of the EL in the `rpc_code` of `OTHER`. A
    /// JSON-RPC error with no kind of its own is `OTHER` too, with its code. So two sorts of codes do not
    /// count as the answer that they are: one from 100 to 599, but not 200, reads as an HTTP error, and
    /// 0, or one that is not an `i32`, reads as an error of cl-engine. The Engine API has only negative
    /// codes.
    #[must_use]
    pub fn of_error(error: &pb::EngineError) -> Self {
        match Error::try_from(error.kind) {
            Ok(Error::ElUnreachable) => Self::Silence,
            Ok(Error::Timeout) => Self::Timeout,
            Ok(Error::Other) => match error.rpc_code {
                0 => Self::Nothing,
                200 => Self::Answer,
                100..=599 => Self::Silence,
                _ => Self::Answer,
            },
            Ok(Error::Unspecified | Error::StaleSession) | Err(_) => Self::Nothing,
            Ok(
                Error::UnsupportedFork
                | Error::InvalidParams
                | Error::UnknownPayload
                | Error::InvalidForkchoiceState
                | Error::InvalidPayloadAttributes
                | Error::TooLargeRequest,
            ) => Self::Answer,
        }
    }

    /// What a response with `status` and no error says.
    #[must_use]
    pub fn of_status(status: Option<&pb::PayloadStatus>) -> Self {
        match status.map(|status| Kind::try_from(status.status)) {
            None | Some(Ok(Kind::Unspecified) | Err(_)) => Self::Nothing,
            Some(Ok(_)) => Self::Answer,
        }
    }
}

/// Whether the EL answers (see the module docs). A clone shares the state.
#[derive(Clone, Debug, Default)]
pub struct ElReach(Arc<Shared>);

#[derive(Debug, Default)]
struct Shared {
    calls: Mutex<Calls>,
    /// Written under the lock of `calls`.
    offline: watch::Sender<bool>,
    /// Told when the last call in flight ends.
    none_left: Notify,
}

#[derive(Debug, Default)]
struct Calls {
    /// The last number given to a call.
    last: u64,
    /// The calls in flight.
    out: usize,
    /// The numbers of those that have their place in cl-engine.
    placed: BTreeSet<u64>,
    /// The highest number of a call that had an answer.
    answered: u64,
    /// The end of the last call, but for one that came too late to say anything.
    ended: Option<Instant>,
}

impl Calls {
    fn number(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    /// Whether the EL is offline after `heard` at the end of call `number`: `None` if that says nothing.
    fn offline(&mut self, number: u64, heard: Heard) -> Option<bool> {
        let held_back = self.placed.first().is_some_and(|first| *first < number);
        match heard {
            Heard::Answer => {
                self.answered = self.answered.max(number);
                Some(false)
            }
            Heard::Timeout if held_back => None,
            Heard::Silence | Heard::Timeout => Some(true),
            Heard::Nothing => None,
        }
    }
}

impl ElReach {
    /// The EL does not answer.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        *self.0.offline.borrow()
    }

    /// [`Self::is_offline`], and its changes.
    #[must_use]
    pub fn watch(&self) -> watch::Receiver<bool> {
        self.0.offline.subscribe()
    }

    /// A call starts now.
    #[must_use]
    pub fn call(&self) -> ReachCall {
        let mut calls = self.lock();
        calls.out += 1;
        ReachCall {
            reach: self.clone(),
            number: calls.number(),
            heard: Heard::Silence,
        }
    }

    /// No call is in flight, and the last one ended `time` ago or before. Also if there was none.
    #[must_use]
    pub fn is_idle(&self, time: Duration) -> bool {
        let calls = self.lock();
        calls.out == 0 && calls.ended.is_none_or(|ended| ended.elapsed() >= time)
    }

    /// Resolves once [`Self::is_idle`].
    pub async fn idle(&self, time: Duration) {
        loop {
            let none_left = self.0.none_left.notified();
            tokio::pin!(none_left);
            // Before the look at the calls, so that no end of one is missed.
            none_left.as_mut().enable();
            let (out, ended) = {
                let calls = self.lock();
                (calls.out, calls.ended)
            };
            match ended {
                _ if out > 0 => none_left.await,
                Some(ended) if ended.elapsed() < time => {
                    tokio::time::sleep_until(ended + time).await;
                }
                _ => return,
            }
        }
    }

    fn end(&self, number: u64, heard: Heard) {
        let mut calls = self.lock();
        calls.placed.remove(&number);
        calls.out -= 1;
        if calls.out == 0 {
            self.0.none_left.notify_waiters();
        }
        let silent = matches!(heard, Heard::Silence | Heard::Timeout);
        if silent && number < calls.answered {
            return;
        }
        calls.ended = Some(Instant::now());
        let Some(offline) = calls.offline(number, heard) else {
            return;
        };
        let changed = self.0.offline.send_if_modified(|was| {
            let changed = *was != offline;
            *was = offline;
            changed
        });
        match (changed, offline) {
            (true, true) => tracing::warn!(el_offline = true, "the EL does not answer"),
            (true, false) => tracing::info!(el_offline = false, "the EL answers again"),
            (false, _) => {}
        }
    }

    fn lock(&self) -> MutexGuard<'_, Calls> {
        self.0.calls.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One call in flight. Dropped before [`Self::ended`], it ended in silence: it is lost, or its
/// caller stopped waiting.
#[derive(Debug)]
pub struct ReachCall {
    reach: ElReach,
    /// Its place in the order of the calls, from 1.
    number: u64,
    heard: Heard,
}

impl ReachCall {
    /// The call gets its place in cl-engine from `take`. Two calls have the same order here and there.
    pub fn placed<T>(&mut self, take: impl FnOnce() -> T) -> T {
        let mut calls = self.reach.lock();
        calls.placed.remove(&self.number);
        self.number = calls.number();
        calls.placed.insert(self.number);
        take()
    }

    /// The call ended, and `heard` is what it says.
    pub fn ended(mut self, heard: Heard) {
        self.heard = heard;
    }
}

impl Drop for ReachCall {
    fn drop(&mut self) {
        self.reach.end(self.number, self.heard);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOT: Duration = Duration::from_secs(12);

    fn error(kind: i32, rpc_code: i32) -> Heard {
        Heard::of_error(&pb::EngineError {
            kind,
            rpc_code,
            message: String::new(),
        })
    }

    fn status(kind: i32) -> Heard {
        Heard::of_status(Some(&pb::PayloadStatus {
            status: kind,
            ..Default::default()
        }))
    }

    #[test]
    fn each_error_says_if_the_el_answered() {
        let cases = [
            (Error::ElUnreachable, 0, Heard::Silence),
            (Error::Timeout, 0, Heard::Timeout),
            (Error::Other, 100, Heard::Silence),
            (Error::Other, 401, Heard::Silence),
            (Error::Other, 503, Heard::Silence),
            (Error::Other, 599, Heard::Silence),
            (Error::Other, 99, Heard::Answer),
            (Error::Other, 200, Heard::Answer),
            (Error::Other, 600, Heard::Answer),
            (Error::Other, 0, Heard::Nothing),
            (Error::StaleSession, 0, Heard::Nothing),
            (Error::Unspecified, 0, Heard::Nothing),
            (Error::Other, -32000, Heard::Answer),
            (Error::UnsupportedFork, -38005, Heard::Answer),
            (Error::InvalidParams, -32602, Heard::Answer),
            (Error::UnknownPayload, -38001, Heard::Answer),
            (Error::InvalidForkchoiceState, -38002, Heard::Answer),
            (Error::InvalidPayloadAttributes, -38003, Heard::Answer),
            (Error::TooLargeRequest, -38004, Heard::Answer),
        ];
        for (kind, code, heard) in cases {
            assert_eq!(error(kind as i32, code), heard, "{kind:?} {code}");
        }
        assert_eq!(error(99, -32000), Heard::Nothing);
    }

    #[test]
    fn each_known_status_is_an_answer() {
        for kind in [
            Kind::Valid,
            Kind::Invalid,
            Kind::Syncing,
            Kind::Accepted,
            Kind::InvalidBlockHash,
        ] {
            assert_eq!(status(kind as i32), Heard::Answer, "{kind:?}");
        }
        assert_eq!(status(Kind::Unspecified as i32), Heard::Nothing);
        assert_eq!(status(99), Heard::Nothing);
        assert_eq!(Heard::of_status(None), Heard::Nothing);
    }

    #[test]
    fn silence_is_offline_until_the_first_answer() {
        let reach = ElReach::default();
        assert!(!reach.is_offline(), "no call has ended");
        reach.call().ended(Heard::Nothing);
        assert!(!reach.is_offline());
        reach.call().ended(Heard::Silence);
        assert!(reach.is_offline());
        reach.call().ended(Heard::Nothing);
        assert!(reach.is_offline(), "a refusal of cl-engine is no answer");
        reach.call().ended(Heard::Answer);
        assert!(!reach.is_offline());
        drop(reach.call());
        assert!(reach.is_offline(), "a call that its caller gave up");
    }

    /// A call that started before an answered one, and ends in silence after it, is old news. An
    /// answer counts whenever it comes.
    #[test]
    fn a_late_silence_does_not_undo_the_answer_of_a_later_call() {
        let reach = ElReach::default();
        let [early, late] = [reach.call(), reach.call()];
        late.ended(Heard::Answer);
        early.ended(Heard::Silence);
        assert!(!reach.is_offline());

        let [early, late] = [reach.call(), reach.call()];
        late.ended(Heard::Silence);
        assert!(reach.is_offline());
        early.ended(Heard::Answer);
        assert!(!reach.is_offline());
    }

    /// A number in the order of the places, as the order of cl-engine.
    fn place(call: &mut ReachCall) -> u64 {
        call.placed(|| ());
        call.number
    }

    /// The first call to start gets its place last. So it is the later one, and its failure counts.
    #[test]
    fn the_order_of_two_calls_is_that_of_their_places() {
        let reach = ElReach::default();
        let [mut first, mut second] = [reach.call(), reach.call()];
        assert!(place(&mut second) < place(&mut first));
        second.ended(Heard::Answer);
        first.ended(Heard::Silence);
        assert!(reach.is_offline());
    }

    /// cl-engine holds a call back for the one before it, and answers `TIMEOUT` without a send. That says
    /// nothing while the one before is in flight, whose end decides. A call that has no place in
    /// cl-engine yet, or one after it, holds nothing back.
    #[test]
    fn a_timeout_behind_another_call_says_nothing() {
        let reach = ElReach::default();
        let [mut slow, mut held] = [reach.call(), reach.call()];
        place(&mut slow);
        place(&mut held);
        held.ended(Heard::Timeout);
        assert!(!reach.is_offline(), "the EL is busy with the call before");
        slow.ended(Heard::Answer);
        assert!(!reach.is_offline());

        let [mut first, mut held] = [reach.call(), reach.call()];
        place(&mut first);
        place(&mut held);
        held.ended(Heard::Silence);
        assert!(reach.is_offline(), "no connection is not a timeout");
        reach.call().ended(Heard::Answer);

        let _dials = reach.call();
        let mut last = reach.call();
        place(&mut last);
        first.ended(Heard::Timeout);
        assert!(!reach.is_offline(), "a later call had an answer");
        let mut first = reach.call();
        assert!(place(&mut first) > last.number);
        last.ended(Heard::Timeout);
        assert!(reach.is_offline(), "the first call in flight counts");
    }

    /// No call is idle time while one is in flight, however long it takes. The wait counts from the end
    /// of the last one.
    #[tokio::test(start_paused = true)]
    async fn idle_is_a_slot_after_the_end_of_the_last_call() {
        let reach = ElReach::default();
        let start = Instant::now();
        reach.call().ended(Heard::Nothing);
        let calls = async {
            tokio::time::sleep(SLOT / 2).await;
            let [first, second] = [reach.call(), reach.call()];
            tokio::time::sleep(SLOT).await;
            assert!(!reach.is_idle(SLOT));
            first.ended(Heard::Answer);
            tokio::time::sleep(SLOT).await;
            assert!(!reach.is_idle(SLOT), "the second call is in flight");
            second.ended(Heard::Answer);
        };
        tokio::join!(reach.idle(SLOT), calls);
        assert_eq!(start.elapsed(), SLOT / 2 + SLOT * 3);
        assert!(reach.is_idle(SLOT));
        reach.idle(SLOT).await;
        assert_eq!(start.elapsed(), SLOT / 2 + SLOT * 3, "it is idle already");
    }

    /// A failure that is too late to say anything does not put off the repeat.
    #[tokio::test(start_paused = true)]
    async fn a_late_silence_does_not_start_the_idle_time_again() {
        let reach = ElReach::default();
        let [early, late] = [reach.call(), reach.call()];
        let answered = Instant::now();
        late.ended(Heard::Answer);
        tokio::time::sleep(SLOT / 2).await;
        early.ended(Heard::Silence);
        reach.idle(SLOT).await;
        assert_eq!(answered.elapsed(), SLOT);
    }
}
