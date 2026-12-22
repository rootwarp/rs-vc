//! cl-chain's clients of cl-engine (`ethswarm.engine.v1`): [`FcuSender`] for
//! `ForkchoiceUpdated` (below), and [`NewPayloadClient`] for `NewPayload` (see its docs), whose
//! answers become an [`ElVerdict`]. Both take the session and the `seq` of their calls from the
//! process's one [`EngineSeq`].
//!
//! The `ForkchoiceUpdated` sender:
//!
//! - **Latest wins.** One task sends; [`FcuSender::send`] only puts the arguments in a
//!   one-value slot. A value that is replaced before the task took it is never sent, and is
//!   counted in `chain_fcu_coalesced_total`. So after a stall (a slow EL, cl-engine away) only
//!   the latest arguments go out.
//! - **`seq`.** Every call takes the next value of the process's one [`EngineSeq`], which
//!   cl-engine's queue orders calls by. It counts in one cl-engine session, over each reconnect,
//!   and a retry takes a new one. cl-engine answers `STALE_SESSION` when its session is another
//!   one: it has restarted, or the other client has opened a new one. The call was not sent to the
//!   EL. The task then opens a new session and sends the latest arguments there at once. A second
//!   `STALE_SESSION` in a row is retried after the backoff.
//! - **A lost `seq`.** cl-engine may never have seen the `seq` of a call that it did not answer.
//!   The next call in that session would wait for it, up to 8 s. So such a call ends the session
//!   for both clients, and the next call opens another. A call of the old session that waits in
//!   cl-engine is then `STALE_SESSION`, and its client sends it again.
//! - **The wait.** The request asks for no raised wait (`timeout_ms` 0). So cl-engine gives the
//!   EL the spec's 8 s ([`FORKCHOICE_UPDATED_TIMEOUT`]) and answers by its end. It answers with
//!   the EL's status, or `EngineError` `TIMEOUT`. The sender waits longer for that answer:
//!   [`FCU_CALL_TIMEOUT`] (10 s). It sends that wait as the request's `grpc-timeout`. cl-engine
//!   sends a queued call to the EL only while the EL's wait and a 0.5 s margin fit inside it.
//!   Otherwise it answers `TIMEOUT` unsent (retried below; nothing reached the EL). So a call
//!   sent in time has 0.5 s to spare for the trip back, an `INVALID` included. The margin is a
//!   budget for transport and scheduling, not a bound on them. A call still running at 10 s is
//!   lost: a stuck cl-engine, or a trip back slower than the margin.
//! - **The gate.** Each call is a `ForkchoiceUpdatedGated` stream. cl-engine queues it as it
//!   queues a `ForkchoiceUpdated`. Right before the send to the EL, cl-engine prompts: "ready".
//!   The task answers under the slot's lock, the lock that [`ForkchoiceSink::halt`] takes. It
//!   says "go" unless halted, else "stop". A call is *cleared* once its "go" is on its way. A
//!   cleared call can reach the EL, also after a later halt. A call that is not cleared never
//!   reaches the EL. After a "stop", the task reads on to cl-engine's answer, so that the word
//!   reaches cl-engine.
//! - **The one gated caller.** This sender is the only caller that uses the gate, and it calls
//!   only `ForkchoiceUpdatedGated`. The unary `ForkchoiceUpdated` is not gated: a halt does not
//!   stop a call made through it. cl-engine's method ACL must allow
//!   `/ethswarm.engine.v1.EngineService/ForkchoiceUpdatedGated` for cl-chain. Without it, each
//!   call is refused with `PERMISSION_DENIED` and not retried: forkchoiceUpdated fails closed.
//! - **Retries.** A failure on the way to the EL is retried with the latest arguments (the
//!   failed ones, unless newer ones came). The retry comes after a backoff that doubles from
//!   [`BACKOFF_MIN`] to [`BACKOFF_MAX`] and resets after an answer. Newer arguments end the
//!   backoff, also if they came during the failed call, but they go out no sooner than
//!   [`RETRY_GAP`] after the failure, and the next backoff still doubles. Those failures are:
//!   - No connection to cl-engine's socket within [`CALL_TIMEOUT`], or a server that is not the
//!     expected user.
//!   - No session from cl-engine: `OpenSession` is lost in transport, as a call is (next).
//!   - A call lost in transport: `UNAVAILABLE`, `CANCELLED`, `UNKNOWN`, `DEADLINE_EXCEEDED`, a
//!     stream that ends unanswered, or no answer within [`FCU_CALL_TIMEOUT`]. The
//!     connection is opened again after it. Before the "go", nothing reached the EL. After it,
//!     the EL may have applied the call.
//!   - cl-engine's answer that the EL is unreachable or timed out.
//!
//!   Any other gRPC status is a contract violation, and so is a stream that breaks the framing
//!   rules. Neither is retried: the same arguments would be refused again. Newer ones go out, no
//!   sooner than [`RETRY_GAP`] after the refusal. The repeat (next) can send the same ones, at most once
//!   in each idle time.
//! - **The repeat.** With an idle time, the task sends its last arguments again when no call of either
//!   client is in flight and the last one ended that long ago: a node without a new head must see that
//!   the EL is gone ([`super::reach`]). It is a call as each other one, with the gate and the retries.
//!   The slot's lock decides it: once halted there is none, new arguments go before it, and it needs a
//!   place for its answer as each call does.
//! - **Answers.** The response, `PayloadStatus` included, goes to the caller as it is
//!   ([`FcuSender::outcomes`], and once each through [`ForkchoiceSink::take_outcome`]), an
//!   `EngineError` other than the retried ones too. This module reads no verdict from it. It
//!   reads the status only to count it, and to keep each unread `INVALID` or `INVALID_BLOCK_HASH`
//!   (with no `EngineError`) for `take_outcome`: no answer replaces one. While the caller has
//!   [`MAX_UNREAD_INVALID`] of them to take, the task sends nothing. `SYNCING` and `ACCEPTED` are
//!   answers, not failures: they are not retried.
//! - **Halt** ([`ForkchoiceSink::halt`]). The arguments not taken yet go, and a lost call is not
//!   put back. No call is cleared after the halt: the halt and the "go" each take the slot's
//!   lock. At most one call, cleared before the halt, can still reach the EL after it. Its
//!   answer is an outcome. Once halted, the answer to a call that was not cleared is not an
//!   outcome. The task then ends. The chain core halts the sender when the EL contradicts
//!   itself, and then acts on no answer.
//! - **Publishing.** Whether an answer is an outcome is decided under the slot's lock. An
//!   outcome is kept for `take_outcome` under that lock too. [`FcuSender::outcomes`] is written
//!   right after the lock is released. So a caller that holds a borrow of it can still halt or
//!   send.
//! - **Metrics.** `chain_fcu_sent_total` (calls sent), `chain_fcu_coalesced_total`,
//!   `chain_fcu_errors_total{kind}` ([`FcuErrorKind`]), and `chain_fcu_answers_total{status}`
//!   (the answers with a status of the EL, so a `SYNCING` EL shows there).

use super::fcu::{ForkchoiceArgs, ForkchoiceSink};
use super::reach::{ElReach, Heard, ReachCall};
use super::verdict::{self, ElVerdict, Reason};
use consensus_types::gloas::{ExecutionPayload, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::EthSpec;
use engine_api::new_payload_v5_params_ref;
use ethswarm_proto::engine as pb;
use ipc::frame::{Frame, FrameGuard, InFrame, OutFrame};
use ipc::hello::Generation;
use ipc::{ContractError, Link};
use pb::engine_service_client::EngineServiceClient;
use pb::forkchoice_updated_gated_request_body::Step as Word;
use pb::forkchoice_updated_gated_response_body::Step as Prompt;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::registry::Registry;
use ssz::Encode;
use std::collections::VecDeque;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;
use tonic::{Code, Status};

/// The first pause before a retry.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// The shortest time from a failed or refused call to the next try, also for newer arguments: heads
/// that change fast must not become a storm of connections, sessions and calls. Only the first
/// `STALE_SESSION` in a row is tried again without it.
pub const RETRY_GAP: Duration = Duration::from_millis(250);
/// The longest pause before a retry.
pub const BACKOFF_MAX: Duration = Duration::from_secs(8);
/// How long [`FcuSender`] may take to connect to cl-engine, and then to open a session, before the
/// attempt counts as lost in transport. It then waits [`FCU_CALL_TIMEOUT`] for a forkchoiceUpdated answer.
/// [`NewPayloadClient`] has one wait for both ([`NEW_PAYLOAD_CALL_TIMEOUT`]).
pub const CALL_TIMEOUT: Duration = Duration::from_secs(6);

/// `engine_forkchoiceUpdated`'s timeout (execution-apis `paris.md`, kept by later forks): the
/// wait cl-engine gives the EL (its own `FORKCHOICE_UPDATED_TIMEOUT`, the same 8 s) before it
/// answers `EngineError` `TIMEOUT`. The request asks for no other (`timeout_ms` 0, which never
/// shortens it).
pub const FORKCHOICE_UPDATED_TIMEOUT: Duration = Duration::from_secs(8);

/// How long [`FcuSender`] waits for cl-engine's answer to one forkchoiceUpdated call, from the
/// send. After that the call counts as lost in transport. It is sent as the request's
/// `grpc-timeout`. It is longer than cl-engine's wait for the EL ([`FORKCHOICE_UPDATED_TIMEOUT`]).
/// cl-engine sends a queued call only while that wait, and a margin for the trip back, still
/// end inside this one. Otherwise it answers `TIMEOUT` unsent. So a call sent in time has 0.5 s
/// to spare for the trip back of cl-engine's answer: the EL's status, an `INVALID` included, or
/// its own `TIMEOUT`. The margin is a budget for transport and scheduling, not a bound on them.
/// A call still running at 10 s is lost here. It is retried with the latest arguments, and the
/// EL may still have applied it. With this header, tonic ends the call 10 s after cl-engine
/// reads it. cl-engine's EL wait for a call sent in time ends by about 9.5 s. cl-engine's caller
/// deadline is the shorter of the caller's wait and its 12 s forkchoiceUpdated request deadline.
/// Here that is this 10 s wait.
pub const FCU_CALL_TIMEOUT: Duration = Duration::from_secs(10);

// cl-engine's wait for the EL on forkchoiceUpdated ends before the sender's: its answer, the
// EL's status or its TIMEOUT, comes first. cl-engine is not a dependency of this crate, so
// tests/fcu_order.rs pins this copy to cl-engine's own. It also pins the EL wait and
// cl-engine's margin inside the sender's wait.
const _: () = assert!(FORKCHOICE_UPDATED_TIMEOUT.as_millis() < FCU_CALL_TIMEOUT.as_millis());

/// The order of cl-chain's engine.v1 calls: the open cl-engine session and its `seq`. One per
/// process, shared by every caller.
///
/// The first call opens the session (`OpenSession`), and so does the first one after cl-engine
/// answered `STALE_SESSION`, or did not answer a call. cl-engine retires a session when a newer
/// one opens, so a second `EngineSeq` in use at the same time would retire this one again and
/// again.
#[derive(Clone, Debug)]
pub struct EngineSeq(Arc<Sessions>);

#[derive(Debug)]
struct Sessions {
    /// Records cl-engine's contract violations.
    link: Link,
    /// The session to call in. `None` before the first one, once it was found stale, and once a
    /// call in it got no answer.
    current: Mutex<Option<EngineSession>>,
    /// Held by the one caller that is opening a session, and only while it does.
    opening: tokio::sync::Mutex<()>,
    /// What the calls say of the EL.
    reach: ElReach,
}

impl EngineSeq {
    /// No session yet. `link` is the one to cl-engine: it records a session 0.
    #[must_use]
    pub fn new(link: Link) -> Self {
        Self(Arc::new(Sessions {
            link,
            current: Mutex::default(),
            opening: tokio::sync::Mutex::default(),
            reach: ElReach::default(),
        }))
    }

    /// Whether the EL answers the calls that take their `seq` here.
    #[must_use]
    pub fn reach(&self) -> &ElReach {
        &self.0.reach
    }

    /// The open session, or a new one opened over `client`. One caller at a time opens it, and
    /// the others take it. The caller bounds the wait.
    ///
    /// # Errors
    ///
    /// The gRPC status of a failed `OpenSession`. Session 0 is a contract violation, recorded on
    /// the link.
    pub async fn session(
        &self,
        client: &mut EngineServiceClient<Channel>,
    ) -> Result<EngineSession, Status> {
        if let Some(open) = self.current() {
            return Ok(open);
        }
        let _opening = self.0.opening.lock().await;
        if let Some(open) = self.current() {
            return Ok(open);
        }
        let opened = client.open_session(pb::OpenSessionRequest {}).await?;
        let id = Generation::new(opened.into_inner().session).ok_or_else(|| {
            let err = ContractError::violation("cl-engine opened session 0");
            self.0.link.fail(&err)
        })?;
        let session = EngineSession(Arc::new((id, AtomicU64::new(1))));
        *self.lock() = Some(session.clone());
        tracing::info!("opened a cl-engine session");
        Ok(session)
    }

    /// The place of the next call in `session`, which is `call` of [`Self::reach`]. Dropped before
    /// [`Place::answered`], it retires the session.
    fn place(&self, session: EngineSession, call: &mut ReachCall) -> Place {
        Place {
            order: call.placed(|| session.next()),
            session,
            seq: self.clone(),
            answered: false,
        }
    }

    /// `session` is stale, or lost a call: the next call opens another, unless that has happened
    /// already.
    fn retire(&self, session: &EngineSession) {
        let mut current = self.lock();
        if current
            .as_ref()
            .is_some_and(|open| open.id() == session.id())
        {
            *current = None;
        }
    }

    fn current(&self) -> Option<EngineSession> {
        self.lock().clone()
    }

    fn lock(&self) -> MutexGuard<'_, Option<EngineSession>> {
        self.0
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// One cl-engine session, and the `seq` of its calls: from 1 and strictly increasing.
#[derive(Clone, Debug)]
pub struct EngineSession(Arc<(Generation, AtomicU64)>);

impl EngineSession {
    /// The place of the next call in this session.
    #[must_use]
    pub fn next(&self) -> CallOrder {
        CallOrder {
            session: self.id().get(),
            seq: self.0 .1.fetch_add(1, Ordering::Relaxed),
        }
    }

    fn id(&self) -> Generation {
        self.0 .0
    }
}

/// The place of one call in cl-engine's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallOrder {
    /// The session `seq` counts in.
    pub session: u64,
    /// The call's number in it.
    pub seq: u64,
}

/// The place of a call that is on its way. A call can end with no answer of cl-engine: it is lost,
/// refused, or its future is dropped. Then its `seq` can be missing in cl-engine, and the calls
/// after it would wait for it. So the drop retires the session.
struct Place {
    order: CallOrder,
    session: EngineSession,
    seq: EngineSeq,
    answered: bool,
}

impl Place {
    /// cl-engine answered the call, so it has used up its `seq`.
    fn answered(mut self) {
        self.answered = true;
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if !self.answered {
            self.seq.retire(&self.session);
        }
    }
}

/// cl-engine's answer that the call's session is not the open one. The call was not sent.
fn is_stale_session(error: &pb::EngineError) -> bool {
    error.kind == pb::EngineErrorKind::StaleSession as i32
}

/// The `kind` of `chain_fcu_errors_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FcuErrorKind {
    /// cl-engine's socket refused the connection, or its server is not the expected user.
    Connect,
    /// The call failed with a gRPC status or timed out.
    Rpc,
    /// cl-engine answered with an `EngineError`.
    Engine,
}

impl FcuErrorKind {
    const ALL: [Self; 3] = [Self::Connect, Self::Rpc, Self::Engine];

    /// The `kind` label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Rpc => "rpc",
            Self::Engine => "engine",
        }
    }
}

type KindLabel = [(&'static str, &'static str); 1];

/// The `status` labels of `chain_fcu_answers_total`.
const STATUS_LABELS: [&str; 6] = [
    "valid",
    "invalid",
    "syncing",
    "accepted",
    "invalid_block_hash",
    "unknown",
];

/// The `status` label of `status`: "unknown" if it names no status.
fn status_label(status: &pb::PayloadStatus) -> &'static str {
    use pb::PayloadStatusKind as Kind;
    match Kind::try_from(status.status) {
        Ok(Kind::Valid) => "valid",
        Ok(Kind::Invalid) => "invalid",
        Ok(Kind::Syncing) => "syncing",
        Ok(Kind::Accepted) => "accepted",
        Ok(Kind::InvalidBlockHash) => "invalid_block_hash",
        Ok(Kind::Unspecified) | Err(_) => "unknown",
    }
}

/// `chain_fcu_sent_total`, `chain_fcu_coalesced_total`, `chain_fcu_errors_total{kind}` and
/// `chain_fcu_answers_total{status}`.
#[derive(Clone, Debug, Default)]
pub struct FcuMetrics {
    sent: Counter,
    coalesced: Counter,
    errors: Family<KindLabel, Counter>,
    answers: Family<KindLabel, Counter>,
}

impl FcuMetrics {
    /// Registers the counters in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "chain_fcu_sent",
            "forkchoiceUpdated calls sent to cl-engine",
            metrics.sent.clone(),
        );
        registry.register(
            "chain_fcu_coalesced",
            "forkchoiceUpdated arguments replaced by newer ones before they were sent",
            metrics.coalesced.clone(),
        );
        registry.register(
            "chain_fcu_errors",
            "forkchoiceUpdated calls that failed, by kind",
            metrics.errors.clone(),
        );
        // Every kind is there from the start, at 0.
        for kind in FcuErrorKind::ALL {
            drop(metrics.errors.get_or_create(&[("kind", kind.label())]));
        }
        registry.register(
            "chain_fcu_answers",
            "forkchoiceUpdated calls that the EL answered, by its payload status",
            metrics.answers.clone(),
        );
        for status in STATUS_LABELS {
            drop(metrics.answers.get_or_create(&[("status", status)]));
        }
        metrics
    }

    /// Calls sent so far.
    #[must_use]
    pub fn sent(&self) -> u64 {
        self.sent.get()
    }

    /// Arguments replaced before they were sent, so far.
    #[must_use]
    pub fn coalesced(&self) -> u64 {
        self.coalesced.get()
    }

    /// Errors of `kind` so far.
    #[must_use]
    pub fn errors(&self, kind: FcuErrorKind) -> u64 {
        self.errors.get_or_create(&[("kind", kind.label())]).get()
    }

    /// Answers labelled `status` so far: 0 for a label that is not one.
    #[must_use]
    pub fn answers(&self, status: &str) -> u64 {
        STATUS_LABELS
            .into_iter()
            .find(|label| *label == status)
            .map_or(0, |label| {
                self.answers.get_or_create(&[("status", label)]).get()
            })
    }

    fn error(&self, kind: FcuErrorKind) {
        self.errors.get_or_create(&[("kind", kind.label())]).inc();
    }
}

/// One answered call.
#[derive(Clone, Debug, PartialEq)]
pub struct FcuOutcome {
    /// The call's `seq`. It counts in one session: an answer from before a restart of cl-engine
    /// can have the same one.
    pub seq: u64,
    /// What was sent.
    pub args: ForkchoiceArgs,
    /// cl-engine's response, as it is.
    pub response: pb::ForkchoiceUpdatedResponse,
}

/// Arguments that wait to be sent.
#[derive(Clone, Copy)]
struct Waiting {
    args: ForkchoiceArgs,
    /// Their last call failed, and they wait for the retry.
    failed: bool,
}

/// The last arguments, which go out again when no call is in flight and the last one ended `idle` ago.
#[derive(Clone, Copy)]
struct Repeat<'a> {
    args: ForkchoiceArgs,
    reach: &'a ElReach,
    idle: Duration,
}

/// The one-value slot between [`FcuSender::send`] and the task. Once halted, it is empty for
/// good. `halted` changes only under the lock of `latest`. The task answers cl-engine's prompt
/// under the same lock ([`Slot::clear`]).
#[derive(Default)]
struct Slot {
    latest: Mutex<Option<Waiting>>,
    /// Wakes the task: new arguments, a halt, or an unread answer that the caller took.
    ready: Notify,
    halted: AtomicBool,
    /// Runs once, right before the next lock is taken.
    #[cfg(test)]
    before_lock: Mutex<Option<BeforeLock>>,
}

/// A step a test runs right before [`Slot::lock`] takes the lock.
#[cfg(test)]
type BeforeLock = Box<dyn FnOnce(&Slot) + Send>;

impl Slot {
    /// Puts `args` in the slot: true if they replaced arguments not taken yet.
    fn put(&self, args: ForkchoiceArgs) -> bool {
        let replaced = {
            let mut latest = self.lock();
            if self.halted() {
                return false;
            }
            let waiting = Waiting {
                args,
                failed: false,
            };
            latest.replace(waiting).is_some()
        };
        self.ready.notify_one();
        replaced
    }

    /// Puts back `args` whose call failed, unless newer ones came meanwhile or it is halted.
    fn put_back(&self, args: ForkchoiceArgs) {
        let mut latest = self.lock();
        if !self.halted() {
            latest.get_or_insert(Waiting { args, failed: true });
        }
    }

    /// Takes the latest arguments, or those of `repeat` once the calls are idle, waiting until there
    /// are some and `may_send`: `None` once halted.
    async fn take(
        &self,
        may_send: impl Fn() -> bool,
        repeat: Option<Repeat<'_>>,
    ) -> Option<ForkchoiceArgs> {
        loop {
            let waits_for = {
                let mut latest = self.lock();
                if self.halted() {
                    return None;
                }
                if may_send() {
                    if let Some(waiting) = latest.take() {
                        return Some(waiting.args);
                    }
                    if let Some(due) = repeat.filter(|last| last.reach.is_idle(last.idle)) {
                        return Some(due.args);
                    }
                    repeat
                } else {
                    // Only room or the halt ends this wait, and both wake the task.
                    None
                }
            };
            let idle = async {
                match waits_for {
                    Some(last) => last.reach.idle(last.idle).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = self.ready.notified() => {}
                () = idle => {}
            }
        }
    }

    /// Resolves once there are arguments whose call has not failed, or it is halted.
    async fn newer(&self) {
        loop {
            {
                let latest = self.lock();
                if self.halted() || latest.is_some_and(|waiting| !waiting.failed) {
                    return;
                }
            }
            self.ready.notified().await;
        }
    }

    /// Waits for [`RETRY_GAP`]. Only the halt ends it earlier.
    async fn gap(&self) {
        let halt = async {
            while !self.halted() {
                self.ready.notified().await;
            }
        };
        let _ = tokio::time::timeout(RETRY_GAP, halt).await;
    }

    /// Empties the slot for good, and wakes the task so that it ends.
    fn halt(&self) {
        let mut latest = self.lock();
        self.halted.store(true, Ordering::SeqCst);
        *latest = None;
        drop(latest);
        self.ready.notify_one();
    }

    fn halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    /// Answers cl-engine's prompt for a call, under the lock [`Slot::halt`] takes. The word is
    /// "go" unless halted. `reply` puts the word on its way, and says whether it could. True only
    /// if a "go" is on its way: the call is cleared then. A halt after this cannot take it back.
    fn clear(&self, reply: impl FnOnce(bool) -> bool) -> bool {
        let _latest = self.lock();
        let go = !self.halted();
        reply(go) && go
    }

    /// Decides whether a call's answer is an outcome, under the lock [`Slot::halt`] takes. If it
    /// is, `keep` runs under that lock too, and this returns true. Once halted, the answer to a
    /// call that was not cleared is not an outcome: that call never reached the EL.
    fn publish(&self, cleared: bool, keep: impl FnOnce()) -> bool {
        let _latest = self.lock();
        let outcome = cleared || !self.halted();
        if outcome {
            keep();
        }
        outcome
    }

    fn lock(&self) -> MutexGuard<'_, Option<Waiting>> {
        #[cfg(test)]
        {
            let hook = self
                .before_lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(hook) = hook {
                hook(self);
            }
        }
        self.latest.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The most `INVALID` and `INVALID_BLOCK_HASH` answers the sender keeps for
/// [`ForkchoiceSink::take_outcome`]. At that number it sends nothing until the caller takes one, so
/// it never drops one. The chain core takes them all at the start of each turn.
pub const MAX_UNREAD_INVALID: usize = 16;

/// The answers [`ForkchoiceSink::take_outcome`] has not given yet.
#[derive(Default)]
struct Unread {
    /// The latest answer, unless it is the last one in `invalid`.
    latest: Option<FcuOutcome>,
    /// The `INVALID` and `INVALID_BLOCK_HASH` answers, the oldest first: no answer replaces one.
    /// At most [`MAX_UNREAD_INVALID`], as the task makes no call before [`Self::has_room`].
    invalid: VecDeque<FcuOutcome>,
}

impl Unread {
    /// Keeps `outcome`, the newest answer.
    fn put(&mut self, outcome: FcuOutcome) {
        if is_invalid(&outcome.response) {
            self.invalid.push_back(outcome);
            self.latest = None;
        } else {
            self.latest = Some(outcome);
        }
    }

    /// True if the next answer has a place, whatever its status.
    fn has_room(&self) -> bool {
        self.invalid.len() < MAX_UNREAD_INVALID
    }

    /// The unread `INVALID` and `INVALID_BLOCK_HASH` answers first, then the latest: each once.
    fn take(&mut self) -> Option<FcuOutcome> {
        self.invalid.pop_front().or_else(|| self.latest.take())
    }
}

/// A status of `INVALID` or `INVALID_BLOCK_HASH`, with no `EngineError`.
fn is_invalid(response: &pb::ForkchoiceUpdatedResponse) -> bool {
    use pb::PayloadStatusKind as Kind;
    response.error.is_none()
        && response.status.as_ref().is_some_and(|status| {
            matches!(
                Kind::try_from(status.status),
                Ok(Kind::Invalid | Kind::InvalidBlockHash)
            )
        })
}

/// Why a call has no outcome for the caller.
enum Failed {
    /// Lost on the way to the EL: retried after the backoff.
    Lost,
    /// Not sent: its session is not the open one. Retried in a new session.
    StaleSession,
    /// Refused by cl-engine, or stopped by the halt: not retried.
    Refused,
}

/// How a gated call's stream ended without cl-engine's answer.
enum Broken {
    /// A gRPC status: the transport's, or cl-engine's refusal.
    Status(Status),
    /// The stream ended without an answer.
    Closed,
    /// A frame broke the framing rules.
    Contract(ContractError),
    /// The task said "stop", or could not put its word on its way.
    Stopped,
}

/// The frames the task sends on a gated call: the hello, the request, and the word.
const OWN_FRAMES: usize = 3;

/// One frame of a gated call with `step`.
fn gated(step: Word) -> pb::ForkchoiceUpdatedGatedRequest {
    pb::ForkchoiceUpdatedGatedRequest::body(pb::ForkchoiceUpdatedGatedRequestBody {
        step: Some(step),
    })
}

/// The sending task.
struct Task {
    socket: PathBuf,
    expected_uid: u32,
    link: Link,
    seq: EngineSeq,
    slot: Arc<Slot>,
    metrics: FcuMetrics,
    outcomes: watch::Sender<Option<FcuOutcome>>,
    unread: Arc<Mutex<Unread>>,
    client: Option<EngineServiceClient<Channel>>,
    /// How long no call is in flight before the last arguments go out again. `None`: they never do.
    idle: Option<Duration>,
    /// The last arguments taken from the slot.
    last: Option<ForkchoiceArgs>,
}

impl Task {
    async fn run(mut self) {
        let mut backoff = BACKOFF_MIN;
        let mut stale = false;
        loop {
            let room = || lock_unread(&self.unread).has_room();
            let repeat = self.last.zip(self.idle).map(|(args, idle)| Repeat {
                args,
                reach: self.seq.reach(),
                idle,
            });
            let Some(args) = self.slot.take(room, repeat).await else {
                return;
            };
            self.last = Some(args);
            let mut cleared = false;
            let called = self.call(args, &mut cleared).await;
            let stale_again =
                std::mem::replace(&mut stale, matches!(called, Err(Failed::StaleSession)));
            match called {
                Ok(outcome) => {
                    backoff = BACKOFF_MIN;
                    // The watch is written once the slot's lock is released. So a caller that
                    // holds a borrow of it can still halt or send.
                    let unread = &self.unread;
                    if self
                        .slot
                        .publish(cleared, || lock_unread(unread).put(outcome.clone()))
                    {
                        self.outcomes.send_replace(Some(outcome));
                    }
                }
                Err(Failed::Refused) => {
                    backoff = BACKOFF_MIN;
                    self.slot.gap().await;
                }
                Err(Failed::StaleSession) if !stale_again => self.slot.put_back(args),
                Err(Failed::Lost | Failed::StaleSession) => {
                    self.slot.put_back(args);
                    // After the gap, newer arguments or the halt end the pause. At its end, it is
                    // over too.
                    let newer = async {
                        self.slot.gap().await;
                        self.slot.newer().await;
                    };
                    let _ = tokio::time::timeout(backoff, newer).await;
                    backoff = (backoff * 2).min(BACKOFF_MAX);
                }
            }
        }
    }

    /// One call with `args` and the next `seq`, on the open connection or a new one, in the open
    /// session or a new one. A connection whose call was lost is dropped. Sets `cleared` once
    /// the call is cleared.
    async fn call(
        &mut self,
        args: ForkchoiceArgs,
        cleared: &mut bool,
    ) -> Result<FcuOutcome, Failed> {
        // Dropped where the call is lost, it says that the EL does not answer.
        let mut reach = self.seq.reach().call();
        let mut client = match self.client.take() {
            Some(client) => client,
            None => {
                let connect = ipc::uds::connect_path(&self.socket, self.expected_uid);
                match tokio::time::timeout(CALL_TIMEOUT, connect).await {
                    Ok(Ok(channel)) => EngineServiceClient::new(channel),
                    failed => {
                        self.metrics.error(FcuErrorKind::Connect);
                        let error = match failed {
                            Ok(Err(err)) => err.to_string(),
                            _ => "timed out".to_owned(),
                        };
                        tracing::warn!(
                            socket = %self.socket.display(),
                            error,
                            "forkchoiceUpdated: cl-engine did not accept"
                        );
                        return Err(Failed::Lost);
                    }
                }
            }
        };
        let opening = self.seq.session(&mut client);
        let session = match tokio::time::timeout(CALL_TIMEOUT, opening).await {
            Ok(Ok(session)) => session,
            failed => {
                self.metrics.error(FcuErrorKind::Rpc);
                let code = match failed {
                    Ok(Err(status)) => status.code(),
                    _ => Code::DeadlineExceeded,
                };
                let lost = lost_in_transport(code);
                tracing::warn!(
                    ?code,
                    retry = lost,
                    "forkchoiceUpdated: cl-engine opened no session"
                );
                if lost {
                    return Err(Failed::Lost);
                }
                reach.ended(Heard::Nothing);
                self.client = Some(client);
                return Err(Failed::Refused);
            }
        };
        // Halted while it connected or opened the session: the call does not go out. A later
        // halt stops it at cl-engine's prompt ([`Slot::clear`]).
        if self.slot.halted() {
            reach.ended(Heard::Nothing);
            return Err(Failed::Refused);
        }
        let place = self.seq.place(session, &mut reach);
        let seq = place.order.seq;
        self.metrics.sent.inc();
        let call = self.gated_call(&mut client, args.request(place.order), cleared);
        let response = match tokio::time::timeout(FCU_CALL_TIMEOUT, call).await {
            Ok(Ok(response)) => response,
            Ok(Err(Broken::Stopped)) if self.slot.halted() => {
                reach.ended(Heard::Nothing);
                tracing::info!(seq, "forkchoiceUpdated: stopped by the halt, not sent");
                return Err(Failed::Refused);
            }
            Ok(Err(broken)) => {
                self.metrics.error(FcuErrorKind::Rpc);
                let (lost, code) = match &broken {
                    Broken::Status(status) => (lost_in_transport(status.code()), status.code()),
                    Broken::Closed | Broken::Stopped => (true, Code::Unavailable),
                    Broken::Contract(err) => {
                        self.link.record(err);
                        (false, Code::FailedPrecondition)
                    }
                };
                tracing::warn!(
                    seq,
                    ?code,
                    retry = lost,
                    sent = *cleared,
                    "forkchoiceUpdated failed"
                );
                if lost {
                    return Err(Failed::Lost);
                }
                reach.ended(Heard::Nothing);
                self.client = Some(client);
                return Err(Failed::Refused);
            }
            Err(_) => {
                self.metrics.error(FcuErrorKind::Rpc);
                tracing::warn!(
                    seq,
                    sent = *cleared,
                    "forkchoiceUpdated: no answer from cl-engine in time"
                );
                return Err(Failed::Lost);
            }
        };
        self.client = Some(client);
        if let Some(error) = &response.error {
            reach.ended(Heard::of_error(error));
            self.metrics.error(FcuErrorKind::Engine);
            if is_stale_session(error) {
                tracing::warn!(seq, "forkchoiceUpdated: cl-engine has another session open");
                // Not answered in its place: the drop of `place` retires the session.
                return Err(Failed::StaleSession);
            }
            place.answered();
            let lost = matches!(
                pb::EngineErrorKind::try_from(error.kind),
                Ok(pb::EngineErrorKind::ElUnreachable | pb::EngineErrorKind::Timeout)
            );
            tracing::warn!(
                seq,
                kind = error.kind,
                rpc_code = error.rpc_code,
                retry = lost,
                "forkchoiceUpdated: cl-engine answered an error"
            );
            if lost {
                return Err(Failed::Lost);
            }
        } else {
            reach.ended(Heard::of_status(response.status.as_ref()));
            place.answered();
            if let Some(status) = &response.status {
                let label = [("status", status_label(status))];
                self.metrics.answers.get_or_create(&label).inc();
            }
        }
        Ok(FcuOutcome {
            seq,
            args,
            response,
        })
    }

    /// One `ForkchoiceUpdatedGated` call: the hello and `request` at once, then the word on
    /// cl-engine's prompt ([`Slot::clear`]), then cl-engine's answer. Sets `cleared` once the
    /// "go" is on its way. Each side sends one hello, first. After a "stop", the stream is read
    /// on to cl-engine's answer, so that the word reaches cl-engine before the stream ends.
    async fn gated_call(
        &self,
        client: &mut EngineServiceClient<Channel>,
        request: pb::ForkchoiceUpdatedRequest,
        cleared: &mut bool,
    ) -> Result<pb::ForkchoiceUpdatedResponse, Broken> {
        let (words, frames) = mpsc::channel(OWN_FRAMES);
        let hello = pb::ForkchoiceUpdatedGatedRequest::hello(self.link.local());
        for frame in [hello, gated(Word::Request(request))] {
            words.try_send(frame).map_err(|_| Broken::Closed)?;
        }
        let mut call = tonic::Request::new(ReceiverStream::new(frames));
        // cl-engine sends the call only while the EL's wait and its margin fit in this header.
        call.set_timeout(FCU_CALL_TIMEOUT);
        let mut replies = client
            .forkchoice_updated_gated(call)
            .await
            .map_err(Broken::Status)?
            .into_inner();
        let mut guard = FrameGuard::new();
        let mut said = false;
        loop {
            let Some(reply) = replies.message().await.map_err(Broken::Status)? else {
                return Err(Broken::Closed);
            };
            let step = match guard.admit(reply.into_frame()) {
                Ok(Frame::Hello(hello)) => {
                    self.link
                        .negotiate(&hello)
                        .and_then(|_| Generation::from_hello(&hello))
                        .map_err(Broken::Contract)?;
                    continue;
                }
                Ok(Frame::Body(body)) => body.step,
                Err(err) => return Err(Broken::Contract(err)),
            };
            match step {
                Some(Prompt::Ready(_)) if !said => {
                    said = true;
                    let word = |go| {
                        gated(if go {
                            Word::Go(pb::GatedSendGo {})
                        } else {
                            Word::Stop(pb::GatedSendStop {})
                        })
                    };
                    *cleared = self.slot.clear(|go| words.try_send(word(go)).is_ok());
                }
                Some(Prompt::Response(_)) if said && !*cleared => return Err(Broken::Stopped),
                Some(Prompt::Response(response)) => return Ok(response),
                Some(Prompt::Ready(_)) => {
                    return Err(Broken::Contract(ContractError::violation(
                        "cl-engine prompted a forkchoiceUpdated again",
                    )));
                }
                None => {
                    return Err(Broken::Contract(ContractError::violation(
                        "a gated forkchoiceUpdated body has no step",
                    )));
                }
            }
        }
    }
}

/// The `ForkchoiceUpdated` sender (see the module docs). Dropping it stops its task.
pub struct FcuSender {
    slot: Arc<Slot>,
    metrics: FcuMetrics,
    outcomes: watch::Receiver<Option<FcuOutcome>>,
    unread: Arc<Mutex<Unread>>,
    task: JoinHandle<()>,
}

impl FcuSender {
    /// Starts the task that sends to cl-engine's socket at `socket`, served by `expected_uid`,
    /// with `seq` from `seq`. Each call's stream opens with `link`'s hello. It connects at the
    /// first send. When no call in `seq` was in flight for `idle`, the last arguments go out again. Must be
    /// called within a Tokio runtime.
    #[must_use]
    pub fn spawn(
        socket: impl Into<PathBuf>,
        expected_uid: u32,
        link: Link,
        seq: EngineSeq,
        metrics: FcuMetrics,
        idle: Option<Duration>,
    ) -> Self {
        let slot = Arc::new(Slot::default());
        let (outcomes_tx, outcomes) = watch::channel(None);
        let unread = Arc::default();
        let task = Task {
            socket: socket.into(),
            expected_uid,
            link,
            seq,
            slot: Arc::clone(&slot),
            metrics: metrics.clone(),
            outcomes: outcomes_tx,
            unread: Arc::clone(&unread),
            client: None,
            idle,
            last: None,
        };
        Self {
            slot,
            metrics,
            outcomes,
            unread,
            task: tokio::spawn(task.run()),
        }
    }

    /// Makes `args` the next arguments to send, in place of any not sent yet.
    pub fn send(&self, args: ForkchoiceArgs) {
        if self.slot.put(args) {
            self.metrics.coalesced.inc();
        }
    }

    /// The latest answered call, `None` before the first. Unlike
    /// [`ForkchoiceSink::take_outcome`], it does not keep an unread `INVALID`.
    #[must_use]
    pub fn outcomes(&self) -> watch::Receiver<Option<FcuOutcome>> {
        self.outcomes.clone()
    }
}

impl ForkchoiceSink for FcuSender {
    fn send(&self, args: ForkchoiceArgs) {
        Self::send(self, args);
    }

    fn take_outcome(&self) -> Option<FcuOutcome> {
        let taken = lock_unread(&self.unread).take();
        if taken.is_some() {
            // The task possibly waits for room.
            self.slot.ready.notify_one();
        }
        taken
    }

    fn halt(&self) {
        self.slot.halt();
    }
}

impl Drop for FcuSender {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `engine_newPayloadV5`'s timeout (execution-apis `amsterdam.md`): the wait cl-engine gives
/// the EL before it answers `EngineError` `TIMEOUT`. The request asks for no other
/// (`timeout_ms` 0, which never shortens it). [`NewPayloadClient`] waits longer for cl-engine's
/// answer ([`NEW_PAYLOAD_CALL_TIMEOUT`]).
pub const NEW_PAYLOAD_V5_TIMEOUT: Duration = Duration::from_secs(6);

/// How long [`NewPayloadClient`] waits for one newPayload call, from its start: the connection
/// to cl-engine and cl-engine's answer together. The time left goes out as the request's
/// `grpc-timeout`. cl-engine sends a queued call only while the EL's wait
/// ([`NEW_PAYLOAD_V5_TIMEOUT`]) and a margin for the trip back fit inside it. Otherwise it
/// answers `TIMEOUT` unsent. So a call sent in time has 0.5 s to spare for the trip back, an
/// `INVALID` included. The margin is a budget for transport and scheduling, not a bound on
/// them. 6 s for the EL and 0.5 s of margin leave 1.5 s of queue wait
/// ([`NEW_PAYLOAD_SEND_BY`]). The chain core waits as long
/// ([`DEFAULT_ENGINE_TIMEOUT`](crate::core::DEFAULT_ENGINE_TIMEOUT)), but not on its own
/// thread: the call runs off the core, which is free at the next slot start, and the call can
/// end after it.
pub const NEW_PAYLOAD_CALL_TIMEOUT: Duration = Duration::from_secs(8);

/// cl-engine's margin for the trip back of a newPayload answer (`RESPONSE_MARGIN` of its
/// server; tests/engine_verdict.rs pins the two equal). cl-engine sends a queued call only while
/// the EL's wait ([`NEW_PAYLOAD_V5_TIMEOUT`]) and this margin fit inside the call's time left.
pub const NEW_PAYLOAD_RESPONSE_MARGIN: Duration = Duration::from_millis(500);

/// How long after its start a newPayload call of this client can still reach the EL: 1.5 s, the
/// [`new_payload_send_by`] of its wait ([`NEW_PAYLOAD_CALL_TIMEOUT`]). Later, cl-engine answers
/// `TIMEOUT` unsent.
pub const NEW_PAYLOAD_SEND_BY: Duration = new_payload_send_by(NEW_PAYLOAD_CALL_TIMEOUT);

/// How long after its start a newPayload call with the wait `wait` can still reach the EL: `wait`
/// less the EL's ([`NEW_PAYLOAD_V5_TIMEOUT`]) and cl-engine's margin
/// ([`NEW_PAYLOAD_RESPONSE_MARGIN`]), or zero. The chain core starts a call only if the send-by of
/// its engine wait is before the next slot start.
#[must_use]
pub const fn new_payload_send_by(wait: Duration) -> Duration {
    wait.saturating_sub(NEW_PAYLOAD_V5_TIMEOUT)
        .saturating_sub(NEW_PAYLOAD_RESPONSE_MARGIN)
}

// The client gives up only after cl-engine's wait for the EL is over, and its margin.
const _: () = assert!(
    NEW_PAYLOAD_V5_TIMEOUT.as_millis() + NEW_PAYLOAD_RESPONSE_MARGIN.as_millis()
        < NEW_PAYLOAD_CALL_TIMEOUT.as_millis()
);

/// The largest JSON params body cl-chain builds or sends: engine.proto caps JSON `data` at
/// 32 MiB (33554432 bytes).
pub const MAX_NEW_PAYLOAD_JSON_BYTES: usize = 33_554_432;

/// The `engine_newPayloadV5` params of `envelope`, whose committed bid is `bid`, as JSON (the
/// `data` of a `NewPayloadRequest`), or `None` if they would be larger than
/// [`MAX_NEW_PAYLOAD_JSON_BYTES`]. A payload whose transactions, block access list and
/// `extra_data` are past the cap as hex alone is refused before the params are built. Otherwise
/// the encoder stops at the first byte past the cap, so the body never grows past it. The encoder
/// reads the payload in place, and the body takes one buffer of at most 2 times the SSZ: a request
/// has no other copy of the payload.
#[must_use]
pub fn new_payload_json<E: EthSpec>(
    envelope: &ExecutionPayloadEnvelope<E>,
    bid: &ExecutionPayloadBid<E>,
) -> Option<Vec<u8>> {
    let floor = hex_floor(&envelope.payload);
    if floor > MAX_NEW_PAYLOAD_JSON_BYTES {
        return None;
    }
    let requests = envelope.execution_requests.ssz_bytes_len();
    // Each transaction has `"0x",` too, and the other fields have their names.
    let size = floor + 5 * envelope.payload.transactions.len() + 2 * requests + JSON_OF_FIELDS;
    json_within(
        &new_payload_v5_params_ref(envelope, bid),
        size,
        MAX_NEW_PAYLOAD_JSON_BYTES,
    )
}

/// The first room for the params of a request without its transactions, its block access list and
/// its execution requests: with 21 versioned hashes and 16 withdrawals they take less.
const JSON_OF_FIELDS: usize = 8 * 1024;

/// A lower bound on the JSON size of `payload`'s params: every byte of a transaction, of the
/// block access list and of `extra_data` is two hex digits.
fn hex_floor<E: EthSpec>(payload: &ExecutionPayload<E>) -> usize {
    payload
        .transactions
        .iter()
        .map(|transaction| transaction.len())
        .chain([payload.block_access_list.len(), payload.extra_data.len()])
        .fold(0, usize::saturating_add)
        .saturating_mul(2)
}

/// `value` as JSON if it takes at most `cap` bytes; `None` if it takes more or does not encode. The
/// buffer starts with room for `size` bytes, so that it does not grow if that is enough.
fn json_within<T: serde::Serialize>(value: &T, size: usize, cap: usize) -> Option<Vec<u8>> {
    /// Takes bytes up to `cap`, and fails the write that would pass it.
    struct Capped {
        out: Vec<u8>,
        cap: usize,
    }
    impl std::io::Write for Capped {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.cap - self.out.len() {
                return Err(std::io::Error::other("past the JSON cap"));
            }
            self.out.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut capped = Capped {
        out: Vec::with_capacity(size.min(cap)),
        cap,
    };
    serde_json::to_writer(&mut capped, value).ok()?;
    Some(capped.out)
}

/// `chain_new_payload_verdicts_total{verdict}`, by [`ElVerdict::label`].
#[derive(Clone, Debug, Default)]
pub struct NewPayloadMetrics {
    verdicts: Family<KindLabel, Counter>,
}

impl NewPayloadMetrics {
    /// Registers the counter in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "chain_new_payload_verdicts",
            "newPayload calls, by the verdict they gave",
            metrics.verdicts.clone(),
        );
        // Every verdict is there from the start, at 0.
        for verdict in ElVerdict::LABELS {
            drop(metrics.verdicts.get_or_create(&[("verdict", verdict)]));
        }
        metrics
    }

    /// Verdicts labelled `verdict` so far: 0 for a label that is not one of
    /// [`ElVerdict::LABELS`].
    #[must_use]
    pub fn verdicts(&self, verdict: &str) -> u64 {
        ElVerdict::LABELS
            .into_iter()
            .find(|label| *label == verdict)
            .map_or(0, |label| {
                self.verdicts.get_or_create(&[("verdict", label)]).get()
            })
    }

    fn count(&self, verdict: &ElVerdict) {
        self.verdicts
            .get_or_create(&[("verdict", verdict.label())])
            .inc();
    }
}

/// cl-chain's `NewPayload` client of cl-engine: one `engine_newPayloadV5` call per envelope,
/// whose answer is an [`ElVerdict`].
///
/// - **One call, no retry.** Each call takes the next `seq` of the process's [`EngineSeq`], the
///   one the [`FcuSender`] uses, once it has a connection. A call whose deadline has passed by
///   then is [`Reason::Timeout`], unsent, and takes none: cl-engine runs calls in `seq` order,
///   so a `seq` never sent would hold the next call until that call's own deadline. A failed
///   call is [`ElVerdict::NotVerified`]; calling again is the caller's choice.
/// - **A stale session.** The one exception: cl-engine answers `STALE_SESSION` after it has
///   restarted or a new session was opened, and the call was not sent to the EL. The client then
///   opens a new session and sends the call there, once, inside the same wait.
/// - **A lost `seq`.** A call that cl-engine did not answer ends the session, also when the caller
///   drops the future of the call. The next call, of this client or of the [`FcuSender`], opens
///   another and does not wait for that `seq`.
/// - **The wait.** `timeout_ms` is 0, so cl-engine gives the EL the spec's 6 s
///   ([`NEW_PAYLOAD_V5_TIMEOUT`]) and answers `EngineError` `TIMEOUT` after it. The client takes
///   one deadline at the start of a call, [`NEW_PAYLOAD_CALL_TIMEOUT`] (8 s) away. It covers the
///   connection and cl-engine's answer. The time left goes out as the request's `grpc-timeout`.
///   So time spent connecting comes off the header. cl-engine sends a queued call only while
///   the EL's wait and a 0.5 s margin fit inside it. Otherwise it answers `TIMEOUT` unsent. No
///   answer by the deadline is [`Reason::Timeout`]. The chain core bounds the whole call with
///   one wait of its own: [`DEFAULT_ENGINE_TIMEOUT`](crate::core::DEFAULT_ENGINE_TIMEOUT) by
///   default, the same 8 s. The call runs off the core's thread, and its verdict comes back to
///   the core later.
/// - **No halt.** newPayload has no gate. A call queued in cl-engine before the
///   [`FcuSender`] halts still reaches the EL. That call is wasted, not a state change: the
///   chain core refuses every verdict once it has halted that sender, also a late one.
/// - **Fail closed.** Only a status, read by [`verdict::map_proto`] for the envelope's
///   `block_hash`, gives a verdict. An `EngineError` (also beside a status), a failed call, an
///   answer for another `seq`, no status, a `VALID` whose `latestValidHash` is not the
///   payload's `block_hash`, no connection and a timeout are `NotVerified`, never `Valid`.
/// - **Size.** Params that would be past [`MAX_NEW_PAYLOAD_JSON_BYTES`] of JSON
///   ([`new_payload_json`]) are [`Reason::TooLarge`] before a connection is taken or opened,
///   and are never sent.
/// - **Connection.** One, opened at the first call and shared by concurrent calls. A call
///   lost in transport (a timeout, `UNAVAILABLE`, `CANCELLED`, `UNKNOWN`, `DEADLINE_EXCEEDED`)
///   drops it, and the next call opens another.
/// - **Metrics.** `chain_new_payload_verdicts_total{verdict}` ([`NewPayloadMetrics`]).
pub struct NewPayloadClient {
    socket: PathBuf,
    expected_uid: u32,
    seq: EngineSeq,
    metrics: NewPayloadMetrics,
    shared: Mutex<Shared>,
    /// Held by the one call that is opening the connection, and only while it does.
    opening: tokio::sync::Mutex<()>,
    /// [`Self::with_checked_hook`]: none in a build without the `test-hooks` feature.
    #[cfg(feature = "test-hooks")]
    checked: Option<CheckedHook>,
}

/// A hook that a newPayload call runs and waits for once it passed its deadline check
/// ([`NewPayloadClient::with_checked_hook`]).
#[cfg(feature = "test-hooks")]
type CheckedHook = Box<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// The connection [`NewPayloadClient`]'s calls share.
#[derive(Default)]
struct Shared {
    /// The open connection, if any.
    client: Option<EngineServiceClient<Channel>>,
    /// Attempts to open one that failed, so far.
    failed: u64,
}

impl NewPayloadClient {
    /// A client of cl-engine's socket at `socket`, served by `expected_uid`, with `seq` from
    /// `seq`. It connects at the first call.
    #[must_use]
    pub fn new(
        socket: impl Into<PathBuf>,
        expected_uid: u32,
        seq: EngineSeq,
        metrics: NewPayloadMetrics,
    ) -> Self {
        Self {
            socket: socket.into(),
            expected_uid,
            seq,
            metrics,
            shared: Mutex::default(),
            opening: tokio::sync::Mutex::new(()),
            #[cfg(feature = "test-hooks")]
            checked: None,
        }
    }

    /// The same client with `hook` as its checked hook, in place of an earlier one. A test
    /// seam: each call that has its connection and passed its deadline check runs `hook` and
    /// waits for it, before it takes its `seq` and builds its request. So a test on the paused
    /// clock can move the clock between the check and the request's `grpc-timeout`.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_checked_hook<F>(mut self, hook: impl Fn() -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.checked = Some(Box::new(move || Box::pin(hook())));
        self
    }

    /// Sends `envelope`, whose committed bid is `bid`, to the EL, and gives its verdict (see
    /// the type docs). Must be called within a Tokio runtime.
    pub async fn new_payload<E: EthSpec>(
        &self,
        envelope: &ExecutionPayloadEnvelope<E>,
        bid: &ExecutionPayloadBid<E>,
    ) -> ElVerdict {
        let verdict = self.call(envelope, bid).await;
        self.metrics.count(&verdict);
        tracing::info!(
            block_hash = %envelope.payload.block_hash,
            verdict = verdict.label(),
            "newPayload verdict"
        );
        if let ElVerdict::NotVerified(reason) = verdict {
            tracing::warn!(
                block_hash = %envelope.payload.block_hash,
                ?reason,
                "newPayload: no verdict"
            );
        }
        verdict
    }

    async fn call<E: EthSpec>(
        &self,
        envelope: &ExecutionPayloadEnvelope<E>,
        bid: &ExecutionPayloadBid<E>,
    ) -> ElVerdict {
        // One deadline for the connection, the session and the answer.
        let deadline = tokio::time::Instant::now() + NEW_PAYLOAD_CALL_TIMEOUT;
        let stale =
            ElVerdict::NotVerified(Reason::Engine(pb::EngineErrorKind::StaleSession as i32));
        let first = self.call_once(envelope, bid, deadline).await;
        if first != stale {
            return first;
        }
        self.call_once(envelope, bid, deadline).await
    }

    /// One try of a call, by `deadline`.
    async fn call_once<E: EthSpec>(
        &self,
        envelope: &ExecutionPayloadEnvelope<E>,
        bid: &ExecutionPayloadBid<E>,
        deadline: tokio::time::Instant,
    ) -> ElVerdict {
        let not_verified = ElVerdict::NotVerified;
        let block_hash = envelope.payload.block_hash;
        let Some(data) = new_payload_json(envelope, bid) else {
            return not_verified(Reason::TooLarge);
        };
        // Dropped where the call is lost, it says that the EL does not answer.
        let mut reach = self.seq.reach().call();
        let mut client = match self.connection(deadline).await {
            Ok(client) => client,
            Err(reason) => return not_verified(reason),
        };
        let opening = self.seq.session(&mut client);
        let session = match tokio::time::timeout_at(deadline, opening).await {
            Ok(Ok(session)) => session,
            Ok(Err(status)) => {
                if lost_in_transport(status.code()) {
                    self.disconnect();
                } else {
                    reach.ended(Heard::Nothing);
                }
                return not_verified(Reason::Rpc(status.code()));
            }
            Err(_) => {
                self.disconnect();
                return not_verified(Reason::Timeout);
            }
        };
        // Late once connected: not sent, and no `seq` taken, which would hold cl-engine's next
        // call. The header's time left is read at the same instant.
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return not_verified(Reason::Timeout);
        }
        #[cfg(feature = "test-hooks")]
        if let Some(hook) = &self.checked {
            hook().await;
        }
        let place = self.seq.place(session, &mut reach);
        let CallOrder { session, seq } = place.order;
        let mut request = tonic::Request::new(pb::NewPayloadRequest {
            session,
            seq,
            params: Some(pb::VersionedData {
                version: pb::EngineMethodVersion::GloasAmsterdam as i32,
                encoding: pb::PayloadEncoding::Json as i32,
                data,
            }),
            timeout_ms: 0,
        });
        // cl-engine sends the call only while the EL's wait and its margin fit in this header.
        request.set_timeout(deadline.saturating_duration_since(now));
        let call = client.new_payload(request);
        let response = tokio::select! {
            // The deadline first: tonic's own timer for the header ends the call then too.
            biased;
            () = tokio::time::sleep_until(deadline) => {
                self.disconnect();
                return not_verified(Reason::Timeout);
            }
            answer = call => match answer {
                Ok(response) => response.into_inner(),
                Err(status) => {
                    if lost_in_transport(status.code()) {
                        self.disconnect();
                    } else {
                        reach.ended(Heard::Nothing);
                    }
                    return not_verified(Reason::Rpc(status.code()));
                }
            },
        };
        if response.seq != seq {
            reach.ended(Heard::Nothing);
            return not_verified(Reason::Malformed);
        }
        if let Some(error) = &response.error {
            // A stale call has no place: the drop of `place` retires its session.
            if !is_stale_session(error) {
                place.answered();
            }
            reach.ended(Heard::of_error(error));
            return not_verified(Reason::Engine(error.kind));
        }
        place.answered();
        reach.ended(Heard::of_status(response.status.as_ref()));
        response
            .status
            .as_ref()
            .map_or(not_verified(Reason::Malformed), |status| {
                verdict::map_proto(status, block_hash)
            })
    }

    /// The open connection, or a new one opened by `deadline`. One call at a time opens it: a
    /// call that finds none waits for the attempt under way, if any, and takes its outcome (its
    /// connection, or none if it failed) rather than open one of its own. The wait ends with that
    /// attempt, so no call's RPC runs under it. It ends at `deadline` too ([`Reason::Timeout`]):
    /// that attempt is bounded by its own call's deadline, not this one's. No connection is
    /// [`Reason::Connect`].
    ///
    /// A wait that ends at `deadline` changes no shared state. It gives up its place in the
    /// lock's queue, opens nothing, and counts no failed attempt. The lock is a Tokio mutex, so
    /// it is never poisoned. The call that holds it lets go when it ends or is dropped. A call
    /// dropped while it connects stores no connection and counts no failure. So the next call
    /// to get the lock opens a connection of its own.
    async fn connection(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<EngineServiceClient<Channel>, Reason> {
        let failed_before = {
            let shared = self.lock();
            if let Some(open) = &shared.client {
                return Ok(open.clone());
            }
            shared.failed
        };
        let Ok(_opening) = tokio::time::timeout_at(deadline, self.opening.lock()).await else {
            return Err(Reason::Timeout);
        };
        {
            let shared = self.lock();
            if let Some(open) = &shared.client {
                return Ok(open.clone());
            }
            if shared.failed != failed_before {
                // The attempt this call waited for failed.
                return Err(Reason::Connect);
            }
        }
        let connect = ipc::uds::connect_path(&self.socket, self.expected_uid);
        match tokio::time::timeout_at(deadline, connect).await {
            Ok(Ok(channel)) => {
                let client = EngineServiceClient::new(channel);
                self.lock().client = Some(client.clone());
                Ok(client)
            }
            failed => {
                self.lock().failed += 1;
                let error = match failed {
                    Ok(Err(err)) => err.to_string(),
                    _ => "timed out".to_owned(),
                };
                tracing::warn!(
                    socket = %self.socket.display(),
                    error,
                    "newPayload: cl-engine did not accept"
                );
                Err(Reason::Connect)
            }
        }
    }

    fn disconnect(&self) {
        self.lock().client = None;
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The future of a [`NewPayload`] call.
pub type NewPayloadFuture<'a> = Pin<Box<dyn Future<Output = ElVerdict> + Send + 'a>>;

/// The newPayload call the chain core takes: `engine_newPayloadV5` for an envelope and the bid
/// it commits to, and the EL's verdict. [`NewPayloadClient`] is the one over engine.v1; the
/// core is tied to no transport. The core runs each call on its runtime, off its own thread, so
/// calls for other envelopes can be out at once.
pub trait NewPayload<E: EthSpec>: Send + Sync {
    /// The EL's verdict on `envelope`, whose committed bid is `bid`.
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<E>,
        bid: &'a ExecutionPayloadBid<E>,
    ) -> NewPayloadFuture<'a>;
}

impl<E: EthSpec> NewPayload<E> for NewPayloadClient {
    fn new_payload<'a>(
        &'a self,
        envelope: &'a ExecutionPayloadEnvelope<E>,
        bid: &'a ExecutionPayloadBid<E>,
    ) -> NewPayloadFuture<'a> {
        Box::pin(Self::new_payload(self, envelope, bid))
    }
}

fn lock_unread(unread: &Mutex<Unread>) -> MutexGuard<'_, Unread> {
    unread.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A gRPC status of a call lost on the way, after which the connection is opened again.
fn lost_in_transport(code: Code) -> bool {
    matches!(
        code,
        Code::Unavailable | Code::Cancelled | Code::Unknown | Code::DeadlineExceeded
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::primitives::Hash32;

    /// Two calls find one session stale. The first opens another. The second then retires only
    /// the session of its own call, so the new one stays.
    #[test]
    fn retiring_an_old_session_keeps_the_new_one() {
        let [old, new] = [1, 2].map(|id| {
            let id = Generation::new(id).unwrap();
            EngineSession(Arc::new((id, AtomicU64::new(1))))
        });
        let seq = EngineSeq::new(ipc::testkit::fixture::v1_link());
        *seq.lock() = Some(old.clone());
        seq.retire(&old);
        assert!(seq.current().is_none(), "a stale session is still open");
        *seq.lock() = Some(new.clone());
        seq.retire(&old);
        assert_eq!(seq.current().map(|open| open.id()), Some(new.id()));
    }

    /// The word [`Slot::clear`] put on its way, and whether the call was cleared.
    fn prompt(slot: &Slot) -> (Option<bool>, bool) {
        let mut said = None;
        let cleared = slot.clear(|go| {
            said = Some(go);
            true
        });
        (said, cleared)
    }

    /// A prompt before the halt is answered "go", and the call is cleared.
    #[test]
    fn a_prompt_before_the_halt_is_answered_go() {
        let slot = Slot::default();
        assert_eq!(prompt(&slot), (Some(true), true));
    }

    /// A halt that lands right before the prompt takes the lock: the word is "stop", and the
    /// call is not cleared. The halt is seen inside the same lock as the word.
    #[test]
    fn a_halt_just_before_the_prompt_takes_the_lock_is_answered_stop() {
        let slot = Slot::default();
        *slot.before_lock.lock().unwrap() = Some(Box::new(|slot: &Slot| slot.halt()));
        assert_eq!(prompt(&slot), (Some(false), false), "go after the halt");
        assert!(slot.halted());
    }

    /// How long a halt that does not wait for the prompt's lock would take to land, at most.
    const HALT_LANDS: Duration = Duration::from_millis(500);

    /// A halt from another thread while the word is being put on its way waits for the lock.
    /// So the "go" goes out first, and the call is cleared before the halt.
    #[test]
    fn a_halt_during_the_reply_lands_after_the_word() {
        let slot = Arc::new(Slot::default());
        let (halted, halt_done) = std::sync::mpsc::channel();
        let mut said = None;
        let cleared = slot.clear(|go| {
            let halting = Arc::clone(&slot);
            let halted = halted.clone();
            std::thread::spawn(move || {
                halting.halt();
                let _ = halted.send(());
            });
            let landed = halt_done.recv_timeout(HALT_LANDS).is_ok();
            // The word, and whether the halt landed before it went out.
            said = Some((go, landed));
            true
        });
        assert_eq!(said, Some((true, false)), "the halt landed before the word");
        assert!(cleared);
        halt_done
            .recv_timeout(Duration::from_secs(10))
            .expect("the halt lands after the word");
        assert!(slot.halted());
    }

    /// A "go" that could not be put on its way does not clear the call.
    #[test]
    fn a_word_that_did_not_go_out_does_not_clear_the_call() {
        let slot = Slot::default();
        assert!(!slot.clear(|_| false));
    }

    /// Once halted, the answer to a call that was not cleared is dropped. The answer to a
    /// cleared call is still published.
    #[test]
    fn once_halted_only_a_cleared_calls_answer_is_published() {
        let slot = Slot::default();
        let mut published = Vec::new();
        slot.publish(false, || published.push("before the halt"));
        slot.halt();
        slot.publish(false, || published.push("not cleared"));
        slot.publish(true, || published.push("cleared"));
        assert_eq!(published, ["before the halt", "cleared"]);
    }

    /// The idle time of the tests below: one slot.
    const SLOT: Duration = Duration::from_secs(12);

    /// Arguments told apart by their head hash.
    fn args(n: u8) -> ForkchoiceArgs {
        ForkchoiceArgs {
            head_block_hash: Hash32::repeat_byte(n),
            safe_block_hash: Hash32::ZERO,
            finalized_block_hash: Hash32::ZERO,
            custody_columns: [0; 16],
        }
    }

    /// What the task takes when its idle time ends, and `first` happens after that but before the task
    /// has the lock of the slot. `None` if it still waits. The arguments of the repeat are `args(1)`.
    async fn taken_after(
        slot: &Slot,
        may_send: impl Fn() -> bool,
        first: impl FnOnce(&Slot) + Send + 'static,
    ) -> Option<Option<ForkchoiceArgs>> {
        let reach = ElReach::default();
        reach.call().ended(Heard::Answer);
        let repeat = Repeat {
            args: args(1),
            reach: &reach,
            idle: SLOT,
        };
        let mut taking = std::pin::pin!(slot.take(may_send, Some(repeat)));
        let early = tokio::time::timeout(SLOT - Duration::from_millis(1), &mut taking).await;
        assert!(early.is_err(), "a repeat before the slot is over");
        *slot.before_lock.lock().unwrap() = Some(Box::new(first));
        tokio::time::timeout(Duration::from_millis(2), taking)
            .await
            .ok()
    }

    /// The idle time ends, and a halt, newer arguments or an INVALID that fills the last place come just
    /// before the task decides. It sees them: no repeat goes out after the halt or without a place, and
    /// the newer arguments go before it.
    #[tokio::test(start_paused = true)]
    async fn what_comes_as_the_idle_time_ends_goes_before_the_repeat() {
        let slot = Slot::default();
        let taken = taken_after(&slot, || true, |_| {}).await;
        assert_eq!(taken, Some(Some(args(1))), "nothing came: the repeat");

        let slot = Slot::default();
        let taken = taken_after(&slot, || true, Slot::halt).await;
        assert_eq!(taken, Some(None), "a repeat after the halt");

        let slot = Slot::default();
        let put = |slot: &Slot| assert!(!slot.put(args(2)));
        let taken = taken_after(&slot, || true, put).await;
        assert_eq!(taken, Some(Some(args(2))), "the old arguments first");
        assert!(slot.lock().is_none());

        let slot = Slot::default();
        let room = Arc::new(AtomicBool::new(true));
        let fills = Arc::clone(&room);
        let has_room = || room.load(Ordering::SeqCst);
        let fill = move |_: &Slot| fills.store(false, Ordering::SeqCst);
        assert_eq!(taken_after(&slot, has_room, fill).await, None);
    }
}
