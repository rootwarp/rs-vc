//! One ordered worker per execution layer.
//!
//! Calls are run in `seq` order, one at a time, so a later `forkchoiceUpdated` cannot overtake
//! an earlier `newPayload`. Each connection has a generation ([`crate::client::Session::generation`]).
//! Reconnect bumps it before the capability re-check. A result that belongs to an earlier
//! generation is dropped and never applied.
//!
//! A call that was sent when its connection failed, timed out or was replaced resolves as an
//! error to its caller; it is not sent again, because the EL may already have applied it. The
//! connection is dropped, and the next call reconnects (capability check included) inside its
//! own deadline before it is sent, so one failure does not wedge the queue.
//!
//! The queue is bounded: [`Queue::call`] waits for room in a channel of [`QUEUE_DEPTH`] jobs
//! (backpressure), and at most [`QUEUE_DEPTH`] jobs wait for an earlier `seq`; past that a
//! call fails with [`CallError::Overloaded`].
//!
//! Every job has a deadline for being sent (its send-by), including while it waits for an
//! earlier `seq`. A job is never sent after it, or after its caller has gone (the
//! [`Queue::call`] future was dropped). It is checked right before it is sent. Its `seq` is
//! still used up, so later jobs do not wait for it. Once a job is sent, the EL gets its full
//! response timeout, counted from the send. Time spent queued never shortens it
//! (execution-apis `common.md`).
//! Whether the caller gives up first or the worker sends first is settled by one
//! compare-and-swap on the job's `Claim`, so a job is either answered unsent or sent. The
//! worker claims a job only once the connection is ready to take the request, right before the
//! send; a caller that stops waiting (dropped future) abandons its job, so it is never sent
//! afterwards.
//!
//! Time bounds. A job's send-by is `timeout` after it was queued ([`Queue::call`]), or earlier
//! if its caller says so ([`Queue::call_by`]). One call can take its send-by wait, then up to
//! `timeout` for the EL's response, so up to twice `timeout`. A caller may need an end-to-end
//! bound. It then gives a send-by that leaves the whole response timeout inside it
//! (forkchoiceUpdated with a caller deadline, [`crate::server`]). Otherwise it treats a cut-off
//! call as possibly applied.
//!
//! Gated jobs ([`Queue::call_gated`]). The worker asks a gated job's caller right before the send,
//! after any reconnect and the send-by and caller checks. It claims and sends the job only on a
//! "go" read before [`GATE_REPLY_TIMEOUT`] has passed since the prompt. Otherwise the job is
//! answered [`CallError::Timeout`] unsent, and the queue moves on in `seq` order. So the caller
//! makes the send decision itself, at the last moment. The bound is a refusal rule, not a ceiling
//! on wall time. A slow scheduler can make the worker wait longer. A caller that is prompted and
//! stays open and silent holds the worker at least 250 ms. N such callers in a row cost at least
//! N × 250 ms. Others cost less. A job past its send-by is skipped before the prompt. A caller
//! whose side is gone ends the wait at once.
//!
//! Gaps. A `seq` that will never be called (its request was rejected before reaching the
//! queue) should be given back with [`Queue::release`]; later jobs then run without waiting.
//! A gap may never be filled or released. It is then skipped when a job waiting behind it
//! reaches its deadline: `timeout` after it was queued, whatever its send-by. That job is
//! answered [`CallError::Timeout`] without being sent. The queue then advances to the lowest
//! `seq` it holds. A missing `seq` that turns up after it was skipped fails with
//! [`CallError::Sequence`]. It is not sent, so nothing reaches the EL out of order.
//!
//! Sessions. A `seq` counts in one session of the caller. [`Queue::open_session`] opens a session
//! and retires the one before it. The new session counts from 1, whatever the old one left: its
//! gaps and its waiting jobs are gone. An unsent job of a retired session is answered
//! [`CallError::StaleSession`] at once, wherever it waits. [`CallError::Timeout`] for an unsent
//! job is only for the open session. The worker does not reconnect or ask a [`Gate`] for such a
//! job, and it ends a reconnect or a question that the new session finds under way. It claims a
//! job under the lock that [`Queue::open_session`] takes. So a job is claimed before the new
//! session opens, or never. A job claimed before it is at the EL. The worker waits for that answer
//! (or its timeout) before it runs the first job of the new session. So nothing of the old session
//! is sent after a job of the new one.

use crate::client::{CallError, Config, Session, StartError};
use ipc::hello::Generation;
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

/// The `seq` of the first call of a caller session.
pub(crate) const FIRST_SEQ: u64 = 1;

/// Jobs waiting to be taken by the worker, and separately jobs waiting for an earlier `seq`.
/// Large enough for the ordering test's 100 calls with room to spare.
pub const QUEUE_DEPTH: usize = 256;

/// The reply bound of a gated job's prompt ([`Gate`]). A word the worker reads this long after
/// the prompt or later is too late, also one that came just before. Too late, or no word, counts
/// as "stop": the job is answered unsent. The rule is exact. It is not a ceiling on wall time: a
/// slow scheduler can make the worker wait longer than 250 ms. The worker runs no other job
/// meanwhile. So for a caller that is prompted and stays open and silent, 250 ms is a floor on
/// how long it holds the worker, not a ceiling. N such callers cost at least N × 250 ms. A job
/// past its send-by is skipped before the prompt. A caller whose side is gone ends the wait at
/// once.
pub const GATE_REPLY_TIMEOUT: Duration = Duration::from_millis(250);

/// The worker's side of a gated job ([`Queue::call_gated`]).
pub struct Gate(oneshot::Sender<GateAsk>);

/// The caller's side of a [`Gate`]: it resolves when the worker is about to send the job. It
/// fails if the job ends without a prompt, which means it was not sent.
pub struct GatePrompt(oneshot::Receiver<GateAsk>);

/// The worker's prompt for one gated job, waiting for the caller's word. Dropping it is a "stop".
pub struct GateAsk(oneshot::Sender<bool>);

/// A new gate: the [`Gate`] goes with the job, and its caller keeps the [`GatePrompt`].
#[must_use]
pub fn gate() -> (Gate, GatePrompt) {
    let (gate, prompt) = oneshot::channel();
    (Gate(gate), GatePrompt(prompt))
}

impl Gate {
    /// Asks the caller. True only on its "go", read before [`GATE_REPLY_TIMEOUT`] has passed
    /// since the prompt. The wait itself can run past the bound if the worker runs late. A word
    /// read then is refused.
    pub(crate) async fn ask(self) -> bool {
        let (ask, word) = oneshot::channel();
        let bound = Instant::now() + GATE_REPLY_TIMEOUT;
        if self.0.send(GateAsk(ask)).is_err() {
            return false;
        }
        let word = tokio::time::timeout_at(bound, word).await;
        // The timer is checked only after the word. So a word read now may have come at the bound.
        matches!(word, Ok(Ok(true))) && Instant::now() < bound
    }
}

impl GatePrompt {
    /// The worker's prompt. `None` if the job ended without one: it was not sent.
    pub async fn prompted(self) -> Option<GateAsk> {
        self.0.await.ok()
    }
}

impl GateAsk {
    /// The caller's word: `go` sends the job. Anything else answers it unsent.
    pub fn answer(self, go: bool) {
        let _ = self.0.send(go);
    }

    /// Resolves once the worker no longer waits for the word: its bound has passed.
    pub async fn given_up(&mut self) {
        self.0.closed().await;
    }
}

/// Who got to a job first: its caller giving up at the deadline, or the worker sending it.
#[derive(Clone, Default)]
struct Claim(Arc<AtomicU8>);

const PENDING: u8 = 0;
const SENT: u8 = 1;
const ABANDONED: u8 = 2;

impl Claim {
    /// The worker is about to send: false if the caller already gave up.
    fn send(&self) -> bool {
        self.swap_from_pending(SENT)
    }

    /// The caller reached its deadline: false if the request is already on the wire.
    fn abandon(&self) -> bool {
        self.swap_from_pending(ABANDONED)
    }

    /// The worker has claimed the job: it is on the wire, or was.
    fn sent(&self) -> bool {
        self.0.load(Ordering::Acquire) == SENT
    }

    fn swap_from_pending(&self, to: u8) -> bool {
        self.0
            .compare_exchange(PENDING, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

/// The one open caller session: `None` until the first [`Queue::open_session`]. The lock is never
/// held across an `.await`.
#[derive(Clone, Default)]
struct Opened(Arc<watch::Sender<Option<Generation>>>);

impl Opened {
    fn open(&self, session: Generation) {
        self.0.send_replace(Some(session));
    }

    fn is(&self, session: Option<Generation>) -> bool {
        *self.0.borrow() == session
    }

    /// Runs `claim` only while `session` is the open one. A new session cannot open meanwhile.
    fn claim(&self, session: Option<Generation>, claim: impl FnOnce() -> bool) -> bool {
        let opened = self.0.borrow();
        *opened == session && claim()
    }

    /// Resolves once `session` is not the open one.
    async fn retired(&self, session: Option<Generation>) {
        // `self` holds the sender, so the wait ends only with a new session.
        let _ = self.0.subscribe().wait_for(|open| *open != session).await;
    }

    /// Resolves once `session` is not the open one, if the job behind `claim` is unsent then.
    /// The job is abandoned. One that is at the EL keeps its answer: this never resolves.
    async fn refuses(&self, session: Option<Generation>, claim: &Claim) {
        self.retired(session).await;
        claim.abandon();
        if claim.sent() {
            std::future::pending().await
        }
    }
}

struct Job {
    /// The caller's session, in which `seq` counts.
    session: Option<Generation>,
    seq: u64,
    method: String,
    params: Value,
    /// `timeout` after the job was queued: when, held behind a missing `seq`, it makes the worker
    /// skip that gap.
    deadline: Instant,
    /// Last moment the job may be sent: `deadline`, or earlier ([`Queue::call_by`]).
    send_by: Instant,
    /// The EL's response timeout, counted from the send.
    timeout: Duration,
    claim: Claim,
    /// Asked right before the send, for a gated job ([`Queue::call_gated`]).
    gate: Option<Gate>,
    reply: oneshot::Sender<Result<Value, CallError>>,
}

/// What waits in the buffer for an earlier `seq`.
enum Entry {
    /// A call still to run.
    Job(Job),
    /// A `seq` given back by [`Queue::release`]; nothing is sent for it.
    Released,
}

enum Msg {
    Job(Job),
    Release(Option<Generation>, u64),
}

impl Msg {
    /// The caller's session and the `seq` in it.
    fn at(&self) -> (Option<Generation>, u64) {
        match self {
            Self::Job(job) => (job.session, job.seq),
            Self::Release(session, seq) => (*session, *seq),
        }
    }
}

struct Immediate {
    method: String,
    params: Value,
    deadline: Instant,
    timeout: Duration,
    claim: Claim,
    reply: oneshot::Sender<Result<Value, CallError>>,
}

/// The ordered engine queue.
///
/// A handle makes its calls in one caller session (see the module docs). The handle that
/// [`Queue::spawn`] gives has none: its calls run until the first [`Queue::open_session`].
#[derive(Clone)]
pub struct Queue {
    tx: mpsc::Sender<Msg>,
    immediate: mpsc::Sender<Immediate>,
    session: Session,
    opened: Opened,
    /// The caller session of this handle's calls.
    caller: Option<Generation>,
}

impl Queue {
    /// Connects, checks capabilities, and starts the worker at `initial_seq`.
    pub async fn connect(config: Config, initial_seq: u64) -> Result<Self, StartError> {
        let session = Session::connect(config).await?;
        Ok(Self::spawn(session, initial_seq))
    }

    /// [`Queue::connect`] for an EL that may not be up yet ([`Session::connect_waiting`]).
    pub async fn connect_waiting(config: Config, initial_seq: u64) -> Result<Self, StartError> {
        let session = Session::connect_waiting(config).await?;
        Ok(Self::spawn(session, initial_seq))
    }

    /// A worker in front of an already connected session.
    #[must_use]
    pub fn spawn(session: Session, initial_seq: u64) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
        let (immediate_tx, immediate_rx) = mpsc::channel(8);
        let worker = session.clone();
        let opened = Opened::default();
        let open = opened.clone();
        tokio::spawn(async move { run(rx, immediate_rx, worker, open, initial_seq).await });
        Self {
            tx,
            immediate: immediate_tx,
            session,
            opened,
            caller: None,
        }
    }

    /// Opens the caller session `session` and retires the one before it (see the module docs).
    /// It does not wait for a call at the EL. The calls of the new session do.
    pub fn open_session(&self, session: Generation) {
        self.opened.open(session);
    }

    /// The queue for the calls of the caller session `session`, open or not: the `seq` of each
    /// counts in it. A call of a session that is not the open one fails with
    /// [`CallError::StaleSession`].
    #[must_use]
    pub fn in_session(&self, session: Generation) -> Self {
        Self {
            caller: Some(session),
            ..self.clone()
        }
    }

    /// Runs `method` when every lower `seq` since the queue's start has finished, been
    /// released, or been skipped (see the module docs). A job not sent within `timeout` is
    /// answered [`CallError::Timeout`] and never sent. A sent job gets the full `timeout` for
    /// the EL's response, counted from the send, so the whole call can take up to twice
    /// `timeout`. Dropping the returned future cancels the job if it has not been sent yet.
    pub async fn call(
        &self,
        seq: u64,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CallError> {
        self.call_by(seq, method, params, timeout, None).await
    }

    /// [`Queue::call`], with the job sent only up to `send_by` when given (and never later than
    /// `timeout` after it was queued). Past it, an unsent job is answered [`CallError::Timeout`]
    /// and nothing is sent, also if it had already passed. Once sent, the EL still gets the full
    /// `timeout`. A job may be held behind a missing `seq`. The worker still skips that gap
    /// only `timeout` after the job was queued, not at `send_by`.
    pub async fn call_by(
        &self,
        seq: u64,
        method: &str,
        params: Value,
        timeout: Duration,
        send_by: Option<Instant>,
    ) -> Result<Value, CallError> {
        self.submit(seq, method, params, timeout, send_by, None)
            .await
    }

    /// [`Queue::call_by`] for a job whose caller decides whether it is sent, at the last moment.
    /// Right before the send, the worker asks through `gate` (see the module docs). It sends the
    /// job only on "go". On "stop", no answer in time, or a dropped [`GateAsk`], the job is
    /// answered [`CallError::Timeout`] unsent.
    pub async fn call_gated(
        &self,
        seq: u64,
        method: &str,
        params: Value,
        timeout: Duration,
        send_by: Option<Instant>,
        gate: Gate,
    ) -> Result<Value, CallError> {
        self.submit(seq, method, params, timeout, send_by, Some(gate))
            .await
    }

    async fn submit(
        &self,
        seq: u64,
        method: &str,
        params: Value,
        timeout: Duration,
        send_by: Option<Instant>,
        gate: Option<Gate>,
    ) -> Result<Value, CallError> {
        let deadline = Instant::now() + timeout;
        let send_by = send_by.map_or(deadline, |at| at.min(deadline));
        let (reply, rx) = oneshot::channel();
        let claim = Claim::default();
        let job = Job {
            session: self.caller,
            seq,
            method: method.to_owned(),
            params,
            deadline,
            send_by,
            timeout,
            claim: claim.clone(),
            gate,
            reply,
        };
        let answer = async {
            match tokio::time::timeout_at(send_by, self.tx.send(Msg::Job(job))).await {
                // The job never reached the worker, so it cannot be sent.
                Err(_) => Err(CallError::Timeout),
                Ok(Err(_)) => Err(CallError::Stopped),
                Ok(Ok(())) => await_reply(rx, send_by, &claim).await,
            }
        };
        tokio::select! {
            // A retired session first: its unsent job is not a timeout, however late this runs.
            biased;
            () = self.opened.refuses(self.caller, &claim) => Err(CallError::StaleSession),
            answer = answer => answer,
        }
    }

    /// Calls and released seqs handed to the worker that it has not taken yet, for tests that
    /// watch the queue. Jobs it holds for an earlier `seq` are not counted. Only with the
    /// `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.tx.max_capacity() - self.tx.capacity()
    }

    /// Gives back `seq` without running anything for it, so later calls do not wait for it.
    /// Call it when a request was refused before [`Queue::call`]. A `seq` that has already
    /// run, been released or been skipped is ignored; a later `call` with a released `seq`
    /// fails with [`CallError::Sequence`]. A `seq` of a retired session is ignored too.
    pub async fn release(&self, seq: u64) -> Result<(), CallError> {
        self.tx
            .send(Msg::Release(self.caller, seq))
            .await
            .map_err(|_| CallError::Stopped)
    }

    /// Runs `method` when the worker is between ordered calls. It does not take a `seq` and
    /// does not run while an ordered call is in flight.
    pub async fn call_now(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CallError> {
        let deadline = Instant::now() + timeout;
        let (reply, rx) = oneshot::channel();
        let claim = Claim::default();
        let job = Immediate {
            method: method.to_owned(),
            params,
            deadline,
            timeout,
            claim: claim.clone(),
            reply,
        };
        match tokio::time::timeout_at(deadline, self.immediate.send(job)).await {
            Err(_) => return Err(CallError::Timeout),
            Ok(Err(_)) => return Err(CallError::Stopped),
            Ok(Ok(())) => {}
        }
        await_reply(rx, deadline, &claim).await
    }

    /// Bumps the connection generation and re-checks capabilities before returning.
    ///
    /// Safe to call while the worker runs and concurrently with other reconnects
    /// ([`Session::reconnect`]). A call already sent on the old connection resolves as
    /// [`CallError::StaleConnection`] and is not sent again; queued calls are not lost and go
    /// out, in `seq` order, on the new connection (or reconnect themselves first if this
    /// reconnect fails).
    pub async fn reconnect(&self) -> Result<(), StartError> {
        self.session.reconnect().await
    }

    /// The connection generation the worker stamps on calls it sends from now.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.session.generation()
    }

    /// Results dropped because their connection generation was no longer current.
    #[must_use]
    pub fn late_dropped(&self) -> u64 {
        self.session.late_dropped()
    }

    /// [`Session::el_offline`].
    #[must_use]
    pub fn el_offline(&self) -> bool {
        self.session.el_offline()
    }

    /// The session, for tests that read the same counters.
    #[must_use]
    pub fn session(&self) -> &Session {
        &self.session
    }
}

/// Waits for the worker's answer. At `send_by`, a job that has not been sent is abandoned: the
/// worker will not send it. One already sent keeps waiting for its response. The worker bounds
/// that wait by the job's response timeout. Dropping the future abandons the job too.
async fn await_reply(
    mut rx: oneshot::Receiver<Result<Value, CallError>>,
    send_by: Instant,
    claim: &Claim,
) -> Result<Value, CallError> {
    let _abandon_on_drop = AbandonOnDrop(claim);
    tokio::select! {
        result = &mut rx => return result.map_err(|_| CallError::Stopped)?,
        () = tokio::time::sleep_until(send_by) => {}
    }
    if claim.abandon() {
        return Err(CallError::Timeout);
    }
    rx.await.map_err(|_| CallError::Stopped)?
}

/// Abandons the job when its caller stops waiting, however that happens: the worker's claim
/// right before the send then fails. A no-op once the job is claimed.
struct AbandonOnDrop<'a>(&'a Claim);

impl Drop for AbandonOnDrop<'_> {
    fn drop(&mut self) {
        self.0.abandon();
    }
}

async fn run(
    mut rx: mpsc::Receiver<Msg>,
    mut immediate: mpsc::Receiver<Immediate>,
    session: Session,
    opened: Opened,
    mut next: u64,
) {
    // The caller session that `next` and `buffered` belong to.
    let mut caller = None;
    let mut buffered: BTreeMap<u64, Entry> = BTreeMap::new();
    let mut immediate_open = true;
    loop {
        if let Some(entry) = buffered.remove(&next) {
            if let Entry::Job(job) = entry {
                execute(&session, &opened, job).await;
            }
            next = next.saturating_add(1);
            continue;
        }
        // Waiting for a gap: wake at the earliest deadline of a job behind it.
        let earliest = buffered
            .values()
            .filter_map(|entry| match entry {
                Entry::Job(job) => Some(job.deadline),
                Entry::Released => None,
            })
            .min();
        tokio::select! {
            biased;
            msg = rx.recv() => {
                let Some(msg) = msg else {
                    break;
                };
                let (from, seq) = msg.at();
                // The callers of a retired session have their answer ([`Opened::refuses`]).
                if !opened.is(from) {
                    continue;
                }
                // The first message of a new session: what is held belongs to a retired one.
                if from != caller {
                    buffered.clear();
                    caller = from;
                    next = FIRST_SEQ;
                }
                // A released seq has no deadline: a buffer full of them behind a gap would never
                // skip it, and every later message would be refused. Skip the gap now, unless
                // this message fills it: then it runs and the released seqs behind it drain.
                if seq != next
                    && buffered.len() >= QUEUE_DEPTH
                    && buffered.values().all(|entry| matches!(entry, Entry::Released))
                {
                    skip_gap(&mut buffered, &mut next);
                }
                match msg {
                    Msg::Release(_, seq) => {
                        if seq == next {
                            next = next.saturating_add(1);
                        } else if seq > next
                            && !buffered.contains_key(&seq)
                            && buffered.len() < QUEUE_DEPTH
                        {
                            buffered.insert(seq, Entry::Released);
                        }
                    }
                    Msg::Job(job) => {
                        if job.seq < next || buffered.contains_key(&job.seq) {
                            let _ = job.reply.send(Err(CallError::Sequence));
                        } else if job.seq == next {
                            execute(&session, &opened, job).await;
                            next = next.saturating_add(1);
                        } else if buffered.len() >= QUEUE_DEPTH {
                            let _ = job.reply.send(Err(CallError::Overloaded));
                        } else {
                            buffered.insert(job.seq, Entry::Job(job));
                        }
                    }
                }
            }
            now = immediate.recv(), if immediate_open => {
                let Some(now) = now else {
                    immediate_open = false;
                    continue;
                };
                if now.reply.is_closed() {
                    continue;
                }
                let result = dispatch_at(
                    &session,
                    &now.method,
                    &now.params,
                    now.deadline,
                    now.timeout,
                    || now.claim.send(),
                    || now.reply.is_closed(),
                    std::future::pending(),
                    None,
                )
                .await;
                let _ = now.reply.send(result);
            }
            () = sleep_until(earliest), if earliest.is_some() => {
                // A job waited behind the gap until its deadline. Answer every expired job
                // (its `seq` stays used up, so nothing is sent for it), then skip the gap:
                // continue from the lowest `seq` held.
                let now = Instant::now();
                for entry in buffered.values_mut() {
                    if matches!(entry, Entry::Job(job) if job.deadline <= now) {
                        if let Entry::Job(job) = std::mem::replace(entry, Entry::Released) {
                            let _ = job.reply.send(Err(CallError::Timeout));
                        }
                    }
                }
                skip_gap(&mut buffered, &mut next);
            }
        }
    }
}

/// Gives up the missing `seq` at `next`: continues from the lowest `seq` held, and drops the
/// released seqs at the head, so the next job held (if any) is what runs next.
fn skip_gap(buffered: &mut BTreeMap<u64, Entry>, next: &mut u64) {
    let Some(&lowest) = buffered.keys().next() else {
        return;
    };
    tracing::warn!(from = *next, to = lowest, "engine queue skipped a seq gap");
    *next = lowest;
    while let Some(Entry::Released) = buffered.get(next) {
        buffered.remove(next);
        *next = next.saturating_add(1);
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline).await;
    }
}

async fn execute(session: &Session, opened: &Opened, job: Job) {
    // The caller gave up: send nothing.
    if job.reply.is_closed() {
        return;
    }
    let result = dispatch_at(
        session,
        &job.method,
        &job.params,
        job.send_by,
        job.timeout,
        || opened.claim(job.session, || job.claim.send()),
        || job.reply.is_closed(),
        opened.retired(job.session),
        job.gate,
    )
    .await;
    let _ = job.reply.send(result);
}

/// Sends `method` by `send_by`, over a new connection if there is none. `retired` resolves when
/// the job's caller session is no longer open: that ends the reconnect, and the wait for `gate`.
#[allow(clippy::too_many_arguments)]
async fn dispatch_at(
    session: &Session,
    method: &str,
    params: &Value,
    send_by: Instant,
    timeout: Duration,
    claim: impl FnOnce() -> bool,
    cancelled: impl Fn() -> bool,
    retired: impl Future<Output = ()>,
    gate: Option<Gate>,
) -> Result<Value, CallError> {
    tokio::pin!(retired);
    if Instant::now() >= send_by {
        return Err(CallError::Timeout);
    }
    // Nothing has been sent for this call yet, so reconnecting first is safe. The reconnect
    // (generation bump, then the capability check) is bounded by this call's send-by.
    if !session.is_connected() {
        let reconnected = tokio::select! {
            biased;
            () = &mut retired => return Err(CallError::StaleSession),
            reconnected = tokio::time::timeout_at(send_by, session.reconnect()) => reconnected,
        };
        match reconnected {
            Err(_) => return Err(CallError::Timeout),
            Ok(Err(err)) => return Err(err.into()),
            Ok(Ok(())) => {}
        }
    }
    // Claimed once the connection is ready to take the request, right before the send. A
    // caller may have gone, or a send-by passed while the connection was made ready (reconnect
    // included). Then nothing is sent. After the claim the caller can no longer abandon the
    // job. The response gets the full timeout from the send, and a failure after this point is
    // the caller's result. A gated job asks its caller first, and claims only on "go".
    // The checks run again after the answer. On a slow scheduler that can be more than
    // `GATE_REPLY_TIMEOUT` after the prompt.
    let open = || !cancelled() && Instant::now() < send_by;
    session
        .call_claimed(method, params, send_by, timeout, || async move {
            if !open() {
                return false;
            }
            if let Some(gate) = gate {
                let go = tokio::select! {
                    biased;
                    () = &mut retired => false,
                    go = gate.ask() => go,
                };
                if !go || !open() {
                    return false;
                }
            }
            claim()
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Backoff, EngineEndpoint};
    use crate::test_mock::{required_methods, test_secret, MockEl};
    use serde_json::json;
    use std::pin::Pin;
    use std::task::Poll;

    async fn queue_on(mock: &MockEl, secret: crate::jwt::JwtSecret) -> Queue {
        let config = Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret);
        Queue::connect(config, 1).await.unwrap()
    }

    fn payload_seqs(mock: &MockEl) -> Vec<u64> {
        mock.seen()
            .into_iter()
            .filter(|seen| seen.method == "engine_newPayloadV5")
            .filter_map(|seen| seen.seq)
            .collect()
    }

    /// Seq 2 waited 600 ms behind seq 1, so it is claimed well after it was queued. It then
    /// stalls where the connection is made ready to send. Its caller must be answered at its
    /// deadline, and the request must never go out after it.
    #[tokio::test]
    async fn a_call_that_stalls_before_the_wire_is_answered_at_its_deadline_and_never_sent() {
        let secret = test_secret([0x51; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let (reached, go) = queue.session().hold_before_ready();
        tokio::time::pause();
        // Polled once: seq 2 is queued now, with its deadline 1 s from now.
        let call = queue.call(2, "engine_newPayloadV5", json!([2]), Duration::from_secs(1));
        tokio::pin!(call);
        assert!(poll_once(call.as_mut()).await.is_pending());
        tokio::time::advance(Duration::from_millis(600)).await;
        queue.release(1).await.unwrap();
        reached.notified().await;
        // Past seq 2's deadline (1 s after it was queued), not yet 1 s after it was claimed.
        tokio::time::advance(Duration::from_millis(500)).await;
        let answered = tokio::time::timeout(Duration::from_millis(300), call)
            .await
            .expect("the caller was not answered at its deadline");
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        tokio::time::resume();
        go.notify_one();
        let value = queue
            .call(3, "engine_newPayloadV5", json!([3]), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(value["status"], "VALID");
        assert_eq!(
            payload_seqs(&mock),
            [3],
            "seq 2 went out after its deadline"
        );
    }

    /// The caller goes away while its call stalls before the wire. Nothing may be sent for it.
    #[tokio::test]
    async fn a_call_whose_caller_left_while_it_stalled_before_the_wire_is_never_sent() {
        let secret = test_secret([0x52; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let (reached, go) = queue.session().hold_before_ready();
        let caller = {
            let queue = queue.clone();
            tokio::spawn(async move {
                queue
                    .call(
                        1,
                        "engine_newPayloadV5",
                        json!([1]),
                        Duration::from_secs(60),
                    )
                    .await
            })
        };
        reached.notified().await;
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        go.notify_one();
        let value = queue
            .call(
                2,
                "engine_newPayloadV5",
                json!([2]),
                Duration::from_secs(60),
            )
            .await
            .unwrap();
        assert_eq!(value["status"], "VALID");
        assert_eq!(
            payload_seqs(&mock),
            [2],
            "a call whose caller left was sent"
        );
    }

    /// Seq 2 waits behind seq 1, which the EL holds. Its send-by passes first. Its caller is
    /// answered then, long before its own deadline. Seq 2 is never sent, also once seq 1 is done
    /// and the worker reaches it.
    #[tokio::test]
    async fn a_job_whose_send_by_passes_while_it_waits_is_answered_and_never_sent() {
        let secret = test_secret([0x53; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        mock.hold_next();
        let first = {
            let queue = queue.clone();
            tokio::spawn(async move {
                queue
                    .call(1, "engine_newPayloadV5", json!([1]), Duration::from_secs(5))
                    .await
            })
        };
        mock.wait_for_method("engine_newPayloadV5").await;
        let started = std::time::Instant::now();
        let send_by = Instant::now() + Duration::from_millis(200);
        let answered = queue
            .call_by(
                2,
                "engine_newPayloadV5",
                json!([2]),
                Duration::from_secs(5),
                Some(send_by),
            )
            .await;
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        mock.release();
        assert_eq!(first.await.unwrap().unwrap()["status"], "VALID");
        let value = queue
            .call(3, "engine_newPayloadV5", json!([3]), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(value["status"], "VALID");
        assert_eq!(
            payload_seqs(&mock),
            [1, 3],
            "seq 2 went out after its send-by"
        );
    }

    /// Seq 2 waits behind a missing seq 1, and its send-by passes. The gap is still skipped only
    /// at seq 2's deadline. Seq 1 may turn up after the send-by, before that deadline. It then
    /// runs in order and is not refused as skipped.
    #[tokio::test]
    async fn a_passed_send_by_does_not_skip_an_earlier_missing_seq_before_the_deadline() {
        let secret = test_secret([0x54; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let send_by = Instant::now() + Duration::from_millis(100);
        let answered = queue
            .call_by(
                2,
                "engine_newPayloadV5",
                json!([2]),
                Duration::from_secs(5),
                Some(send_by),
            )
            .await;
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        // Well past the send-by, well before seq 2's deadline.
        tokio::time::sleep(Duration::from_millis(400)).await;
        let value = queue
            .call(1, "engine_newPayloadV5", json!([1]), Duration::from_secs(5))
            .await
            .expect("seq 1 was skipped at seq 2's send-by");
        assert_eq!(value["status"], "VALID");
        let value = queue
            .call(3, "engine_newPayloadV5", json!([3]), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(value["status"], "VALID");
        assert_eq!(payload_seqs(&mock), [1, 3]);
    }

    /// A job sent before its send-by gets its whole `timeout` for the EL's answer, counted from
    /// the send. An answer after the send-by, inside the timeout, comes back.
    #[tokio::test]
    async fn a_job_sent_before_its_send_by_gets_its_full_timeout_for_the_answer() {
        let secret = test_secret([0x55; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        mock.set_method_delay("engine_newPayloadV5", Duration::from_secs(1));
        let started = std::time::Instant::now();
        let value = queue
            .call_by(
                1,
                "engine_newPayloadV5",
                json!([1]),
                Duration::from_secs(3),
                Some(Instant::now() + Duration::from_millis(500)),
            )
            .await
            .expect("the answer after the send-by was cut off");
        assert_eq!(value["status"], "VALID");
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(payload_seqs(&mock), [1]);
    }

    /// Seq 2 waits behind seq 1, which stalls before the wire. Its caller's send-by is far past
    /// seq 2's own deadline. It is still answered at that deadline, and seq 2 is never sent.
    #[tokio::test]
    async fn a_send_by_past_the_deadline_still_ends_the_wait_at_the_deadline() {
        let secret = test_secret([0x56; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let (reached, go) = queue.session().hold_before_ready();
        tokio::time::pause();
        let first = {
            let queue = queue.clone();
            tokio::spawn(async move {
                queue
                    .call(
                        1,
                        "engine_newPayloadV5",
                        json!([1]),
                        Duration::from_secs(60),
                    )
                    .await
            })
        };
        reached.notified().await;
        let queued = Instant::now();
        let answered = queue
            .call_by(
                2,
                "engine_newPayloadV5",
                json!([2]),
                Duration::from_secs(1),
                Some(queued + Duration::from_secs(60)),
            )
            .await;
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        // Paused mid-run, the clock is off Tokio's 1 ms timer tick: a timer fires up to 1 ms late.
        let waited = queued.elapsed();
        assert!(
            waited >= Duration::from_secs(1) && waited <= Duration::from_millis(1001),
            "not answered at its deadline: {waited:?}"
        );
        tokio::time::resume();
        go.notify_one();
        assert_eq!(first.await.unwrap().unwrap()["status"], "VALID");
        let value = queue
            .call(3, "engine_newPayloadV5", json!([3]), Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(value["status"], "VALID");
        assert_eq!(
            payload_seqs(&mock),
            [1, 3],
            "seq 2 went out after its deadline"
        );
    }

    /// The worker stalls on seq 1 before the wire, and 256 released seqs fill its channel. Seq 258
    /// waits for room only until its send-by, not until its deadline. So it never reaches the
    /// worker: once seq 1 is done, seq 258 is the next to run.
    #[tokio::test]
    async fn a_job_waiting_for_room_in_a_full_queue_gives_up_at_its_send_by() {
        assert_eq!(QUEUE_DEPTH, 256);
        let secret = test_secret([0x57; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let (reached, go) = queue.session().hold_before_ready();
        tokio::time::pause();
        let first = {
            let queue = queue.clone();
            tokio::spawn(async move {
                queue
                    .call(
                        1,
                        "engine_newPayloadV5",
                        json!([1]),
                        Duration::from_secs(60),
                    )
                    .await
            })
        };
        reached.notified().await;
        for seq in 2..=257 {
            queue.release(seq).await.unwrap();
        }
        assert_eq!(queue.waiting(), 256, "the channel is not full");
        let queued = Instant::now();
        let answered = queue
            .call_by(
                258,
                "engine_newPayloadV5",
                json!([258]),
                Duration::from_secs(5),
                Some(queued + Duration::from_millis(200)),
            )
            .await;
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        // Paused mid-run, the clock is off Tokio's 1 ms timer tick: a timer fires up to 1 ms late.
        let waited = queued.elapsed();
        assert!(
            waited >= Duration::from_millis(200) && waited <= Duration::from_millis(201),
            "not answered at its send-by: {waited:?}"
        );
        tokio::time::resume();
        go.notify_one();
        assert_eq!(first.await.unwrap().unwrap()["status"], "VALID");
        let value = queue
            .call(
                258,
                "engine_newPayloadV5",
                json!([258]),
                Duration::from_secs(5),
            )
            .await
            .expect("seq 258 had reached the worker");
        assert_eq!(value["status"], "VALID");
        assert_eq!(payload_seqs(&mock), [1, 258]);
    }

    /// A newPayload for `seq` of `session`, which the mock EL records as `n`.
    fn payload_call(
        queue: &Queue,
        session: Generation,
        seq: u64,
        n: u64,
    ) -> tokio::task::JoinHandle<Result<Value, CallError>> {
        let queue = queue.in_session(session);
        let (method, timeout) = ("engine_newPayloadV5", Duration::from_secs(60));
        tokio::spawn(async move { queue.call(seq, method, json!([n]), timeout).await })
    }

    fn assert_stale(answer: &Result<Value, CallError>) {
        assert!(matches!(answer, Err(CallError::StaleSession)), "{answer:?}");
    }

    /// A new session cannot open while a job is being claimed. So the claim comes first, whole,
    /// or it is refused. Once the new session is open, nothing of the old one is claimed.
    #[test]
    fn a_claim_comes_before_a_new_session_opens_or_never() {
        let [old, new] = [1, 2].map(|id| Generation::new(id).unwrap());
        let opened = Opened::default();
        opened.open(old);
        let (done, landed) = std::sync::mpsc::channel();
        let claimed = opened.claim(Some(old), || {
            let opening = opened.clone();
            std::thread::spawn(move || {
                opening.open(new);
                let _ = done.send(());
            });
            // An open that does not wait for the claim lands well inside this.
            landed.recv_timeout(Duration::from_millis(500)).is_err()
        });
        assert!(claimed, "a new session opened inside the claim");
        landed
            .recv_timeout(Duration::from_secs(10))
            .expect("the new session opens after the claim");
        assert!(!opened.claim(Some(old), || unreachable!("a retired session claims")));
        assert!(opened.claim(Some(new), || true));
    }

    /// A new session opens while a call of the old one reconnects. That reconnect ends, though
    /// it would hold the worker for longer, and the new session's call makes its own.
    #[tokio::test]
    async fn a_new_session_ends_the_reconnect_of_a_retired_call() {
        let secret = test_secret([0x5c; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let [old, new] = [1, 2].map(|id| Generation::new(id).unwrap());
        queue.open_session(old);
        mock.fail_next();
        let lost = payload_call(&queue, old, 1, 1).await.unwrap();
        assert!(matches!(lost, Err(CallError::Transport)), "{lost:?}");
        // Held for good: `_go` is never notified.
        let (reached, _go) = queue.session().hold_before_install(2);
        let retired = payload_call(&queue, old, 2, 2);
        reached.notified().await;
        queue.open_session(new);
        let served =
            tokio::time::timeout(Duration::from_secs(10), payload_call(&queue, new, 1, 3)).await;
        assert!(matches!(served, Ok(Ok(Ok(_)))), "{served:?}");
        assert_stale(&retired.await.unwrap());
        assert_eq!(payload_seqs(&mock), [1, 3]);
    }

    /// A gated call of the old session is about to ask its caller, or has asked, when a new
    /// session opens. The worker does not ask then, or stops its wait for the word at once.
    #[tokio::test]
    async fn a_new_session_ends_the_question_to_a_retired_caller() {
        let secret = test_secret([0x5d; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let ids = [1, 2, 3].map(|id| Generation::new(id).unwrap());
        let gated = |session| {
            let queue = queue.in_session(session);
            let (gate, asked) = gate();
            let timeout = Duration::from_secs(60);
            let call = tokio::spawn(async move {
                let method = "engine_newPayloadV5";
                queue
                    .call_gated(1, method, json!([1]), timeout, None, gate)
                    .await
            });
            (call, asked)
        };
        queue.open_session(ids[0]);
        let (reached, go) = queue.session().hold_before_ready();
        let (first, asked) = gated(ids[0]);
        reached.notified().await;
        // One thread runs the tasks, in the order they are woken: the worker before the caller.
        go.notify_one();
        queue.open_session(ids[1]);
        let asked = asked.prompted().await.is_some();
        assert!(!asked, "a retired caller was asked");

        let (second, asked) = gated(ids[1]);
        let mut ask = asked.prompted().await.expect("the open session's is asked");
        // The clock is still, so the bound of the wait does not pass.
        tokio::time::pause();
        let _frozen = freeze();
        queue.open_session(ids[2]);
        let given_up = tokio::spawn(async move { ask.given_up().await });
        until(|| given_up.is_finished(), "the worker still waits").await;
        for call in [first, second] {
            assert_stale(&call.await.unwrap());
        }
        assert_eq!(payload_seqs(&mock), Vec::<u64>::new());
    }

    /// A new session opens while a call of the old one is made ready to send. The worker gets to
    /// the claim before the call's caller runs. The call is still refused: the claim looks at the
    /// session.
    #[tokio::test]
    async fn a_call_that_stalls_before_the_wire_is_not_sent_once_a_new_session_opens() {
        let secret = test_secret([0x5b; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let [old, new] = [1, 2].map(|id| Generation::new(id).unwrap());
        queue.open_session(old);
        let (reached, go) = queue.session().hold_before_ready();
        let stalled = payload_call(&queue, old, 1, 1);
        reached.notified().await;
        // One thread runs both tasks, in the order they are woken: the worker first.
        go.notify_one();
        queue.open_session(new);
        assert_stale(&stalled.await.unwrap());
        let served = payload_call(&queue, new, 1, 2).await.unwrap();
        assert_eq!(served.unwrap()["status"], "VALID");
        assert_eq!(payload_seqs(&mock), [2], "the old session's call was sent");
    }

    /// Holds the paused clock still until dropped: tokio does not auto-advance paused time while
    /// a blocking task runs.
    struct Frozen {
        _release: std::sync::mpsc::Sender<()>,
    }

    fn freeze() -> Frozen {
        let (release, released) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || {
            // Returns once the sender is dropped.
            let _ = released.recv();
        });
        Frozen { _release: release }
    }

    /// Waits, with the clock still, until `done()`: at most 10 s of wall-clock time.
    async fn until(done: impl Fn() -> bool, what: &str) {
        let wall = std::time::Instant::now();
        while !done() {
            assert!(wall.elapsed() < Duration::from_secs(10), "{what}");
            tokio::task::yield_now().await;
        }
    }

    /// Seq 2 must reconnect first. The EL fails that reconnect's first capability exchange, so
    /// the reconnect backs off for 3 s. The worker gives it up at seq 2's send-by. Seq 2 is
    /// answered then and never sent. Seq 3 goes out at once on a new connection. The clock is
    /// held still throughout: only `advance` moves it.
    #[tokio::test(start_paused = true)]
    async fn a_reconnect_before_the_send_is_given_up_at_the_send_by() {
        let _frozen = freeze();
        let secret = test_secret([0x58; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let backoff = Backoff {
            initial: Duration::from_secs(3),
            cap: Duration::from_secs(3),
        };
        let config = Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret)
            .backoff(backoff);
        let queue = Queue::connect(config, 1).await.unwrap();
        let exchanges = || {
            mock.seen()
                .iter()
                .filter(|seen| seen.method == "engine_exchangeCapabilities")
                .count()
        };
        // The EL resets the connection under seq 1.
        mock.fail_next();
        let lost = queue
            .call(1, "engine_newPayloadV5", json!([1]), Duration::from_secs(5))
            .await;
        assert!(lost.is_err(), "{lost:?}");
        assert!(!queue.session().is_connected());
        // It fails the next capability exchange too.
        mock.fail_next();
        let queued = Instant::now();
        let second = {
            let queue = queue.clone();
            tokio::spawn(async move {
                queue
                    .call_by(
                        2,
                        "engine_newPayloadV5",
                        json!([2]),
                        Duration::from_secs(5),
                        Some(queued + Duration::from_millis(300)),
                    )
                    .await
            })
        };
        until(|| exchanges() == 2, "seq 2 did not reconnect").await;
        tokio::time::advance(Duration::from_millis(300)).await;
        until(
            || second.is_finished(),
            "seq 2 was not answered at its send-by",
        )
        .await;
        let answered = second.await.unwrap();
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        let third = {
            let queue = queue.clone();
            tokio::spawn(async move {
                queue
                    .call(3, "engine_newPayloadV5", json!([3]), Duration::from_secs(5))
                    .await
            })
        };
        until(
            || third.is_finished(),
            "seq 3 waited behind the reconnect of seq 2",
        )
        .await;
        assert_eq!(third.await.unwrap().unwrap()["status"], "VALID");
        assert_eq!(
            queued.elapsed(),
            Duration::from_millis(300),
            "the clock moved"
        );
        assert_eq!(
            payload_seqs(&mock),
            [1, 3],
            "seq 2 went out after its send-by"
        );
    }

    /// Polls `fut` once.
    async fn poll_once<F: Future>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
    }

    /// A caller dropped while it waits for its reply leaves the job's claim abandoned, so the
    /// worker's claim right before the send fails however the two interleave.
    #[tokio::test]
    async fn dropping_the_caller_abandons_its_claim() {
        let (_reply, rx) = oneshot::channel::<Result<Value, CallError>>();
        let claim = Claim::default();
        {
            let wait = await_reply(rx, Instant::now() + Duration::from_secs(60), &claim);
            tokio::pin!(wait);
            assert!(poll_once(wait.as_mut()).await.is_pending());
        }
        assert!(
            !claim.send(),
            "the worker could still claim the job of a caller that is gone"
        );
    }

    /// The caller's "go" is ready before the worker runs again. By then the clock is at the
    /// reply bound, 250 ms, or just past it. The worker reads the word before it sees its timer.
    /// The word is still too late, and the job is not sent.
    #[tokio::test(start_paused = true)]
    async fn a_go_read_at_the_reply_bound_is_too_late() {
        for at in [Duration::from_millis(250), Duration::from_millis(251)] {
            let (gate, prompt) = gate();
            let asked = tokio::spawn(gate.ask());
            let ask = prompt.prompted().await.expect("the worker asks");
            // No await between the word and the clock's move: the worker has not run yet.
            ask.answer(true);
            tokio::time::advance(at).await;
            assert!(
                !asked.await.unwrap(),
                "a go read {at:?} after the prompt was taken"
            );
        }
    }

    /// A "go" read just inside the reply bound, 249 ms after the prompt, is taken.
    #[tokio::test(start_paused = true)]
    async fn a_go_read_just_inside_the_reply_bound_is_taken() {
        let (gate, prompt) = gate();
        let asked = tokio::spawn(gate.ask());
        let ask = prompt.prompted().await.expect("the worker asks");
        ask.answer(true);
        tokio::time::advance(Duration::from_millis(249)).await;
        assert!(
            asked.await.unwrap(),
            "a go inside the reply bound was refused"
        );
    }

    /// A gated job's send-by passes while the worker waits for its caller's word. The caller
    /// then says "go" inside the reply bound. The worker reads the word before the caller's side
    /// looks at the send-by again, so the job is not abandoned yet. It is still answered
    /// `TIMEOUT`, and never sent.
    #[tokio::test(start_paused = true)]
    async fn a_go_after_the_send_by_is_not_sent_before_the_caller_looks_again() {
        let _frozen = freeze();
        let secret = test_secret([0x59; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let send_by = Instant::now() + Duration::from_millis(100);
        let (gate, prompt) = gate();
        let method = "engine_forkchoiceUpdatedV4";
        let timeout = Duration::from_secs(8);
        let call = queue.call_gated(1, method, json!([1]), timeout, Some(send_by), gate);
        tokio::pin!(call);
        // The job is queued. Its caller's side is not polled again until the worker has read
        // the word.
        assert!(poll_once(call.as_mut()).await.is_pending());
        let ask = prompt.prompted().await.expect("the worker asks");
        tokio::time::advance(Duration::from_millis(150)).await;
        ask.answer(true);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let answered = call.await;
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        assert!(
            !mock.seen().iter().any(|seen| seen.method == method),
            "sent after its send-by"
        );
    }

    /// The tie at the claim. The worker starts the job before its send-by and is held right
    /// before the claim. It goes on exactly at the send-by, with the connection ready. The
    /// caller's side is not polled again until the worker has decided, so it has not given the
    /// job up. Only the check right before the claim (`now < send_by`) is left. It refuses: the
    /// job is answered `TIMEOUT` and never sent.
    #[tokio::test(start_paused = true)]
    async fn a_job_ready_to_send_exactly_at_its_send_by_is_not_sent() {
        let _frozen = freeze();
        let secret = test_secret([0x5a; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let queue = queue_on(&mock, secret).await;
        let (reached, go) = queue.session().hold_before_ready();
        let send_by = Instant::now() + Duration::from_millis(100);
        let method = "engine_newPayloadV5";
        let timeout = Duration::from_secs(6);
        let call = queue.call_by(1, method, json!([1]), timeout, Some(send_by));
        tokio::pin!(call);
        assert!(poll_once(call.as_mut()).await.is_pending());
        reached.notified().await;
        // No await between the release and the clock's move: the worker has not run yet.
        go.notify_one();
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let answered = call.await;
        assert!(matches!(answered, Err(CallError::Timeout)), "{answered:?}");
        assert!(
            !mock.seen().iter().any(|seen| seen.method == method),
            "sent at its send-by"
        );
    }
}
