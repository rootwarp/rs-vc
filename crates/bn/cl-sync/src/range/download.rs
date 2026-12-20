//! The loop of a range sync: it asks the peers that the [`Scheduler`] names, checks each answer, and
//! gives a batch on only once it links to the last accepted root.

use super::batch::{Batch, BatchState, MAX_ATTEMPTS};
use super::budget::{Blocks, Budget, ALWAYS_FIT};
use super::p2p::{is_ours, AnswerError, P2p};
use super::peers::{PeerId, PeerView};
use super::scheduler::Scheduler;
use super::validate::{chain_tip, check_blocks, links, CheckError, Checked, RangeFault};
use consensus_types::primitives::{Root, Slot};
use consensus_types::EthSpec;
use ethswarm_proto::common::{Envelope, ErrorCode};
use ipc::{ContractError, Link};
use std::collections::{BTreeMap, VecDeque};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::task::Poll;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tonic::client::GrpcService;
use tonic::codegen::tokio_stream::{Stream, StreamExt};
use tonic::codegen::{Body, Bytes, StdError};

/// The time for one whole answer \[est\]. The timers for the peer are in the codec of cl-p2p. This one
/// is for a peer that sends each chunk just in time, and for a cl-p2p that says nothing.
pub const ANSWER_TIMEOUT: Duration = Duration::from_secs(60);

/// How time passes. [`download`] has no other source of time.
pub trait Clock {
    /// Ends after `time`.
    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send;
}

/// The time of the tokio runtime.
#[derive(Clone, Copy, Debug, Default)]
pub struct TokioClock;

impl Clock for TokioClock {
    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(time)
    }
}

/// A batch with the blocks of its answer, as they came.
#[derive(Debug)]
pub struct Downloaded {
    /// The batch. Its state names the peer.
    pub batch: Batch,
    /// None is an answer too: each slot can be empty. Drop them as soon as you can: they count in the
    /// byte budget of the download, which waits if the receiver holds too much.
    pub blocks: Blocks,
}

/// Why a download ended before the target.
#[derive(Debug, thiserror::Error)]
pub enum DownloadError {
    /// No Status update can come any more, so a batch could wait for ever.
    #[error("the stream of Status updates ended")]
    StatusEnded,
    /// cl-p2p and cl-sync do not have the same contract. This is no fault of a peer.
    #[error("cl-p2p: {0}")]
    P2p(ContractError),
    /// Nobody takes the batches.
    #[error("the receiver of the batches is gone")]
    ReceiverGone,
}

pub(crate) type Answer = Result<Blocks, AnswerError>;

/// One open request.
struct Call<'a> {
    request_id: u64,
    start_slot: Slot,
    count: u64,
    answer: Pin<Box<dyn Future<Output = Answer> + Send + 'a>>,
}

struct Arrival {
    blocks: Blocks,
    checked: Vec<Checked>,
}

struct Held {
    batch: Batch,
    blocks: Blocks,
    checked: Vec<Checked>,
    /// The root the next batch must extend. An empty answer leaves the previous one.
    tip: Root,
}

/// What a peer claimed, kept until a later answer proves or clears it.
struct Claim {
    peer: PeerId,
    start: Slot,
    parent: Option<Root>,
    tip: Option<Root>,
}

enum Act {
    Report(PeerId, RangeFault),
    Pause(Slot),
}

/// Downloads the slots after `anchor` up to `target` and sends each batch once it links.
/// An empty answer stays held until a later block links, or until the range ends. A gap is
/// asked again, and nobody is reported until one chain contradicts the other.
/// Errors are [`DownloadError`].
pub async fn download<E, T, C>(
    p2p: &P2p<T>,
    clock: &C,
    anchor: Slot,
    anchor_root: Root,
    mut target: watch::Receiver<Slot>,
    mut views: impl Stream<Item = PeerView> + Unpin,
    batches: &mpsc::Sender<Downloaded>,
) -> Result<Slot, DownloadError>
where
    E: EthSpec,
    C: Clock + Sync,
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    debug_assert_eq!(E::slots_per_epoch(), p2p.link().slots_per_epoch());
    let first_target = *target.borrow_and_update();
    let mut scheduler = Scheduler::new(anchor, first_target, E::slots_per_epoch());
    let mut calls: Vec<Call<'_>> = Vec::new();
    let mut arrivals: BTreeMap<Slot, Arrival> = BTreeMap::new();
    let mut held: VecDeque<Held> = VecDeque::new();
    let mut outbound: VecDeque<Downloaded> = VecDeque::new();
    let mut accepted = anchor_root;
    let mut accepted_slot = anchor;
    let mut claims = Vec::new();
    let budget = Budget::new();
    let mut parked = false;
    // Later answers are dropped, not sent, when the earliest batch cannot reserve.
    let mut prefix_only = false;
    while !scheduler.is_done() || !held.is_empty() || !outbound.is_empty() {
        let acts = Pipe {
            scheduler: &mut scheduler,
            arrivals: &mut arrivals,
            held: &mut held,
            outbound: &mut outbound,
            accepted: &mut accepted,
            accepted_slot: &mut accepted_slot,
            claims: &mut claims,
        }
        .pump();
        apply(p2p, acts).await?;
        if scheduler.is_done() && held.is_empty() && outbound.is_empty() {
            break;
        }

        let mut shares = Vec::new();
        let mut missing = None;
        if !scheduler.is_done() {
            let mut blocked_first = false;
            let next = scheduler.next_batches_if(|batch, first| {
                if prefix_only && !first {
                    return false;
                }
                match budget.reserve(batch, first) {
                    Ok(share) => {
                        shares.push(share);
                        true
                    }
                    Err(bytes) => {
                        missing = Some(bytes);
                        blocked_first = first;
                        false
                    }
                }
            });
            if blocked_first {
                let start = scheduler.first().map(Batch::start_slot).unwrap_or_default();
                if scheduler.shelve_after(start) {
                    arrivals.retain(|slot, _| *slot <= start);
                    prefix_only = true;
                    continue;
                }
            }
            for ((peer, batch), share) in next.into_iter().zip(shares) {
                let BatchState::InFlight { request_id, .. } = *batch.state() else {
                    continue;
                };
                let start_slot = batch.start_slot();
                let count = batch.count();
                calls.push(Call {
                    request_id,
                    start_slot,
                    count,
                    answer: Box::pin(request(p2p, clock, peer, batch, share)),
                });
            }
        }
        let no_peer = scheduler.is_parked() && missing.is_none();
        if no_peer && !parked {
            let slot = scheduler.first().map(Batch::start_slot);
            tracing::info!(slot, "range sync: no peer can serve the next blocks");
        }
        parked = no_peer;
        let done = scheduler.is_done();
        let sending = !outbound.is_empty();
        // A finished answer is recorded before a Status update that is already queued, so that
        // update is the one after the failure. `reserve` stays after it: a full outbound channel
        // is pending and cannot hide the answer.
        tokio::select! {
            biased;
            (request_id, start_slot, count, answer) = next_answer(&mut calls), if !calls.is_empty() => {
                let acts = on_answer::<E>(
                    &mut scheduler,
                    &mut arrivals,
                    p2p.link(),
                    request_id,
                    start_slot,
                    count,
                    answer,
                )?;
                apply(p2p, acts).await?;
            }
            view = views.next(), if !done => {
                let view = view.ok_or(DownloadError::StatusEnded)?;
                scheduler.set_peers(view);
                calls.retain(|call| scheduler.is_open(call.request_id));
            }
            Ok(()) = target.changed(), if !done => {
                scheduler.set_target(*target.borrow_and_update());
            }
            () = budget.free(missing.unwrap_or_default()), if missing.is_some() => {}
            place = batches.reserve(), if sending => {
                let place = place.map_err(|_| DownloadError::ReceiverGone)?;
                if let Some(downloaded) = outbound.pop_front() {
                    place.send(downloaded);
                }
            }
        }
    }
    Ok(scheduler.target())
}

fn on_answer<E: EthSpec>(
    scheduler: &mut Scheduler,
    arrivals: &mut BTreeMap<Slot, Arrival>,
    link: &Link,
    request_id: u64,
    start_slot: Slot,
    count: u64,
    answer: Answer,
) -> Result<Vec<Act>, DownloadError> {
    if !scheduler.is_open(request_id) {
        return Ok(Vec::new());
    }
    match judge::<E>(link, start_slot, count, answer)? {
        Verdict::Good(blocks, checked) => {
            arrivals.insert(start_slot, Arrival { blocks, checked });
            scheduler.downloaded(request_id);
            Ok(Vec::new())
        }
        Verdict::TooLarge => {
            tracing::info!(
                start_slot,
                "range sync: an answer is too large, the batch is cut"
            );
            if scheduler.cut(request_id) {
                Ok(Vec::new())
            } else {
                Ok(note_fail(scheduler, request_id))
            }
        }
        Verdict::Fault(fault) => Ok(punish(scheduler, request_id, Some(fault))),
        Verdict::Failed(why) => {
            let peer = scheduler.serving(request_id);
            tracing::warn!(?peer, start_slot, %why, "range sync: a request failed");
            Ok(note_fail(scheduler, request_id))
        }
    }
}

/// What an answer is worth. The parent of its first block is not checked here.
pub(crate) enum Verdict {
    /// Blocks in slot order, each the parent of the next.
    Good(Blocks, Vec<Checked>),
    /// Too many bytes for us, and the blocks are good as far as they came. Or too many for cl-p2p, which
    /// gave none.
    TooLarge,
    /// The peer is at fault.
    Fault(RangeFault),
    /// There is no answer to use, and no proof against the peer.
    Failed(String),
}

/// Checks the answer to a request for `count` slots from `start_slot`.
///
/// # Errors
///
/// cl-p2p and cl-sync do not have the same contract.
pub(crate) fn judge<E: EthSpec>(
    link: &Link,
    start_slot: Slot,
    count: u64,
    answer: Answer,
) -> Result<Verdict, DownloadError> {
    let checked = match answer {
        Ok(got) => {
            examine::<E>(link, start_slot, count, None, &got).map(|ok| Verdict::Good(got, ok))
        }
        Err(AnswerError::TooLarge { got, overflow }) => {
            examine_overflow::<E>(link, start_slot, count, &got, &overflow)
                .map(|()| Verdict::TooLarge)
        }
        Err(AnswerError::Excess) => Err(CheckError::Fault(RangeFault::Excess)),
        Err(AnswerError::Bad(why)) if is_ours(&why) => return Err(DownloadError::P2p(why)),
        Err(AnswerError::Bad(why)) if why.is_answer_over_cap() && count > ALWAYS_FIT => {
            Ok(Verdict::TooLarge)
        }
        Err(AnswerError::Bad(why)) => match why.code() {
            ErrorCode::ForkDigestMismatch => Err(CheckError::Fault(RangeFault::WrongContext)),
            // cl-p2p does not score an INVALID range answer. One report from here.
            ErrorCode::Invalid => Err(CheckError::Fault(RangeFault::Invalid)),
            _ => Ok(Verdict::Failed(why.to_string())),
        },
    };
    Ok(checked.unwrap_or_else(|why| match why {
        CheckError::Fault(fault) => Verdict::Fault(fault),
        CheckError::NotABlock => Verdict::Failed("an answer is not a block".into()),
        CheckError::OtherSlot => {
            Verdict::Failed("a block of another slot than its envelope".into())
        }
    }))
}

fn examine<E: EthSpec>(
    link: &Link,
    start: Slot,
    count: u64,
    expected: Option<Root>,
    blocks: &[Envelope],
) -> Result<Vec<Checked>, CheckError> {
    let schedule = *link.schedule();
    check_blocks::<E, _>(
        &schedule,
        |slot| link.fork_digest_at_slot(slot),
        start,
        count,
        expected,
        blocks,
    )
}

fn examine_overflow<E: EthSpec>(
    link: &Link,
    start: Slot,
    count: u64,
    got: &[Envelope],
    overflow: &Envelope,
) -> Result<(), CheckError> {
    let head = examine::<E>(link, start, count, None, got)?;
    let parent = head.last().map(|block| block.root);
    let tail = examine::<E>(link, start, count, parent, std::slice::from_ref(overflow))?;
    if let (Some(prev), Some(next)) = (head.last(), tail.first()) {
        if next.slot < prev.slot {
            return Err(CheckError::Fault(RangeFault::NotAscending));
        }
        if next.slot == prev.slot {
            return Err(CheckError::Fault(RangeFault::Duplicate));
        }
    }
    Ok(())
}

fn punish(scheduler: &mut Scheduler, request_id: u64, fault: Option<RangeFault>) -> Vec<Act> {
    let peer = scheduler.serving(request_id).cloned();
    let Some(batch) = scheduler.fail(request_id) else {
        return Vec::new();
    };
    let start = batch.start_slot();
    let attempts = batch.attempts();
    let mut acts = Vec::new();
    if let (Some(peer), Some(fault)) = (peer, fault) {
        tracing::warn!(%peer, start, %fault, "range sync: a batch was refused");
        acts.push(Act::Report(peer, fault));
    }
    if attempts == MAX_ATTEMPTS {
        acts.push(Act::Pause(start));
    }
    acts
}

fn note_fail(scheduler: &mut Scheduler, request_id: u64) -> Vec<Act> {
    punish(scheduler, request_id, None)
}

async fn apply<T>(p2p: &P2p<T>, acts: Vec<Act>) -> Result<(), DownloadError>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    for act in acts {
        match act {
            Act::Report(peer, fault) => report(p2p, &peer, fault).await?,
            Act::Pause(slot) => {
                tracing::error!(
                    slot,
                    attempts = MAX_ATTEMPTS,
                    "range sync: the batch is paused"
                );
            }
        }
    }
    Ok(())
}

/// Reports `fault` of `peer` to cl-p2p. A report that cl-p2p does not take changes nothing here.
pub(crate) async fn report<T>(
    p2p: &P2p<T>,
    peer: &PeerId,
    fault: RangeFault,
) -> Result<(), DownloadError>
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    if let Err(why) = p2p.report_peer(peer, fault).await {
        if is_ours(&why) {
            return Err(DownloadError::P2p(why));
        }
        tracing::warn!(%why, %peer, "the peer report was not accepted");
    }
    Ok(())
}

/// The answer of `peer`, or [`ANSWER_TIMEOUT`].
pub(crate) async fn request<T, C>(
    p2p: &P2p<T>,
    clock: &C,
    peer: PeerId,
    batch: Batch,
    share: Blocks,
) -> Answer
where
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    C: Clock + Sync,
{
    tokio::select! {
        answer = p2p.blocks_by_range(&peer, &batch, share) => answer,
        () = clock.sleep(ANSWER_TIMEOUT) => Err(late().into()),
    }
}

struct Pipe<'a> {
    scheduler: &'a mut Scheduler,
    arrivals: &'a mut BTreeMap<Slot, Arrival>,
    held: &'a mut VecDeque<Held>,
    outbound: &'a mut VecDeque<Downloaded>,
    accepted: &'a mut Root,
    accepted_slot: &'a mut Slot,
    claims: &'a mut Vec<Claim>,
}

impl Pipe<'_> {
    fn pump(&mut self) -> Vec<Act> {
        let mut acts = Vec::new();
        loop {
            let start = {
                let Some(first) = self.scheduler.first() else {
                    break;
                };
                if !matches!(first.state(), BatchState::Downloaded { .. }) {
                    break;
                }
                first.start_slot()
            };
            let Some((empty, _, links_ok, expected)) = self.look(start) else {
                break;
            };
            if links_ok {
                if !empty {
                    acts.extend(self.release_held());
                }
                let batch = self
                    .scheduler
                    .take_first()
                    .expect("the first batch is downloaded");
                let arrival = self
                    .arrivals
                    .remove(&start)
                    .expect("a downloaded batch has its blocks");
                let tip = chain_tip(&arrival.checked, expected);
                self.held.push_back(Held {
                    batch,
                    blocks: arrival.blocks,
                    checked: arrival.checked,
                    tip,
                });
                continue;
            }
            // A dispute needs a non-empty hold with empty slots before `start`: the omitted block
            // may be in there. A skipped slot in this batch is still this peer's parent.
            if self.held.is_empty() || self.last_block_slot() + 1 == start {
                acts.extend(self.punish_front(RangeFault::WrongParent));
            } else {
                acts.extend(self.dispute());
            }
            break;
        }
        if self.scheduler.is_done() {
            acts.extend(self.release_held());
        }
        acts
    }

    /// The shape of the downloaded batch at `start`, with no borrow left on it.
    fn look(&self, start: Slot) -> Option<(bool, Option<Slot>, bool, Root)> {
        let arrival = self.arrivals.get(&start)?;
        let expected = self
            .held
            .back()
            .map(|item| item.tip)
            .unwrap_or(*self.accepted);
        Some((
            arrival.checked.is_empty(),
            arrival.checked.first().map(|block| block.slot),
            links(&arrival.checked, expected),
            expected,
        ))
    }

    fn last_block_slot(&self) -> Slot {
        self.held
            .iter()
            .rev()
            .find_map(|item| item.checked.last().map(|block| block.slot))
            .unwrap_or(*self.accepted_slot)
    }

    fn release_held(&mut self) -> Vec<Act> {
        let mut acts = Vec::new();
        while let Some(item) = self.held.pop_front() {
            acts.extend(self.judge(&item));
            *self.accepted = item.tip;
            if let Some(block) = item.checked.last() {
                *self.accepted_slot = block.slot;
            }
            self.outbound.push_back(Downloaded {
                batch: item.batch,
                blocks: item.blocks,
            });
        }
        acts
    }

    fn judge(&mut self, item: &Held) -> Vec<Act> {
        let Some(peer) = item.batch.serving_peer().cloned() else {
            return Vec::new();
        };
        let start = item.batch.start_slot();
        let mut acts = Vec::new();
        let mut seen = Vec::new();
        self.claims.retain(|claim| {
            if claim.start != start {
                return true;
            }
            let blame = claim.peer != peer && claim_differs(claim, &item.checked);
            if blame && !seen.contains(&claim.peer) {
                seen.push(claim.peer.clone());
                acts.push(Act::Report(claim.peer.clone(), RangeFault::WrongParent));
            }
            false
        });
        acts
    }

    fn punish_front(&mut self, fault: RangeFault) -> Vec<Act> {
        let Some(first) = self.scheduler.first() else {
            return Vec::new();
        };
        let BatchState::Downloaded { request_id, .. } = *first.state() else {
            return Vec::new();
        };
        let start = first.start_slot();
        self.arrivals.remove(&start);
        punish(self.scheduler, request_id, Some(fault))
    }

    fn dispute(&mut self) -> Vec<Act> {
        let mut acts = Vec::new();
        let mut restore = Vec::new();
        while let Some(item) = self.held.pop_front() {
            let Some(peer) = item.batch.serving_peer().cloned() else {
                continue;
            };
            let start = item.batch.start_slot();
            self.claims
                .push(claim_of(peer.clone(), start, &item.checked));
            let mut batch = item.batch;
            batch.dispute_peer(&peer);
            if batch.attempts() == MAX_ATTEMPTS {
                acts.push(Act::Pause(start));
            }
            restore.push(batch);
        }
        if let Some((request_id, start, claim)) = self.head_claim() {
            if let Some(claim) = claim {
                self.claims.push(claim);
            }
            self.arrivals.remove(&start);
            if let Some(batch) = self.scheduler.dispute(request_id) {
                if batch.attempts() == MAX_ATTEMPTS {
                    acts.push(Act::Pause(start));
                }
            }
        }
        self.scheduler.restore(restore);
        acts
    }

    fn head_claim(&self) -> Option<(u64, Slot, Option<Claim>)> {
        let first = self.scheduler.first()?;
        let BatchState::Downloaded { request_id, .. } = *first.state() else {
            return None;
        };
        let start = first.start_slot();
        let claim = first.serving_peer().cloned().and_then(|peer| {
            self.arrivals
                .get(&start)
                .map(|arrival| claim_of(peer, start, &arrival.checked))
        });
        Some((request_id, start, claim))
    }
}

fn claim_of(peer: PeerId, start: Slot, checked: &[Checked]) -> Claim {
    Claim {
        peer,
        start,
        parent: checked.first().map(|block| block.parent),
        tip: checked.last().map(|block| block.root),
    }
}

fn claim_differs(claim: &Claim, checked: &[Checked]) -> bool {
    match (claim.parent, claim.tip, checked.first(), checked.last()) {
        (None, None, None, None) => false,
        (Some(parent), Some(tip), Some(first), Some(last)) => {
            first.parent != parent || last.root != tip
        }
        _ => true,
    }
}

/// The first answer of `calls`, whose call is then gone. With no call it never comes.
async fn next_answer(calls: &mut Vec<Call<'_>>) -> (u64, Slot, u64, Answer) {
    poll_fn(|cx| {
        for i in 0..calls.len() {
            if let Poll::Ready(answer) = calls[i].answer.as_mut().poll(cx) {
                let call = calls.swap_remove(i);
                return Poll::Ready((call.request_id, call.start_slot, call.count, answer));
            }
        }
        Poll::Pending
    })
    .await
}

fn late() -> ContractError {
    ContractError::new(ErrorCode::DeadlineExceeded, "no whole answer in time")
}
