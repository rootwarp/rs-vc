//! The loop of a range sync: it asks the peers that the [`Scheduler`] names, and gives the batches on in
//! slot order.

use super::batch::{Batch, BatchState};
use super::budget::{Blocks, Budget};
use super::p2p::{is_ours, AnswerError, P2p};
use super::peers::PeerView;
use super::scheduler::Scheduler;
use consensus_types::primitives::Slot;
use ethswarm_proto::common::ErrorCode;
use ipc::ContractError;
use std::collections::BTreeMap;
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

type Answer = Result<Blocks, AnswerError>;

/// One open request.
struct Call<'a> {
    request_id: u64,
    start_slot: Slot,
    answer: Pin<Box<dyn Future<Output = Answer> + Send + 'a>>,
}

/// Downloads the slots after `anchor` up to `target`, and sends the batches to `batches` in slot order.
/// `Ok` is the target that it reached. The target can move forward while this runs. It must be a slot that
/// peers finalized (see [`Scheduler::new`]).
///
/// Each item of `views` is a Status update. With no peer for a batch this waits for the next one, and no
/// timer runs then. A caller that drops this ends the open requests. All blocks that it holds have at most
/// [`RANGE_BYTES`](super::budget::RANGE_BYTES), with those that the receiver did not drop yet.
///
/// # Errors
///
/// See [`DownloadError`].
pub async fn download<T, C>(
    p2p: &P2p<T>,
    clock: &C,
    anchor: Slot,
    mut target: watch::Receiver<Slot>,
    mut views: impl Stream<Item = PeerView> + Unpin,
    batches: &mpsc::Sender<Downloaded>,
) -> Result<Slot, DownloadError>
where
    C: Clock + Sync,
    T: GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let first_target = *target.borrow_and_update();
    let mut scheduler = Scheduler::new(anchor, first_target, p2p.link().slots_per_epoch());
    let mut calls: Vec<Call<'_>> = Vec::new();
    let mut blocks: BTreeMap<Slot, Blocks> = BTreeMap::new();
    let budget = Budget::new();
    let mut parked = false;
    while !scheduler.is_done() {
        let mut shares = Vec::new();
        let mut missing = None;
        let next = scheduler.next_batches_if(|batch, first| match budget.reserve(batch, first) {
            Ok(share) => {
                shares.push(share);
                true
            }
            Err(bytes) => {
                missing = Some(bytes);
                false
            }
        });
        for ((peer, batch), share) in next.into_iter().zip(shares) {
            let BatchState::InFlight { request_id, .. } = *batch.state() else {
                continue;
            };
            calls.push(Call {
                request_id,
                start_slot: batch.start_slot(),
                answer: Box::pin(async move {
                    tokio::select! {
                        answer = p2p.blocks_by_range(&peer, &batch, share) => answer,
                        () = clock.sleep(ANSWER_TIMEOUT) => Err(late().into()),
                    }
                }),
            });
        }
        let no_peer = scheduler.is_parked() && missing.is_none();
        if no_peer && !parked {
            let slot = scheduler.first().map(Batch::start_slot);
            tracing::info!(slot, "range sync: no peer can serve the next blocks");
        }
        parked = no_peer;
        let ready = scheduler
            .first()
            .is_some_and(|b| matches!(b.state(), BatchState::Downloaded { .. }));
        tokio::select! {
            view = views.next() => {
                scheduler.set_peers(view.ok_or(DownloadError::StatusEnded)?);
                calls.retain(|call| scheduler.is_open(call.request_id));
            }
            Ok(()) = target.changed() => scheduler.set_target(*target.borrow_and_update()),
            place = batches.reserve(), if ready => {
                let place = place.map_err(|_| DownloadError::ReceiverGone)?;
                if let Some(batch) = scheduler.take_first() {
                    let blocks = blocks.remove(&batch.start_slot());
                    let blocks = blocks.expect("a downloaded batch has its blocks");
                    place.send(Downloaded { batch, blocks });
                }
            }
            () = budget.free(missing.unwrap_or_default()), if missing.is_some() => {}
            (request_id, start_slot, answer) = next_answer(&mut calls) => match answer {
                Ok(got) => {
                    if scheduler.downloaded(request_id) {
                        blocks.insert(start_slot, got);
                    }
                }
                Err(AnswerError::TooLarge) => {
                    tracing::info!(start_slot, "range sync: an answer is too large, the batch is cut");
                    if !scheduler.cut(request_id) {
                        scheduler.fail(request_id);
                    }
                }
                Err(AnswerError::Bad(why)) if is_ours(&why) => return Err(DownloadError::P2p(why)),
                Err(AnswerError::Bad(why)) => {
                    if let Some(batch) = scheduler.fail(request_id) {
                        let (peer, attempts) = (batch.failures().last(), batch.failures().len());
                        tracing::warn!(?peer, start_slot, attempts, %why, "range sync: a request failed");
                    }
                }
            },
        }
    }
    Ok(scheduler.target())
}

/// The first answer of `calls`, whose call is then gone. With no call it never comes.
async fn next_answer(calls: &mut Vec<Call<'_>>) -> (u64, Slot, Answer) {
    poll_fn(|cx| {
        for i in 0..calls.len() {
            if let Poll::Ready(answer) = calls[i].answer.as_mut().poll(cx) {
                let call = calls.swap_remove(i);
                return Poll::Ready((call.request_id, call.start_slot, answer));
            }
        }
        Poll::Pending
    })
    .await
}

fn late() -> ContractError {
    ContractError::new(ErrorCode::DeadlineExceeded, "no whole answer in time")
}
