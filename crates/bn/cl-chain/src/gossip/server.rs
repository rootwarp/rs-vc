//! `GossipService/Validate`: cl-p2p hands over gossip messages in batches, and gets one verdict
//! for each. One stream goes like this:
//!
//! 1. **The hellos.** cl-p2p's hello is checked against ours ([`Link::open`]). Then ours goes
//!    out with a fresh server generation for the stream ([`stream_hello`]).
//! 2. **Each batch.** The contract layer checks the frame, `Envelope.seq`, and the payload type
//!    and fork digest of each envelope ([`ipc::link::Guarded::body`]). Then the batch must hold
//!    1 to [`MAX_BATCH_MESSAGES`] messages, a `request_id` above the one before it, and the
//!    stream's generation ([`check_request`]). A topic of `TOPIC_UNSPECIFIED` is a contract
//!    violation too. Each of these fails the stream with `ERROR_CODE_CONTRACT_VIOLATION`, and
//!    no message of the batch is validated.
//! 3. **The verdicts.** One [`pb::GossipVerdict`] per message, in order, each stamped with the
//!    fence of its message ([`FencedRequest::result_fences`]). A `Judge` gives them: the
//!    [`Dispatch`].
//!    The next batch is read after them.
//!
//! The stream ends with `UNAVAILABLE` when cl-chain stops, as `WatchSubscriptions` does, and ends
//! when cl-p2p closes its side. A batch without its verdicts then gets none, which cl-p2p takes
//! as IGNORE.
//!
//! [`GossipServer`] serves `Validate` through a [`Dispatch`], and `WatchSubscriptions`. Node mode mounts
//! it ([`crate::node`]).

use super::dispatch::Dispatch;
use super::publish::{Publisher, WatchPublish};
use super::subscriptions::{Subscriptions, WatchSubscriptions};
use crate::network::WallMs;
use crate::verify::client::BlsVerifier;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::Verdict;
use ipc::fence::{check_request, FencedRequest, FencedResult};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::{ContractError, Link};
use pb::gossip_service_server::{GossipService, GossipServiceServer};
use state_transition::Preset;
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

/// The most messages one batch may hold (`ValidateBatch.messages`).
pub const MAX_BATCH_MESSAGES: usize = 256;

/// The `Validate` streams open at once at most \[est\]: cl-p2p holds four (the blocks, the
/// envelopes, the columns and the votes), and a reconnect may briefly hold one more.
pub const MAX_VALIDATE_STREAMS: usize = 5;

/// The largest `Validate` request frame cl-chain decodes: one message of `MAX_PAYLOAD_SIZE`
/// (10 MiB, the cap of `Envelope.ssz`) and 128 KiB for its framing. cl-p2p sends smaller batches
/// (2 MiB of SSZ), and a larger message alone.
pub const MAX_GOSSIP_REQUEST_BYTES: usize = MAX_PAYLOAD_SIZE + 128 * 1024;

/// The most bytes of `GossipVerdict.reason`.
const MAX_REASON_BYTES: usize = 256;

/// Verdict batches queued for cl-p2p on one stream.
const VERDICT_BUFFER: usize = 8;

/// The verdict of one message, and its reason.
pub(crate) type Judged = (Verdict, String);

/// What gives the verdicts of a `Validate` stream.
pub(crate) trait Judge: Send + Sync + 'static {
    /// The verdict of each of `messages`, in order. The contract layer dropped the envelopes at
    /// the `dropped` indexes: they are IGNORE, and must not be decoded. A message without a
    /// verdict is IGNORE.
    fn judge(
        &self,
        messages: Vec<pb::GossipMessage>,
        dropped: BTreeSet<usize>,
    ) -> impl Future<Output = Vec<Judged>> + Send;
}

/// `ethswarm.chain.v1.GossipService` with `Validate` served by a [`Dispatch`],
/// `WatchSubscriptions` once it has them ([`Self::with_subscriptions`]), and `WatchPublish`
/// once it has a publisher ([`Self::with_publish`]). The rest are stubs (contract checks, then
/// `UNIMPLEMENTED`).
pub struct GossipServer<E: Preset, V> {
    link: Link,
    dispatch: Dispatch<E, V>,
    stop: watch::Receiver<bool>,
    /// A place per open `Validate` stream ([`MAX_VALIDATE_STREAMS`]).
    places: Arc<Semaphore>,
    watch: Option<WatchSubscriptions>,
    publish: Option<WatchPublish>,
}

impl<E: Preset, V: BlsVerifier + 'static> GossipServer<E, V> {
    /// A server of `dispatch` that holds each stream to `link`. Each stream ends with
    /// `UNAVAILABLE` when `stop` turns true or its sender is dropped.
    #[must_use]
    pub fn new(link: Link, dispatch: Dispatch<E, V>, stop: watch::Receiver<bool>) -> Self {
        Self {
            link,
            dispatch: dispatch.stopping(stop.clone()),
            stop,
            places: Arc::new(Semaphore::new(MAX_VALIDATE_STREAMS)),
            watch: None,
            publish: None,
        }
    }

    /// The same server with `WatchSubscriptions` served from `subscriptions` at the wall clock `clock`.
    #[must_use]
    pub fn with_subscriptions(mut self, subscriptions: Subscriptions, clock: WallMs) -> Self {
        let stop = self.stop.clone();
        self.watch = Some(WatchSubscriptions::new(subscriptions, clock, stop));
        self
    }

    /// The same server with `WatchPublish` served from `publisher`.
    #[must_use]
    pub fn with_publish(mut self, publisher: Publisher) -> Self {
        let stop = self.stop.clone();
        self.publish = Some(WatchPublish::new(publisher, stop));
        self
    }

    /// The tonic service. It decodes request frames of up to [`MAX_GOSSIP_REQUEST_BYTES`].
    #[must_use]
    pub fn into_service(self) -> GossipServiceServer<Self> {
        GossipServiceServer::new(self).max_decoding_message_size(MAX_GOSSIP_REQUEST_BYTES)
    }
}

#[tonic::async_trait]
impl<E: Preset, V: BlsVerifier + 'static> GossipService for GossipServer<E, V> {
    async fn get_fork_schedule(
        &self,
        _: Request<pb::GetForkScheduleRequest>,
    ) -> Result<Response<pb::GetForkScheduleResponse>, Status> {
        ipc::stub::unary(&self.link, "get_fork_schedule", &[])
    }

    type WatchPublishStream = StubStream<pb::WatchPublishResponse>;

    async fn watch_publish(
        &self,
        request: Request<pb::WatchPublishRequest>,
    ) -> Result<Response<Self::WatchPublishStream>, Status> {
        match &self.publish {
            Some(watch) => watch.serve(&self.link, request.get_ref()),
            None => ipc::stub::server_stream(&self.link, "watch_publish", request.get_ref()),
        }
    }

    type WatchSubscriptionsStream = StubStream<pb::WatchSubscriptionsResponse>;

    async fn watch_subscriptions(
        &self,
        request: Request<pb::WatchSubscriptionsRequest>,
    ) -> Result<Response<Self::WatchSubscriptionsStream>, Status> {
        match &self.watch {
            Some(watch) => watch.serve(&self.link, request.get_ref()),
            None => ipc::stub::server_stream(&self.link, "watch_subscriptions", request.get_ref()),
        }
    }

    type ValidateStream = StubStream<pb::ValidateResponse>;

    async fn validate(
        &self,
        request: Request<Streaming<pb::ValidateRequest>>,
    ) -> Result<Response<Self::ValidateStream>, Status> {
        let frames = serve_stream(
            self.link.clone(),
            self.dispatch.clone(),
            request.into_inner(),
            self.stop.clone(),
            validate_place(&self.places)?,
        );
        Ok(Response::new(Box::pin(ReceiverStream::new(frames))))
    }
}

/// A place of `places` for one `Validate` stream, which its task holds until the stream ends.
pub(crate) fn validate_place(places: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit, Status> {
    Arc::clone(places).try_acquire_owned().map_err(|_| {
        Status::resource_exhausted(format!(
            "{MAX_VALIDATE_STREAMS} Validate streams are open already"
        ))
    })
}

/// The status a `Validate`, `WatchSubscriptions` or `ImportBatch` stream ends with when cl-chain stops.
pub(crate) fn stopping() -> Status {
    Status::unavailable("cl-chain is stopping")
}

/// Waits until `stop` turns true or its sender is dropped.
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    drop(stop.wait_for(|stopped| *stopped).await);
}

/// Serves one `Validate` stream (see the module docs) on its own task, which holds `place` until
/// the stream ends; returns the receiver of the response frames.
pub(crate) fn serve_stream(
    link: Link,
    judge: impl Judge,
    requests: Streaming<pb::ValidateRequest>,
    mut stop: watch::Receiver<bool>,
    place: OwnedSemaphorePermit,
) -> mpsc::Receiver<Result<pb::ValidateResponse, Status>> {
    let (tx, rx) = mpsc::channel(VERDICT_BUFFER);
    ipc::spawn_in_span(async move {
        let _place = place;
        let served = tokio::select! {
            served = serve(&link, &judge, requests, &tx) => served,
            () = stopped(&mut stop) => Err(stopping()),
            () = tx.closed() => return,
        };
        if let Err(status) = served {
            let _ = tx.send(Err(status)).await;
        }
    });
    rx
}

/// The frames of one `Validate` stream, into `tx`, until cl-p2p closes its side. `Err` is the
/// status that the stream ends with.
async fn serve(
    link: &Link,
    judge: &impl Judge,
    requests: Streaming<pb::ValidateRequest>,
    tx: &mpsc::Sender<Result<pb::ValidateResponse, Status>>,
) -> Result<(), Status> {
    let mut guarded = link
        .open(Inbound::new(requests))
        .await
        .map_err(|e| e.to_status())?;
    let (generation, ours) = stream_hello(&link.local()).map_err(|e| e.to_status())?;
    let mut last_id = 0;
    let mut frame = pb::ValidateResponse::hello(ours);
    while tx.send(Ok(frame)).await.is_ok() {
        let Some(accepted) = guarded.body().await.map_err(|e| e.to_status())? else {
            return Ok(());
        };
        let batch = accepted.body;
        check_batch(&batch, last_id)
            .and_then(|()| check_request(&batch, generation))
            .map_err(|e| link.fail(&e))?;
        last_id = batch.request_id;
        let dropped = accepted.dropped.iter().map(|(i, _)| *i).collect();
        frame = pb::ValidateResponse::body(verdicts(judge, batch, dropped).await);
    }
    Ok(())
}

/// The checks of a batch that fail the stream (see the module docs, step 2), apart from the
/// generation.
fn check_batch(batch: &pb::ValidateBatch, last_id: u64) -> Result<(), ContractError> {
    let n = batch.messages.len();
    if n == 0 || n > MAX_BATCH_MESSAGES {
        return Err(ContractError::violation(format!(
            "request {}: {n} messages, want 1 to {MAX_BATCH_MESSAGES}",
            batch.request_id
        )));
    }
    if batch.request_id <= last_id {
        return Err(ContractError::violation(format!(
            "request_id {} does not increase on {last_id}",
            batch.request_id
        )));
    }
    if let Some(i) = batch
        .messages
        .iter()
        .position(|m| m.topic == pb::Topic::Unspecified as i32)
    {
        return Err(ContractError::violation(format!(
            "request {}: message {i} has TOPIC_UNSPECIFIED",
            batch.request_id
        )));
    }
    Ok(())
}

/// The fenced verdicts of `judge` on `batch`, whose envelopes at the `dropped` indexes are not to
/// be used.
async fn verdicts(
    judge: &impl Judge,
    batch: pb::ValidateBatch,
    dropped: BTreeSet<usize>,
) -> pb::VerdictBatch {
    let fences = batch.result_fences();
    let request_id = batch.request_id;
    let ids: Vec<_> = batch
        .messages
        .iter()
        .map(|message| message.message_id.clone())
        .collect();
    let mut judged = judge.judge(batch.messages, dropped).await.into_iter();
    let verdicts = ids
        .into_iter()
        .map(|message_id| {
            let (verdict, mut reason) = judged
                .next()
                .unwrap_or_else(|| (Verdict::Ignore, "no verdict".into()));
            reason.truncate(reason.floor_char_boundary(MAX_REASON_BYTES));
            pb::GossipVerdict {
                message_id,
                verdict: verdict as i32,
                reason,
                fence: None,
            }
        })
        .collect();
    let mut answer = pb::VerdictBatch {
        verdicts,
        request_id,
    };
    answer.stamp(&fences);
    answer
}
