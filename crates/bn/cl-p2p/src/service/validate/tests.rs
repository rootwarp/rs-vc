#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The hand-off: its batches, and the stream of one lane against cl-chain's own `GossipService` (with no chain) and against fake cl-chains, some of which break the contract.

use super::lanes::tests::ticket;
use super::*;
use crate::gossip::Captured;
use cl_chain::core::queue;
use cl_chain::gossip::{Dispatch, GossipServer};
use cl_chain::network::{chain_link, ChainNetwork};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use consensus_types::Minimal;
use ethswarm_proto::common::Envelope;
use ethswarm_proto::common::Hello;
use ethswarm_proto::verify::BlsSet;
use ipc::fence::FencedResult;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::devnet::{kurtosis_config, DEVNET_GENESIS};
use libp2p::PeerId;
use p2p_wire::gossip::{GossipKind, GossipTopic};
use pb::gossip_service_server::{GossipService, GossipServiceServer};
use ssz::Encode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use tonic::{Request, Response, Status, Streaming};

const WAIT: Duration = Duration::from_secs(30);

pub(super) fn net() -> ChainNetwork {
    ChainNetwork::new("test", kurtosis_config(), DEVNET_GENESIS).unwrap()
}

pub(super) fn link(net: &ChainNetwork) -> Link {
    chain_link::<Minimal>(net, ipc::hello::system_ms()).unwrap()
}

/// `message` with a ticket whose verdict nobody reads.
fn handed(message: pb::GossipMessage) -> Handed {
    Handed {
        message,
        ticket: ticket(mpsc::unbounded_channel().0),
    }
}

/// The Gloas column sidecar `index` of slot 24 on its subnet's topic under `digest`.
fn column(digest: [u8; 4], index: u64) -> Handed {
    let subnet_id = consensus_types::das::compute_subnet_for_data_column_sidecar(index);
    let topic = GossipTopic::new(digest, GossipKind::DataColumnSidecar { subnet_id });
    let captured = Captured {
        recv_mono: std::time::Instant::now(),
        recv_wall: SystemTime::now(),
        topic: topic.to_string(),
        message_id: vec![u8::try_from(index).unwrap(); 20],
        source: PeerId::random(),
        data: p2p_wire::testkit::gloas_sidecar::<Minimal>(24, index).as_ssz_bytes(),
    };
    handed(lanes::gossip_message(&topic, captured, 24))
}

fn message(ssz_len: usize) -> Handed {
    handed(pb::GossipMessage {
        payload: Some(Envelope {
            ssz: vec![0; ssz_len],
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// A batch is due at 256 messages, at the SSZ cap, or at its window; a message that does not
/// fit sends the batch before it, and a large one goes alone.
#[test]
fn a_batch_is_due_by_count_bytes_or_window() {
    let now = Instant::now();
    let mut batcher = Batcher::default();
    assert_eq!(batcher.due_at(), None);
    for _ in 0..MAX_BATCH_MESSAGES - 1 {
        assert!(batcher.push(message(1), now).is_none());
    }
    assert_eq!(batcher.due_at(), Some(now + BATCH_WINDOW));
    assert_eq!(
        batcher.push(message(1), now).map(|b| b.len()),
        Some(MAX_BATCH_MESSAGES)
    );
    assert!(batcher.is_empty());
    // Bytes: the second of two 1.5 MiB messages sends the first; then a 3 MiB one alone.
    let big = MAX_BATCH_SSZ_BYTES * 3 / 4;
    assert!(batcher.push(message(big), now).is_none());
    assert_eq!(batcher.push(message(big), now).map(|b| b.len()), Some(1));
    assert_eq!(batcher.len(), 1);
    assert_eq!(batcher.take().map(|b| b.len()), Some(1));
    assert_eq!(
        batcher
            .push(message(MAX_BATCH_SSZ_BYTES + 1), now)
            .map(|b| b.len()),
        Some(1)
    );
    assert!(batcher.take().is_none());
}

/// A cl-verify that a column never needs.
struct NoCall;

impl BlsVerifier for NoCall {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        panic!("no VerifyBls call")
    }
}

/// Serves `routes` on a new socket; the channel to it.
pub(super) async fn serve(routes: tonic::service::Routes) -> (Channel, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("chain.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        routes,
        std::future::pending(),
    ));
    let channel = ipc::uds::connect_path(&socket, ipc::uds::Ownership::current().uid)
        .await
        .unwrap();
    (channel, dir)
}

/// Waits until `done` holds.
pub(super) async fn eventually(mut done: impl FnMut() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("in time");
}

/// Against cl-chain's own `Validate`: it takes each column sidecar, and the verdicts settle through
/// their fences.
#[tokio::test(flavor = "multi_thread")]
async fn the_columns_reach_cl_chain_and_are_answered() {
    let net = net();
    let link = link(&net);
    let (_stop_chain, chain_stopped) = watch::channel(false);
    let (core, _items) = queue::<Minimal>(1);
    let dispatch = Dispatch::new(core, Arc::new(NoCall), *net.config().fork_schedule());
    let server = GossipServer::new(link.clone(), dispatch, chain_stopped);
    let (channel, _dir) = serve(tonic::service::Routes::new(server.into_service())).await;
    let metrics = HandOffMetrics::default();
    let (tx, rx) = mpsc::channel(8);
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(hand_off(
        channel,
        link,
        rx,
        metrics.clone(),
        HandOffLimits::default(),
        stopped,
    ));
    eventually(|| metrics.open.get() == 1).await;
    let digest = net.digest_at(3).unwrap();
    for index in [3, 67, 3] {
        tx.send(column(digest, index)).await.unwrap();
    }
    eventually(|| metrics.answered() == 3).await;
    assert_eq!((metrics.ignored(), metrics.unsent()), (0, 0));
    stop.send_replace(true);
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
}

/// How a fake cl-chain answers the batches of a `Validate` stream.
#[derive(Clone, Copy)]
pub(super) enum Answer {
    /// Never.
    Silent,
    /// With the fences of another item.
    Substituted,
    /// With the verdict that the last byte of each message names, after this long.
    Late(Duration),
    /// As [`Self::Late`] at once, but never for the messages of this topic.
    NotFor(pb::Topic),
    /// Not even with a stream.
    NoStream,
}

/// A cl-chain whose `Validate` answers as `answer`, counting its streams.
#[derive(Clone)]
pub(super) struct FakeChain {
    pub link: Link,
    pub answer: Answer,
    pub streams: Arc<AtomicUsize>,
    /// The slot and the subnet of each column that it got and that the contract layer kept.
    pub columns: Arc<Mutex<Vec<(u64, u32)>>>,
}

/// The last byte of a message whose batch gets no answer, whatever the [`Answer`] is.
pub(super) const NO_VERDICT: u8 = 98;

/// The proposer index of a `beacon_block` SSZ, at its fixed offset.
fn proposer_index(message: &pb::GossipMessage) -> Option<u64> {
    let ssz = message.payload.as_ref()?.ssz.as_slice();
    // SignedBeaconBlock: 4-byte offset, 96-byte signature, then slot, then proposer_index.
    let bytes: [u8; 8] = ssz.get(108..116)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

/// The byte that names the verdict of `message`. A column gets IGNORE.
///
/// A lane test puts the verdict in the first byte of the message-id, and for a block also in
/// `proposer_index` from 100. The forwarding test names the verdict with a `proposer_index` of
/// 0 to 4, and keeps the SSZ valid.
fn verdict_byte(message: &pb::GossipMessage) -> Option<u8> {
    if message.topic() == pb::Topic::BeaconBlock {
        if let Some(index) = proposer_index(message) {
            if index >= 100 {
                return u8::try_from(index - 100).ok();
            }
            return Some(match index {
                0 | 4 => Verdict::Accept as u8,
                1 => Verdict::Ignore as u8,
                2 => NO_VERDICT,
                3 => Verdict::Reject as u8,
                _ => message.message_id.first().copied().unwrap_or(0),
            });
        }
    }
    message.message_id.first().copied()
}

/// The verdict that [`verdict_byte`] names. A column gets IGNORE.
fn named(message: &pb::GossipMessage) -> pb::GossipVerdict {
    let last = verdict_byte(message).map_or(0, i32::from);
    let column = message.topic() == pb::Topic::DataColumnSidecar;
    pb::GossipVerdict {
        verdict: if column { Verdict::Ignore as i32 } else { last },
        ..Default::default()
    }
}

#[tonic::async_trait]
impl GossipService for FakeChain {
    type ValidateStream = StubStream<pb::ValidateResponse>;
    type WatchPublishStream = StubStream<pb::WatchPublishResponse>;
    type WatchSubscriptionsStream = StubStream<pb::WatchSubscriptionsResponse>;

    async fn validate(
        &self,
        request: Request<Streaming<pb::ValidateRequest>>,
    ) -> Result<Response<Self::ValidateStream>, Status> {
        self.streams.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(8);
        let (link, answer) = (self.link.clone(), self.answer);
        let columns = Arc::clone(&self.columns);
        if matches!(answer, Answer::NoStream) {
            std::future::pending::<()>().await;
        }
        tokio::spawn(async move {
            let Ok(mut guarded) = link.open(Inbound::new(request.into_inner())).await else {
                return;
            };
            let (_, hello): (_, Hello) = stream_hello(&link.local()).unwrap();
            if tx
                .send(Ok(pb::ValidateResponse::hello(hello)))
                .await
                .is_err()
            {
                return;
            }
            while let Ok(Some(accepted)) = guarded.body().await {
                let batch = accepted.body;
                let dropped = |at| accepted.dropped.iter().any(|(i, _)| *i == at);
                let kept = batch.messages.iter().enumerate();
                let of_columns = kept
                    .filter(|(at, m)| m.topic() == pb::Topic::DataColumnSidecar && !dropped(*at))
                    .map(|(_, m)| m);
                columns
                    .lock()
                    .unwrap()
                    .extend(of_columns.map(|m| (m.payload.as_ref().unwrap().slot, m.subnet_id)));
                let mut verdicts = pb::VerdictBatch {
                    verdicts: batch.messages.iter().map(named).collect(),
                    request_id: batch.request_id,
                };
                if batch
                    .messages
                    .iter()
                    .any(|m| verdict_byte(m) == Some(NO_VERDICT))
                {
                    continue;
                }
                let mut fences = batch.result_fences();
                match answer {
                    Answer::Silent | Answer::NoStream => continue,
                    Answer::Substituted => fences[0].item_hash = [0x5a; 32],
                    Answer::NotFor(topic) => {
                        if batch.messages[0].topic() == topic {
                            continue;
                        }
                    }
                    Answer::Late(after) => tokio::time::sleep(after).await,
                }
                verdicts.stamp(&fences);
                if tx
                    .send(Ok(pb::ValidateResponse::body(verdicts)))
                    .await
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Response::new(Box::pin(Queued(rx))))
    }

    async fn watch_publish(
        &self,
        request: Request<pb::WatchPublishRequest>,
    ) -> Result<Response<Self::WatchPublishStream>, Status> {
        ipc::stub::server_stream(&self.link, "watch_publish", request.get_ref())
    }

    async fn watch_subscriptions(
        &self,
        request: Request<pb::WatchSubscriptionsRequest>,
    ) -> Result<Response<Self::WatchSubscriptionsStream>, Status> {
        ipc::stub::server_stream(&self.link, "watch_subscriptions", request.get_ref())
    }

    async fn get_fork_schedule(
        &self,
        _: Request<pb::GetForkScheduleRequest>,
    ) -> Result<Response<pb::GetForkScheduleResponse>, Status> {
        ipc::stub::unary(&self.link, "get_fork_schedule", &[])
    }
}

/// The frames of a queue, as a response stream.
struct Queued(mpsc::Receiver<Result<pb::ValidateResponse, Status>>);

impl futures::Stream for Queued {
    type Item = Result<pb::ValidateResponse, Status>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Starts the hand-off against `fake`; its queue, its metrics and its stop.
async fn against(
    fake: FakeChain,
    limits: HandOffLimits,
) -> (
    mpsc::Sender<Handed>,
    HandOffMetrics,
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    tempfile::TempDir,
) {
    let link = fake.link.clone();
    let (channel, dir) = serve(tonic::service::Routes::new(GossipServiceServer::new(fake))).await;
    let metrics = HandOffMetrics::default();
    let (tx, rx) = mpsc::channel(8);
    let (stop, stopped) = watch::channel(false);
    let task = tokio::spawn(hand_off(
        channel,
        link,
        rx,
        metrics.clone(),
        limits,
        stopped,
    ));
    eventually(|| metrics.open.get() == 1).await;
    (tx, metrics, stop, task, dir)
}

/// Each column arrives once with its slot and its subnet, in order, and the contract layer drops none.
#[tokio::test(flavor = "multi_thread")]
async fn the_columns_arrive_with_their_slot_and_subnet() {
    let net = net();
    let fake = FakeChain {
        link: link(&net),
        answer: Answer::Late(Duration::ZERO),
        streams: Arc::default(),
        columns: Arc::default(),
    };
    let (tx, metrics, stop, task, _dir) = against(fake.clone(), HandOffLimits::default()).await;
    let digest = net.digest_at(3).unwrap();
    for index in [3, 67, 3] {
        tx.send(column(digest, index)).await.unwrap();
    }
    eventually(|| metrics.answered() == 3).await;
    assert_eq!(*fake.columns.lock().unwrap(), [(24, 3), (24, 67), (24, 3)]);
    stop.send_replace(true);
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
}

/// A cl-chain that holds the stream but never answers: each batch fails as IGNORE at its
/// deadline, and once every place of the stream is held by such a batch, the stream is opened
/// again, so the messages after it are sent. The stop ends the hand-off.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_cl_chain_makes_every_batch_ignore_and_the_stream_open_again() {
    let net = net();
    let fake = FakeChain {
        link: link(&net),
        answer: Answer::Silent,
        streams: Arc::default(),
        columns: Arc::default(),
    };
    let limits = HandOffLimits {
        deadline: Duration::from_millis(100),
        max_outstanding: 1,
        first_backoff: Duration::from_millis(10),
        ..HandOffLimits::default()
    };
    let (tx, metrics, stop, task, _dir) = against(fake.clone(), limits).await;
    let digest = net.digest_at(3).unwrap();
    tx.send(column(digest, 3)).await.unwrap();
    eventually(|| metrics.ignored() == 1).await;
    // The expired batch held the stream's only place: the stream is opened again.
    eventually(|| fake.streams.load(Ordering::SeqCst) >= 2 && metrics.open.get() == 1).await;
    tx.send(column(digest, 3)).await.unwrap();
    eventually(|| metrics.ignored() == 2).await;
    assert_eq!((metrics.answered(), metrics.unsent()), (0, 0));
    stop.send_replace(true);
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
}

/// Verdicts after the batch's deadline are dropped and counted as late, never answered.
#[tokio::test(flavor = "multi_thread")]
async fn late_verdicts_are_dropped_and_counted() {
    let net = net();
    let fake = FakeChain {
        link: link(&net),
        answer: Answer::Late(Duration::from_millis(300)),
        streams: Arc::default(),
        columns: Arc::default(),
    };
    let limits = HandOffLimits {
        deadline: Duration::from_millis(50),
        ..HandOffLimits::default()
    };
    let (tx, metrics, stop, task, _dir) = against(fake.clone(), limits).await;
    let digest = net.digest_at(3).unwrap();
    tx.send(column(digest, 3)).await.unwrap();
    eventually(|| metrics.late() == 1).await;
    assert_eq!((metrics.ignored(), metrics.answered()), (1, 0));
    assert_eq!(
        fake.streams.load(Ordering::SeqCst),
        1,
        "a late verdict keeps the stream"
    );
    stop.send_replace(true);
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
}

/// Verdicts with another item's fence fail the stream: its batch fails as IGNORE, never
/// answered, and the stream is opened again.
#[tokio::test(flavor = "multi_thread")]
async fn substituted_verdicts_fail_the_stream_and_it_opens_again() {
    let net = net();
    let fake = FakeChain {
        link: link(&net),
        answer: Answer::Substituted,
        streams: Arc::default(),
        columns: Arc::default(),
    };
    let limits = HandOffLimits {
        first_backoff: Duration::from_millis(10),
        ..HandOffLimits::default()
    };
    let (tx, metrics, stop, task, _dir) = against(fake.clone(), limits).await;
    let digest = net.digest_at(3).unwrap();
    tx.send(column(digest, 3)).await.unwrap();
    eventually(|| metrics.ignored() == 1).await;
    eventually(|| fake.streams.load(Ordering::SeqCst) >= 2).await;
    assert_eq!(metrics.answered(), 0);
    stop.send_replace(true);
    tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
}

/// A stream that ends counts the batch that was filling up as unsent, and its open batches as
/// IGNORE.
#[test]
fn a_closed_stream_counts_what_it_held() {
    let metrics = HandOffMetrics::default();
    let mut rejects = RejectLog::default();
    let mut stream = OpenStream::new(&metrics, HandOffLimits::default(), &mut rejects);
    assert!(stream.batcher.push(message(1), Instant::now()).is_none());
    assert!(stream.batcher.push(message(1), Instant::now()).is_none());
    stream.open.push_back(Open {
        id: 1,
        deadline: Instant::now(),
        messages: 3,
        tickets: Vec::new(),
    });
    stream.close();
    assert_eq!((metrics.unsent(), metrics.ignored()), (2, 3));
    assert!(stream.batcher.is_empty() && stream.open.is_empty());
}

/// One REJECT in [`REJECT_LOG_EVERY`] has a log line, which counts those before it.
#[test]
fn rejects_have_one_log_line_in_an_interval() {
    let start = Instant::now();
    let mut log = RejectLog::default();
    assert_eq!(log.due(start), Some(0));
    for _ in 0..3 {
        assert_eq!(log.due(start + REJECT_LOG_EVERY / 2), None);
    }
    assert_eq!(log.due(start + REJECT_LOG_EVERY), Some(3));
    assert_eq!(log.due(start + REJECT_LOG_EVERY), None);
    assert_eq!(log.due(start + 2 * REJECT_LOG_EVERY), Some(1));
}
