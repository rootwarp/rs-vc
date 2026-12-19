//! The hand-off of gossip to cl-chain: `ethswarm.chain.v1.GossipService/Validate`. It has two
//! forms, which share the batches and the stream below:
//!
//! - with `validate_gossip`, cl-chain validates every message, and gossipsub uses its verdicts
//!   ([`lanes`]);
//! - without it, as in the probe, cl-chain gets copies of the columns from the gossip capture tap.
//!
//! # The column copies
//!
//! The ignore-all gossipsub reports every message IGNORE in the poll that delivers it, before
//! anything else sees it, and gives the capture tap a copy ([`crate::gossip::IgnoreAll`]). This
//! module sends the copies of the `data_column_sidecar_{subnet_id}` messages to cl-chain, which
//! stores its custody columns from them. The verdicts change nothing: each message was
//! reported IGNORE already, so no verdict can make it travel on. They are read for their fences
//! and counted.
//!
//! - **The tap** keeps only the `data_column_sidecar_*` topics ([`is_column_topic`]), so it
//!   holds at most [`crate::service::TAP_CAPACITY`] column sidecars, each within its topic's
//!   cap. When it is full, it drops and counts (it never slows the swarm).
//! - **The bridge** ([`bridge_tap`]): a thread of its own blocks on the tap, makes each column
//!   sidecar a gossip message ([`column_message`]: the topic's fork digest, the sidecar's slot,
//!   read without decoding, and its subnet) and passes it to a bounded queue of
//!   [`COLUMN_QUEUE`] messages. When the queue is full (cl-chain stalls or restarts), the bridge
//!   drops and counts the message: it never waits, so the tap behind it does not fill.
//! - **The batches** ([`Batcher`]): up to [`MAX_BATCH_MESSAGES`] messages or [`BATCH_WINDOW`]
//!   after the first one, whichever comes first, and at most [`MAX_BATCH_SSZ_BYTES`] of SSZ (a
//!   larger sidecar goes alone).
//! - **The stream** ([`hand_off`]): our hello, then cl-chain's, compared in full and
//!   with its server generation ([`Link::open`]). Then fenced batches ([`Outstanding`]): each
//!   carries its `request_id` and the generation, its envelopes carry `seq` from 1, and its
//!   verdicts settle only through their fences. At most [`MAX_OUTSTANDING`] batches are open;
//!   the next one waits for a place, and takes more messages meanwhile. A batch with no verdicts by
//!   [`VALIDATE_DEADLINE`] fails locally as IGNORE, and keeps its place until its late verdicts
//!   come, which are dropped and counted. Once every place is held so, cl-chain holds the stream
//!   but answers nothing, and the stream fails. A verdict batch that breaks its fence fails the
//!   stream too, and so does one with an unspecified verdict. A stream that does not open within
//!   [`OPEN_TIMEOUT`], ends or fails is opened again after a wait (1 s, doubled up to 30 s), and its
//!   open batches fail as IGNORE.
//! - **The metric** `p2p_column_handoff_total{result}`: the column sidecars that cl-chain
//!   answered (`answered`), that failed as IGNORE at their deadline or with their stream
//!   (`ignored`), whose verdicts came after that and were dropped (`late`), that were not sent
//!   (`unsent`: the stream ended), and that the tap (`tap_dropped`) or the
//!   queue (`queue_dropped`) had no room for.

use crate::gossip::{CaptureReader, Captured};
use consensus_types::{forked, EthSpec};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::Verdict;
use ipc::fence::{FenceError, FencedRequest, Outstanding};
use ipc::frame::{Inbound, OutFrame, SeqCounter};
use ipc::hello::Generation;
use ipc::{ContractError, Link};
use lanes::{Lane, Place, Ticket};
use p2p_wire::gossip::{GossipKind, GossipTopic};
use pb::gossip_service_client::GossipServiceClient;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tonic::transport::Channel;

pub mod lanes;

/// The most messages in one batch: `ValidateBatch.messages`, as cl-chain caps it.
pub const MAX_BATCH_MESSAGES: usize = 256;

/// How long a batch waits for more messages after its first one (`ValidateRequest`: "up to
/// 256 messages or 2 ms, whichever first").
pub const BATCH_WINDOW: Duration = Duration::from_millis(2);

/// The SSZ bytes one batch carries at most \[est\]: well within the request frame that cl-chain
/// decodes (`MAX_GOSSIP_REQUEST_BYTES`, 10.1 MiB). One message that is larger goes alone.
pub const MAX_BATCH_SSZ_BYTES: usize = 2 * 1024 * 1024;

/// How long a batch waits for its verdicts (`GossipService.Validate`: "missed deadline (default
/// 500 ms) => p2p applies VERDICT_IGNORE").
pub const VALIDATE_DEADLINE: Duration = Duration::from_millis(500);

/// How long a stream has to open, with both hellos \[est\].
pub const OPEN_TIMEOUT: Duration = Duration::from_secs(5);

/// The least time between two log lines about the REJECTs of a hand-off \[est\]: peers choose how
/// many there are.
const REJECT_LOG_EVERY: Duration = Duration::from_secs(60);

/// Batches open on one stream at most \[est\]: a deadline's worth of batches at a high rate.
pub const MAX_OUTSTANDING: usize = 16;

/// Column sidecars that wait between the bridge and the stream at most \[est\]: a few slots of
/// the custody subnets' columns.
pub const COLUMN_QUEUE: usize = 1024;

/// The first wait before a stream is opened again.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);

/// The longest wait before a stream is opened again.
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// The thread name of the bridge.
pub const BRIDGE_THREAD: &str = "column-tap";

/// Whether `topic` is a `data_column_sidecar_{subnet_id}` topic: the topics the tap keeps.
#[must_use]
pub fn is_column_topic(topic: &str) -> bool {
    GossipTopic::parse(topic).is_ok_and(|t| matches!(t.kind, GossipKind::DataColumnSidecar { .. }))
}

/// The `data_column_sidecar_{subnet_id}` message of `captured`, as cl-chain takes it: its
/// envelope carries the topic's fork digest and the sidecar's slot, read without decoding
/// (`peek_slot`), and its `seq` is set when it is sent. `None` for another topic, a topic that
/// does not parse, or bytes that hold no slot.
#[must_use]
pub fn column_message<E: EthSpec>(captured: &Captured) -> Option<pb::GossipMessage> {
    let topic = GossipTopic::parse(&captured.topic).ok()?;
    if !matches!(topic.kind, GossipKind::DataColumnSidecar { .. }) {
        return None;
    }
    let slot = forked::DataColumnSidecar::<E>::peek_slot(&captured.data).ok()?;
    Some(lanes::gossip_message(&topic, captured.clone(), slot))
}

/// Starts the bridge (see the module docs): a thread named [`BRIDGE_THREAD`] that reads `tap`
/// and passes its column sidecars ([`column_message`]) to `columns`, or drops and counts one
/// (`queue_dropped` in `metrics`) while `columns` is full. It ends once every tap of the queue
/// is gone or `columns` is closed.
///
/// # Errors
///
/// The thread could not be spawned.
pub fn bridge_tap<E: EthSpec>(
    tap: CaptureReader,
    columns: mpsc::Sender<pb::GossipMessage>,
    metrics: HandOffMetrics,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name(BRIDGE_THREAD.into())
        .spawn(move || {
            while let Some(captured) = tap.recv() {
                let Some(message) = column_message::<E>(&captured) else {
                    continue;
                };
                match columns.try_send(message) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => metrics.add(QUEUE_DROPPED, 1),
                    Err(mpsc::error::TrySendError::Closed(_)) => return,
                }
            }
        })
}

/// A message for cl-chain, with its ticket if gossipsub waits for the verdict.
#[derive(Debug)]
pub struct Handed {
    message: pb::GossipMessage,
    ticket: Option<Ticket>,
}

impl From<pb::GossipMessage> for Handed {
    fn from(message: pb::GossipMessage) -> Self {
        Self {
            message,
            ticket: None,
        }
    }
}

/// One batch that fills up: the messages, the SSZ bytes they carry, and when the first came.
#[derive(Debug, Default)]
pub struct Batcher {
    messages: Vec<Handed>,
    bytes: usize,
    opened: Option<Instant>,
}

impl Batcher {
    /// Adds `message`, received at `now`. Returns a batch that is due because of it: the one
    /// before, if `message` does not fit in it, or this one, once it holds
    /// [`MAX_BATCH_MESSAGES`] messages or [`MAX_BATCH_SSZ_BYTES`].
    pub fn push(&mut self, message: impl Into<Handed>, now: Instant) -> Option<Vec<Handed>> {
        let message = message.into();
        let size = message.message.payload.as_ref().map_or(0, |p| p.ssz.len());
        let earlier = if !self.messages.is_empty() && self.bytes + size > MAX_BATCH_SSZ_BYTES {
            self.take()
        } else {
            None
        };
        if self.messages.is_empty() {
            self.opened = Some(now);
        }
        self.messages.push(message);
        self.bytes += size;
        if earlier.is_some() {
            return earlier;
        }
        let full = self.messages.len() >= MAX_BATCH_MESSAGES || self.bytes >= MAX_BATCH_SSZ_BYTES;
        if full {
            self.take()
        } else {
            None
        }
    }

    /// When the batch is due by its window; `None` while it is empty.
    #[must_use]
    pub fn due_at(&self) -> Option<Instant> {
        self.opened.map(|opened| opened + BATCH_WINDOW)
    }

    /// Takes the batch, if it holds a message.
    pub fn take(&mut self) -> Option<Vec<Handed>> {
        self.opened = None;
        self.bytes = 0;
        (!self.messages.is_empty()).then(|| std::mem::take(&mut self.messages))
    }

    /// Messages in the batch now.
    #[must_use]
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Whether the batch is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

/// The counts of one hand-off, by result: `p2p_column_handoff_total{result}` (see the module docs),
/// or one lane of `p2p_gossip_handoff_total{lane,result}`.
#[derive(Clone, Debug, Default)]
pub struct HandOffMetrics {
    /// In the order of [`RESULTS`].
    counters: [Counter; RESULTS.len()],
    /// In the order of [`VERDICTS`].
    verdicts: [Counter; VERDICTS.len()],
    /// 1 while the stream is open.
    open: Gauge,
    /// The name of the hand-off in the log: the one of its lane, or [`COLUMN_COPIES`].
    lane: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, prometheus_client::encoding::EncodeLabelSet)]
struct ResultLabel {
    result: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, prometheus_client::encoding::EncodeLabelSet)]
struct LaneLabels {
    lane: &'static str,
    result: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, prometheus_client::encoding::EncodeLabelSet)]
struct VerdictLabels {
    lane: &'static str,
    verdict: &'static str,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, prometheus_client::encoding::EncodeLabelSet)]
struct LaneLabel {
    lane: &'static str,
}

/// The name of the hand-off of the column copies in the log.
const COLUMN_COPIES: &str = "column_copies";

/// cl-chain answered the batch.
const ANSWERED: &str = "answered";
/// The batch failed as IGNORE: its deadline passed, or its stream was replaced.
const IGNORED: &str = "ignored";
/// The batch's verdicts came after it failed as IGNORE, and were dropped.
const LATE: &str = "late";
/// The batch was not sent.
const UNSENT: &str = "unsent";
/// The tap was full.
const TAP_DROPPED: &str = "tap_dropped";
/// The column queue was full.
const QUEUE_DROPPED: &str = "queue_dropped";

/// Every result, the label set of `p2p_column_handoff_total`.
const RESULTS: [&str; 6] = [ANSWERED, IGNORED, LATE, UNSENT, TAP_DROPPED, QUEUE_DROPPED];

/// The verdicts of the answered messages. An unknown one is the last.
const VERDICTS: [&str; 3] = ["accept", "reject", "ignore"];

impl HandOffMetrics {
    /// The family on `registry`, each result at 0.
    pub fn register(registry: &mut Registry) -> Self {
        let family = Family::<ResultLabel, Counter>::default();
        let counters = RESULTS.map(|result| family.get_or_create(&ResultLabel { result }).clone());
        registry.register(
            "p2p_column_handoff",
            "Column sidecars handed to cl-chain's Validate, by result: answered, ignored (no \
             verdict by the deadline, or the stream replaced), late (verdicts after that, \
             dropped), unsent, tap_dropped or queue_dropped (no room)",
            family,
        );
        Self {
            counters,
            lane: COLUMN_COPIES,
            ..Self::default()
        }
    }

    /// The families of the lanes on `registry`, each result at 0: the counts of each lane, in the
    /// order of [`Lane::ALL`].
    pub fn register_lanes(registry: &mut Registry) -> [Self; Lane::ALL.len()] {
        let family = Family::<LaneLabels, Counter>::default();
        let verdicts = Family::<VerdictLabels, Counter>::default();
        let open = Family::<LaneLabel, Gauge>::default();
        let lanes = Lane::ALL.map(|lane| {
            let lane = lane.name();
            Self {
                counters: RESULTS
                    .map(|result| family.get_or_create(&LaneLabels { lane, result }).clone()),
                verdicts: VERDICTS.map(|verdict| {
                    let labels = VerdictLabels { lane, verdict };
                    verdicts.get_or_create(&labels).clone()
                }),
                open: open.get_or_create(&LaneLabel { lane }).clone(),
                lane,
            }
        });
        registry.register(
            "p2p_gossip_verdicts",
            "Verdicts of cl-chain that gossipsub got, by lane",
            verdicts,
        );
        registry.register(
            "p2p_gossip_stream_open",
            "1 while the Validate stream of the lane is open",
            open,
        );
        registry.register(
            "p2p_gossip_handoff",
            "Gossip messages for cl-chain's Validate, by lane and result: answered, or reported \
             IGNORE: ignored (no verdict by the deadline, or the stream ended), unsent, or \
             queue_dropped (no room). late: verdicts after the deadline, dropped",
            family,
        );
        lanes
    }

    /// The counter of `tap_dropped`, for the capture tap to count its drops on
    /// ([`crate::gossip::capture_tap_counted`]).
    #[must_use]
    pub fn tap_counter(&self) -> Counter {
        self.counter(TAP_DROPPED).clone()
    }

    fn counter(&self, result: &'static str) -> &Counter {
        let at = RESULTS.iter().position(|r| *r == result);
        &self.counters[at.expect("a result of RESULTS")]
    }

    fn add(&self, result: &'static str, n: usize) {
        self.counter(result).inc_by(n as u64);
    }

    /// Counts the verdict `verdict` of cl-chain.
    fn judged(&self, verdict: i32) {
        let [accept, reject, ignore] = &self.verdicts;
        match Verdict::try_from(verdict) {
            Ok(Verdict::Accept) => accept.inc(),
            Ok(Verdict::Reject) => reject.inc(),
            _ => ignore.inc(),
        };
    }

    /// The count of `result` now.
    #[must_use]
    pub fn count(&self, result: &'static str) -> u64 {
        self.counter(result).get()
    }

    /// Column sidecars cl-chain answered.
    #[must_use]
    pub fn answered(&self) -> u64 {
        self.count(ANSWERED)
    }

    /// Column sidecars that failed as IGNORE.
    #[must_use]
    pub fn ignored(&self) -> u64 {
        self.count(IGNORED)
    }

    /// Column sidecars that were not sent.
    #[must_use]
    pub fn unsent(&self) -> u64 {
        self.count(UNSENT)
    }

    /// Column sidecars whose verdicts came late.
    #[must_use]
    pub fn late(&self) -> u64 {
        self.count(LATE)
    }

    /// Column sidecars the tap had no room for.
    #[must_use]
    pub fn tap_dropped(&self) -> u64 {
        self.count(TAP_DROPPED)
    }

    /// Column sidecars the column queue had no room for.
    #[must_use]
    pub fn queue_dropped(&self) -> u64 {
        self.count(QUEUE_DROPPED)
    }
}

/// The bounds of the hand-off: the constants above, apart from tests.
#[derive(Debug, Clone, Copy)]
pub struct HandOffLimits {
    /// [`VALIDATE_DEADLINE`].
    pub deadline: Duration,
    /// [`MAX_OUTSTANDING`].
    pub max_outstanding: usize,
    /// [`OPEN_TIMEOUT`].
    pub open_timeout: Duration,
    /// The first wait before a stream is opened again.
    pub first_backoff: Duration,
    /// The longest wait before a stream is opened again.
    pub max_backoff: Duration,
    /// Whether the messages wait in the queue while no stream is open. The column copies do. A
    /// message whose verdict gossipsub waits for does not: it is IGNORE at once.
    pub queues: bool,
}

impl HandOffLimits {
    /// The bounds of a lane \[est\]. cl-chain answers the batches of a stream in order, so the
    /// deadline has time for a few open ones only.
    #[must_use]
    pub fn lanes() -> Self {
        Self {
            max_outstanding: 4,
            max_backoff: Duration::from_secs(2),
            queues: false,
            ..Self::default()
        }
    }
}

impl Default for HandOffLimits {
    fn default() -> Self {
        Self {
            deadline: VALIDATE_DEADLINE,
            max_outstanding: MAX_OUTSTANDING,
            open_timeout: OPEN_TIMEOUT,
            first_backoff: FIRST_BACKOFF,
            max_backoff: MAX_BACKOFF,
            queues: true,
        }
    }
}

/// The log lines about REJECTs: one in [`REJECT_LOG_EVERY`].
#[derive(Debug, Default)]
struct RejectLog {
    logged: Option<Instant>,
    skipped: u64,
}

impl RejectLog {
    /// If a line is due at `now`, the count of the REJECTs since the last one, which had none.
    fn due(&mut self, now: Instant) -> Option<u64> {
        let last = self.logged;
        if last.is_some_and(|at| now.duration_since(at) < REJECT_LOG_EVERY) {
            self.skipped += 1;
            return None;
        }
        self.logged = Some(now);
        Some(std::mem::take(&mut self.skipped))
    }
}

/// Hands `messages` to cl-chain over `chain` (see the module docs) until `stop` turns true or its
/// sender goes, or `messages` closes. A stream that ends or fails is opened again after a wait.
pub async fn hand_off<M: Into<Handed>>(
    chain: Channel,
    link: Link,
    mut messages: mpsc::Receiver<M>,
    metrics: HandOffMetrics,
    limits: HandOffLimits,
    mut stop: watch::Receiver<bool>,
) {
    let mut backoff = limits.first_backoff;
    let mut rejects = RejectLog::default();
    loop {
        if *stop.borrow_and_update() {
            return;
        }
        let mut stream = OpenStream::new(&metrics, limits, &mut rejects);
        let ended = tokio::select! {
            ended = stream.run(&chain, &link, &mut messages) => ended,
            _ = stop.changed() => Ended::Stopped,
        };
        stream.close();
        match ended {
            Ended::Stopped | Ended::Closed => return,
            Ended::Failed { why, answered } => {
                tracing::warn!(lane = metrics.lane, error = %why,
                    "cl-chain's Validate stream failed");
                if answered {
                    backoff = limits.first_backoff;
                }
            }
        }
        // While no stream is open, the column copies fill the queue, and then the tap drops.
        let reopen = tokio::time::sleep(backoff);
        tokio::pin!(reopen);
        loop {
            tokio::select! {
                () = &mut reopen => break,
                _ = stop.changed() => return,
                Some(_) = messages.recv(), if !limits.queues => metrics.add(UNSENT, 1),
            }
        }
        backoff = (backoff * 2).min(limits.max_backoff);
    }
}

/// How a stream ended.
enum Ended {
    /// The stop came.
    Stopped,
    /// The queue closed: what fills it is gone.
    Closed,
    /// The stream ended or failed; whether cl-chain answered a batch on it first.
    Failed { why: String, answered: bool },
}

/// One batch sent and not settled: its id, its deadline, its message count, and the tickets of its
/// messages. The column copies have none.
struct Open {
    id: u64,
    deadline: Instant,
    messages: usize,
    tickets: Vec<Ticket>,
}

/// One `Validate` stream: its open batches, its counts.
struct OpenStream<'a> {
    metrics: &'a HandOffMetrics,
    rejects: &'a mut RejectLog,
    limits: HandOffLimits,
    /// In the order sent, so in the order of their deadlines.
    open: VecDeque<Open>,
    outstanding: Option<Outstanding>,
    /// The batch that fills up; what it holds when the stream ends is not sent.
    batcher: Batcher,
    /// Batches past their deadline whose late verdicts have not come: each holds a place of the
    /// stream, and those of its messages.
    expired: HashMap<u64, Vec<Arc<Place>>>,
    answered: bool,
}

impl<'a> OpenStream<'a> {
    fn new(metrics: &'a HandOffMetrics, limits: HandOffLimits, rejects: &'a mut RejectLog) -> Self {
        Self {
            metrics,
            rejects,
            limits,
            open: VecDeque::new(),
            outstanding: None,
            batcher: Batcher::default(),
            expired: HashMap::new(),
            answered: false,
        }
    }

    fn failed(&self, why: impl Into<String>) -> Ended {
        Ended::Failed {
            why: why.into(),
            answered: self.answered,
        }
    }

    /// Opens the stream and runs it until it ends.
    async fn run<M: Into<Handed>>(
        &mut self,
        chain: &Channel,
        link: &Link,
        messages: &mut mpsc::Receiver<M>,
    ) -> Ended {
        // The hello and every batch the table lets out fit, so a send never waits.
        let (requests, outbound) = mpsc::channel(self.limits.max_outstanding + 1);
        if requests
            .try_send(pb::ValidateRequest::hello(link.local()))
            .is_err()
        {
            return self.failed("the request queue is closed");
        }
        let opening = tokio::time::timeout(self.limits.open_timeout, async {
            let responses = GossipServiceClient::new(chain.clone())
                .validate(Frames(outbound))
                .await
                .map_err(|status| status.message().to_owned())?
                .into_inner();
            let guarded = link.open(Inbound::from_server(responses)).await;
            let guarded = guarded.map_err(|e| e.to_string())?;
            let generation = Generation::from_hello(guarded.peer()).map_err(|e| e.to_string())?;
            Ok::<_, String>((guarded, generation))
        });
        tokio::pin!(opening);
        let opened = loop {
            tokio::select! {
                opened = &mut opening => break opened,
                Some(_) = messages.recv(), if !self.limits.queues => self.metrics.add(UNSENT, 1),
            }
        };
        let (mut guarded, generation) = match opened {
            Ok(Ok(opened)) => opened,
            Ok(Err(why)) => return self.failed(format!("Validate: {why}")),
            Err(_) => return self.failed("cl-chain did not open the Validate stream in time"),
        };
        self.metrics.open.set(1);
        self.outstanding = Some(Outstanding::new(generation, self.limits.max_outstanding));
        let mut seq = SeqCounter::new();
        loop {
            // Without a place for one more batch, the messages wait in the batch and in the queue.
            let free = self.open.len() + self.expired.len() < self.limits.max_outstanding;
            let due = self.batcher.due_at();
            let deadline = self.open.front().map(|o| o.deadline);
            tokio::select! {
                message = messages.recv(), if free => match message {
                    Some(message) => {
                        if let Some(batch) = self.batcher.push(message, Instant::now()) {
                            if let Err(e) = self.send(&requests, &mut seq, batch) {
                                return e;
                            }
                        }
                    }
                    None => return Ended::Closed,
                },
                () = sleep_until(due), if free && due.is_some() => {
                    if let Some(batch) = self.batcher.take() {
                        if let Err(e) = self.send(&requests, &mut seq, batch) {
                            return e;
                        }
                    }
                }
                () = sleep_until(deadline), if deadline.is_some() => {
                    if let Err(e) = self.expire_due() {
                        return e;
                    }
                }
                body = guarded.body() => match body {
                    Ok(Some(accepted)) => {
                        if let Err(e) = self.settle(link, &accepted.body) {
                            return e;
                        }
                    }
                    Ok(None) => return self.failed("cl-chain ended the stream"),
                    Err(e) => return self.failed(format!("Validate: {e}")),
                },
            }
        }
    }

    /// Sends `batch` with the next request id and envelope seqs, or counts it unsent.
    fn send(
        &mut self,
        requests: &mpsc::Sender<pb::ValidateRequest>,
        seq: &mut SeqCounter,
        mut batch: Vec<Handed>,
    ) -> Result<(), Ended> {
        // A message that waited too long is IGNORE: its ticket says so when it is dropped here.
        let all = batch.len();
        let late = |ticket: &Ticket| ticket.is_older(self.limits.deadline);
        batch.retain(|handed| !handed.ticket.as_ref().is_some_and(late));
        let n = batch.len();
        self.metrics.add(UNSENT, all - n);
        if n == 0 {
            return Ok(());
        }
        // The place first: a batch that took its id and seqs must go out, or the stream breaks.
        let permit = match requests.try_reserve() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(())) => {
                self.metrics.add(UNSENT, n);
                return Ok(());
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                self.metrics.add(UNSENT, n);
                return Err(self.failed("the Validate stream is closed"));
            }
        };
        let Some(outstanding) = self.outstanding.as_mut() else {
            self.metrics.add(UNSENT, n);
            return Ok(());
        };
        let mut tickets = Vec::new();
        let issued = outstanding.issue(|tag| {
            let messages = batch
                .into_iter()
                .map(|handed| {
                    tickets.extend(handed.ticket);
                    let mut message = handed.message;
                    if let Some(payload) = message.payload.as_mut() {
                        payload.seq = seq.next_seq();
                    }
                    message
                })
                .collect();
            let body = pb::ValidateBatch {
                messages,
                request_id: tag.request_id,
                generation: tag.generation.get(),
            };
            let hashes = body.item_hashes();
            (body, hashes)
        });
        match issued {
            Ok((tag, body)) => {
                permit.send(pb::ValidateRequest::body(body));
                self.open.push_back(Open {
                    id: tag.request_id,
                    deadline: Instant::now() + self.limits.deadline,
                    messages: n,
                    tickets,
                });
            }
            Err(e) => {
                tracing::debug!(error = %e, "a batch not sent");
                self.metrics.add(UNSENT, n);
            }
        }
        Ok(())
    }

    /// Fails every open batch past its deadline as IGNORE. Fails the stream once every place
    /// of it is held by such a batch: cl-chain answers nothing on it.
    fn expire_due(&mut self) -> Result<(), Ended> {
        let now = Instant::now();
        while self.open.front().is_some_and(|o| o.deadline <= now) {
            let Some(open) = self.open.pop_front() else {
                break;
            };
            if self
                .outstanding
                .as_mut()
                .is_some_and(|outstanding| outstanding.expire(open.id))
            {
                let places = open.tickets.iter().map(Ticket::place).collect();
                self.expired.insert(open.id, places);
            }
            self.metrics.add(IGNORED, open.messages);
        }
        if self.expired.len() >= self.limits.max_outstanding.max(1) {
            return Err(self.failed(format!(
                "cl-chain answered none of the last {} batches by their deadline",
                self.expired.len()
            )));
        }
        Ok(())
    }

    /// Settles a verdict batch through its fences. A late one is dropped. One that breaks its
    /// fence, or has an unspecified verdict, fails the stream.
    fn settle(&mut self, link: &Link, verdicts: &pb::VerdictBatch) -> Result<(), Ended> {
        let Some(outstanding) = self.outstanding.as_mut() else {
            return Err(self.failed("verdicts before the stream opened"));
        };
        match outstanding.settle_body(verdicts) {
            Ok(id) => {
                let at = self.open.iter().position(|o| o.id == id);
                let open = at.and_then(|at| self.open.remove(at));
                let (messages, tickets) =
                    open.map_or_else(Default::default, |open| (open.messages, open.tickets));
                let unspecified = Verdict::Unspecified as i32;
                if verdicts.verdicts.iter().any(|v| v.verdict == unspecified) {
                    let err = ContractError::violation("a verdict is VERDICT_UNSPECIFIED");
                    link.record(&err);
                    self.metrics.add(IGNORED, messages);
                    return Err(self.failed(format!("Validate verdicts: {err}")));
                }
                self.metrics.add(ANSWERED, messages);
                self.answered = true;
                let used = !tickets.is_empty();
                for (ticket, verdict) in tickets.into_iter().zip(&verdicts.verdicts) {
                    self.metrics.judged(verdict.verdict);
                    if verdict.verdict == Verdict::Reject as i32 {
                        if let Some(skipped) = self.rejects.due(Instant::now()) {
                            tracing::warn!(
                                lane = self.metrics.lane,
                                topic = %ticket.topic(),
                                peer = %ticket.source(),
                                reason = %verdict.reason,
                                skipped,
                                "cl-chain rejects a gossip message"
                            );
                        }
                    }
                    ticket.settle(verdict.verdict);
                }
                let other = |v: &&pb::GossipVerdict| v.verdict != Verdict::Ignore as i32;
                if let (false, Some(v)) = (used, verdicts.verdicts.iter().find(other)) {
                    tracing::warn!(
                        verdict = v.verdict,
                        reason = %v.reason,
                        "cl-chain answered a column with another verdict than IGNORE; the \
                         probe reported IGNORE to gossipsub already"
                    );
                }
                Ok(())
            }
            Err(FenceError::Late { request_id }) => {
                tracing::debug!(request_id, "late verdicts of a batch: dropped");
                self.metrics.add(LATE, verdicts.verdicts.len());
                self.expired.remove(&request_id);
                Ok(())
            }
            Err(e) => {
                if let Some(err) = e.to_contract_error() {
                    link.record(&err);
                }
                Err(self.failed(format!("Validate verdicts: {e}")))
            }
        }
    }

    /// The stream is gone: every open batch fails as IGNORE, and the batch that was filling
    /// up is not sent. No late verdict can come, so every place is free.
    fn close(&mut self) {
        self.metrics.open.set(0);
        self.expired.clear();
        if let Some(outstanding) = self.outstanding.as_mut() {
            outstanding.close();
        }
        for open in self.open.drain(..) {
            self.metrics.add(IGNORED, open.messages);
        }
        if let Some(left) = self.batcher.take() {
            self.metrics.add(UNSENT, left.len());
        }
    }
}

/// The request frames of a stream, as tonic sends them: what the queue holds, until it closes.
struct Frames(mpsc::Receiver<pb::ValidateRequest>);

impl futures::Stream for Frames {
    type Item = pb::ValidateRequest;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Sleeps until `at`; never returns for `None`.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Unix milliseconds of `at`, 0 before the epoch.
fn unix_ms(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests;
