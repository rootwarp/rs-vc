//! `GET /eth/v1/events`: the beacon-APIs event stream (`apis/eventstream/index.yaml` at
//! `01e99a6`), fed by cl-chain's chain.v1 `EventsService`.
//!
//! - **Topics** ([`Topics::parse`]). `topics` is repeated (`topics=head&topics=block`) or
//!   comma-separated (`topics=head,block`); a topic named twice counts once. The topics served
//!   are [`Topic::ALL`]. Any other name, a beacon-APIs topic not served yet
//!   (`execution_payload`, `payload_attestation_message`, ...), an empty name or no topic at all
//!   answers 400 with the beacon-APIs error body, before anything else is looked at. A request
//!   whose `Accept` does not take `text/event-stream` answers 406.
//! - **Events** ([`render`]). cl-chain writes each event's beacon-API JSON into the frame's
//!   `data_json` (`cl_chain::events`). It is parsed and written again, so what goes out has
//!   exactly the fields of the topic's schema, integers as quoted decimals and roots and hashes
//!   as `0x` and 64 lowercase hex digits, on one `data` line. One HEAD frame is two events,
//!   `head` then `head_v2`:
//!   - `head` is the 01e99a6 schema, without `payload_status`. A HEAD frame whose `head` data is
//!     that of the one before, apart from `epoch_transition`, sends no `head` (the payload of the
//!     head block turned full). If `execution_optimistic` changed, it does.
//!   - `head_v2` is `{"version": <fork of the head's slot>, "data": {...}}` with
//!     `payload_status`. The dependent roots take their v2 names: `current_epoch_dependent_root`
//!     is the frame's `previous_duty_dependent_root` and `next_epoch_dependent_root` its
//!     `current_duty_dependent_root`. A head before Fulu has no fork to name, so it has no
//!     `head_v2`.
//!
//!   `block` carries the Gloas `builder_index` and `block_hash` when cl-chain names them.
//! - **Fan-out** ([`EventHub`]). One chain.v1 `Subscribe`, on every v1 kind, serves every
//!   connection. [`EventHub::follow`] renders each frame once and broadcasts it. A connection may
//!   fall [`CLIENT_QUEUE_EVENTS`] events behind. Past that, its stream ends, and the other
//!   connections and the subscription go on. The policy is to close the slow connection: the hub
//!   never waits for one, and a stream never skips events silently. A queue that stays full for
//!   [`crate::limits::slow_reader_deadline`] closes that reader. A client that has stopped
//!   reading altogether is also closed by the server's write timeout.
//! - **Stream cap.** At most `http_max_event_streams` streams are open at once. One more answers
//!   503, and the log has a warning with the count at most once in 10 s. The cap is below the
//!   server's connection cap, so the other routes always have connections left. It is for all
//!   clients together, with no share for each. A stream holds its place until its body is dropped.
//! - **Keep-alive.** A stream that sent nothing for [`KEEP_ALIVE`] sends a comment, which a
//!   client ignores. So there is a write to a client that vanished without closing its
//!   connection, also on a quiet topic. Without an acknowledgement TCP closes the connection
//!   (on Linux after 30 s, [`crate::server`]), which frees the place.
//! - **No gaps.** cl-chain replays nothing, so a stream lives within one subscription. Until the
//!   subscription is open (cl-chain's hello read), a request answers 503. When it ends, every
//!   open stream ends with it, and the hub subscribes again after [`UPSTREAM_RETRY`]. It ends
//!   when cl-chain stops or ends it (a stream that lags its bus), or breaks the contract: a `seq`
//!   that does not rise, `EVENT_KIND_UNSPECIFIED`, or data that does not parse or is over
//!   [`MAX_DATA_JSON`]. A jump of `seq` is no violation: a stream skips the `seq` of each kind
//!   that it does not name. A client that reconnects reconciles over the REST routes.
//! - **Retry.** A `Subscribe` that fails, or has no answer within the link's hello timeout, is
//!   tried again after [`UPSTREAM_RETRY`], then after twice the wait each time, up to
//!   [`UPSTREAM_RETRY_CAP`]. The first failure and each other error log a warning.
//! - **Shutdown.** [`EventHub::follow`] stops with the server, and every open stream ends with
//!   it, so the server's drain does not wait on them.
//!
//! The route is mounted without the request timeout (`server::router`).

use std::convert::Infallible;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use beacon_api_types::{
    BlockEvent, ChainReorgEvent, FinalizedCheckpointEvent, HeadEvent, Hex32, Quoted,
};
use ethswarm_proto::chain as pb;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, StatusCode, Uri};
use ipc::frame::Inbound;
use ipc::{ContractError, Link};
use network_config::{ForkName, ForkSchedule};
use pb::events_service_client::EventsServiceClient;
use pb::EventKind;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::sync::mpsc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tonic::transport::Channel;

use crate::server::{
    accepts, ApiError, ApiState, WarnLimit, DEFAULT_MAX_CONNECTIONS, WARN_INTERVAL,
};

/// The route.
pub const EVENTS_PATH: &str = "/eth/v1/events";

/// Events one connection may fall behind the subscription before its stream ends: the
/// per-connection queue. Its policy is to close that connection, never to wait for it or to skip
/// events. A queue that stays full for [`crate::limits::slow_reader_deadline`] closes the reader.
pub const CLIENT_QUEUE_EVENTS: usize = 256;

/// Streams open at once, unless `http_max_event_streams` says otherwise: half of the
/// connections.
pub const DEFAULT_MAX_EVENT_STREAMS: usize = DEFAULT_MAX_CONNECTIONS / 2;

/// How long a stream sends nothing before it sends a comment.
pub const KEEP_ALIVE: Duration = Duration::from_secs(15);

const KEEP_ALIVE_COMMENT: &[u8] = b": keep-alive\n\n";

const EVENT_STREAM: &str = "text/event-stream";

/// The most bytes of a frame's `data_json` (`proto/ethswarm/chain/v1/events.proto`).
pub const MAX_DATA_JSON: usize = 64 * 1024;

/// The most bytes of one message of cl-chain's event stream: [`MAX_DATA_JSON`] and room for the
/// other fields and the hello.
const MAX_MESSAGE: usize = 2 * MAX_DATA_JSON;

/// The pause before the hub subscribes again after its subscription ended, and after the first
/// failure to subscribe.
pub const UPSTREAM_RETRY: Duration = Duration::from_secs(1);

/// The longest pause between two tries to subscribe \[est\]. A try is one call on a local socket,
/// and the route answers 503 for up to this long after cl-chain is back.
pub const UPSTREAM_RETRY_CAP: Duration = Duration::from_secs(5);

/// The chain.v1 kinds the hub subscribes to: every v1 kind.
const KINDS: [EventKind; 4] = [
    EventKind::Head,
    EventKind::Block,
    EventKind::FinalizedCheckpoint,
    EventKind::ChainReorg,
];

/// The other topics of the beacon APIs at `01e99a6`, which are not served yet.
const NOT_SERVED: [&str; 19] = [
    "block_gossip",
    "attestation",
    "single_attestation",
    "voluntary_exit",
    "bls_to_execution_change",
    "proposer_slashing",
    "attester_slashing",
    "contribution_and_proof",
    "light_client_finality_update",
    "light_client_optimistic_update",
    "payload_attributes",
    "data_column_sidecar",
    "execution_payload",
    "execution_payload_gossip",
    "execution_payload_available",
    "execution_payload_bid",
    "payload_attestation_message",
    "fast_confirmation",
    "proposer_preferences",
];

/// A topic this server streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topic {
    Head,
    HeadV2,
    Block,
    FinalizedCheckpoint,
    ChainReorg,
}

impl Topic {
    /// Every topic served, in the order of one frame's events.
    pub const ALL: [Self; 5] = [
        Self::Head,
        Self::HeadV2,
        Self::Block,
        Self::FinalizedCheckpoint,
        Self::ChainReorg,
    ];

    /// The beacon-APIs name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Head => "head",
            Self::HeadV2 => "head_v2",
            Self::Block => "block",
            Self::FinalizedCheckpoint => "finalized_checkpoint",
            Self::ChainReorg => "chain_reorg",
        }
    }

    fn named(name: &str) -> Result<Self, ApiError> {
        if let Some(topic) = Self::ALL.into_iter().find(|t| t.name() == name) {
            return Ok(topic);
        }
        let message = if name.is_empty() {
            "Invalid topic: an empty name".to_owned()
        } else if NOT_SERVED.contains(&name) {
            format!("Topic not served yet: {name}")
        } else {
            format!("Invalid topic: {name}")
        };
        Err(ApiError::bad_request(message))
    }
}

/// The topics one connection asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Topics(u8);

impl Topics {
    /// The `topics` of a query string; other parameters are ignored.
    ///
    /// # Errors
    ///
    /// 400 for a name that is not a served topic (an empty one included), or no topic.
    pub fn parse(query: Option<&str>) -> Result<Self, ApiError> {
        let mut topics = Self::default();
        let pairs = form_urlencoded::parse(query.unwrap_or_default().as_bytes());
        for (_, value) in pairs.filter(|(key, _)| key == "topics") {
            for name in value.split(',') {
                topics.0 |= 1 << Topic::named(name)? as u8;
            }
        }
        if topics.0 == 0 {
            return Err(ApiError::bad_request("No topic given in topics"));
        }
        Ok(topics)
    }

    #[must_use]
    pub fn contains(self, topic: Topic) -> bool {
        self.0 & (1 << topic as u8) != 0
    }
}

/// What `head_v2` needs to name the fork of a head: the fork schedule and the epoch length.
#[derive(Clone, Copy, Debug)]
pub struct Forks {
    pub schedule: ForkSchedule,
    pub slots_per_epoch: u64,
}

impl Forks {
    /// The network's, from its link.
    #[must_use]
    pub fn of(link: &Link) -> Self {
        Self {
            schedule: *link.schedule(),
            slots_per_epoch: link.slots_per_epoch(),
        }
    }

    fn at_slot(&self, slot: u64) -> Option<ForkName> {
        self.schedule.fork_at(slot / self.slots_per_epoch.max(1))
    }
}

/// One frame, rendered once for every connection: its events in order, each as
/// `text/event-stream` text.
#[derive(Debug)]
pub struct Rendered {
    events: Vec<(Topic, Bytes)>,
    /// A HEAD frame's `head` data, with `epoch_transition` always `false`: that field is about
    /// the change from the head before, not about the head.
    head: Option<HeadEvent>,
}

impl Rendered {
    /// The frame without its `head` event.
    fn without_head(mut self) -> Self {
        self.events.retain(|(topic, _)| *topic != Topic::Head);
        self
    }

    /// What a connection on `topics` sends of it; `None` if nothing.
    pub fn chunk(&self, topics: Topics) -> Option<Bytes> {
        let mut texts = self
            .events
            .iter()
            .filter(|(topic, _)| topics.contains(*topic))
            .map(|(_, text)| text);
        let first = texts.next()?;
        let Some(second) = texts.next() else {
            return Some(first.clone());
        };
        let mut joined = first.to_vec();
        for text in std::iter::once(second).chain(texts) {
            joined.extend_from_slice(text);
        }
        Some(joined.into())
    }
}

/// The events of one chain.v1 frame body; `Ok(None)` for a kind this server does not stream.
///
/// # Errors
///
/// The frame's `data_json` is over [`MAX_DATA_JSON`] or does not parse as its kind's event.
pub fn render(body: &pb::SubscribeResponseBody, forks: &Forks) -> Result<Option<Rendered>, String> {
    let data = &body.data_json;
    if data.len() > MAX_DATA_JSON {
        let len = data.len();
        return Err(format!("data_json of {len} bytes, over {MAX_DATA_JSON}"));
    }
    let events = match EventKind::try_from(body.kind) {
        Ok(EventKind::Head) => return heads(data, forks).map(Some),
        Ok(EventKind::Block) => vec![again::<BlockEvent>(Topic::Block, data)?],
        Ok(EventKind::FinalizedCheckpoint) => {
            vec![again::<FinalizedCheckpointEvent>(
                Topic::FinalizedCheckpoint,
                data,
            )?]
        }
        Ok(EventKind::ChainReorg) => vec![again::<ChainReorgEvent>(Topic::ChainReorg, data)?],
        _ => return Ok(None),
    };
    Ok(Some(Rendered { events, head: None }))
}

fn parse<T: DeserializeOwned>(topic: Topic, data: &[u8]) -> Result<T, String> {
    serde_json::from_slice(data).map_err(|e| {
        // serde_json quotes the value it refuses, which can be most of the data.
        let error: String = e.to_string().chars().take(MAX_ERROR_CHARS).collect();
        format!("{} data: {error}", topic.name())
    })
}

/// The most characters of a parse error that go into the log.
const MAX_ERROR_CHARS: usize = 200;

/// `data` parsed as `T` and written again as `topic`'s event.
fn again<T: DeserializeOwned + Serialize>(
    topic: Topic,
    data: &[u8],
) -> Result<(Topic, Bytes), String> {
    Ok((topic, sse(topic, &parse::<T>(topic, data)?)))
}

/// One event: its `event` line and one `data` line (compact JSON has no line break).
fn sse(topic: Topic, data: &impl Serialize) -> Bytes {
    // Strings, numbers and booleans only: serializing cannot fail.
    let json = serde_json::to_string(data).unwrap_or_default();
    Bytes::from(format!("event: {}\ndata: {json}\n\n", topic.name()))
}

/// `head`, then `head_v2` if the head's slot has a fork.
fn heads(data: &[u8], forks: &Forks) -> Result<Rendered, String> {
    let frame: HeadFrame = parse(Topic::Head, data)?;
    let mut events = vec![(Topic::Head, sse(Topic::Head, &frame.head))];
    let slot = frame.head.slot.get();
    if let Some(fork) = forks.at_slot(slot) {
        let v2 = HeadV2 {
            version: fork.as_str(),
            data: HeadV2Data {
                slot: frame.head.slot,
                block: &frame.head.block,
                state: &frame.head.state,
                payload_status: frame.payload_status,
                epoch_transition: frame.head.epoch_transition,
                current_epoch_dependent_root: &frame.head.previous_duty_dependent_root,
                next_epoch_dependent_root: &frame.head.current_duty_dependent_root,
                execution_optimistic: frame.head.execution_optimistic,
            },
        };
        events.push((Topic::HeadV2, sse(Topic::HeadV2, &v2)));
    } else {
        tracing::debug!(slot, "a head before Fulu: no head_v2");
    }
    let head = HeadEvent {
        epoch_transition: false,
        ..frame.head
    };
    Ok(Rendered {
        events,
        head: Some(head),
    })
}

/// The fork-choice head node's payload status (`head_v2`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PayloadStatus {
    Empty,
    Full,
    Pending,
}

/// HEAD's `data_json`: the shared `head` event plus the head node's `payload_status`.
#[derive(Deserialize)]
struct HeadFrame {
    #[serde(flatten)]
    head: HeadEvent,
    payload_status: PayloadStatus,
}

/// `head_v2`.
#[derive(Serialize)]
struct HeadV2<'a> {
    version: &'static str,
    data: HeadV2Data<'a>,
}

#[derive(Serialize)]
struct HeadV2Data<'a> {
    slot: Quoted,
    block: &'a Hex32,
    state: &'a Hex32,
    payload_status: PayloadStatus,
    epoch_transition: bool,
    current_epoch_dependent_root: &'a Hex32,
    next_epoch_dependent_root: &'a Hex32,
    execution_optimistic: bool,
}

/// The fan-out: one chain.v1 `Subscribe` shared by every connection (see the module docs).
/// Clones share it.
#[derive(Clone, Debug)]
pub struct EventHub {
    inner: Arc<Hub>,
}

#[derive(Debug)]
struct Hub {
    /// The open subscription's events, `None` while there is none.
    live: Mutex<Option<broadcast::Sender<Arc<Rendered>>>>,
    /// [`EventHub::last_seq`].
    last_seq: AtomicU64,
    /// [`CLIENT_QUEUE_EVENTS`], or a test's.
    queue: usize,
    /// How long a full per-connection queue may stay full.
    slow_reader: Duration,
    /// A permit for each stream that may be open.
    places: Arc<Semaphore>,
    /// The warnings about streams over the cap.
    refused: Mutex<WarnLimit<()>>,
}

impl Default for EventHub {
    fn default() -> Self {
        Self::new()
    }
}

impl EventHub {
    /// A hub for [`DEFAULT_MAX_EVENT_STREAMS`] streams, whose connections may fall
    /// [`CLIENT_QUEUE_EVENTS`] events behind.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(CLIENT_QUEUE_EVENTS, DEFAULT_MAX_EVENT_STREAMS)
    }

    /// A hub for `streams` open streams at once, whose connections may fall `events` (at least
    /// one) behind. The broadcast channel rounds `events` up to a power of two, as
    /// [`CLIENT_QUEUE_EVENTS`] already is.
    #[must_use]
    pub fn with_limits(events: usize, streams: usize) -> Self {
        Self {
            inner: Arc::new(Hub {
                live: Mutex::new(None),
                last_seq: AtomicU64::new(0),
                queue: events.max(1),
                slow_reader: crate::limits::slow_reader_deadline(),
                places: Arc::new(Semaphore::new(streams.min(Semaphore::MAX_PERMITS))),
                refused: Mutex::new(WarnLimit::new()),
            }),
        }
    }

    fn live(&self) -> MutexGuard<'_, Option<broadcast::Sender<Arc<Rendered>>>> {
        self.inner
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether a subscription is open, so a new connection is served.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.live().is_some()
    }

    /// The `seq` of the last event of the last subscription, 0 before its first one. It is kept while
    /// no subscription is open.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.inner.last_seq.load(Ordering::Relaxed)
    }

    /// The open subscription's next events, and the place of the stream that sends them.
    ///
    /// # Errors
    ///
    /// 503 without an open subscription, or with every place taken.
    fn attach(&self) -> Result<(mpsc::Receiver<Arc<Rendered>>, OwnedSemaphorePermit), ApiError> {
        let refused = |message| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, message);
        let upstream = self
            .live()
            .as_ref()
            .map(broadcast::Sender::subscribe)
            .ok_or_else(|| refused("Not subscribed to cl-chain's events yet; try again"))?;
        let place = Arc::clone(&self.inner.places)
            .try_acquire_owned()
            .map_err(|_| {
                self.log_refused(|limit, now| limit.record(now, ()));
                refused("Too many event streams are open; try again later")
            })?;
        let (tx, rx) = mpsc::channel(self.inner.queue);
        let deadline = self.inner.slow_reader;
        tokio::spawn(forward(upstream, tx, deadline));
        Ok((rx, place))
    }

    /// Logs the streams over the cap that `due` takes from the limit, if any.
    fn log_refused(&self, due: impl FnOnce(&mut WarnLimit<()>, Instant) -> Option<(u64, ())>) {
        let mut limit = self
            .inner
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((refused, ())) = due(&mut limit, Instant::now()) {
            tracing::warn!(
                refused,
                "/eth/v1/events is at its stream cap (http_max_event_streams): answered 503"
            );
        }
    }

    /// Subscribes to cl-chain's events through `client` with `link`'s hello, and again each time
    /// the subscription fails or ends (see the module docs), until `stop`. Then every open
    /// stream ends.
    pub async fn follow(
        self,
        client: EventsServiceClient<Channel>,
        link: Link,
        stop: impl Future<Output = ()>,
    ) {
        let mut client = client.max_decoding_message_size(MAX_MESSAGE);
        let subscriptions = async {
            let mut retry = Retry::new();
            loop {
                let pause = match self.subscription(&mut client, &link).await {
                    Ok(end) => {
                        tracing::warn!(
                            %end,
                            "cl-chain's event stream ended, and every /eth/v1/events stream with it"
                        );
                        retry = Retry::new();
                        UPSTREAM_RETRY
                    }
                    Err(e) => retry.failed(e),
                };
                tokio::time::sleep(pause).await;
            }
        };
        // The count of the streams refused after the last warning must not wait for the next one.
        let refusals = async {
            loop {
                tokio::time::sleep(WARN_INTERVAL).await;
                self.log_refused(|limit, now| {
                    limit.due().filter(|due| *due <= now)?;
                    limit.take(now)
                });
            }
        };
        tokio::select! {
            () = stop => {}
            () = subscriptions => {}
            () = refusals => {}
        }
        self.live().take();
        self.log_refused(WarnLimit::take);
    }

    /// One subscription, served to new connections while it is open: why it ended, or `Err`
    /// if it did not open.
    async fn subscription(
        &self,
        client: &mut EventsServiceClient<Channel>,
        link: &Link,
    ) -> Result<String, String> {
        let request = pb::SubscribeRequest {
            kinds: KINDS.map(|kind| kind as i32).to_vec(),
            resume_from_seq: 0,
            hello: Some(link.local()),
        };
        let limit = link.hello_timeout();
        let stream = tokio::time::timeout(limit, client.subscribe(request))
            .await
            .map_err(|_| format!("Subscribe: no answer within {limit:?}"))?
            .map_err(|e| format!("Subscribe: {e}"))?
            .into_inner();
        let mut frames = link
            .open(Inbound::from_server(stream))
            .await
            .map_err(|e| format!("Subscribe: {e}"))?;
        let (sender, _) = broadcast::channel(self.inner.queue);
        self.inner.last_seq.store(0, Ordering::Relaxed);
        *self.live() = Some(sender.clone());
        tracing::info!("subscribed to cl-chain's events: /eth/v1/events is served");
        let forks = Forks::of(link);
        let mut last = 0;
        // The data of the last `head`.
        let mut head = None;
        let end = loop {
            let body = match frames.body().await {
                Ok(Some(accepted)) => accepted.body,
                Ok(None) => break "cl-chain closed it".to_owned(),
                Err(e) => break e.to_string(),
            };
            let rendered = if body.seq <= last || body.kind == EventKind::Unspecified as i32 {
                Err(format!("after seq {last}"))
            } else {
                render(&body, &forks)
            };
            let rendered = match rendered {
                Ok(rendered) => rendered,
                Err(e) => {
                    let detail = format!("event seq {} of kind {}: {e}", body.seq, body.kind);
                    let e = ContractError::violation(detail);
                    link.record(&e);
                    break e.to_string();
                }
            };
            last = body.seq;
            self.inner.last_seq.store(last, Ordering::Relaxed);
            let Some(mut event) = rendered else {
                continue;
            };
            if event.head.is_some() {
                if event.head == head {
                    event = event.without_head();
                }
                head.clone_from(&event.head);
            }
            // An error means that no connection is attached: nothing to send it to.
            let _ = sender.send(Arc::new(event));
        };
        self.live().take();
        Ok(end)
    }
}

/// The pauses between failures to subscribe, and what they log.
struct Retry {
    pause: Duration,
    /// The last error, which is not logged as a warning again.
    error: Option<String>,
}

impl Retry {
    const fn new() -> Self {
        Self {
            pause: UPSTREAM_RETRY,
            error: None,
        }
    }

    /// Logs `error` and gives the pause before the next try.
    fn failed(&mut self, error: String) -> Duration {
        if self.error.as_ref() == Some(&error) {
            tracing::debug!(%error, "still cannot subscribe to cl-chain's events");
        } else {
            tracing::warn!(
                %error,
                "cannot subscribe to cl-chain's events: /eth/v1/events answers 503"
            );
            self.error = Some(error);
        }
        let pause = self.pause;
        self.pause = (2 * pause).min(UPSTREAM_RETRY_CAP);
        pause
    }
}

/// Copies the hub broadcast into one connection's bounded queue. A queue that
/// stays full for `deadline` closes that connection and no other.
async fn forward(
    mut upstream: broadcast::Receiver<Arc<Rendered>>,
    tx: mpsc::Sender<Arc<Rendered>>,
    deadline: Duration,
) {
    let mut full_since = None;
    loop {
        if tx.is_closed() {
            return;
        }
        if tx.capacity() == 0 {
            let since = *full_since.get_or_insert_with(Instant::now);
            let left = deadline.saturating_sub(since.elapsed());
            if left.is_zero() {
                tracing::info!("an /eth/v1/events reader stayed full past the deadline: closed");
                return;
            }
            tokio::select! {
                () = tx.closed() => return,
                () = tokio::time::sleep(left) => {
                    if tx.capacity() == 0 {
                        tracing::info!(
                            "an /eth/v1/events reader stayed full past the deadline: closed"
                        );
                        return;
                    }
                    full_since = None;
                }
                event = upstream.recv() => {
                    if !push(&tx, event, left).await {
                        return;
                    }
                }
            }
        } else {
            full_since = None;
            tokio::select! {
                () = tx.closed() => return,
                event = upstream.recv() => {
                    if !push(&tx, event, deadline).await {
                        return;
                    }
                }
            }
        }
    }
}

/// Puts one broadcast event on `tx`. `false` means this connection ends.
async fn push(
    tx: &mpsc::Sender<Arc<Rendered>>,
    event: Result<Arc<Rendered>, RecvError>,
    deadline: Duration,
) -> bool {
    let event = match event {
        Ok(event) => event,
        Err(RecvError::Lagged(missed)) => {
            tracing::info!(missed, "an /eth/v1/events client fell behind: closed");
            return false;
        }
        Err(RecvError::Closed) => return false,
    };
    match tx.try_send(event) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Closed(_)) => false,
        Err(mpsc::error::TrySendError::Full(event)) => {
            matches!(
                tokio::time::timeout(deadline, tx.send(event)).await,
                Ok(Ok(()))
            )
        }
    }
}

/// The route.
pub fn routes() -> Router<ApiState> {
    Router::new().route(EVENTS_PATH, get(events))
}

/// 400 for bad topics, 406 for a client that does not take an event stream, 503 without a
/// subscription or a free place, else the stream.
async fn events(
    State(state): State<ApiState>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Response, ApiError> {
    let topics = Topics::parse(uri.query())?;
    if !accepts(&headers, EVENT_STREAM) {
        return Err(ApiError::not_acceptable());
    }
    let attached = state.events.attach()?;
    // The place is in the stream's state, so it is free again once the body is dropped.
    let stream = futures_util::stream::unfold(attached, move |(mut receiver, place)| async move {
        // Fixed here, so events of other topics do not put the comment off.
        let keep_alive = Instant::now() + KEEP_ALIVE;
        loop {
            let chunk = match tokio::time::timeout_at(keep_alive, receiver.recv()).await {
                Ok(Some(event)) => event.chunk(topics),
                Ok(None) => return None,
                Err(_) => Some(Bytes::from_static(KEEP_ALIVE_COMMENT)),
            };
            if let Some(chunk) = chunk {
                return Some((Ok::<_, Infallible>(chunk), (receiver, place)));
            }
        }
    });
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static(EVENT_STREAM)),
        (CACHE_CONTROL, HeaderValue::from_static("no-cache")),
    ];
    Ok((headers, Body::from_stream(stream)).into_response())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Instant;

    use futures_util::StreamExt;
    use http::header::{ACCEPT, CACHE_CONTROL, CONTENT_TYPE};
    use http::{HeaderMap, Request, StatusCode};
    use pb::EventKind;
    use serde_json::{json, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpSocket, TcpStream};
    use tokio::sync::watch;

    use super::*;
    use crate::node_state::NodeState;
    use crate::server::{self, HttpLimits};
    use crate::testing::{
        self, event, FakeEvents, RunningChain, SseClient, SseEvent, SseParser, WITHIN,
    };

    /// Sepolia: 32 slots per epoch, Fulu at epoch 272640, Gloas at 353024.
    const SLOTS: u64 = 32;
    const FULU_EPOCH: u64 = 272_640;
    const GLOAS_EPOCH: u64 = 353_024;
    const FULU_SLOT: u64 = FULU_EPOCH * SLOTS + 3;
    const GLOAS_SLOT: u64 = GLOAS_EPOCH * SLOTS + 3;

    const ALL: &str = "topics=head,head_v2,block,finalized_checkpoint,chain_reorg";
    const ALL_NAMES: [&str; 5] = [
        "head",
        "head_v2",
        "block",
        "finalized_checkpoint",
        "chain_reorg",
    ];

    /// 32 bytes of `n`, as the beacon APIs write them.
    fn hex(n: u8) -> String {
        format!("0x{}", format!("{n:02x}").repeat(32))
    }

    fn forks() -> Forks {
        Forks {
            schedule: *testing::sepolia().fork_schedule(),
            slots_per_epoch: SLOTS,
        }
    }

    /// A HEAD frame as cl-chain's `events.rs` writes it.
    fn head(seq: u64, slot: u64, payload_status: &str) -> pb::SubscribeResponseBody {
        let data = json!({
            "slot": slot.to_string(),
            "block": hex(1),
            "state": hex(2),
            "epoch_transition": true,
            "previous_duty_dependent_root": hex(3),
            "current_duty_dependent_root": hex(4),
            "execution_optimistic": true,
            "payload_status": payload_status,
        });
        event(seq, EventKind::Head, slot, &data)
    }

    /// A BLOCK frame; `bid` is the Gloas `(builder_index, block_hash byte)`.
    fn block(seq: u64, slot: u64, bid: Option<(u64, u8)>) -> pb::SubscribeResponseBody {
        let mut data = json!({
            "slot": slot.to_string(),
            "block": hex(5),
            "execution_optimistic": false,
        });
        if let Some((builder_index, hash)) = bid {
            data["builder_index"] = json!(builder_index.to_string());
            data["block_hash"] = json!(hex(hash));
        }
        event(seq, EventKind::Block, slot, &data)
    }

    fn finalized_data(epoch: u64) -> Value {
        json!({
            "block": hex(7),
            "state": hex(8),
            "epoch": epoch.to_string(),
            "execution_optimistic": false,
        })
    }

    fn finalized(seq: u64, epoch: u64) -> pb::SubscribeResponseBody {
        let data = finalized_data(epoch);
        event(seq, EventKind::FinalizedCheckpoint, epoch * SLOTS, &data)
    }

    fn reorg_data(slot: u64, depth: u64) -> Value {
        json!({
            "slot": slot.to_string(),
            "depth": depth.to_string(),
            "old_head_block": hex(9),
            "new_head_block": hex(10),
            "old_head_state": hex(11),
            "new_head_state": hex(12),
            "epoch": (slot / SLOTS).to_string(),
            "execution_optimistic": false,
        })
    }

    fn reorg(seq: u64, slot: u64, depth: u64) -> pb::SubscribeResponseBody {
        event(seq, EventKind::ChainReorg, slot, &reorg_data(slot, depth))
    }

    fn topics(query: &str) -> Topics {
        Topics::parse(Some(query)).unwrap()
    }

    /// The events a connection on `query`'s topics sends of `body`.
    fn sse(body: &pb::SubscribeResponseBody, query: &str) -> Vec<SseEvent> {
        let rendered = render(body, &forks())
            .unwrap()
            .expect("an event this server streams");
        rendered
            .chunk(topics(query))
            .map_or_else(Vec::new, |chunk| {
                assert!(chunk.ends_with(b"\n\n"), "{chunk:?}");
                assert!(!chunk.contains(&b'\r'), "{chunk:?}");
                let events = SseParser::default().push(&chunk);
                // One `event` and one `data` line each.
                assert_eq!(chunk.split(|&b| b == b'\n').count(), 3 * events.len() + 1);
                events
            })
    }

    fn names(events: &[SseEvent]) -> Vec<&str> {
        events.iter().map(|e| e.event.as_str()).collect()
    }

    /// The beacon-APIs error body with `code`, its message holding `needle`.
    fn assert_error(status: StatusCode, headers: &HeaderMap, body: &[u8], code: u16, needle: &str) {
        assert_eq!(status.as_u16(), code, "{}", String::from_utf8_lossy(body));
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let body = testing::json(body);
        assert_eq!(body.as_object().unwrap().len(), 2, "{body}");
        assert_eq!(body["code"], code);
        let message = body["message"].as_str().unwrap();
        assert!(!message.is_empty() && message.contains(needle), "{message}");
    }

    fn spec() -> Value {
        let spec: Value = serde_json::from_str(beacon_api_types::EVENTSTREAM_FIXTURE).unwrap();
        assert_eq!(
            spec["source"]["commit"],
            beacon_api_types::BEACON_APIS_COMMIT
        );
        spec
    }

    /// Unknown topics, the topics of the beacon APIs this server does not stream yet, and no
    /// topic at all: 400 with the beacon-APIs error body, before the hub is asked (it has no
    /// subscription here, so a request that passes answers 503).
    #[tokio::test]
    async fn unknown_topic_400() {
        let app = testing::router(testing::api_state(NodeState::new(testing::clock())));
        let spec = spec();
        let enumerated: Vec<&str> = spec["topics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        let served: Vec<&str> = Topic::ALL.iter().map(|t| t.name()).collect();
        assert_eq!(served, ALL_NAMES);
        assert!(served.iter().all(|t| enumerated.contains(t)));
        let mut refused: Vec<String> = [
            "weather_forecast",
            "HEAD",
            "head_v3",
            "payload_attestation",
            "execution_payload_envelope",
        ]
        .map(String::from)
        .to_vec();
        refused.extend(
            enumerated
                .iter()
                .filter(|t| !served.contains(t))
                .map(|t| (*t).to_owned()),
        );
        for later in [
            "execution_payload",
            "payload_attestation_message",
            "block_gossip",
        ] {
            assert!(refused.iter().any(|t| t == later), "{later}");
        }
        for topic in &refused {
            for query in [
                format!("topics={topic}"),
                format!("topics=head,{topic}"),
                format!("topics=block&topics={topic}"),
            ] {
                let (status, headers, body) =
                    testing::get(&app, &format!("{EVENTS_PATH}?{query}")).await;
                assert_error(status, &headers, &body, 400, topic);
            }
        }
        for query in [
            "",
            "?",
            "?topics=",
            "?topics=,",
            "?topics=head,",
            "?topics=,head",
            "?topics=head&topics=",
            "?topic=head",
            "?topics=%20",
            "?topics=head%20",
        ] {
            let (status, headers, body) =
                testing::get(&app, &format!("{EVENTS_PATH}{query}")).await;
            assert_error(status, &headers, &body, 400, "");
        }
        // Served topics pass, named once or twice, repeated or comma-separated.
        for query in [
            "topics=head",
            "topics=head_v2",
            ALL,
            "topics=head&topics=head",
            "topics=finalized_checkpoint&topics=chain_reorg&other=1",
        ] {
            let (status, headers, body) =
                testing::get(&app, &format!("{EVENTS_PATH}?{query}")).await;
            assert_error(status, &headers, &body, 503, "");
        }
        let set = topics("topics=head,block&topics=chain_reorg");
        for (topic, has) in Topic::ALL.into_iter().zip([true, false, true, false, true]) {
            assert_eq!(set.contains(topic), has, "{topic:?}");
        }
    }

    /// Each HEAD frame is `head` (the 01e99a6 schema, without `payload_status`) and then
    /// `head_v2` (`version`, and `payload_status` with the v2 names of the dependent roots).
    #[test]
    fn head_v2_payload_status() {
        let v1 = |slot: u64| {
            json!({
                "slot": slot.to_string(),
                "block": hex(1),
                "state": hex(2),
                "epoch_transition": true,
                "previous_duty_dependent_root": hex(3),
                "current_duty_dependent_root": hex(4),
                "execution_optimistic": true,
            })
        };
        let v2 = |version: &str, payload_status: &str, slot: u64| {
            json!({
                "version": version,
                "data": {
                    "slot": slot.to_string(),
                    "block": hex(1),
                    "state": hex(2),
                    "payload_status": payload_status,
                    "epoch_transition": true,
                    "current_epoch_dependent_root": hex(3),
                    "next_epoch_dependent_root": hex(4),
                    "execution_optimistic": true,
                },
            })
        };
        let both = sse(&head(1, GLOAS_SLOT, "empty"), "topics=head,head_v2");
        assert_eq!(names(&both), ["head", "head_v2"]);
        assert_eq!(both[0].json(), v1(GLOAS_SLOT));
        assert_eq!(both[1].json(), v2("gloas", "empty", GLOAS_SLOT));
        // Head first, however the topics were named.
        let reversed = sse(&head(1, GLOAS_SLOT, "empty"), "topics=head_v2&topics=head");
        assert_eq!(names(&reversed), ["head", "head_v2"]);
        // The payload turning full, on each topic alone. The hub then drops `head`.
        let only_v1 = sse(&head(2, GLOAS_SLOT, "full"), "topics=head");
        assert_eq!(names(&only_v1), ["head"]);
        assert_eq!(only_v1[0].json(), v1(GLOAS_SLOT));
        let only_v2 = sse(&head(2, GLOAS_SLOT, "full"), "topics=head_v2");
        assert_eq!(names(&only_v2), ["head_v2"]);
        assert_eq!(only_v2[0].json(), v2("gloas", "full", GLOAS_SLOT));
        // Not asked for.
        let others = "topics=block,finalized_checkpoint,chain_reorg";
        assert!(sse(&head(3, GLOAS_SLOT, "full"), others).is_empty());
        // A Fulu head names fulu (its payload is full).
        let fulu = sse(&head(4, FULU_SLOT, "full"), "topics=head,head_v2");
        assert_eq!(fulu[1].json(), v2("fulu", "full", FULU_SLOT));
        // Before Fulu there is no fork to name: head only.
        let early = sse(
            &head(5, FULU_EPOCH * SLOTS - 1, "full"),
            "topics=head,head_v2",
        );
        assert_eq!(names(&early), ["head"]);
        assert_eq!(early[0].json(), v1(FULU_EPOCH * SLOTS - 1));
    }

    /// `block` carries the Gloas bid's `builder_index` and `block_hash`; a Fulu block has none.
    #[test]
    fn block_gloas_fields() {
        let gloas = sse(&block(1, GLOAS_SLOT, Some((42, 0xab))), "topics=block");
        assert_eq!(names(&gloas), ["block"]);
        assert_eq!(
            gloas[0].json(),
            json!({
                "slot": GLOAS_SLOT.to_string(),
                "block": hex(5),
                "execution_optimistic": false,
                "builder_index": "42",
                "block_hash": hex(0xab),
            })
        );
        // BUILDER_INDEX_SELF_BUILD, quoted.
        let own = sse(
            &block(2, GLOAS_SLOT, Some((u64::MAX, 0xcd))),
            "topics=block",
        );
        assert_eq!(own[0].json()["builder_index"], "18446744073709551615");
        let fulu = sse(&block(3, FULU_SLOT, None), "topics=block");
        assert_eq!(
            fulu[0].json(),
            json!({"slot": FULU_SLOT.to_string(), "block": hex(5), "execution_optimistic": false})
        );
        let others = "topics=head,head_v2,finalized_checkpoint,chain_reorg";
        assert!(sse(&block(4, GLOAS_SLOT, Some((1, 1))), others).is_empty());
    }

    /// A JSON value's shape as the beacon APIs fix it: `uint64` for a quoted decimal, `hexN`
    /// for `0x` and N lowercase hex digits, keys sorted.
    fn shape(value: &Value) -> String {
        let lower_hex = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        match value {
            Value::Bool(_) => "bool".into(),
            Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                "uint64".into()
            }
            Value::String(s) if s.strip_prefix("0x").is_some_and(lower_hex) => {
                format!("hex{}", s.len() - 2)
            }
            Value::String(_) => "string".into(),
            Value::Object(map) => {
                let mut fields: Vec<String> = map
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", shape(v)))
                    .collect();
                fields.sort();
                format!("{{{}}}", fields.join(", "))
            }
            other => panic!("not in an eventstream example: {other}"),
        }
    }

    /// Every event this server streams has the shape of its `01e99a6` example: the same fields,
    /// integers as quoted decimals, roots and hashes as `0x` hex. Data that breaks those rules
    /// is not streamed.
    #[test]
    fn finalized_and_reorg_schemas() {
        let spec = spec();
        let examples = &spec["examples"];
        assert_eq!(
            shape(&examples["finalized_checkpoint"]),
            "{block: hex64, epoch: uint64, execution_optimistic: bool, state: hex64}"
        );
        assert_eq!(
            shape(&examples["chain_reorg"]),
            "{depth: uint64, epoch: uint64, execution_optimistic: bool, new_head_block: hex64, \
             new_head_state: hex64, old_head_block: hex64, old_head_state: hex64, slot: uint64}"
        );
        let finalized_events = sse(&finalized(1, 9), "topics=finalized_checkpoint");
        assert_eq!(names(&finalized_events), ["finalized_checkpoint"]);
        assert_eq!(finalized_events[0].json(), finalized_data(9));
        let reorg_events = sse(&reorg(2, GLOAS_SLOT, 3), "topics=chain_reorg");
        assert_eq!(names(&reorg_events), ["chain_reorg"]);
        assert_eq!(reorg_events[0].json(), reorg_data(GLOAS_SLOT, 3));
        let cases = [
            (head(1, GLOAS_SLOT, "empty"), "head"),
            (head(1, GLOAS_SLOT, "empty"), "head_v2"),
            (block(2, GLOAS_SLOT, Some((42, 0xab))), "block"),
            (finalized(3, 9), "finalized_checkpoint"),
            (reorg(4, GLOAS_SLOT, 3), "chain_reorg"),
        ];
        for (body, topic) in cases {
            let events = sse(&body, &format!("topics={topic}"));
            assert_eq!(names(&events), [topic]);
            assert_eq!(shape(&events[0].json()), shape(&examples[topic]), "{topic}");
        }
        let v2 = &sse(&head(1, GLOAS_SLOT, "empty"), "topics=head_v2")[0].json();
        assert_eq!(v2["version"], examples["head_v2"]["version"]);
        assert_eq!(v2["data"]["payload_status"], "empty");
        // Hex in capitals is written in lowercase.
        let mut upper = finalized_data(9);
        upper["block"] = json!(hex(0xab).to_uppercase().replacen("0X", "0x", 1));
        let body = event(1, EventKind::FinalizedCheckpoint, 0, &upper);
        assert_eq!(
            sse(&body, "topics=finalized_checkpoint")[0].json()["block"],
            hex(0xab)
        );
        // Not streamed: an integer that is not a quoted decimal in u64, a root that is not 0x
        // and 64 hex digits, a missing field, an unknown payload status, data that is not JSON.
        let mut bad = Vec::new();
        for epoch in [
            json!(9),
            json!("-1"),
            json!("+9"),
            json!(""),
            json!("18446744073709551616"),
        ] {
            let mut data = finalized_data(9);
            data["epoch"] = epoch;
            bad.push((EventKind::FinalizedCheckpoint, data));
        }
        for root in [
            "0x1234".to_owned(),
            format!("0x{}", "zz".repeat(32)),
            "11".repeat(32),
            format!("0X{}", "11".repeat(32)),
            format!("0x{}", "11".repeat(33)),
        ] {
            let mut data = finalized_data(9);
            data["state"] = json!(root);
            bad.push((EventKind::FinalizedCheckpoint, data));
        }
        let mut no_epoch = finalized_data(9);
        no_epoch.as_object_mut().unwrap().remove("epoch");
        bad.push((EventKind::FinalizedCheckpoint, no_epoch));
        let mut depth = reorg_data(GLOAS_SLOT, 3);
        depth["depth"] = json!(3);
        bad.push((EventKind::ChainReorg, depth));
        let mut status = testing::json(&head(1, GLOAS_SLOT, "empty").data_json);
        status["payload_status"] = json!("withheld");
        bad.push((EventKind::Head, status));
        let mut builder = testing::json(&block(1, GLOAS_SLOT, Some((1, 1))).data_json);
        builder["builder_index"] = json!(1);
        bad.push((EventKind::Block, builder));
        for (kind, data) in bad {
            let body = event(1, kind, 0, &data);
            assert!(render(&body, &forks()).is_err(), "{kind:?} {data}");
        }
        let mut not_json = finalized(1, 9);
        not_json.data_json = b"{\"block\":".to_vec();
        assert!(render(&not_json, &forks()).is_err());
        // A kind this server does not stream renders to nothing.
        for kind in [5, 6, 7, 8, 99] {
            let mut body = finalized(1, 9);
            body.kind = kind;
            assert!(render(&body, &forks()).unwrap().is_none(), "{kind}");
        }
    }

    /// The SSE parser of the test client: comments, CRLF, several data lines, a default event
    /// type, an event split anywhere, and the text this server writes.
    #[test]
    fn sse_parser_reads_event_streams() {
        let text = ": a comment\r\nevent: head\r\ndata: {\"a\":1}\r\n\r\n\
                    data:one\ndata: two\nid: 7\nretry: 10\n\n\
                    event: empty\n\n\
                    event: block\ndata\n\n";
        let expected = vec![
            SseEvent {
                event: "head".into(),
                data: "{\"a\":1}".into(),
            },
            SseEvent {
                event: "message".into(),
                data: "one\ntwo".into(),
            },
            SseEvent {
                event: "block".into(),
                data: String::new(),
            },
        ];
        assert_eq!(SseParser::default().push(text.as_bytes()), expected);
        for split in 1..text.len() {
            let mut parser = SseParser::default();
            let mut events = parser.push(&text.as_bytes()[..split]);
            events.extend(parser.push(&text.as_bytes()[split..]));
            assert_eq!(events, expected, "split at {split}");
        }
    }

    /// The test client reads a `text/event-stream` over hyper, whatever the chunking.
    #[tokio::test]
    async fn sse_client_over_hyper() {
        let parts = [
            "event: he",
            "ad\ndata: {\"slot\":\"1\"}\n",
            "\nevent: block\n",
            "data: 2\n\n",
        ];
        let stream = move || async move {
            let chunks = parts.map(|p| Ok::<_, std::convert::Infallible>(Bytes::from(p)));
            axum::body::Body::from_stream(futures_util::stream::iter(chunks))
        };
        let app = Router::new().route("/stream", get(stream));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_stop, stopped) = watch::channel(false);
        tokio::spawn(server::serve(
            listener,
            app,
            HttpLimits::default(),
            wait(stopped),
        ));
        let mut client = SseClient::connect(addr, "/stream").await;
        assert_eq!(client.status, StatusCode::OK);
        let events = client.take(2).await;
        assert_eq!(names(&events), ["head", "block"]);
        assert_eq!(events[0].json(), json!({"slot": "1"}));
        assert_eq!(events[1].data, "2");
        assert_eq!(client.next().await, None);
    }

    async fn wait(mut stop: watch::Receiver<bool>) {
        let _ = stop.wait_for(|stop| *stop).await;
    }

    /// The Beacon API on a loopback port, its hub following a fake cl-chain on a Unix socket.
    struct Api {
        addr: SocketAddr,
        fake: FakeEvents,
        hub: EventHub,
        stop: watch::Sender<bool>,
        server: tokio::task::JoinHandle<()>,
        follower: tokio::task::JoinHandle<()>,
        _chain: RunningChain,
        _dir: tempfile::TempDir,
    }

    async fn local() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").await.unwrap()
    }

    /// A loopback listener whose connections have a small send buffer, so the server's writes
    /// to a client that does not read block soon.
    fn tight_listener() -> TcpListener {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(16 << 10).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        socket.listen(64).unwrap()
    }

    impl Api {
        /// `queue` events per connection, on `listener`, with a 10 s write timeout; returns
        /// once the hub has subscribed.
        async fn start(queue: usize, listener: TcpListener) -> Self {
            let hub = EventHub::with_limits(queue, DEFAULT_MAX_EVENT_STREAMS);
            Self::with_hub(hub, listener).await
        }

        /// [`Self::start`] with `hub`.
        async fn with_hub(hub: EventHub, listener: TcpListener) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let socket = dir.path().join("chain.sock");
            let fake = FakeEvents::new();
            let chain = fake.serve_uds(&socket);
            let channel = ipc::uds::connect_path(&socket, ipc::peercred::effective_uid())
                .await
                .unwrap();
            let (stop, stopped) = watch::channel(false);
            let client = EventsServiceClient::new(channel);
            let follower = tokio::spawn(hub.clone().follow(
                client,
                testing::link(),
                wait(stopped.clone()),
            ));
            let state = ApiState {
                events: hub.clone(),
                ..testing::api_state(NodeState::new(testing::clock()))
            };
            let limits = HttpLimits {
                write_timeout: Duration::from_secs(10),
                ..HttpLimits::default()
            };
            let app = server::router(state, limits.request_timeout);
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(server::serve(listener, app, limits, wait(stopped)));
            let api = Self {
                addr,
                fake,
                hub,
                stop,
                server,
                follower,
                _chain: chain,
                _dir: dir,
            };
            api.until_live().await;
            api
        }

        async fn until_live(&self) {
            let start = Instant::now();
            while !self.hub.is_live() {
                assert!(start.elapsed() < WITHIN, "the hub never subscribed");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        /// A stream on `query`'s topics: 200, `text/event-stream`, not cached.
        async fn client(&self, query: &str) -> SseClient {
            let client = SseClient::connect(self.addr, &format!("{EVENTS_PATH}?{query}")).await;
            assert_eq!(client.status, StatusCode::OK, "{query}");
            assert_eq!(client.headers[CONTENT_TYPE], "text/event-stream");
            assert_eq!(client.headers[CACHE_CONTROL], "no-cache");
            client
        }
    }

    /// Clients on different topics share the hub's one `Subscribe` (every v1 kind), and each
    /// gets exactly its topics.
    #[tokio::test]
    async fn fanout_single_upstream() {
        let api = Api::start(CLIENT_QUEUE_EVENTS, local().await).await;
        let sets = [
            ("topics=head", vec!["head"]),
            ("topics=head_v2", vec!["head_v2"]),
            ("topics=block", vec!["block"]),
            (
                "topics=finalized_checkpoint,chain_reorg",
                vec!["finalized_checkpoint", "chain_reorg"],
            ),
            (ALL, ALL_NAMES.to_vec()),
            (ALL, ALL_NAMES.to_vec()),
            (ALL, ALL_NAMES.to_vec()),
            (
                "topics=chain_reorg&topics=head",
                vec!["head", "chain_reorg"],
            ),
        ];
        let mut clients = Vec::new();
        for (query, _) in &sets {
            clients.push(api.client(query).await);
        }
        api.fake.push(head(1, GLOAS_SLOT, "empty"));
        api.fake.push(block(2, GLOAS_SLOT, Some((42, 0xab))));
        api.fake.push(finalized(3, GLOAS_EPOCH));
        api.fake.push(reorg(4, GLOAS_SLOT, 1));
        for (client, (query, expected)) in clients.iter_mut().zip(&sets) {
            let events = client.take(expected.len()).await;
            assert_eq!(&names(&events), expected, "{query}");
            let extra = client.next_within(Duration::from_millis(100)).await;
            assert!(extra.is_err(), "{query}: {extra:?}");
        }
        assert_eq!(api.fake.subscribes(), 1);
        let kinds = [
            EventKind::Head,
            EventKind::Block,
            EventKind::FinalizedCheckpoint,
            EventKind::ChainReorg,
        ];
        assert_eq!(api.fake.kinds(), kinds.map(|k| k as i32));
    }

    /// The key of an event's data: its slot, or a checkpoint's epoch.
    fn key(event: &SseEvent) -> (String, u64) {
        let data = event.json();
        let data = if event.event == "head_v2" {
            &data["data"]
        } else {
            &data
        };
        let key = data
            .get("slot")
            .or_else(|| data.get("epoch"))
            .and_then(Value::as_str)
            .unwrap();
        (event.event.clone(), key.parse().unwrap())
    }

    /// Each connection gets its events in the order cl-chain sent them, `head` before
    /// `head_v2`.
    #[tokio::test]
    async fn per_connection_order() {
        let api = Api::start(CLIENT_QUEUE_EVENTS, local().await).await;
        let mut all = api.client(ALL).await;
        let mut blocks = api.client("topics=block").await;
        let mut heads = api.client("topics=head_v2,head").await;
        for round in 0..100 {
            let (seq, slot, epoch) = (4 * round, GLOAS_SLOT + round, GLOAS_EPOCH + round);
            api.fake.push(head(seq + 1, slot, "empty"));
            api.fake.push(block(seq + 2, slot, Some((round, 1))));
            api.fake.push(finalized(seq + 3, epoch));
            api.fake.push(reorg(seq + 4, slot, round));
            let expected = [
                ("head", slot),
                ("head_v2", slot),
                ("block", slot),
                ("finalized_checkpoint", epoch),
                ("chain_reorg", slot),
            ];
            let got: Vec<_> = all.take(5).await.iter().map(key).collect();
            let expected: Vec<_> = expected
                .iter()
                .map(|(n, k)| ((*n).to_owned(), *k))
                .collect();
            assert_eq!(got, expected, "round {round}");
            assert_eq!(key(&blocks.take(1).await[0]), ("block".into(), slot));
            let got: Vec<_> = heads.take(2).await.iter().map(key).collect();
            assert_eq!(got, expected[..2], "round {round}");
        }
    }

    /// A client that does not read falls behind: once it is more than the queue behind, its
    /// stream ends (it gets, in order, what it was sent before, then the end). The client that
    /// reads, and the subscription, are not affected.
    #[tokio::test]
    async fn slow_client_evicted() {
        const QUEUE: usize = 8;
        const EVENTS: u64 = 2000;
        let api = Api::start(QUEUE, tight_listener()).await;
        let mut fast = api.client("topics=block").await;
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4 << 10).unwrap();
        let stream = socket.connect(api.addr).await.unwrap();
        let target = format!("{EVENTS_PATH}?topics=block");
        let mut slow = SseClient::over(stream, &target).await;
        assert_eq!(slow.status, StatusCode::OK);
        for i in 0..EVENTS {
            api.fake.push(block(i + 1, GLOAS_SLOT + i, None));
            let event = fast.next().await.expect("the reading client stays open");
            assert_eq!(key(&event), ("block".into(), GLOAS_SLOT + i));
        }
        let mut got = Vec::new();
        while let Some(event) = slow.next().await {
            got.push(key(&event).1 - GLOAS_SLOT);
        }
        assert!(!got.is_empty(), "nothing reached the slow client");
        assert!(
            (got.len() as u64) < EVENTS - QUEUE as u64,
            "the slow client got {} of {EVENTS}",
            got.len()
        );
        assert_eq!(got, (0..got.len() as u64).collect::<Vec<_>>());
        // The others go on, on the same subscription.
        api.fake.push(block(EVENTS + 1, GLOAS_SLOT + EVENTS, None));
        assert_eq!(key(&fast.next().await.unwrap()).1, GLOAS_SLOT + EVENTS);
        let mut late = api.client("topics=block").await;
        api.fake
            .push(block(EVENTS + 2, GLOAS_SLOT + EVENTS + 1, None));
        assert_eq!(key(&late.next().await.unwrap()).1, GLOAS_SLOT + EVENTS + 1);
        assert_eq!(api.fake.subscribes(), 1);
    }

    /// Shutdown ends every open stream, so the server's drain does not wait on them.
    #[tokio::test]
    async fn shutdown_ends_open_streams() {
        let api = Api::start(CLIENT_QUEUE_EVENTS, local().await).await;
        let mut clients = Vec::new();
        for query in [ALL, "topics=head", "topics=chain_reorg"] {
            clients.push(api.client(query).await);
        }
        api.fake.push(head(1, GLOAS_SLOT, "empty"));
        assert_eq!(names(&clients[0].take(2).await), ["head", "head_v2"]);
        assert_eq!(names(&clients[1].take(1).await), ["head"]);
        let start = Instant::now();
        api.stop.send_replace(true);
        for client in &mut clients {
            assert_eq!(client.next().await, None);
        }
        tokio::time::timeout(WITHIN, api.server)
            .await
            .expect("serve returns")
            .unwrap();
        tokio::time::timeout(WITHIN, api.follower)
            .await
            .expect("the hub stops")
            .unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert!(!api.hub.is_live());
    }

    /// cl-chain's stream ends: every open stream ends with it (nothing is replayed), new ones
    /// answer 503 until the hub has subscribed again, then are served.
    #[tokio::test]
    async fn upstream_loss_ends_streams() {
        let api = Api::start(CLIENT_QUEUE_EVENTS, local().await).await;
        let mut client = api.client(ALL).await;
        api.fake.push(block(1, GLOAS_SLOT, None));
        assert_eq!(names(&client.take(1).await), ["block"]);
        assert_eq!(api.hub.last_seq(), 1);
        api.fake.end_streams();
        assert_eq!(client.next().await, None);
        assert_eq!(api.hub.last_seq(), 1, "a lost subscription keeps it");
        let start = Instant::now();
        let mut refused = 0;
        let mut again = loop {
            let target = format!("{EVENTS_PATH}?{ALL}");
            let client = SseClient::connect(api.addr, &target).await;
            if client.status == StatusCode::OK {
                break client;
            }
            let (status, headers) = (client.status, client.headers.clone());
            assert_error(status, &headers, &client.bytes().await, 503, "");
            refused += 1;
            assert!(start.elapsed() < WITHIN, "the hub never subscribed again");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(refused > 0);
        assert!(
            start.elapsed() >= UPSTREAM_RETRY / 2,
            "{:?}",
            start.elapsed()
        );
        assert_eq!(api.fake.subscribes(), 2);
        api.fake.push(block(2, GLOAS_SLOT + 1, None));
        assert_eq!(
            key(&again.take(1).await[0]),
            ("block".into(), GLOAS_SLOT + 1)
        );
    }

    /// Frames are checked: a kind this server does not stream is skipped, and so is a jump of
    /// `seq`. A `seq` that does not rise, `EVENT_KIND_UNSPECIFIED` or data that does not parse
    /// breaks the contract, which ends the subscription and every stream.
    #[tokio::test]
    async fn upstream_frames_checked() {
        let api = Api::start(CLIENT_QUEUE_EVENTS, local().await).await;
        let mut unspecified = block(10, GLOAS_SLOT, None);
        unspecified.kind = EventKind::Unspecified as i32;
        let mut bad = block(10, GLOAS_SLOT, None);
        bad.data_json = b"{\"slot\": 1}".to_vec();
        let breaks = [block(9, GLOAS_SLOT + 4, None), unspecified, bad];
        for (i, frame) in breaks.into_iter().enumerate() {
            api.until_live().await;
            let mut client = api.client(ALL).await;
            let mut later = block(2, GLOAS_SLOT, None);
            later.kind = EventKind::ExecutionPayload as i32;
            api.fake.push(later);
            api.fake.push(block(9, GLOAS_SLOT + 3, None));
            assert_eq!(
                key(&client.take(1).await[0]),
                ("block".into(), GLOAS_SLOT + 3)
            );
            api.fake.push(frame);
            assert_eq!(client.next().await, None, "frame {i}");
            assert_eq!(api.fake.subscribes(), i + 1);
        }
    }

    /// `data_json` may have 64 KiB, and one byte more is refused before it is parsed. A refused
    /// value does not go whole into the error.
    #[test]
    fn data_json_is_bounded() {
        let mut body = finalized(1, 9);
        body.data_json.resize(64 * 1024, b' ');
        assert!(render(&body, &forks()).unwrap().is_some());
        body.data_json.push(b' ');
        let error = render(&body, &forks()).unwrap_err();
        assert!(error.contains("65537"), "{error}");
        let mut data = finalized_data(9);
        data["execution_optimistic"] = json!("x".repeat(60_000));
        let body = event(1, EventKind::FinalizedCheckpoint, 0, &data);
        let error = render(&body, &forks()).unwrap_err();
        assert!(error.starts_with("finalized_checkpoint data: "), "{error}");
        assert!(error.len() < 300, "{} bytes", error.len());
    }

    /// The head block's payload turns full: `head_v2` again, but `head` only if its data has
    /// something new other than `epoch_transition`.
    #[tokio::test]
    async fn a_repeated_head_is_head_v2_only() {
        let with = |seq, payload_status, field: &str, value: Value| {
            let mut body = head(seq, GLOAS_SLOT, payload_status);
            let mut data = testing::json(&body.data_json);
            data[field] = value;
            body.data_json = serde_json::to_vec(&data).unwrap();
            body
        };
        let frames = [
            // `epoch_transition` is true here.
            (head(1, GLOAS_SLOT, "empty"), true),
            (with(2, "full", "epoch_transition", json!(false)), false),
            // A re-org to another block of the same slot.
            (with(3, "empty", "block", json!(hex(6))), true),
            (with(4, "full", "block", json!(hex(6))), false),
            (head(5, GLOAS_SLOT, "empty"), true),
            (with(6, "full", "execution_optimistic", json!(false)), true),
            (head(7, GLOAS_SLOT + 1, "empty"), true),
        ];
        let api = Api::start(CLIENT_QUEUE_EVENTS, local().await).await;
        let mut client = api.client("topics=head,head_v2").await;
        for (frame, has_head) in frames {
            let seq = frame.seq;
            api.fake.push(frame);
            if has_head {
                assert_eq!(client.next().await.unwrap().event, "head", "seq {seq}");
            }
            assert_eq!(client.next().await.unwrap().event, "head_v2", "seq {seq}");
        }
    }

    /// A reader whose queue stays full past the deadline is closed. A reader
    /// that keeps up stays open. Time is paused, so the deadline does not wait
    /// on the wall clock.
    #[tokio::test(start_paused = true)]
    async fn slow_reader_evicted() {
        const QUEUE: usize = 2;
        let hub = EventHub::with_limits(QUEUE, 4);
        let (sender, _) = broadcast::channel(QUEUE);
        *hub.live() = Some(sender.clone());
        let state = ApiState {
            events: hub.clone(),
            ..testing::api_state(NodeState::new(testing::clock()))
        };
        let uri = Uri::from_static("/eth/v1/events?topics=block");
        let slow = events(State(state.clone()), HeaderMap::new(), uri.clone())
            .await
            .expect("the slow reader takes a place");
        let fast = events(State(state), HeaderMap::new(), uri)
            .await
            .expect("the reading client takes a place");
        let mut fast_body = fast.into_body().into_data_stream();
        let send = |seq: u64, slot: u64| {
            let event = render(&block(seq, slot, None), &forks()).unwrap().unwrap();
            sender.send(Arc::new(event)).unwrap();
        };
        send(1, GLOAS_SLOT);
        send(2, GLOAS_SLOT + 1);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            names(&SseParser::default().push(&fast_body.next().await.unwrap().unwrap())),
            ["block"],
            "the reading client must receive the first event"
        );
        tokio::time::sleep(crate::limits::slow_reader_deadline() + Duration::from_millis(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let mut slow_body = slow.into_body().into_data_stream();
        // Eviction drops the sender. Events already queued may still be read,
        // then the stream ends.
        let mut queued = 0;
        loop {
            let next = tokio::time::timeout(Duration::from_secs(1), slow_body.next()).await;
            match next {
                Ok(None) => break,
                Ok(Some(Ok(_))) => {
                    queued += 1;
                    assert!(
                        queued <= QUEUE,
                        "the slow reader must not receive events after eviction"
                    );
                }
                other => panic!(
                    "a reader whose queue stays full past the deadline must be closed, got {other:?}"
                ),
            }
        }
        send(3, GLOAS_SLOT + 2);
        assert_eq!(
            names(&SseParser::default().push(&fast_body.next().await.unwrap().unwrap())),
            ["block"],
            "the reading client must stay open after the slow reader is closed"
        );
    }

    /// With the cap's streams open, one more answers 503 and the other routes are served. A
    /// stream whose client leaves frees its place, also without an event.
    #[tokio::test]
    async fn max_connections() {
        let hub = EventHub::with_limits(CLIENT_QUEUE_EVENTS, 2);
        let api = Api::with_hub(hub, local().await).await;
        let mut first = api.client("topics=chain_reorg").await;
        let second = api.client("topics=chain_reorg").await;
        let target = format!("{EVENTS_PATH}?{ALL}");
        let over = SseClient::connect(api.addr, &target).await;
        let (status, headers) = (over.status, over.headers.clone());
        assert_error(status, &headers, &over.bytes().await, 503, "Too many");
        let mut rest = TcpStream::connect(api.addr).await.unwrap();
        rest.write_all(
            b"GET /eth/v1/node/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut version = String::new();
        tokio::time::timeout(WITHIN, rest.read_to_string(&mut version))
            .await
            .expect("a whole response in time")
            .unwrap();
        assert!(version.starts_with("HTTP/1.1 200 "), "{version}");

        drop(second);
        let start = Instant::now();
        let mut third = loop {
            let client = SseClient::connect(api.addr, &target).await;
            if client.status == StatusCode::OK {
                break client;
            }
            assert!(start.elapsed() < WITHIN, "the place was never freed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        api.fake.push(reorg(1, GLOAS_SLOT, 1));
        assert_eq!(names(&first.take(1).await), ["chain_reorg"]);
        assert_eq!(names(&third.take(1).await), ["chain_reorg"]);
    }

    /// Dropping an SSE client must end `forward` at once. The hub must not keep
    /// the broadcast receiver until a later upstream event arrives.
    #[tokio::test]
    async fn disconnect_exits_forward() {
        let hub = EventHub::with_limits(CLIENT_QUEUE_EVENTS, 2);
        let (sender, _) = broadcast::channel(8);
        *hub.live() = Some(sender.clone());
        let (mut rx, place) = hub.attach().expect("a live hub must attach one stream");
        let event = render(&block(1, GLOAS_SLOT, None), &forks())
            .unwrap()
            .expect("a block frame must render");
        sender
            .send(Arc::new(event))
            .expect("the attached stream must receive the first event");
        let got = tokio::time::timeout(WITHIN, rx.recv())
            .await
            .expect("the attached stream must receive the first event in time")
            .expect("the queue must still be open");
        assert!(
            got.chunk(topics("topics=block")).is_some(),
            "the attached stream must receive the block event"
        );
        assert_eq!(
            sender.receiver_count(),
            1,
            "attach must keep one broadcast receiver while the client is open"
        );
        drop(rx);
        drop(place);
        let start = Instant::now();
        while sender.receiver_count() != 0 {
            assert!(
                start.elapsed() < WITHIN,
                "dropping the client must end forward without a later upstream event"
            );
            tokio::task::yield_now().await;
        }
        assert_eq!(
            sender.receiver_count(),
            0,
            "a dropped client must free the broadcast receiver without an upstream event"
        );
        assert!(
            sender
                .send(Arc::new(
                    render(&block(2, GLOAS_SLOT + 1, None), &forks())
                        .unwrap()
                        .expect("a block frame must render")
                ))
                .is_err(),
            "no broadcast receiver must remain after the client drops"
        );
    }

    /// A stream that has sent nothing for [`KEEP_ALIVE`] sends a comment, which is no event.
    /// Events of other topics do not put it off. A stream holds its place until its body drops.
    #[tokio::test(start_paused = true)]
    async fn quiet_streams_are_kept_alive() {
        let hub = EventHub::with_limits(CLIENT_QUEUE_EVENTS, 1);
        let (sender, _) = broadcast::channel(8);
        *hub.live() = Some(sender.clone());
        let state = ApiState {
            events: hub.clone(),
            ..testing::api_state(NodeState::new(testing::clock()))
        };
        let uri = Uri::from_static("/eth/v1/events?topics=head");
        let response = events(State(state), HeaderMap::new(), uri).await.unwrap();
        assert_eq!(hub.inner.places.available_permits(), 0);
        let mut body = response.into_body().into_data_stream();
        let send = |body: &pb::SubscribeResponseBody| {
            let event = render(body, &forks()).unwrap().unwrap();
            sender.send(Arc::new(event)).unwrap();
        };
        let comment = Bytes::from_static(b": keep-alive\n\n");
        assert!(SseParser::default().push(&comment).is_empty());
        // Each case sends a frame after 10 s: one of another topic, then one of this one.
        for (frame, after, is_comment) in [
            (block(1, GLOAS_SLOT, None), KEEP_ALIVE, true),
            (head(2, GLOAS_SLOT, "empty"), Duration::from_secs(10), false),
            (block(3, GLOAS_SLOT, None), KEEP_ALIVE, true),
        ] {
            let start = tokio::time::Instant::now();
            let later = async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                send(&frame);
            };
            let (chunk, ()) = tokio::join!(body.next(), later);
            let took = start.elapsed();
            assert_eq!(chunk.unwrap().unwrap() == comment, is_comment);
            assert!(took >= after, "after {took:?}");
            assert!(took < after + Duration::from_secs(1), "after {took:?}");
        }
        drop(body);
        assert_eq!(hub.inner.places.available_permits(), 1);
    }

    /// A client that does not take `text/event-stream` gets 406, after the check of its topics.
    /// The hub has no subscription here, so a request that passes answers 503.
    #[tokio::test]
    async fn accept_is_checked() {
        let app = testing::router(testing::api_state(NodeState::new(testing::clock())));
        for (accept, topics, code) in [
            (None, "head", 503),
            (Some("text/event-stream"), "head", 503),
            (Some("text/*"), "head", 503),
            (Some("*/*"), "head", 503),
            (
                Some("application/json, text/event-stream;q=0.5"),
                "head",
                503,
            ),
            (Some("application/json"), "head", 406),
            (Some("text/event-stream;q=0, */*"), "head", 406),
            (Some("application/json"), "weather_forecast", 400),
        ] {
            let mut request = Request::get(format!("{EVENTS_PATH}?topics={topics}"));
            if let Some(accept) = accept {
                request = request.header(ACCEPT, accept);
            }
            let request = request.body(Body::empty()).unwrap();
            let (status, headers, body) = testing::request(&app, request).await;
            assert_error(status, &headers, &body, code, "");
        }
    }

    /// The streams over the cap are counted in the log: the first at once, the next ones when the
    /// interval ends, and the rest at shutdown. There is no cl-chain here.
    #[tokio::test(start_paused = true)]
    async fn refused_streams_are_counted_in_the_log() {
        let (log, _logged) = testing::Log::start();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("none.sock");
        let connector = ipc::uds::PeerCheckedConnector::new(&socket, 0);
        let channel = tonic::transport::Endpoint::from_static("http://localhost")
            .connect_with_connector_lazy(connector);
        let hub = EventHub::with_limits(CLIENT_QUEUE_EVENTS, 0);
        let (sender, _) = broadcast::channel(8);
        *hub.live() = Some(sender);
        let (stop, stopped) = watch::channel(false);
        let follower = tokio::spawn(hub.clone().follow(
            EventsServiceClient::new(channel),
            testing::link(),
            wait(stopped),
        ));
        let refuse = || assert!(hub.attach().is_err());
        let counts = |expected: &[&str]| {
            let lines = log.lines("at its stream cap");
            assert_eq!(lines.len(), expected.len(), "{lines:?}");
            for (line, count) in lines.iter().zip(expected) {
                assert!(line.contains(count), "{lines:?}");
            }
        };
        for _ in 0..3 {
            refuse();
        }
        counts(&["refused=1"]);
        tokio::time::sleep(2 * WARN_INTERVAL + Duration::from_secs(1)).await;
        counts(&["refused=1", "refused=2"]);
        // The limit is open again or not, so the last count can be in one line or in two.
        for _ in 0..2 {
            refuse();
        }
        stop.send_replace(true);
        follower.await.unwrap();
        let lines = log.lines("at its stream cap");
        let logged = |line: &String| {
            let (_, count) = line.split_once("refused=").unwrap();
            let digits = count.split(|c: char| !c.is_ascii_digit()).next().unwrap();
            digits.parse::<u64>().unwrap()
        };
        assert_eq!(lines.iter().map(logged).sum::<u64>(), 5, "{lines:?}");
    }

    /// Failures to subscribe back off from 1 s to 5 s. The first one and each other error are
    /// warnings.
    #[test]
    fn subscribe_failures_back_off() {
        let (log, _logged) = testing::Log::start();
        let mut retry = Retry::new();
        let pauses = [1, 2, 4, 5, 5].map(Duration::from_secs);
        for pause in pauses {
            assert_eq!(retry.failed("refused".to_owned()), pause);
        }
        let warnings = || log.lines("cannot subscribe to cl-chain's events");
        assert_eq!(warnings().len(), 1, "{:?}", warnings());
        assert!(warnings()[0].contains("WARN"), "{:?}", warnings());
        assert!(warnings()[0].contains("refused"), "{:?}", warnings());
        retry.failed("no answer".to_owned());
        assert_eq!(warnings().len(), 2, "{:?}", warnings());
    }

    /// A cl-chain that takes the `Subscribe` call and never answers does not hold the hub: the
    /// call ends at the link's hello timeout, and the next one is served.
    #[tokio::test]
    async fn a_subscribe_without_an_answer_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("chain.sock");
        let fake = FakeEvents::new();
        fake.hang_first_subscribe();
        let _chain = fake.serve_uds(&socket);
        let channel = ipc::uds::connect_path(&socket, ipc::peercred::effective_uid())
            .await
            .unwrap();
        let hub = EventHub::new();
        let (_stop, stopped) = watch::channel(false);
        tokio::spawn(hub.clone().follow(
            EventsServiceClient::new(channel),
            testing::link().with_hello_timeout(Duration::from_millis(500)),
            wait(stopped),
        ));
        let start = Instant::now();
        while !hub.is_live() {
            assert!(start.elapsed() < WITHIN, "the hub never subscribed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(fake.subscribes(), 2);
    }
}
