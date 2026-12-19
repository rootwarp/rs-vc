//! Missing execution payload envelopes, fetched by beacon block root.
//!
//! [`EnvelopeFetch`] holds the queue. One request names at most [`MAX_ROOTS`] roots and runs for
//! [`REQUEST_TIME`]. One request is in flight at a time. Each root is asked of at most
//! [`MAX_ATTEMPTS`] peers. At [`MAX_PENDING`] the oldest root that is not in flight is dropped.
//! A checked envelope is ready for [`submit_envelope`], which only calls [`CoreSender::envelope`].
//! That import does not read or write the gossip `seen` set. The context digest is the digest of
//! the queued block's slot. `payload.slot_number` is not that slot.
//!
//! [`disposition`] reads how `RequestPayloadEnvelopesByRoot` ended. A full pool or no free peer
//! is [`Answer::NotSent`]: the attempt is not used, and the roots wait [`RETRY_EVERY`]. An answer
//! that cl-p2p cut at its memory limit keeps its envelopes, and the other roots go out again at
//! once, with no attempt used. One envelope of `MAX_PAYLOAD_SIZE` always fits alone
//! (`cl_p2p::rpc::envelopes`), so no root is given up for its size. A checked envelope stays
//! pending until [`EnvelopeFetch::imported`] or [`EnvelopeFetch::refuse`].
//!
//! # Memory
//!
//! cl-p2p cuts an answer at 32 MiB, which holds 14.7 MiB of SSZ at most. A checked envelope is kept
//! as SSZ, and [`ReadyEnvelope::decode`] makes the decoded form, which can take 21 times that
//! (`consensus_types::caps`): 210 MiB for one of `MAX_PAYLOAD_SIZE`. So decode one, submit it, and
//! only then decode the next.

use super::P2pBlocks;
use crate::core::{CoreSender, Served, SubmitError};
use consensus_types::codec::DecodeError;
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::{Root, Slot};
use consensus_types::EthSpec;
use ethswarm_proto::common::{ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ipc::frame::Inbound;
use ipc::ContractError;
use pb::response_chunk::Result as Item;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::registry::Registry;
use ssz::Decode as _;
use state_transition::Preset;
use std::collections::{HashMap, HashSet, VecDeque};
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tonic::body::Body as RequestBody;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// Roots queued at once. One more drops the oldest that is not in flight.
pub const MAX_PENDING: usize = 256;

/// Peers asked for one root.
pub const MAX_ATTEMPTS: u8 = 3;

/// Roots in one request. `MAX_REQUEST_PAYLOADS`.
pub const MAX_ROOTS: usize = 128;

/// One request. The same span as cl-p2p's response deadline.
pub const REQUEST_TIME: Duration = Duration::from_secs(10);

/// The wait before a request that asked no peer is tried again.
pub const RETRY_EVERY: Duration = Duration::from_millis(500);

/// Imported roots remembered at once. One more drops the oldest.
pub const MAX_FILLED: usize = 256;

/// Bytes counted for one queued root. Dropping it drops these bytes.
const PAD: usize = 64;

/// The most peers named in `PeerTarget.exclude`.
const MAX_EXCLUDED: usize = 128;

/// The bounds of one fetcher.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Roots queued at once.
    pub max_pending: usize,
    /// Peers asked for one root.
    pub max_attempts: u8,
    /// Roots in one request.
    pub max_roots: usize,
    /// The time of one request.
    pub request_time: Duration,
    /// The wait before a request that asked no peer is tried again.
    pub retry_every: Duration,
    /// Imported roots remembered at once.
    pub max_filled: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_pending: MAX_PENDING,
            max_attempts: MAX_ATTEMPTS,
            max_roots: MAX_ROOTS,
            request_time: REQUEST_TIME,
            retry_every: RETRY_EVERY,
            max_filled: MAX_FILLED,
        }
    }
}

/// Why one answer was not imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// `beacon_block_root` was not in the request.
    Unrequested,
    /// The same root came twice.
    Duplicate,
    /// The context digest is not the digest of the queued block's slot.
    WrongContext,
    /// The SSZ is not the envelope it claims, or its root differs.
    Undecoded,
}

/// One response chunk, before it is decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GotEnvelope {
    /// The chunk's context digest.
    pub digest: [u8; 4],
    /// `message.beacon_block_root`, as the chunk names it.
    pub beacon_block_root: Root,
    /// The SSZ of `SignedExecutionPayloadEnvelope`.
    pub ssz: Vec<u8>,
}

/// What a request returned.
#[derive(Debug)]
pub enum Answer {
    /// The peer sent nothing, or the exchange failed after a peer was asked.
    Missed {
        /// The peer, when one was asked.
        peer: Option<String>,
    },
    /// These chunks. A chunk that breaks a rule drops the whole answer.
    Chunks {
        /// The peer that sent them.
        peer: Option<String>,
        /// The chunks, in order.
        chunks: Vec<GotEnvelope>,
        /// cl-p2p ended the answer at its own memory limit. The roots with no chunk are not missed.
        cut: bool,
    },
    /// cl-p2p did not ask a peer, or had no memory for the first chunk. The pool is full, or no peer
    /// was free.
    NotSent,
}

/// Why import did not take an envelope the wire checks had accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseWhy {
    /// The envelope is invalid. The peer is not asked again.
    Invalid,
    /// The core queue is full, or the block's data is not available yet.
    Later,
}

/// A request for [`P2pBlocks::envelopes_by_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeQuery {
    /// The roots, at most [`Limits::max_roots`].
    pub roots: Vec<Root>,
    /// Peers already asked for this batch.
    pub exclude: Vec<String>,
    /// How long the request may run.
    pub time: Duration,
}

/// An envelope the checks accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyEnvelope {
    /// The beacon block it belongs to.
    pub root: Root,
    /// The slot that was queued with that block.
    pub slot: Slot,
    /// The SSZ of `SignedExecutionPayloadEnvelope`.
    pub ssz: Vec<u8>,
}

impl ReadyEnvelope {
    /// The envelope. Decode one at a time (see the module docs).
    ///
    /// # Errors
    ///
    /// The SSZ does not decode. The checks of the answer exclude it.
    pub fn decode<E: EthSpec>(&self) -> Result<SignedExecutionPayloadEnvelope<E>, DecodeError> {
        Ok(SignedExecutionPayloadEnvelope::from_ssz_bytes(&self.ssz)?)
    }
}

/// How cl-p2p ended `RequestPayloadEnvelopesByRoot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// A peer fault. No chunk is kept.
    Fault,
    /// Chunks that arrived are kept. A short answer is this.
    Partial,
    /// The chunks that arrived are kept, and our limit ended the answer before the next one.
    Cut,
    /// Our limit, or no peer was free. The attempt is not used.
    NotSent,
    /// The peer was asked and did not answer.
    Miss,
}

/// The class of a terminal error on `RequestPayloadEnvelopesByRoot`.
///
/// A share that does not fit is [`Disposition::Cut`] after some envelopes, else
/// [`Disposition::NotSent`], as are a full pool and no free peer. `Invalid` and an unspecified code are a peer fault. A short answer
/// keeps its chunks. A deadline is a miss.
#[must_use]
pub fn disposition(code: i32, detail: &str) -> Disposition {
    if detail.contains("does not fit a share") {
        return if detail.contains("envelopes came") {
            Disposition::Cut
        } else {
            Disposition::NotSent
        };
    }
    if code == ErrorCode::Overloaded as i32 || detail.contains("no connected peer") {
        return Disposition::NotSent;
    }
    if code == ErrorCode::Invalid as i32 || code == ErrorCode::Unspecified as i32 {
        return Disposition::Fault;
    }
    if detail.contains("envelopes came") {
        return Disposition::Partial;
    }
    if code == ErrorCode::DeadlineExceeded as i32 {
        return Disposition::Miss;
    }
    Disposition::Miss
}

struct Entry {
    slot: Slot,
    attempts: u8,
    inflight: bool,
    /// The wire checks passed. Import has not answered yet.
    awaiting: bool,
    excluded: Vec<String>,
    /// `None` means the root can be asked now.
    retry_at: Option<Instant>,
    pad: Vec<u8>,
}

struct Flight {
    roots: Vec<Root>,
    until: Instant,
}

/// The pending envelopes.
pub struct EnvelopeFetch<E: EthSpec> {
    limits: Limits,
    digest_at: Arc<dyn Fn(Slot) -> [u8; 4] + Send + Sync>,
    order: VecDeque<Root>,
    pending: HashMap<Root, Entry>,
    flight: Option<Flight>,
    filled: HashSet<Root>,
    filled_order: VecDeque<Root>,
    ready: Vec<ReadyEnvelope>,
    abandoned: Counter,
    _spec: PhantomData<fn() -> E>,
}

impl<E: EthSpec> EnvelopeFetch<E> {
    /// A fetcher. `digest_at` is the fork digest of the epoch of the slot.
    /// `chain_envelope_fetch_abandoned` counts roots that used their peers.
    #[must_use]
    pub fn new(
        digest_at: Arc<dyn Fn(Slot) -> [u8; 4] + Send + Sync>,
        registry: &mut Registry,
    ) -> Self {
        let abandoned = Counter::default();
        registry.register(
            "chain_envelope_fetch_abandoned",
            "Roots whose envelope fetch asked its peers and stopped. The block stays empty.",
            abandoned.clone(),
        );
        Self {
            limits: Limits::default(),
            digest_at,
            order: VecDeque::new(),
            pending: HashMap::new(),
            flight: None,
            filled: HashSet::new(),
            filled_order: VecDeque::new(),
            ready: Vec::new(),
            abandoned,
            _spec: PhantomData,
        }
    }

    /// The same fetcher under `limits`.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Queues `root` at `slot` when it is not already queued or filled.
    /// At the cap, the oldest root that is not in flight is dropped first.
    pub fn enqueue(&mut self, root: Root, slot: Slot) {
        if self.filled.contains(&root) || self.pending.contains_key(&root) {
            return;
        }
        while self.pending.len() >= self.limits.max_pending {
            if !self.drop_oldest() {
                return;
            }
        }
        self.order.push_back(root);
        self.pending.insert(
            root,
            Entry {
                slot,
                attempts: 0,
                inflight: false,
                awaiting: false,
                excluded: Vec::new(),
                retry_at: None,
                pad: vec![0; PAD],
            },
        );
    }

    /// The next request, or nothing while one is out or no root is due.
    /// Unattempted roots come before roots that already have a peer.
    pub fn next_query(&mut self, now: Instant) -> Option<EnvelopeQuery> {
        if self.flight.is_some() {
            return None;
        }
        let mut due: Vec<(u8, usize, Root)> = self
            .order
            .iter()
            .enumerate()
            .filter_map(|(index, root)| {
                let entry = self.pending.get(root)?;
                let waiting = entry.retry_at.is_some_and(|at| at > now);
                let ready = entry.attempts < self.limits.max_attempts
                    && !entry.inflight
                    && !entry.awaiting
                    && !waiting;
                ready.then_some((entry.attempts, index, *root))
            })
            .collect();
        if due.is_empty() {
            return None;
        }
        due.sort_unstable();
        let first = self.pending.get(&due[0].2)?;
        let exclude = first.excluded.clone();
        let roots: Vec<Root> = due
            .into_iter()
            .map(|(_, _, root)| root)
            .filter(|root| {
                self.pending
                    .get(root)
                    .is_some_and(|entry| entry.excluded == exclude)
            })
            .take(self.limits.max_roots.max(1))
            .collect();
        if roots.is_empty() {
            return None;
        }
        for root in &roots {
            if let Some(entry) = self.pending.get_mut(root) {
                entry.inflight = true;
                entry.retry_at = None;
            }
        }
        let time = self.limits.request_time;
        self.flight = Some(Flight {
            roots: roots.clone(),
            until: now + time,
        });
        Some(EnvelopeQuery {
            roots,
            exclude: exclude.into_iter().take(MAX_EXCLUDED).collect(),
            time,
        })
    }

    /// Applies `answer` to the request that is out.
    ///
    /// A chunk whose root was not asked, a repeated root, a digest other than the queued
    /// block's, or SSZ that is not that envelope, drops every chunk. The peers of those
    /// roots are used up by one. An empty answer does the same and imports nothing.
    /// [`Answer::NotSent`] waits [`RETRY_EVERY`] and does not use the attempt.
    /// The roots that a cut answer does not have go out again at once, and no attempt is used.
    /// A chunk that passes the wire checks waits for [`Self::imported`] or [`Self::refuse`].
    pub fn on_answer(&mut self, answer: Answer, now: Instant) -> Option<Reject> {
        let flight = self.flight.take()?;
        match answer {
            Answer::NotSent => {
                self.backoff(&flight.roots, now);
                None
            }
            Answer::Missed { peer } => {
                self.fail(&flight.roots, peer.as_deref());
                None
            }
            Answer::Chunks { peer, chunks, cut } => match self.check(&flight.roots, chunks) {
                Ok(ready) => {
                    let got: HashSet<Root> = ready.iter().map(|item| item.root).collect();
                    for item in ready {
                        if let Some(entry) = self.pending.get_mut(&item.root) {
                            entry.inflight = false;
                            entry.awaiting = true;
                        }
                        self.ready.push(item);
                    }
                    let missed: Vec<Root> = flight
                        .roots
                        .into_iter()
                        .filter(|root| !got.contains(root))
                        .collect();
                    if cut {
                        self.release(&missed, None);
                    } else {
                        self.fail(&missed, peer.as_deref());
                    }
                    None
                }
                Err(why) => {
                    self.fail(&flight.roots, peer.as_deref());
                    Some(why)
                }
            },
        }
    }

    /// Ends a request that has been out since before `now`. That peer is used up.
    pub fn on_time(&mut self, now: Instant) {
        let Some(flight) = self.flight.take() else {
            return;
        };
        if now < flight.until {
            self.flight = Some(flight);
            return;
        }
        self.fail(&flight.roots, None);
    }

    /// Envelopes the checks accepted, in the order they came.
    pub fn take_ready(&mut self) -> Vec<ReadyEnvelope> {
        std::mem::take(&mut self.ready)
    }

    /// Pad bytes of the roots still queued.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.pending.values().map(|entry| entry.pad.len()).sum()
    }

    /// Roots still queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// `true` when no root is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// `true` when `root` is queued.
    #[must_use]
    pub fn contains(&self, root: Root) -> bool {
        self.pending.contains_key(&root)
    }

    /// `true` when import accepted `root` and it is still remembered.
    #[must_use]
    pub fn filled(&self, root: Root) -> bool {
        self.filled.contains(&root)
    }

    /// Roots that used their peers.
    #[must_use]
    pub fn abandoned(&self) -> u64 {
        self.abandoned.get()
    }

    /// Import accepted `root`. The root is not fetched again.
    pub fn imported(&mut self, root: Root) {
        self.ready.retain(|item| item.root != root);
        if self.pending.remove(&root).is_none() {
            return;
        }
        self.order.retain(|queued| *queued != root);
        self.remember(root);
    }

    /// Import did not take `root`.
    ///
    /// [`RefuseWhy::Invalid`] uses up `peer`. [`RefuseWhy::Later`] waits [`RETRY_EVERY`] and
    /// does not use the attempt.
    pub fn refuse(&mut self, root: Root, peer: Option<String>, why: RefuseWhy, now: Instant) {
        self.ready.retain(|item| item.root != root);
        match why {
            RefuseWhy::Invalid => self.fail(&[root], peer.as_deref()),
            RefuseWhy::Later => self.backoff(&[root], now),
        }
    }

    fn check(
        &self,
        asked: &[Root],
        chunks: Vec<GotEnvelope>,
    ) -> Result<Vec<ReadyEnvelope>, Reject> {
        let asked_set: HashSet<Root> = asked.iter().copied().collect();
        let mut seen = HashSet::new();
        let mut ready = Vec::with_capacity(chunks.len());
        for chunk in chunks {
            if !asked_set.contains(&chunk.beacon_block_root) {
                return Err(Reject::Unrequested);
            }
            if !seen.insert(chunk.beacon_block_root) {
                return Err(Reject::Duplicate);
            }
            let Some(entry) = self.pending.get(&chunk.beacon_block_root) else {
                return Err(Reject::Unrequested);
            };
            let want = (self.digest_at)(entry.slot);
            if chunk.digest != want {
                return Err(Reject::WrongContext);
            }
            let key = SignedExecutionPayloadEnvelope::<E>::check_ssz(&chunk.ssz)
                .map_err(|_| Reject::Undecoded)?;
            if key.beacon_block_root != chunk.beacon_block_root {
                return Err(Reject::Undecoded);
            }
            ready.push(ReadyEnvelope {
                root: chunk.beacon_block_root,
                slot: entry.slot,
                ssz: chunk.ssz,
            });
        }
        Ok(ready)
    }

    fn fail(&mut self, roots: &[Root], peer: Option<&str>) {
        let mut done = Vec::new();
        for root in roots {
            let Some(entry) = self.pending.get_mut(root) else {
                continue;
            };
            entry.inflight = false;
            entry.awaiting = false;
            if let Some(id) = peer {
                if !entry.excluded.iter().any(|known| known == id) {
                    entry.excluded.push(id.to_owned());
                }
            }
            entry.attempts = entry.attempts.saturating_add(1);
            if entry.attempts >= self.limits.max_attempts {
                done.push(*root);
            }
        }
        for root in done {
            self.abandon(root);
        }
    }

    fn abandon(&mut self, root: Root) {
        self.ready.retain(|item| item.root != root);
        self.pending.remove(&root);
        self.order.retain(|queued| *queued != root);
        self.abandoned.inc();
    }

    fn backoff(&mut self, roots: &[Root], now: Instant) {
        self.release(roots, Some(now + self.limits.retry_every));
    }

    /// `roots` can go out again at `retry_at`, or now. No attempt is used.
    fn release(&mut self, roots: &[Root], retry_at: Option<Instant>) {
        for root in roots {
            let Some(entry) = self.pending.get_mut(root) else {
                continue;
            };
            entry.inflight = false;
            entry.awaiting = false;
            entry.retry_at = retry_at;
        }
    }

    fn remember(&mut self, root: Root) {
        if self.filled.insert(root) {
            self.filled_order.push_back(root);
        }
        let cap = self.limits.max_filled.max(1);
        while self.filled_order.len() > cap {
            if let Some(old) = self.filled_order.pop_front() {
                self.filled.remove(&old);
            }
        }
    }

    fn drop_oldest(&mut self) -> bool {
        let Some(index) = self.order.iter().position(|root| {
            self.pending
                .get(root)
                .is_some_and(|entry| !entry.inflight && !entry.awaiting)
        }) else {
            return false;
        };
        let Some(root) = self.order.remove(index) else {
            return false;
        };
        self.pending.remove(&root);
        true
    }
}

/// Queues `envelope` for import. The gossip `seen` set is not read or written:
/// [`CoreSender::envelope`] is the only call.
pub fn submit_envelope<E: Preset>(
    core: &CoreSender<E>,
    envelope: SignedExecutionPayloadEnvelope<E>,
) -> Result<tokio::sync::oneshot::Receiver<Served>, SubmitError> {
    core.envelope(envelope)
}

/// The answer `code` and `detail` mean, once the frames are in.
fn ended(
    code: i32,
    detail: &str,
    peer: Option<String>,
    chunks: Vec<GotEnvelope>,
    broken: bool,
) -> Answer {
    if broken {
        return Answer::Missed { peer };
    }
    if code == ErrorCode::Unspecified as i32 && detail.is_empty() {
        if chunks.is_empty() {
            return Answer::Missed { peer };
        }
        return Answer::Chunks {
            peer,
            chunks,
            cut: false,
        };
    }
    let disposition = disposition(code, detail);
    match disposition {
        Disposition::NotSent => Answer::NotSent,
        Disposition::Fault => Answer::Missed { peer },
        Disposition::Partial | Disposition::Cut if chunks.is_empty() => Answer::Missed { peer },
        Disposition::Partial | Disposition::Cut => Answer::Chunks {
            peer,
            chunks,
            cut: disposition == Disposition::Cut,
        },
        Disposition::Miss
            if chunks.is_empty()
                && peer.is_none()
                && code == ErrorCode::ResourceUnavailable as i32 =>
        {
            Answer::NotSent
        }
        Disposition::Miss => Answer::Missed { peer },
    }
}

impl<T> P2pBlocks<T>
where
    T: GrpcService<RequestBody, Future: Send, Error: Into<StdError>> + Clone + Send + Sync,
    T::ResponseBody: Body<Data = Bytes, Error: Into<StdError> + Send> + Send + 'static,
{
    /// Asks for the envelopes of `query.roots` over `RequestPayloadEnvelopesByRoot`.
    pub async fn envelopes_by_root(&self, query: &EnvelopeQuery) -> Answer {
        let request = pb::RequestPayloadEnvelopesByRootRequest {
            target: Some(pb::PeerTarget {
                peer: None,
                timeout_ms: u32::try_from(query.time.as_millis()).unwrap_or(u32::MAX),
                exclude: query
                    .exclude
                    .iter()
                    .cloned()
                    .map(|id| PeerId { id })
                    .collect(),
            }),
            roots: query.roots.iter().map(|root| root.to_vec()).collect(),
            hello: Some(self.link.local()),
        };
        let mut peer = None;
        let mut chunks = Vec::new();
        let mut broken = false;
        let mut code = 0;
        let mut detail = String::new();
        let read = async {
            let mut client = self.client.clone();
            let stream = client
                .request_payload_envelopes_by_root(request)
                .await
                .map_err(|status| ContractError::from_status(&status))?
                .into_inner();
            let mut frames = self.link.open(Inbound::from_server(stream)).await?;
            while let Some(accepted) = frames.body().await? {
                if !accepted.dropped.is_empty() {
                    broken = true;
                }
                let Some(item) = accepted.body.item else {
                    continue;
                };
                if let Some(id) = item.peer.as_ref() {
                    if !id.id.is_empty() {
                        peer = Some(id.id.clone());
                    }
                }
                match item.result {
                    Some(Item::Chunk(envelope))
                        if !broken
                            && envelope.payload_type
                                == PayloadType::SignedExecutionPayloadEnvelope as i32
                            && envelope.fork_digest.len() == 4
                            && envelope.root.len() == 32 =>
                    {
                        let mut digest = [0u8; 4];
                        digest.copy_from_slice(&envelope.fork_digest);
                        let mut root = [0u8; 32];
                        root.copy_from_slice(&envelope.root);
                        chunks.push(GotEnvelope {
                            digest,
                            beacon_block_root: Root::from(root),
                            ssz: envelope.ssz,
                        });
                    }
                    Some(Item::Error(error)) => {
                        code = error.code;
                        detail = error.detail;
                    }
                    Some(Item::Chunk(_)) | None => broken = true,
                }
            }
            Ok::<_, ContractError>(())
        };
        match read.await {
            Err(err)
                if err.code() == ErrorCode::ContractViolation
                    && err.detail().contains("error code 0") =>
            {
                Answer::Missed { peer }
            }
            Err(err) => ended(err.code() as i32, err.detail(), None, Vec::new(), false),
            Ok(()) => ended(code, &detail, peer, chunks, broken),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pool_or_share_limit_is_not_a_peer_fault() {
        assert_eq!(
            disposition(
                ErrorCode::ResourceUnavailable as i32,
                "an envelope response of 10 bytes does not fit a share of 4"
            ),
            Disposition::NotSent
        );
        assert_eq!(
            disposition(
                ErrorCode::ResourceUnavailable as i32,
                "1 of 2 envelopes came, and the next one does not fit a share"
            ),
            Disposition::Cut
        );
        assert_eq!(
            disposition(
                ErrorCode::Overloaded as i32,
                "the roots do not fit one envelope request"
            ),
            Disposition::NotSent
        );
        assert_eq!(
            disposition(ErrorCode::Overloaded as i32, "the call queue is full"),
            Disposition::NotSent
        );
        assert_eq!(
            disposition(
                ErrorCode::ResourceUnavailable as i32,
                "no connected peer can be asked for these envelopes"
            ),
            Disposition::NotSent
        );
        assert_eq!(
            disposition(ErrorCode::Invalid as i32, "envelope context is not gloas"),
            Disposition::Fault
        );
        assert_eq!(
            disposition(ErrorCode::Unspecified as i32, "error code 0"),
            Disposition::Fault
        );
        assert_eq!(
            disposition(
                ErrorCode::ResourceUnavailable as i32,
                "1 of 2 envelopes came"
            ),
            Disposition::Partial
        );
        assert_eq!(
            disposition(ErrorCode::DeadlineExceeded as i32, "after 10s"),
            Disposition::Miss
        );
    }

    /// The roots that a cut answer does not have are not missed.
    #[test]
    fn an_answer_cut_at_our_limit_says_so() {
        let chunk = || GotEnvelope {
            digest: [1; 4],
            beacon_block_root: Root::repeat_byte(1),
            ssz: vec![1],
        };
        let code = ErrorCode::ResourceUnavailable as i32;
        for (detail, want) in [
            ("1 of 2 envelopes came", false),
            (
                "1 of 2 envelopes came, and the next one does not fit a share",
                true,
            ),
        ] {
            match ended(code, detail, None, vec![chunk()], false) {
                Answer::Chunks { chunks, cut, .. } => {
                    assert_eq!((chunks, cut), (vec![chunk()], want), "{detail}");
                }
                other => panic!("{detail}: {other:?}"),
            }
        }
    }

    #[test]
    fn stopping_keeps_the_attempt_and_a_fault_names_the_peer() {
        assert!(matches!(
            ended(
                ErrorCode::ResourceUnavailable as i32,
                "stopping",
                None,
                Vec::new(),
                false
            ),
            Answer::NotSent
        ));
        assert!(matches!(
            ended(
                ErrorCode::Invalid as i32,
                "envelope context is not gloas",
                Some("peer".to_owned()),
                Vec::new(),
                false
            ),
            Answer::Missed { peer: Some(_) }
        ));
        assert!(matches!(
            ended(
                ErrorCode::ResourceUnavailable as i32,
                "the peer disconnected before responding",
                Some("peer".to_owned()),
                Vec::new(),
                false
            ),
            Answer::Missed { peer: Some(_) }
        ));
        assert!(matches!(
            ended(
                ErrorCode::DeadlineExceeded as i32,
                "after 10s",
                None,
                Vec::new(),
                false
            ),
            Answer::Missed { peer: None }
        ));
    }
}
