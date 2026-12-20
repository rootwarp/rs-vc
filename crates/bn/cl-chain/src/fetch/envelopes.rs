//! Missing execution payload envelopes, fetched by beacon block root.
//!
//! [`EnvelopeFetch`] holds the queue, and [`EnvelopeFetch::run`] drives it: the roots come from each
//! [`EnvelopeRoots`]: the hook of the core for lost and missing envelopes, and any other part that
//! needs an envelope. And each envelope goes to the core as a
//! direct import. That import does not read or write the gossip `seen` set. The context digest is
//! the digest of the queued block's slot. `payload.slot_number` is not that slot.
//!
//! # A root stays until it has its envelope
//!
//! One request names at most [`MAX_ROOTS`] roots. [`MAX_REQUESTS`] are out at a time, so that a slow
//! peer does not hold up the other roots: cl-p2p sends the second one to another peer. A root leaves the queue
//! when its payload is verified, or when finality passes its slot. Until then it is asked in rounds
//! of [`MAX_ATTEMPTS`] peers. A round with no envelope waits [`ROUND_WAIT`], twice as long after each
//! round, up to [`MAX_ROUND_WAIT`]. A peer that was asked for a root is not asked for it again
//! before each other peer was.
//!
//! At [`MAX_PENDING`] a root whose data is not available makes room first, whatever its rounds, and a new
//! root without data takes no place of one that can be fetched. Such a root is not lost: it is remembered,
//! and goes back in the queue when its data comes. [`MAX_PENDING`] of them are remembered. With no root of
//! that kind, the one with the most rounds is dropped.
//!
//! # The data of the block comes first
//!
//! The core imports an envelope only when the data of its block is available. So a root is asked for only
//! while the status of its block is [`DaStatus::Available`], which the core reads too. The wait uses no
//! attempt and no round, and it has no time of its own. A change of the statuses ends it at once, whatever
//! made the data available. If the data never comes, the root leaves the queue as each other one does: at
//! finality, or at the caps.
//!
//! The data can also go away while the envelope is here, for example when the node samples more columns.
//! The envelope then stays for the data, and no try of it is used.
//!
//! # The limit for each peer
//!
//! One peer is asked for at most [`PEER_ROOTS`] roots at once, and then for one more in each
//! [`PEER_ROOT_EVERY`]. That is the lowest default limit for `ExecutionPayloadEnvelopesByRoot` of the
//! clients below, in roots that a request names (read on 2026-12-20). Teku, Nimbus and Grandine were not
//! read.
//!
//! | Client | Limit for each peer | Where |
//! |---|---|---|
//! | Prysm `b469a26e` | 128 at once, then 64 in 30 s. Past it the peer loses score | `beacon-chain/sync/rate_limiter.go` |
//! | Lighthouse `57c2abc1` | 128 in 10 s | `lighthouse_network/src/rpc/config.rs` |
//! | Lodestar `02a513bf` | 128 in 10 s | `network/reqresp/rateLimit.ts` |
//! | cl-p2p | 128 at once, then 50 in 1 s | `cl_p2p::rpc::limits::RateLimits` |
//!
//! The spec has no rate. It allows `MAX_CONCURRENT_REQUESTS` (2) open requests for each protocol, and cl-p2p
//! opens no more to one peer. So a request names at most half of [`PEER_ROOTS`]: with one peer only, both
//! requests go to it.
//!
//! cl-p2p picks the peer, and only the answer names it. So the roots of each request that is out count for
//! each peer, and those of an answer count for its peer from the time of the answer. The peer counted them
//! before that. A peer without room for a request is in its `exclude`. If no other peer is left, the round
//! does not end, and no attempt is used. Then no request that leaves out a peer for its limit starts for
//! [`LIMITED_WAIT`], and after that one at a time, until one finds a peer. The other requests go on.
//!
//! The counts of 128 peers are kept, and a request leaves out at most 128 peers. Past that, the peer with
//! the least time left is not left out, and can then refuse a request.
//!
//! An answer that names no peer does not count. cl-p2p names each peer that it asked, and a request without
//! an answer is out for longer than its roots count. Only if the link to cl-p2p breaks is a peer that was
//! asked not known.
//!
//! # One bad chunk
//!
//! Each chunk is checked on its own. The good ones are kept, and the root of a bad one is asked of
//! another peer. The peer that sent it rests for [`PEER_REST`].
//!
//! [`disposition`] reads how `RequestPayloadEnvelopesByRoot` ended. A full pool is
//! [`Answer::NotSent`]: no attempt is used, and the roots wait [`RETRY_EVERY`]. A first envelope that
//! has no room beside the answer of the other request is [`Answer::NoRoom`]: no attempt is used
//! either, and the roots wait until that request ends. They count for the limit of the peer, which was
//! asked. An answer that cl-p2p ended at its memory limit or at its deadline keeps its envelopes, and the
//! other roots go out again at once, with no attempt used. A peer that sent an error chunk rests for
//! [`ERROR_REST`]: it can have too much to do.
//!
//! # An envelope that does not import
//!
//! Each honest peer can have the same envelope, so its peer has no fault. The payload of the bid can
//! still come in another envelope. After such a one the next round of the root starts after
//! [`REFUSED_ROUND_WAIT`]. Which bytes go to the core again depends on the answer:
//!
//! - the contents are not those of the bid ([`BadEnvelope::Contents`]): the same bytes never do;
//! - the EL did not take the envelope ([`Outcome::EnvelopeNotTaken`]): the same bytes do once in each
//!   round, because the EL can take them after a change of its version or its configuration.
//!
//! A signature that is not valid is the fault of the peer, which rests. If the EL calls the payload of
//! the bid INVALID, or the one it builds on, the root leaves the queue.
//!
//! # An envelope that the core cannot take yet
//!
//! [`RefuseWhy::Later`] gives the envelope back, so it is not downloaded again. It is tried again
//! after [`RETRY_EVERY`], twice as long after each try, up to [`MAX_HOLD_WAIT`].
//!
//! # Memory
//!
//! No request starts while the envelopes that wait have more than [`MAX_WAITING_BYTES`] of SSZ. Those
//! that the core gave back make room first, and their roots are asked again after a round. Those whose data
//! went away make room too, and their roots are asked again when the data is there. An
//! answer has at most 14.7 MiB of SSZ, which is what cl-p2p holds for it, and two can come after
//! that check. So 61.4 MiB wait at most.
//! A root remembers 64 peers at most, so a full queue has about 20 MiB of its own.
//!
//! An envelope is kept as SSZ, and its decoded form can take 21 times that
//! (`consensus_types::caps`): 210 MiB for one of `MAX_PAYLOAD_SIZE`.
//! So [`EnvelopeFetch::run`] decodes one, and no other before it has the answer of the core for it.
//! With [`EnvelopeFetch::with_decoding`] that is one together with the envelopes of `ImportBatch`.
//! The module docs of [`crate::node`] have the sum with the other caps of node mode.

use super::{done, P2pBlocks};
use crate::core::{BadEnvelope, CoreSender, Outcome, Served, SubmitError};
use crate::da::fetch::DaStatuses;
use crate::da::sampling::DaStatus;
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
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::hash::{BuildHasher as _, RandomState};
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::time::Instant;
use tonic::body::Body as RequestBody;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// Roots queued at once. One more drops a root that is not in flight: one without data, or the one with the
/// most rounds.
pub const MAX_PENDING: usize = 4096;

/// Peers asked for one root in a round.
pub const MAX_ATTEMPTS: u8 = 3;

/// Requests out at once: the places that cl-p2p has for them, and the `MAX_CONCURRENT_REQUESTS` of the spec
/// for one peer.
pub const MAX_REQUESTS: usize = 2;

/// Roots that one peer is asked for at once. The module docs say where the number comes from.
pub const PEER_ROOTS: usize = 128;

/// The time after which a peer can be asked for one more root: 64 in 30 s.
pub const PEER_ROOT_EVERY: Duration = Duration::from_micros(468_750);

/// The wait after a request that found no peer because of [`PEER_ROOTS`].
pub const LIMITED_WAIT: Duration = Duration::from_secs(1);

/// The most peers whose roots count for [`PEER_ROOTS`].
const MAX_BUSY: usize = 128;

/// Roots in one request. All requests that are out fit in [`PEER_ROOTS`], also if one peer gets them.
/// `MAX_REQUEST_PAYLOADS` is 128.
pub const MAX_ROOTS: usize = PEER_ROOTS / MAX_REQUESTS;

/// One request. Longer than cl-p2p takes for one exchange.
pub const REQUEST_TIME: Duration = Duration::from_secs(45);

/// The wait before a request that asked no peer is tried again, and the first wait of an envelope
/// that the core gave back.
pub const RETRY_EVERY: Duration = Duration::from_millis(500);

/// The wait after the first round of peers with no envelope.
pub const ROUND_WAIT: Duration = Duration::from_secs(1);

/// The longest wait after a round.
pub const MAX_ROUND_WAIT: Duration = Duration::from_secs(32);

/// The longest wait of an envelope that the core gave back.
pub const MAX_HOLD_WAIT: Duration = Duration::from_secs(8);

/// How often the core can give one envelope back. Then another peer is asked: a builder can sign
/// two envelopes for one block.
pub const MAX_HOLDS: u32 = 32;

/// The SSZ bytes of the envelopes that wait for the core, above which no request starts.
pub const MAX_WAITING_BYTES: usize = 32 << 20;

/// How long a peer that sent a bad chunk is asked for no envelope.
pub const PEER_REST: Duration = Duration::from_secs(60);

/// How long a peer that sent an error chunk is asked for no envelope.
pub const ERROR_REST: Duration = Duration::from_secs(5);

/// The wait after a round in which an envelope of the root did not import.
pub const REFUSED_ROUND_WAIT: Duration = Duration::from_secs(240);

/// The envelopes of one root that did not import, remembered at once. One more drops the oldest.
const MAX_REFUSED: usize = 8;

/// Roots with a verdict remembered at once. One more drops the oldest.
pub const MAX_FILLED: usize = 256;

/// The most peers that a root remembers, and the most that rest. Together they fit in
/// `PeerTarget.exclude`, which has at most 128.
const MAX_PEERS: usize = 64;

/// The bounds of one fetcher.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Roots queued at once.
    pub max_pending: usize,
    /// Peers asked for one root in a round.
    pub max_attempts: u8,
    /// Roots in one request.
    pub max_roots: usize,
    /// Requests out at once.
    pub max_requests: usize,
    /// The time of one request.
    pub request_time: Duration,
    /// The wait before a request that asked no peer is tried again.
    pub retry_every: Duration,
    /// Roots with a verdict remembered at once.
    pub max_filled: usize,
    /// The SSZ bytes that wait for the core, above which no request starts.
    pub max_waiting_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_pending: MAX_PENDING,
            max_attempts: MAX_ATTEMPTS,
            max_roots: MAX_ROOTS,
            max_requests: MAX_REQUESTS,
            request_time: REQUEST_TIME,
            retry_every: RETRY_EVERY,
            max_filled: MAX_FILLED,
            max_waiting_bytes: MAX_WAITING_BYTES,
        }
    }
}

/// The rule that a chunk breaks. The peer that sent it rests.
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
    /// These chunks, each checked on its own.
    Chunks {
        /// The peer that sent them.
        peer: Option<String>,
        /// The chunks, in order.
        chunks: Vec<GotEnvelope>,
        /// Why there are no more.
        end: AnswerEnd,
    },
    /// cl-p2p did not ask a peer: the pool is full.
    NotSent,
    /// cl-p2p had no memory for the first chunk beside the other answers.
    NoRoom {
        /// The peer that sent it.
        peer: Option<String>,
    },
    /// No connected peer is left to ask.
    NoPeer,
}

/// Why an answer has no more chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerEnd {
    /// The peer has no more. The roots with no chunk are missed.
    Short,
    /// The memory limit or the deadline of cl-p2p. The roots with no chunk are not missed.
    Cut,
    /// The next chunk broke a rule that cl-p2p checks.
    Fault,
    /// The peer sent an error chunk. The roots with no chunk are missed.
    Refused,
}

/// Why import did not take an envelope the wire checks had accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefuseWhy {
    /// The signature is not valid, or the SSZ does not decode: the peer rests.
    Forged,
    /// This envelope never imports. Another one of the block can.
    NotThisOne,
    /// The EL did not take this envelope. Another one of the block can import, and this one in a
    /// later round.
    NotNow,
    /// No verdict yet: the core queue is full, or the block's data is not available.
    Later,
}

/// A request for [`P2pBlocks::envelopes_by_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeQuery {
    /// Names the request in [`EnvelopeFetch::on_answer`].
    pub id: u64,
    /// The roots, at most [`Limits::max_roots`].
    pub roots: Vec<Root>,
    /// The peers not to ask: those asked before for these roots, those that rest, and those without room
    /// for these roots in [`PEER_ROOTS`].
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
    /// The peer that sent it.
    pub peer: Option<String>,
    /// The SSZ of `SignedExecutionPayloadEnvelope`.
    pub ssz: Vec<u8>,
}

impl ReadyEnvelope {
    /// The envelope.
    ///
    /// # Errors
    ///
    /// The SSZ does not decode. The checks of the answer exclude it. It must end in
    /// [`EnvelopeFetch::refuse`] with [`RefuseWhy::Forged`], or the root waits with no end.
    pub fn decode<E: EthSpec>(&self) -> Result<SignedExecutionPayloadEnvelope<E>, DecodeError> {
        Ok(SignedExecutionPayloadEnvelope::from_ssz_bytes(&self.ssz)?)
    }
}

/// How cl-p2p ended `RequestPayloadEnvelopesByRoot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// A peer fault. The chunks before it are kept.
    Fault,
    /// Chunks that arrived are kept. A short answer is this.
    Partial,
    /// The chunks that arrived are kept, and an error chunk ended the answer.
    Refused,
    /// The chunks that arrived are kept, and our limit ended the answer before the next one.
    Cut,
    /// Our limit. The attempt is not used.
    NotSent,
    /// Our limit, at the first envelope of the answer. The attempt is not used.
    NoRoom,
    /// No connected peer is left to ask.
    NoPeer,
    /// The peer was asked and did not answer.
    Miss,
}

/// The class of a terminal error on `RequestPayloadEnvelopesByRoot`.
///
/// `Invalid` and an unspecified code are a peer fault. A share that does not fit and a deadline are
/// [`Disposition::Cut`] after some envelopes. Before the first one, a share is
/// [`Disposition::NoRoom`], and a deadline is a miss. A full pool is [`Disposition::NotSent`].
#[must_use]
pub fn disposition(code: i32, detail: &str) -> Disposition {
    let came = detail.contains("envelopes came");
    if code == ErrorCode::Invalid as i32 || code == ErrorCode::Unspecified as i32 {
        return Disposition::Fault;
    }
    if detail.contains("does not fit a share") {
        return if came {
            Disposition::Cut
        } else {
            Disposition::NoRoom
        };
    }
    if detail.contains("the peer sent error") {
        return Disposition::Refused;
    }
    if detail.contains("no connected peer") {
        return Disposition::NoPeer;
    }
    if code == ErrorCode::Overloaded as i32 {
        return Disposition::NotSent;
    }
    match (came, code == ErrorCode::DeadlineExceeded as i32) {
        (true, true) => Disposition::Cut,
        (true, false) => Disposition::Partial,
        (false, _) => Disposition::Miss,
    }
}

/// What a queued root waits for.
enum State {
    /// A request, not before this time.
    Due(Option<Instant>),
    /// The end of this other request, whose answer holds the room.
    Room(u64),
    /// The answer of the request that is out.
    Asked,
    /// The core, not before this time.
    Held(ReadyEnvelope, Instant),
    /// The answer of the core.
    Out,
}

struct Entry {
    slot: Slot,
    /// The place in the queue.
    seq: u64,
    state: State,
    /// Peers asked in this round.
    attempts: u8,
    /// Rounds with no envelope.
    rounds: u32,
    /// Peers asked before, in the order they were asked.
    tried: VecDeque<String>,
    /// How often the core gave this envelope back.
    holds: u32,
    /// The hashes of the envelopes that never import.
    refused: VecDeque<u64>,
    /// The hashes of the envelopes that the EL did not take in this round. Each one uses an attempt.
    not_now: Vec<u64>,
}

impl Entry {
    /// `true` if an envelope did not import, in this round or for good.
    fn has_refused(&self) -> bool {
        !self.refused.is_empty() || !self.not_now.is_empty()
    }
}

/// `first`, twice as long for each step after the first one, and at most `most`.
fn wait(first: Duration, most: Duration, step: u32) -> Duration {
    let times = 1u32.checked_shl(step.saturating_sub(1)).unwrap_or(u32::MAX);
    first.saturating_mul(times).min(most)
}

struct Flight {
    id: u64,
    roots: Vec<Root>,
    until: Instant,
    /// A peer was left out only for its limit.
    is_limited: bool,
}

/// The time in which a peer gives up its count of `roots` roots.
fn time_of(roots: usize) -> Duration {
    PEER_ROOT_EVERY.saturating_mul(u32::try_from(roots).unwrap_or(u32::MAX))
}

/// `true` if the data of block `root` is available. A block that `data` does not have is not.
fn is_available(data: &watch::Receiver<DaStatuses>, root: &Root) -> bool {
    data.borrow().get(root) == Some(&DaStatus::Available)
}

/// The pending envelopes.
pub struct EnvelopeFetch<E: EthSpec> {
    limits: Limits,
    digest_at: Arc<dyn Fn(Slot) -> [u8; 4] + Send + Sync>,
    /// The data availability of the blocks, as the core reads it.
    data: watch::Receiver<DaStatuses>,
    /// Hashes the envelopes of [`Entry::refused`]. Its keys are random, so no peer can choose two
    /// envelopes with one hash.
    hasher: RandomState,
    queued: u64,
    pending: HashMap<Root, Entry>,
    /// The root and the bytes of the envelope that the caller has.
    out: Option<(Root, usize)>,
    /// Until when a peer is not asked.
    resting: HashMap<String, Instant>,
    /// When a peer has no root left that counts for [`PEER_ROOTS`]. At most [`MAX_BUSY`].
    busy: HashMap<String, Instant>,
    /// The end of [`LIMITED_WAIT`]. It stays when it is past, until a request finds a peer.
    limited_until: Option<Instant>,
    /// The roots that had no place in the queue, at most [`Limits::max_pending`]. Each goes back when its
    /// data is available.
    dropped: VecDeque<(Root, Slot)>,
    /// The requests that are out, the oldest first.
    flights: Vec<Flight>,
    /// The requests so far.
    asked: u64,
    filled: HashSet<Root>,
    filled_order: VecDeque<Root>,
    abandoned: Counter,
    /// [`Self::with_decoding`].
    decoding: Arc<Semaphore>,
    _spec: PhantomData<fn() -> E>,
}

impl<E: EthSpec> EnvelopeFetch<E> {
    /// A fetcher. `digest_at` is the fork digest of the epoch of the slot, and `data` is
    /// [`ColumnFetch::statuses`](crate::da::fetch::ColumnFetch::statuses) of the column fetch of the core.
    /// `chain_envelope_fetch_abandoned` counts roots that left the queue with no envelope.
    #[must_use]
    pub fn new(
        digest_at: Arc<dyn Fn(Slot) -> [u8; 4] + Send + Sync>,
        data: watch::Receiver<DaStatuses>,
        registry: &mut Registry,
    ) -> Self {
        let abandoned = Counter::default();
        registry.register(
            "chain_envelope_fetch_abandoned",
            "Roots that left the envelope fetch with no envelope, at finality or at its cap.",
            abandoned.clone(),
        );
        Self {
            limits: Limits::default(),
            digest_at,
            data,
            hasher: RandomState::new(),
            queued: 0,
            pending: HashMap::new(),
            out: None,
            resting: HashMap::new(),
            busy: HashMap::new(),
            limited_until: None,
            dropped: VecDeque::new(),
            flights: Vec::new(),
            asked: 0,
            filled: HashSet::new(),
            filled_order: VecDeque::new(),
            abandoned,
            decoding: Arc::new(Semaphore::new(1)),
            _spec: PhantomData,
        }
    }

    /// The same fetcher that decodes an envelope only with a permit of `decoding`, and keeps it
    /// until the answer of the core ([`crate::import::service::ImportServer::with_decoding`]).
    #[must_use]
    pub fn with_decoding(mut self, decoding: Arc<Semaphore>) -> Self {
        self.decoding = decoding;
        self
    }

    /// The same fetcher under `limits`.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Queues `root` at `slot` when it is not already queued or filled.
    ///
    /// At the cap, a root without data makes room first, then the one with the most rounds, and the oldest of
    /// those. A root with a request or an import that is out stays. A root without data that has no place is
    /// remembered, and queued when its data comes.
    pub fn enqueue(&mut self, root: Root, slot: Slot) {
        if self.filled.contains(&root) || self.pending.contains_key(&root) {
            return;
        }
        let has_data = is_available(&self.data, &root);
        let is_full = self.pending.len() >= self.limits.max_pending;
        if is_full && !has_data && self.dropped.iter().any(|(old, _)| *old == root) {
            return;
        }
        self.dropped.retain(|(old, _)| *old != root);
        while self.pending.len() >= self.limits.max_pending {
            let idle = self
                .pending
                .iter()
                .filter(|(_, entry)| !matches!(entry.state, State::Asked | State::Out))
                .map(|(root, entry)| {
                    let no_data = !is_available(&self.data, root);
                    ((no_data, entry.rounds, Reverse(entry.seq)), *root)
                })
                .max();
            let Some(((no_data, ..), old)) = idle else {
                return self.remember_dropped(root, slot);
            };
            if !no_data && !has_data {
                return self.remember_dropped(root, slot);
            }
            match self.pending.remove(&old) {
                Some(entry) if no_data => self.remember_dropped(old, entry.slot),
                _ => {
                    self.abandoned.inc();
                }
            }
        }
        self.queued += 1;
        self.pending.insert(
            root,
            Entry {
                slot,
                seq: self.queued,
                state: State::Due(None),
                attempts: 0,
                rounds: 0,
                tried: VecDeque::new(),
                holds: 0,
                refused: VecDeque::new(),
                not_now: Vec::new(),
            },
        );
    }

    /// Finality is at `slot`. No root at or before it is asked again.
    pub fn on_finalized(&mut self, slot: Slot) {
        let before = self.pending.len() + self.dropped.len();
        self.pending.retain(|_, entry| entry.slot > slot);
        self.dropped.retain(|(_, dropped)| *dropped > slot);
        let left = self.pending.len() + self.dropped.len();
        self.abandoned.inc_by((before - left) as u64);
    }

    /// The next request, or nothing while [`Limits::max_requests`] are out, no root is due whose data is
    /// available, or too many bytes wait for the core. Roots with fewer rounds and fewer attempts go first. If
    /// a root must wait for a peer, the next one gets its turn.
    pub fn next_query(&mut self, now: Instant) -> Option<EnvelopeQuery> {
        self.resting.retain(|_, until| *until > now);
        self.busy.retain(|_, until| *until > now);
        self.take_back();
        let out: usize = self.flights.iter().map(|flight| flight.roots.len()).sum();
        let room = PEER_ROOTS.saturating_sub(out);
        if self.flights.len() >= self.limits.max_requests.max(1) || room == 0 {
            return None;
        }
        let mut due: Vec<_> = self
            .pending
            .iter()
            .filter(
                |(_, entry)| matches!(entry.state, State::Due(at) if at.is_none_or(|at| at <= now)),
            )
            .filter(|(root, _)| is_available(&self.data, root))
            .map(|(root, entry)| ((entry.rounds, entry.attempts, entry.seq), *root))
            .collect();
        if due.is_empty() || !self.make_room(now) {
            return None;
        }
        due.sort_unstable();
        let mut due: Vec<Root> = due.into_iter().map(|(_, root)| root).collect();
        let is_limited_out = self.flights.iter().any(|flight| flight.is_limited);
        let limited_waits = self
            .limited_until
            .is_some_and(|until| until > now || is_limited_out);
        while let Some(first) = due.first() {
            let tried = self.pending.get(first)?.tried.clone();
            // A root in the same request was not asked of a peer that is not excluded.
            let roots: Vec<Root> = due
                .iter()
                .copied()
                .filter(|root| {
                    self.pending
                        .get(root)
                        .is_some_and(|entry| entry.tried.iter().all(|peer| tried.contains(peer)))
                })
                .take(self.limits.max_roots.clamp(1, room))
                .collect();
            let (exclude, is_limited) = self.left_out(&tried, out + roots.len(), now);
            if !(is_limited && limited_waits) {
                return Some(self.send(roots, exclude, is_limited, now));
            }
            due.retain(|root| self.pending.get(root).is_some_and(|e| e.tried != tried));
        }
        None
    }

    /// The peers that a request of roots asked of `tried` before leaves out, when `roots` roots are out with
    /// it. `true` if one is left out only for its limit. Past [`super::MAX_EXCLUDED`] peers, those with the
    /// least time left are not left out.
    fn left_out(
        &self,
        tried: &VecDeque<String>,
        roots: usize,
        now: Instant,
    ) -> (Vec<String>, bool) {
        let mut exclude: Vec<String> = tried.iter().cloned().collect();
        for peer in self.resting.keys() {
            if !exclude.contains(peer) {
                exclude.push(peer.clone());
            }
        }
        let has_no_room = |until: &Instant| {
            until.saturating_duration_since(now) + time_of(roots) > time_of(PEER_ROOTS)
        };
        let mut limited: Vec<_> = self
            .busy
            .iter()
            .filter(|(peer, until)| has_no_room(until) && !exclude.contains(peer))
            .collect();
        limited.sort_unstable_by_key(|(_, until)| Reverse(**until));
        let places = super::MAX_EXCLUDED.saturating_sub(exclude.len());
        let is_limited = places > 0 && !limited.is_empty();
        exclude.extend(
            limited
                .into_iter()
                .take(places)
                .map(|(peer, _)| peer.clone()),
        );
        (exclude, is_limited)
    }

    /// The request for `roots`, which is out from now on.
    fn send(
        &mut self,
        roots: Vec<Root>,
        exclude: Vec<String>,
        is_limited: bool,
        now: Instant,
    ) -> EnvelopeQuery {
        for root in &roots {
            if let Some(entry) = self.pending.get_mut(root) {
                entry.state = State::Asked;
            }
        }
        let time = self.limits.request_time;
        self.asked += 1;
        let id = self.asked;
        self.flights.push(Flight {
            id,
            roots: roots.clone(),
            until: now + time,
            is_limited,
        });
        EnvelopeQuery {
            id,
            roots,
            exclude,
            time,
        }
    }

    /// The ids of the requests that are out, the oldest first.
    pub fn open(&self) -> impl Iterator<Item = u64> + '_ {
        self.flights.iter().map(|flight| flight.id)
    }

    /// Applies `answer` to the request `id`. An answer to one that is over is dropped. Returns the first rule that a chunk broke.
    ///
    /// Each chunk that passes the checks waits for the core. A root that was not asked,
    /// a repeated root, a digest other than the queued block's, and SSZ that is not that envelope are
    /// faults of the peer: it rests, and the roots with no envelope are asked of another peer.
    pub fn on_answer(&mut self, id: u64, answer: Answer, now: Instant) -> Option<Reject> {
        let place = self.flights.iter().position(|flight| flight.id == id)?;
        let flight = self.flights.remove(place);
        self.make_due(flight.id);
        let asked = match &answer {
            Answer::Missed { peer } | Answer::NoRoom { peer } | Answer::Chunks { peer, .. } => {
                peer.as_deref()
            }
            Answer::NotSent | Answer::NoPeer => None,
        };
        if let Some(peer) = asked {
            let until = self.busy.entry(peer.to_owned()).or_insert(now);
            *until = now.max(*until) + time_of(flight.roots.len());
            keep_longest(&mut self.busy, MAX_BUSY);
        }
        if flight.is_limited {
            match answer {
                Answer::NoPeer => self.limited_until = Some(now + LIMITED_WAIT),
                Answer::NotSent => {}
                _ => self.limited_until = self.limited_until.filter(|until| *until > now),
            }
        }
        match answer {
            Answer::NotSent => {
                self.release(&flight.roots, Some(now + self.limits.retry_every));
                None
            }
            Answer::NoRoom { .. } => {
                // With no other request, another caller of cl-p2p has the room.
                let Some(other) = self.flights.first().map(|flight| flight.id) else {
                    self.release(&flight.roots, Some(now + self.limits.retry_every));
                    return None;
                };
                for root in &flight.roots {
                    if let Some(entry) = self.pending.get_mut(root) {
                        entry.state = State::Room(other);
                    }
                }
                None
            }
            // A peer that was not asked yet has room again later.
            Answer::NoPeer if flight.is_limited => {
                self.release(&flight.roots, None);
                None
            }
            Answer::NoPeer => {
                for root in &flight.roots {
                    self.no_peer(root, now);
                }
                None
            }
            Answer::Missed { peer } => {
                self.fail(&flight.roots, peer.as_deref(), now);
                None
            }
            Answer::Chunks { peer, chunks, end } => {
                let mut broken = None;
                let mut came = HashSet::new();
                let mut again = Vec::new();
                for chunk in chunks {
                    let root = chunk.beacon_block_root;
                    match self.keep(&flight.roots, &mut came, chunk, &peer, now) {
                        Ok(true) => {}
                        Ok(false) => again.push(root),
                        Err(why) => {
                            broken.get_or_insert(why);
                        }
                    }
                }
                self.fail(&again, peer.as_deref(), now);
                let mut missed = flight.roots;
                missed.retain(|root| !came.contains(root));
                let fault = broken.is_some() || end == AnswerEnd::Fault;
                if fault {
                    self.rest(peer.as_deref(), now + PEER_REST);
                } else if end == AnswerEnd::Refused {
                    self.rest(peer.as_deref(), now + ERROR_REST);
                }
                if end == AnswerEnd::Cut && !fault && !came.is_empty() {
                    self.release(&missed, None);
                } else {
                    self.fail(&missed, peer.as_deref(), now);
                }
                broken
            }
        }
    }

    /// Ends each request that is out past its time.
    pub fn on_time(&mut self, now: Instant) {
        let over: Vec<Flight> = self
            .flights
            .extract_if(.., |flight| now >= flight.until)
            .collect();
        for flight in over {
            self.make_due(flight.id);
            self.fail(&flight.roots, None, now);
        }
    }

    /// The next envelope that [`Self::run`] would give to the core. It must end in [`Self::settle`].
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn hooked_next_ready(&mut self, now: Instant) -> Option<ReadyEnvelope> {
        self.next_ready(now)
    }

    /// The next envelope for the core whose data is available, the one that waits longest. Nothing while
    /// the caller has one: each one ends in [`Self::settle`]. [`Self::run`] sees to that, so this is private.
    fn next_ready(&mut self, now: Instant) -> Option<ReadyEnvelope> {
        if self.out.is_some() {
            return None;
        }
        let entry = self
            .pending
            .iter_mut()
            .filter_map(|(root, entry)| match entry.state {
                State::Held(_, at) if at <= now && is_available(&self.data, root) => {
                    Some((at, entry.seq, entry))
                }
                _ => None,
            })
            .min_by_key(|(at, seq, _)| (*at, *seq))?
            .2;
        let State::Held(item, _) = std::mem::replace(&mut entry.state, State::Out) else {
            return None;
        };
        self.out = Some((item.root, item.ssz.len()));
        Some(item)
    }

    /// The SSZ bytes of the envelopes that wait for the core, with the one that the caller has.
    #[must_use]
    pub fn waiting_bytes(&self) -> usize {
        let held = self.pending.values().map(|entry| match &entry.state {
            State::Held(item, _) => item.ssz.len(),
            _ => 0,
        });
        held.sum::<usize>() + self.out.map_or(0, |(_, bytes)| bytes)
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

    /// `true` when there is a verdict on the payload of `root` and it is still remembered.
    #[must_use]
    pub fn filled(&self, root: Root) -> bool {
        self.filled.contains(&root)
    }

    /// Roots that left the queue with no envelope.
    #[must_use]
    pub fn abandoned(&self) -> u64 {
        self.abandoned.get()
    }

    /// There is a verdict on the payload of `root`. The root is not fetched again.
    pub fn imported(&mut self, root: Root) {
        self.out.take_if(|(out, _)| *out == root);
        if self.pending.remove(&root).is_some() {
            self.remember(root);
        }
    }

    /// The core did not take `item`.
    ///
    /// [`RefuseWhy::Later`] keeps `item` for another try, at most [`MAX_HOLDS`] times. While the data of the
    /// block is not available, `item` waits for that, and no try is used. After the others the root is
    /// asked of another peer.
    pub fn refuse(&mut self, item: ReadyEnvelope, why: RefuseWhy, now: Instant) {
        let root = item.root;
        self.out.take_if(|(out, _)| *out == root);
        let first = self.limits.retry_every;
        let Some(entry) = self.pending.get_mut(&root) else {
            return;
        };
        if why == RefuseWhy::Later && !is_available(&self.data, &root) {
            entry.state = State::Held(item, now);
            return;
        }
        if why != RefuseWhy::Later || entry.holds >= MAX_HOLDS {
            entry.holds = 0;
            if why == RefuseWhy::NotThisOne {
                entry.refused.push_back(self.hasher.hash_one(&item.ssz));
                if entry.refused.len() > MAX_REFUSED {
                    entry.refused.pop_front();
                }
            }
            if why == RefuseWhy::NotNow {
                entry.not_now.push(self.hasher.hash_one(&item.ssz));
            }
            if why == RefuseWhy::Forged {
                self.rest(item.peer.as_deref(), now + PEER_REST);
            }
            return self.fail(&[root], item.peer.as_deref(), now);
        }
        entry.holds += 1;
        entry.state = State::Held(item, now + wait(first, MAX_HOLD_WAIT, entry.holds));
    }

    /// Applies the answer of the core for `item`. `None` is an item that the core did not take.
    pub fn settle(&mut self, item: ReadyEnvelope, outcome: Option<&Outcome>, now: Instant) {
        match outcome {
            Some(Outcome::PayloadVerified { .. } | Outcome::AlreadyImported { .. }) => {
                self.imported(item.root);
            }
            Some(Outcome::InvalidEnvelope(BadEnvelope::Payload(_))) => self.imported(item.root),
            Some(Outcome::InvalidEnvelope(BadEnvelope::Signature(_))) => {
                self.refuse(item, RefuseWhy::Forged, now);
            }
            Some(Outcome::InvalidEnvelope(BadEnvelope::Contents(_))) => {
                self.refuse(item, RefuseWhy::NotThisOne, now);
            }
            Some(Outcome::EnvelopeNotTaken(_)) => self.refuse(item, RefuseWhy::NotNow, now),
            _ => self.refuse(item, RefuseWhy::Later, now),
        }
    }

    /// When the time alone changes something after `now`.
    #[must_use]
    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        let waits = self.pending.values().filter_map(|entry| match entry.state {
            State::Due(at) => at,
            State::Held(_, at) => Some(at),
            State::Room(_) | State::Asked | State::Out => None,
        });
        let flights = self.flights.iter().map(|flight| flight.until);
        let waits = waits.chain(self.limited_until).filter(|at| *at > now);
        waits.chain(flights).min()
    }

    /// Drives the queue: `ask` sends a request, and `import` gives an envelope to the core and
    /// waits for its answer. Ends when no [`EnvelopeRoots`] is left.
    pub async fn run<Asked, Imported>(
        mut self,
        ask: impl Fn(EnvelopeQuery) -> Asked,
        import: impl Fn(SignedExecutionPayloadEnvelope<E>) -> Imported,
        mut lost: mpsc::UnboundedReceiver<(Root, Slot)>,
        mut finalized: watch::Receiver<Slot>,
    ) where
        Asked: Future<Output = Answer>,
        Imported: Future<Output = Option<Outcome>>,
    {
        let mut asking = Vec::new();
        let decoding = Arc::clone(&self.decoding);
        let mut importing = None;
        let mut data = self.data.clone();
        loop {
            let now = Instant::now();
            let slot = *finalized.borrow_and_update();
            self.on_finalized(slot);
            while let Some(query) = self.next_query(now) {
                let (id, time) = (query.id, query.time);
                let answer = ask(query);
                asking.push(Box::pin(async move {
                    let answer = tokio::time::timeout(time, answer).await;
                    (id, answer.unwrap_or(Answer::Missed { peer: None }))
                }));
            }
            if importing.is_none() {
                importing = self
                    .next_ready(now)
                    .map(|item| Box::pin(decode_and_import(item, &import, &decoding)));
            }
            let wake = self.next_wake(now);
            tokio::select! {
                got = lost.recv() => match got {
                    Some((root, slot)) => self.enqueue(root, slot),
                    None => return,
                },
                Ok(()) = finalized.changed() => {}
                Ok(()) = data.changed() => {}
                (id, answer) = first_done(&mut asking) => {
                    if let Some(why) = self.on_answer(id, answer, Instant::now()) {
                        tracing::debug!(?why, "an envelope chunk broke a rule");
                    }
                }
                (item, outcome) = done(&mut importing) => {
                    importing = None;
                    self.settle(item, outcome.as_ref(), Instant::now());
                }
                () = tokio::time::sleep_until(wake.unwrap_or(now)), if wake.is_some() => {
                    self.on_time(Instant::now());
                }
            }
        }
    }

    /// Keeps `chunk` for the core when it is the envelope of a root in `asked` that is not in `came`.
    /// `false` if it is one that never imports, or that the EL did not take in this round.
    fn keep(
        &mut self,
        asked: &[Root],
        came: &mut HashSet<Root>,
        chunk: GotEnvelope,
        peer: &Option<String>,
        now: Instant,
    ) -> Result<bool, Reject> {
        let root = chunk.beacon_block_root;
        if !asked.contains(&root) {
            return Err(Reject::Unrequested);
        }
        if came.contains(&root) {
            return Err(Reject::Duplicate);
        }
        // Finality can pass the block while the request is out.
        let Some(entry) = self.pending.get_mut(&root) else {
            return Ok(true);
        };
        if chunk.digest != (self.digest_at)(entry.slot) {
            return Err(Reject::WrongContext);
        }
        let key = SignedExecutionPayloadEnvelope::<E>::check_ssz(&chunk.ssz)
            .map_err(|_| Reject::Undecoded)?;
        if key.beacon_block_root != root {
            return Err(Reject::Undecoded);
        }
        came.insert(root);
        if entry.has_refused() {
            let hash = self.hasher.hash_one(&chunk.ssz);
            if entry.refused.contains(&hash) || entry.not_now.contains(&hash) {
                return Ok(false);
            }
        }
        let item = ReadyEnvelope {
            root,
            slot: entry.slot,
            peer: peer.clone(),
            ssz: chunk.ssz,
        };
        entry.holds = 0;
        entry.state = State::Held(item, now);
        Ok(true)
    }

    /// `peer` is not asked before `until`, or before the end of a longer rest.
    fn rest(&mut self, peer: Option<&str>, until: Instant) {
        let Some(peer) = peer else {
            return;
        };
        let rest = self.resting.entry(peer.to_owned()).or_insert(until);
        *rest = until.max(*rest);
        keep_longest(&mut self.resting, MAX_PEERS);
    }

    /// `peer` did not give `roots`. An attempt of each one is used.
    fn fail(&mut self, roots: &[Root], peer: Option<&str>, now: Instant) {
        for root in roots {
            let Some(entry) = self.pending.get_mut(root) else {
                continue;
            };
            if let Some(peer) = peer.filter(|peer| !entry.tried.iter().any(|known| known == peer)) {
                entry.tried.push_back(peer.to_owned());
                if entry.tried.len() > MAX_PEERS {
                    entry.tried.pop_front();
                }
            }
            entry.attempts = entry.attempts.saturating_add(1);
            entry.state = State::Due(None);
            if entry.attempts >= self.limits.max_attempts {
                end_round(entry, now);
            }
        }
    }

    /// No peer is left for `root`. After a round each one can be asked again. If none was asked
    /// yet, one can connect at any time.
    fn no_peer(&mut self, root: &Root, now: Instant) {
        let Some(entry) = self.pending.get_mut(root) else {
            return;
        };
        if entry.tried.is_empty() {
            entry.state = State::Due(Some(now + self.limits.retry_every));
        } else {
            entry.tried.clear();
            end_round(entry, now);
        }
    }

    /// `roots` can go out again at `at`, or now. No attempt is used.
    fn release(&mut self, roots: &[Root], at: Option<Instant>) {
        for root in roots {
            if let Some(entry) = self.pending.get_mut(root) {
                entry.state = State::Due(at);
            }
        }
    }

    /// The request `id` is over, so the roots that wait for its room can go out again.
    fn make_due(&mut self, id: u64) {
        for entry in self.pending.values_mut() {
            if matches!(entry.state, State::Room(other) if other == id) {
                entry.state = State::Due(None);
            }
        }
    }

    /// `true` when the bytes that wait for the core are within the limit. The envelopes that the core
    /// gave back most often make room, and then those whose data is not available.
    fn make_room(&mut self, now: Instant) -> bool {
        while self.waiting_bytes() > self.limits.max_waiting_bytes {
            let given_back = self
                .pending
                .iter_mut()
                .filter(|(_, entry)| matches!(entry.state, State::Held(..)))
                .map(|(root, entry)| (is_available(&self.data, root), entry))
                .filter(|(has_data, entry)| entry.holds > 0 || !has_data)
                .max_by_key(|(_, entry)| (entry.holds, Reverse(entry.seq)));
            let Some((has_data, entry)) = given_back else {
                return false;
            };
            entry.holds = 0;
            if has_data {
                end_round(entry, now);
            } else {
                entry.state = State::Due(None);
            }
        }
        true
    }

    /// `root` has no place in the queue. The oldest one past the cap is lost.
    fn remember_dropped(&mut self, root: Root, slot: Slot) {
        self.dropped.push_back((root, slot));
        if self.dropped.len() > self.limits.max_pending {
            self.dropped.pop_front();
            self.abandoned.inc();
        }
    }

    /// Queues the roots of [`Self::dropped`] whose data came.
    fn take_back(&mut self) {
        let dropped = self.dropped.iter().copied();
        let came: Vec<_> = dropped
            .filter(|(root, _)| is_available(&self.data, root))
            .collect();
        for (root, slot) in came {
            self.enqueue(root, slot);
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
}

/// Drops the peers of `table` with the least time left, past `most` of them.
fn keep_longest(table: &mut HashMap<String, Instant>, most: usize) {
    while table.len() > most {
        let first = table.iter().min_by_key(|(_, until)| **until);
        let Some(first) = first.map(|(peer, _)| peer.clone()) else {
            return;
        };
        table.remove(&first);
    }
}

/// `entry` has no envelope after a round. It waits longer after each one.
fn end_round(entry: &mut Entry, now: Instant) {
    entry.attempts = 0;
    entry.rounds = entry.rounds.saturating_add(1);
    let mut wait = wait(ROUND_WAIT, MAX_ROUND_WAIT, entry.rounds);
    if entry.has_refused() {
        wait = REFUSED_ROUND_WAIT;
    }
    entry.not_now.clear();
    entry.state = State::Due(Some(now + wait));
}

/// The output of the first of `calls` that ends, which leaves them. Nothing for ever while there is
/// none.
async fn first_done<F: Future>(calls: &mut Vec<Pin<Box<F>>>) -> F::Output {
    std::future::poll_fn(|cx| {
        for place in 0..calls.len() {
            if let Poll::Ready(output) = calls[place].as_mut().poll(cx) {
                drop(calls.swap_remove(place));
                return Poll::Ready(output);
            }
        }
        Poll::Pending
    })
    .await
}

/// Decodes `item` off the async threads, with a permit of `decoding`, and gives it to `import`. SSZ
/// that does not decode is a fault of the peer, as a signature that is not valid.
async fn decode_and_import<E: EthSpec, Imported>(
    item: ReadyEnvelope,
    import: impl Fn(SignedExecutionPayloadEnvelope<E>) -> Imported,
    decoding: &Semaphore,
) -> (ReadyEnvelope, Option<Outcome>)
where
    Imported: Future<Output = Option<Outcome>>,
{
    let _permit = decoding.acquire().await;
    let decoding = tokio::task::spawn_blocking(move || (item.decode::<E>(), item));
    let (decoded, item) = decoding.await.expect("the decoder does not panic");
    let outcome = match decoded {
        Ok(envelope) => import(envelope).await,
        Err(why) => Some(Outcome::InvalidEnvelope(BadEnvelope::Signature(
            why.to_string(),
        ))),
    };
    (item, outcome)
}

/// Adds roots to the queue of [`EnvelopeFetch::run`], from any part of the node.
#[derive(Debug, Clone)]
pub struct EnvelopeRoots(mpsc::UnboundedSender<(Root, Slot)>);

impl EnvelopeRoots {
    /// Asks for the envelope of block `root` at `slot`. The channel has no limit of its own, so call
    /// this once for a block, and only for one in fork choice.
    pub fn ask(&self, root: Root, slot: Slot) {
        // The fetch ends with the node.
        let _ = self.0.send((root, slot));
    }

    /// The hook of [`ChainCore::with_lost_envelopes`](crate::core::ChainCore::with_lost_envelopes).
    /// The core tells each block once.
    pub fn hook(&self) -> impl Fn(Root, Slot) + Send + 'static {
        let roots = self.clone();
        move |root, slot| roots.ask(root, slot)
    }
}

/// The two ends of the queue: [`EnvelopeRoots`] takes the roots, and [`EnvelopeFetch::run`] gets
/// them.
#[must_use]
pub fn lost_envelopes() -> (EnvelopeRoots, mpsc::UnboundedReceiver<(Root, Slot)>) {
    let (lost, told) = mpsc::unbounded_channel();
    (EnvelopeRoots(lost), told)
}

/// Imports `envelope` and waits for the answer of the core. `None` when the core did not take it.
pub async fn import_envelope<E: Preset>(
    core: &CoreSender<E>,
    envelope: SignedExecutionPayloadEnvelope<E>,
) -> Option<Outcome> {
    let served = submit_envelope(core, envelope).ok()?.await.ok()?;
    Some(served.outcome)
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
    let sender = peer.clone();
    let chunks = move |end| Answer::Chunks {
        peer: sender,
        chunks,
        end,
    };
    if code == ErrorCode::Unspecified as i32 && detail.is_empty() {
        return chunks(AnswerEnd::Short);
    }
    match disposition(code, detail) {
        Disposition::NotSent => Answer::NotSent,
        Disposition::NoRoom => Answer::NoRoom { peer },
        Disposition::NoPeer => Answer::NoPeer,
        Disposition::Fault => chunks(AnswerEnd::Fault),
        Disposition::Partial => chunks(AnswerEnd::Short),
        Disposition::Refused => chunks(AnswerEnd::Refused),
        Disposition::Cut => chunks(AnswerEnd::Cut),
        Disposition::Miss if peer.is_none() && code == ErrorCode::ResourceUnavailable as i32 => {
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
        // After the 40 s that cl-p2p takes at most, and before the fetch stops its wait.
        let limit = query.time.saturating_sub(super::ANSWER_GRACE);
        let silent = || {
            let code = ErrorCode::DeadlineExceeded;
            Err(ContractError::new(code, "cl-p2p gives no answer"))
        };
        let read = self.envelopes.within(limit, read).await;
        match read.unwrap_or_else(silent) {
            Err(err)
                if err.code() == ErrorCode::ContractViolation
                    && err.detail().contains("error code 0") =>
            {
                Answer::Missed { peer }
            }
            // Our link failed. The peer of the chunks that came has no fault.
            Err(_) if !chunks.is_empty() && !broken => Answer::Chunks {
                peer,
                chunks,
                end: AnswerEnd::Cut,
            },
            Err(err) => ended(err.code() as i32, err.detail(), None, Vec::new(), false),
            Ok(()) => ended(code, &detail, peer, chunks, broken),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fetcher that has the data of each of `roots`, with each one queued.
    fn fetch_of(roots: &[Root]) -> EnvelopeFetch<consensus_types::Minimal> {
        let available = roots.iter().map(|root| (*root, DaStatus::Available));
        let (_statuses, data) = watch::channel(available.collect::<DaStatuses>());
        let mut fetch = EnvelopeFetch::new(Arc::new(|_| [1; 4]), data, &mut Registry::default());
        for root in roots {
            fetch.enqueue(*root, 1);
        }
        fetch
    }

    /// The table of the limits holds only the peers whose roots still count, also when no root is due.
    #[test]
    fn a_peer_leaves_the_table_when_its_roots_no_longer_count() {
        let mut fetch = fetch_of(&[Root::repeat_byte(1)]);
        let mut now = Instant::now();
        for n in 0..100 {
            let id = fetch.next_query(now).expect("a request").id;
            assert_eq!(fetch.busy.len(), 0, "{n}");
            let peer = Some(n.to_string());
            fetch.on_answer(id, Answer::Missed { peer }, now);
            assert_eq!(fetch.busy.len(), 1, "{n}");
            now += MAX_ROUND_WAIT;
        }
        fetch.next_query(now).expect("a request");
        let id = fetch.flights[0].id;
        let peer = Some("last".to_owned());
        fetch.on_answer(id, Answer::Missed { peer }, now);
        fetch.on_finalized(1);
        assert_eq!((fetch.len(), fetch.busy.len()), (0, 1));
        assert!(fetch.next_query(now + PEER_ROOT_EVERY).is_none());
        assert_eq!(fetch.busy.len(), 0, "no root is due");
    }

    /// A full table of the limits stops no request. One more peer drops the one with the least time left.
    #[test]
    fn a_full_table_forgets_the_peer_with_the_least_time_left() {
        let mut fetch = fetch_of(&[1, 2, 3].map(Root::repeat_byte));
        let now = Instant::now();
        for n in 0..MAX_BUSY {
            fetch.busy.insert(n.to_string(), now + time_of(n + 1));
        }
        let query = fetch.next_query(now).expect("a full table stops nothing");
        assert_eq!(query.roots.len(), 3);
        let peer = Some("new".to_owned());
        fetch.on_answer(query.id, Answer::Missed { peer }, now);
        assert_eq!(fetch.busy.len(), MAX_BUSY);
        let has = ["new", "1", "0"].map(|peer| fetch.busy.contains_key(peer));
        assert_eq!(has, [true, true, false]);
    }

    /// A request leaves out at most [`crate::fetch::MAX_EXCLUDED`] peers. Those at their limit with the least
    /// time left are asked, so a full table stops no request.
    #[test]
    fn a_request_leaves_out_no_more_peers_than_cl_p2p_takes() {
        let mut fetch = fetch_of(&[Root::repeat_byte(1)]);
        let now = Instant::now();
        fetch.resting.insert("rests".to_owned(), now + PEER_REST);
        for n in 0..MAX_BUSY {
            let full = now + time_of(PEER_ROOTS + n);
            fetch.busy.insert(n.to_string(), full);
        }
        let exclude = fetch.next_query(now).expect("a request").exclude;
        assert_eq!(exclude.len(), crate::fetch::MAX_EXCLUDED);
        let has = ["rests", "1", "0"].map(|peer| exclude.iter().any(|known| known == peer));
        assert_eq!(has, [true, true, false]);
    }

    /// With no place left in `exclude`, no peer is left out for its limit, so the request does not wait.
    #[test]
    fn a_request_with_no_place_for_a_peer_at_its_limit_does_not_wait_for_it() {
        let root = Root::repeat_byte(1);
        let mut fetch = fetch_of(&[root]);
        let now = Instant::now();
        let full = now + time_of(PEER_ROOTS);
        fetch.busy.insert("full".to_owned(), full);
        fetch.limited_until = Some(now + LIMITED_WAIT);
        assert!(fetch.next_query(now).is_none(), "full is left out");
        for n in 0..MAX_PEERS {
            let rests = format!("rests {n}");
            fetch.resting.insert(rests, now + PEER_REST);
            let entry = fetch.pending.get_mut(&root).unwrap();
            entry.tried.push_back(format!("tried {n}"));
        }
        let exclude = fetch.next_query(now).expect("a request").exclude;
        assert_eq!(exclude.len(), crate::fetch::MAX_EXCLUDED);
        assert!(!exclude.contains(&"full".to_owned()));
        assert!(!fetch.flights[0].is_limited);
    }

    #[test]
    fn a_pool_or_share_limit_is_not_a_peer_fault() {
        assert_eq!(
            disposition(
                ErrorCode::ResourceUnavailable as i32,
                "an envelope response of 10 bytes does not fit a share of 4"
            ),
            Disposition::NoRoom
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
            Disposition::NoPeer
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
        assert_eq!(
            disposition(
                ErrorCode::DeadlineExceeded as i32,
                "1 of 2 envelopes came, and the time is over"
            ),
            Disposition::Cut
        );
    }

    /// The chunks that came are kept, whatever ended the answer. The roots that a cut answer does not
    /// have are not missed.
    #[test]
    fn an_answer_keeps_its_chunks_and_says_why_there_are_no_more() {
        let chunk = || GotEnvelope {
            digest: [1; 4],
            beacon_block_root: Root::repeat_byte(1),
            ssz: vec![1],
        };
        for (code, detail, want) in [
            (
                ErrorCode::ResourceUnavailable,
                "1 of 2 envelopes came",
                AnswerEnd::Short,
            ),
            (
                ErrorCode::ResourceUnavailable,
                "1 of 2 envelopes came, and the next one does not fit a share",
                AnswerEnd::Cut,
            ),
            (
                ErrorCode::DeadlineExceeded,
                "1 of 2 envelopes came, and the time is over",
                AnswerEnd::Cut,
            ),
            (
                ErrorCode::Invalid,
                "1 of 2 envelopes came, and the next chunk broke a rule",
                AnswerEnd::Fault,
            ),
            (
                ErrorCode::ResourceUnavailable,
                "1 of 2 envelopes came, and the peer sent error 3",
                AnswerEnd::Refused,
            ),
        ] {
            match ended(code as i32, detail, None, vec![chunk()], false) {
                Answer::Chunks { chunks, end, .. } => {
                    assert_eq!((chunks, end), (vec![chunk()], want), "{detail}");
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
            Answer::Chunks {
                peer: Some(_),
                end: AnswerEnd::Fault,
                ..
            }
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
