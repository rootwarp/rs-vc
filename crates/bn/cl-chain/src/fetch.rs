//! Fetch of an unknown parent by root, through `RequestBlocksByRoot`.
//!
//! [`ParentFetch`] holds the lookups, and [`ParentFetch::run`] drives them: one request and one import
//! at a time. The roots come from each [`ParentHandle`]: import, for the parent that a block needs, and
//! gossip, for a block whose parent is not known, or which needs the payload of its parent before that
//! payload is verified. Of the second kind the block itself is asked for, with its ancestors, as gossip
//! does not keep its bytes.
//!
//! # Made-up blocks
//!
//! Any peer can send a gossip block with a parent that does not exist. So a lookup is of gossip or of
//! import, and its ancestors are too. One that both want is of import.
//!
//! - Gossip has at most [`MAX_GOSSIP_LOOKUPS`] lookups and half of the bytes. One peer has at most
//!   [`MAX_LOOKUPS_PER_PEER`] blocks. With their ancestors it has at most one walk of [`MAX_DEPTH`].
//! - When gossip is full, an ancestor takes the place of a gossip lookup without a block, so made-up
//!   blocks slow an honest walk and do not end it.
//! - The lookups of import are asked for first and imported first, and they take the place and the bytes
//!   of gossip when there is no room. After a request that import leads, gossip leads one.
//! - A gossip block without a known parent gets no lookup more than [`MAX_DEPTH`] slots after the head: a
//!   walk does not reach the head then, and cl-sync brings these slots. A block that needs only the payload
//!   of its parent has no walk, and gossip checked its slot and its signature. So it has no such limit.
//!
//! # A block that does not import
//!
//! If the core proves the block invalid, its peer is at fault, and the blocks on it are dropped. An
//! invalid signature proves less, because the root of the block does not commit to it: the peer is at
//! fault, the blocks stay, and another peer is asked. Any other refusal says nothing about the block:
//! the payload of its parent can come later, or the queue was full. It is tried again after
//! [`Limits::retry_every`], twice as long after each try, up to [`MAX_IMPORT_WAIT`], until the time of
//! its lookup is over. While only the payload of its parent is missing, the wait is at most
//! [`MAX_PAYLOAD_WAIT`], because the head stays on the parent for that time. A payload that is INVALID or
//! never comes ends the lookup at the end of its time.
//!
//! The peer that sent such a block is asked for it first, for [`SENDER_TIME`] at most: few other peers can
//! have the block before the payload of its parent is there. If that peer left, another one is asked.
//!
//! # Bounds
//!
//! cl-p2p's blocks are checked again here and imported through [`submit_import`] once the parent
//! is known. [`MAX_PENDING_BYTES`] is 32 MiB of SSZ held while a parent is missing. A block that
//! does not fit is not a peer fault. Each lookup asks at most [`MAX_ATTEMPTS`] peers. Depth
//! [`MAX_DEPTH`] and a parent at or below the finalized slot end the walk.
//! `chain_parent_fetch_range_sync` is only a count. Nothing reads it, and range sync does not start.
//!
//! Missing execution payload envelopes are [`envelopes`].

pub(crate) mod calls;
pub mod envelopes;

use crate::core::{CoreSender, Outcome, PeerKey};
use calls::Calls;
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::primitives::{Root, Slot};
use consensus_types::{EthSpec, ForkSchedule};
use ethswarm_proto::common::{ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ipc::frame::Inbound;
use ipc::{ContractError, Link};
use pb::network_service_client::NetworkServiceClient;
use pb::response_chunk::Result as Item;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::registry::Registry;
use state_transition::{Preset, StfError};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tonic::body::Body as RequestBody;
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// SSZ bytes of blocks held while their parents are missing.
pub const MAX_PENDING_BYTES: usize = 32 << 20;

/// Lookups at once. One request names at most 128, and a cut leaves the rest queued,
/// so the table holds more than one full request. A stranger does not evict an anchored one.
pub const MAX_PENDING: usize = 256;

/// The deepest parent requested by root. The next one is a [`RangeGap`].
pub const MAX_DEPTH: u32 = 32;

/// Peers asked for one root.
pub const MAX_ATTEMPTS: u8 = 3;

/// Lookups for the blocks of gossip at once \[est\]: half of the table.
pub const MAX_GOSSIP_LOOKUPS: usize = MAX_PENDING / 2;

/// The lookups that one gossip peer has when it can still add a block \[est\]. A peer normally has one or
/// two blocks for each slot.
pub const MAX_LOOKUPS_PER_PEER: usize = 8;

/// The longest wait before a block that the core did not take is tried again \[est\].
pub const MAX_IMPORT_WAIT: Duration = Duration::from_secs(8);

/// The longest wait of a block that needs the payload of its parent \[est\]. A try that comes too early
/// has no VerifyBls call.
pub const MAX_PAYLOAD_WAIT: Duration = Duration::from_secs(2);

/// The time of a request to the sender of a gossip block \[est\]. No other request is out meanwhile.
pub const SENDER_TIME: Duration = Duration::from_secs(2);

/// The wants that wait for the fetcher \[est\].
const WANTED: usize = MAX_PENDING;

/// How much longer than cl-p2p the fetcher waits for an answer \[est\]: the answer at the end of that
/// time names the silent peer, which the next attempt leaves out.
const ANSWER_GRACE: Duration = Duration::from_secs(1);

/// Roots in one `RequestBlocksByRoot`. The spec maximum. cl-p2p may ask fewer.
pub const MAX_ROOTS_PER_REQUEST: usize = 128;

const ROOTS_PER_CALL: usize = 2;

/// The most peers named in `PeerTarget.exclude`.
const MAX_EXCLUDED: usize = 128;

/// The bounds of one fetcher.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Lookups at once.
    pub max_pending: usize,
    /// SSZ bytes held at once.
    pub max_bytes: usize,
    /// The deepest parent requested by root.
    pub max_depth: u32,
    /// Peers asked for one root.
    pub max_attempts: u8,
    /// Roots in one request.
    pub max_roots: usize,
    /// The time of one request.
    pub request_time: Duration,
    /// The time of a lookup from the moment it is queued.
    pub job_time: Duration,
    /// The wait before an attempt that asked no peer is tried again.
    pub retry_every: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_pending: MAX_PENDING,
            max_bytes: MAX_PENDING_BYTES,
            max_depth: MAX_DEPTH,
            max_attempts: MAX_ATTEMPTS,
            max_roots: MAX_ROOTS_PER_REQUEST,
            request_time: Duration::from_secs(10),
            job_time: Duration::from_secs(45),
            retry_every: Duration::from_millis(500),
        }
    }
}

/// What the chain already knows. The fetcher does not read the core itself.
pub struct ChainView {
    /// The fork digest of the epoch of `slot`.
    pub digest_at: Arc<dyn Fn(Slot) -> [u8; 4] + Send + Sync>,
    /// `true` when the block is already imported, or is the anchor.
    pub known: Arc<dyn Fn(Root) -> bool + Send + Sync>,
    /// The finalized slot. Nothing at or below it is asked for.
    pub finalized: Arc<dyn Fn() -> Slot + Send + Sync>,
    /// The slot of the head.
    pub head: Arc<dyn Fn() -> Slot + Send + Sync>,
}

/// A parent that will not be requested by root. Nothing reads this. Range sync does not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeGap {
    /// The root that was not requested.
    pub root: Root,
    /// Its depth in the walk. The first missing parent is depth 1.
    pub depth: u32,
    /// Why the walk stopped.
    pub why: GapWhy,
}

/// Why a walk stopped short of a parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapWhy {
    /// The parent is deeper than [`MAX_DEPTH`].
    Depth,
    /// The block does not fit in [`MAX_PENDING_BYTES`].
    Bytes,
}

/// A lookup that left the queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchEnd {
    /// The attempts, or the job time, ran out.
    GaveUp(Root),
    /// The parent is at or below the finalized slot.
    Finalized(Root),
}

/// A peer that sent a block the checks refuse. Only this peer is at fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerFault {
    /// The libp2p peer id, base58.
    pub peer: String,
    /// The root the request named, when the answer names none.
    pub root: Root,
    /// Why, for the log.
    pub why: String,
}

/// A block whose parent is known, ready for [`submit_import`]. Parents come first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBlock {
    /// `hash_tree_root(message)`.
    pub root: Root,
    /// `message.slot`.
    pub slot: Slot,
    /// `message.parent_root`.
    pub parent: Root,
    /// The SSZ the peer sent.
    pub ssz: Vec<u8>,
    /// The peer that sent it.
    pub peer: String,
}

/// One request the fetcher wants sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocksQuery {
    /// Roots, at most [`MAX_ROOTS_PER_REQUEST`], in the order they were queued.
    pub roots: Vec<Root>,
    /// The peer to ask. `None` lets cl-p2p pick one.
    pub peer: Option<String>,
    /// Peers the request must not ask.
    pub exclude: Vec<String>,
    /// How long the request may take.
    pub time: Duration,
}

/// One block a peer sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GotBlock {
    /// The context digest on the chunk.
    pub digest: [u8; 4],
    /// The SSZ of the signed block.
    pub ssz: Vec<u8>,
}

/// How the request ended. A cut, a missing block, and a block that does not fit are not faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerEnd {
    /// Every root was asked. A root with no block was missing.
    Done,
    /// Only the first `asked` roots were sent. cl-p2p's own limit.
    Cut { asked: usize },
    /// A declared length does not fit the share. Only these roots were asked.
    DoesNotFit { asked: usize },
    /// The answer broke a check. No block of it is kept.
    Invalid,
    /// No peer was asked, or cl-p2p is overloaded. The same attempt waits.
    Retry,
    /// The peer was asked and did not answer, or it left.
    Missed,
}

/// What one request brought.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocksGot {
    /// The peer that was asked, if one was.
    pub peer: Option<String>,
    /// The blocks it sent, in arrival order. Empty when [`end`](Self::end) keeps none.
    pub blocks: Vec<GotBlock>,
    /// How the request ended.
    pub end: AnswerEnd,
}

impl BlocksGot {
    /// cl-p2p did not answer in time.
    fn silent() -> Self {
        Self {
            peer: None,
            blocks: Vec::new(),
            end: AnswerEnd::Missed,
        }
    }
}

/// The class of a terminal error on `RequestBlocksByRoot`.
#[must_use]
pub fn classify(code: i32, detail: &str, peer_known: bool) -> AnswerEnd {
    if detail.contains("does not fit") {
        return AnswerEnd::DoesNotFit {
            asked: asked_prefix(detail).unwrap_or(ROOTS_PER_CALL),
        };
    }
    if let Some(asked) = asked_prefix(detail) {
        return AnswerEnd::Cut { asked };
    }
    if detail.contains("blocks came") {
        return AnswerEnd::Done;
    }
    if code == ErrorCode::Invalid as i32 {
        return AnswerEnd::Invalid;
    }
    if code == ErrorCode::Overloaded as i32 || detail.contains("no connected peer") {
        return AnswerEnd::Retry;
    }
    if code == ErrorCode::DeadlineExceeded as i32 {
        return AnswerEnd::Missed;
    }
    if code == ErrorCode::ResourceUnavailable as i32 && !peer_known {
        return AnswerEnd::Retry;
    }
    AnswerEnd::Missed
}

/// `asked N of M` and `asked N of M (C came)`.
fn asked_prefix(detail: &str) -> Option<usize> {
    let rest = detail.strip_prefix("asked ")?;
    let (n, _) = rest.split_once(" of ")?;
    n.parse().ok()
}

/// A root that a part of the node wants.
#[derive(Debug)]
enum Want {
    /// The parent of a block at `child_slot`, which import needs.
    Parent { root: Root, child_slot: Slot },
    /// A gossip block from `peer` at `slot`, whose parent is not known.
    Block {
        root: Root,
        slot: Slot,
        peer: PeerKey,
    },
    /// A gossip block from `peer` at `slot` that needs the payload of its parent.
    AfterPayload {
        root: Root,
        slot: Slot,
        peer: PeerKey,
    },
}

/// The wants of each [`ParentHandle`], for [`ParentFetch::run`].
#[derive(Debug)]
pub struct Wanted(mpsc::Receiver<Want>);

/// Tells the fetcher which blocks are missing. It never waits: past the queue a want is dropped.
#[derive(Debug, Clone)]
pub struct ParentHandle(mpsc::Sender<Want>);

impl ParentHandle {
    /// Import needs `parent`, for a block at `child_slot`. A parent at or below finality queues nothing.
    pub fn want(&self, parent: Root, child_slot: Slot) {
        self.send(Want::Parent {
            root: parent,
            child_slot,
        });
    }

    /// Gossip has the block `root` at `slot` from `peer`, and not its parent.
    pub fn want_block(&self, root: Root, slot: Slot, peer: PeerKey) {
        self.send(Want::Block { root, slot, peer });
    }

    /// Gossip has the block `root` at `slot` from `peer`, with a valid signature. The payload of its parent
    /// is not verified.
    pub fn want_after_payload(&self, root: Root, slot: Slot, peer: PeerKey) {
        self.send(Want::AfterPayload { root, slot, peer });
    }

    fn send(&self, want: Want) {
        if let Err(e) = self.0.try_send(want) {
            tracing::debug!(error = %e, "no lookup for a missing block");
        }
    }
}

/// The two ends of the queue: [`ParentHandle`] takes the roots, and [`ParentFetch::run`] gets them.
#[must_use]
pub fn wanted_parents() -> (ParentHandle, Wanted) {
    let (wants, wanted) = mpsc::channel(WANTED);
    (ParentHandle(wants), Wanted(wanted))
}

struct Stored {
    slot: Slot,
    parent: Root,
    ssz: Vec<u8>,
    peer: String,
}

struct Lookup {
    depth: u32,
    anchored: bool,
    /// The gossip peer whose block it is, or an ancestor of it. `None` for import.
    from: Option<PeerKey>,
    /// The peer to ask first, until it was asked.
    sender: Option<String>,
    attempts: u8,
    excluded: Vec<String>,
    inflight: bool,
    /// Imports that the core did not take.
    tries: u32,
    /// No request and no import before then.
    retry_at: Instant,
    deadline: Instant,
    born: u64,
    held: Option<Stored>,
}

struct InFlight {
    roots: Vec<Root>,
    until: Instant,
}

/// The pending parents of blocks import could not take.
pub struct ParentFetch<E> {
    limits: Limits,
    schedule: ForkSchedule,
    view: ChainView,
    pending: HashMap<Root, Lookup>,
    held_bytes: usize,
    /// Imported blocks that a held block names as its parent.
    have: HashSet<Root>,
    /// The lookup of the block that [`Self::next_import`] gave out.
    importing: Option<(Root, Lookup)>,
    /// [`Self::next_import`] found no block, and does not read the store again before then. `None` after
    /// a change.
    idle_until: Option<Instant>,
    inflight: Option<InFlight>,
    /// Import led the last request, so a due root of gossip leads the next one.
    gossip_turn: bool,
    born: u64,
    ends: Vec<FetchEnd>,
    gaps: Vec<RangeGap>,
    faults: Vec<PeerFault>,
    range_syncs: Counter,
    _spec: std::marker::PhantomData<fn() -> E>,
}

impl<E: EthSpec> ParentFetch<E> {
    /// A fetcher for `schedule`. The range-sync counter is registered on `registry`.
    #[must_use]
    pub fn new(schedule: ForkSchedule, view: ChainView, registry: &mut Registry) -> Self {
        let range_syncs = Counter::default();
        registry.register(
            "chain_parent_fetch_range_sync",
            "Parent walks that stopped for depth or for the byte budget. Nothing reads them, and range sync does not start.",
            range_syncs.clone(),
        );
        Self {
            limits: Limits::default(),
            schedule,
            view,
            pending: HashMap::new(),
            held_bytes: 0,
            have: HashSet::new(),
            importing: None,
            idle_until: None,
            inflight: None,
            gossip_turn: false,
            born: 0,
            ends: Vec::new(),
            gaps: Vec::new(),
            faults: Vec::new(),
            range_syncs,
            _spec: std::marker::PhantomData,
        }
    }

    /// The same fetcher under `limits`.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Queues `parent` of `child` when it is not known and its slot can be above finality.
    pub fn want(&mut self, _child: Root, parent: Root, child_slot: Slot, now: Instant) {
        self.claim(parent);
        if let Some(look) = self.pending.get_mut(&parent) {
            look.anchored = true;
            return;
        }
        if self.is_known(parent) {
            return;
        }
        let finalized = (self.view.finalized)();
        if child_slot <= finalized.saturating_add(1) {
            self.push_end(FetchEnd::Finalized(parent));
            return;
        }
        let look = self.open(1, true, now);
        let _ = self.insert(parent, look);
    }

    /// Queues the gossip block `root` at `slot` from `peer`, whose parent is not known. See the limits in
    /// the module docs.
    pub fn want_block(&mut self, root: Root, slot: Slot, peer: PeerKey, now: Instant) {
        let reach = (self.view.head)().saturating_add(u64::from(self.limits.max_depth));
        if slot <= reach {
            self.want_gossip(root, slot, peer, None, now);
        }
    }

    /// Queues the gossip block `root` at `slot` from `peer`, which needs the payload of its parent. `peer`
    /// is asked first.
    pub fn want_after_payload(&mut self, root: Root, slot: Slot, peer: PeerKey, now: Instant) {
        let sender = peer.id().map(str::to_owned);
        self.want_gossip(root, slot, peer, sender, now);
    }

    fn want_gossip(
        &mut self,
        root: Root,
        slot: Slot,
        peer: PeerKey,
        sender: Option<String>,
        now: Instant,
    ) {
        if slot <= (self.view.finalized)() {
            return;
        }
        if self.pending.contains_key(&root) || self.is_known(root) {
            return;
        }
        if !self.has_room(&peer, MAX_LOOKUPS_PER_PEER) {
            return;
        }
        let mut look = self.open(1, false, now);
        look.from = Some(peer);
        look.sender = sender;
        let _ = self.insert(root, look);
    }

    /// The lookups of each gossip peer.
    fn shares(&self) -> HashMap<&PeerKey, usize> {
        let mut shares = HashMap::new();
        for peer in self.pending.values().filter_map(|look| look.from.as_ref()) {
            *shares.entry(peer).or_default() += 1;
        }
        shares
    }

    /// The lookups of gossip are not at their limit, and those of `peer` are fewer than `share`.
    fn has_room(&self, peer: &PeerKey, share: usize) -> bool {
        let shares = self.shares();
        shares.values().sum::<usize>() < MAX_GOSSIP_LOOKUPS
            && shares.get(peer).is_none_or(|mine| *mine < share)
    }

    /// A place for one more ancestor of a block of `peer`, if that walk is not at its limit. When gossip is
    /// full, a lookup without a block leaves for it: the newest one of the peer with the most lookups. It
    /// is the one of a gossip block. An ancestor leaves only if its peer has more lookups than `peer`.
    fn make_room(&mut self, peer: &PeerKey) -> bool {
        let walk = usize::try_from(self.limits.max_depth).unwrap_or(usize::MAX);
        let shares = self.shares();
        let mine = shares.get(peer).copied().unwrap_or(0);
        if mine >= walk {
            return false;
        }
        if shares.values().sum::<usize>() < MAX_GOSSIP_LOOKUPS {
            return true;
        }
        let empty = self.pending.iter();
        let empty = empty.filter(|(_, look)| look.held.is_none() && !look.inflight);
        let victim = empty
            .filter_map(|(root, look)| {
                let share = *shares.get(look.from.as_ref()?)?;
                let first = look.depth == 1;
                (first || share > mine).then_some((first, share, look.born, *root))
            })
            .max();
        let Some((.., victim)) = victim else {
            return false;
        };
        self.drop_lookup(victim, Some(FetchEnd::GaveUp(victim)));
        true
    }

    /// Import needs `root`: the lookups of it and of its ancestors are no longer of gossip.
    fn claim(&mut self, root: Root) {
        let mut next = Some(root);
        while let Some(root) = next {
            let look = match (self.pending.get_mut(&root), &mut self.importing) {
                (Some(look), _) => look,
                (None, Some((at, look))) if *at == root => look,
                _ => return,
            };
            look.from = None;
            next = look.held.as_ref().map(|held| held.parent);
        }
    }

    /// The next request, or nothing while one is out or no lookup is due. The lookups of import go first,
    /// after one root of gossip if import led the last request: cl-p2p asks at least the first root.
    pub fn next_query(&mut self, now: Instant) -> Option<BlocksQuery> {
        if self.inflight.is_some() {
            return None;
        }
        self.expire(now);
        let mut due: Vec<Root> = self
            .pending
            .iter()
            .filter_map(|(root, look)| {
                Self::due(look, self.limits.max_attempts, now).then_some(*root)
            })
            .collect();
        if due.is_empty() {
            return None;
        }
        due.sort_by_key(|root| {
            let look = &self.pending[root];
            (look.from.is_some(), look.attempts, look.born)
        });
        let of_gossip = |root: &Root| self.pending[root].from.is_some();
        if let Some(at) = due.iter().position(of_gossip).filter(|_| self.gossip_turn) {
            due[..=at].rotate_right(1);
        }
        self.gossip_turn = !of_gossip(&due[0]);
        let lead = self.pending.get(&due[0])?;
        let (exclude, peer) = (lead.excluded.clone(), lead.sender.clone());
        let roots: Vec<Root> = due
            .into_iter()
            .filter(|root| {
                self.pending
                    .get(root)
                    .is_some_and(|look| look.excluded == exclude && look.sender == peer)
            })
            .take(self.limits.max_roots)
            .collect();
        if roots.is_empty() {
            return None;
        }
        for root in &roots {
            if let Some(look) = self.pending.get_mut(root) {
                look.inflight = true;
                look.sender = None;
            }
        }
        let time = self.limits.request_time;
        let time = peer.as_ref().map_or(time, |_| time.min(SENDER_TIME));
        self.inflight = Some(InFlight {
            roots: roots.clone(),
            until: now + time,
        });
        Some(BlocksQuery {
            roots,
            peer,
            exclude: exclude.into_iter().take(MAX_EXCLUDED).collect(),
            time,
        })
    }

    /// Applies `answer` to the request that is out.
    pub fn on_answer(&mut self, answer: BlocksGot, now: Instant) {
        let Some(flight) = self.inflight.take() else {
            return;
        };
        self.idle_until = None;
        let roots = flight.roots;
        match answer.end {
            AnswerEnd::Retry => self.finish_attempt(&roots, now, false, None),
            AnswerEnd::Missed => self.finish_attempt(&roots, now, true, answer.peer),
            AnswerEnd::Invalid => {
                self.blame(
                    answer.peer.clone(),
                    roots.first().copied(),
                    "the answer broke a check",
                );
                self.finish_attempt(&roots, now, true, answer.peer);
            }
            AnswerEnd::DoesNotFit { asked } => {
                let n = asked.min(roots.len());
                let (asked_roots, rest) = roots.split_at(n);
                for root in rest {
                    if let Some(look) = self.pending.get_mut(root) {
                        look.inflight = false;
                    }
                }
                // One peer's declared length is not proof. `hold` drops a block that does not fit.
                self.finish_attempt(asked_roots, now, true, answer.peer);
            }
            AnswerEnd::Done => self.accept(&roots, answer, now),
            AnswerEnd::Cut { asked } => {
                let n = asked.min(roots.len());
                let (asked_roots, rest) = roots.split_at(n);
                for root in rest {
                    if let Some(look) = self.pending.get_mut(root) {
                        look.inflight = false;
                    }
                }
                self.accept(asked_roots, answer, now);
            }
        }
    }

    /// Ends a request that has been out since before `now`.
    pub fn on_time(&mut self, now: Instant) {
        if self
            .inflight
            .as_ref()
            .is_some_and(|flight| now >= flight.until)
        {
            let roots = self
                .inflight
                .take()
                .map(|flight| flight.roots)
                .unwrap_or_default();
            self.finish_attempt(&roots, now, true, None);
        }
        self.expire(now);
    }

    /// The next held block whose parent is known. Its parent is not still held. The answer of the core
    /// goes to [`Self::imported`], [`Self::refuse`], [`Self::bad_signature`], [`Self::put_back`] or
    /// [`Self::await_payload`] before the next call.
    pub fn next_import(&mut self, now: Instant) -> Option<HeldBlock> {
        if self.idle_until.is_some_and(|at| now < at) {
            return None;
        }
        let held = self.pending.iter().filter_map(|(root, look)| {
            let parent = look.held.as_ref()?.parent;
            Some((look.from.is_some(), look.born, look.retry_at, *root, parent))
        });
        let (mut due, waits): (Vec<_>, Vec<_>) = held.partition(|(_, _, at, ..)| *at <= now);
        due.sort_unstable_by_key(|(gossip, born, ..)| (*gossip, *born));
        let ready = due.iter().find(|(.., parent)| {
            let known = &self.view.known;
            self.have.contains(parent) || known(*parent)
        });
        let Some(&(.., root, _)) = ready else {
            let retry = waits.iter().map(|(_, _, at, ..)| *at).min();
            // Another part of the node can import the parent.
            let again = now + self.limits.retry_every;
            self.idle_until = Some(retry.map_or(again, |at| at.min(again)));
            return None;
        };
        let mut look = self.pending.remove(&root)?;
        let held = look.held.take()?;
        self.importing = Some((root, look));
        self.held_bytes = self.held_bytes.saturating_sub(held.ssz.len());
        Some(HeldBlock {
            root,
            slot: held.slot,
            parent: held.parent,
            ssz: held.ssz,
            peer: held.peer,
        })
    }

    /// `root` is imported. Blocks that name it can be imported next.
    pub fn imported(&mut self, root: Root) {
        self.importing = None;
        self.idle_until = None;
        self.have.insert(root);
        let held = self.pending.values().filter_map(|look| look.held.as_ref());
        let parents: HashSet<Root> = held.map(|held| held.parent).collect();
        self.have.retain(|root| parents.contains(root));
    }

    /// `block` failed import. Its descendants are dropped. The peer on `block` is at fault.
    pub fn refuse(&mut self, block: &HeldBlock, why: impl Into<String>) {
        self.importing = None;
        self.idle_until = None;
        self.blame(Some(block.peer.clone()), Some(block.root), why);
        self.abandon_children(block.root);
    }

    /// The signature of `block` is invalid, which its root does not commit to. The peer on `block` is at
    /// fault, and the lookup asks another one. The descendants stay.
    pub fn bad_signature(&mut self, block: &HeldBlock, now: Instant) {
        self.idle_until = None;
        let peer = Some(block.peer.clone());
        self.blame(peer.clone(), Some(block.root), "the signature is invalid");
        if let Some((root, look)) = self.importing.take() {
            self.pending.insert(root, look);
            self.finish_attempt(&[root], now, true, peer.filter(|peer| !peer.is_empty()));
        }
    }

    /// The core did not take `block`, and nobody is at fault. It is held until its next try, or dropped
    /// with its descendants when the time of its lookup is over.
    pub fn put_back(&mut self, block: HeldBlock, now: Instant) {
        self.hold_again(block, now, MAX_IMPORT_WAIT);
    }

    /// [`Self::put_back`] for a block that needs the payload of its parent.
    pub fn await_payload(&mut self, block: HeldBlock, now: Instant) {
        self.hold_again(block, now, MAX_PAYLOAD_WAIT);
    }

    /// Holds `block` until its next try, after `longest` at most.
    fn hold_again(&mut self, block: HeldBlock, now: Instant, longest: Duration) {
        self.idle_until = None;
        let Some((root, mut look)) = self.importing.take() else {
            return;
        };
        if now >= look.deadline {
            self.push_end(FetchEnd::GaveUp(root));
            self.abandon_children(root);
            return;
        }
        let doubled = 2u32.saturating_pow(look.tries);
        let wait = self.limits.retry_every.saturating_mul(doubled);
        look.tries = look.tries.saturating_add(1);
        look.retry_at = now + wait.min(longest);
        self.held_bytes = self.held_bytes.saturating_add(block.ssz.len());
        look.held = Some(Stored {
            slot: block.slot,
            parent: block.parent,
            ssz: block.ssz,
            peer: block.peer,
        });
        self.pending.insert(root, look);
    }

    /// When the time alone changes something after `now`, apart from the request that is out.
    #[must_use]
    pub fn next_wake(&self, now: Instant) -> Option<Instant> {
        let waits = self.pending.values();
        let waits = waits.flat_map(|look| [look.retry_at, look.deadline]);
        waits.filter(|at| *at > now).min()
    }

    /// Drives the lookups of `wanted`: `ask` sends a request, and `import` gives a block to the core and
    /// gives it back with the answer. Ends when no [`ParentHandle`] is left.
    pub async fn run<Asked, Imported>(
        mut self,
        ask: impl Fn(BlocksQuery) -> Asked,
        import: impl Fn(HeldBlock) -> Imported,
        mut wanted: Wanted,
    ) where
        Asked: Future<Output = BlocksGot>,
        Imported: Future<Output = (HeldBlock, Result<(), ImportRefusal>)>,
    {
        let clock = || tokio::time::Instant::now().into_std();
        let mut asking = None;
        let mut importing = None;
        loop {
            let now = clock();
            if asking.is_none() {
                asking = self.next_query(now).map(|query| {
                    let time = query.time + ANSWER_GRACE;
                    Box::pin(tokio::time::timeout(time, ask(query)))
                });
            }
            if importing.is_none() {
                importing = self.next_import(now).map(|block| Box::pin(import(block)));
            }
            self.log();
            let wake = self.next_wake(now);
            tokio::select! {
                want = wanted.0.recv() => match want {
                    Some(Want::Parent { root, child_slot }) => {
                        self.want(root, root, child_slot, clock());
                    }
                    Some(Want::Block { root, slot, peer }) => {
                        self.want_block(root, slot, peer, clock());
                    }
                    Some(Want::AfterPayload { root, slot, peer }) => {
                        self.want_after_payload(root, slot, peer, clock());
                    }
                    None => return,
                },
                answer = done(&mut asking) => {
                    asking = None;
                    self.on_answer(answer.unwrap_or_else(|_| BlocksGot::silent()), clock());
                }
                (block, outcome) = done(&mut importing) => {
                    importing = None;
                    match outcome {
                        Ok(()) => self.imported(block.root),
                        Err(ImportRefusal::Invalid) => self.refuse(&block, "the block is invalid"),
                        Err(ImportRefusal::Signature) => self.bad_signature(&block, clock()),
                        Err(ImportRefusal::NoPayload) => self.await_payload(block, clock()),
                        Err(ImportRefusal::NotImported) => self.put_back(block, clock()),
                    }
                }
                () = tokio::time::sleep_until(wake.unwrap_or(now).into()), if wake.is_some() => {}
            }
        }
    }

    /// Logs what ended since the last call, and forgets it.
    fn log(&mut self) {
        for fault in self.faults.drain(..) {
            let PeerFault { peer, root, why } = fault;
            tracing::info!(%peer, %root, why, "a peer sent a block that is refused");
        }
        for gap in self.gaps.drain(..) {
            tracing::info!(root = %gap.root, depth = gap.depth, why = ?gap.why, "a walk stopped");
        }
        for end in self.ends.drain(..) {
            tracing::debug!(?end, "a block lookup ended");
        }
    }

    /// SSZ bytes held for missing parents.
    #[must_use]
    pub fn pending_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Lookups in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// `true` when no lookup is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// `true` when `root` is queued.
    #[must_use]
    pub fn contains(&self, root: Root) -> bool {
        self.pending.contains_key(&root)
    }

    /// Lookups that left the queue.
    #[must_use]
    pub fn ends(&self) -> &[FetchEnd] {
        &self.ends
    }

    /// Walks that stopped for depth or for the byte budget.
    #[must_use]
    pub fn gaps(&self) -> &[RangeGap] {
        &self.gaps
    }

    /// How many times a walk stopped. The same count as the metric.
    #[must_use]
    pub fn range_syncs(&self) -> u64 {
        self.range_syncs.get()
    }

    /// Peers that sent a block the checks refused.
    #[must_use]
    pub fn faults(&self) -> &[PeerFault] {
        &self.faults
    }

    fn open(&mut self, depth: u32, anchored: bool, now: Instant) -> Lookup {
        self.born = self.born.saturating_add(1);
        Lookup {
            depth,
            anchored,
            from: None,
            sender: None,
            attempts: 0,
            excluded: Vec::new(),
            inflight: false,
            tries: 0,
            retry_at: now,
            deadline: now + self.limits.job_time,
            born: self.born,
            held: None,
        }
    }

    fn insert(&mut self, root: Root, look: Lookup) -> bool {
        if self.pending.contains_key(&root) {
            return false;
        }
        while self.pending.len() >= self.limits.max_pending {
            let Some((victim, held)) = self.victim(look.from.is_some()) else {
                return false;
            };
            // A child that already holds its block stays if its parent has none: dropping the parent
            // must not drop that lookup.
            if held {
                self.drop_lookup(victim, None);
            } else {
                self.take(victim);
            }
        }
        self.pending.insert(root, look);
        true
    }

    /// The lookup that leaves for a new one of gossip or of import, and whether it holds a block. Gossip
    /// takes only the place of gossip without a block. Import takes any place of gossip, and then the
    /// one of an ancestor without a block.
    fn victim(&self, gossip: bool) -> Option<(Root, bool)> {
        let all = self.pending.iter().filter(|(_, look)| !look.inflight);
        let open = all.filter(|(_, look)| {
            let empty = look.held.is_none();
            match look.from {
                Some(_) => empty || !gossip,
                None => empty && !gossip && !look.anchored,
            }
        });
        let victim = open.max_by_key(|(_, look)| {
            let of_gossip = look.from.is_some();
            (of_gossip, look.held.is_none(), look.depth, look.born)
        });
        victim.map(|(root, look)| (*root, look.held.is_some()))
    }

    fn due(look: &Lookup, max_attempts: u8, now: Instant) -> bool {
        !look.inflight
            && look.held.is_none()
            && look.attempts < max_attempts
            && look.retry_at <= now
            && now < look.deadline
    }

    fn accept(&mut self, asked: &[Root], answer: BlocksGot, now: Instant) {
        let peer = answer.peer.clone();
        match self.check(asked, &answer) {
            Err(why) => {
                self.blame(peer.clone(), asked.first().copied(), why);
                self.finish_attempt(asked, now, true, peer);
            }
            Ok(blocks) => {
                let mut by_root: HashMap<Root, Stored> = HashMap::new();
                for block in blocks {
                    by_root.insert(block.0, block.1);
                }
                // First the roots that did not come: an ancestor of a block can take their place.
                let (came, missed): (Vec<Root>, Vec<Root>) =
                    asked.iter().partition(|root| by_root.contains_key(*root));
                self.finish_attempt(&missed, now, true, peer);
                for root in came {
                    if let Some(block) = by_root.remove(&root) {
                        self.hold(root, block, now);
                    }
                }
            }
        }
    }

    fn check(&self, asked: &[Root], answer: &BlocksGot) -> Result<Vec<(Root, Stored)>, String> {
        let wanted: HashSet<Root> = asked.iter().copied().collect();
        let mut seen = HashSet::new();
        let mut blocks = Vec::new();
        let peer = answer.peer.clone().unwrap_or_default();
        for block in &answer.blocks {
            let Some((root, slot, parent)) = read_block::<E>(&block.ssz, &self.schedule) else {
                return Err("did not decode".into());
            };
            if !wanted.contains(&root) {
                return Err("was not asked".into());
            }
            if !seen.insert(root) {
                return Err("came twice".into());
            }
            if (self.view.digest_at)(slot) != block.digest {
                return Err("wrong fork digest".into());
            }
            blocks.push((
                root,
                Stored {
                    slot,
                    parent,
                    ssz: block.ssz.clone(),
                    peer: peer.clone(),
                },
            ));
        }
        Ok(blocks)
    }

    fn hold(&mut self, root: Root, block: Stored, now: Instant) {
        let Some(look) = self.pending.get(&root) else {
            return;
        };
        let (depth, from) = (look.depth, look.from.clone());
        let finalized = (self.view.finalized)();
        if block.slot <= finalized {
            self.drop_lookup(root, Some(FetchEnd::Finalized(root)));
            return;
        }
        if !self.make_fit(from.is_some(), block.ssz.len()) {
            self.signal(root, depth, GapWhy::Bytes);
            self.drop_lookup(root, None);
            return;
        }
        let parent = block.parent;
        let slot = block.slot;
        let len = block.ssz.len();
        if let Some(look) = self.pending.get_mut(&root) {
            look.inflight = false;
            look.held = Some(block);
            self.held_bytes = self.held_bytes.saturating_add(len);
        }
        if from.is_none() {
            self.claim(parent);
        }
        if self.is_known(parent) {
            return;
        }
        if slot <= finalized.saturating_add(1) {
            self.drop_lookup(root, Some(FetchEnd::Finalized(root)));
            return;
        }
        self.note_parent(parent, depth.saturating_add(1), from, now);
    }

    /// Queues `parent`, the ancestor at `depth` of a block of `from`.
    fn note_parent(&mut self, parent: Root, depth: u32, from: Option<PeerKey>, now: Instant) {
        if self.is_known(parent) || self.pending.contains_key(&parent) {
            return;
        }
        if depth > self.limits.max_depth {
            self.signal(parent, depth, GapWhy::Depth);
            // Nothing will fetch this parent, so the blocks that name it cannot be imported.
            self.abandon_children(parent);
            return;
        }
        if from.as_ref().is_some_and(|peer| !self.make_room(peer)) {
            self.abandon_children(parent);
            return;
        }
        let mut look = self.open(depth, false, now);
        look.from = from;
        if !self.insert(parent, look) {
            self.abandon_children(parent);
        }
    }

    /// `true` if a block of `more` bytes fits. Gossip has half of the bytes. For import the blocks of
    /// gossip leave, the largest first.
    fn make_fit(&mut self, gossip: bool, more: usize) -> bool {
        let max = self.limits.max_bytes;
        if more > max {
            return false;
        }
        loop {
            let of_gossip = self.pending.iter().filter(|(_, look)| look.from.is_some());
            let held = of_gossip
                .filter_map(|(root, look)| Some((look.held.as_ref()?.ssz.len(), *root)))
                .collect::<Vec<_>>();
            let fits = self.held_bytes.saturating_add(more) <= max;
            if gossip {
                let bytes: usize = held.iter().map(|(bytes, _)| bytes).sum();
                return fits && bytes.saturating_add(more) <= max / 2;
            }
            if fits {
                return true;
            }
            let Some((_, largest)) = held.into_iter().max() else {
                return false;
            };
            self.drop_lookup(largest, None);
        }
    }

    fn finish_attempt(&mut self, roots: &[Root], now: Instant, count: bool, peer: Option<String>) {
        let mut done = Vec::new();
        for root in roots {
            let Some(look) = self.pending.get_mut(root) else {
                continue;
            };
            look.inflight = false;
            if count {
                if let Some(peer) = peer.clone() {
                    if !look.excluded.contains(&peer) && look.excluded.len() < MAX_EXCLUDED {
                        look.excluded.push(peer);
                    }
                }
                look.attempts = look.attempts.saturating_add(1);
            } else {
                look.retry_at = now + self.limits.retry_every;
            }
            if look.attempts >= self.limits.max_attempts || now >= look.deadline {
                done.push(*root);
            }
        }
        for root in done {
            self.drop_lookup(root, Some(FetchEnd::GaveUp(root)));
        }
    }

    fn expire(&mut self, now: Instant) {
        let late: Vec<Root> = self
            .pending
            .iter()
            .filter(|(_, look)| !look.inflight && now >= look.deadline)
            .map(|(root, _)| *root)
            .collect();
        for root in late {
            self.drop_lookup(root, Some(FetchEnd::GaveUp(root)));
        }
    }

    fn take(&mut self, root: Root) -> bool {
        let Some(look) = self.pending.remove(&root) else {
            return false;
        };
        if let Some(held) = look.held {
            self.held_bytes = self.held_bytes.saturating_sub(held.ssz.len());
        }
        true
    }

    fn drop_lookup(&mut self, root: Root, end: Option<FetchEnd>) {
        if !self.take(root) {
            return;
        }
        if let Some(end) = end {
            self.push_end(end);
        }
        self.abandon_children(root);
    }

    fn abandon_children(&mut self, parent: Root) {
        let kids: Vec<Root> = self
            .pending
            .iter()
            .filter_map(|(root, look)| {
                look.held
                    .as_ref()
                    .is_some_and(|held| held.parent == parent)
                    .then_some(*root)
            })
            .collect();
        for kid in kids {
            self.drop_lookup(kid, Some(FetchEnd::GaveUp(kid)));
        }
    }

    fn signal(&mut self, root: Root, depth: u32, why: GapWhy) {
        self.range_syncs.inc();
        if self.gaps.len() < self.limits.max_pending {
            self.gaps.push(RangeGap { root, depth, why });
        }
    }

    fn blame(&mut self, peer: Option<String>, root: Option<Root>, why: impl Into<String>) {
        self.faults.push(PeerFault {
            peer: peer.unwrap_or_default(),
            root: root.unwrap_or_default(),
            why: why.into(),
        });
    }

    fn push_end(&mut self, end: FetchEnd) {
        if self.ends.len() < self.limits.max_pending.saturating_mul(2).max(1) {
            self.ends.push(end);
        }
    }

    fn is_known(&self, root: Root) -> bool {
        let importing = self.importing.as_ref().is_some_and(|(at, _)| *at == root);
        importing || self.have.contains(&root) || (self.view.known)(root)
    }
}

/// The output of `call`, or nothing for ever while there is none.
async fn done<F: Future>(call: &mut Option<Pin<Box<F>>>) -> F::Output {
    match call {
        Some(call) => call.await,
        None => std::future::pending().await,
    }
}

fn read_block<E: EthSpec>(ssz: &[u8], schedule: &ForkSchedule) -> Option<(Root, Slot, Root)> {
    let block = SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(ssz, schedule).ok()?;
    let parent = match &block {
        SignedBeaconBlock::Fulu(block) => block.message.parent_root,
        SignedBeaconBlock::Gloas(block) => block.message.parent_root,
    };
    Some((block.message_root(), block.slot(), parent))
}

/// Imports `ssz` through the chain core. [`Outcome::Invalid`] is a fault of the peer that sent
/// the block, with [`ImportRefusal::Signature`] for an invalid signature. Any other refusal is not.
pub async fn submit_import<E: EthSpec + Preset>(
    core: &CoreSender<E>,
    ssz: &[u8],
    schedule: &ForkSchedule,
) -> Result<(), ImportRefusal> {
    let SignedBeaconBlock::Gloas(block) =
        SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(ssz, schedule)
            .map_err(|_| ImportRefusal::NotImported)?
    else {
        return Err(ImportRefusal::NotImported);
    };
    let answer = core.import(block).map_err(|_| ImportRefusal::NotImported)?;
    match answer.await.map(|served| served.outcome) {
        Ok(Outcome::Committed { .. } | Outcome::AlreadyImported { .. }) => Ok(()),
        Ok(Outcome::Invalid(StfError::InvalidBlockSignature)) => Err(ImportRefusal::Signature),
        Ok(Outcome::Invalid(_) | Outcome::InvalidEnvelope(_)) => Err(ImportRefusal::Invalid),
        Ok(Outcome::ParentPayloadUnverified { .. }) => Err(ImportRefusal::NoPayload),
        _ => Err(ImportRefusal::NotImported),
    }
}

/// Why [`submit_import`] did not import a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRefusal {
    /// The core proved the block invalid. The peer that sent it is at fault.
    Invalid,
    /// The signature is invalid. The peer that sent it is at fault, and another one can have the block
    /// with a valid signature.
    Signature,
    /// The block needs the payload of its parent, which is not verified. The peer is not at fault.
    NoPayload,
    /// The block was not imported, and the peer is not at fault.
    NotImported,
}

const MAX_MESSAGE_BYTES: usize = consensus_types::caps::MAX_PAYLOAD_SIZE + 64 * 1024;

/// The client of `NetworkService/RequestBlocksByRoot` and `RequestPayloadEnvelopesByRoot`.
#[derive(Debug, Clone)]
pub struct P2pBlocks<T> {
    client: NetworkServiceClient<T>,
    link: Link,
    blocks: Arc<Calls>,
    envelopes: Arc<Calls>,
}

impl<T> P2pBlocks<T>
where
    T: GrpcService<RequestBody, Future: Send, Error: Into<StdError>> + Clone + Send + Sync,
    T::ResponseBody: Body<Data = Bytes, Error: Into<StdError> + Send> + Send + 'static,
{
    /// A client over `transport`, with its streams held to `link`.
    #[must_use]
    pub fn new(transport: T, link: Link) -> Self {
        Self {
            client: NetworkServiceClient::new(transport)
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
            link,
            blocks: Arc::new(Calls::new("RequestBlocksByRoot")),
            envelopes: Arc::new(Calls::new("RequestPayloadEnvelopesByRoot")),
        }
    }

    /// Asks `query.peer`, or one peer that is not in `query.exclude`, for `query.roots`.
    pub async fn by_roots(&self, query: &BlocksQuery) -> BlocksGot {
        let request = pb::RequestBlocksByRootRequest {
            target: Some(pb::PeerTarget {
                peer: query.peer.clone().map(|id| PeerId { id }),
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
        let mut got = BlocksGot {
            peer: None,
            blocks: Vec::new(),
            end: AnswerEnd::Retry,
        };
        let mut broken = false;
        let mut detail = String::new();
        let mut code = 0;
        let read = async {
            let mut client = self.client.clone();
            let stream = client
                .request_blocks_by_root(request)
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
                if let Some(peer) = item.peer.clone() {
                    got.peer = Some(peer.id);
                }
                match item.result {
                    Some(Item::Chunk(envelope))
                        if !broken
                            && envelope.payload_type == PayloadType::SignedBeaconBlock as i32 =>
                    {
                        let mut digest = [0u8; 4];
                        if envelope.fork_digest.len() == 4 {
                            digest.copy_from_slice(&envelope.fork_digest);
                            got.blocks.push(GotBlock {
                                digest,
                                ssz: envelope.ssz,
                            });
                        } else {
                            broken = true;
                        }
                    }
                    Some(Item::Error(error)) => {
                        // Code 0 is `ERROR_CODE_UNSPECIFIED`: a contract violation, not a clean end.
                        if error.code == ErrorCode::Unspecified as i32 {
                            broken = true;
                        }
                        code = error.code;
                        detail = error.detail;
                    }
                    _ => broken = true,
                }
            }
            Ok::<_, ContractError>(())
        };
        let Some(read) = self
            .blocks
            .within(query.time + ANSWER_GRACE / 2, read)
            .await
        else {
            return BlocksGot::silent();
        };
        match read {
            // The link rejects an error frame of code 0 before this loop sees it.
            Err(err)
                if err.code() == ErrorCode::ContractViolation
                    && err.detail().contains("error code 0") =>
            {
                got.blocks.clear();
                got.end = AnswerEnd::Invalid;
                return got;
            }
            Err(_) => {
                return BlocksGot {
                    peer: None,
                    blocks: Vec::new(),
                    end: AnswerEnd::Retry,
                };
            }
            Ok(()) => {}
        }
        if broken {
            got.blocks.clear();
            got.end = AnswerEnd::Invalid;
            return got;
        }
        // No error frame. Code 0 here is the sentinel for that, not an error on the wire.
        if code == ErrorCode::Unspecified as i32 && detail.is_empty() {
            got.end = AnswerEnd::Done;
            return got;
        }
        got.end = classify(code, &detail, got.peer.is_some());
        if !matches!(got.end, AnswerEnd::Done | AnswerEnd::Cut { .. }) {
            got.blocks.clear();
        }
        got
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_error_detail_keeps_its_meaning() {
        assert_eq!(
            classify(ErrorCode::ResourceUnavailable as i32, "asked 2 of 8", true),
            AnswerEnd::Cut { asked: 2 }
        );
        assert_eq!(
            classify(
                ErrorCode::ResourceUnavailable as i32,
                "asked 2 of 8 (1 came)",
                true
            ),
            AnswerEnd::Cut { asked: 2 }
        );
        assert_eq!(
            classify(
                ErrorCode::ResourceUnavailable as i32,
                "1 of 2 blocks came",
                true
            ),
            AnswerEnd::Done
        );
        assert_eq!(
            classify(
                ErrorCode::ResourceUnavailable as i32,
                "a block of 9 bytes does not fit a share of 8",
                true
            ),
            AnswerEnd::DoesNotFit { asked: 2 }
        );
        assert_eq!(
            classify(
                ErrorCode::ResourceUnavailable as i32,
                "no connected peer can be asked for these blocks",
                false
            ),
            AnswerEnd::Retry
        );
        assert_eq!(
            classify(
                ErrorCode::Overloaded as i32,
                "too many open block requests",
                false
            ),
            AnswerEnd::Retry
        );
        assert_eq!(
            classify(ErrorCode::Invalid as i32, "a block was not asked", true),
            AnswerEnd::Invalid
        );
        assert_eq!(
            classify(ErrorCode::DeadlineExceeded as i32, "", true),
            AnswerEnd::Missed
        );
    }
}
