//! `BeaconBlocksByRange` v2 answers (#146; `phase0/p2p-interface.md` L1485–1575,
//! `gloas/p2p-interface.md` L1356–1374): [`ByRangeResponder`], the production [`Responder`],
//! over a [`BlockSource`] ([`super::blocks_ipc::IpcBlocks`] in the service). cl-p2p opens no
//! database: the finalized blocks come from cl-store (store.v1), the rest from cl-chain
//! (chain.v1, ADR-006). [`ByRangeResponder::head_responder`] builds the BeaconBlocksByHead
//! responder over the same source, lookup slots and window ([`super::blocks_head`], #230), and
//! [`ByRangeResponder::root_responder`] the BeaconBlocksByRoot one ([`super::blocks_root`]).
//!
//! # An answer
//!
//! [`super::inbound::Control`] has checked the request already: `step` 0 or `count` over 128
//! is `1: InvalidRequest`, never clamped, and `count` 0 is never served. Then, on the answer's
//! own task:
//!
//! 1. **A lookup slot** for each IPC step (the head read, opening a half's stream, each block of
//!    it): at most [`super::limits::RpcLimits::max_block_lookups`] are held at once,
//!    [`super::limits::RpcLimits::max_block_lookups_per_ip`] of them for the peers of one IP. One
//!    past either waits up to [`BLOCK_LOOKUP_TIMEOUT`], then is `2` before the first chunk and a
//!    clean end after it. None is held while the sink waits on the peer, so slow readers cannot
//!    take the slots of the others.
//! 2. **The head read** ([`BlockSource::store_head`], cl-store's `GetChainHead`): the store's
//!    finalized slot `F0` and its block floor, of one read transaction.
//! 3. **The floor**: a start at or below `F0` and below the block floor is
//!    `3: ResourceUnavailable` (L1538–1541, counted as `{store, floor}`). The block floor is the
//!    lowest slot that cl-store's finalized slot index covers: the checkpoint anchor, or how far
//!    the backfill came. It is not our Status's `earliest_available_slot`, which cl-chain derives
//!    from the column store: that can be above blocks that we hold, and we MUST answer with those.
//! 4. **The window**: a start at or below `F0` and below the start of the block serve window
//!    (`network_config::window`) is `3` (`{store, window}`), the whole request, whatever of it
//!    reaches into the window: expired finalized history is never asked for. It is `3` before any
//!    IPC call if an `F0` read before proves the start finalized (finality only advances). The
//!    window does not account for finality (L1532–1536): a start above `F0` is served even below
//!    the window's start.
//! 5. **The split**: the blocks of `[start, min(end, F0 + 1))` come from cl-store, then those of
//!    `[max(start, F0 + 1), end)` from cl-chain, each half asked for only if it is not empty.
//!    Finality only advances and cl-store is never ahead of cl-chain, so a later store read still
//!    holds every finalized block up to `F0`, and cl-chain's head descends from `F0`'s block: no
//!    gap and no duplicate, whatever finality does meanwhile.
//! 6. **A chain-answer place** for cl-chain's half: at most [`MAX_CHAIN_ANSWERS`] answers have one,
//!    [`MAX_CHAIN_ANSWERS_PER_IP`] of them for the peers of one IP, because cl-chain keeps a place
//!    (`cl_chain::reqresp::MAX_BLOCK_ANSWERS`) and the blocks of an answer until its stream is
//!    read. One past either waits up to [`STORE_STREAM_WAIT`] with no lookup slot, then is `2`
//!    before the first chunk and a clean end after it. cl-store's half needs none: a stream that
//!    waits holds one block there.
//! 7. **One chain**: blocks go out in ascending slot order inside the range, each block's
//!    `parent_root` the root of the block before it (L1558–1572). A block that breaks that ends
//!    the answer at the last whole chunk (L1574–1575: the view changed), counted, never an
//!    error chunk mid-stream; before the first chunk such a block breaks the contract: `2`.
//! 8. **Bytes as stored**: each block is decoded by the fork of its slot (the envelope's, checked
//!    by the source) and handed to the sink, which re-encodes it and picks its context bytes,
//!    the digest of its own epoch ([`super::responder`]): codec only, no state transition.
//!
//! `step` above 1 is deprecated, and one block is enough of an answer (L1514–1515): the first block
//! that exists at `start_slot`, `start_slot + step`, … up to `count` slots, looked up one slot at a
//! time. It costs `count` tokens, as each request does, because it can take as many lookups.
//!
//! # Where `3` comes from
//!
//! From a range that we cannot serve, and from nothing else: the block floor, expired finalized
//! history, cl-store's `OUT_OF_RANGE` and cl-chain's `RESOURCE_UNAVAILABLE`. A floor above the start
//! of the serve window (L1527–1530: the node is not compliant until it backfilled) is no reason of
//! its own to refuse: it is logged once and shown in `rpc_block_window_gap_slots`, and a start
//! between the two is `3` because of the floor. The window is a minimum: blocks above `F0` are
//! served below it.
//!
//! The store can change between the head read and the range read. If its floor is then above the
//! start, cl-store refuses the range itself (`OUT_OF_RANGE`): the peer gets the same `3`, but it is
//! counted as `{store, status}`, not `{store, floor}`. Finality that only advances refuses nothing.
//!
//! # Failures and memory
//!
//! A failed lookup ([`Failed`]: cl-store's `OUT_OF_RANGE` and cl-chain's
//! `RESOURCE_UNAVAILABLE`, a range that they do not have, are `3`; any other failure, a store that
//! cannot be read, a contract break or a step past its timeout `2`) ends the answer with its code
//! before the first chunk, and cleanly at the last whole chunk after it; each is counted in
//! `rpc_block_lookup_failures_total{half, kind}`.
//!
//! cl-p2p never collects an answer: it reads a block when the sink took the one before. That is
//! about cl-p2p only. cl-store reads a range the same way, a block when its client has room for it.
//! cl-chain reads its half in full before it streams, up to a budget for each answer
//! (`cl_chain::reqresp::DEFAULT_MAX_RESPONSE_BYTES`, 8 MiB, or one block), and those bytes are in no
//! budget of cl-p2p's. Past it the half ends early ("Clients MAY limit the number of blocks").

use super::blocks_head::{
    ByHeadResponder, StoreStreams, StreamPermit, MAX_BYHEAD_STORE_STREAMS,
    MAX_BYHEAD_STORE_STREAMS_PER_IP, STORE_STREAM_WAIT,
};
use super::blocks_root::ByRootResponder;
use super::columns::fixed_message;
use super::envelopes_range::EnvelopePart;
use super::envelopes_root::EnvelopeRootPart;
use super::metrics::RpcMetrics;
use super::responder::{ChunkSink, Responder, Serving};
use consensus_types::{forked, EthSpec};
use futures::{Stream, StreamExt as _};
use libp2p::PeerId;
use network_config::ForkName;
use p2p_wire::rpc::messages::BlocksByRangeV2Request;
use p2p_wire::rpc::protocols::{Request, Response, ResultCode};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// How long one IPC step of a block answer may take \[est\]: 2 s, as a column lookup
/// ([`super::inbound::COLUMN_LOOKUP_TIMEOUT`]) and cl-chain's read deadline. Each step (the
/// head read, opening a half's stream, each block of it) has its own; the stream's writer cuts
/// the whole answer at the first-byte and total deadlines.
pub const BLOCK_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// BlocksByRange answers that read cl-chain and BlocksByRoot answers at once \[est\]: 16, the block
/// answers that cl-chain has places for (`cl_chain::reqresp::MAX_BLOCK_ANSWERS`), so it refuses none
/// of them. A range answer has its place while its cl-chain stream is open, which waits for the peer.
/// A by-root answer has it to its end, because it holds its blocks until they went out.
pub const MAX_CHAIN_ANSWERS: usize = 16;

/// Of those, the answers to the peers of one IP ([`super::blocks_head::BYHEAD_IP_PREFIXES`])
/// \[est\]: 4, so one peer can have both its streams of both protocols, and one host cannot take
/// every place.
pub const MAX_CHAIN_ANSWERS_PER_IP: usize = 4;

/// Which half of an answer a block comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Half {
    /// The finalized blocks, the split point and every parent walk: cl-store.
    Store,
    /// The blocks above the store's finalized slot: cl-chain.
    Chain,
}

impl Half {
    /// The metric's `half` label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Chain => "chain",
        }
    }
}

/// Why a block lookup failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failed {
    /// The result code the answer ends with if nothing went out yet.
    pub code: ResultCode,
    /// The metric's `kind` label: `status` (the call failed), `refused` (an error chunk),
    /// `contract`, `timeout`, `order`, `link`, `decode`, `window` (a start in finalized
    /// history below the serve window), `floor` (one below the block floor), `streams` or
    /// `ip_streams` (no place for the stream, in all or for the peer's IP).
    pub kind: &'static str,
    /// What happened, for the log.
    pub why: String,
}

impl Failed {
    /// `2: ServerError` of `kind`.
    #[must_use]
    pub fn server_error(kind: &'static str, why: impl Into<String>) -> Self {
        Self {
            code: ResultCode::ServerError,
            kind,
            why: why.into(),
        }
    }
}

/// One stored block as a source hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedBlock {
    /// Its slot.
    pub slot: u64,
    /// `hash_tree_root(block.message)`.
    pub root: [u8; 32],
    /// The fork of its slot: the shape it is decoded with.
    pub fork: ForkName,
    /// Its SSZ, as stored.
    pub ssz: Vec<u8>,
}

/// One IPC step in flight.
pub type Lookup<T> = Pin<Box<dyn Future<Output = Result<T, Failed>> + Send>>;

/// The blocks of one half, read one at a time as the answer goes out, so a slow reader holds the
/// IPC stream back through the sink. cl-p2p never collects them; what the service at the other end
/// holds is its own (see the module docs). Dropping it cancels the call.
pub type Blocks = Pin<Box<dyn Stream<Item = Result<ServedBlock, Failed>> + Send>>;

/// What cl-store has of the finalized chain, of one read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreHead {
    /// The store's finalized slot `F0`.
    pub finalized: u64,
    /// The lowest slot whose finalized block the store can serve; 0 if it does not say. It is about
    /// blocks, unlike the `earliest_available_slot` of our Status, which is about columns too.
    pub block_floor: u64,
}

/// Where the blocks of an answer come from (see the module docs).
pub trait BlockSource: Send + Sync + 'static {
    /// The store's finalized slot `F0`.
    fn finalized_slot(&self) -> Lookup<u64>;

    /// `F0` and the block floor. A source that does not say its floor refuses a range below it
    /// itself.
    fn store_head(&self) -> Lookup<StoreHead> {
        let finalized = self.finalized_slot();
        Box::pin(async move {
            Ok(StoreHead {
                finalized: finalized.await?,
                block_floor: 0,
            })
        })
    }

    /// The canonical blocks of `[start, start + count)` from `half`, ascending.
    fn blocks(&self, half: Half, start: u64, count: u64) -> Lookup<Blocks>;

    /// The block at `root` and its ancestors, newest first, at most `count`, from cl-store's
    /// parent walk (#230): none for a root it does not hold.
    fn by_head(&self, root: [u8; 32], count: u64) -> Lookup<Blocks>;

    /// What `half` serves of `roots`, in their order, at most one item for each: cl-chain every
    /// block above its finalized slot, cl-store the finalized ones and the roots it holds above its
    /// own ([`RootItem`]). The caller checks that ([`super::blocks_root`]).
    fn by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<RootItems>;

    /// The payload envelopes of `[start, start + count)` from `half`, as far as one answer of it
    /// goes ([`super::envelopes_range`]). A source without envelopes has none available.
    fn envelopes(&self, half: Half, start: u64, count: u64) -> Lookup<EnvelopePart> {
        let _ = (half, start, count);
        Box::pin(std::future::ready(Err(without_envelopes())))
    }

    /// The payload envelopes that `half` has of the blocks at `roots`, in their order, as far as one
    /// answer of it goes ([`super::envelopes_root`]): cl-chain those above its finalized slot on any
    /// branch, cl-store the finalized ones. A source without envelopes has none available.
    fn envelopes_by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<EnvelopeRootPart> {
        let _ = (half, roots);
        Box::pin(std::future::ready(Err(without_envelopes())))
    }
}

/// What a [`BlockSource`] without payload envelopes answers.
fn without_envelopes() -> Failed {
    Failed {
        code: ResultCode::ResourceUnavailable,
        kind: "refused",
        why: "a source without envelopes".into(),
    }
}

/// One item of a half's answer to a by-root lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootItem {
    /// A block it serves.
    Block(ServedBlock),
    /// A root cl-store holds above its finalized slot, not served (never cl-chain's).
    Unfinalized([u8; 32]),
}

impl RootItem {
    /// The root it is of.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        match self {
            Self::Block(block) => block.root,
            Self::Unfinalized(root) => *root,
        }
    }
}

/// One half's answer to a by-root lookup, read one item at a time (never collected): the
/// answer reads it only as far as the peer's send budget reaches, then drops it
/// ([`super::blocks_root`]), which cancels the call.
pub type RootItems = Pin<Box<dyn Stream<Item = Result<RootItem, Failed>> + Send>>;

/// The start slot of the block serve window now, if known; both block responders read it.
pub type WindowStart = Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// `block` decoded by the fork of its slot, and its `parent_root`; one that does not decode,
/// or decodes to a block of another slot, is `2` (`decode`).
pub(super) fn decode<E: EthSpec>(
    block: &ServedBlock,
) -> Result<(forked::SignedBeaconBlock<E>, [u8; 32]), Failed> {
    let decoded =
        forked::SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(&block.ssz, block.fork)
            .map_err(|e| Failed::server_error("decode", format!("slot {}: {e:?}", block.slot)))?;
    if decoded.slot() != block.slot {
        return Err(Failed::server_error("decode", "a block of another slot"));
    }
    let parent = match &decoded {
        forked::SignedBeaconBlock::Fulu(b) => b.message.parent_root.0,
        forked::SignedBeaconBlock::Gloas(b) => b.message.parent_root.0,
    };
    Ok((decoded, parent))
}

/// The lookup slots of the block responders: so many at once, and so many for the peers of one IP.
/// Every clone is the same pool.
#[derive(Clone)]
pub(super) struct Lookups {
    slots: Arc<Semaphore>,
    /// The share of each IP, taken first: an IP past its share does not queue for the slots.
    shares: StoreStreams,
}

impl Lookups {
    fn new(max: usize, max_per_ip: usize) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(max.min(Semaphore::MAX_PERMITS))),
            shares: StoreStreams::new(usize::MAX, max_per_ip),
        }
    }

    /// A slot for an answer to a peer at `ip` (`None`: not counted per IP), waited for up to
    /// [`BLOCK_LOOKUP_TIMEOUT`]; `2: ServerError` past it.
    pub(super) async fn take(&self, ip: Option<IpAddr>) -> Result<LookupSlot, Failed> {
        let taken = async {
            let share = self
                .shares
                .take_within(ip, BLOCK_LOOKUP_TIMEOUT)
                .await
                .ok()?;
            let slot = Arc::clone(&self.slots).acquire_owned().await.ok()?;
            Some(LookupSlot {
                _slot: slot,
                _share: share,
            })
        };
        match tokio::time::timeout(BLOCK_LOOKUP_TIMEOUT, taken).await {
            Ok(Some(slot)) => Ok(slot),
            _ => Err(Failed::server_error("busy", "no lookup slot in time")),
        }
    }
}

/// One lookup slot ([`Lookups::take`]), given back on drop.
pub(super) struct LookupSlot {
    _slot: OwnedSemaphorePermit,
    _share: StreamPermit,
}

/// The lookup slot of one answer: held while it reads, and not while its sink waits on the peer.
pub(super) struct Reads<'a> {
    lookups: &'a Lookups,
    ip: Option<IpAddr>,
    slot: Option<LookupSlot>,
}

impl<'a> Reads<'a> {
    /// No slot yet, for an answer to a peer at `ip`.
    pub(super) fn new(lookups: &'a Lookups, ip: Option<IpAddr>) -> Self {
        Self {
            lookups,
            ip,
            slot: None,
        }
    }

    /// Holds a slot from here on, a new one if there is none.
    pub(super) async fn hold(&mut self) -> Result<(), Failed> {
        if self.slot.is_none() {
            self.slot = Some(self.lookups.take(self.ip).await?);
        }
        Ok(())
    }

    /// Gives the slot back.
    pub(super) fn release(&mut self) {
        self.slot = None;
    }
}

/// Serves BeaconBlocksByRange v2 from a [`BlockSource`] (see the module docs).
#[derive(Clone)]
pub struct ByRangeResponder {
    source: Arc<dyn BlockSource>,
    lookups: Lookups,
    /// The places of the answers with blocks of cl-chain ([`MAX_CHAIN_ANSWERS`]).
    chain_answers: StoreStreams,
    metrics: Option<RpcMetrics>,
    window: Option<WindowStart>,
    /// The highest `F0` read so far: never above the store's finalized slot now, finality only
    /// advancing (0 before the first read: slot 0 is final whatever `F0` is).
    finalized: Arc<AtomicU64>,
    /// Whether the floor above the window's start was logged.
    warned: Arc<AtomicBool>,
    /// The store streams of the ByHead answers it builds ([`Self::head_responder`]).
    head_streams: StoreStreams,
}

impl ByRangeResponder {
    /// Answers from `source`, at most `max_lookups` IPC steps at once and `max_lookups_per_ip` of
    /// them for the peers of one IP, its failures counted in `metrics`.
    #[must_use]
    pub fn new(
        source: Arc<dyn BlockSource>,
        max_lookups: usize,
        max_lookups_per_ip: usize,
        metrics: Option<RpcMetrics>,
    ) -> Self {
        Self {
            source,
            lookups: Lookups::new(max_lookups, max_lookups_per_ip),
            chain_answers: StoreStreams::new(MAX_CHAIN_ANSWERS, MAX_CHAIN_ANSWERS_PER_IP),
            metrics,
            window: None,
            finalized: Arc::default(),
            warned: Arc::default(),
            head_streams: StoreStreams::new(
                MAX_BYHEAD_STORE_STREAMS,
                MAX_BYHEAD_STORE_STREAMS_PER_IP,
            ),
        }
    }

    /// The same responder, refusing starts in finalized history below `window`'s start and
    /// comparing the block floor with it (see the module docs).
    #[must_use]
    pub fn with_window(mut self, window: WindowStart) -> Self {
        self.window = Some(window);
        self
    }

    /// The BeaconBlocksByHead responder over the same source, taking its lookup slots from
    /// this responder's pool, counting its failures in the same metrics and reading the same
    /// window and finalized slot (#230, D5, D7). Every one it builds shares one pool of store
    /// streams.
    #[must_use]
    pub fn head_responder(&self) -> ByHeadResponder {
        ByHeadResponder::new(
            Arc::clone(&self.source),
            self.lookups.clone(),
            self.head_streams.clone(),
            self.metrics.clone(),
            self.window.clone(),
            Arc::clone(&self.finalized),
        )
    }

    /// The BeaconBlocksByRoot responder over the same source, lookup slots, chain-answer places,
    /// metrics and pool of store streams as [`Self::head_responder`]'s.
    #[must_use]
    pub fn root_responder(&self) -> ByRootResponder {
        ByRootResponder::new(
            Arc::clone(&self.source),
            self.lookups.clone(),
            self.chain_answers.clone(),
            self.head_streams.clone(),
            self.metrics.clone(),
        )
    }

    /// Lookup slots free now.
    #[must_use]
    pub fn free_lookups(&self) -> usize {
        self.lookups.slots.available_permits()
    }

    /// The chain-answer places held now.
    #[cfg(test)]
    pub(crate) fn held_chain_answers(&self) -> usize {
        self.chain_answers.held()
    }

    /// The store streams its ByHead answers hold now.
    #[cfg(test)]
    pub(crate) fn held_store_streams(&self) -> usize {
        self.head_streams.held()
    }

    /// Counts and logs `failed` of `half`, and hands it back.
    fn failed(&self, half: Half, failed: Failed) -> Failed {
        tracing::debug!(half = half.label(), kind = failed.kind, why = %failed.why,
            "block lookup failed");
        if let Some(metrics) = &self.metrics {
            metrics.block_lookup_failed(half.label(), failed.kind);
        }
        failed
    }

    /// Compares the block floor with the serve window's start, if known: a gap is told, and
    /// refuses nothing by itself.
    fn check_window(&self, block_floor: u64, start: Option<u64>) {
        let Some(start) = start else {
            return;
        };
        if let Some(metrics) = &self.metrics {
            metrics.set_block_window_gap(block_floor.saturating_sub(start));
        }
        if block_floor > start && !self.warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                block_floor,
                window_start = start,
                "blocks are served from above the start of the block serve window: ranges \
                 below block_floor get 3: ResourceUnavailable until backfill"
            );
        }
    }

    /// `3` for `start`, at or below the finalized slot and below the block floor `floor`, counted as
    /// `{store, floor}`.
    fn below_floor(&self, start: u64, floor: u64) -> Failed {
        let below = Failed {
            code: ResultCode::ResourceUnavailable,
            kind: "floor",
            why: format!("start_slot {start} below the block floor {floor}"),
        };
        self.failed(Half::Store, below)
    }

    /// `3` for `start`, below the serve window's start `window` and at or below the finalized
    /// slot `finalized`: expired finalized history, counted as `{store, window}`.
    fn expired(&self, start: u64, window: u64, finalized: u64) -> Failed {
        let why = format!(
            "start_slot {start} below the serve window's start {window}, at or below F0 \
             {finalized}"
        );
        let expired = Failed {
            code: ResultCode::ResourceUnavailable,
            kind: "window",
            why,
        };
        self.failed(Half::Store, expired)
    }

    /// The answer to `range` for a peer at `ip` into `out` (see the module docs).
    async fn answer<E: EthSpec>(
        &self,
        range: BlocksByRangeV2Request,
        ip: Option<IpAddr>,
        out: &mut Out<E>,
    ) -> Result<(), Failed> {
        let start = range.start_slot;
        let window = self.window.as_ref().and_then(|window| window());
        // Below the window only finalized history is refused: at once when an `F0` read before
        // proves the start finalized, else once `F0` is read.
        let below = window.filter(|window| start < *window);
        let known = self.finalized.load(Ordering::Relaxed);
        if let Some(window) = below.filter(|_| start <= known) {
            return Err(self.expired(start, window, known));
        }
        let mut reads = Reads::new(&self.lookups, ip);
        reads.hold().await?;
        // Says nothing about the range, so it is never `3`.
        let head = self.source.store_head().await.map_err(|f| {
            let code = ResultCode::ServerError;
            self.failed(Half::Store, Failed { code, ..f })
        })?;
        let finalized = head.finalized;
        self.finalized.fetch_max(finalized, Ordering::Relaxed);
        self.check_window(head.block_floor, window);
        if start <= finalized {
            if let Some(window) = below {
                return Err(self.expired(start, window, finalized));
            }
            if start < head.block_floor {
                return Err(self.below_floor(start, head.block_floor));
            }
        }
        if range.step > 1 {
            return self.stepped(&range, finalized, &mut reads, out).await;
        }
        let end = start.saturating_add(range.count);
        let split = finalized.saturating_add(1);
        if start < split {
            let end = end.min(split);
            self.half(out, Half::Store, start, end, &mut reads).await?;
        }
        if end > split {
            let start = start.max(split);
            self.half(out, Half::Chain, start, end, &mut reads).await?;
        }
        Ok(())
    }

    /// The first block at a slot that `range` names, whose `step` is above 1: one lookup for each
    /// slot, until one has a block.
    async fn stepped<E: EthSpec>(
        &self,
        range: &BlocksByRangeV2Request,
        finalized: u64,
        reads: &mut Reads<'_>,
        out: &mut Out<E>,
    ) -> Result<(), Failed> {
        let slot = |n: u64| n.checked_mul(range.step)?.checked_add(range.start_slot);
        for slot in (0..range.count).map_while(slot) {
            let half = if slot <= finalized {
                Half::Store
            } else {
                Half::Chain
            };
            let end = slot.saturating_add(1);
            self.half(out, half, slot, end, reads).await?;
            if out.sent > 0 {
                break;
            }
        }
        Ok(())
    }

    /// The blocks of `[start, end)` from `half`, sent as they come.
    async fn half<E: EthSpec>(
        &self,
        out: &mut Out<E>,
        half: Half,
        start: u64,
        end: u64,
        reads: &mut Reads<'_>,
    ) -> Result<(), Failed> {
        // Declared before the stream, so that it is given back after it.
        let _place = match half {
            Half::Store => None,
            Half::Chain => {
                reads.release();
                let place = self.chain_answers.take_within(reads.ip, STORE_STREAM_WAIT);
                Some(place.await.map_err(|f| self.failed(half, f))?)
            }
        };
        reads.hold().await?;
        let opened = self.source.blocks(half, start, end - start).await;
        let mut blocks = opened.map_err(|f| self.failed(half, f))?;
        loop {
            reads.hold().await?;
            let Some(next) = blocks.next().await else {
                return Ok(());
            };
            reads.release();
            let block = next.and_then(|b| out.check(b, start, end));
            let response = block.map_err(|f| self.failed(half, f))?;
            if out.sink.send(response).await.is_err() {
                return Err(Failed::server_error("closed", "the answer has ended"));
            }
            out.sent += 1;
        }
    }
}

/// One answer on its way out.
pub(super) struct Out<E: EthSpec> {
    pub(super) sink: ChunkSink<E>,
    /// Chunks sent.
    pub(super) sent: usize,
    /// The slot and root of the block sent last.
    last: Option<(u64, [u8; 32])>,
}

impl<E: EthSpec> Out<E> {
    pub(super) fn new(sink: ChunkSink<E>) -> Self {
        Self {
            sink,
            sent: 0,
            last: None,
        }
    }

    /// `block` as the next chunk of `[start, end)`, if it is: after the last block, inside the
    /// range, on the last block, decoded in its fork.
    fn check(&mut self, block: ServedBlock, start: u64, end: u64) -> Result<Response<E>, Failed> {
        let after = self.last.is_none_or(|(slot, _)| block.slot > slot);
        if !after || !(start..end).contains(&block.slot) {
            let why = format!(
                "slot {} out of order or outside [{start}, {end})",
                block.slot
            );
            return Err(Failed::server_error("order", why));
        }
        let (decoded, parent) = decode::<E>(&block)?;
        if self.last.is_some_and(|(_, root)| root != parent) {
            let why = format!("slot {}: parent_root is not the block before", block.slot);
            return Err(Failed::server_error("link", why));
        }
        self.last = Some((block.slot, block.root));
        Ok(Response::Block(Box::new(decoded)))
    }

    /// Ends the answer on `failed`: its error chunk if nothing went out, else at the last whole
    /// chunk.
    pub(super) async fn end(&mut self, failed: Failed) {
        if self.sent == 0 {
            let _ = self
                .sink
                .error(failed.code, fixed_message(failed.code).as_bytes())
                .await;
        }
    }
}

impl<E: EthSpec> Responder<E> for ByRangeResponder {
    /// The answer to a peer whose IP is not known: not counted per IP.
    fn serve(&self, peer: PeerId, request: Request, sink: ChunkSink<E>) -> Serving {
        self.serve_from(peer, None, request, sink)
    }

    fn serve_from(
        &self,
        _: PeerId,
        ip: Option<IpAddr>,
        request: Request,
        sink: ChunkSink<E>,
    ) -> Serving {
        let this = self.clone();
        Box::pin(async move {
            let Request::BlocksByRange(range) = request else {
                return;
            };
            let mut out = Out::new(sink);
            if let Err(failed) = this.answer(range, ip, &mut out).await {
                out.end(failed).await;
            }
        })
    }
}

/// The #146 fixture: a linked Fulu→Gloas chain on the minimal preset, matching
/// [`super::responder::testing::serving_table`] (Fulu from epoch 0, its BPO digest from 2,
/// Gloas from 4), and a [`BlockSource`] over it that counts its calls per half.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use consensus_types::{forked, Minimal};
    use ssz::Encode;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// The skipped slots, the fork block's slot among them (off the head's chain).
    pub(crate) const SKIPPED: [u64; 4] = [5, 17, 33, 36];
    /// The head's slot.
    pub(crate) const HEAD: u64 = 40;
    /// The store's finalized slot.
    pub(crate) const FINALIZED: u64 = 20;

    /// A block at `slot` on `parent`: Fulu before epoch 4, Gloas from it; `salt` makes
    /// siblings differ.
    pub(crate) fn block(slot: u64, parent: [u8; 32], salt: u64) -> ServedBlock {
        let block = if slot < 32 {
            let mut b = p2p_wire::testkit::fulu_block::<Minimal>(slot);
            b.message.parent_root = parent.into();
            b.message.proposer_index = salt;
            forked::SignedBeaconBlock::Fulu(b)
        } else {
            let mut b = p2p_wire::testkit::gloas_block::<Minimal>(slot);
            b.message.parent_root = parent.into();
            b.message.proposer_index = salt;
            forked::SignedBeaconBlock::Gloas(b)
        };
        ServedBlock {
            slot,
            root: block.message_root().0,
            fork: block.fork_name(),
            ssz: block.as_ssz_bytes(),
        }
    }

    /// The canonical chain: slots 1 to [`HEAD`] but [`SKIPPED`], each on the one before.
    pub(crate) fn chain() -> Vec<ServedBlock> {
        let mut chain: Vec<ServedBlock> = Vec::new();
        for slot in (1..=HEAD).filter(|s| !SKIPPED.contains(s)) {
            let parent = chain.last().map_or([0; 32], |b| b.root);
            chain.push(block(slot, parent, 0));
        }
        chain
    }

    /// The `parent_root` of `block`, decoded in its fork.
    pub(crate) fn parent_of(block: &ServedBlock) -> [u8; 32] {
        let decoded =
            forked::SignedBeaconBlock::<Minimal>::from_ssz_bytes_for_fork(&block.ssz, block.fork)
                .unwrap();
        match decoded {
            forked::SignedBeaconBlock::Fulu(b) => b.message.parent_root.0,
            forked::SignedBeaconBlock::Gloas(b) => b.message.parent_root.0,
        }
    }

    /// The canonical block at `slot`.
    pub(crate) fn at(slot: u64) -> ServedBlock {
        chain().into_iter().find(|b| b.slot == slot).unwrap()
    }

    /// The slots of the canonical blocks of `[start, end)`.
    pub(crate) fn canonical(start: u64, end: u64) -> Vec<u64> {
        chain()
            .iter()
            .map(|b| b.slot)
            .filter(|s| (start..end).contains(s))
            .collect()
    }

    /// Where a scripted act happens.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub(crate) enum Step {
        /// The finalized slot's read.
        Head,
        /// Opening a half's stream.
        Open(Half),
        /// The `n`th block of a half's stream.
        Item(Half, usize),
    }

    /// What happens there.
    #[derive(Debug, Clone)]
    pub(crate) enum Act {
        /// Nothing, for good.
        Stall,
        /// This failure.
        Fail(Failed),
    }

    /// One call of the source.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Call {
        Head,
        Range(Half, u64, u64),
        /// A parent walk from a root, of at most `count` blocks (#230).
        ByHead([u8; 32], u64),
        /// A by-root lookup of one half.
        ByRoot(Half, Vec<[u8; 32]>),
    }

    #[derive(Default)]
    struct State {
        finalized: AtomicU64,
        /// The store's block floor.
        floor: AtomicU64,
        /// After a head read, the finalized slot moves here.
        advance_to: Mutex<Option<u64>>,
        calls: Mutex<Vec<Call>>,
        /// Streams (and lookups) alive.
        open: AtomicUsize,
        script: Mutex<HashMap<Step, Act>>,
        /// Blocks the chain half serves in place of the canonical one at a slot.
        replaced: Mutex<Vec<(u64, ServedBlock)>>,
        /// Blocks the store holds besides [`chain`]'s (fork blocks), found by root.
        known: Mutex<Vec<ServedBlock>>,
        /// Blocks the store holds as finalized besides [`chain`]'s, found by root.
        finalized_known: Mutex<Vec<ServedBlock>>,
        /// The roots of the blocks by-root lookups handed over, in order.
        root_reads: Mutex<Vec<[u8; 32]>>,
        /// Blocks a parent walk sends in place of its `n`th.
        walk_replaced: Mutex<Vec<(usize, ServedBlock)>>,
        /// How many blocks past its `count` a parent walk sends.
        overserve: AtomicU64,
        /// The blocks parent walks handed over so far.
        walk_reads: AtomicUsize,
        /// Blocks the store half alone holds: imported after the chain half's read.
        imported_late: Mutex<Vec<ServedBlock>>,
        /// What a half's by-root lookups hand over in place of [`Fake::root_lookup`]'s items.
        root_answers: Mutex<HashMap<Half, Vec<RootItem>>>,
    }

    /// A [`BlockSource`] over [`chain`]: the store half holds the blocks at or below its
    /// finalized slot, the chain half every canonical block.
    #[derive(Clone)]
    pub(crate) struct Fake(Arc<State>);

    /// Held by whatever of the fake is alive.
    struct Open(Arc<State>);

    impl Drop for Open {
        fn drop(&mut self) {
            self.0.open.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl Fake {
        /// The fixture with the store finalized at [`FINALIZED`].
        pub(crate) fn new() -> Self {
            let fake = Self(Arc::default());
            fake.0.finalized.store(FINALIZED, Ordering::SeqCst);
            fake
        }

        /// The store's finalized slot is `slot` from now on.
        pub(crate) fn finalize_at(&self, slot: u64) {
            self.0.finalized.store(slot, Ordering::SeqCst);
        }

        /// The store serves no finalized block below `slot`, and says so in its head read.
        pub(crate) fn floor_at(&self, slot: u64) {
            self.0.floor.store(slot, Ordering::SeqCst);
        }

        /// From the next head read on, the finalized slot moves to `slot` once it was read.
        pub(crate) fn advance_after_head(&self, slot: u64) {
            *self.0.advance_to.lock().unwrap() = Some(slot);
        }

        /// `act` at `step`, from now on.
        pub(crate) fn script(&self, step: Step, act: Act) {
            self.0.script.lock().unwrap().insert(step, act);
        }

        /// The chain half serves `block` in place of the canonical block at slot `at`.
        pub(crate) fn replace(&self, at: u64, block: ServedBlock) {
            self.0.replaced.lock().unwrap().push((at, block));
        }

        /// The store holds `block` too (off [`chain`]), found by its root.
        pub(crate) fn add(&self, block: ServedBlock) {
            self.0.known.lock().unwrap().push(block);
        }

        /// The store holds `block` as a finalized one (off [`chain`]), found by its root: its
        /// by-root lookups serve it at or below the finalized slot.
        pub(crate) fn add_finalized(&self, block: ServedBlock) {
            self.0.finalized_known.lock().unwrap().push(block);
        }

        /// The roots of the blocks by-root lookups handed over so far, in order, and forgets
        /// them.
        pub(crate) fn root_reads(&self) -> Vec<[u8; 32]> {
            std::mem::take(&mut *self.0.root_reads.lock().unwrap())
        }

        /// Parent walks send `block` in place of their `n`th block.
        pub(crate) fn replace_in_walk(&self, n: usize, block: ServedBlock) {
            self.0.walk_replaced.lock().unwrap().push((n, block));
        }

        /// Parent walks go on `extra` blocks past their `count`, as far as the parents reach.
        pub(crate) fn overserve(&self, extra: u64) {
            self.0.overserve.store(extra, Ordering::SeqCst);
        }

        /// The store half alone holds `block` (off [`chain`]), found by its root: imported between
        /// the chain half's read and the store's.
        pub(crate) fn import_late(&self, block: ServedBlock) {
            self.0.imported_late.lock().unwrap().push(block);
        }

        /// By-root lookups of `half` hand over `items`, whatever they are asked for.
        pub(crate) fn answer_roots(&self, half: Half, items: Vec<RootItem>) {
            self.0.root_answers.lock().unwrap().insert(half, items);
        }

        /// The by-root calls so far, and forgets every call.
        pub(crate) fn root_calls(&self) -> Vec<(Half, Vec<[u8; 32]>)> {
            self.calls()
                .into_iter()
                .filter_map(|c| match c {
                    Call::ByRoot(half, roots) => Some((half, roots)),
                    _ => None,
                })
                .collect()
        }

        /// The blocks parent walks handed over so far.
        pub(crate) fn walk_reads(&self) -> usize {
            self.0.walk_reads.load(Ordering::SeqCst)
        }

        /// The calls so far, and forgets them.
        pub(crate) fn calls(&self) -> Vec<Call> {
            std::mem::take(&mut *self.0.calls.lock().unwrap())
        }

        /// The range calls so far, and forgets every call.
        pub(crate) fn ranges(&self) -> Vec<(Half, u64, u64)> {
            self.calls()
                .into_iter()
                .filter_map(|c| match c {
                    Call::Range(half, start, count) => Some((half, start, count)),
                    Call::Head | Call::ByHead(..) | Call::ByRoot(..) => None,
                })
                .collect()
        }

        /// Lookups and streams alive now.
        pub(crate) fn open(&self) -> usize {
            self.0.open.load(Ordering::SeqCst)
        }

        fn enter(&self) -> Open {
            self.0.open.fetch_add(1, Ordering::SeqCst);
            Open(Arc::clone(&self.0))
        }

        fn act(&self, step: Step) -> Option<Act> {
            self.0.script.lock().unwrap().get(&step).cloned()
        }
    }

    /// `act` as the result of a step, stalling for good on [`Act::Stall`].
    async fn acted<T>(act: Option<Act>) -> Option<Result<T, Failed>> {
        match act {
            None => None,
            Some(Act::Stall) => futures::future::pending().await,
            Some(Act::Fail(failed)) => Some(Err(failed)),
        }
    }

    impl BlockSource for Fake {
        fn finalized_slot(&self) -> Lookup<u64> {
            let (fake, live) = (self.clone(), self.enter());
            fake.0.calls.lock().unwrap().push(Call::Head);
            Box::pin(async move {
                let _live = live;
                if let Some(failed) = acted(fake.act(Step::Head)).await {
                    return failed;
                }
                let read = fake.0.finalized.load(Ordering::SeqCst);
                if let Some(to) = *fake.0.advance_to.lock().unwrap() {
                    fake.0.finalized.store(to, Ordering::SeqCst);
                }
                Ok(read)
            })
        }

        fn store_head(&self) -> Lookup<StoreHead> {
            let (finalized, fake) = (self.finalized_slot(), self.clone());
            Box::pin(async move {
                Ok(StoreHead {
                    finalized: finalized.await?,
                    block_floor: fake.0.floor.load(Ordering::SeqCst),
                })
            })
        }

        fn blocks(&self, half: Half, start: u64, count: u64) -> Lookup<Blocks> {
            let (fake, live) = (self.clone(), self.enter());
            fake.0
                .calls
                .lock()
                .unwrap()
                .push(Call::Range(half, start, count));
            Box::pin(async move {
                if let Some(failed) = acted(fake.act(Step::Open(half))).await {
                    return failed;
                }
                let end = start.saturating_add(count);
                let finalized = fake.0.finalized.load(Ordering::SeqCst);
                let replaced = fake.0.replaced.lock().unwrap().clone();
                let blocks: Vec<ServedBlock> = chain()
                    .into_iter()
                    .filter(|b| (start..end).contains(&b.slot))
                    .filter(|b| half == Half::Chain || b.slot <= finalized)
                    .map(|b| match replaced.iter().find(|(at, _)| *at == b.slot) {
                        Some((_, r)) if half == Half::Chain => r.clone(),
                        _ => b,
                    })
                    .collect();
                let items = futures::stream::unfold(
                    (0usize, blocks.into_iter(), fake, live),
                    move |(i, mut blocks, fake, live)| async move {
                        if let Some(failed) = acted(fake.act(Step::Item(half, i))).await {
                            return Some((failed, (i + 1, Vec::new().into_iter(), fake, live)));
                        }
                        let next = blocks.next()?;
                        Some((Ok(next), (i + 1, blocks, fake, live)))
                    },
                );
                Ok(Box::pin(items) as Blocks)
            })
        }

        /// The store's parent walk: the block at `root`, then its parent, while stored, ending
        /// after slot 0 or `count` blocks (plus [`Fake::overserve`]); scripted at
        /// `Open(Store)` and `Item(Store, n)`.
        fn by_head(&self, root: [u8; 32], count: u64) -> Lookup<Blocks> {
            let (fake, live) = (self.clone(), self.enter());
            fake.0.calls.lock().unwrap().push(Call::ByHead(root, count));
            Box::pin(async move {
                if let Some(failed) = acted(fake.act(Step::Open(Half::Store))).await {
                    return failed;
                }
                let mut known = chain();
                known.extend(fake.0.known.lock().unwrap().iter().cloned());
                let take = count.saturating_add(fake.0.overserve.load(Ordering::SeqCst));
                let mut walk = Vec::new();
                let mut next = Some(root);
                while let Some(at) = next.filter(|_| (walk.len() as u64) < take) {
                    let Some(block) = known.iter().find(|b| b.root == at).cloned() else {
                        break;
                    };
                    next = (block.slot > 0).then(|| parent_of(&block));
                    walk.push(block);
                }
                for (n, block) in fake.0.walk_replaced.lock().unwrap().iter() {
                    if let Some(item) = walk.get_mut(*n) {
                        *item = block.clone();
                    }
                }
                let items = futures::stream::unfold(
                    (0usize, walk.into_iter(), fake, live),
                    move |(i, mut walk, fake, live)| async move {
                        let step = Step::Item(Half::Store, i);
                        if let Some(failed) = acted(fake.act(step)).await {
                            return Some((failed, (i + 1, Vec::new().into_iter(), fake, live)));
                        }
                        let next = walk.next()?;
                        fake.0.walk_reads.fetch_add(1, Ordering::SeqCst);
                        Some((Ok(next), (i + 1, walk, fake, live)))
                    },
                );
                Ok(Box::pin(items) as Blocks)
            })
        }

        /// [`Fake::root_lookup`]'s items one at a time, each block counted in
        /// [`Fake::root_reads`] as it is handed over; scripted at `Open(half)` and
        /// `Item(half, n)`.
        fn by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<RootItems> {
            let (fake, live) = (self.clone(), self.enter());
            let call = Call::ByRoot(half, roots.clone());
            fake.0.calls.lock().unwrap().push(call);
            Box::pin(async move {
                if let Some(failed) = acted(fake.act(Step::Open(half))).await {
                    return failed;
                }
                let found = fake.root_lookup(half, &roots);
                let items = futures::stream::unfold(
                    (0usize, found.into_iter(), fake, live),
                    move |(i, mut found, fake, live)| async move {
                        if let Some(failed) = acted(fake.act(Step::Item(half, i))).await {
                            return Some((failed, (i + 1, Vec::new().into_iter(), fake, live)));
                        }
                        let next = found.next()?;
                        if let RootItem::Block(block) = &next {
                            fake.0.root_reads.lock().unwrap().push(block.root);
                        }
                        Some((Ok(next), (i + 1, found, fake, live)))
                    },
                );
                Ok(Box::pin(items) as RootItems)
            })
        }
    }

    impl Fake {
        /// The chain half: every block of `roots` held above the finalized slot (any branch,
        /// [`Fake::replace`]d); the store half: the canonical ones (or
        /// [`Fake::add_finalized`]) at or below its finalized slot, and the roots held above
        /// it, [`Fake::import_late`]'s included. In the order of `roots`. Or
        /// [`Fake::answer_roots`]'s items.
        fn root_lookup(&self, half: Half, roots: &[[u8; 32]]) -> Vec<RootItem> {
            if let Some(items) = self.0.root_answers.lock().unwrap().get(&half) {
                return items.clone();
            }
            let mut known = chain();
            known.extend(self.0.known.lock().unwrap().iter().cloned());
            let held_final = self.0.finalized_known.lock().unwrap().clone();
            known.extend(held_final.iter().cloned());
            if half == Half::Store {
                known.extend(self.0.imported_late.lock().unwrap().iter().cloned());
            }
            let finalized = self.0.finalized.load(Ordering::SeqCst);
            let (canonical, replaced) = (chain(), self.0.replaced.lock().unwrap().clone());
            let mut answer = Vec::new();
            for root in roots {
                let Some(block) = known.iter().find(|b| b.root == *root).cloned() else {
                    continue;
                };
                let swap = replaced.iter().find(|(at, _)| *at == block.slot);
                match half {
                    Half::Chain if block.slot > finalized => {
                        answer.push(RootItem::Block(swap.map_or(block, |(_, r)| r.clone())));
                    }
                    Half::Store if block.slot > finalized => {
                        answer.push(RootItem::Unfinalized(*root));
                    }
                    Half::Store if canonical.contains(&block) || held_final.contains(&block) => {
                        answer.push(RootItem::Block(block));
                    }
                    _ => {}
                }
            }
            answer
        }
    }

    /// A failure of `code`, `kind`.
    pub(crate) fn failed(code: ResultCode, kind: &'static str) -> Failed {
        Failed {
            code,
            kind,
            why: format!("scripted {kind}"),
        }
    }
}
