//! cl-chain's side of the column req/resp protocols: `ethswarm.chain.v1.ReqRespService`
//! `DataColumnsByRange` and `DataColumnsByRoot`, which cl-p2p calls for a peer's
//! `DataColumnSidecarsByRange` v1 or `DataColumnSidecarsByRoot` v1 request
//! (`fulu/p2p-interface.md` L605–775). cl-p2p opens no database: the answer is read here, from
//! the `cl-chain-columns` store.
//! Given a [`ChainStatus`] ([`ReqRespServer::serving_status`]), it also serves
//! `GetStatus`, a unary call with no hello, `UNAVAILABLE` while there is no Status yet. Given a
//! [`BlockStore`] ([`ReqRespServer::serving_blocks`]), it serves
//! `BlocksByRange`: the canonical blocks of a range above cl-store's finalized slot, which
//! cl-p2p serves a peer's BeaconBlocksByRange v2 request from (`blocks`, [`canonical_blocks`]),
//! and `BlocksByRoot`: the requested blocks above it on any branch ([`unfinalized_blocks`]).
//! Given the env and the views of a chain core ([`ReqRespServer::serving_envelopes`]), it serves
//! `PayloadEnvelopesByRange` and `PayloadEnvelopesByRoot` (`envelopes`).
//! Node mode serves them from its chain core ([`ViewStatus`]), and the columns from the store of its column
//! fetch ([`crate::da::fetch`]), on the chain of the core (below). The answers have places and time limits
//! ([`MAX_COLUMN_ANSWERS`], [`MAX_BLOCK_ANSWERS`], [`MAX_ENVELOPE_ANSWERS`]), and each one ends at the
//! stop ([`ReqRespServer::stopping`]).
//! The other RPCs of the service are still stubs. [`crate::ChainStub::serving`] mounts it.
//!
//! # What is served
//!
//! - **The custody columns only.** Sampling columns outside custody may be stored. They are
//!   not served. A range request that names another column gets
//!   `3: ResourceUnavailable`: every block it would include lacks that column, and "Clients
//!   MUST include all data column sidecars of each block from which they include data column
//!   sidecars" (L672–673), so the answer below would be empty. A by-root request omits a
//!   column that is missing or not in custody ("It may be less in the case that the responding
//!   peer is missing blocks or sidecars", L728–733).
//! - **From `earliest_available_slot`.** That is [`ColumnServer::earliest_available_slot`]:
//!   [`earliest_servable_slot`] of the store's first stored slot, its retained-from slot,
//!   `cgc_set_slot` and its contiguous-from slot, and never before the first block of the
//!   canonical chain that the server knows past the store's finalized slot (a range there would
//!   be refused, below; before the first view, past every stored block, unless the claim starts
//!   at or below the finalized slot). The first stored slot alone is a historical minimum, not proof that
//!   anything from there is held: retention pruning removes the columns below the retained-from
//!   slot and leaves it in place, columns stored before
//!   `cgc_set_slot` are of a smaller custody, and a blob-carrying block that was never stored
//!   (downtime, or every one of its columns missed gossip) leaves a gap the store detects
//!   through the chain links of the blocks after it ([`cl_chain_columns::BlockLink::Gap`]).
//!   With all four, the value is the lowest slot from which the store holds every blob-carrying
//!   block it knows of. For a node that stores forward from the slot `cgc` was set at, without
//!   a gap, it is that slot (`fulu/validator.md` L173–175: "the `earliest_available_slot` field
//!   … SHOULD reflect the slot at which the `custody_group_count` was updated"), and the Status
//!   says so ([`ColumnServer::status_floor`]:
//!   with nothing stored yet, the higher of `cgc_set_slot` and the retained-from slot). A stored
//!   block that lacks a custody column moves Status past that slot
//!   ([`cl_chain_columns::status_claim`]), including a hole above this range floor and a raise
//!   from the known chain onto that hole. The range floor stays, so a complete block before the
//!   hole is still served.
//! - **Within `data_column_serve_range`**: `[max(current_epoch -
//!   MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS, FULU_FORK_EPOCH), current_epoch]` by the wall
//!   clock (L647–651, [`ServeClock`]).
//!
//! A range request starting below `earliest_available_slot` or before
//! `data_column_serve_range`, or any request while nothing is stored, gets
//! `3: ResourceUnavailable` (L652–656), never an empty success: an empty answer would claim the
//! range holds no blobs. A range starting after the current epoch is an empty success: no
//! column exists there yet, and "Slots that do not contain known data columns MUST be skipped"
//! (L678–680). A by-root request answers what it can (L758–759): a root the store does not
//! know, or whose block is below `earliest_available_slot` or outside the range (L752–756,
//! "MAY … not include the data column sidecar"), is left out, and so is a `(root, index)` pair
//! named twice.
//!
//! # One chain ([`columns_by_range`])
//!
//! A range answer comes "from the single chain defined by the current head", and blocks before
//! finalization "MUST lead to the finalized block reported in the `Status` handshake" (L687–691).
//! That chain is the one that the chain core publishes ([`ServeView::chain`],
//! [`ColumnServer::following`], [`crate::canon`]). Of the stored
//! blocks in the range (every one, whether or not it holds a requested column):
//!
//! - a block at or below the store's finalized slot is on the finalized chain: finality removed
//!   every other block there from the contiguous-from slot on (a block it could not place stays
//!   below that slot, which `earliest_available_slot` never passes below), and refuses later
//!   writes there ([`cl_chain_columns::ColumnWriter::finalize`]). It is served whether or not
//!   the chain is known, and it leads to the finalized block;
//! - a block above it and off the canonical chain (an orphan) is left out;
//! - a block above it whose place is not known (before the first block of the known chain,
//!   past its head, or any block while the chain is not known at all) may be an orphan, so the answer ends before it, and with nothing before it
//!   the range is `3: ResourceUnavailable`.
//!
//! The blocks left must also be one chain of the store's own links (L691–695). Each stored
//! block carries its link to the stored block before it on its chain: of those blocks, the
//! longest chain of links (ties to the one with the higher tip, and if still tied, only the
//! blocks the tied chains share). Blocks in the range but no chain left to serve (a tie with
//! nothing shared) get `3: ResourceUnavailable`. A block past the chain whose link was never
//! followed (a gap, or a block still pending its ancestor) may be on the chain, so it is never
//! silently skipped: the answer ends before it. A range whose stored blocks are all orphans
//! holds no block of the canonical chain the store knows of, as a range with no stored block.
//!
//! A block stored [`BlockLink::Pending`] names the slot of the ancestor it waits for: a
//! blob-carrying block the store knows it lacks, whether or not any block of the range is
//! stored. The range is read only up to the first such slot in it
//! ([`Snapshot::first_pending_target`]), and a range with nothing stored before that slot is
//! `3: ResourceUnavailable`, never an empty success, even while settlement has not run (a quiet
//! store). A chain whose first block waits for an ancestor before the range starts there, as one
//! whose parent is before the range. A pending link of a store no writer has migrated yet names
//! no slot, so any slot below its block may be the missing one: a range starting below that
//! block is `3: ResourceUnavailable`.
//!
//! # The chain of node mode
//!
//! The chain core knows which of its blocks have blobs in their bid, and which have that payload
//! ([`ChainView::with_blobs`]). That chain begins at the finalized block, or at the anchor. From there on an
//! answer does not read the links of the store:
//!
//! - it ends before the first block with blobs and its payload that the store does not hold, and with
//!   nothing before it the range is `3: ResourceUnavailable`;
//! - a range without such a block is an empty success, also while nothing is stored;
//! - a block whose payload did not come ends no answer.
//!
//! The Status claims no slot at or below a block that the node lacks, or a block with blobs that lacks a
//! custody column, also if the payload of that block did not come ([`ChainView::promised_from`]). Only the
//! head can lack its columns while its payload can still come: a Status always has the slot of its head. When
//! finality passes such a block, the contiguous-from slot of the store rises past it, so a restart forgets
//! nothing. Where the store notes a gap by itself, the claim can be smaller than what the node has.
//!
//! # Order and completeness
//!
//! The answer is in `(slot, column_index)` order (L675–676) and includes a block only with
//! every requested column (L672–673): it is the longest prefix of the chain whose blocks each
//! hold every requested column, ending before the first block that lacks one (some of its
//! columns never arrived, or it holds none of them) and before any slot it may lack (above).
//! "Clients MAY limit the number of data column sidecars in the response" (L682), so a column
//! missed on gossip shortens an answer instead of refusing it; partial blocks are never sent.
//! When that prefix is empty the request is `3: ResourceUnavailable`: "Clients MUST respond with
//! at least the data column sidecars of the first blob-carrying block that exists in the range,
//! if they have it" (L668–670), and an empty answer would claim the range carries no blobs
//! (L678–680, "Slots that do not contain known data columns MUST be skipped" only for slots
//! without known columns). So does a blob-carrying block before the chain's first in the range,
//! held without the requested columns. The budget ([`ServeBudget`]: bytes and sidecars) ends an
//! answer the same way, before the block that would pass it (the block the read was cut at,
//! [`cl_chain_columns::RangeRead::cut`], and only that one is spared the completeness check); the
//! first block always goes whole, past the budget if it must. A by-root answer ends before the
//! identifier that would take it past the budget, its first identifier's sidecars always in.
//! cl-p2p cuts any answer at a whole block too, within the same budget and also to what the
//! requester's quota and reading pace deliver in what is left of its answer window, so what goes
//! out is this answer or a shorter prefix of it, never more.
//!
//! The view (custody, `earliest_available_slot`) and the read come from one read transaction
//! ([`Snapshot`]), so a prune between them cannot make a pruned slot look empty, and the
//! finalized slot and the blocks at or below it are of one state.
//!
//! # Bounds
//!
//! `1: InvalidRequest` (`ERROR_CODE_INVALID` on chain.v1) for an index at or past
//! `NUMBER_OF_COLUMNS`, more than `MAX_REQUEST_DATA_COLUMN_SIDECARS` (16,384) sidecars, more than
//! `MAX_REQUEST_BLOCKS_DENEB` (128) identifiers or a root that is not 32 bytes. At most
//! [`DEFAULT_MAX_READS`] (8, cl-p2p's answer places) column reads run at once, and
//! [`MAX_BLOCK_READS`] (20) reads of blocks and payload envelopes, in read places of their own:
//! a long parent walk, while finality stalls, refuses no column request, and a column read refuses
//! no block. Past either a request gets `ERROR_CODE_OVERLOADED`,
//! which cl-p2p answers `2: ServerError` (overload is IGNORE, never ACCEPT, `proto/README.md`
//! rule 4). Each read stops at [`READ_DEADLINE`], so a read whose caller gave up does not run
//! on. Error details stay in the log: the stream carries a fixed message per code.

use crate::canon::{Canonical, CanonicalChain, ChainView, Root};
use crate::core::clock::steady_ms;
use crate::core::publish::ChainViews;
use crate::gossip::server::{stopped, stopping};
use crate::network::NetworkParams;
use crate::persist::durable::PayloadStatus;
use cl_chain_columns::{
    claim_from, status_claim, BlockLink, ColumnReader, ColumnWriter, RangeBudget, Snapshot,
};
use consensus_types::das;
use consensus_types::primitives::{Slot, U256};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{self, Envelope, ErrorCode, PayloadType};
use ipc::answer::{bounded, AnswerPlace, AnswerPlaces, MAX_UNSENT_ANSWERS};
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::peercred::peer_uid;
use ipc::stub::StubStream;
use ipc::Link;
use network_config::digest::{compute_fork_digest, current_epoch};
use network_config::{Epoch, ForkName};
use pb::req_resp_service_server::{ReqRespService, ReqRespServiceServer};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Semaphore};
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

/// `NUMBER_OF_COLUMNS` (`fulu/das-core.md`).
pub const NUMBER_OF_COLUMNS: u64 = das::NUMBER_OF_COLUMNS;

/// `MAX_REQUEST_DATA_COLUMN_SIDECARS` (`fulu/p2p-interface.md` L170–175).
pub const MAX_REQUEST_DATA_COLUMN_SIDECARS: u64 = 16_384;

/// `MAX_REQUEST_BLOCKS_DENEB`: the most identifiers of one by-root request (L85–94).
pub const MAX_REQUEST_BLOCKS_DENEB: usize = 128;

/// The SSZ bytes one answer holds at most by default: 8 MiB, cl-p2p's
/// `MAX_COLUMN_RESPONSE_BYTES`.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 << 20;

/// The sidecars one answer holds at most by default: 756, cl-p2p's per-answer share of what
/// its default column quota (512 at once, then one per 5 ms) delivers in its 5 s answer window,
/// split between the two streams a peer may hold open
/// (`cl_p2p::rpc::limits::RpcLimits::column_answer_sidecars`).
pub const DEFAULT_MAX_RESPONSE_SIDECARS: usize = 756;

/// Column reads that run at once by default \[est\]: each holds at most one answer's budget, so at
/// most 8 × 8 MiB of SSZ is read at once. cl-p2p holds at most as many answers
/// (`cl_p2p::rpc::limits::DEFAULT_MAX_COLUMN_ANSWERS`), so its lookups are never refused as
/// overloaded here.
pub const DEFAULT_MAX_READS: usize = 8;

/// Reads of blocks and payload envelopes that run at once: one for each answer that can be open, so
/// the block lookups of cl-p2p (`cl_p2p::rpc::limits::DEFAULT_MAX_BLOCK_LOOKUPS`, 16) are never
/// refused for a read place. Change the two together.
pub const MAX_BLOCK_READS: usize = MAX_BLOCK_ANSWERS + MAX_ENVELOPE_ANSWERS;

/// Payload envelope answers at once: 4, as in cl-store. Each holds its place until its last frame is
/// on its way. An answer has at most 10 MiB, the size of the largest envelope, and at most
/// [`MAX_UNSENT_ANSWERS`] stay in memory until their clients have them ([`ipc::answer::bounded`]).
pub const MAX_ENVELOPE_ANSWERS: usize = 4;

/// The unsent payload envelope answers of one caller UID: 8, half of the [`MAX_UNSENT_ANSWERS`]. cl-p2p
/// is the only caller today, and a second one would have the other half. The share must be at least the
/// calls that cl-p2p makes at once, 2 (`cl_p2p::rpc::envelopes_range::MAX_ENVELOPE_CALLS`): such
/// a call lasts until cl-p2p has read its answer. Services with one UID have one share together. The share
/// does not cover the [`MAX_ENVELOPE_ANSWERS`] open places: one caller can have all of them.
pub const MAX_CALLER_ENVELOPE_ANSWERS: usize = MAX_UNSENT_ANSWERS / 2;

/// Block answers at once: 16, the answers of cl-p2p that can have a stream open here
/// (`cl_p2p::rpc::blocks::MAX_CHAIN_ANSWERS`). They have the limits of the envelope answers, in
/// places of their own. But a block answer has no small last body, so its place is back when its last
/// block is on its way: that block stays in memory until the client has it. cl-p2p keeps its place
/// until it has read or dropped the answer, so it leaves 16 blocks at most, 160 MiB in all. It is the only
/// caller in the method ACL and can have all the places: a second caller needs a share of its own.
pub const MAX_BLOCK_ANSWERS: usize = 16;

/// Column answers at once: 8, the column lookups of cl-p2p
/// (`cl_p2p::rpc::limits::DEFAULT_MAX_COLUMN_ANSWERS`). They have the limits of the block answers, in
/// places of their own. An answer has at most [`DEFAULT_MAX_RESPONSE_BYTES`], or one block. cl-p2p is
/// the only caller in the method ACL here too, and can have all the unsent places.
pub const MAX_COLUMN_ANSWERS: usize = 8;

/// How long one read may run \[est\]: 2 s, cl-p2p's `COLUMN_LOOKUP_TIMEOUT`, after which the
/// caller has given up.
pub const READ_DEADLINE: Duration = Duration::from_secs(2);

/// One stored sidecar of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    /// The slot of its block.
    pub slot: Slot,
    /// Its block root.
    pub block_root: Root,
    /// Its column index.
    pub index: u64,
    /// Its SSZ, as stored.
    pub ssz: Vec<u8>,
}

/// Why a request is not answered with sidecars.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// `1: InvalidRequest`.
    #[error("invalid request: {0}")]
    Invalid(String),
    /// `3: ResourceUnavailable`.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// Too many reads at once, or a parent walk past [`MAX_WALK_VISITS`]: `ERROR_CODE_OVERLOADED`,
    /// which cl-p2p answers `2: ServerError`. It names the cause for the log, and the peer does not get
    /// it.
    #[error("overloaded: {0}")]
    Overloaded(&'static str),
    /// The store failed, or the read ran past its deadline: `2: ServerError`.
    #[error("column store: {0}")]
    Store(String),
}

impl From<cl_chain_columns::Error> for Refusal {
    fn from(e: cl_chain_columns::Error) -> Self {
        Self::Store(e.to_string())
    }
}

/// How much one answer holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServeBudget {
    /// SSZ bytes of sidecars.
    pub max_bytes: usize,
    /// Sidecars.
    pub max_sidecars: usize,
}

impl Default for ServeBudget {
    /// [`DEFAULT_MAX_RESPONSE_BYTES`] and [`DEFAULT_MAX_RESPONSE_SIDECARS`].
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            max_sidecars: DEFAULT_MAX_RESPONSE_SIDECARS,
        }
    }
}

/// What a request is answered against, read from the store and the clock together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServeView {
    /// The custody columns, sorted.
    pub custody: Vec<u64>,
    /// `earliest_available_slot`; `None` while nothing can be served.
    pub earliest: Option<Slot>,
    /// `data_column_serve_range` as inclusive slots; `None` before Fulu by the wall clock.
    pub serve_range: Option<(Slot, Slot)>,
    /// What one answer holds.
    pub budget: ServeBudget,
    /// The read stops with [`Refusal::Store`] once this passes.
    pub deadline: Option<Instant>,
    /// The canonical chain, which a range answer follows (see the module docs);
    /// `None` while it is not known.
    pub chain: Option<Arc<ChainView>>,
}

/// Whether a block at `slot` is servable: at or above `earliest_available_slot` and within the
/// serve range.
enum Servable {
    Yes,
    /// Below `earliest_available_slot`, before the range, or nothing stored.
    No(String),
    /// After the range: the future, where nothing exists yet.
    Future,
}

impl ServeView {
    fn servable(&self, slot: Slot, what: &str) -> Servable {
        let Some(earliest) = self.earliest else {
            return Servable::No("no columns stored".into());
        };
        let Some((first, last)) = self.serve_range else {
            return Servable::No("data_column_serve_range is empty before Fulu".into());
        };
        if slot > last {
            Servable::Future
        } else if slot < earliest {
            Servable::No(format!(
                "{what} {slot} is below earliest_available_slot {earliest}"
            ))
        } else if slot < first {
            Servable::No(format!(
                "{what} {slot} is before data_column_serve_range [{first}, {last}]"
            ))
        } else {
            Servable::Yes
        }
    }

    fn past_deadline(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    fn range_budget(&self) -> RangeBudget {
        RangeBudget {
            max_bytes: self.budget.max_bytes,
            max_columns: self.budget.max_sidecars,
            deadline: self.deadline,
        }
    }
}

/// An index at or past `NUMBER_OF_COLUMNS` is invalid.
fn check_indices(columns: &[u64]) -> Result<(), Refusal> {
    match columns.iter().find(|&&i| i >= NUMBER_OF_COLUMNS) {
        Some(i) => Err(Refusal::Invalid(format!(
            "column index {i} is not below NUMBER_OF_COLUMNS {NUMBER_OF_COLUMNS}"
        ))),
        None => Ok(()),
    }
}

/// More than `MAX_REQUEST_DATA_COLUMN_SIDECARS` sidecars is invalid.
fn check_sidecars(sidecars: u64) -> Result<u64, Refusal> {
    if sidecars > MAX_REQUEST_DATA_COLUMN_SIDECARS {
        return Err(Refusal::Invalid(format!(
            "{sidecars} sidecars requested, above MAX_REQUEST_DATA_COLUMN_SIDECARS \
             {MAX_REQUEST_DATA_COLUMN_SIDECARS}"
        )));
    }
    Ok(sidecars)
}

/// The bounds of a `DataColumnSidecarsByRange` request (see the module docs, `# Bounds`), which
/// need no store: every index below `NUMBER_OF_COLUMNS`, and at most
/// `MAX_REQUEST_DATA_COLUMN_SIDECARS` sidecars, `count × len(columns)` with a column named twice
/// counted twice. [`columns_by_range`] holds every request to them before it reads; the fuzz
/// targets hold them to the spec rule and to cl-p2p's admission check.
///
/// # Errors
///
/// [`Refusal::Invalid`]: a bound does not hold. Else the number of sidecars the request names.
pub fn range_request_bounds(count: u64, columns: &[u64]) -> Result<u64, Refusal> {
    check_indices(columns)?;
    check_sidecars(count.saturating_mul(columns.len() as u64))
}

/// The bounds of a `DataColumnSidecarsByRoot` request, as [`range_request_bounds`]: at most
/// `MAX_REQUEST_BLOCKS_DENEB` identifiers, at most `MAX_REQUEST_DATA_COLUMN_SIDECARS` sidecars
/// (every identifier's columns, a pair named twice counted twice) and every index below
/// `NUMBER_OF_COLUMNS`. [`columns_by_root`] holds every request to them before it reads.
///
/// # Errors
///
/// [`Refusal::Invalid`]: a bound does not hold. Else the number of sidecars the request names.
pub fn root_request_bounds(ids: &[(Root, Vec<u64>)]) -> Result<u64, Refusal> {
    if ids.len() > MAX_REQUEST_BLOCKS_DENEB {
        return Err(Refusal::Invalid(format!(
            "{} identifiers, above MAX_REQUEST_BLOCKS_DENEB {MAX_REQUEST_BLOCKS_DENEB}",
            ids.len()
        )));
    }
    let sidecars = check_sidecars(ids.iter().map(|(_, c)| c.len() as u64).sum())?;
    for (_, columns) in ids {
        check_indices(columns)?;
    }
    Ok(sidecars)
}

/// One block of a range read.
struct ReadBlock {
    slot: Slot,
    root: Root,
    link: BlockLink,
    columns: Vec<cl_chain_columns::RangeColumn>,
}

/// The blocks of a range read `read` (in slot order) on the canonical `chain`: every block
/// up to the first one whose place is not known, but the orphans. A block at or below the
/// store's `finalized` slot is on the finalized chain: from the contiguous-from slot on, below
/// which no range starts, the store holds no other there. The
/// second value says why the blocks end early, if they do (see the module docs).
fn on_the_chain(
    read: &[cl_chain_columns::RangeBlock],
    finalized: Option<Slot>,
    chain: Option<&ChainView>,
) -> (Vec<ReadBlock>, Option<String>) {
    let mut blocks = Vec::new();
    for b in read {
        let status = if finalized.is_some_and(|f| b.slot <= f) {
            Canonical::Yes
        } else {
            chain.map_or(Canonical::Unknown, |c| c.status(b.slot, &b.block_root))
        };
        match status {
            Canonical::Yes => blocks.push(ReadBlock {
                slot: b.slot,
                root: b.block_root,
                link: b.link,
                columns: Vec::new(),
            }),
            Canonical::No => {}
            Canonical::Unknown => {
                let why = match chain {
                    None => "the canonical chain is not known".to_owned(),
                    Some(_) => format!(
                        "the block at slot {} is not known to be on the canonical chain",
                        b.slot
                    ),
                };
                return (blocks, Some(why));
            }
        }
    }
    (blocks, None)
}

/// The blocks of `blocks` (in slot order) on the one chain the answer follows (see the module
/// docs), as indices in slot order.
fn one_chain(blocks: &[ReadBlock]) -> Vec<usize> {
    let at: HashMap<Root, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.root, i))
        .collect();
    let parent = |i: usize| match blocks[i].link {
        BlockLink::Parent(root) => at.get(&root).copied().filter(|&p| p < i),
        BlockLink::Start | BlockLink::Gap | BlockLink::Pending(..) => None,
    };
    // Parents come before their children in slot order.
    let mut depth = vec![0usize; blocks.len()];
    for i in 0..blocks.len() {
        depth[i] = 1 + parent(i).map_or(0, |p| depth[p]);
    }
    let walk = |tip: usize| {
        let mut chain = vec![tip];
        while let Some(p) = parent(*chain.last().expect("one")) {
            chain.push(p);
        }
        chain.reverse();
        chain
    };
    let Some(best) = (0..blocks.len()).max_by_key(|&i| (depth[i], blocks[i].slot)) else {
        return Vec::new();
    };
    let key = (depth[best], blocks[best].slot);
    let tied: Vec<usize> = (0..blocks.len())
        .filter(|&i| (depth[i], blocks[i].slot) == key)
        .collect();
    let mut chain = walk(best);
    for &other in &tied[..] {
        let theirs: HashSet<usize> = walk(other).into_iter().collect();
        chain.retain(|i| theirs.contains(i));
    }
    chain
}

/// The slot of the first of `blocks` that has no column in the store.
fn first_unheld(
    snapshot: &Snapshot<'_>,
    blocks: impl Iterator<Item = (Slot, Root)>,
    deadline: Option<Instant>,
) -> Result<Option<Slot>, Refusal> {
    for (slot, root) in blocks {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return Err(Refusal::Store("the read ran past its deadline".into()));
        }
        if snapshot.slot_of(&root)?.is_none() {
            return Ok(Some(slot));
        }
    }
    Ok(None)
}

/// `DataColumnSidecarsByRange` v1 from `reader` (see the module docs).
///
/// # Errors
///
/// [`Refusal`]: the error chunk the request gets.
pub fn columns_by_range(
    snapshot: &Snapshot<'_>,
    start_slot: Slot,
    count: u64,
    columns: &[u64],
    view: &ServeView,
) -> Result<Vec<Served>, Refusal> {
    range_request_bounds(count, columns)?;
    let wanted: BTreeSet<u64> = columns.iter().copied().collect();
    if wanted.is_empty() || count == 0 {
        return Ok(Vec::new());
    }
    let last = match view.servable(start_slot, "start_slot") {
        Servable::Yes => view.serve_range.map_or(start_slot, |(_, last)| last),
        Servable::Future => return Ok(Vec::new()),
        Servable::No(why) => return Err(Refusal::Unavailable(why)),
    };
    if let Some(other) = wanted
        .iter()
        .find(|i| view.custody.binary_search(i).is_err())
    {
        return Err(Refusal::Unavailable(format!(
            "column {other} is not a custody column"
        )));
    }
    let end = start_slot.saturating_add(count).min(last.saturating_add(1));
    // A blob-carrying block the store lacks though a stored block waits for it: the answer
    // ends before it, and with nothing before it the range is unavailable.
    let chain = view.chain.as_deref();
    let blobs = chain.and_then(|chain| chain.blobs_from(start_slot));
    // Every block that must have columns, if the chain knows them: then no link of the store counts.
    let blobs: Option<Vec<_>> =
        blobs.map(|blobs| blobs.take_while(|(slot, _)| *slot < end).collect());
    let missing = match &blobs {
        Some(blobs) => first_unheld(snapshot, blobs.iter().copied(), view.deadline)?,
        None => snapshot.first_pending_target(start_slot, end, view.deadline)?,
    };
    let read = snapshot.columns_in_range(
        start_slot,
        missing.unwrap_or(end),
        |i| wanted.contains(&i),
        view.range_budget(),
    )?;
    let finalized = match &blobs {
        Some(_) => None,
        None => snapshot.finalized_slot()?,
    };
    let (mut blocks, unknown) = on_the_chain(&read.blocks, finalized, chain);
    for column in read.columns {
        if let Some(b) = blocks
            .iter_mut()
            .find(|b| (b.slot, b.root) == (column.slot, column.block_root))
        {
            b.columns.push(column);
        }
    }
    let chain = match &blobs {
        Some(_) => (0..blocks.len()).collect(),
        None => one_chain(&blocks),
    };
    let Some(&first) = chain.first() else {
        return match (blocks.is_empty(), unknown, missing) {
            (true, Some(why), _) => Err(Refusal::Unavailable(why)),
            (true, None, None) => Ok(Vec::new()),
            (true, None, Some(slot)) => Err(Refusal::Unavailable(format!(
                "the block at slot {slot} is not held"
            ))),
            (false, ..) => Err(Refusal::Unavailable(
                "the blocks of the range share no chain".into(),
            )),
        };
    };
    // The chain's first block must be the range's first blob-carrying block on it.
    let unservable_start = match blocks[first].link {
        BlockLink::Parent(parent) => snapshot.slot_of(&parent)?.is_some_and(|s| s >= start_slot),
        BlockLink::Pending(_, target) => target >= start_slot,
        BlockLink::Gap => blocks[first].slot > start_slot,
        BlockLink::Start => false,
    };
    if blobs.is_none() && unservable_start {
        return Err(Refusal::Unavailable(format!(
            "a block before slot {} in the range lacks requested columns",
            blocks[first].slot
        )));
    }
    // A block past the chain whose link was not followed may be on it: the answer ends before
    // it, never skips it.
    let tip = *chain.last().expect("not empty");
    let unlinked = blocks[tip + 1..]
        .iter()
        .find(|b| matches!(b.link, BlockLink::Gap | BlockLink::Pending(..)))
        .map(|b| b.slot);
    let mut served = Vec::new();
    let mut ended = None;
    for &i in &chain {
        let block = &mut blocks[i];
        if let Some(slot) = unlinked.filter(|&slot| block.slot >= slot) {
            ended = Some(format!(
                "the block at slot {slot} does not link to the chain"
            ));
            break;
        }
        // The budget cut this block: the answer ends before it.
        if read.cut == Some((block.slot, block.root)) {
            break;
        }
        if block.columns.len() != wanted.len() {
            let at = (block.slot, block.root);
            if blobs.as_ref().is_some_and(|blobs| !blobs.contains(&at)) {
                // Its payload did not come.
                continue;
            }
            ended = Some(format!(
                "the block at slot {} lacks requested columns",
                block.slot
            ));
            break;
        }
        served.extend(block.columns.drain(..).map(|r| Served {
            slot: r.slot,
            block_root: r.block_root,
            index: r.index,
            ssz: r.ssz,
        }));
    }
    // The chain holds a blob-carrying block: an empty answer would claim it holds none.
    if served.is_empty() {
        let missing = missing.map(|slot| format!("the block at slot {slot} is not held"));
        let cut = read.cut;
        let cut = cut.map(|(slot, _)| format!("the budget cut the first block, at slot {slot}"));
        if let Some(why) = ended.or(unknown).or(cut).or(missing) {
            return Err(Refusal::Unavailable(why));
        }
    }
    Ok(served)
}

/// `DataColumnSidecarsByRoot` v1 from `reader`: per identifier in request order, its stored
/// requested columns in index order, each `(root, index)` once (see the module docs).
///
/// # Errors
///
/// [`Refusal`]: the error chunk the request gets.
pub fn columns_by_root(
    snapshot: &Snapshot<'_>,
    ids: &[(Root, Vec<u64>)],
    view: &ServeView,
) -> Result<Vec<Served>, Refusal> {
    root_request_bounds(ids)?;
    let wanted = ids
        .iter()
        .map(|(root, columns)| (root, columns.iter().copied().collect::<BTreeSet<u64>>()));
    let mut seen: HashSet<(Root, u64)> = HashSet::new();
    let mut served = Vec::new();
    let mut bytes = 0usize;
    for (root, columns) in wanted {
        if view.past_deadline() {
            return Err(Refusal::Store("the read ran past its deadline".into()));
        }
        let columns: Vec<u64> = columns
            .into_iter()
            .filter(|&i| seen.insert((*root, i)))
            .collect();
        if columns.is_empty() {
            continue;
        }
        let Some(slot) = snapshot.slot_of(root)? else {
            continue;
        };
        if !matches!(view.servable(slot, "block"), Servable::Yes) {
            continue;
        }
        let mut block = Vec::new();
        for index in columns {
            // Sampling columns live in the same store. Only custody columns are served.
            if view.custody.binary_search(&index).is_err() {
                continue;
            }
            if let Some(ssz) = snapshot.get(root, index)? {
                block.push(Served {
                    slot,
                    block_root: *root,
                    index,
                    ssz,
                });
            }
        }
        let size = block
            .iter()
            .fold(0usize, |n, s| n.saturating_add(s.ssz.len()));
        let over = bytes.saturating_add(size) > view.budget.max_bytes
            || served.len() + block.len() > view.budget.max_sidecars;
        if !served.is_empty() && over {
            break;
        }
        bytes = bytes.saturating_add(size);
        served.extend(block);
    }
    Ok(served)
}

/// A backfill floor below a gap does not lower the serve range.
fn safe_backfill(from: Option<Slot>, contiguous: Option<Slot>) -> Option<Slot> {
    match (from, contiguous) {
        (Some(from), Some(gap)) if from < gap => None,
        (from, _) => from,
    }
}

/// The lowest slot the column store may claim to serve: the highest of `first_stored_slot`
/// ([`ColumnReader::first_stored_slot`]), `retained_from` ([`ColumnReader::retained_from`]: every
/// column below it is pruned), `cgc_set_slot` (columns before it are of a smaller custody) and
/// `contiguous_from` ([`ColumnReader::contiguous_from`]: a blob-carrying block before it is not
/// held, after downtime or a block whose columns all missed gossip). `None` while nothing was
/// stored. The column server also never claims a slot before the canonical chain it knows
/// (`crate::reqresp::ColumnServer::earliest_available_slot`).
///
/// This floor is not itself proof that every custody column is held. The column server passes
/// it through [`cl_chain_columns::claim_from`] for a range: when the highest slot of a stored
/// block that lacks a recorded custody column is this floor, the range floor moves to the slot
/// after it. A hole above the floor does not raise it, so earlier complete blocks stay served.
/// Status v2 uses [`cl_chain_columns::status_claim`] after the known-chain raise, and is never
/// at or below that hole. A range answer still ends before a block whose columns partly arrived
/// (`crate::reqresp`).
#[must_use]
pub fn earliest_servable_slot(
    first_stored_slot: Option<Slot>,
    retained_from: Option<Slot>,
    cgc_set_slot: Slot,
    contiguous_from: Option<Slot>,
) -> Option<Slot> {
    Some(
        first_stored_slot?
            .max(retained_from.unwrap_or(0))
            .max(cgc_set_slot)
            .max(contiguous_from.unwrap_or(0)),
    )
}

/// The view of the chain at the clock of the core (`core/clock.rs`), for the serve range and the
/// context digests.
pub trait ServeClock: Send + Sync + 'static {
    /// `data_column_serve_range` now, as inclusive slots; `None` before Fulu or genesis.
    fn serve_range(&self) -> Option<(Slot, Slot)>;

    /// The fork digest of the epoch of `slot`, which its sidecar's envelope (and chunk) carries.
    fn fork_digest(&self, slot: Slot) -> Option<[u8; 4]>;
}

/// [`ServeClock`] from the clock of the core and the pinned network.
#[derive(Debug, Clone)]
pub struct WallClock {
    chain: NetworkParams,
    min_epochs: Epoch,
}

impl WallClock {
    /// The clock of `chain`, `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` from its config.
    ///
    /// # Errors
    ///
    /// The config has no such value, or not a number.
    pub fn new(chain: NetworkParams) -> Result<Self, String> {
        let key = "MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS";
        let min_epochs = chain
            .config
            .get(key)
            .ok_or_else(|| format!("the config has no {key}"))?
            .parse()
            .map_err(|e| format!("{key}: {e}"))?;
        Ok(Self { chain, min_epochs })
    }

    /// `data_column_serve_range` at `now_ms` (Unix milliseconds), as inclusive slots.
    #[must_use]
    pub fn serve_range_at(&self, now_ms: u128) -> Option<(Slot, Slot)> {
        let chain = &self.chain;
        let spe = chain.slots_per_epoch;
        let now = current_epoch(
            chain.genesis.genesis_time,
            chain.config.slot_duration_ms(),
            spe,
            now_ms,
        )
        .ok()?;
        let fulu = chain.config.fork_schedule().fork_epoch(ForkName::Fulu)?;
        if now < fulu {
            return None;
        }
        let first = now.saturating_sub(self.min_epochs).max(fulu);
        let last = now.saturating_add(1).saturating_mul(spe).saturating_sub(1);
        Some((first.saturating_mul(spe), last))
    }
}

impl ServeClock for WallClock {
    fn serve_range(&self) -> Option<(Slot, Slot)> {
        self.serve_range_at(steady_ms())
    }

    fn fork_digest(&self, slot: Slot) -> Option<[u8; 4]> {
        let chain = &self.chain;
        let epoch = slot / chain.slots_per_epoch.max(1);
        compute_fork_digest(&chain.config, &chain.genesis.genesis_validators_root, epoch).ok()
    }
}

/// The column store as the req/resp server reads it.
pub trait ColumnStore: Send + Sync + 'static {
    /// The store's reader.
    fn reader(&self) -> &ColumnReader;
}

impl ColumnStore for ColumnWriter {
    fn reader(&self) -> &ColumnReader {
        ColumnWriter::reader(self)
    }
}

impl ColumnStore for ColumnReader {
    fn reader(&self) -> &ColumnReader {
        self
    }
}

/// The first stored slot of `reader` and its contiguous-from slot, both as low as `chain` proves: if it
/// knows its blocks with blobs, the store has no gap where each of them is held.
fn known_range(
    reader: &Snapshot<'_>,
    chain: Option<&ChainView>,
) -> Result<(Option<Slot>, Option<Slot>), Refusal> {
    let (first, contiguous) = (reader.first_stored_slot()?, reader.contiguous_from()?);
    let floor = chain.map_or(0, ChainView::floor);
    let Some(blobs) = chain.and_then(|chain| chain.blobs_from(floor)) else {
        return Ok((first, contiguous));
    };
    let first = first.map_or(floor, |slot| slot.min(floor));
    let contiguous = match contiguous {
        Some(slot) if slot > floor => {
            let below = blobs.rev().skip_while(|(blob, _)| *blob >= slot);
            let unheld = first_unheld(reader, below, None)?;
            Some(unheld.map_or(floor, |slot| slot.saturating_add(1)))
        }
        contiguous => contiguous,
    };
    Ok((Some(first), contiguous))
}

/// The custody columns served from one store (see the module docs).
pub struct ColumnServer {
    store: Arc<dyn ColumnStore>,
    node_id: U256,
    clock: Arc<dyn ServeClock>,
    budget: ServeBudget,
    chain: Arc<CanonicalChain>,
}

impl std::fmt::Debug for ColumnServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ColumnServer")
            .field("budget", &self.budget)
            .finish_non_exhaustive()
    }
}

impl ColumnServer {
    /// Serves the custody columns of `node_id` from `store`, under `clock`, at most `budget`
    /// per answer ([`ServeBudget::default`]: cl-p2p's defaults). It follows no chain: no range
    /// is served until [`Self::following`] gives it one.
    pub fn new(
        store: Arc<dyn ColumnStore>,
        node_id: U256,
        clock: Arc<dyn ServeClock>,
        budget: ServeBudget,
    ) -> Self {
        Self {
            store,
            node_id,
            clock,
            budget,
            chain: Arc::default(),
        }
    }

    /// The same server, its range answers on `chain`.
    #[must_use]
    pub fn following(mut self, chain: Arc<CanonicalChain>) -> Self {
        self.chain = chain;
        self
    }

    /// The custody, `earliest_available_slot` and serve range now, no deadline.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn view(&self) -> Result<ServeView, Refusal> {
        self.view_in(&self.store.reader().snapshot()?)
    }

    /// [`Self::view`] as of `snapshot`, so a read through the same snapshot sees the store the
    /// view was taken of (no prune lands between the two). The chain is read after the
    /// snapshot: a re-org that orphans a block is published before its prune, so a snapshot that
    /// still holds the orphan is read with a chain that leaves it out, or an older one.
    fn view_in(&self, reader: &Snapshot<'_>) -> Result<ServeView, Refusal> {
        let chain = self.chain.view();
        let (custody, earliest) = match reader.custody()? {
            Some(record) => {
                let custody = das::custody_columns(self.node_id, record.cgc)
                    .map_err(|e| Refusal::Store(format!("custody: {e:?}")))?;
                let (first, contiguous) = known_range(reader, chain.as_deref())?;
                let backfill = safe_backfill(reader.backfill_from()?, contiguous);
                let cgc_set =
                    backfill.map_or(record.cgc_set_slot, |from| record.cgc_set_slot.min(from));
                let contiguous = match (contiguous, backfill) {
                    (Some(slot), Some(from)) => Some(slot.min(from)),
                    (contiguous, _) => contiguous,
                };
                let floor =
                    earliest_servable_slot(first, reader.retained_from()?, cgc_set, contiguous);
                // The floor slot is not claimed while a stored block there lacks a custody column.
                let earliest = claim_from(floor, reader.incomplete_slot()?);
                // A block between the finalized slot and the first block of the chain known
                // has no known place: a range from there would be refused, so it is not claimed.
                // While the chain is unknown, the first slot of the last view still holds.
                let known_from = self.chain.known_from();
                let after_finalized = reader.finalized_slot()?.map_or(0, |f| f.saturating_add(1));
                let earliest = match known_from {
                    Some(floor) if floor > after_finalized => earliest.map(|e| e.max(floor)),
                    Some(_) => earliest,
                    // Before the first view no block above the finalized slot has a known
                    // place: a claim that starts there passes every stored block.
                    None => match earliest {
                        Some(e) if e > after_finalized => {
                            Some(e.max(reader.after_last_block()?.unwrap_or(e)))
                        }
                        other => other,
                    },
                };
                (custody, earliest)
            }
            None => (Vec::new(), None),
        };
        Ok(ServeView {
            custody,
            earliest,
            serve_range: self.clock.serve_range(),
            budget: self.budget,
            deadline: None,
            chain,
        })
    }

    /// The Status `earliest_available_slot`: [`status_claim`] of
    /// [`Self::earliest_available_slot`] and the highest incomplete slot, so it is never at or
    /// below a stored block that lacks a custody column, or a block of
    /// [`ChainView::promised_from`] that is not stored. The known-chain raise is already in
    /// that serving floor, and this claim is applied after it. Before anything is stored, the
    /// higher of `cgc_set_slot` and the retained-from slot. Never below what
    /// [`columns_by_range`] serves from, so a peer asking from the Status slot is never refused
    /// for being below the range floor. A range may still serve a complete block before a hole
    /// that Status has moved past.
    ///
    /// # Errors
    ///
    /// The store cannot be read, or holds no custody record.
    pub fn status_floor(&self) -> Result<Slot, String> {
        let snapshot = self.store.reader().snapshot().map_err(|e| e.to_string())?;
        let view = self.view_in(&snapshot).map_err(|e| e.to_string())?;
        let incomplete = snapshot.incomplete_slot().map_err(|e| e.to_string())?;
        if let Some(earliest) = status_claim(view.earliest, incomplete) {
            let chain = view.chain.as_deref();
            let blobs = chain.and_then(|c| c.promised_from(earliest.max(c.floor())));
            let unheld = blobs.map(|blobs| first_unheld(&snapshot, blobs.rev(), None));
            let unheld = unheld.transpose().map_err(|e| e.to_string())?.flatten();
            return Ok(unheld.map_or(earliest, |slot| slot.saturating_add(1)));
        }
        let record = snapshot
            .custody()
            .map_err(|e| e.to_string())?
            .ok_or("no custody record")?;
        let retained = snapshot
            .retained_from()
            .map_err(|e| e.to_string())?
            .unwrap_or(0);
        let contiguous = snapshot.contiguous_from().map_err(|e| e.to_string())?;
        let backfill = snapshot.backfill_from().map_err(|e| e.to_string())?;
        let cgc_set = safe_backfill(backfill, contiguous)
            .map_or(record.cgc_set_slot, |from| record.cgc_set_slot.min(from));
        Ok(cgc_set.max(retained))
    }

    /// The slot columns are served from while they are: `None` while nothing is (or the
    /// store cannot be read).
    #[must_use]
    pub fn earliest_available_slot(&self) -> Option<Slot> {
        match self.view() {
            Ok(view) => view.earliest,
            Err(e) => {
                tracing::warn!(error = %e, "no earliest_available_slot: the column store failed");
                None
            }
        }
    }

    /// [`columns_by_range`] now, stopping at `deadline`.
    ///
    /// # Errors
    ///
    /// [`Refusal`].
    pub fn by_range(
        &self,
        start_slot: Slot,
        count: u64,
        columns: &[u64],
        deadline: Option<Instant>,
    ) -> Result<Vec<Served>, Refusal> {
        let snapshot = self.store.reader().snapshot()?;
        let view = ServeView {
            deadline,
            ..self.view_in(&snapshot)?
        };
        columns_by_range(&snapshot, start_slot, count, columns, &view)
    }

    /// [`columns_by_root`] now, stopping at `deadline`.
    ///
    /// # Errors
    ///
    /// [`Refusal`].
    pub fn by_root(
        &self,
        ids: &[(Root, Vec<u64>)],
        deadline: Option<Instant>,
    ) -> Result<Vec<Served>, Refusal> {
        let snapshot = self.store.reader().snapshot()?;
        let view = ServeView {
            deadline,
            ..self.view_in(&snapshot)?
        };
        columns_by_root(&snapshot, ids, &view)
    }

    /// `served` as the envelopes of a chain.v1 response, `seq` from 1: each stamped with the
    /// digest of its slot's epoch.
    fn envelopes(&self, served: Vec<Served>) -> Result<Vec<Envelope>, Refusal> {
        (1u64..)
            .zip(served)
            .map(|(seq, s)| {
                let digest = self.clock.fork_digest(s.slot).ok_or_else(|| {
                    Refusal::Store(format!("no fork digest for a stored slot {}", s.slot))
                })?;
                Ok(Envelope {
                    fork_digest: digest.to_vec(),
                    slot: s.slot,
                    root: s.block_root.to_vec(),
                    ssz: s.ssz,
                    payload_type: PayloadType::DataColumnSidecar as i32,
                    trace_id: Vec::new(),
                    seq,
                })
            })
            .collect()
    }
}

impl ServedColumns for ColumnServer {
    fn status_floor(&self) -> Result<Slot, String> {
        ColumnServer::status_floor(self)
    }
}

/// One Status lookup in flight.
pub type StatusLookup<'a> =
    Pin<Box<dyn Future<Output = Result<pb::GetStatusResponse, Status>> + Send + 'a>>;

/// The Status `ReqRespService/GetStatus` serves: the [`ViewStatus`].
pub trait ChainStatus: Send + Sync + 'static {
    /// The Status now; `UNAVAILABLE` while there is none (cl-p2p then sends and judges no
    /// Status).
    fn status(&self) -> StatusLookup<'_>;
}

/// The message each refusal goes out with: fixed per code, so no store or contract detail
/// leaves cl-chain.
const INVALID_MESSAGE: &str = "invalid request";
const UNAVAILABLE_MESSAGE: &str = "resource unavailable";
const OVERLOADED_MESSAGE: &str = "overloaded";
const STORE_MESSAGE: &str = "column store failed";

/// The early end of an answer as the chunk that ends it; a store failure fails the stream.
fn refusal_chunk(refusal: &Refusal) -> Result<pb::ResponseChunk, Status> {
    let (code, detail) = match refusal {
        Refusal::Invalid(_) => (ErrorCode::Invalid, INVALID_MESSAGE),
        Refusal::Unavailable(_) => (ErrorCode::ResourceUnavailable, UNAVAILABLE_MESSAGE),
        Refusal::Overloaded(_) => (ErrorCode::Overloaded, OVERLOADED_MESSAGE),
        // The stream fails: cl-p2p answers `2: ServerError`.
        Refusal::Store(_) => return Err(Status::internal(STORE_MESSAGE)),
    };
    Ok(pb::ResponseChunk {
        result: Some(pb::response_chunk::Result::Error(common::Error {
            code: code as i32,
            detail: detail.into(),
        })),
    })
}

/// `ethswarm.chain.v1.ReqRespService` with the column RPCs served from a [`ColumnServer`]
/// under [`MAX_COLUMN_ANSWERS`] places, `GetStatus` from a [`ChainStatus`] once it is given one
/// ([`Self::serving_status`]),
/// `BlocksByRange` and `BlocksByRoot` from a [`BlockStore`] once it is given one
/// ([`Self::serving_blocks`]), `PayloadEnvelopesByRange` and `PayloadEnvelopesByRoot` of a chain core
/// ([`Self::serving_envelopes`]), and
/// the rest still stubs (contract checks, then `UNIMPLEMENTED`).
#[derive(Clone)]
pub struct ReqRespServer {
    link: Link,
    columns: Arc<ColumnServer>,
    /// The column reads ([`DEFAULT_MAX_READS`]).
    reads: Arc<Semaphore>,
    /// The block and envelope reads ([`MAX_BLOCK_READS`]).
    block_reads: Arc<Semaphore>,
    status: Option<Arc<dyn ChainStatus>>,
    blocks: Option<Arc<dyn BlockStore>>,
    envelopes: Option<(Arc<dyn BlockStore>, ChainViews)>,
    /// The places of the column answers ([`MAX_COLUMN_ANSWERS`]).
    column_answers: AnswerPlaces,
    /// The places of the envelope answers ([`MAX_ENVELOPE_ANSWERS`], [`MAX_CALLER_ENVELOPE_ANSWERS`]).
    answers: AnswerPlaces,
    /// The places of the block answers ([`MAX_BLOCK_ANSWERS`]).
    block_answers: AnswerPlaces,
    /// `None` without a service to stop.
    stop: Option<watch::Receiver<bool>>,
}

impl std::fmt::Debug for ReqRespServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqRespServer")
            .field("link", &self.link)
            .field("columns", &self.columns)
            .field("serves_status", &self.status.is_some())
            .finish_non_exhaustive()
    }
}

impl ReqRespServer {
    /// Serves `columns`, holding every stream to `link`, at most [`DEFAULT_MAX_READS`] column reads
    /// at once.
    #[must_use]
    pub fn new(link: Link, columns: Arc<ColumnServer>) -> Self {
        Self::with_max_reads(link, columns, DEFAULT_MAX_READS)
    }

    /// [`Self::new`] with at most `max_reads` column reads at once.
    #[must_use]
    pub fn with_max_reads(link: Link, columns: Arc<ColumnServer>, max_reads: usize) -> Self {
        Self {
            link,
            columns,
            reads: Arc::new(Semaphore::new(max_reads)),
            block_reads: Arc::new(Semaphore::new(MAX_BLOCK_READS)),
            status: None,
            blocks: None,
            envelopes: None,
            column_answers: AnswerPlaces::new(MAX_COLUMN_ANSWERS, MAX_UNSENT_ANSWERS),
            answers: AnswerPlaces::new(MAX_ENVELOPE_ANSWERS, MAX_CALLER_ENVELOPE_ANSWERS),
            block_answers: AnswerPlaces::new(MAX_BLOCK_ANSWERS, MAX_BLOCK_ANSWERS),
            stop: None,
        }
    }

    /// The same server, each open answer ended with `UNAVAILABLE` when `stop` turns true or its sender
    /// goes. The frame that is on its way stays: its connection waits for a client that does not read.
    #[must_use]
    pub fn stopping(mut self, stop: watch::Receiver<bool>) -> Self {
        self.stop = Some(stop);
        self
    }

    /// The same server, answering `GetStatus` from `status`.
    #[must_use]
    pub fn serving_status(mut self, status: Arc<dyn ChainStatus>) -> Self {
        self.status = Some(status);
        self
    }

    /// The same server, answering `BlocksByRange` from `store`'s canonical blocks and
    /// `BlocksByRoot` from its unfinalized ones (see `blocks`), under [`MAX_BLOCK_READS`] and the
    /// deadline of the column reads.
    #[must_use]
    pub fn serving_blocks(mut self, store: Arc<dyn BlockStore>) -> Self {
        self.blocks = Some(store);
        self
    }

    /// The same server, answering `PayloadEnvelopesByRange` and `PayloadEnvelopesByRoot` from the env
    /// `store` of a chain core, on the chain of the head in `views`.
    #[must_use]
    pub fn serving_envelopes(mut self, store: Arc<dyn BlockStore>, views: ChainViews) -> Self {
        self.envelopes = Some((store, views));
        self
    }

    /// The tonic service.
    #[must_use]
    pub fn into_service(self) -> ReqRespServiceServer<Self> {
        ReqRespServiceServer::new(self)
    }

    /// Checks the in-line hello, reads the answer off the async runtime under a place of `reads`
    /// and [`READ_DEADLINE`], and streams our hello, then one chunk per envelope (sidecar, block or payload
    /// envelope), then the last body if `read` gives one, or the refusal. It holds `place` until the
    /// stream ends, and has the time limits of [`bounded`]. Without a place the call is refused, unread.
    async fn bounded_stream<R, B>(
        &self,
        reads: &Arc<Semaphore>,
        place: Option<AnswerPlace>,
        hello: Option<&common::Hello>,
        read: impl FnOnce(Instant) -> Result<(Vec<Envelope>, Option<B>), Refusal> + Send + 'static,
        body: fn(pb::ResponseChunk) -> B,
    ) -> Result<Response<StubStream<R>>, Status>
    where
        R: OutFrame<Body = B> + Send + 'static,
        B: Send + 'static,
    {
        let held = place.clone();
        let read = move |by| {
            // Held until the read ends, even if the caller is gone.
            let _held = held.ok_or(Refusal::Overloaded("too many answers are out"))?;
            read(by)
        };
        let frames = self.frames(reads, hello, read, body).await?;
        Ok(Response::new(self.until_stop(bounded(frames, place))))
    }

    /// `answer` until the stop.
    fn until_stop<T: 'static>(&self, answer: StubStream<T>) -> StubStream<T> {
        let Some(mut stop) = self.stop.clone() else {
            return answer;
        };
        Box::pin(UntilStop {
            answer: Some(answer),
            stop: Box::pin(async move { stopped(&mut stop).await }),
        })
    }

    /// The frames of an answer: our hello, a body for each envelope, then the last one that `read`
    /// gives, or the refusal.
    async fn frames<R, B>(
        &self,
        reads: &Arc<Semaphore>,
        hello: Option<&common::Hello>,
        read: impl FnOnce(Instant) -> Result<(Vec<Envelope>, Option<B>), Refusal> + Send + 'static,
        body: fn(pb::ResponseChunk) -> B,
    ) -> Result<Vec<Result<R, Status>>, Status>
    where
        R: OutFrame<Body = B> + Send + 'static,
        B: Send + 'static,
    {
        self.link
            .accept_hello_field(hello)
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let answer = match Arc::clone(reads).try_acquire_owned() {
            Ok(permit) => {
                let deadline = Instant::now() + READ_DEADLINE;
                tokio::task::spawn_blocking(move || {
                    // Held until the read ends, even if the caller is gone.
                    let _permit = permit;
                    read(deadline)
                })
                .await
                .unwrap_or_else(|e| Err(Refusal::Store(format!("store read: {e}"))))
            }
            Err(_) => Err(Refusal::Overloaded("too many reads run")),
        };
        let ((envelopes, last), refusal) = match answer {
            Ok(answer) => (answer, None),
            Err(refusal) => ((Vec::new(), None), Some(refusal)),
        };
        let mut frames = vec![Ok(R::hello(ours))];
        frames.extend(envelopes.into_iter().map(|e| {
            Ok(R::body(body(pb::ResponseChunk {
                result: Some(pb::response_chunk::Result::Chunk(e)),
            })))
        }));
        frames.extend(last.map(|last| Ok(R::body(last))));
        if let Some(refusal) = refusal {
            tracing::debug!(%refusal, "request refused");
            frames.push(refusal_chunk(&refusal).map(|chunk| R::body(body(chunk))));
        }
        Ok(frames)
    }
}

/// An answer until the stop, and then the status of the stop.
struct UntilStop<T> {
    /// `None` after the stop.
    answer: Option<StubStream<T>>,
    stop: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl<T> Stream for UntilStop<T> {
    type Item = Result<T, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.answer.is_some() && self.stop.as_mut().poll(cx).is_ready() {
            self.answer = None;
            return Poll::Ready(Some(Err(stopping())));
        }
        match &mut self.answer {
            Some(answer) => answer.as_mut().poll_next(cx),
            None => Poll::Ready(None),
        }
    }
}

/// The roots of a chain.v1 by-root request; one that is not 32 bytes is invalid.
fn block_roots(roots: &[Vec<u8>]) -> Result<Vec<Root>, Refusal> {
    roots
        .iter()
        .map(|root| {
            Root::try_from(root.as_slice())
                .map_err(|_| Refusal::Invalid(format!("a block root of {} bytes", root.len())))
        })
        .collect()
}

/// The identifiers of a chain.v1 by-root request; a root that is not 32 bytes is invalid.
fn identifiers(request: &pb::DataColumnsByRootRequest) -> Result<Vec<(Root, Vec<u64>)>, Refusal> {
    request
        .ids
        .iter()
        .map(|id| {
            let root = Root::try_from(id.block_root.as_slice()).map_err(|_| {
                Refusal::Invalid(format!("a block root of {} bytes", id.block_root.len()))
            })?;
            Ok((root, id.columns.clone()))
        })
        .collect()
}

#[tonic::async_trait]
impl ReqRespService for ReqRespServer {
    async fn get_status(
        &self,
        _: Request<pb::GetStatusRequest>,
    ) -> Result<Response<pb::GetStatusResponse>, Status> {
        let Some(status) = &self.status else {
            return ipc::stub::unary(&self.link, "get_status", &[]);
        };
        // A unary call: no hello, no envelope.
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        status.status().await.map(Response::new)
    }

    async fn get_metadata(
        &self,
        _: Request<pb::GetMetadataRequest>,
    ) -> Result<Response<pb::GetMetadataResponse>, Status> {
        ipc::stub::unary(&self.link, "get_metadata", &[])
    }

    type BlocksByRangeStream = StubStream<pb::BlocksByRangeResponse>;

    async fn blocks_by_range(
        &self,
        request: Request<pb::BlocksByRangeRequest>,
    ) -> Result<Response<Self::BlocksByRangeStream>, Status> {
        let Some(store) = self.blocks.clone() else {
            return ipc::stub::server_stream(&self.link, "blocks_by_range", request.get_ref());
        };
        let place = self.block_answers.try_take(peer_uid(request.extensions()));
        let request = request.into_inner();
        let (start, count, link) = (request.start_slot, request.count, self.link.clone());
        self.bounded_stream(
            &self.block_reads,
            place,
            request.hello.as_ref(),
            move |deadline| {
                let blocks = canonical_blocks(store.as_ref(), start, count, deadline)?;
                let blocks = blocks::envelopes(&link, blocks, PayloadType::SignedBeaconBlock)?;
                Ok((blocks, None))
            },
            |item| pb::BlocksByRangeResponseBody { item: Some(item) },
        )
        .await
    }

    type BlocksByRootStream = StubStream<pb::BlocksByRootResponse>;

    async fn blocks_by_root(
        &self,
        request: Request<pb::BlocksByRootRequest>,
    ) -> Result<Response<Self::BlocksByRootStream>, Status> {
        let Some(store) = self.blocks.clone() else {
            return ipc::stub::server_stream(&self.link, "blocks_by_root", request.get_ref());
        };
        let place = self.block_answers.try_take(peer_uid(request.extensions()));
        let request = request.into_inner();
        let roots = block_roots(&request.roots);
        let link = self.link.clone();
        self.bounded_stream(
            &self.block_reads,
            place,
            request.hello.as_ref(),
            move |deadline| {
                let blocks = unfinalized_blocks(store.as_ref(), &roots?, deadline)?;
                let blocks = blocks::envelopes(&link, blocks, PayloadType::SignedBeaconBlock)?;
                Ok((blocks, None))
            },
            |item| pb::BlocksByRootResponseBody { item: Some(item) },
        )
        .await
    }

    type PayloadEnvelopesByRangeStream = StubStream<pb::PayloadEnvelopesByRangeResponse>;

    async fn payload_envelopes_by_range(
        &self,
        request: Request<pb::PayloadEnvelopesByRangeRequest>,
    ) -> Result<Response<Self::PayloadEnvelopesByRangeStream>, Status> {
        let Some((store, views)) = self.envelopes.clone() else {
            let name = "payload_envelopes_by_range";
            return ipc::stub::server_stream(&self.link, name, request.get_ref());
        };
        let place = self.answers.try_take(peer_uid(request.extensions()));
        let request = request.into_inner();
        let (range, link) = ((request.start_slot, request.count), self.link.clone());
        self.bounded_stream(
            &self.block_reads,
            place,
            request.hello.as_ref(),
            move |deadline| {
                let view = views.borrow().clone();
                let head = view
                    .ok_or_else(|| Refusal::Unavailable("the chain has no anchor yet".into()))?
                    .head;
                let head = (
                    head.block_root.0,
                    head.payload_status == PayloadStatus::Full,
                );
                let gloas = link.schedule().fork_epoch(ForkName::Gloas);
                let gloas = gloas.map_or(u64::MAX, |e| e.saturating_mul(link.slots_per_epoch()));
                let (rows, next) = full_envelopes(store.as_ref(), head, gloas, range, deadline)?;
                let rows =
                    blocks::envelopes(&link, rows, PayloadType::SignedExecutionPayloadEnvelope)?;
                let last = pb::PayloadEnvelopesByRangeResponseBody {
                    item: None,
                    next_slot: Some(next),
                };
                Ok((rows, Some(last)))
            },
            |item| pb::PayloadEnvelopesByRangeResponseBody {
                item: Some(item),
                next_slot: None,
            },
        )
        .await
    }

    type PayloadEnvelopesByRootStream = StubStream<pb::PayloadEnvelopesByRootResponse>;

    async fn payload_envelopes_by_root(
        &self,
        request: Request<pb::PayloadEnvelopesByRootRequest>,
    ) -> Result<Response<Self::PayloadEnvelopesByRootStream>, Status> {
        let Some((store, _)) = self.envelopes.clone() else {
            let name = "payload_envelopes_by_root";
            return ipc::stub::server_stream(&self.link, name, request.get_ref());
        };
        let place = self.answers.try_take(peer_uid(request.extensions()));
        let request = request.into_inner();
        let (roots, link) = (block_roots(&request.roots), self.link.clone());
        self.bounded_stream(
            &self.block_reads,
            place,
            request.hello.as_ref(),
            move |deadline| {
                let (rows, next) = unfinalized_envelopes(store.as_ref(), &roots?, deadline)?;
                let rows =
                    blocks::envelopes(&link, rows, PayloadType::SignedExecutionPayloadEnvelope)?;
                let last = pb::PayloadEnvelopesByRootResponseBody {
                    item: None,
                    next_index: u32::try_from(next).ok(),
                };
                Ok((rows, Some(last)))
            },
            |item| pb::PayloadEnvelopesByRootResponseBody {
                item: Some(item),
                next_index: None,
            },
        )
        .await
    }

    type DataColumnsByRangeStream = StubStream<pb::DataColumnsByRangeResponse>;

    async fn data_columns_by_range(
        &self,
        request: Request<pb::DataColumnsByRangeRequest>,
    ) -> Result<Response<Self::DataColumnsByRangeStream>, Status> {
        let place = self.column_answers.try_take(peer_uid(request.extensions()));
        let request = request.into_inner();
        let (start, count, wanted) = (request.start_slot, request.count, request.columns);
        let columns = Arc::clone(&self.columns);
        self.bounded_stream(
            &self.reads,
            place,
            request.hello.as_ref(),
            move |deadline| {
                let served = columns.by_range(start, count, &wanted, Some(deadline))?;
                Ok((columns.envelopes(served)?, None))
            },
            |item| pb::DataColumnsByRangeResponseBody { item: Some(item) },
        )
        .await
    }

    type DataColumnsByRootStream = StubStream<pb::DataColumnsByRootResponse>;

    async fn data_columns_by_root(
        &self,
        request: Request<pb::DataColumnsByRootRequest>,
    ) -> Result<Response<Self::DataColumnsByRootStream>, Status> {
        let place = self.column_answers.try_take(peer_uid(request.extensions()));
        let request = request.into_inner();
        let ids = identifiers(&request);
        let columns = Arc::clone(&self.columns);
        self.bounded_stream(
            &self.reads,
            place,
            request.hello.as_ref(),
            move |deadline| {
                let served = columns.by_root(&ids?, Some(deadline))?;
                Ok((columns.envelopes(served)?, None))
            },
            |item| pb::DataColumnsByRootResponseBody { item: Some(item) },
        )
        .await
    }
}

mod blocks;
mod envelopes;
mod status;

pub use blocks::{canonical_blocks, unfinalized_blocks, BlockStore, StoredBlock, MAX_WALK_VISITS};
pub use envelopes::{full_envelopes, unfinalized_envelopes};
pub use status::{ServedColumns, ViewStatus};

#[cfg(test)]
mod tests;
