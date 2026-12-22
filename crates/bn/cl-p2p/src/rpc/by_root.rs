//! Our `DataColumnSidecarsByRoot` v1 requests (`fulu/p2p-interface.md` L712–775): what is asked
//! ([`ColumnsAsk`]), of which peer ([`super::inbound::Control::ask_columns`]), and what its answer
//! must hold ([`ColumnsCheck`]).
//!
//! **The peer.** The one the caller names, for everything it wants, or a Status-valid peer, for the
//! part in its custody. A peer's custody is that of its node ID, read from the secp256k1 key inside
//! its peer ID, for the `custody_group_count` of its MetaData. The peer gives that count itself, so
//! it does not decide alone. The order is:
//!
//! 1. what the peer did before ([`Standing`](crate::peers::columns::Standing)): first one that sent
//!    each column that it was asked for, then one that nothing is known of, then one that missed
//!    columns that another peer sent, and last one that rests for that. A column counts as sent once
//!    cl-chain checked it and confirms it ([`super::inbound::Control::confirm_columns`]);
//! 2. of those that missed, the fewest misses in a row;
//! 3. the most of the wanted columns in its custody. Among the peers that nothing is known of this
//!    holds only for the first request. Once the caller excludes a peer the order of these is random;
//! 4. the fewest open requests, then the fewest requests so far.
//!
//! A peer resting after `DisconnectPeer` reason `InvalidKzg` comes after all of them, and is refused
//! when the caller names it. So a peer that rests is asked when every other candidate rests, and
//! the fetch is not stalled for the rest.
//!
//! **The bound.** At most [`MAX_CONCURRENT_REQUESTS`](super::MAX_CONCURRENT_REQUESTS) requests to
//! one peer (that limit is per peer, `phase0/p2p-interface.md` L1228–1229) and
//! [`MAX_COLUMN_REQUESTS`] over all peers. They do not use the shared outbound lane: its two slots
//! serve every peer, so two peers that never answer would stop each fetch for 10 s at a time. A
//! request past the bound is refused at once and never waits.
//!
//! **The bytes.** All of it together holds at most [`MAX_COLUMN_BYTES`]. A request reserves its
//! share before it goes out: the columns it asks, and [`WORKING_COLUMNS`] more for the copies of a
//! chunk in work, each as large as the largest sidecar of the network (`ColumnPool`). A root does
//! not say its slot, so the share cannot follow the epoch. The stream, the open request and the
//! answer each hold a [`ColumnBytes`] of it, until the caller read the last item: the bytes are free
//! when the last one is dropped, whatever ended the request. A request for more than
//! [`MAX_COLUMN_REQUEST_BYTES`] asks the first columns that fit, so no honest answer is too large.
//!
//! **The answer.** Each sidecar must be one that was asked, come once, have the fork digest of its
//! slot's epoch as its context, and be no larger than the blob limit of that epoch allows. The size
//! is checked from the length prefix, before the payload is read, and the rest as each chunk comes.
//! The first one that breaks a rule ends the stream, proves a fault of the peer, and drops the whole
//! answer. A column that is missing proves nothing: a peer that does not have it yet
//! sends fewer chunks or `3: ResourceUnavailable`.
//!
//! **Not checked here.** A sidecar that passes is still unverified. cl-chain must check its
//! structure (a column that is not empty, with as many cells as proofs and commitments, within the
//! blob limit), its KZG proofs against the commitments of the bid (Gloas) or of the sidecar (Fulu),
//! the inclusion proof and the header signature (Fulu), and that its block is verified and has its
//! slot (Gloas). `RequestDataColumnsByRootResponseBody` in `network.proto` has the whole list.
//!
//! **Blocks by root.** [`BlocksAsk`] is the same shape for `BeaconBlocksByRoot` v2
//! ([`super::inbound::Control::ask_blocks`]). One request may take all of [`MAX_BLOCK_BYTES`]:
//! two roots of [`BLOCK_UNIT`] fill it and a third does not ([`ROOTS_PER_REQUEST`]). A Fulu block
//! is charged from its declared length, before the body is read, and a length past [`BLOCK_UNIT`]
//! is not read and is not a fault of the peer. A block that passes is still unverified: the caller
//! checks the signature, the parent and the import rules. `RequestBlocksByRootResponseBody` says so.

use super::codec::{ReceivedChunk, PER_TRANSACTION_HEAP};
use super::limits::largest_column_sidecar;
use super::outbound::OutboundError;
use consensus_types::caps::{
    compute_max_data_column_sidecar_size, fulu_data_column_sidecar_size, NetworkCaps,
    BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE, MAX_PAYLOAD_SIZE,
};
use consensus_types::das::custody_columns;
use consensus_types::primitives::{keccak256, ColumnIndex, Root, Slot, U256};
use consensus_types::{forked, EthSpec, ForkName};
use libp2p::identity::PublicKey;
use libp2p::PeerId;
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::{
    BlocksByRootV2Request, DataColumnsByRootIdentifier, DataColumnsByRootV1Request, ForkDigest,
};
use p2p_wire::rpc::protocols::{Response, ResponseChunk, ResultCode};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tree_hash::TreeHash;

/// Our open requests over all peers \[est\].
pub const MAX_COLUMN_REQUESTS: usize = 32;

/// The most bytes that our column requests hold together \[est\]: the open streams, the chunk each
/// one decodes, and the answers that their callers have not read.
///
/// The memory of cl-p2p, against its `MemoryMax=1152M` (`cl-node`, `units.rs`):
///
/// | what | most |
/// |---|---|
/// | our blocks by range: 2 streams over all peers ([`MAX_RESPONSE_BYTES`](super::codec::MAX_RESPONSE_BYTES)) | 384 MiB |
/// | our answers to column requests ([`DEFAULT_MAX_COLUMN_ANSWERS`](super::limits::DEFAULT_MAX_COLUMN_ANSWERS)) | 68 MiB |
/// | our column requests | 64 MiB |
/// | our block requests ([`MAX_BLOCK_BYTES`]) | 64 MiB |
/// | our envelope requests ([`MAX_ENVELOPE_BYTES`](super::envelopes::MAX_ENVELOPE_BYTES)) | 32 MiB |
/// | their unread stream windows: 32 × 256 KiB of yamux | 8 MiB |
/// | gossip ([`GOSSIP_BYTES`](crate::service::validate::lanes::GOSSIP_BYTES)) | 419 MiB |
/// | live IWANT promises of a full swarm ([`IWANT_PROMISE_BYTES`](crate::gossip::config::IWANT_PROMISE_BYTES)) | 8 MiB |
/// | the AS numbers of the cap per AS ([`TABLE_BYTES`](crate::peers::ip_asn::TABLE_BYTES)); 84 MiB while they are read ([`LOAD_BYTES`](crate::peers::ip_asn::LOAD_BYTES)), before the swarm starts and any other row is used | 49 MiB |
/// | sum | 1,096 MiB |
///
/// The blocks by range are the service's RequestBlocksByRange: two streams, each capped here.
/// The other 56 MiB are for the rest of the process. The muxer has its own budget for each
/// connection ([`MuxerBudget`](crate::transport::MuxerBudget)), which is not in this sum.
///
/// It is enough for 32 requests of 4 columns, or 10 of 128, at 21 blobs.
pub const MAX_COLUMN_BYTES: usize = 64 << 20;

/// The most of [`MAX_COLUMN_BYTES`] that one request reserves \[est\]: all 128 columns of a block of
/// up to 54 blobs, and 339 columns at 21.
pub const MAX_COLUMN_REQUEST_BYTES: usize = MAX_COLUMN_BYTES / 4;

/// The copies of one sidecar that a request holds beside its answer, at most: the receive buffer
/// (up to twice while it grows), the SSZ and the sidecar decoded from it; later the SSZ of the item
/// and its frame.
pub const WORKING_COLUMNS: usize = 5;

/// What is left of [`MAX_COLUMN_BYTES`].
#[derive(Debug)]
pub(crate) struct ColumnPool {
    free: Arc<Semaphore>,
    /// What one column of an answer takes.
    column: usize,
}

impl ColumnPool {
    /// The whole pool, for the network of `contexts`.
    pub(crate) fn new<E: EthSpec>(contexts: &ContextTable) -> Self {
        let network = contexts.network_caps();
        let largest = largest_column_sidecar::<E>(network.unwrap_or(&NetworkCaps::PRESET_BOUND));
        Self {
            free: Arc::new(Semaphore::new(MAX_COLUMN_BYTES)),
            // The list headers of a decoded sidecar, and the fixed parts of a chunk.
            column: largest.saturating_add(largest / 16 + 512),
        }
    }

    /// The first columns of `wanted` that one request may ask.
    pub(crate) fn fitting(&self, wanted: &Wanted) -> Wanted {
        let mut left = (MAX_COLUMN_REQUEST_BYTES / self.column).saturating_sub(WORKING_COLUMNS);
        let first = wanted.iter().map_while(|(root, columns)| {
            let part: BTreeSet<_> = columns.iter().copied().take(left).collect();
            left -= part.len();
            (!part.is_empty()).then_some((*root, part))
        });
        first.collect()
    }

    /// The share of a request for `columns` columns; `None` for no column, or if there is not
    /// enough left.
    pub(crate) fn reserve(&self, columns: usize) -> Option<ColumnBytes> {
        if columns == 0 {
            return None;
        }
        let bytes = (columns + WORKING_COLUMNS).checked_mul(self.column)?;
        let free = Arc::clone(&self.free);
        let permit = free.try_acquire_many_owned(bytes.try_into().ok()?).ok()?;
        Some(ColumnBytes {
            _permit: Arc::new(permit),
        })
    }
}

#[cfg(test)]
impl ColumnPool {
    /// The bytes that nobody holds.
    pub(crate) fn left(&self) -> usize {
        self.free.available_permits()
    }
}

/// The share of one request in [`MAX_COLUMN_BYTES`], given back with the last clone.
#[derive(Debug, Clone)]
pub struct ColumnBytes {
    _permit: Arc<OwnedSemaphorePermit>,
}

/// A request in flight: its peer, its caller, the bytes of an answer on its way there, and which
/// of the columns asked are in the custody that the peer claims.
pub(crate) type OpenColumns<E> = (
    PeerId,
    oneshot::Sender<ColumnsOutcome<E>>,
    ColumnBytes,
    Wanted,
);

/// A request on its way to its stream, which holds the bytes while it reads.
#[derive(Debug, Clone)]
pub struct ColumnsRequest {
    /// What is asked.
    pub request: DataColumnsByRootV1Request,
    /// Its share.
    pub bytes: ColumnBytes,
}

impl PartialEq for ColumnsRequest {
    fn eq(&self, other: &Self) -> bool {
        self.request == other.request
    }
}

/// The columns wanted of each block.
pub type Wanted = BTreeMap<Root, BTreeSet<ColumnIndex>>;

/// One request of a caller.
#[derive(Debug, Clone, Default)]
pub struct ColumnsAsk {
    /// The peer to ask; `None` picks one.
    pub target: Option<PeerId>,
    /// The peers not to pick.
    pub exclude: HashSet<PeerId>,
    /// What is wanted.
    pub wanted: Wanted,
}

/// How a request ended: the chunks of the answer, or why there are none.
pub type ColumnsOutcome<E> = Result<Vec<ReceivedChunk<E>>, OutboundError>;

/// A request that went out.
#[derive(Debug)]
pub struct Asked<E: EthSpec> {
    /// The peer asked.
    pub peer: PeerId,
    /// What it was asked for.
    pub request: DataColumnsByRootV1Request,
    /// The outcome. Dropping it gives the answer up; the stream runs to its own deadline.
    pub answer: oneshot::Receiver<ColumnsOutcome<E>>,
    /// To hold as long as any of the answer.
    pub bytes: ColumnBytes,
}

/// Why no peer was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotAsked {
    /// The target is not there, or no peer left holds a wanted column.
    #[error("no connected peer can be asked for these columns")]
    NoPeer,
    /// [`MAX_COLUMN_REQUESTS`] are open, or [`MAX_COLUMN_BYTES`] has no room.
    #[error("too many open column requests")]
    Overloaded,
}

/// How an answer broke the rules of its request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ColumnsError {
    /// A sidecar that was not asked.
    #[error("column {index} of block {root} was not requested")]
    Unrequested {
        /// The sidecar's block root.
        root: Root,
        /// Its column.
        index: ColumnIndex,
    },
    /// A sidecar that came before.
    #[error("column {index} of block {root} came twice")]
    Duplicate {
        /// The sidecar's block root.
        root: Root,
        /// Its column.
        index: ColumnIndex,
    },
    /// Context bytes other than the fork digest of the sidecar's epoch.
    #[error("a sidecar at slot {slot} with context {got:02x?}, not {want:02x?}")]
    WrongContextDigest {
        /// The sidecar's slot.
        slot: Slot,
        /// The context bytes it came with.
        got: Option<ForkDigest>,
        /// `compute_fork_digest` of its epoch.
        want: Option<ForkDigest>,
    },
    /// More bytes than a sidecar with the most blobs of its epoch.
    #[error("a sidecar of {len} bytes, more than {max}")]
    TooLarge {
        /// Its SSZ length.
        len: usize,
        /// The most at its context.
        max: usize,
    },
}

/// One sidecar of a checked answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedColumn {
    /// Its slot.
    pub slot: Slot,
    /// The block it names.
    pub root: Root,
    /// Its column.
    pub index: ColumnIndex,
    /// The fork digest of its slot's epoch.
    pub context: ForkDigest,
    /// Its SSZ.
    pub ssz: Vec<u8>,
}

/// A checked answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchedColumns {
    /// The sidecars, in the order they came.
    pub sidecars: Vec<FetchedColumn>,
    /// The code of the error chunk that ended the answer.
    pub refused: Option<ResultCode>,
}

/// The request for `wanted`; `None` if it is past the protocol's list limits.
pub(crate) fn request_of(wanted: &Wanted) -> Option<DataColumnsByRootV1Request> {
    let ids: Option<Vec<_>> = wanted
        .iter()
        .map(|(root, columns)| {
            let columns: Vec<_> = columns.iter().copied().collect();
            Some(DataColumnsByRootIdentifier {
                block_root: *root,
                columns: columns.try_into().ok()?,
            })
        })
        .collect();
    Some(DataColumnsByRootV1Request(ids?.try_into().ok()?))
}

/// The part of `wanted` in `custody`, and how many columns it is.
pub(crate) fn covered(wanted: &Wanted, custody: &[ColumnIndex]) -> (Wanted, usize) {
    let mut count = 0;
    let part = wanted
        .iter()
        .filter_map(|(root, columns)| {
            let held: BTreeSet<_> = columns
                .iter()
                .copied()
                .filter(|index| custody.contains(index))
                .collect();
            count += held.len();
            (!held.is_empty()).then_some((*root, held))
        })
        .collect();
    (part, count)
}

/// The discv5 node ID of `key`: keccak256 of its uncompressed point, as the spec's `uint256`.
/// `None` for a key that is not secp256k1.
pub(crate) fn node_id_of(key: PublicKey) -> Option<U256> {
    let point = key.try_into_secp256k1().ok()?.to_bytes_uncompressed();
    Some(U256::from_be_bytes(keccak256(&point[1..]).0))
}

/// The 32 bytes of `peer`'s discv5 node ID; `None` for a peer ID with no secp256k1 key inside.
pub(crate) fn peer_node_id(peer: &PeerId) -> Option<[u8; 32]> {
    let key = PublicKey::try_decode_protobuf(peer.as_ref().digest()).ok()?;
    Some(node_id_of(key)?.to_be_bytes())
}

/// The columns that `peer` custodies with `custody_group_count` groups; `None` for a peer ID with
/// no secp256k1 key inside, or a count that the spec does not allow.
pub(crate) fn peer_custody(peer: &PeerId, custody_group_count: u64) -> Option<Vec<ColumnIndex>> {
    let node = U256::from_be_bytes(peer_node_id(peer)?);
    custody_columns(node, custody_group_count).ok()
}

/// Holds each chunk of an answer to the rules of the module docs, as it comes.
#[derive(Debug)]
pub struct ColumnsCheck {
    /// Each column asked, and whether it came.
    asked: HashMap<(Root, ColumnIndex), bool>,
}

impl ColumnsCheck {
    /// The check of the answer to `request`.
    #[must_use]
    pub fn new(request: &DataColumnsByRootV1Request) -> Self {
        let each = |id: &DataColumnsByRootIdentifier| {
            let root = id.block_root;
            let columns: Vec<_> = id.columns.to_vec();
            columns.into_iter().map(move |index| ((root, index), false))
        };
        let asked = request.0.iter().flat_map(each).collect();
        Self { asked }
    }

    /// A sidecar of `fork` with the context `digest` declares `len` bytes.
    ///
    /// # Errors
    ///
    /// [`ColumnsError::TooLarge`].
    pub fn declared<E: EthSpec>(
        &self,
        len: usize,
        fork: ForkName,
        digest: Option<ForkDigest>,
        contexts: &ContextTable,
    ) -> Result<(), ColumnsError> {
        let blobs = digest.and_then(|digest| contexts.max_blobs(&digest));
        let blobs = blobs.unwrap_or_default();
        let max = match fork {
            ForkName::Fulu => fulu_data_column_sidecar_size::<E>(blobs),
            ForkName::Gloas => {
                let caps = NetworkCaps::from_blob_schedule(blobs, &[]);
                compute_max_data_column_sidecar_size::<E>(&caps)
            }
        };
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        if len > max {
            return Err(ColumnsError::TooLarge { len, max });
        }
        Ok(())
    }

    /// `sidecar` came with the context `got`.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn came<E: EthSpec>(
        &mut self,
        got: Option<ForkDigest>,
        sidecar: &forked::DataColumnSidecar<E>,
        contexts: &ContextTable,
    ) -> Result<(), ColumnsError> {
        let (root, index) = named(sidecar);
        match self.asked.get_mut(&(root, index)) {
            None => return Err(ColumnsError::Unrequested { root, index }),
            Some(true) => return Err(ColumnsError::Duplicate { root, index }),
            Some(came) => *came = true,
        }
        let slot = sidecar.slot();
        let at = contexts.at_epoch(slot / E::slots_per_epoch());
        let want = at.map(|(digest, _)| digest);
        if want.is_none() || got != want {
            return Err(ColumnsError::WrongContextDigest { slot, got, want });
        }
        Ok(())
    }
}

/// The block and the column of `sidecar`.
fn named<E: EthSpec>(sidecar: &forked::DataColumnSidecar<E>) -> (Root, ColumnIndex) {
    match sidecar {
        forked::DataColumnSidecar::Fulu(s) => {
            (s.signed_block_header.message.tree_hash_root(), s.index)
        }
        forked::DataColumnSidecar::Gloas(s) => (s.beacon_block_root, s.index),
    }
}

/// The columns of a checked answer, for each block.
pub(crate) fn columns_of<E: EthSpec>(chunks: &[ReceivedChunk<E>]) -> Wanted {
    let mut came = Wanted::new();
    for chunk in chunks {
        if let ResponseChunk::Success(Response::DataColumn(sidecar)) = &chunk.chunk {
            let (root, index) = named(sidecar);
            came.entry(root).or_default().insert(index);
        }
    }
    came
}

/// The sidecars of `chunks`, which passed a [`ColumnsCheck`], encoded one at a time.
#[must_use]
pub fn fetched<E: EthSpec>(chunks: Vec<ReceivedChunk<E>>) -> FetchedColumns {
    let mut answer = FetchedColumns::default();
    for ReceivedChunk { context, chunk } in chunks {
        match chunk {
            ResponseChunk::Success(Response::DataColumn(sidecar)) => {
                let (root, index) = named(&sidecar);
                answer.sidecars.push(FetchedColumn {
                    slot: sidecar.slot(),
                    root,
                    index,
                    context: context.unwrap_or_default(),
                    ssz: Response::DataColumn(sidecar).ssz_bytes(),
                });
            }
            ResponseChunk::Error { code, .. } => answer.refused = Some(code),
            // The codec decodes nothing else on this protocol.
            ResponseChunk::Success(_) => {}
        }
    }
    answer
}

/// The most bytes that our block-by-root requests hold together: every answer, the copy still in
/// the codec, and the copy the caller has not dropped.
///
/// One request may take the whole pool. [`BLOCK_UNIT`] is one block at [`MAX_PAYLOAD_SIZE`] on
/// Gloas: the decode peak (twice the SSZ), the SSZ that is kept, and the compressed wire (a sixth).
/// Two such blocks fit and a third does not, so a request is cut to the first
/// [`ROOTS_PER_REQUEST`] roots. A Fulu block is charged from its declared length before the body
/// is read, at [`PER_TRANSACTION_HEAP`] for every four bytes, which is what an empty transaction
/// costs. That model makes one honest Fulu block of [`MAX_PAYLOAD_SIZE`] about 210 MiB, which does
/// not fit in the 152 MiB left under `MemoryMax=1152M` once the table above is counted. A declared
/// length whose model is past [`BLOCK_UNIT`] is not read and is not a fault of the peer. The caller
/// asks for fewer roots instead; one root always fits.
pub const MAX_BLOCK_BYTES: usize = 64 << 20;

/// What one block of an answer is reserved as. See [`MAX_BLOCK_BYTES`].
pub const BLOCK_UNIT: usize = MAX_PAYLOAD_SIZE * 3 + MAX_PAYLOAD_SIZE / 6;

/// How many roots one request may name. Two fill [`MAX_BLOCK_BYTES`]; three do not.
pub const ROOTS_PER_REQUEST: usize = MAX_BLOCK_BYTES / BLOCK_UNIT;

const _: () = assert!(ROOTS_PER_REQUEST == 2);
const _: () = assert!(2 * BLOCK_UNIT <= MAX_BLOCK_BYTES);
const _: () = assert!(3 * BLOCK_UNIT > MAX_BLOCK_BYTES);

/// The bytes one block of declared length `len` is taken to hold, by the fork of its context.
#[must_use]
pub fn block_share(fork: ForkName, len: usize) -> usize {
    let decode = match fork {
        ForkName::Fulu => {
            let txs = len / 4;
            len.saturating_add(txs.saturating_mul(PER_TRANSACTION_HEAP))
        }
        ForkName::Gloas => len.saturating_mul(BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE),
    };
    decode.saturating_add(len).saturating_add(len / 6)
}

/// Whether a block of declared length `len` fits in one [`BLOCK_UNIT`].
#[must_use]
pub fn block_fits(fork: ForkName, len: usize) -> bool {
    block_share(fork, len) <= BLOCK_UNIT
}

/// What is left of [`MAX_BLOCK_BYTES`]. The unit does not depend on the epoch.
#[derive(Debug)]
pub(crate) struct BlockPool {
    free: Arc<Semaphore>,
}

impl BlockPool {
    /// The whole pool.
    pub(crate) fn new() -> Self {
        Self {
            free: Arc::new(Semaphore::new(MAX_BLOCK_BYTES)),
        }
    }

    /// The first roots one request may ask, in order.
    pub(crate) fn fitting(roots: &[Root]) -> Vec<Root> {
        roots.iter().copied().take(ROOTS_PER_REQUEST).collect()
    }

    /// The share of a request for `roots` blocks; `None` when there is no root, or no room.
    pub(crate) fn reserve(&self, roots: usize) -> Option<BlockBytes> {
        if roots == 0 {
            return None;
        }
        let bytes = roots.checked_mul(BLOCK_UNIT)?;
        let free = Arc::clone(&self.free);
        let permit = free.try_acquire_many_owned(bytes.try_into().ok()?).ok()?;
        Some(BlockBytes {
            _permit: Arc::new(permit),
        })
    }
}

#[cfg(test)]
impl BlockPool {
    /// The bytes that nobody holds.
    pub(crate) fn left(&self) -> usize {
        self.free.available_permits()
    }
}

/// The share of one block request in [`MAX_BLOCK_BYTES`], given back with the last clone.
#[derive(Debug, Clone)]
pub struct BlockBytes {
    _permit: Arc<OwnedSemaphorePermit>,
}

/// A block request in flight: its peer, its caller, and the bytes of an answer on its way there.
pub(crate) type OpenBlocks<E> = (PeerId, oneshot::Sender<BlocksOutcome<E>>, BlockBytes);

/// A block request on its way to its stream, which holds the bytes while it reads.
#[derive(Debug, Clone)]
pub struct BlocksRequest {
    /// What is asked.
    pub request: BlocksByRootV2Request,
    /// Its share.
    pub bytes: BlockBytes,
}

impl PartialEq for BlocksRequest {
    fn eq(&self, other: &Self) -> bool {
        self.request == other.request
    }
}

/// One request of a caller. Roots are in the caller's order; a repeated root counts once, at its
/// first place.
#[derive(Debug, Clone, Default)]
pub struct BlocksAsk {
    /// The peer to ask; `None` picks one.
    pub target: Option<PeerId>,
    /// The peers not to pick.
    pub exclude: HashSet<PeerId>,
    /// The roots, in order.
    pub roots: Vec<Root>,
}

/// How a block request ended: the chunks of the answer, or why there are none.
pub type BlocksOutcome<E> = Result<Vec<ReceivedChunk<E>>, OutboundError>;

/// A block request that went out.
#[derive(Debug)]
pub struct BlocksAsked<E: EthSpec> {
    /// The peer asked.
    pub peer: PeerId,
    /// What it was asked for, after the cut to [`ROOTS_PER_REQUEST`].
    pub request: BlocksByRootV2Request,
    /// The outcome. Dropping it gives the answer up; the bytes stay until this value is dropped.
    pub answer: oneshot::Receiver<BlocksOutcome<E>>,
    /// To hold as long as any of the answer.
    pub bytes: BlockBytes,
}

/// Why no peer was asked for blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BlockNotAsked {
    /// The target is not there, or no Status-valid peer is left.
    #[error("no connected peer can be asked for these blocks")]
    NoPeer,
    /// [`MAX_BLOCK_BYTES`] has no room for the request.
    #[error("too many open block requests")]
    Overloaded,
}

/// How an answer broke the rules of its block request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockAnswerError {
    /// A block that was not asked.
    #[error("block {root} was not requested")]
    Unrequested {
        /// The block's root.
        root: Root,
    },
    /// A block that came before.
    #[error("block {root} came twice")]
    Duplicate {
        /// The block's root.
        root: Root,
    },
    /// Context bytes other than the fork digest of the block's epoch.
    #[error("a block at slot {slot} with context {got:02x?}, not {want:02x?}")]
    WrongContextDigest {
        /// The block's slot.
        slot: Slot,
        /// The context bytes it came with.
        got: Option<ForkDigest>,
        /// `compute_fork_digest` of its epoch.
        want: Option<ForkDigest>,
    },
}

/// One block of a checked answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedBlock {
    /// Its slot.
    pub slot: Slot,
    /// `hash_tree_root` of its message.
    pub root: Root,
    /// The fork digest of its slot's epoch.
    pub context: ForkDigest,
    /// Its SSZ.
    pub ssz: Vec<u8>,
}

/// A checked block answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchedBlocks {
    /// The blocks, in the order they came.
    pub blocks: Vec<FetchedBlock>,
    /// The code of the error chunk that ended the answer.
    pub refused: Option<ResultCode>,
}

/// The roots of `roots` with later repeats dropped.
pub(crate) fn unique_roots(roots: &[Root]) -> Vec<Root> {
    let mut seen = HashSet::new();
    roots
        .iter()
        .copied()
        .filter(|root| seen.insert(*root))
        .collect()
}

/// The request for `roots`; `None` when the list is empty or past the protocol's limit.
pub(crate) fn blocks_request_of(roots: &[Root]) -> Option<BlocksByRootV2Request> {
    if roots.is_empty() {
        return None;
    }
    Some(BlocksByRootV2Request(roots.to_vec().try_into().ok()?))
}

/// Holds each block of an answer to the rules of [`MAX_BLOCK_BYTES`], as it comes.
#[derive(Debug)]
pub struct BlocksCheck {
    /// Each root asked, and whether it came.
    asked: HashMap<Root, bool>,
}

impl BlocksCheck {
    /// The check of the answer to `request`.
    #[must_use]
    pub fn new(request: &BlocksByRootV2Request) -> Self {
        let asked = request.0.iter().map(|root| (*root, false)).collect();
        Self { asked }
    }

    /// `block` came with the context `got`.
    ///
    /// # Errors
    ///
    /// The rule it breaks.
    pub fn came<E: EthSpec>(
        &mut self,
        got: Option<ForkDigest>,
        block: &forked::SignedBeaconBlock<E>,
        contexts: &ContextTable,
    ) -> Result<(), BlockAnswerError> {
        let root = block.message_root();
        match self.asked.get_mut(&root) {
            None => return Err(BlockAnswerError::Unrequested { root }),
            Some(true) => return Err(BlockAnswerError::Duplicate { root }),
            Some(came) => *came = true,
        }
        let slot = block.slot();
        let at = contexts.at_epoch(slot / E::slots_per_epoch());
        let want = at.map(|(digest, _)| digest);
        if want.is_none() || got != want {
            return Err(BlockAnswerError::WrongContextDigest { slot, got, want });
        }
        Ok(())
    }
}

/// The blocks of `chunks`, which passed a [`BlocksCheck`], encoded one at a time.
#[must_use]
pub fn fetched_blocks<E: EthSpec>(chunks: Vec<ReceivedChunk<E>>) -> FetchedBlocks {
    let mut answer = FetchedBlocks::default();
    for ReceivedChunk { context, chunk } in chunks {
        match chunk {
            ResponseChunk::Success(Response::Block(block)) => {
                let root = block.message_root();
                let slot = block.slot();
                answer.blocks.push(FetchedBlock {
                    slot,
                    root,
                    context: context.unwrap_or_default(),
                    ssz: Response::Block(block).ssz_bytes(),
                });
            }
            ResponseChunk::Error { code, .. } => answer.refused = Some(code),
            ResponseChunk::Success(_) => {}
        }
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    /// The table at [`MAX_COLUMN_BYTES`].
    #[test]
    fn the_memory_table_fits_in_the_limit_of_the_unit() {
        let answers = crate::rpc::limits::DEFAULT_MAX_COLUMN_ANSWERS;
        let windows = MAX_COLUMN_REQUESTS * (256 << 10);
        let rows = [
            crate::rpc::by_range::MAX_RANGE_STREAMS * crate::rpc::codec::MAX_RESPONSE_BYTES,
            answers * (17 << 19),
            MAX_COLUMN_BYTES,
            MAX_BLOCK_BYTES,
            crate::rpc::envelopes::MAX_ENVELOPE_BYTES,
            windows,
            crate::service::validate::lanes::GOSSIP_BYTES,
            crate::gossip::config::IWANT_PROMISE_BYTES,
            crate::peers::ip_asn::TABLE_BYTES,
        ]
        .map(|bytes| bytes.div_ceil(1 << 20));
        assert_eq!(rows, [384, 68, 64, 64, 32, 8, 419, 8, 49]);
        let sum: usize = rows.iter().sum();
        assert_eq!(sum, 1_096);
        // `MemoryMax=1152M` (`cl-node`, `units.rs`), and what the rest of the process needs \[est\].
        let (limit, reserve) = (1_152, 56);
        assert!(sum + reserve <= limit, "{sum} MiB");
        assert_eq!(crate::peers::ip_asn::LOAD_BYTES.div_ceil(1 << 20), 84);
    }

    fn table(blobs: u64) -> ContextTable {
        ContextTable::new().with_network_caps(NetworkCaps::from_blob_schedule(blobs, &[]))
    }

    /// The limit of a sidecar is the one of its fork at the blob limit of its epoch, not the one of
    /// the SSZ lists or of a later epoch.
    #[test]
    fn a_sidecar_is_no_larger_than_the_blobs_of_its_epoch_allow() {
        type E = consensus_types::Mainnet;
        let mut contexts = table(21);
        contexts.limit_blobs([1; 4], 9);
        let check = ColumnsCheck::new(&request_of(&Wanted::new()).unwrap());
        for (digest, fork, max) in [
            ([1; 4], ForkName::Fulu, 356 + 9 * 2_144),
            ([2; 4], ForkName::Fulu, 356 + 21 * 2_144),
            ([1; 4], ForkName::Gloas, 56 + 9 * 2_096),
            ([2; 4], ForkName::Gloas, 44_072),
        ] {
            let declared = |len| check.declared::<E>(len, fork, Some(digest), &contexts);
            assert_eq!(declared(max), Ok(()));
            let len = max + 1;
            assert_eq!(declared(len), Err(ColumnsError::TooLarge { len, max }));
        }
    }

    /// A request is cut to what its share holds, and the shares never pass the pool.
    #[test]
    fn a_request_is_cut_to_its_share_of_the_pool() {
        type E = consensus_types::Mainnet;
        let block = |n| (Root::repeat_byte(n), BTreeSet::from_iter(0..128));
        let wanted = Wanted::from([block(1), block(2), block(3)]);
        for (blobs, columns, at_once) in [(21, 339, 4), (54, 130, 4), (55, 127, 4), (1_100, 1, 4)] {
            let pool = ColumnPool::new::<E>(&table(blobs));
            let part = pool.fitting(&wanted);
            assert_eq!(part.values().map(BTreeSet::len).sum::<usize>(), columns);
            assert!(part[&Root::repeat_byte(1)].contains(&0), "the first ones");
            let held: Vec<_> = std::iter::from_fn(|| pool.reserve(columns)).collect();
            assert_eq!(held.len(), at_once);
            let clone = held[0].clone();
            drop(held);
            assert!(pool.left() < MAX_COLUMN_BYTES, "a clone holds the share");
            drop(clone);
            assert_eq!(pool.left(), MAX_COLUMN_BYTES);
        }
    }

    /// A peer's custody is the one its own node computes from its key; a peer ID that is the hash
    /// of a key, or a group count past the spec's, gives none.
    #[test]
    fn a_peers_custody_follows_from_its_peer_id() {
        let key = Keypair::generate_secp256k1();
        let own = custody_columns(node_id_of(key.public()).unwrap(), 4).unwrap();
        let peer = key.public().to_peer_id();
        assert_eq!(peer_custody(&peer, 4), Some(own));
        assert_eq!(peer_custody(&peer, 129), None);
        assert_eq!(peer_custody(&PeerId::random(), 4), None);
    }

    /// Two Gloas blocks of the maximum size fill the pool. A third root is not asked, and a clone
    /// of the share keeps it until the last one is dropped.
    #[test]
    fn two_blocks_fill_the_pool() {
        let pool = BlockPool::new();
        let roots: Vec<_> = (0..5).map(Root::repeat_byte).collect();
        let fit = BlockPool::fitting(&roots);
        assert_eq!(fit, roots[..ROOTS_PER_REQUEST]);
        let held = pool.reserve(fit.len()).unwrap();
        assert!(pool.reserve(1).is_none(), "a second request waits");
        let clone = held.clone();
        drop(held);
        assert!(pool.reserve(1).is_none(), "a clone holds the share");
        drop(clone);
        assert_eq!(pool.left(), MAX_BLOCK_BYTES);
        assert!(pool.reserve(0).is_none());
    }

    /// A Gloas block of [`MAX_PAYLOAD_SIZE`] fits in one unit. A Fulu length is charged as if every
    /// four bytes were an empty transaction, and one of the maximum size does not fit.
    #[test]
    fn a_max_gloas_block_fits_and_a_max_fulu_block_does_not() {
        assert_eq!(block_share(ForkName::Gloas, MAX_PAYLOAD_SIZE), BLOCK_UNIT);
        assert!(block_fits(ForkName::Gloas, MAX_PAYLOAD_SIZE));
        assert!(!block_fits(ForkName::Fulu, MAX_PAYLOAD_SIZE));
        assert!(block_fits(ForkName::Fulu, 1_200_000));
        let mut len = 1_200_000;
        while block_fits(ForkName::Fulu, len) {
            len += 1;
        }
        assert!(len < 1_600_000, "the accepted Fulu length is {len}");
        assert!(!block_fits(ForkName::Fulu, len));
        assert!(block_fits(ForkName::Fulu, len - 1));
    }

    /// A repeated root is asked once, at the place it first appeared.
    #[test]
    fn a_repeated_root_is_asked_once() {
        let a = Root::repeat_byte(1);
        let b = Root::repeat_byte(2);
        assert_eq!(unique_roots(&[a, b, a, b]), vec![a, b]);
    }
}
