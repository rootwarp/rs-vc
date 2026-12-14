//! Our `DataColumnSidecarsByRoot` v1 requests (`fulu/p2p-interface.md` L712–775): what is asked
//! ([`ColumnsAsk`]), of which peer ([`super::inbound::Control::ask_columns`]), and what its answer
//! must hold ([`ColumnsCheck`]).
//!
//! **The peer.** The one the caller names, for everything it wants, or the Status-valid peer whose
//! custody holds the most of it, for the part in its custody. A peer's custody is that of its node
//! ID, read from the secp256k1 key inside its peer ID, for the `custody_group_count` of its
//! MetaData. Between equal peers the one asked less often goes first.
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

use super::codec::ReceivedChunk;
use super::limits::largest_column_sidecar;
use super::outbound::OutboundError;
use consensus_types::caps::{
    compute_max_data_column_sidecar_size, fulu_data_column_sidecar_size, NetworkCaps,
};
use consensus_types::das::custody_columns;
use consensus_types::primitives::{keccak256, ColumnIndex, Root, Slot, U256};
use consensus_types::{forked, EthSpec, ForkName};
use libp2p::identity::PublicKey;
use libp2p::PeerId;
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::{
    DataColumnsByRootIdentifier, DataColumnsByRootV1Request, ForkDigest,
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
/// The req/resp memory of cl-p2p, against its `MemoryMax=768M` (`cl-node`, `units.rs`):
///
/// | what | most |
/// |---|---|
/// | our blocks by range: 2 streams over all peers ([`MAX_RESPONSE_BYTES`](super::codec::MAX_RESPONSE_BYTES)) | 512 MiB |
/// | our answers to column requests ([`DEFAULT_MAX_COLUMN_ANSWERS`](super::limits::DEFAULT_MAX_COLUMN_ANSWERS)) | 68 MiB |
/// | our column requests | 64 MiB |
/// | their unread stream windows: 32 × 256 KiB of yamux | 8 MiB |
/// | sum | 652 MiB |
///
/// The blocks count in full, though no RPC of the service sends such a request yet. The other
/// 116 MiB are for the rest of the process. The muxer has its own budget for each connection
/// ([`MuxerBudget`](crate::transport::MuxerBudget)), which is not in this sum.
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

/// A request in flight: its peer, its caller, and the bytes of an answer on its way there.
pub(crate) type OpenColumns<E> = (PeerId, oneshot::Sender<ColumnsOutcome<E>>, ColumnBytes);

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

/// The columns that `peer` custodies with `custody_group_count` groups; `None` for a peer ID with
/// no secp256k1 key inside, or a count that the spec does not allow.
pub(crate) fn peer_custody(peer: &PeerId, custody_group_count: u64) -> Option<Vec<ColumnIndex>> {
    let key = PublicKey::try_decode_protobuf(peer.as_ref().digest()).ok()?;
    custody_columns(node_id_of(key)?, custody_group_count).ok()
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

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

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
}
