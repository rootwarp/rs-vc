//! BeaconBlocksByRange v2 as the service asks it ([`super::inbound::Control::ask_range`]).
//!
//! One call names one peer. The count is `1..=MAX_REQUEST_BLOCKS_DENEB`, the step on the wire is
//! 1, and `start_slot + count` must not overflow. At most [`MAX_RANGE_STREAMS`] answers are open
//! at once. Each stream's codec holds at most
//! [`MAX_RESPONSE_BYTES`], so the two of them are the 512 MiB
//! row of the req/resp memory table. A third call is refused before a peer is asked.
//!
//! The permit stays with the answer until the caller drops it, including when the caller never
//! reads. A declared length that does not fit one block share is refused before the body is read
//! and is not a fault of the peer. The same for an answer past the byte budget.
//!
//! A block is kept when its slot is inside `[start_slot, start_slot + count)`, strictly above the
//! previous block, and its context bytes are the fork digest of its own slot's epoch. The first
//! chunk that breaks one of those drops the whole answer and is a fault of the peer. A chunk past
//! `count` is the codec's limit and the same fault. A short or empty answer is kept as it came.
//! The parent, the signature and the import rules are left to the caller.

use super::codec::{ReceivedChunk, MAX_RESPONSE_BYTES};
use super::outbound::{BlocksError, OutboundError};
use super::MAX_CONCURRENT_REQUESTS;
use consensus_types::primitives::{Root, Slot};
use consensus_types::EthSpec;
use libp2p::PeerId;
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::{BlocksByRangeV2Request, ForkDigest};
use p2p_wire::rpc::protocols::{Response, ResponseChunk};
use std::sync::Arc;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};

/// Open range answers, over every peer. The same number as the probe's range lane
/// ([`MAX_CONCURRENT_REQUESTS`]): two streams of [`MAX_RESPONSE_BYTES`].
pub const MAX_RANGE_STREAMS: usize = MAX_CONCURRENT_REQUESTS;

const _: () = assert!(MAX_RANGE_STREAMS == 2);
const _: () = assert!(MAX_RESPONSE_BYTES == 256 << 20);

/// The two range answers. One permit is one answer, held until its last [`RangeBytes`] drops.
pub(crate) struct RangePool {
    free: Arc<Semaphore>,
}

impl RangePool {
    pub(crate) fn new() -> Self {
        Self {
            free: Arc::new(Semaphore::new(MAX_RANGE_STREAMS)),
        }
    }

    /// One answer's permit, or [`None`] when both are held.
    pub(crate) fn reserve(&self) -> Option<RangeBytes> {
        let permit = Arc::clone(&self.free).try_acquire_owned().ok()?;
        Some(RangeBytes {
            _permit: Arc::new(permit),
        })
    }
}

/// One range answer's place in [`MAX_RANGE_STREAMS`], given back with the last clone.
#[derive(Debug, Clone)]
pub struct RangeBytes {
    _permit: Arc<OwnedSemaphorePermit>,
}

/// A range request on the wire. The codec holds `bytes` until the response has been read.
#[derive(Debug, Clone)]
pub struct RangeRequest {
    /// What is asked. `step` is 1.
    pub request: BlocksByRangeV2Request,
    /// Its permit.
    pub bytes: RangeBytes,
    /// Replaces [`MAX_RESPONSE_BYTES`] for this answer. Unset in the service binary.
    #[cfg(feature = "testkit")]
    pub test_byte_cap: Option<usize>,
}

impl PartialEq for RangeRequest {
    fn eq(&self, other: &Self) -> bool {
        self.request == other.request
    }
}

/// What one service call asks. The peer is named: this path does not pick one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeAsk {
    /// The peer to ask.
    pub peer: PeerId,
    /// `start_slot`.
    pub start_slot: Slot,
    /// How many slots the range covers.
    pub count: u64,
}

/// How a range request ended: the chunks, or why there are none.
pub type RangeOutcome<E> = Result<Vec<ReceivedChunk<E>>, OutboundError>;

/// A range request in flight: its caller, what it asked, and the permit.
pub(crate) type OpenRange<E> = (
    oneshot::Sender<RangeOutcome<E>>,
    BlocksByRangeV2Request,
    RangeBytes,
);

/// A range request that went out.
#[derive(Debug)]
pub struct RangeAsked<E: EthSpec> {
    /// The peer asked.
    pub peer: PeerId,
    /// What went on the wire.
    pub request: BlocksByRangeV2Request,
    /// The outcome. Dropping it gives the answer up; the permit stays until [`Self::bytes`] drops.
    pub answer: oneshot::Receiver<RangeOutcome<E>>,
    /// To hold as long as any of the answer.
    pub bytes: RangeBytes,
}

/// Why no peer was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RangeNotAsked {
    /// The peer is not connected, has no valid Status, or cannot serve `start_slot`.
    #[error("no connected peer can be asked for this range")]
    NoPeer,
    /// [`MAX_RANGE_STREAMS`] already has an answer open, or the range lane is full.
    #[error("too many open range requests")]
    Overloaded,
}

/// One block of a range answer that passed [`accept_range`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RangeBlock {
    /// Its slot.
    pub slot: Slot,
    /// `hash_tree_root` of its message.
    pub root: Root,
    /// The fork digest of its slot's epoch.
    pub context: ForkDigest,
    /// Its SSZ.
    pub ssz: Vec<u8>,
}

/// The blocks of `chunks`, which passed [`accept_range`].
pub(crate) fn fetched_range<E: EthSpec>(chunks: Vec<ReceivedChunk<E>>) -> Vec<RangeBlock> {
    let mut blocks = Vec::with_capacity(chunks.len());
    for ReceivedChunk { context, chunk } in chunks {
        let ResponseChunk::Success(Response::Block(block)) = chunk else {
            continue;
        };
        let Some(context) = context else {
            continue;
        };
        blocks.push(RangeBlock {
            slot: block.slot(),
            root: block.message_root(),
            context,
            ssz: Response::Block(block).ssz_bytes(),
        });
    }
    blocks
}

/// `chunks` as this range's answer.
///
/// Every success chunk is a block inside `[start_slot, start_slot + count)`, strictly above the
/// block before it, with the fork digest of its own slot's epoch. An error chunk fails the whole
/// answer and is not a fault of the peer. A short or empty answer is kept.
///
/// # Errors
///
/// [`OutboundError::InvalidBlocks`] or [`OutboundError::UnexpectedResponse`] drops every block.
/// [`OutboundError::ErrorResponse`] is the peer's own error chunk.
pub(crate) fn accept_range<E: EthSpec>(
    request: &BlocksByRangeV2Request,
    chunks: Vec<ReceivedChunk<E>>,
    contexts: &ContextTable,
) -> Result<Vec<ReceivedChunk<E>>, OutboundError> {
    let start = request.start_slot;
    let end = start.saturating_add(request.count);
    let mut previous = None;
    for ReceivedChunk { context, chunk } in &chunks {
        let block = match chunk {
            ResponseChunk::Success(Response::Block(block)) => block,
            ResponseChunk::Success(other) => {
                return Err(OutboundError::UnexpectedResponse(format!("{other:?}")))
            }
            ResponseChunk::Error { code, message } => {
                return Err(OutboundError::ErrorResponse {
                    code: *code,
                    message: String::from_utf8_lossy(message).into_owned(),
                })
            }
        };
        let slot = block.slot();
        if !(start..end).contains(&slot) {
            return Err(OutboundError::InvalidBlocks(BlocksError::SlotOutOfRange {
                slot,
                start,
                end,
            }));
        }
        if let Some(previous) = previous {
            if slot <= previous {
                return Err(OutboundError::InvalidBlocks(
                    BlocksError::NonIncreasingSlot { slot, previous },
                ));
            }
        }
        let epoch = slot / E::slots_per_epoch();
        let want = contexts.at_epoch(epoch).map(|(digest, _)| digest);
        if want.is_none() || *context != want {
            return Err(OutboundError::InvalidBlocks(
                BlocksError::WrongContextDigest {
                    slot,
                    epoch,
                    got: *context,
                    want,
                },
            ));
        }
        previous = Some(slot);
    }
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_ranges_fill_the_pool() {
        let pool = RangePool::new();
        let first = pool.reserve().expect("the first answer");
        let _second = pool.reserve().expect("the second answer");
        assert!(pool.reserve().is_none(), "a third answer has no permit");
        drop(first);
        assert!(
            pool.reserve().is_some(),
            "dropping one answer frees its permit"
        );
    }
}
