//! Our `DataColumnSidecarsByRange` v1 requests (`fulu/p2p-interface.md` L605–710).
//!
//! One call names one peer. `count * len(columns)` is at most
//! [`MAX_REQUEST_DATA_COLUMN_SIDECARS`]. The columns of the answer leave in
//! `(slot, column_index)` order. A sidecar whose slot is outside the range, or whose
//! index was not asked, drops the whole answer.

use super::by_root::{ColumnBytes, FetchedColumn};
use super::codec::ReceivedChunk;
use super::outbound::OutboundError;
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::forked;
use consensus_types::EthSpec;
use libp2p::PeerId;
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::DataColumnsByRangeV1Request;
use p2p_wire::rpc::protocols::{Response, ResponseChunk, MAX_REQUEST_DATA_COLUMN_SIDECARS};
use std::collections::HashSet;
use tokio::sync::oneshot;
use tree_hash::TreeHash;

/// What one service call asks. The peer is named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnsRangeAsk {
    /// The peer to ask.
    pub peer: PeerId,
    /// The first slot.
    pub start_slot: u64,
    /// How many slots the range covers.
    pub count: u64,
    /// The column indices asked at each slot.
    pub columns: Vec<u64>,
}

/// How a range request ended: the columns in `(slot, column_index)` order, or why there are none.
pub type ColumnsRangeOutcome = Result<Vec<FetchedColumn>, OutboundError>;

/// A range request in flight: its caller, what it asked, and the bytes.
pub(crate) type OpenColumnsRange = (
    oneshot::Sender<ColumnsRangeOutcome>,
    DataColumnsByRangeV1Request,
    ColumnBytes,
);

/// A range request that went out.
#[derive(Debug)]
pub struct ColumnsRangeAsked {
    /// The peer asked.
    pub peer: PeerId,
    /// What went on the wire.
    pub request: DataColumnsByRangeV1Request,
    /// The outcome. Dropping it gives the answer up.
    pub answer: oneshot::Receiver<ColumnsRangeOutcome>,
    /// Held until this value, and every clone, is dropped.
    pub bytes: ColumnBytes,
}

/// Why no peer was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ColumnsRangeNotAsked {
    /// The peer is not there, or cannot serve the range.
    #[error("no connected peer can be asked for this column range")]
    NoPeer,
    /// The request is past the sidecar cap, or the column pool has no room.
    #[error("the range does not fit one column request")]
    Overloaded,
}

/// Whether `ask` fits one `DataColumnSidecarsByRange` request.
#[must_use]
pub fn fits(ask: &ColumnsRangeAsk) -> bool {
    if ask.count == 0 || ask.columns.is_empty() {
        return false;
    }
    if ask.start_slot.checked_add(ask.count).is_none() {
        return false;
    }
    let named = ask.count.saturating_mul(ask.columns.len() as u64);
    if named > MAX_REQUEST_DATA_COLUMN_SIDECARS {
        return false;
    }
    let mut seen = HashSet::new();
    ask.columns
        .iter()
        .all(|index| *index < NUMBER_OF_COLUMNS && seen.insert(*index))
}

/// `chunks` as this range's answer, sorted by `(slot, column_index)`.
///
/// Every success chunk is a sidecar inside `[start_slot, start_slot + count)` whose
/// index was asked, with the fork digest of its own slot's epoch. An error chunk
/// fails the whole answer. A short or empty answer is kept.
///
/// # Errors
///
/// [`OutboundError::UnexpectedResponse`] drops every sidecar.
/// [`OutboundError::ErrorResponse`] is the peer's own error chunk.
pub(crate) fn accept_columns_range<E: EthSpec>(
    request: &DataColumnsByRangeV1Request,
    chunks: Vec<ReceivedChunk<E>>,
    contexts: &ContextTable,
) -> Result<Vec<FetchedColumn>, OutboundError> {
    let start = request.start_slot;
    let end = start.saturating_add(request.count);
    let asked: HashSet<u64> = request.columns.iter().copied().collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for ReceivedChunk { context, chunk } in chunks {
        let sidecar = match chunk {
            ResponseChunk::Success(Response::DataColumn(sidecar)) => sidecar,
            ResponseChunk::Success(other) => {
                return Err(OutboundError::UnexpectedResponse(format!("{other:?}")))
            }
            ResponseChunk::Error { code, message } => {
                return Err(OutboundError::ErrorResponse {
                    code,
                    message: String::from_utf8_lossy(&message).into_owned(),
                })
            }
        };
        let slot = sidecar.slot();
        let index = match sidecar.as_ref() {
            forked::DataColumnSidecar::Fulu(s) => s.index,
            forked::DataColumnSidecar::Gloas(s) => s.index,
        };
        if !(start..end).contains(&slot) || !asked.contains(&index) {
            return Err(OutboundError::UnexpectedResponse(format!(
                "column {index} of slot {slot} was not asked"
            )));
        }
        if !seen.insert((slot, index)) {
            return Err(OutboundError::UnexpectedResponse(format!(
                "column {index} of slot {slot} came twice"
            )));
        }
        let epoch = slot / E::slots_per_epoch();
        let want = contexts.at_epoch(epoch).map(|(digest, _)| digest);
        if want.is_none() || context != want {
            return Err(OutboundError::UnexpectedResponse(format!(
                "column {index} of slot {slot} has the wrong fork digest"
            )));
        }
        let root = match sidecar.as_ref() {
            forked::DataColumnSidecar::Fulu(s) => s.signed_block_header.message.tree_hash_root(),
            forked::DataColumnSidecar::Gloas(s) => s.beacon_block_root,
        };
        out.push(FetchedColumn {
            slot,
            root,
            index,
            context: context.unwrap_or_default(),
            ssz: Response::DataColumn(sidecar).ssz_bytes(),
        });
    }
    out.sort_by_key(|column| (column.slot, column.index));
    Ok(out)
}
