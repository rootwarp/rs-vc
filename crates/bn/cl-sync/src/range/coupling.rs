//! Join one block batch with its envelopes and custody columns.
//!
//! Items are keyed by block root. Columns leave in `(slot, column_index)` order.
//! An envelope whose custody columns are missing is [`DaFlag::Pending`].

use consensus_types::das::custody_columns;
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::gloas::{DataColumnSidecar, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::{Root, U256};
use consensus_types::EthSpec;
use ethswarm_proto::common::Envelope;
use ssz::Decode;
use std::collections::{HashMap, HashSet};
use tree_hash::TreeHash;

/// The most blocks in one `ImportBatch` (`MAX_REQUEST_BLOCKS_DENEB`).
pub const MAX_BATCH_BLOCKS: usize = 128;
/// The most columns in one `ImportBatch` (`MAX_REQUEST_DATA_COLUMN_SIDECARS`).
pub const MAX_BATCH_COLUMNS: usize = 16_384;
/// The most bytes of one verify.v1 KZG message.
pub const MAX_KZG_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Whether a coupled item has its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaFlag {
    /// The block has no blob commitments.
    NotNeeded,
    /// The custody columns of the block are in the batch.
    Available,
    /// The envelope is present and the custody columns are not. The block still imports.
    Pending,
}

/// One coupled block, keyed by its root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoupledItem {
    /// `hash_tree_root` of the block.
    pub root: Root,
    /// The DA flag of this item.
    pub da: DaFlag,
}

/// One chain.v1 `ImportBatch` of coupled items.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportBatch {
    /// Blocks in slot order.
    pub blocks: Vec<Envelope>,
    /// Payload envelopes in slot order.
    pub payload_envelopes: Vec<Envelope>,
    /// Columns in `(slot, column_index)` order.
    pub data_columns: Vec<Envelope>,
    /// One item for each block.
    pub items: Vec<CoupledItem>,
}

/// Why a batch did not couple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CouplingError {
    /// A column names a block that is not in the batch.
    #[error("a column names a block that is not in the batch")]
    UnknownColumn {
        /// The block root of the column.
        root: Root,
    },
    /// An envelope names a block that is not in the batch.
    #[error("an envelope names a block that is not in the batch")]
    UnknownEnvelope {
        /// The block root of the envelope.
        root: Root,
    },
    /// A block, envelope or column does not decode.
    #[error("an object of the batch does not decode")]
    Decode,
    /// The custody group count is not valid.
    #[error("the custody group count is not valid")]
    Custody,
    /// An envelope or a column has a slot that is not the slot of its block.
    #[error("an object of the batch has a slot that is not the slot of its block")]
    SlotMismatch {
        /// The block root of the object.
        root: Root,
    },
    /// Two columns name the same block root and the same index.
    #[error("two columns name the same block and the same index")]
    DuplicateColumn {
        /// The block root of the columns.
        root: Root,
    },
    /// A column index is not in the custody set.
    #[error("a column index is not in the custody set")]
    NonCustodyColumn {
        /// The column index.
        index: u64,
    },
}

/// The custody column indices of `node_id` at `cgc`.
///
/// # Errors
///
/// [`CouplingError::Custody`] when `cgc` is not a valid custody group count.
pub fn custody_indices(node_id: U256, cgc: u64) -> Result<Vec<u64>, CouplingError> {
    custody_columns(node_id, cgc).map_err(|_| CouplingError::Custody)
}

/// Join `blocks` with `envelopes` and `columns`, keyed by block root.
///
/// `custody` is the custody column set of this node. Columns leave in
/// `(slot, column_index)` order. A block whose bid has blob commitments and
/// whose custody set is incomplete is [`DaFlag::Pending`].
///
/// # Errors
///
/// [`CouplingError::UnknownColumn`] or [`CouplingError::UnknownEnvelope`] when an
/// object names a block that is not in `blocks`. [`CouplingError::SlotMismatch`]
/// when an object slot is not the slot of its block. [`CouplingError::DuplicateColumn`]
/// or [`CouplingError::NonCustodyColumn`] when a column is not a distinct custody
/// column. [`CouplingError::Decode`] when an object does not decode.
pub fn couple<E: EthSpec>(
    blocks: &[Envelope],
    envelopes: &[Envelope],
    columns: &[Envelope],
    custody: &[u64],
) -> Result<ImportBatch, CouplingError> {
    let custody: HashSet<u64> = custody.iter().copied().collect();
    let mut by_root = HashMap::with_capacity(blocks.len());
    let mut needs = HashMap::with_capacity(blocks.len());
    for block in blocks {
        let (root, blobs) = block_key::<E>(&block.ssz)?;
        by_root.insert(root, block.slot);
        needs.insert(root, blobs);
    }

    let mut seen_envelopes = HashSet::new();
    let mut payload_envelopes = Vec::with_capacity(envelopes.len());
    for envelope in envelopes {
        let signed = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&envelope.ssz)
            .map_err(|_| CouplingError::Decode)?;
        let root = signed.message.beacon_block_root;
        let Some(&block_slot) = by_root.get(&root) else {
            return Err(CouplingError::UnknownEnvelope { root });
        };
        if fulu_root::<E>(blocks, root) {
            return Err(CouplingError::UnknownEnvelope { root });
        }
        if envelope.slot != block_slot || signed.message.payload.slot_number != block_slot {
            return Err(CouplingError::SlotMismatch { root });
        }
        if seen_envelopes.insert(root) {
            payload_envelopes.push(envelope.clone());
        }
    }
    payload_envelopes.sort_by_key(|envelope| envelope.slot);

    let mut seen_columns = HashSet::new();
    let mut have: HashMap<Root, HashSet<u64>> = HashMap::new();
    let mut keyed = Vec::with_capacity(columns.len());
    for column in columns {
        let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(&column.ssz)
            .map_err(|_| CouplingError::Decode)?;
        let root = sidecar.beacon_block_root;
        let Some(&block_slot) = by_root.get(&root) else {
            return Err(CouplingError::UnknownColumn { root });
        };
        if sidecar.slot != block_slot || column.slot != sidecar.slot {
            return Err(CouplingError::SlotMismatch { root });
        }
        if !custody.contains(&sidecar.index) {
            return Err(CouplingError::NonCustodyColumn {
                index: sidecar.index,
            });
        }
        if !seen_columns.insert((root, sidecar.index)) {
            return Err(CouplingError::DuplicateColumn { root });
        }
        have.entry(root).or_default().insert(sidecar.index);
        keyed.push((sidecar.slot, sidecar.index, column.clone()));
    }
    keyed.sort_by_key(|(slot, index, _)| (*slot, *index));
    let data_columns: Vec<Envelope> = keyed.into_iter().map(|(_, _, column)| column).collect();

    let mut items = Vec::with_capacity(blocks.len());
    for block in blocks {
        let (root, _) = block_key::<E>(&block.ssz)?;
        let da = if !needs.get(&root).copied().unwrap_or(false) {
            DaFlag::NotNeeded
        } else if custody_complete(have.get(&root), &custody) {
            DaFlag::Available
        } else {
            DaFlag::Pending
        };
        items.push(CoupledItem { root, da });
    }

    Ok(ImportBatch {
        blocks: blocks.to_vec(),
        payload_envelopes,
        data_columns,
        items,
    })
}

/// The root of a Fulu or Gloas block, and whether it has blob commitments.
fn block_key<E: EthSpec>(ssz: &[u8]) -> Result<(Root, bool), CouplingError> {
    if let Ok(signed) = consensus_types::gloas::SignedBeaconBlock::<E>::from_ssz_bytes(ssz) {
        let blobs = !signed
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .is_empty();
        return Ok((signed.message.tree_hash_root(), blobs));
    }
    let SignedBeaconBlock::Fulu(signed) =
        SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(ssz, consensus_types::ForkName::Fulu)
            .map_err(|_| CouplingError::Decode)?
    else {
        return Err(CouplingError::Decode);
    };
    let blobs = !signed.message.body.blob_kzg_commitments.is_empty();
    Ok((signed.message.tree_hash_root(), blobs))
}

/// Whether `root` is a Fulu block of `blocks`.
fn fulu_root<E: EthSpec>(blocks: &[Envelope], root: Root) -> bool {
    blocks.iter().any(|block| {
        consensus_types::fulu::SignedBeaconBlock::<E>::from_ssz_bytes(&block.ssz)
            .is_ok_and(|signed| signed.message.tree_hash_root() == root)
    })
}

fn custody_complete(have: Option<&HashSet<u64>>, custody: &HashSet<u64>) -> bool {
    let Some(have) = have else {
        return false;
    };
    custody.iter().all(|index| have.contains(index))
}

/// Split `batch` so each part is within the item and byte caps. No item is lost.
#[must_use]
pub fn split(batch: &ImportBatch) -> Vec<ImportBatch> {
    if batch.blocks.is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    let mut start = 0;
    while start < batch.blocks.len() {
        let mut end = start;
        let mut columns = 0usize;
        let mut bytes = 0usize;
        while end < batch.blocks.len() {
            let root = &batch.blocks[end].root;
            let next: Vec<_> = batch
                .data_columns
                .iter()
                .filter(|column| column.root == *root)
                .collect();
            let next_bytes: usize = next.iter().map(|column| column.ssz.len()).sum();
            let over_blocks = end - start + 1 > MAX_BATCH_BLOCKS;
            let over_columns = columns + next.len() > MAX_BATCH_COLUMNS;
            let over_bytes = bytes + next_bytes > MAX_KZG_MESSAGE_BYTES;
            if end > start && (over_blocks || over_columns || over_bytes) {
                break;
            }
            columns += next.len();
            bytes += next_bytes;
            end += 1;
        }
        parts.push(slice(batch, start, end));
        start = end;
    }
    parts
}

fn slice(batch: &ImportBatch, start: usize, end: usize) -> ImportBatch {
    let blocks = batch.blocks[start..end].to_vec();
    let slots: HashSet<u64> = blocks.iter().map(|block| block.slot).collect();
    let roots: HashSet<Vec<u8>> = blocks.iter().map(|block| block.root.clone()).collect();
    ImportBatch {
        payload_envelopes: batch
            .payload_envelopes
            .iter()
            .filter(|envelope| slots.contains(&envelope.slot) || roots.contains(&envelope.root))
            .cloned()
            .collect(),
        data_columns: batch
            .data_columns
            .iter()
            .filter(|column| roots.contains(&column.root))
            .cloned()
            .collect(),
        items: batch.items[start..end].to_vec(),
        blocks,
    }
}
