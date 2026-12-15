//! A Gloas `DataColumnSidecar` taken from one req/resp envelope, and the cells `VerifyKzg` checks.
//!
//! Commitments are not on the sidecar in Gloas. They come from the block that was imported first
//! (`blob_kzg_commitments` of its bid). Fulu sidecars are refused: this backfill follows the Gloas
//! shape.

use consensus_types::caps::{NetworkCaps, ObjectKind};
use consensus_types::codec::{decode_for, Object};
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::forked::{self, DataColumnSidecar};
use consensus_types::{EthSpec, ForkName};
use ethswarm_proto::common::{Envelope, PayloadType};
use ethswarm_proto::verify::KzgCellProof;
use ipc::Link;

/// Why one sidecar is not a column we can verify. The peer is at fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bad {
    /// The bytes are not a Gloas sidecar, or the fork of the slot is not Gloas.
    Decode,
    /// The envelope's slot and the sidecar's slot disagree.
    Slot,
    /// The sidecar's block root is not the block imported at that slot.
    Root,
    /// The column is empty, or its cells, proofs and the block's commitments differ in length,
    /// or the index is not a column index.
    Shape,
}

impl Bad {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Decode => "decode",
            Self::Slot => "slot",
            Self::Root => "root",
            Self::Shape => "shape",
        }
    }
}

pub(crate) struct Decoded {
    pub(crate) slot: u64,
    pub(crate) index: u64,
    pub(crate) root: [u8; 32],
    cells: Vec<Vec<u8>>,
    proofs: Vec<Vec<u8>>,
}

/// The column index at the front of a Gloas sidecar, without decoding the cells.
pub(crate) fn peek_index(ssz: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = ssz.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

pub(crate) fn decode<E: EthSpec>(
    link: &Link,
    network: &NetworkCaps,
    envelope: &Envelope,
) -> Result<Decoded, Bad> {
    if envelope.payload_type() != PayloadType::DataColumnSidecar {
        return Err(Bad::Decode);
    }
    let slot = DataColumnSidecar::<E>::peek_slot(&envelope.ssz).map_err(|_| Bad::Decode)?;
    if slot != envelope.slot {
        return Err(Bad::Slot);
    }
    let fork = forked::fork_at_slot::<E>(link.schedule(), slot).map_err(|_| Bad::Decode)?;
    if fork != ForkName::Gloas {
        return Err(Bad::Decode);
    }
    let object = decode_for::<E>(ObjectKind::DataColumnSidecar, fork, network, &envelope.ssz)
        .map_err(|_| Bad::Decode)?;
    let Object::DataColumnSidecar(DataColumnSidecar::Gloas(sidecar)) = object else {
        return Err(Bad::Decode);
    };
    if sidecar.index >= NUMBER_OF_COLUMNS || sidecar.column.is_empty() {
        return Err(Bad::Shape);
    }
    if sidecar.column.len() != sidecar.kzg_proofs.len() {
        return Err(Bad::Shape);
    }
    let mut root = [0u8; 32];
    let raw = sidecar.beacon_block_root.as_slice();
    if raw.len() != root.len() {
        return Err(Bad::Decode);
    }
    root.copy_from_slice(raw);
    let cells = sidecar.column.iter().map(|cell| cell.to_vec()).collect();
    let proofs = sidecar
        .kzg_proofs
        .iter()
        .map(|proof| proof.to_vec())
        .collect();
    Ok(Decoded {
        slot,
        index: sidecar.index,
        root,
        cells,
        proofs,
    })
}

/// One `VerifyKzg` cell per blob, `cell_index` the column index, commitments from the block.
pub(crate) fn into_proofs(
    decoded: Decoded,
    commitments: &[[u8; 48]],
) -> Result<Vec<KzgCellProof>, Bad> {
    if commitments.len() != decoded.cells.len() || decoded.proofs.len() != decoded.cells.len() {
        return Err(Bad::Shape);
    }
    let index = decoded.index;
    Ok(decoded
        .cells
        .into_iter()
        .zip(decoded.proofs)
        .zip(commitments)
        .map(|((cell, proof), commitment)| KzgCellProof {
            commitment: commitment.to_vec(),
            cell_index: index,
            cell,
            proof,
        })
        .collect())
}
