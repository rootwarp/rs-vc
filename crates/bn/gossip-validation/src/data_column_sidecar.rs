//! The `data_column_sidecar_{subnet_id}` topic: `validate_data_column_sidecar_gossip`
//! (L1297-1349) and `verify_data_column_sidecar` (L292-318), and the same content checks for a
//! sidecar of a `DataColumnSidecarsByRange` or `DataColumnSidecarsByRoot` response.
//!
//! A Gloas sidecar has no commitments. They come from the bid of the block that it names, never
//! from the sidecar.
//!
//! # The KZG proofs
//!
//! This crate verifies no proof. If each other check passes, a function gives a
//! [`KzgProofSet`]: the arguments of `verify_cell_kzg_proof_batch` in
//! `verify_data_column_sidecar_kzg_proofs` (L268-286). It borrows the commitments from the store
//! and the cells and proofs from the sidecar, and it exists only after the number of cells and of
//! proofs is equal to the number of commitments, and not 0. So a check that fails copies nothing,
//! and the set is never the empty batch, which is valid without a check.
//! [`KzgProofSet::rows`] gives the cells in the form of `KzgCellProof` of
//! `proto/ethswarm/verify/v1`.
//!
//! The functions give a `Result` and not [`crate::Verdict::Pending`], whose signature sets cannot
//! hold a cell: with an empty list of them, a caller of the other topics would see nothing to
//! verify. The error is a [`Failure`], IGNORE or REJECT, which converts into a [`crate::Verdict`].
//!
//! # Gossip or response
//!
//! [`validate_data_column_sidecar_response`] leaves out the checks that are only for gossip: the
//! duplicate, the subnet, the future slot and the floor of [`Seen`]. It has each check of the
//! content. There is no mode to choose: it takes no [`Seen`], no subnet and no time, and it gives
//! no [`SeenKey`], so a gossip sidecar that goes to it can never be ACCEPT.
//!
//! # A sidecar of an unknown block
//!
//! A column can come before its block: [`IgnoreReason::UnknownBlock`] is no proof against it. The
//! caller can do one of these:
//!
//! - **Wait.** The spec lets it queue the sidecar until it has the block, and says that it SHOULD
//!   queue at least one for each peer and subnet. The queue is of the caller, which must bound it:
//!   a peer can make up roots. When the block is there, the caller validates the sidecar again. If
//!   it is valid then, the caller MUST broadcast it again, and if it is REJECT, the caller MUST
//!   downscore the peers that forwarded it (L1292-1295).
//! - **Forget.** The fork-choice store drops a block that does not descend from the finalized one.
//!   While it retains the block, the checks read it as any other. After that the block is unknown
//!   here, but it does not come back, and a wait is in vain: `fork_choice::Store::is_known_block`
//!   is `true` for such a root.
//!
//! # Deviation: a bounded `Seen`, and IGNORE before its floor
//!
//! The spec keeps each key `(block root, index)` for good, and has no check of an old slot. Here
//! [`Seen`] keeps the keys of the blocks after the finalized slot, with the bounds of
//! [`crate::seen`]. A sidecar up to the finalized slot, or before the floor of `Seen`, is IGNORE
//! ([`IgnoreReason::BeforeSeenFloor`]), because `Seen` cannot tell a duplicate there. The spec
//! accepts such a sidecar if it is valid and new. Fulu has this IGNORE for the finalized slot. The
//! check comes after each check of the spec except the KZG proofs, so it hides only an invalid
//! proof.

use crate::beacon_block::is_future_slot;
use crate::seen::{Seen, SeenKey};
use crate::verdict::{Failure, IgnoreReason, RejectReason};
use crate::StoreView;
use consensus_types::das::{compute_subnet_for_data_column_sidecar, NUMBER_OF_COLUMNS};
use consensus_types::gloas::{Cell, DataColumnSidecar};
use consensus_types::primitives::{ColumnIndex, KZGCommitment, KZGProof};
use consensus_types::EthSpec;
use state_transition::Preset;

/// The arguments of `verify_cell_kzg_proof_batch` for one sidecar: lists of the same length, at
/// least 1. Entry `i` of each one is of blob `i`. Only the functions of this module make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KzgProofSet<'a, E: EthSpec> {
    commitments: &'a [KZGCommitment],
    cell_indices: Vec<ColumnIndex>,
    cells: &'a [Cell<E>],
    proofs: &'a [KZGProof],
}

/// One cell of a [`KzgProofSet`], with the fields of `KzgCellProof` of `proto/ethswarm/verify/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KzgProofRow<'a> {
    /// The commitment of the bid to the blob.
    pub commitment: &'a KZGCommitment,
    /// The index of the cell in the extended blob: the column index.
    pub cell_index: ColumnIndex,
    /// `BYTES_PER_CELL` bytes.
    pub cell: &'a [u8],
    /// The proof of the cell.
    pub proof: &'a KZGProof,
}

impl<'a, E: EthSpec> KzgProofSet<'a, E> {
    /// `commitments_bytes`: `bid.blob_kzg_commitments`.
    pub fn commitments(&self) -> &'a [KZGCommitment] {
        self.commitments
    }

    /// `cell_indices`: `sidecar.index` for each cell.
    pub fn cell_indices(&self) -> &[ColumnIndex] {
        &self.cell_indices
    }

    /// `cells`: `sidecar.column`.
    pub fn cells(&self) -> &'a [Cell<E>] {
        self.cells
    }

    /// `proofs_bytes`: `sidecar.kzg_proofs`.
    pub fn proofs(&self) -> &'a [KZGProof] {
        self.proofs
    }

    /// The cells, in the order of the lists.
    pub fn rows(&self) -> impl ExactSizeIterator<Item = KzgProofRow<'a>> + '_ {
        let contents = self.cells.iter().zip(self.proofs);
        let keys = self.commitments.iter().zip(&self.cell_indices);
        keys.zip(contents)
            .map(|((commitment, &cell_index), (cell, proof))| KzgProofRow {
                commitment,
                cell_index,
                cell,
                proof,
            })
    }
}

/// A gossip sidecar that passed each check but the one of its KZG proofs. The caller must verify
/// `kzg_set` and give the verdict with `seen_key` to [`Seen::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingColumn<'a, E: EthSpec> {
    /// The cells to verify.
    pub kzg_set: KzgProofSet<'a, E>,
    /// The key that `Seen` gets if the proofs are valid.
    pub seen_key: SeenKey,
}

/// `verify_data_column_sidecar` (L292-318), for a bid with `commitments` commitments.
fn verify_data_column_sidecar<E: EthSpec>(
    sidecar: &DataColumnSidecar<E>,
    commitments: usize,
) -> Result<(), RejectReason> {
    let cells = sidecar.column.len();
    let proofs = sidecar.kzg_proofs.len();
    if sidecar.index >= NUMBER_OF_COLUMNS {
        return Err(RejectReason::ColumnIndexOutOfRange(sidecar.index));
    }
    if cells == 0 {
        return Err(RejectReason::EmptyColumn);
    }
    if cells != commitments {
        return Err(RejectReason::ColumnLengthMismatch { cells, commitments });
    }
    if cells != proofs {
        return Err(RejectReason::KzgProofsLengthMismatch { cells, proofs });
    }
    Ok(())
}

/// The checks of the content (L1322-1342), which gossip and the responses share.
fn verify_content<'a, E, S>(
    store: &'a S,
    sidecar: &'a DataColumnSidecar<E>,
) -> Result<KzgProofSet<'a, E>, Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let root = sidecar.beacon_block_root;
    let block = store.block(root).ok_or(IgnoreReason::UnknownBlock(root))?;
    if store.block_state(root).is_none() {
        return Err(RejectReason::BlockNotValid(root).into());
    }
    if sidecar.slot != block.slot {
        return Err(RejectReason::ColumnSlotMismatch {
            block: block.slot,
            sidecar: sidecar.slot,
        }
        .into());
    }
    let bid = &block.body.signed_execution_payload_bid.message;
    let commitments = &bid.blob_kzg_commitments[..];
    verify_data_column_sidecar(sidecar, commitments.len())?;
    Ok(KzgProofSet {
        commitments,
        cell_indices: vec![sidecar.index; commitments.len()],
        cells: &sidecar.column,
        proofs: &sidecar.kzg_proofs,
    })
}

/// `validate_data_column_sidecar_gossip` (L1297-1349) up to the check of the KZG proofs.
///
/// It runs the checks in spec order, and gives the first that fails: the duplicate, the subnet,
/// the future slot, and the ones of [`validate_data_column_sidecar_response`]. Then comes the
/// floor of `Seen` (the deviation of the module documentation). [`Seen::resolve`] adds the key
/// only for valid proofs, so an IGNORE or a REJECT never marks the column as seen.
///
/// # Errors
///
/// The first check that fails.
pub fn validate_data_column_sidecar_gossip<'a, E, S>(
    seen: &Seen,
    store: &'a S,
    sidecar: &'a DataColumnSidecar<E>,
    current_time_ms: u64,
    subnet_id: u64,
) -> Result<PendingColumn<'a, E>, Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    let block_root = sidecar.beacon_block_root;
    let (slot, index) = (sidecar.slot, sidecar.index);
    if seen.has_data_column_sidecar(block_root, index) {
        let reason = IgnoreReason::DataColumnSidecarAlreadySeen { block_root, index };
        return Err(reason.into());
    }
    let expected = compute_subnet_for_data_column_sidecar(index);
    if subnet_id != expected {
        let reason = RejectReason::WrongSubnet {
            subnet_id,
            expected,
        };
        return Err(reason.into());
    }
    if is_future_slot(store, slot, current_time_ms) {
        return Err(IgnoreReason::FutureSlot(slot).into());
    }
    let kzg_set = verify_content(store, sidecar)?;
    // Not a spec check. The slot is the one of the block here, not only what the sidecar says.
    let first_kept = E::start_slot_at_epoch(store.finalized_checkpoint().epoch).saturating_add(1);
    let floor = first_kept.max(seen.min_data_column_sidecar_slot());
    if slot < floor {
        let reason = IgnoreReason::BeforeSeenFloor { slot, floor };
        return Err(reason.into());
    }
    Ok(PendingColumn {
        kzg_set,
        seen_key: SeenKey::data_column_sidecar(slot, block_root, index, first_kept),
    })
}

/// The checks of the content of a sidecar from a `DataColumnSidecarsByRange` or
/// `DataColumnSidecarsByRoot` response (`fulu/p2p-interface.md` L632-636), up to the check of the
/// KZG proofs: the block of the sidecar is known (else IGNORE) and valid, its slot is the slot of
/// the sidecar, and `verify_data_column_sidecar`.
///
/// The caller must verify the set: invalid proofs are REJECT, and no verdict is IGNORE. It must
/// also check that it asked for the sidecar, which this function cannot know.
///
/// # Errors
///
/// The first check that fails.
pub fn validate_data_column_sidecar_response<'a, E, S>(
    store: &'a S,
    sidecar: &'a DataColumnSidecar<E>,
) -> Result<KzgProofSet<'a, E>, Failure>
where
    E: Preset,
    S: StoreView<E> + ?Sized,
{
    verify_content(store, sidecar)
}
