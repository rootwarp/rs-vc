//! Recovery of a blob's cells and proofs from at least half of its cells (feature `recover`).

use c_kzg::{Cell, KzgProof, CELLS_PER_EXT_BLOB};

use crate::{KzgError, TrustedSetup};

/// The fewest distinct cells that recover a blob: half of the extended blob.
pub const MIN_CELLS: usize = CELLS_PER_EXT_BLOB / 2;

/// Input that `recover_cells_and_kzg_proofs` of the spec refuses before it reads a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecoverInputError {
    #[error("{cell_indices} cell indices for {cells} cells")]
    LengthMismatch { cell_indices: usize, cells: usize },
    #[error("cell_indices[{position}] = {cell_index} is not below {CELLS_PER_EXT_BLOB}")]
    IndexOutOfRange { position: usize, cell_index: u64 },
    /// Also a duplicate index.
    #[error("cell_indices[{position}] is not above the index before it")]
    NotAscending { position: usize },
    #[error("{got} cells, fewer than the {MIN_CELLS} that recover a blob")]
    TooFewCells { got: usize },
}

/// Checks that `cell_indices` are strictly ascending, below `CELLS_PER_EXT_BLOB` and at least
/// [`MIN_CELLS`], with one of the `cells` for each. Such a list has no duplicate and at most
/// `CELLS_PER_EXT_BLOB` entries.
pub fn check_input(cell_indices: &[u64], cells: usize) -> Result<(), RecoverInputError> {
    if cell_indices.len() != cells {
        return Err(RecoverInputError::LengthMismatch { cell_indices: cell_indices.len(), cells });
    }
    let mut previous = None;
    for (position, &cell_index) in cell_indices.iter().enumerate() {
        if cell_index >= CELLS_PER_EXT_BLOB as u64 {
            return Err(RecoverInputError::IndexOutOfRange { position, cell_index });
        }
        if previous.is_some_and(|previous| cell_index <= previous) {
            return Err(RecoverInputError::NotAscending { position });
        }
        previous = Some(cell_index);
    }
    if cells < MIN_CELLS {
        return Err(RecoverInputError::TooFewCells { got: cells });
    }
    Ok(())
}

impl TrustedSetup {
    /// `recover_cells_and_kzg_proofs(cell_indices, cells)`: every cell of the extended blob with
    /// its proof, from the cells at `cell_indices`.
    ///
    /// Input that fails [`check_input`] is [`KzgError::RecoverInput`]. A cell with a
    /// non-canonical field element is [`KzgError::Backend`].
    ///
    /// The result is **not a verdict**: c-kzg does not check that the cells are of one blob.
    /// Verify the cells against their commitment before this call.
    #[allow(clippy::type_complexity)]
    pub fn recover_cells_and_kzg_proofs(
        &self,
        cell_indices: &[u64],
        cells: &[Cell],
    ) -> Result<(Box<[Cell; CELLS_PER_EXT_BLOB]>, Box<[KzgProof; CELLS_PER_EXT_BLOB]>), KzgError>
    {
        check_input(cell_indices, cells.len())?;
        self.settings().recover_cells_and_kzg_proofs(cell_indices, cells).map_err(KzgError::Backend)
    }
}
