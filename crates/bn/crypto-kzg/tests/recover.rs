//! Recovery of a blob's cells and proofs, against the vendored cryptography-specs case.
#![cfg(feature = "recover")]

mod common;

use common::{cells_case, setup};
use crypto_kzg::recover::{check_input, RecoverInputError};
use crypto_kzg::{Bytes48, Cell, KzgError, BYTES_PER_CELL, CELLS_PER_EXT_BLOB};

const ALL: u64 = CELLS_PER_EXT_BLOB as u64;

fn pick(indices: &[u64]) -> Vec<Cell> {
    let case = cells_case();
    indices.iter().map(|&i| case.cells[i as usize]).collect()
}

#[test]
fn recovers_the_vector_from_at_least_half_of_its_cells() {
    let case = cells_case();
    for indices in [
        (0..64).collect::<Vec<u64>>(),
        (0..ALL).step_by(2).collect(),
        (0..ALL).filter(|i| *i != 77).collect(),
        (0..ALL).collect(),
    ] {
        let (cells, proofs) =
            setup().recover_cells_and_kzg_proofs(&indices, &pick(&indices)).unwrap();
        assert_eq!(cells.as_slice(), case.cells.as_slice(), "{} cells", indices.len());
        let proofs: Vec<Bytes48> = proofs.iter().map(|p| p.to_bytes()).collect();
        assert_eq!(proofs, case.proofs, "{} cells", indices.len());
    }
}

#[test]
fn malformed_input_is_a_typed_error() {
    let half: Vec<u64> = (0..64).collect();
    let mut duplicate = half.clone();
    duplicate[63] = 62;
    let mut swapped = half.clone();
    swapped.swap(4, 5);
    let mut outside = half.clone();
    outside[63] = ALL;
    for (indices, cells, want) in [
        (vec![], 0, RecoverInputError::TooFewCells { got: 0 }),
        (half[..63].to_vec(), 63, RecoverInputError::TooFewCells { got: 63 }),
        // 64 entries, 63 distinct indices.
        (duplicate, 64, RecoverInputError::NotAscending { position: 63 }),
        (swapped, 64, RecoverInputError::NotAscending { position: 5 }),
        (outside, 64, RecoverInputError::IndexOutOfRange { position: 63, cell_index: ALL }),
        (half.clone(), 65, RecoverInputError::LengthMismatch { cell_indices: 64, cells: 65 }),
    ] {
        assert_eq!(check_input(&indices, cells), Err(want));
        let cells = vec![Cell::new([0; BYTES_PER_CELL]); cells];
        let err = setup().recover_cells_and_kzg_proofs(&indices, &cells).unwrap_err();
        assert!(matches!(err, KzgError::RecoverInput(got) if got == want), "{err:?}, not {want:?}");
    }
}

#[test]
fn a_non_canonical_cell_is_a_backend_error() {
    let indices: Vec<u64> = (0..64).collect();
    let mut cells = pick(&indices);
    cells[7] = Cell::new([0xff; BYTES_PER_CELL]);
    let err = setup().recover_cells_and_kzg_proofs(&indices, &cells).unwrap_err();
    assert!(matches!(err, KzgError::Backend(_)), "{err:?}");
}
