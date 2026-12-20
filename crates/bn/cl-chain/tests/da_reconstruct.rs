//! Reconstruction of the missing columns from the kzg recover vector.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use cl_chain::da::reconstruct::{
    CellRecoverer, Reconstruct, ReconstructBounds, ReconstructOutcome,
};
use cl_chain::verify::client::RecoverOutcome;
use cl_chain_columns::{Column, ColumnWriter};
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, Root};
use consensus_types::Minimal;
use ethswarm_proto::verify::{RecoverCellsRow, RecoveredRow};
use ssz::{Decode, Encode};

struct VectorRecover;

impl CellRecoverer for VectorRecover {
    fn recover_cells(
        &self,
        rows: Vec<RecoverCellsRow>,
        _: Duration,
    ) -> Pin<Box<dyn Future<Output = RecoverOutcome> + Send + '_>> {
        Box::pin(async move {
            let setup = crypto_kzg::TrustedSetup::load_pinned(
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../crypto-kzg/data/trusted_setup_4096.json"
                ),
                crypto_kzg::BETA4_MAINNET_SHA256,
            )
            .expect("the pinned trusted setup");
            let mut recovered = Vec::with_capacity(rows.len());
            for row in rows {
                let cells: Vec<crypto_kzg::Cell> = row
                    .cells
                    .iter()
                    .map(|cell| crypto_kzg::Cell::from_bytes(cell).expect("a cell of 2048 bytes"))
                    .collect();
                match setup.recover_cells_and_kzg_proofs(&row.cell_indices, &cells) {
                    Ok((cells, proofs)) => recovered.push(RecoveredRow {
                        cells: cells.iter().map(|cell| cell.to_bytes().to_vec()).collect(),
                        proofs: proofs
                            .iter()
                            .map(|proof| proof.to_bytes().to_vec())
                            .collect(),
                    }),
                    Err(why) => return RecoverOutcome::NotRecovered(why.to_string()),
                }
            }
            RecoverOutcome::Recovered(recovered)
        })
    }
}

fn vector_cells() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crypto-kzg/tests/data/compute_cells_and_kzg_proofs_case_valid_2/data.yaml"
    );
    let text = std::fs::read_to_string(path).expect("the recover vector");
    let scalars: Vec<&str> = text
        .split('\'')
        .filter(|part| part.starts_with("0x"))
        .map(|part| &part[2..])
        .collect();
    assert_eq!(scalars.len(), 1 + 256, "blob + cells + proofs");
    let cells: Vec<Vec<u8>> = scalars[1..129]
        .iter()
        .map(|hex| hex::decode(hex).unwrap())
        .collect();
    let proofs: Vec<Vec<u8>> = scalars[129..257]
        .iter()
        .map(|hex| hex::decode(hex).unwrap())
        .collect();
    assert_eq!(cells.len(), 128);
    assert_eq!(proofs.len(), 128);
    (cells, proofs)
}

/// Reconstruction from 64 columns of the kzg recover vector stores the missing columns.
#[tokio::test]
async fn reconstructs_missing_columns_from_the_kzg_vector() {
    let (cells, proofs) = vector_cells();
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
    let reconstruct = Reconstruct::<Minimal>::new(
        ReconstructBounds::default(),
        Arc::new(VectorRecover),
        Arc::clone(&store),
    );
    let root = Root::repeat_byte(1);
    let owned: Vec<(ColumnIndex, Vec<u8>)> = (0..64)
        .map(|index| {
            let sidecar = DataColumnSidecar::<Minimal> {
                index,
                column: vec![cells[index as usize].clone().try_into().unwrap()]
                    .try_into()
                    .unwrap(),
                kzg_proofs: vec![proofs[index as usize].clone().try_into().unwrap()]
                    .try_into()
                    .unwrap(),
                slot: 1,
                beacon_block_root: root,
            };
            (index, sidecar.as_ssz_bytes())
        })
        .collect();
    let rows: Vec<Column<'_>> = owned
        .iter()
        .map(|(index, ssz)| Column { index: *index, ssz })
        .collect();
    store.write_columns(1, &root.0, &rows).unwrap();
    let got = reconstruct.maybe_reconstruct(root, 1, 1).await;
    let ReconstructOutcome::Reconstructed(missing) = got else {
        panic!("64 vector columns must reconstruct the rest: {got:?}");
    };
    assert_eq!(missing.len(), 64, "the missing half of the columns");
    let held = store.reader().columns_for_root(&root.0).unwrap();
    assert_eq!(
        held.len(),
        128,
        "every column is stored after reconstruction"
    );
    for (index, ssz) in held {
        let sidecar = DataColumnSidecar::<Minimal>::from_ssz_bytes(&ssz).unwrap();
        assert_eq!(
            &sidecar.column[0][..],
            cells[index as usize].as_slice(),
            "column {index} matches the recover vector"
        );
        assert_eq!(
            &sidecar.kzg_proofs[0][..],
            proofs[index as usize].as_slice(),
            "proof {index} matches the recover vector"
        );
    }
}
