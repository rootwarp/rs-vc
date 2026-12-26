//! A Fulu or Gloas `DataColumnSidecar` taken from one req/resp envelope, and the cells
//! `VerifyKzg` checks.
//!
//! A Gloas sidecar has no commitments. They come from the block that was imported first
//! (`blob_kzg_commitments` of its bid). A Fulu sidecar carries its commitments. Those must
//! match the stored Fulu block, and the cells, proofs and commitments must have one length.

use consensus_types::caps::{NetworkCaps, ObjectKind};
use consensus_types::codec::{decode_for, Object};
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::forked::{self, DataColumnSidecar};
use consensus_types::{EthSpec, ForkName};
use ethswarm_proto::common::{Envelope, PayloadType};
use ethswarm_proto::verify::KzgCellProof;
use ipc::Link;
use tree_hash::TreeHash;

/// Why one sidecar is not a column we can verify. The peer is at fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bad {
    /// The bytes are not a sidecar of the fork of the slot.
    Decode,
    /// The envelope's slot and the sidecar's slot disagree.
    Slot,
    /// The sidecar's block root is not the block imported at that slot.
    Root,
    /// The column is empty, or its cells, proofs and the block's commitments differ in length,
    /// or the index is not a column index.
    Shape,
    /// The Fulu inclusion proof is not the branch of `blob_kzg_commitments` under the header body root.
    Proof,
    /// The Fulu header signature is not the signature of the stored block.
    Signature,
}

impl Bad {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Decode => "decode",
            Self::Slot => "slot",
            Self::Root => "root",
            Self::Shape => "shape",
            Self::Proof => "proof",
            Self::Signature => "signature",
        }
    }
}

pub(crate) struct Decoded {
    pub(crate) slot: u64,
    pub(crate) index: u64,
    pub(crate) root: [u8; 32],
    cells: Vec<Vec<u8>>,
    proofs: Vec<Vec<u8>>,
    /// Commitments on a Fulu sidecar. `None` for Gloas, whose commitments come from the block.
    commitments: Option<Vec<[u8; 48]>>,
    /// Header signature of a Fulu sidecar. `None` for Gloas.
    signature: Option<[u8; 96]>,
    /// Body root of a Fulu sidecar header. `None` for Gloas.
    body_root: Option<[u8; 32]>,
    /// Inclusion proof of a Fulu sidecar. `None` for Gloas.
    inclusion_proof: Option<Vec<[u8; 32]>>,
}

/// The column index at the front of a sidecar, without decoding the cells.
pub(crate) fn peek_index(ssz: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = ssz.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn copy48(bytes: &[u8]) -> Result<[u8; 48], Bad> {
    bytes.try_into().map_err(|_| Bad::Decode)
}

fn copy32(bytes: &[u8]) -> Result<[u8; 32], Bad> {
    bytes.try_into().map_err(|_| Bad::Decode)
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
    if !matches!(fork, ForkName::Fulu | ForkName::Gloas) {
        return Err(Bad::Decode);
    }
    let object = decode_for::<E>(ObjectKind::DataColumnSidecar, fork, network, &envelope.ssz)
        .map_err(|_| Bad::Decode)?;
    let Object::DataColumnSidecar(sidecar) = object else {
        return Err(Bad::Decode);
    };
    match sidecar {
        DataColumnSidecar::Gloas(sidecar) => {
            if sidecar.index >= NUMBER_OF_COLUMNS || sidecar.column.is_empty() {
                return Err(Bad::Shape);
            }
            if sidecar.column.len() != sidecar.kzg_proofs.len() {
                return Err(Bad::Shape);
            }
            Ok(Decoded {
                slot,
                index: sidecar.index,
                root: copy32(sidecar.beacon_block_root.as_slice())?,
                cells: sidecar.column.iter().map(|cell| cell.to_vec()).collect(),
                proofs: sidecar
                    .kzg_proofs
                    .iter()
                    .map(|proof| proof.to_vec())
                    .collect(),
                commitments: None,
                signature: None,
                body_root: None,
                inclusion_proof: None,
            })
        }
        DataColumnSidecar::Fulu(sidecar) => {
            if sidecar.index >= NUMBER_OF_COLUMNS || sidecar.column.is_empty() {
                return Err(Bad::Shape);
            }
            if sidecar.column.len() != sidecar.kzg_proofs.len()
                || sidecar.column.len() != sidecar.kzg_commitments.len()
            {
                return Err(Bad::Shape);
            }
            let commitments = sidecar
                .kzg_commitments
                .iter()
                .map(|commitment| copy48(commitment.as_ref()))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Decoded {
                slot,
                index: sidecar.index,
                root: sidecar.signed_block_header.message.tree_hash_root().0,
                cells: sidecar.column.iter().map(|cell| cell.to_vec()).collect(),
                proofs: sidecar
                    .kzg_proofs
                    .iter()
                    .map(|proof| proof.to_vec())
                    .collect(),
                commitments: Some(commitments),
                signature: Some(sidecar.signed_block_header.signature),
                body_root: Some(copy32(
                    sidecar.signed_block_header.message.body_root.as_slice(),
                )?),
                inclusion_proof: Some(
                    sidecar
                        .kzg_commitments_inclusion_proof
                        .iter()
                        .map(|node| copy32(node.as_slice()))
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            })
        }
    }
}

/// Check a Fulu sidecar against the stored block: commitments, inclusion proof, and signature.
pub(crate) fn check_fulu<E: EthSpec>(
    decoded: &Decoded,
    signature: [u8; 96],
    commitments: &[[u8; 48]],
) -> Result<(), Bad> {
    let Some(sidecar_commitments) = decoded.commitments.as_ref() else {
        return Ok(());
    };
    if sidecar_commitments.as_slice() != commitments {
        return Err(Bad::Shape);
    }
    if decoded.signature != Some(signature) {
        return Err(Bad::Signature);
    }
    let (Some(body_root), Some(proof)) = (decoded.body_root, decoded.inclusion_proof.as_ref())
    else {
        return Err(Bad::Proof);
    };
    let list: consensus_types::fulu::BlobKZGCommitments<E> =
        commitments.to_vec().try_into().map_err(|_| Bad::Shape)?;
    let branch: consensus_types::fulu::KZGCommitmentsInclusionProof<E> = proof
        .iter()
        .copied()
        .map(consensus_types::primitives::Root::from)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| Bad::Proof)?;
    if !consensus_types::fulu::verify_kzg_commitments_inclusion_proof::<E>(
        &list,
        &branch,
        body_root.into(),
    ) {
        return Err(Bad::Proof);
    }
    Ok(())
}

/// One `VerifyKzg` cell per blob, `cell_index` the column index.
///
/// Gloas takes commitments from the block. Fulu takes them from the sidecar after they match
/// the stored block.
pub(crate) fn into_proofs(
    decoded: Decoded,
    commitments: &[[u8; 48]],
) -> Result<Vec<KzgCellProof>, Bad> {
    if commitments.len() != decoded.cells.len() || decoded.proofs.len() != decoded.cells.len() {
        return Err(Bad::Shape);
    }
    if decoded
        .commitments
        .as_ref()
        .is_some_and(|sidecar| sidecar.as_slice() != commitments)
    {
        return Err(Bad::Shape);
    }
    let used = decoded.commitments.as_deref().unwrap_or(commitments);
    let index = decoded.index;
    Ok(decoded
        .cells
        .into_iter()
        .zip(decoded.proofs)
        .zip(used)
        .map(|((cell, proof), commitment)| KzgCellProof {
            commitment: commitment.to_vec(),
            cell_index: index,
            cell,
            proof,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::fulu;
    use consensus_types::primitives::Root;
    use consensus_types::Mainnet;
    use ipc::testkit::fixture::v1_link;
    use ssz::Encode;
    use tree_hash::TreeHash;

    const FULU_SLOT: u64 = 272_640 * 32;
    const GLOAS_SLOT: u64 = 353_024 * 32;

    fn envelope(link: &Link, slot: u64, ssz: Vec<u8>) -> Envelope {
        Envelope {
            fork_digest: link.fork_digest_at_slot(slot).unwrap().to_vec(),
            slot,
            payload_type: PayloadType::DataColumnSidecar as i32,
            ssz,
            ..Default::default()
        }
    }

    fn fulu_sidecar(
        slot: u64,
        commitments: usize,
        cells: usize,
        proofs: usize,
    ) -> fulu::DataColumnSidecar<Mainnet> {
        fulu::DataColumnSidecar {
            index: 1,
            column: vec![ssz_types::FixedVector::from_elem(1); cells]
                .try_into()
                .unwrap(),
            kzg_commitments: vec![[0x11; 48]; commitments].try_into().unwrap(),
            kzg_proofs: vec![[0x22; 48]; proofs].try_into().unwrap(),
            signed_block_header: consensus_types::common::SignedBeaconBlockHeader {
                message: consensus_types::common::BeaconBlockHeader {
                    slot,
                    proposer_index: 3,
                    parent_root: [1; 32].into(),
                    state_root: [2; 32].into(),
                    body_root: [3; 32].into(),
                },
                signature: [0x33; 96],
            },
            kzg_commitments_inclusion_proof: Default::default(),
        }
    }

    /// A Fulu sidecar of a Fulu slot decodes, and its root is the header root.
    #[test]
    fn a_fulu_sidecar_of_a_fulu_slot_decodes() {
        let link = v1_link();
        let sidecar = fulu_sidecar(FULU_SLOT, 1, 1, 1);
        let decoded = decode::<Mainnet>(
            &link,
            &NetworkCaps::PRESET_BOUND,
            &envelope(&link, FULU_SLOT, sidecar.as_ssz_bytes()),
        )
        .expect("a Fulu sidecar of a Fulu slot decodes");
        assert_eq!(decoded.slot, FULU_SLOT);
        assert_eq!(decoded.index, 1);
        assert_eq!(
            decoded.root,
            sidecar.signed_block_header.message.tree_hash_root().0,
            "the Fulu sidecar names the header root"
        );
        let proofs = into_proofs(decoded, &[[0x11; 48]]).expect("matching commitments");
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].commitment, vec![0x11; 48]);
        assert_eq!(proofs[0].cell_index, 1);
    }

    /// Cells, proofs and commitments of a Fulu sidecar must have one length.
    #[test]
    fn a_fulu_sidecar_with_unequal_lists_is_shape() {
        let link = v1_link();
        for (commitments, cells, proofs) in [(1, 1, 2), (1, 2, 1), (2, 1, 1), (0, 0, 0)] {
            let sidecar = fulu_sidecar(FULU_SLOT, commitments, cells, proofs);
            let err = decode::<Mainnet>(
                &link,
                &NetworkCaps::PRESET_BOUND,
                &envelope(&link, FULU_SLOT, sidecar.as_ssz_bytes()),
            );
            assert!(
                matches!(err, Err(Bad::Shape)),
                "lists {commitments}/{cells}/{proofs} are not a column"
            );
        }
    }

    /// Fulu commitments that are not the block's commitments fail the proof rows.
    #[test]
    fn fulu_commitments_must_match_the_stored_block() {
        let link = v1_link();
        let sidecar = fulu_sidecar(FULU_SLOT, 1, 1, 1);
        let decoded = decode::<Mainnet>(
            &link,
            &NetworkCaps::PRESET_BOUND,
            &envelope(&link, FULU_SLOT, sidecar.as_ssz_bytes()),
        )
        .expect("the sidecar itself is well shaped");
        assert!(
            matches!(into_proofs(decoded, &[[0x99; 48]]), Err(Bad::Shape)),
            "sidecar commitments that differ from the block are refused"
        );
    }

    /// A Gloas sidecar of a Gloas slot still decodes.
    #[test]
    fn a_gloas_sidecar_of_a_gloas_slot_still_decodes() {
        let link = v1_link();
        let sidecar = consensus_types::gloas::DataColumnSidecar::<Mainnet> {
            index: 2,
            column: vec![ssz_types::FixedVector::from_elem(2); 1]
                .try_into()
                .unwrap(),
            kzg_proofs: vec![[0x44; 48]; 1].try_into().unwrap(),
            slot: GLOAS_SLOT,
            beacon_block_root: [0x40; 32].into(),
        };
        let decoded = decode::<Mainnet>(
            &link,
            &NetworkCaps::PRESET_BOUND,
            &envelope(&link, GLOAS_SLOT, sidecar.as_ssz_bytes()),
        )
        .expect("a Gloas sidecar still decodes");
        assert_eq!(decoded.root, [0x40; 32]);
        assert!(into_proofs(decoded, &[[0x55; 48]]).is_ok());
    }

    /// A Fulu inclusion proof that is not the branch of the header body is refused.
    #[test]
    fn a_fulu_sidecar_with_an_invalid_inclusion_proof_is_refused() {
        let mut block = p2p_wire::testkit::fulu_block::<Mainnet>(FULU_SLOT);
        block.message.body.blob_kzg_commitments = vec![[0x11; 48]].try_into().unwrap();
        let mut sidecar = sidecar_of(&block);
        sidecar.kzg_commitments_inclusion_proof[0] = Root::repeat_byte(0xff);
        let decoded = decode::<Mainnet>(
            &v1_link(),
            &NetworkCaps::PRESET_BOUND,
            &envelope(&v1_link(), FULU_SLOT, sidecar.as_ssz_bytes()),
        )
        .expect("the sidecar still decodes");
        assert!(
            matches!(
                check_fulu::<Mainnet>(&decoded, block.signature, &[[0x11; 48]]),
                Err(Bad::Proof)
            ),
            "an inclusion proof that is not the branch of the body must be refused"
        );
    }

    /// A Fulu header signature that is not the signature of the stored block is refused.
    #[test]
    fn a_fulu_sidecar_with_another_header_signature_is_refused() {
        let mut block = p2p_wire::testkit::fulu_block::<Mainnet>(FULU_SLOT);
        block.message.body.blob_kzg_commitments = vec![[0x11; 48]].try_into().unwrap();
        let mut sidecar = sidecar_of(&block);
        sidecar.signed_block_header.signature = [0x44; 96];
        let decoded = decode::<Mainnet>(
            &v1_link(),
            &NetworkCaps::PRESET_BOUND,
            &envelope(&v1_link(), FULU_SLOT, sidecar.as_ssz_bytes()),
        )
        .expect("the sidecar still decodes");
        assert!(
            matches!(
                check_fulu::<Mainnet>(&decoded, block.signature, &[[0x11; 48]]),
                Err(Bad::Signature)
            ),
            "a header signature that is not the signature of the stored block must be refused"
        );
    }

    fn sidecar_of(block: &fulu::SignedBeaconBlock<Mainnet>) -> fulu::DataColumnSidecar<Mainnet> {
        fulu::DataColumnSidecar {
            index: 1,
            column: vec![ssz_types::FixedVector::from_elem(1); 1]
                .try_into()
                .unwrap(),
            kzg_commitments: block.message.body.blob_kzg_commitments.clone(),
            kzg_proofs: vec![[0x22; 48]; 1].try_into().unwrap(),
            signed_block_header: consensus_types::common::SignedBeaconBlockHeader {
                message: consensus_types::common::BeaconBlockHeader {
                    slot: block.message.slot,
                    proposer_index: block.message.proposer_index,
                    parent_root: block.message.parent_root,
                    state_root: block.message.state_root,
                    body_root: block.message.body.tree_hash_root(),
                },
                signature: block.signature,
            },
            kzg_commitments_inclusion_proof: fulu::kzg_commitments_inclusion_proof(
                &block.message.body,
            ),
        }
    }

    /// Bytes of the other fork, or a truncated sidecar, are a decode fault.
    #[test]
    fn a_sidecar_of_the_wrong_fork_or_truncated_bytes_is_decode() {
        let link = v1_link();
        let fulu = fulu_sidecar(GLOAS_SLOT, 1, 1, 1);
        assert!(
            matches!(
                decode::<Mainnet>(
                    &link,
                    &NetworkCaps::PRESET_BOUND,
                    &envelope(&link, GLOAS_SLOT, fulu.as_ssz_bytes()),
                ),
                Err(Bad::Decode)
            ),
            "a Fulu sidecar at a Gloas slot is refused"
        );
        assert!(matches!(
            decode::<Mainnet>(
                &link,
                &NetworkCaps::PRESET_BOUND,
                &envelope(&link, FULU_SLOT, vec![0; 8]),
            ),
            Err(Bad::Decode)
        ));
    }
}
