//! Coupling of one block batch with its envelopes and custody columns.
//! Each item of the `ImportBatch` is keyed by the block root.

use cl_sync::range::coupling::{
    couple, custody_indices, split, CouplingError, DaFlag, ImportBatch, MAX_BATCH_BLOCKS,
    MAX_BATCH_COLUMNS, MAX_KZG_MESSAGE_BYTES,
};
use consensus_types::das::CUSTODY_REQUIREMENT;
use consensus_types::gloas::{
    DataColumnSidecar, SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Root, U256};
use consensus_types::Mainnet;
use ethswarm_proto::common::{Envelope, PayloadType};
use p2p_wire::testkit::{fulu_block, gloas_block, gloas_envelope, gloas_sidecar};
use ssz::{Decode, Encode};
use tree_hash::TreeHash;

type E = Mainnet;

/// The first slot of the 64-block batch.
const START: u64 = 64;
/// How many blocks the full batch holds.
const BLOCKS: u64 = 64;
/// Custody groups of a full node.
const CGC: u64 = CUSTODY_REQUIREMENT;
/// A node ID whose custody columns the batch uses.
const NODE: u64 = 7;

fn digest() -> Vec<u8> {
    vec![7, 0, 0, 1]
}

fn block_at(slot: u64) -> (Root, Envelope) {
    let mut block = gloas_block::<E>(slot);
    block.message.parent_root = Root::repeat_byte(slot as u8);
    let root = block.message.tree_hash_root();
    let envelope = Envelope {
        fork_digest: digest(),
        slot,
        root: root.to_vec(),
        ssz: block.as_ssz_bytes(),
        payload_type: PayloadType::SignedBeaconBlock as i32,
        ..Default::default()
    };
    (root, envelope)
}

fn envelope_of(slot: u64, root: Root) -> Envelope {
    let mut signed = gloas_envelope::<E>(slot, Vec::new());
    signed.message.beacon_block_root = root;
    signed.message.payload.slot_number = slot;
    Envelope {
        fork_digest: digest(),
        slot,
        root: root.to_vec(),
        ssz: signed.as_ssz_bytes(),
        payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
        ..Default::default()
    }
}

fn column_of(slot: u64, root: Root, index: u64) -> Envelope {
    let mut sidecar = gloas_sidecar::<E>(slot, index);
    sidecar.beacon_block_root = root;
    sidecar.slot = slot;
    sidecar.index = index;
    Envelope {
        fork_digest: digest(),
        slot,
        root: root.to_vec(),
        ssz: sidecar.as_ssz_bytes(),
        payload_type: PayloadType::DataColumnSidecar as i32,
        ..Default::default()
    }
}

fn custody() -> Vec<u64> {
    custody_indices(U256::from(NODE), CGC).expect("four custody groups")
}

fn batch(count: u64) -> (Vec<Envelope>, Vec<Envelope>, Vec<Envelope>, Vec<Root>) {
    let columns = custody();
    let mut blocks = Vec::new();
    let mut envelopes = Vec::new();
    let mut sidecars = Vec::new();
    let mut roots = Vec::new();
    for slot in START..START + count {
        let (root, block) = block_at(slot);
        envelopes.push(envelope_of(slot, root));
        for &index in &columns {
            sidecars.push(column_of(slot, root, index));
        }
        roots.push(root);
        blocks.push(block);
    }
    (blocks, envelopes, sidecars, roots)
}

fn roots_of(batch: &ImportBatch) -> Vec<Vec<u8>> {
    batch
        .blocks
        .iter()
        .map(|block| block.root.clone())
        .collect()
}

/// A 64-block batch with envelopes and 4-group columns yields one `ImportBatch`.
/// Each item matches the export by root.
#[test]
fn full_batch_couples() {
    let (blocks, envelopes, columns, roots) = batch(BLOCKS);
    let coupled =
        couple::<E>(&blocks, &envelopes, &columns, &custody()).expect("the batch couples");
    assert_eq!(
        coupled.blocks.len(),
        BLOCKS as usize,
        "the batch holds each block"
    );
    assert_eq!(
        coupled.payload_envelopes.len(),
        BLOCKS as usize,
        "the batch holds each envelope"
    );
    let want_columns = BLOCKS as usize * CGC as usize;
    assert_eq!(
        coupled.data_columns.len(),
        want_columns,
        "the batch holds the custody columns of each block"
    );
    assert_eq!(
        roots_of(&coupled),
        roots.iter().map(|root| root.to_vec()).collect::<Vec<_>>(),
        "each block item matches the export by root"
    );
    for (envelope, root) in coupled.payload_envelopes.iter().zip(&roots) {
        let signed = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&envelope.ssz)
            .expect("the envelope SSZ");
        assert_eq!(
            signed.message.beacon_block_root, *root,
            "each envelope names the block of the same root"
        );
        assert_eq!(
            envelope.root,
            root.to_vec(),
            "each envelope item matches the export by root"
        );
    }
    let mut previous = None;
    for column in &coupled.data_columns {
        let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(&column.ssz).expect("the sidecar SSZ");
        assert!(
            roots.contains(&sidecar.beacon_block_root),
            "each column names a block of the batch"
        );
        let key = (sidecar.slot, sidecar.index);
        if let Some(previous) = previous {
            assert!(key > previous, "columns come in (slot, column_index) order");
        }
        previous = Some(key);
        assert_eq!(
            column.root,
            sidecar.beacon_block_root.to_vec(),
            "each column item matches the export by root"
        );
    }
    for item in &coupled.items {
        assert_eq!(
            item.da,
            DaFlag::Available,
            "a block with its custody columns is available"
        );
    }
}

/// A column whose block root is not in the batch is rejected.
#[test]
fn column_for_unknown_block_rejected() {
    let (blocks, envelopes, mut columns, _) = batch(2);
    let stranger = Root::repeat_byte(0x99);
    columns.push(column_of(START, stranger, 0));
    let err =
        couple::<E>(&blocks, &envelopes, &columns, &custody()).expect_err("the unknown column");
    assert_eq!(
        err,
        CouplingError::UnknownColumn { root: stranger },
        "a column of a block that is not in the batch is rejected"
    );
}

/// An envelope whose block root is not in the batch is rejected.
#[test]
fn envelope_for_unknown_block_rejected() {
    let (blocks, mut envelopes, columns, _) = batch(2);
    let stranger = Root::repeat_byte(0x98);
    envelopes.push(envelope_of(START, stranger));
    let err =
        couple::<E>(&blocks, &envelopes, &columns, &custody()).expect_err("the unknown envelope");
    assert_eq!(
        err,
        CouplingError::UnknownEnvelope { root: stranger },
        "an envelope of a block that is not in the batch is rejected"
    );
}

/// An envelope whose custody columns are missing is `DaPending`, never available.
/// The block still stays in the batch.
#[test]
fn missing_columns_marks_da_pending() {
    let (blocks, envelopes, _, roots) = batch(2);
    let coupled =
        couple::<E>(&blocks, &envelopes, &[], &custody()).expect("missing columns still couple");
    assert_eq!(
        coupled.blocks.len(),
        2,
        "the blocks still import when columns are missing"
    );
    assert_eq!(
        coupled.payload_envelopes.len(),
        2,
        "the envelopes stay with their blocks"
    );
    assert!(
        coupled.data_columns.is_empty(),
        "no column is invented for a missing sidecar"
    );
    for (item, root) in coupled.items.iter().zip(&roots) {
        assert_eq!(item.root, *root, "the item is keyed by the block root");
        assert_eq!(
            item.da,
            DaFlag::Pending,
            "the envelope item is DaPending, never available"
        );
        assert_ne!(
            item.da,
            DaFlag::Available,
            "missing columns never mark the envelope available"
        );
    }
}

/// A batch over the item or byte caps is split. No item is lost.
#[test]
fn over_cap_split() {
    let over_blocks = MAX_BATCH_BLOCKS as u64 + 1;
    let (blocks, envelopes, columns, roots) = batch(over_blocks);
    let coupled =
        couple::<E>(&blocks, &envelopes, &columns, &custody()).expect("the over-cap batch couples");
    let parts = split(&coupled);
    assert!(
        parts.len() >= 2,
        "a batch over the block cap is split, never truncated"
    );
    let mut seen_blocks = 0;
    let mut seen_envelopes = 0;
    let mut seen_columns = 0;
    let mut seen_roots = Vec::new();
    for part in &parts {
        assert!(
            part.blocks.len() <= MAX_BATCH_BLOCKS,
            "each split batch holds at most 128 blocks"
        );
        assert!(
            part.data_columns.len() <= MAX_BATCH_COLUMNS,
            "each split batch holds at most 16384 columns"
        );
        let column_bytes: usize = part
            .data_columns
            .iter()
            .map(|column| column.ssz.len())
            .sum();
        assert!(
            column_bytes <= MAX_KZG_MESSAGE_BYTES,
            "each split batch keeps its columns within one 8 MiB KZG message"
        );
        for block in &part.blocks {
            let bytes: usize = part
                .data_columns
                .iter()
                .filter(|column| column.slot == block.slot)
                .map(|column| column.ssz.len())
                .sum();
            assert!(
                bytes <= MAX_KZG_MESSAGE_BYTES,
                "each block's columns fit in one 8 MiB KZG message"
            );
        }
        seen_blocks += part.blocks.len();
        seen_envelopes += part.payload_envelopes.len();
        seen_columns += part.data_columns.len();
        seen_roots.extend(part.blocks.iter().map(|block| block.root.clone()));
    }
    assert_eq!(seen_blocks, blocks.len(), "no block is lost in the split");
    assert_eq!(
        seen_envelopes,
        envelopes.len(),
        "no envelope is lost in the split"
    );
    assert_eq!(
        seen_columns,
        columns.len(),
        "no column is lost in the split"
    );
    assert_eq!(
        seen_roots,
        roots.iter().map(|root| root.to_vec()).collect::<Vec<_>>(),
        "the split keeps each block root of the export"
    );

    let (blocks, envelopes, columns, _) = batch(2);
    let mut coupled =
        couple::<E>(&blocks, &envelopes, &columns, &custody()).expect("the byte-cap batch couples");
    for column in &mut coupled.data_columns {
        column.ssz = vec![0u8; MAX_KZG_MESSAGE_BYTES / 2 + 1];
    }
    let parts = split(&coupled);
    assert!(
        parts.len() >= 2,
        "a batch over the 8 MiB KZG cap is split, never truncated"
    );
    let kept: usize = parts.iter().map(|part| part.data_columns.len()).sum();
    assert_eq!(
        kept,
        coupled.data_columns.len(),
        "no column is lost when the byte cap splits"
    );
}

/// Columns are wanted only for a block whose bid has commitments, and only for custody.
#[test]
fn columns_only_for_blocks_with_commitments() {
    let indices = custody_indices(U256::from(NODE), CGC).expect("custody columns");
    assert_eq!(
        indices.len(),
        CGC as usize,
        "four custody groups give four columns"
    );
    let (mut blocks, _, _, _) = batch(1);
    let mut empty = gloas_block::<E>(START);
    empty
        .message
        .body
        .signed_execution_payload_bid
        .message
        .blob_kzg_commitments = Default::default();
    let root = empty.message.tree_hash_root();
    blocks[0] = Envelope {
        fork_digest: digest(),
        slot: START,
        root: root.to_vec(),
        ssz: empty.as_ssz_bytes(),
        payload_type: PayloadType::SignedBeaconBlock as i32,
        ..Default::default()
    };
    let envelope = envelope_of(START, root);
    let coupled =
        couple::<E>(&blocks, &[envelope], &[], &custody()).expect("a block with no blobs couples");
    assert_eq!(
        coupled.items[0].da,
        DaFlag::NotNeeded,
        "a block with no blob commitments needs no column"
    );
    let decoded = SignedBeaconBlock::<E>::from_ssz_bytes(&blocks[0].ssz).expect("the block SSZ");
    assert!(
        decoded
            .message
            .body
            .signed_execution_payload_bid
            .message
            .blob_kzg_commitments
            .is_empty(),
        "the fixture bid has no commitments"
    );
}

/// Three of four custody columns leave the item `DaPending`.
#[test]
fn partial_custody_columns_mark_da_pending() {
    let (blocks, envelopes, mut columns, roots) = batch(1);
    columns.pop();
    let coupled = couple::<E>(&blocks, &envelopes, &columns, &custody())
        .expect("a short custody set still couples");
    assert_eq!(
        coupled.items[0].root, roots[0],
        "the item is keyed by the block root"
    );
    assert_eq!(
        coupled.items[0].da,
        DaFlag::Pending,
        "three of four custody columns leave the item DaPending"
    );
    assert_ne!(
        coupled.items[0].da,
        DaFlag::Available,
        "a short custody set never marks the item available"
    );
}

/// A second sidecar with the same block root and column index is rejected.
#[test]
fn duplicate_column_rejected() {
    let (blocks, envelopes, mut columns, roots) = batch(1);
    columns.push(columns[0].clone());
    let err =
        couple::<E>(&blocks, &envelopes, &columns, &custody()).expect_err("the duplicate column");
    assert_eq!(
        err,
        CouplingError::DuplicateColumn { root: roots[0] },
        "a duplicate (root, index) pair is rejected"
    );
}

/// A column whose index is not in the custody set is rejected.
#[test]
fn non_custody_column_rejected() {
    let (blocks, envelopes, mut columns, _) = batch(1);
    let indices = custody();
    let stranger = (0..128)
        .find(|index| !indices.contains(index))
        .expect("a column index outside custody");
    let root = Root::from_slice(&blocks[0].root);
    columns.push(column_of(START, root, stranger));
    let err =
        couple::<E>(&blocks, &envelopes, &columns, &indices).expect_err("the non-custody column");
    assert_eq!(
        err,
        CouplingError::NonCustodyColumn { index: stranger },
        "a column index that is not in custody is rejected"
    );
}

/// A sidecar whose slot is not the slot of its block is rejected.
#[test]
fn sidecar_slot_mismatch_rejected() {
    let (blocks, envelopes, mut columns, roots) = batch(1);
    let index = custody()[0];
    columns[0] = column_of(START + 1, roots[0], index);
    let err = couple::<E>(&blocks, &envelopes, &columns, &custody())
        .expect_err("the sidecar slot mismatch");
    assert_eq!(
        err,
        CouplingError::SlotMismatch { root: roots[0] },
        "a sidecar slot that is not the block slot is rejected"
    );
}

/// A column envelope whose slot is not the sidecar slot is rejected.
#[test]
fn column_slot_mismatch_rejected() {
    let (blocks, envelopes, mut columns, roots) = batch(1);
    columns[0].slot = START + 1;
    let err = couple::<E>(&blocks, &envelopes, &columns, &custody())
        .expect_err("the column slot mismatch");
    assert_eq!(
        err,
        CouplingError::SlotMismatch { root: roots[0] },
        "a column slot that is not the sidecar slot is rejected"
    );
}

/// An envelope whose payload slot is not the slot of its block is rejected.
#[test]
fn envelope_slot_mismatch_rejected() {
    let (blocks, mut envelopes, columns, roots) = batch(1);
    let mut signed = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&envelopes[0].ssz)
        .expect("the envelope SSZ");
    signed.message.payload.slot_number = START + 1;
    envelopes[0].ssz = signed.as_ssz_bytes();
    envelopes[0].slot = START + 1;
    let err = couple::<E>(&blocks, &envelopes, &columns, &custody())
        .expect_err("the envelope slot mismatch");
    assert_eq!(
        err,
        CouplingError::SlotMismatch { root: roots[0] },
        "an envelope slot that is not the block slot is rejected"
    );
}

/// `split` keeps each column with the block of the same root.
#[test]
fn split_keeps_columns_with_their_block() {
    let over_blocks = MAX_BATCH_BLOCKS as u64 + 1;
    let (blocks, envelopes, columns, roots) = batch(over_blocks);
    let mut coupled =
        couple::<E>(&blocks, &envelopes, &columns, &custody()).expect("the over-cap batch couples");
    let first_root = roots[0].to_vec();
    let moved_slot = START + over_blocks - 1;
    for column in &mut coupled.data_columns {
        if column.root == first_root {
            column.slot = moved_slot;
        }
    }
    let parts = split(&coupled);
    assert!(
        parts.len() >= 2,
        "a batch over the block cap is split, never truncated"
    );
    let first = parts
        .iter()
        .find(|part| part.blocks.iter().any(|block| block.root == first_root))
        .expect("the first block stays in a split part");
    let kept = first
        .data_columns
        .iter()
        .filter(|column| column.root == first_root)
        .count();
    assert_eq!(
        kept, CGC as usize,
        "split keeps the columns of the first block by root"
    );
    let last = parts.last().expect("the last split part");
    let leaked = last
        .data_columns
        .iter()
        .filter(|column| column.root == first_root)
        .count();
    assert_eq!(
        leaked, 0,
        "split does not attach the first block columns to a later slot"
    );
}

/// A Fulu block couples with no envelope. An envelope that names that Fulu block is refused.
#[test]
fn a_fulu_block_couples_with_no_envelope() {
    let mut block = fulu_block::<E>(START);
    block.message.parent_root = Root::repeat_byte(START as u8);
    let root = block.message.tree_hash_root();
    let wire = Envelope {
        fork_digest: digest(),
        slot: START,
        root: root.to_vec(),
        ssz: block.as_ssz_bytes(),
        payload_type: PayloadType::SignedBeaconBlock as i32,
        ..Default::default()
    };
    let coupled = couple::<E>(std::slice::from_ref(&wire), &[], &[], &custody())
        .expect("a Fulu block couples with no envelope");
    assert_eq!(coupled.blocks.len(), 1, "the Fulu block stays in the batch");
    assert!(
        coupled.payload_envelopes.is_empty(),
        "a Fulu block has no payload envelope"
    );
    let envelope = envelope_of(START, root);
    let error = couple::<E>(&[wire], &[envelope], &[], &custody())
        .expect_err("an envelope on a Fulu block");
    assert!(
        matches!(error, CouplingError::UnknownEnvelope { root: named } if named == root),
        "{error:?}"
    );
}
