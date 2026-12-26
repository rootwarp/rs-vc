//! Imported blocks: `blocks` keyed by `slot ‖ root` and `block_index` from root to slot,
//! always written in one transaction; and the one parent walk every reader of them uses
//! ([`walk`]: cl-store's finalized ranges and by-slot reads, cl-chain's head ranges).

use std::{borrow::Cow, ops::ControlFlow};

use consensus_types::{forked::SignedBeaconBlock, EthSpec, ForkName, ForkSchedule};
use libmdbx::WriteFlags;

use crate::{
    keys::{decode_slot_root_key, slot_root_key, Root},
    tables::{BLOCKS, BLOCK_INDEX},
    txn::{ReadTxn, RwTxn},
    Error, Result,
};

/// `SignedBeaconBlock` SSZ in every fork: the 4-byte offset of `message`, always 100 (the
/// 96-byte signature is its only other field), then the message's `slot` (`u64` LE),
/// `proposer_index` (8) and `parent_root` (32).
const MESSAGE_OFFSET: u32 = 100;
const SLOT_AT: usize = MESSAGE_OFFSET as usize;
const PARENT_ROOT_AT: usize = SLOT_AT + 16;

/// Where an `ExecutionPayloadBid` has the offset of `blob_kzg_commitments`.
const BID_COMMITMENTS_AT: usize = 188;

/// The slot and parent root of a block's SSZ; `None` for bytes without that layout.
fn slot_and_parent(ssz: &[u8]) -> Option<(u64, Root)> {
    let offset = ssz.get(..4)?.try_into().ok().map(u32::from_le_bytes)?;
    let slot = ssz.get(SLOT_AT..SLOT_AT + 8)?.try_into().ok()?;
    let parent = ssz.get(PARENT_ROOT_AT..PARENT_ROOT_AT + 32)?.try_into().ok()?;
    (offset == MESSAGE_OFFSET).then(|| (u64::from_le_bytes(slot), parent))
}

/// A block as a read transaction holds it.
pub struct Stored<'t> {
    pub slot: u64,
    pub parent: Root,
    /// The `SignedBeaconBlock` SSZ, as stored.
    pub ssz: Cow<'t, [u8]>,
}

/// The block at `root`: its slot (`block_index`), SSZ (`blocks`) and parent root; `None` if it
/// has no index row. An index row without its block, or a block whose SSZ is not of that slot,
/// is [`Error::Corrupt`].
pub fn stored<'t, T: ReadTxn>(txn: &'t T, root: &Root) -> Result<Option<Stored<'t>>> {
    let index = txn.open_table(Some(BLOCK_INDEX))?;
    let Some(slot) = txn.get::<[u8; 8]>(&index, root)? else {
        return Ok(None);
    };
    let slot = u64::from_be_bytes(slot);
    let blocks = txn.open_table(Some(BLOCKS))?;
    let corrupt = Error::Corrupt { table: BLOCKS };
    let ssz = txn.get::<Cow<'t, [u8]>>(&blocks, &slot_root_key(slot, root))?.ok_or(corrupt)?;
    match slot_and_parent(&ssz) {
        Some((own, parent)) if own == slot => Ok(Some(Stored { slot, parent, ssz })),
        _ => Err(Error::Corrupt { table: BLOCKS }),
    }
}

/// Walks the parents down from `from` in `txn`, newest first: `visit` sees each stored block
/// `(slot, root, ssz)` until it breaks or fails, a block is below `low`, or a parent is not
/// stored. Each parent's slot must be below its child's, else [`Error::Corrupt`].
///
/// # Errors
///
/// The env's, as `E`, or `visit`'s.
pub fn walk<T: ReadTxn, E: From<Error>>(
    txn: &T,
    from: Root,
    low: u64,
    mut visit: impl FnMut(u64, Root, &[u8]) -> std::result::Result<ControlFlow<()>, E>,
) -> std::result::Result<(), E> {
    let mut next = Some(from);
    let mut above = None;
    while let Some(root) = next.take() {
        let Some(block) = stored(txn, &root)? else {
            break;
        };
        if above.is_some_and(|above| block.slot >= above) {
            return Err(Error::Corrupt { table: BLOCKS }.into());
        }
        if block.slot < low || visit(block.slot, root, &block.ssz)?.is_break() {
            break;
        }
        above = Some(block.slot);
        next = (block.slot > 0).then_some(block.parent);
    }
    Ok(())
}

/// Stores a signed block from its SSZ in `txn` and returns its `(slot, root)`.
///
/// The block is decoded with the fork of its own slot ([`SignedBeaconBlock::from_ssz_bytes_by_slot`]);
/// bytes that do not decode are [`Error::Block`] and write nothing. The key is the block's slot
/// and `hash_tree_root(block.message)`, both taken from the bytes: no caller names them. Writes
/// `blocks[slot ‖ root] = ssz` and `block_index[root] = slot BE`.
pub fn put<E: EthSpec>(
    txn: &RwTxn<'_>,
    schedule: &ForkSchedule,
    ssz: &[u8],
) -> Result<(u64, Root)> {
    let block =
        SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(ssz, schedule).map_err(Error::Block)?;
    let (slot, root) = (block.slot(), block.message_root().0);
    put_row(txn, slot, &root, ssz)?;
    Ok((slot, root))
}

/// The two rows of the block `ssz`, whose slot and root the caller computed from it.
pub(crate) fn put_row(txn: &RwTxn<'_>, slot: u64, root: &Root, ssz: &[u8]) -> Result<()> {
    let blocks = txn.open_table(Some(BLOCKS))?;
    txn.put(&blocks, slot_root_key(slot, root), ssz, WriteFlags::UPSERT)?;
    let index = txn.open_table(Some(BLOCK_INDEX))?;
    txn.put(&index, root, slot.to_be_bytes(), WriteFlags::UPSERT)?;
    Ok(())
}

/// The `block_hash` and the `parent_block_hash` of the bid in a Gloas signed block, read from its SSZ
/// with no decode. `None` for bytes without that layout. The caller knows the fork: a block of another
/// fork gives wrong hashes or `None`.
#[must_use]
pub fn bid_hashes(ssz: &[u8]) -> Option<(Root, Root)> {
    let (bid, _) = bid_at(ssz)?;
    let hash = |at: usize| ssz.get(at..at.checked_add(32)?)?.try_into().ok();
    // `parent_block_hash`, `parent_block_root`, `block_hash`.
    Some((hash(bid.checked_add(64)?)?, hash(bid)?))
}

/// Whether the bid in a Gloas signed block has blob commitments, read as [`bid_hashes`] does.
#[must_use]
pub fn bid_has_blobs(ssz: &[u8]) -> Option<bool> {
    let (bid, end) = bid_at(ssz)?;
    // The only list of the bid, so it ends with the bid.
    let commitments = bid.checked_add(offset(ssz, bid.checked_add(BID_COMMITMENTS_AT)?)?)?;
    Some(commitments < end)
}

/// The blob commitments of a stored Fulu or Gloas block.
///
/// A Fulu block keeps them on `body.blob_kzg_commitments`. A Gloas block keeps them on the
/// execution payload bid. `None` when the bytes are not a block of either fork.
#[must_use]
pub fn blob_commitments<E: EthSpec>(ssz: &[u8]) -> Option<Vec<[u8; 48]>> {
    let copy = |commitment: &[u8]| {
        let mut bytes = [0u8; 48];
        bytes.copy_from_slice(commitment);
        bytes
    };
    if let Ok(SignedBeaconBlock::Gloas(block)) =
        SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(ssz, ForkName::Gloas)
    {
        return Some(
            block
                .message
                .body
                .signed_execution_payload_bid
                .message
                .blob_kzg_commitments
                .iter()
                .map(|commitment| copy(commitment.as_ref()))
                .collect(),
        );
    }
    let SignedBeaconBlock::Fulu(block) =
        SignedBeaconBlock::<E>::from_ssz_bytes_for_fork(ssz, ForkName::Fulu).ok()?
    else {
        return None;
    };
    Some(
        block
            .message
            .body
            .blob_kzg_commitments
            .iter()
            .map(|commitment| copy(commitment.as_ref()))
            .collect(),
    )
}

/// Whether a stored Fulu or Gloas block has blob commitments.
#[must_use]
pub fn has_blobs<E: EthSpec>(ssz: &[u8]) -> Option<bool> {
    blob_commitments::<E>(ssz).map(|commitments| !commitments.is_empty())
}

/// The offset at `at` of `ssz`.
fn offset(ssz: &[u8], at: usize) -> Option<usize> {
    let bytes = ssz.get(at..at.checked_add(4)?)?.try_into().ok()?;
    usize::try_from(u32::from_le_bytes(bytes)).ok()
}

/// Where the bid in a Gloas signed block starts and ends.
fn bid_at(ssz: &[u8]) -> Option<(usize, usize)> {
    let offset = |at: usize| offset(ssz, at);
    // `slot`, `proposer_index`, two roots, then the offset of `body`: the last field.
    let message = offset(0)?;
    let body = message.checked_add(offset(message.checked_add(80)?)?)?;
    // `randao_reveal`, `eth1_data` and `graffiti`, then the offset of the first list, which is the
    // length of the fixed part. The offset of the bid is the third from the end of that part: the
    // size of the sync aggregate before it is one of the preset.
    let fixed = offset(body.checked_add(200)?)?;
    let signed = body.checked_add(offset(body.checked_add(fixed.checked_sub(12)?)?)?)?;
    let bid = signed.checked_add(offset(signed)?)?;
    // The bid is the last field of the signed bid, which ends where the next field of the body starts.
    let end = body.checked_add(offset(body.checked_add(fixed.checked_sub(8)?)?)?)?;
    Some((bid, end))
}

/// Fills `block_index` from the keys of every `blocks` row: the upgrade to schema 2, in the
/// transaction that creates the table. No `blocks` row is read beyond its key or rewritten.
pub(crate) fn fill_index(txn: &RwTxn<'_>) -> Result<()> {
    let blocks = txn.open_table(Some(BLOCKS))?;
    let index = txn.open_table(Some(BLOCK_INDEX))?;
    for row in txn.cursor(&blocks)?.iter::<Vec<u8>, ()>() {
        let (key, ()) = row?;
        let (slot, root) = decode_slot_root_key(&key).ok_or(Error::Corrupt { table: BLOCKS })?;
        txn.put(&index, root, slot.to_be_bytes(), WriteFlags::UPSERT)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        env::{self, WriterEnv, WriterOptions, MIN_MAX_SIZE},
        keys::decode_slot_root_key,
        testkit::{fulu_block, fulu_block_ssz, message_root, schedule, E},
    };
    use consensus_types::ForkSchedule;
    use network_config::ScheduledFork;
    use proptest::prelude::*;
    use ssz::Encode;
    use std::collections::{BTreeMap, BTreeSet};
    use tree_hash::TreeHash;

    fn writer() -> (tempfile::TempDir, WriterEnv) {
        let dir = tempfile::tempdir().unwrap();
        let writer =
            env::open_writer(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap();
        (dir, writer)
    }

    fn rows(writer: &WriterEnv, table: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        let txn = writer.env().begin_ro_txn().unwrap();
        let handle = txn.open_table(Some(table)).unwrap();
        txn.cursor(&handle).unwrap().iter::<Vec<u8>, Vec<u8>>().map(Result::unwrap).collect()
    }

    /// `blocks` as `(slot, root) → ssz`, `block_index` as `root → slot`.
    #[allow(clippy::type_complexity)]
    fn tables(writer: &WriterEnv) -> (BTreeMap<(u64, Root), Vec<u8>>, BTreeMap<Root, u64>) {
        let blocks = rows(writer, BLOCKS)
            .into_iter()
            .map(|(k, v)| (decode_slot_root_key(&k).unwrap(), v))
            .collect();
        let index = rows(writer, BLOCK_INDEX)
            .into_iter()
            .map(|(k, v)| {
                (
                    Root::try_from(k.as_slice()).unwrap(),
                    u64::from_be_bytes(v.as_slice().try_into().unwrap()),
                )
            })
            .collect();
        (blocks, index)
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

        /// C3: `block_index` is written in the same txn as `blocks` and always agrees with it:
        /// one index row per block, root → slot BE, and nothing from a txn that did not commit.
        #[test]
        fn index_matches_blocks(
            puts in prop::collection::vec((0u64..64, any::<u64>(), any::<bool>()), 1..16),
            commit_every in 1usize..5,
        ) {
            let (_dir, writer) = writer();
            let schedule = schedule();
            let mut want = BTreeMap::new();
            let mut parent = [0; 32];
            let mut txn = Some(writer.begin_rw_txn().unwrap());
            let mut pending = BTreeMap::new();
            for (i, (slot, salt, aborted)) in puts.iter().enumerate() {
                let (ssz, root) = fulu_block_ssz(*slot, parent, *salt);
                let open = txn.get_or_insert_with(|| writer.begin_rw_txn().unwrap());
                prop_assert_eq!(put::<E>(open, &schedule, &ssz).unwrap(), (*slot, root));
                // The same block again is the same two rows.
                prop_assert_eq!(put::<E>(open, &schedule, &ssz).unwrap(), (*slot, root));
                pending.insert((*slot, root), ssz);
                parent = root;
                if (i + 1) % commit_every == 0 || i + 1 == puts.len() {
                    let open = txn.take().unwrap();
                    if *aborted {
                        drop(open);
                    } else {
                        // Raw: blocks with no stamp, which `txn::commit` refuses
                        // (`Error::CarryBeforeFirstStamp`). Only the two tables are under test.
                        open.into_raw().commit().unwrap();
                        want.append(&mut pending);
                    }
                    pending.clear();
                }
            }
            let (blocks, index) = tables(&writer);
            prop_assert_eq!(&blocks, &want);
            let want_index: BTreeMap<Root, u64> =
                want.keys().map(|(slot, root)| (*root, *slot)).collect();
            prop_assert_eq!(index, want_index);
        }
    }

    /// V3: the key is the block's own slot and `hash_tree_root(block.message)`, computed from
    /// the SSZ (the API takes nothing else); bytes that do not decode as a block of their
    /// slot's fork write nothing.
    #[test]
    fn key_is_computed_root() {
        // kat_exempt: the key is the message root of a block built in the test, not a spec container root
        let (_dir, writer) = writer();
        let block = fulu_block(12, [1; 32], 3);
        let ssz = block.as_ssz_bytes();
        let root = message_root(&block);
        assert_ne!(root, block.tree_hash_root().0, "not the signed container's root");

        let txn = writer.begin_rw_txn().unwrap();
        assert_eq!(put::<E>(&txn, &schedule(), &ssz).unwrap(), (12, root));
        // The same message at another slot is another block, under its own root.
        let mut moved = block.clone();
        moved.message.slot = 13;
        let moved_root = message_root(&moved);
        assert_ne!(moved_root, root);
        assert_eq!(put::<E>(&txn, &schedule(), &moved.as_ssz_bytes()).unwrap(), (13, moved_root));
        // Not a block; a block before Fulu (Fulu at epoch 10 here, slot 12 is epoch 1).
        let late_fulu = ForkSchedule::new(
            ScheduledFork { version: [6, 0, 0, 1], epoch: 10 },
            ScheduledFork { version: [7, 0, 0, 1], epoch: 20 },
        )
        .unwrap();
        for (bytes, schedule) in [
            (&ssz[..ssz.len() - 1], schedule()),
            (&[0u8; 7][..], schedule()),
            (&ssz[..], late_fulu),
        ] {
            let err = put::<E>(&txn, &schedule, bytes).unwrap_err();
            assert!(matches!(err, Error::Block(_)), "{err:?}");
        }
        // Raw: blocks with no stamp, which `txn::commit` refuses (`Error::CarryBeforeFirstStamp`).
        txn.into_raw().commit().unwrap();

        let (blocks, index) = tables(&writer);
        assert_eq!(
            blocks,
            BTreeMap::from([((12, root), ssz), ((13, moved_root), moved.as_ssz_bytes())])
        );
        assert_eq!(index, BTreeMap::from([(root, 12), (moved_root, 13)]));
        assert_eq!(
            blocks.keys().map(|k| k.1).collect::<BTreeSet<_>>(),
            index.keys().copied().collect()
        );
    }

    fn gloas_ssz(blobs: usize) -> Vec<u8> {
        let block = consensus_types::gloas::SignedBeaconBlock::<E> {
            message: consensus_types::gloas::BeaconBlock {
                slot: 32,
                proposer_index: 1,
                parent_root: [1; 32].into(),
                state_root: [2; 32].into(),
                body: consensus_types::gloas::BeaconBlockBody {
                    randao_reveal: [0x11; 96],
                    eth1_data: consensus_types::gloas::Eth1Data {
                        deposit_root: [4; 32].into(),
                        deposit_count: 5,
                        block_hash: [6; 32].into(),
                    },
                    graffiti: [0x20; 32].into(),
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                    sync_aggregate: consensus_types::gloas::SyncAggregate {
                        sync_committee_bits: ssz_types::BitVector::new(),
                        sync_committee_signature: [0xc0; 96],
                    },
                    bls_to_execution_changes: Default::default(),
                    signed_execution_payload_bid:
                        consensus_types::gloas::SignedExecutionPayloadBid {
                            message: consensus_types::gloas::ExecutionPayloadBid {
                                parent_block_hash: [0x30; 32].into(),
                                parent_block_root: [0x31; 32].into(),
                                block_hash: [0x32; 32].into(),
                                prev_randao: [0x33; 32].into(),
                                fee_recipient: alloy_primitives::Address::repeat_byte(0x34),
                                gas_limit: 35,
                                builder_index: 36,
                                slot: 32,
                                value: 37,
                                execution_payment: 38,
                                blob_kzg_commitments: vec![[0xc0; 48]; blobs].try_into().unwrap(),
                                execution_requests_root: [0x39; 32].into(),
                            },
                            signature: [0x22; 96],
                        },
                    payload_attestations: Default::default(),
                    parent_execution_requests: consensus_types::gloas::ExecutionRequests {
                        deposits: Default::default(),
                        withdrawals: Default::default(),
                        consolidations: Default::default(),
                        builder_deposits: Default::default(),
                        builder_exits: Default::default(),
                    },
                },
            },
            signature: [0x22; 96],
        };
        block.as_ssz_bytes()
    }

    /// A Fulu block reports the commitments on its body, and a Gloas block those of its bid.
    #[test]
    fn blob_commitments_cover_fulu_and_gloas_blocks() {
        let mut fulu = fulu_block(12, [1; 32], 3);
        fulu.message.body.blob_kzg_commitments = vec![[0xab; 48]].try_into().unwrap();
        let fulu_ssz = fulu.as_ssz_bytes();
        assert_eq!(
            blob_commitments::<E>(&fulu_ssz),
            Some(vec![[0xab; 48]]),
            "a Fulu block keeps blob commitments on the body"
        );
        assert_eq!(
            has_blobs::<E>(&fulu_ssz),
            Some(true),
            "a Fulu block with commitments has blobs"
        );

        let empty = fulu_block(12, [1; 32], 3).as_ssz_bytes();
        assert_eq!(
            blob_commitments::<E>(&empty),
            Some(Vec::new()),
            "a Fulu block with no commitments has an empty list"
        );
        assert_eq!(
            has_blobs::<E>(&empty),
            Some(false),
            "a Fulu block with no commitments has no blobs"
        );

        let gloas = gloas_ssz(1);
        assert_eq!(
            blob_commitments::<E>(&gloas),
            Some(vec![[0xc0; 48]]),
            "a Gloas block keeps blob commitments on the bid"
        );
        assert_eq!(has_blobs::<E>(&gloas), Some(true));
        assert_eq!(has_blobs::<E>(&gloas_ssz(0)), Some(false));
        assert_eq!(blob_commitments::<E>(&fulu_ssz[..20]), None, "truncated bytes are not a block");
        assert_eq!(has_blobs::<E>(&[0u8; 7]), None);
    }
}
