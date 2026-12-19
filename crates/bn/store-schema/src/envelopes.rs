//! Execution payload envelopes: `envelopes` keyed by `slot ‖ block root` ([`slot_root_key`]), the
//! key of the block in `blocks`.
//!
//! cl-chain writes a row once the payload of its block is verified. So a row says that the payload
//! of that block was imported, and not that the block is on the canonical chain, nor that the next
//! block of that chain builds on the payload. The bid of the next block says that. A FULL block can
//! have no row: the disk budget can refuse it. A reader that serves a chain must stop at such a
//! block, and must not pass it by as one without a payload.

use std::borrow::Cow;

use libmdbx::WriteFlags;

use crate::{
    keys::{slot_root_key, Root},
    tables::{BLOCK_INDEX, ENVELOPES},
    txn::{ReadTxn, RwTxn},
    Error, Result,
};

/// `SignedExecutionPayloadEnvelope` SSZ: the 4-byte offset of `message`, always 100 (the 96-byte
/// signature is its only other field), then the fixed part of the message: the offset of
/// `payload`, the offset of `execution_requests`, `builder_index` (8), `beacon_block_root` (32)
/// and `parent_beacon_block_root` (32).
const MESSAGE_AT: usize = 100;
const PAYLOAD_OFFSET: usize = 4 + 4 + 8 + 32 + 32;
const BLOCK_ROOT_AT: usize = MESSAGE_AT + 4 + 4 + 8;
/// `slot_number` is the last field of the fixed part of `ExecutionPayload`, which has the same
/// size in each preset.
const SLOT_AT: usize = MESSAGE_AT + PAYLOAD_OFFSET + 532;

/// An envelope as a read transaction holds it.
pub struct Stored<'t> {
    /// The slot of its block.
    pub slot: u64,
    /// The `SignedExecutionPayloadEnvelope` SSZ, as stored.
    pub ssz: Cow<'t, [u8]>,
}

/// `payload.slot_number` and `beacon_block_root` of the SSZ of an envelope; `None` for bytes
/// without that layout.
#[must_use]
pub fn slot_and_root(ssz: &[u8]) -> Option<(u64, Root)> {
    let offset = |at: usize| {
        let bytes = ssz.get(at..at + 4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(bytes)).ok()
    };
    if offset(0)? != MESSAGE_AT || offset(MESSAGE_AT)? != PAYLOAD_OFFSET {
        return None;
    }
    let root = ssz.get(BLOCK_ROOT_AT..BLOCK_ROOT_AT + 32)?.try_into().ok()?;
    let slot = ssz.get(SLOT_AT..SLOT_AT + 8)?.try_into().ok()?;
    Some((u64::from_le_bytes(slot), root))
}

/// The slot of the block `root` in `block_index`.
fn block_slot(txn: &impl ReadTxn, root: &Root) -> Result<Option<u64>> {
    let index = txn.open_table(Some(BLOCK_INDEX))?;
    Ok(txn.get::<[u8; 8]>(&index, root)?.map(u64::from_be_bytes))
}

/// Stores the envelope `ssz` in `txn` and returns its `(slot, block root)`, both from the bytes: no
/// caller names them. It replaces a row of the same block.
///
/// # Errors
///
/// [`Error::Envelope`] for bytes without the layout of an envelope, or whose block is not stored at
/// that slot. Nothing is written then.
pub fn put(txn: &RwTxn<'_>, ssz: &[u8]) -> Result<(u64, Root)> {
    let (slot, root) = slot_and_root(ssz).ok_or(Error::Envelope("not the SSZ of an envelope"))?;
    if block_slot(txn, &root)? != Some(slot) {
        return Err(Error::Envelope("its block is not stored at its slot"));
    }
    let table = txn.open_table(Some(ENVELOPES))?;
    txn.put(&table, slot_root_key(slot, &root), ssz, WriteFlags::UPSERT)?;
    Ok((slot, root))
}

/// The envelope of the block `root`; `None` if the block or its envelope is not stored. A row that
/// is not the envelope of its key is [`Error::Corrupt`].
pub fn stored<'t, T: ReadTxn>(txn: &'t T, root: &Root) -> Result<Option<Stored<'t>>> {
    let Some(slot) = block_slot(txn, root)? else {
        return Ok(None);
    };
    let table = txn.open_table(Some(ENVELOPES))?;
    let Some(ssz) = txn.get::<Cow<'t, [u8]>>(&table, &slot_root_key(slot, root))? else {
        return Ok(None);
    };
    if slot_and_root(&ssz) != Some((slot, *root)) {
        return Err(Error::Corrupt { table: ENVELOPES });
    }
    Ok(Some(Stored { slot, ssz }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blocks,
        env::{self, WriterEnv, WriterOptions, MIN_MAX_SIZE},
        testkit::{envelope, fulu_block_ssz, schedule, E},
        txn,
    };
    use consensus_types::{EthSpec, Mainnet, Minimal};
    use ssz::Encode;

    fn writer() -> (tempfile::TempDir, WriterEnv) {
        let dir = tempfile::tempdir().unwrap();
        let writer =
            env::open_writer(dir.path(), WriterOptions { max_size: MIN_MAX_SIZE }).unwrap();
        (dir, writer)
    }

    fn check_layout<P: EthSpec>() {
        for (slot, transactions) in [(0, 0), (0x0102_0304_0506_0708, 3)] {
            let root = std::array::from_fn(|i| i as u8);
            let ssz = envelope::<P>(slot, root, transactions).as_ssz_bytes();
            assert_eq!(slot_and_root(&ssz), Some((slot, root)));
            assert_eq!(slot_and_root(&ssz[..SLOT_AT + 7]), None, "cut before its slot ends");
            for at in [0, MESSAGE_AT] {
                let mut other = ssz.clone();
                other[at] ^= 1;
                assert_eq!(slot_and_root(&other), None, "another offset at {at}");
            }
        }
    }

    #[test]
    fn the_slot_and_the_block_come_from_the_bytes_in_each_preset() {
        check_layout::<Minimal>();
        check_layout::<Mainnet>();
    }

    #[test]
    fn an_envelope_reads_back_by_its_block() {
        let (_dir, writer) = writer();
        let txn = txn::begin(&writer).unwrap();
        let (block, root) = fulu_block_ssz(7, [1; 32], 0);
        blocks::put::<E>(&txn, &schedule(), &block).unwrap();
        assert!(stored(&txn, &root).unwrap().is_none(), "a block with no envelope");
        for transactions in [1, 2] {
            let ssz = envelope::<E>(7, root, transactions).as_ssz_bytes();
            assert_eq!(put(&txn, &ssz).unwrap(), (7, root));
            let read = stored(&txn, &root).unwrap().unwrap();
            assert_eq!((read.slot, &*read.ssz), (7, &ssz[..]), "the last one written");
        }
        assert!(stored(&txn, &[9; 32]).unwrap().is_none(), "an unknown block");
    }

    #[test]
    fn an_envelope_of_no_stored_block_is_refused() {
        let (_dir, writer) = writer();
        let txn = txn::begin(&writer).unwrap();
        let (block, root) = fulu_block_ssz(7, [1; 32], 0);
        blocks::put::<E>(&txn, &schedule(), &block).unwrap();
        for (slot, of) in [(7, [9; 32]), (8, root)] {
            let refused = put(&txn, &envelope::<E>(slot, of, 0).as_ssz_bytes());
            assert!(matches!(refused, Err(Error::Envelope(_))), "{refused:?}");
        }
        assert!(matches!(put(&txn, &[0; 700]), Err(Error::Envelope(_))));
        let table = txn.open_table(Some(ENVELOPES)).unwrap();
        assert!(txn.cursor(&table).unwrap().first::<(), ()>().unwrap().is_none());
    }

    #[test]
    fn a_row_of_another_block_is_corrupt() {
        let (_dir, writer) = writer();
        let txn = txn::begin(&writer).unwrap();
        let (block, root) = fulu_block_ssz(7, [1; 32], 0);
        blocks::put::<E>(&txn, &schedule(), &block).unwrap();
        let table = txn.open_table(Some(ENVELOPES)).unwrap();
        let other = envelope::<E>(7, [9; 32], 0).as_ssz_bytes();
        txn.put(&table, slot_root_key(7, &root), other, WriteFlags::UPSERT).unwrap();
        assert!(matches!(stored(&txn, &root), Err(Error::Corrupt { table: ENVELOPES })));
    }
}
