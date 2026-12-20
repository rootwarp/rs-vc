//! The blocks below the anchor: how the stored finalized chain grows down.
//!
//! - [`start`] marks the anchor as the lowest block ([`OLDEST_SLOT_KEY`]), in the transaction that
//!   stores it.
//! - [`extend`] stores blocks below the lowest one, newest first. Each one must be the parent of the
//!   one above it. Its rows, its row in the finalized slot index and the new oldest slot are in one
//!   transaction, so the blocks from the oldest slot up have no gap, also after a crash.
//! - [`adopt`] writes that row into an env that was made before it, when the writer opens the env.
//! - [`crate::finalized::indexed_from`] is never below the lowest stored block, with the row or without
//!   it: no reader takes the slots below for empty ones.
//! - [`BACKFILL_COMPLETE_KEY`] says that the blocks of the serve window are all there. A stored block
//!   at or below the first slot of the window proves it, and nothing else does.

use consensus_types::{codec::DecodeError, forked::SignedBeaconBlock, EthSpec, ForkSchedule};
use libmdbx::WriteFlags;

use crate::{
    blocks,
    env::WriterEnv,
    finalized,
    keys::{Root, BACKFILL_COMPLETE_KEY, OLDEST_SLOT_KEY},
    tables::{BLOCKS, FINALIZED_SLOTS, META},
    txn::{self, ReadTxn, RwTxn, Update},
    Error, Result,
};

/// A decoded block whose root is computed from its bytes. Nobody else names its root, so [`extend`]
/// neither decodes nor hashes in its write transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashedBlock {
    slot: u64,
    root: Root,
    parent: Root,
    proposer_index: u64,
    signature: [u8; 96],
    ssz: Vec<u8>,
}

impl HashedBlock {
    /// Decodes `ssz` with the fork of its own slot and computes the root of its message.
    ///
    /// # Errors
    ///
    /// The bytes are no block of that fork.
    pub fn decode<E: EthSpec>(
        ssz: Vec<u8>,
        schedule: &ForkSchedule,
    ) -> std::result::Result<Self, DecodeError> {
        let block = SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(&ssz, schedule)?;
        let root = block.message_root().0;
        let (parent, proposer_index, signature) = match &block {
            SignedBeaconBlock::Fulu(b) => {
                (b.message.parent_root, b.message.proposer_index, b.signature)
            }
            SignedBeaconBlock::Gloas(b) => {
                (b.message.parent_root, b.message.proposer_index, b.signature)
            }
        };
        Ok(Self { slot: block.slot(), root, parent: parent.0, proposer_index, signature, ssz })
    }

    /// `message.slot`.
    #[must_use]
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// `hash_tree_root(message)`.
    #[must_use]
    pub fn root(&self) -> Root {
        self.root
    }

    /// `message.proposer_index`.
    #[must_use]
    pub fn proposer_index(&self) -> u64 {
        self.proposer_index
    }

    /// The signature of the proposer. The root does not commit to it.
    #[must_use]
    pub fn signature(&self) -> &[u8; 96] {
        &self.signature
    }

    /// The `SignedBeaconBlock` SSZ.
    #[must_use]
    pub fn ssz(&self) -> &[u8] {
        &self.ssz
    }
}

/// The lowest block of the stored finalized chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lowest {
    /// Its slot.
    pub slot: u64,
    /// Its `parent_root`: the root of the next block down.
    pub parent: Root,
}

/// How a block stands to the stored finalized chain ([`Walk::step`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// The chain has it.
    Stored,
    /// It is the next block down, and now the lowest one.
    Next,
    /// Neither: nothing says that it is on the chain, or it is not in its place.
    Unlinked,
}

/// A walk down a list of blocks, newest first, from the stored finalized chain.
///
/// The first block is one that the chain has, or the next one down. Each later one is the parent of
/// the block before it in the list, also where the chain has both. So a gap, a block that comes twice
/// and another order end the walk.
#[derive(Clone, Copy, Debug)]
pub struct Walk {
    lowest: Lowest,
    /// The block before, by what it says of its parent.
    above: Option<Lowest>,
}

impl Walk {
    /// From the chain whose lowest block is `lowest`.
    #[must_use]
    pub fn new(lowest: Lowest) -> Self {
        Self { lowest, above: None }
    }

    /// Takes `block`. Nothing changes if it is [`Link::Unlinked`].
    pub fn step(&mut self, txn: &impl ReadTxn, block: &HashedBlock) -> Result<Link> {
        let follows = |above: Lowest| block.root == above.parent && block.slot < above.slot;
        if !self.above.is_none_or(follows) {
            return Ok(Link::Unlinked);
        }
        let this = Lowest { slot: block.slot, parent: block.parent };
        if block.slot >= self.lowest.slot {
            if finalized::root_at(txn, block.slot)? != Some(block.root) {
                return Ok(Link::Unlinked);
            }
            self.above = Some(this);
            return Ok(Link::Stored);
        }
        if block.root != self.lowest.parent {
            return Ok(Link::Unlinked);
        }
        (self.lowest, self.above) = (this, Some(this));
        Ok(Link::Next)
    }
}

/// The row of [`OLDEST_SLOT_KEY`].
pub fn oldest_slot(txn: &impl ReadTxn) -> Result<Option<u64>> {
    slot_row(txn, OLDEST_SLOT_KEY)
}

/// The row of [`BACKFILL_COMPLETE_KEY`]: the first slot of the serve window at the time it was
/// complete.
pub fn complete_from(txn: &impl ReadTxn) -> Result<Option<u64>> {
    slot_row(txn, BACKFILL_COMPLETE_KEY)
}

/// The lowest block of the stored finalized chain: the one at [`oldest_slot`], or without that row
/// the first one of the finalized slot index. `None` before the first stamp.
///
/// # Errors
///
/// The env's; [`Error::Corrupt`] if that block is not in the index or not stored.
pub fn lowest(txn: &impl ReadTxn) -> Result<Option<Lowest>> {
    let from = match oldest_slot(txn)? {
        Some(slot) => Some(slot),
        None => finalized::indexed_from(txn)?,
    };
    let Some(from) = from else {
        return Ok(None);
    };
    let table = txn.open_table(Some(FINALIZED_SLOTS))?;
    let row = txn.cursor(&table)?.set_range::<[u8; 8], Root>(&from.to_be_bytes())?;
    let (slot, root) = row.ok_or(Error::Corrupt { table: FINALIZED_SLOTS })?;
    let block = blocks::stored(txn, &root)?.ok_or(Error::Corrupt { table: BLOCKS })?;
    Ok(Some(Lowest { slot: u64::from_be_bytes(slot), parent: block.parent }))
}

/// Marks the anchor at `slot` as the lowest block, in the transaction `txn` that stores it, before its
/// commit. What an earlier anchor left below it goes: the rows of the index, and the window flag.
/// Genesis has nothing below it, so its window is complete.
pub fn start(txn: &RwTxn<'_>, slot: u64) -> Result<()> {
    finalized::clear(txn, 0, slot)?;
    put_slot(txn, OLDEST_SLOT_KEY, slot)?;
    if slot == 0 {
        return put_slot(txn, BACKFILL_COMPLETE_KEY, 0);
    }
    let meta = txn.open_table(Some(META))?;
    txn.del(&meta, BACKFILL_COMPLETE_KEY, None)?;
    Ok(())
}

/// Writes [`OLDEST_SLOT_KEY`] into an env with an anchor and without the row, in a transaction of its
/// own: the lowest stored block. The caller does it when it opens the env. Returns whether it wrote.
/// An env whose index does not go down to that block yet stays as it is.
///
/// # Errors
///
/// The env's, and those of [`lowest`].
pub fn adopt(env: &WriterEnv) -> Result<bool> {
    {
        let txn = env.begin_ro_txn()?;
        if oldest_slot(&txn)?.is_some() || finalized::from_row(&txn)? != Some(0) {
            return Ok(false);
        }
    }
    let txn = txn::begin(env)?;
    let Some(lowest) = lowest(&txn)? else {
        return Ok(false);
    };
    put_slot(&txn, OLDEST_SLOT_KEY, lowest.slot)?;
    if lowest.slot == 0 {
        put_slot(&txn, BACKFILL_COMPLETE_KEY, 0)?;
    }
    txn::commit(txn, Update::Carry)?;
    Ok(true)
}

/// Stores `blocks`, newest first, below the lowest block in `txn`. They are in the order of [`Walk`],
/// and one that the chain has already is skipped. It sets [`BACKFILL_COMPLETE_KEY`] if it is not set, and
/// the lowest block is then at `window_start` or below. Returns whether it wrote a row: if not, drop
/// `txn`.
///
/// # Errors
///
/// The env's; [`Error::Unlinked`] for a block that [`Walk`] does not take, and
/// [`Error::CarryBeforeFirstStamp`] before the first stamp. Drop `txn` then.
pub fn extend(txn: &RwTxn<'_>, blocks: &[HashedBlock], window_start: u64) -> Result<bool> {
    let mut walk = Walk::new(lowest(txn)?.ok_or(Error::CarryBeforeFirstStamp)?);
    let mut wrote = false;
    for block in blocks {
        match walk.step(txn, block)? {
            Link::Stored => continue,
            Link::Unlinked => {
                return Err(Error::Unlinked { slot: block.slot, root: block.root });
            }
            Link::Next => {}
        }
        blocks::put_row(txn, block.slot, &block.root, &block.ssz)?;
        finalized::put(txn, (block.slot, block.root))?;
        wrote = true;
    }
    let oldest = walk.lowest.slot;
    let complete = oldest <= window_start && complete_from(txn)?.is_none();
    if wrote || complete {
        put_slot(txn, OLDEST_SLOT_KEY, oldest)?;
    }
    if complete {
        put_slot(txn, BACKFILL_COMPLETE_KEY, window_start)?;
    }
    Ok(wrote || complete)
}

fn slot_row(txn: &impl ReadTxn, key: &[u8]) -> Result<Option<u64>> {
    let meta = txn.open_table(Some(META))?;
    Ok(txn.get::<[u8; 8]>(&meta, key)?.map(u64::from_be_bytes))
}

fn put_slot(txn: &RwTxn<'_>, key: &[u8], slot: u64) -> Result<()> {
    let meta = txn.open_table(Some(META))?;
    txn.put(&meta, key, slot.to_be_bytes(), WriteFlags::UPSERT)?;
    Ok(())
}
