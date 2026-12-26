//! Finalized ranges: blocks of a slot range at or below the stamp's finalized slot, and
//! columns of a slot range at or below the column env's finalized-slot watermark. Each is one
//! read transaction under the call's deadline. For the blocks, that one reads the index rows only
//! ([`Reader::finalized_rows`]). Each block is then read in a transaction of its own
//! ([`Reader::finalized_block`]), so an answer does not hold the 128 blocks of a range: a finalized
//! block does not change, and nothing deletes it.
//!
//! The blocks are the stamp's finalized chain, found in the finalized slot index that cl-chain
//! writes with the stamp that finalizes them ([`store_schema::finalized`]): a fork block the
//! writer still holds at a finalized slot is never served. A range costs one seek and a row per
//! block, at any depth below the finalized slot. One that starts below the index's floor (what
//! the index does not cover, and each slot below the lowest stored block) is
//! [`ReadError::BelowFloor`], unread.
//!
//! By root ([`Reader::blocks_by_root`], `GetBlocksByRoot`): a point lookup per root in
//! `block_index` and one in the index, in one read transaction; only a finalized block is
//! served, and it is read as a block of a range is.

use std::{collections::BTreeSet, ops::ControlFlow};

use cl_chain_columns::{claim_from, BlockLink, RangeBudget, Snapshot};

use crate::reader::{Block, Deadline, ReadError, Reader, Root, Stamped};

/// `MAX_REQUEST_DATA_COLUMN_SIDECARS` (`fulu/p2p-interface.md`).
pub(crate) const MAX_COLUMN_SIDECARS: u64 = 16_384;

/// SSZ bytes one finalized column answer holds: 8 MiB, the same bound cl-chain uses for one
/// answer. A later block that would pass it is cut whole.
pub(crate) const COLUMN_ANSWER_BYTES: usize = 8 << 20;

/// Sidecars one finalized column answer holds: 756, the same bound cl-chain uses for one answer.
pub(crate) const COLUMN_ANSWER_SIDECARS: usize = 756;

/// One finalized column sidecar, SSZ as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedColumn {
    /// Its block's slot.
    pub slot: u64,
    /// Its block's root.
    pub block_root: [u8; 32],
    /// Its column index.
    pub index: u64,
    /// Its SSZ, as stored.
    pub ssz: Vec<u8>,
}

/// Where the finalized slot index has a block of the stamp's finalized chain
/// ([`Reader::finalized_rows`], [`Reader::blocks_by_root`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizedRow {
    pub(crate) slot: u64,
    pub(crate) root: Root,
}

/// What the store holds at one requested root ([`Reader::blocks_by_root`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtRoot {
    /// A block that the stamp finalizes. [`Reader::finalized_block`] reads it.
    Finalized(FinalizedRow),
    /// A block above the stamp's finalized slot: not served.
    Unfinalized,
    /// No block, or one off the finalized chain at or below the finalized slot.
    Missing,
}

impl Reader {
    /// The rows of the canonical blocks with a slot in `start..start + count` and at or below the
    /// stamp's finalized slot, ascending; skipped slots have none. No block is copied.
    ///
    /// # Errors
    ///
    /// [`ReadError`]: [`ReadError::BelowFloor`] for a range that starts below the floor of
    /// the finalized slot index, before any block is read.
    pub fn finalized_rows(
        &self,
        start: u64,
        count: u64,
        deadline: &Deadline,
    ) -> Result<Stamped<Vec<FinalizedRow>>, ReadError> {
        self.read(deadline, |snap, stamp| {
            let end = start
                .saturating_add(count)
                .min(stamp.finalized_slot.saturating_add(1));
            let mut rows = Vec::new();
            if start < end {
                if !snap.indexed(start)? {
                    return Err(ReadError::BelowFloor);
                }
                snap.finalized_range(start, end, |slot, root, _| {
                    rows.push(FinalizedRow { slot, root });
                    Ok(ControlFlow::Continue(()))
                })?;
            }
            Ok(rows)
        })
    }

    /// The block of `row`, in a read transaction of its own.
    ///
    /// # Errors
    ///
    /// [`ReadError`]: [`ReadError::Internal`] if the block is not stored.
    pub fn finalized_block(
        &self,
        row: FinalizedRow,
        deadline: &Deadline,
    ) -> Result<Block, ReadError> {
        self.view(deadline, |snap| {
            let stored = snap.stored(&row.root)?.ok_or(ReadError::Internal)?;
            Ok(Block {
                slot: stored.slot,
                root: row.root,
                ssz: stored.ssz.into_owned(),
                finalized: true,
            })
        })
    }

    /// What the stamp's snapshot holds at each of `roots`, in order: a block at or below the
    /// stamp's finalized slot is served only if it is the index's block at its slot (below the
    /// index's floor: not proven, [`AtRoot::Missing`]). No block is copied.
    ///
    /// # Errors
    ///
    /// [`ReadError`].
    pub fn blocks_by_root(
        &self,
        roots: &[Root],
        deadline: &Deadline,
    ) -> Result<Stamped<Vec<AtRoot>>, ReadError> {
        self.read(deadline, |snap, stamp| {
            roots
                .iter()
                .map(|root| {
                    snap.step()?;
                    let Some(stored) = snap.stored(root)? else {
                        return Ok(AtRoot::Missing);
                    };
                    if stored.slot > stamp.finalized_slot {
                        return Ok(AtRoot::Unfinalized);
                    }
                    if !snap.finalized(stamp, stored.slot, *root)? {
                        return Ok(AtRoot::Missing);
                    }
                    Ok(AtRoot::Finalized(FinalizedRow {
                        slot: stored.slot,
                        root: *root,
                    }))
                })
                .collect()
        })
    }
}

/// The finalized columns of `start..start + count` whose index is in `indices`.
///
/// Only slots at or below `upto` (the finalized slot of the stamp they are served under) and the
/// column env's finalized-slot watermark are read: cl-chain commits the two envs one after the
/// other, so either can be ahead. A start below
/// the claim floor (the first stored slot, the retained-from slot, `cgc_set_slot`, the
/// contiguous-from slot, and the slot after a custody hole that is that floor) is
/// [`ReadError::Unavailable`] before any column is read. So is a finalized range when nothing
/// was stored: an empty answer would claim those slots carry no blobs. So is an index outside the
/// recorded custody columns: the env holds sampled columns too, and they are not served. A block
/// that lacks a requested column ends the range before it. So does the slot of a block with blobs
/// that the store lacks and that a stored block waits for ([`Snapshot::first_pending_target`]):
/// read past it, that block would look like one without blobs. A later block that would pass
/// [`COLUMN_ANSWER_BYTES`] or [`COLUMN_ANSWER_SIDECARS`] ends it the same way; the first block
/// is read whole, past the budget if it must. Ending before any block is served is
/// unavailable. Slots with no stored column are skipped. Nothing above the two is
/// served: that half stays with cl-chain.
///
/// The column env holds the rows. `snap` is one read transaction of that env. No queue.
///
/// # Errors
///
/// [`ReadError`].
pub(crate) fn columns(
    snap: &Snapshot<'_>,
    start: u64,
    count: u64,
    indices: &[u64],
    upto: u64,
    deadline: &Deadline,
) -> Result<Vec<FinalizedColumn>, RangeError> {
    deadline.check()?;
    if count == 0 || indices.is_empty() {
        return Ok(Vec::new());
    }
    let Some(finalized) = snap.finalized_slot()? else {
        return Ok(Vec::new());
    };
    let finalized = finalized.min(upto);
    let end = start.saturating_add(count).min(finalized.saturating_add(1));
    if start >= end {
        return Ok(Vec::new());
    }
    let Some(floor) = serve_floor(snap)? else {
        return Err(ReadError::Unavailable.into());
    };
    if start < floor {
        return Err(ReadError::Unavailable.into());
    }
    let wanted: BTreeSet<u64> = indices.iter().copied().collect();
    let custody = snap.custody_columns()?;
    if wanted.iter().any(|index| !custody.contains(index)) {
        return Err(ReadError::Unavailable.into());
    }
    let missing = snap.first_pending_target(start, end, deadline.instant())?;
    let read = snap.columns_in_range(
        start,
        missing.unwrap_or(end),
        |index| wanted.contains(&index),
        RangeBudget {
            max_bytes: COLUMN_ANSWER_BYTES,
            max_columns: COLUMN_ANSWER_SIDECARS,
            deadline: deadline.instant(),
        },
    )?;
    let mut pending = read.columns.into_iter().peekable();
    let mut served = Vec::new();
    for block in &read.blocks {
        if block.slot > finalized {
            break;
        }
        let cut = read.cut == Some((block.slot, block.block_root));
        let mut got = Vec::new();
        if !cut {
            while pending.peek().is_some_and(|column| {
                (column.slot, column.block_root) == (block.slot, block.block_root)
            }) {
                got.push(pending.next().expect("peeked column of this block"));
            }
        }
        let short = cut || got.len() != wanted.len();
        if short || (served.is_empty() && gap_before(block, start, snap)?) {
            if served.is_empty() {
                return Err(ReadError::Unavailable.into());
            }
            break;
        }
        served.extend(got.into_iter().map(|column| FinalizedColumn {
            slot: column.slot,
            block_root: column.block_root,
            index: column.index,
            ssz: column.ssz,
        }));
    }
    if served.is_empty() && missing.is_some() {
        return Err(ReadError::Unavailable.into());
    }
    Ok(served)
}

/// The slot a finalized range may start at, or `None` when nothing was stored.
fn serve_floor(snap: &Snapshot<'_>) -> cl_chain_columns::Result<Option<u64>> {
    let first = snap.first_stored_slot()?;
    let retained = snap.retained_from()?.unwrap_or(0);
    let contiguous = snap.contiguous_from()?.unwrap_or(0);
    let cgc_set = snap
        .custody()?
        .map(|record| record.cgc_set_slot)
        .unwrap_or(0);
    let floor = first.map(|slot| slot.max(retained).max(contiguous).max(cgc_set));
    let incomplete = snap.incomplete_slot()?;
    Ok(claim_from(floor, incomplete))
}

/// A stored block before `start` on this block's chain is missing, so the range cannot start.
fn gap_before(
    block: &cl_chain_columns::RangeBlock,
    start: u64,
    snap: &Snapshot<'_>,
) -> cl_chain_columns::Result<bool> {
    Ok(match block.link {
        BlockLink::Parent(parent) => snap.slot_of(&parent)?.is_some_and(|slot| slot >= start),
        BlockLink::Pending(_, target) => target >= start,
        BlockLink::Gap => block.slot > start,
        BlockLink::Start => false,
    })
}

/// Why [`columns`] failed. An env error stays one until [`crate::Columns`] has seen whether the
/// env must be reopened.
#[derive(Debug, thiserror::Error)]
pub(crate) enum RangeError {
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error(transparent)]
    Env(#[from] cl_chain_columns::Error),
}

impl From<RangeError> for ReadError {
    fn from(err: RangeError) -> Self {
        match err {
            RangeError::Read(err) => err,
            RangeError::Env(cl_chain_columns::Error::Deadline) => Self::DeadlineExceeded,
            RangeError::Env(cl_chain_columns::Error::Mdbx(err)) => err.into(),
            RangeError::Env(_) => Self::Internal,
        }
    }
}

#[cfg(test)]
#[path = "ranges_tests.rs"]
mod tests;
