//! `ReqRespService/PayloadEnvelopesByRange` and `PayloadEnvelopesByRoot`: what cl-p2p serves a peer's
//! ExecutionPayloadEnvelopesByRange v1 and ByRoot v1 request from, where cl-store does not serve it.
//!
//! **By range** ([`full_envelopes`]). The chain is the one of the head that the core published last
//! ([`crate::core::publish::ChainView`]): the parent walk down from its block. A block is FULL if the next block builds
//! on its payload, and the head block if its node is FULL. A FULL block can have no row: the disk
//! budget refused it. The answer ends before such a block: past it, it would look like a block with
//! no payload. A walk that does not come down to the start of the range is `Unavailable`.
//!
//! **By root** ([`unfinalized_envelopes`]). The stored envelopes of the blocks above the stamp's
//! finalized slot, on any branch. The core deletes a row whose payload the EL finds INVALID later
//! ([`crate::persist::envelopes::drop_unverified`]).
//!
//! Each is one read transaction, holds at most [`DEFAULT_MAX_RESPONSE_BYTES`] (but at least one
//! envelope), and stops at its deadline.

use super::blocks::{BlockStore, StoredBlock};
use super::{Refusal, DEFAULT_MAX_RESPONSE_BYTES, MAX_REQUEST_BLOCKS_DENEB};
use std::ops::ControlFlow;
use std::time::Instant;
use store_schema::keys::Root;
use store_schema::{blocks, envelopes};

/// The envelopes of an answer, with the slot and the root of their blocks.
#[derive(Debug, Default)]
struct Answer(Vec<StoredBlock>);

impl Answer {
    /// Takes the envelope unless it passes the budget of one answer. `false`: it does not fit.
    fn take(&mut self, root: Root, row: envelopes::Stored<'_>) -> bool {
        let held: usize = self.0.iter().map(|e| e.ssz.len()).sum();
        if !self.0.is_empty() && held + row.ssz.len() > DEFAULT_MAX_RESPONSE_BYTES {
            return false;
        }
        self.0.push(StoredBlock {
            slot: row.slot,
            root,
            ssz: row.ssz.into_owned(),
        });
        true
    }
}

fn in_time(deadline: Instant) -> Result<(), Refusal> {
    if Instant::now() >= deadline {
        let why = "the envelope read passed its deadline";
        return Err(Refusal::Store(why.into()));
    }
    Ok(())
}

/// The envelopes of the FULL blocks of `[start, start + count)` on the chain down from `head`, whose
/// node is FULL or not, ascending, and the first slot of the range that they do not cover. Blocks are
/// Gloas blocks from the slot `gloas_from` on.
///
/// # Errors
///
/// [`Refusal::Invalid`] for a `count` over 128; [`Refusal::Unavailable`] if the stored chain does not
/// come down to `start`; [`Refusal::Store`] for a failed read or one past `deadline`.
pub fn full_envelopes(
    store: &dyn BlockStore,
    (head, head_is_full): (Root, bool),
    gloas_from: u64,
    (start, count): (u64, u64),
    deadline: Instant,
) -> Result<(Vec<StoredBlock>, u64), Refusal> {
    if count > MAX_REQUEST_BLOCKS_DENEB as u64 {
        return Err(Refusal::Invalid(format!("count {count} is over 128")));
    }
    let end = start.saturating_add(count);
    let txn = store.read_txn().map_err(Refusal::Store)?;
    let (mut full, mut covered, low) = (Vec::new(), false, start.max(gloas_from));
    // `parent_block_hash` of the bid of the next block.
    let mut builds_on = None;
    blocks::walk(&txn, head, 0, |slot, root, ssz| {
        in_time(deadline)?;
        if slot < low {
            covered = true;
            return Ok(ControlFlow::Break(()));
        }
        let (payload, parent) = blocks::bid_hashes(ssz)
            .ok_or_else(|| Refusal::Store(format!("the block at slot {slot} has no bid")))?;
        if slot < end && builds_on.map_or(head_is_full, |hash: Root| hash == payload) {
            full.push((slot, root));
        }
        builds_on = Some(parent);
        covered = slot == low;
        Ok::<_, Refusal>(if covered {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        })
    })?;
    if !covered {
        let why = format!("the stored chain does not come down to slot {start}");
        return Err(Refusal::Unavailable(why));
    }
    let mut answer = Answer::default();
    for (slot, root) in full.into_iter().rev() {
        in_time(deadline)?;
        let row = envelopes::stored(&txn, &root)?;
        if !row.is_some_and(|row| answer.take(root, row)) {
            return Ok((answer.0, slot));
        }
    }
    Ok((answer.0, end))
}

/// The stored envelopes of the blocks of `roots` above the stamp's finalized slot, in request order
/// and each once, and the index of the first root that they do not cover.
///
/// # Errors
///
/// [`Refusal::Invalid`] for more than 128 roots; [`Refusal::Unavailable`] with no stamp;
/// [`Refusal::Store`] for a failed read or one past `deadline`.
pub fn unfinalized_envelopes(
    store: &dyn BlockStore,
    roots: &[Root],
    deadline: Instant,
) -> Result<(Vec<StoredBlock>, usize), Refusal> {
    if roots.len() > MAX_REQUEST_BLOCKS_DENEB {
        return Err(Refusal::Invalid(format!("{} roots, over 128", roots.len())));
    }
    let txn = store.read_txn().map_err(Refusal::Store)?;
    let stamp = store_schema::stamp::read(&txn)?
        .ok_or_else(|| Refusal::Unavailable("nothing is stamped yet".into()))?;
    let mut answer = Answer::default();
    for (i, root) in roots.iter().enumerate() {
        in_time(deadline)?;
        if roots[..i].contains(root) {
            continue;
        }
        let row = envelopes::stored(&txn, root)?.filter(|row| row.slot > stamp.finalized_slot);
        if row.is_some_and(|row| !answer.take(*root, row)) {
            return Ok((answer.0, i));
        }
    }
    Ok((answer.0, roots.len()))
}

#[cfg(test)]
#[path = "envelopes_tests.rs"]
mod tests;
