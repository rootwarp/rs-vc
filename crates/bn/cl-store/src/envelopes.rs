//! Payload envelopes of the finalized chain, by slot range and by root. Each is one read
//! transaction under the call's deadline.
//!
//! A block of the finalized slot index is FULL if the next block of the index builds on its
//! payload: the two hashes are in the bids. The finalized block itself has no next block here, so
//! its payload is not decided, and cl-chain serves it. A FULL block can have no row (the disk budget
//! of cl-chain refused it, or it is older than the serve window). The answer ends before such a
//! block: past it, it would look like a block with no payload.

use std::ops::ControlFlow;

use store_schema::blocks;

use crate::reader::{Deadline, ReadError, Reader, Root, Stamped};

/// SSZ bytes one answer holds: 8 MiB, as for columns. The first envelope is always whole: one can
/// have 10 MiB.
pub(crate) const ANSWER_BYTES: usize = 8 << 20;

/// One stored envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredEnvelope {
    /// The slot of its block.
    pub slot: u64,
    /// The root of its block.
    pub root: Root,
    /// Its `SignedExecutionPayloadEnvelope` SSZ, as stored.
    pub ssz: Vec<u8>,
}

/// The envelopes of one answer, and where the next one starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelopes<N> {
    pub served: Vec<StoredEnvelope>,
    /// The first slot of the range, or the index of the first root, that the answer does not cover.
    pub next: N,
}

impl<N> Envelopes<N> {
    /// Takes the envelope unless it passes [`ANSWER_BYTES`]. `false`: it does not fit.
    fn take(&mut self, slot: u64, root: Root, ssz: &[u8]) -> bool {
        let held: usize = self.served.iter().map(|e| e.ssz.len()).sum();
        if !self.served.is_empty() && held + ssz.len() > ANSWER_BYTES {
            return false;
        }
        let ssz = ssz.to_vec();
        self.served.push(StoredEnvelope { slot, root, ssz });
        true
    }
}

impl Reader {
    /// The envelopes of the FULL blocks with a slot in `start..start + count` and below the stamp's
    /// finalized slot, ascending. Blocks are Gloas blocks from the slot `gloas_from` on.
    ///
    /// # Errors
    ///
    /// [`ReadError`]: [`ReadError::Unavailable`] too for a range that starts below the floor of the
    /// finalized slot index, or below the first block of the stored chain (the anchor).
    pub fn finalized_envelopes(
        &self,
        start: u64,
        count: u64,
        gloas_from: u64,
        deadline: &Deadline,
    ) -> Result<Stamped<Envelopes<u64>>, ReadError> {
        self.read(deadline, |snap, stamp| {
            let end = start.saturating_add(count);
            let mut answer = Envelopes {
                served: Vec::new(),
                next: start,
            };
            if start >= end.min(stamp.finalized_slot) {
                return Ok(answer);
            }
            if !snap.indexed(start)? {
                return Err(ReadError::Unavailable);
            }
            // The Gloas block before, with the `block_hash` of its bid.
            let mut before: Option<(u64, Root, Root)> = None;
            let top = stamp.finalized_slot.saturating_add(1);
            let mut first = true;
            snap.finalized_range(start, top, |slot, root, ssz| {
                // The bottom of the stored chain (the anchor) is above the start: the blocks below it
                // are not stored, and that is not the same as skipped slots.
                if std::mem::take(&mut first) && slot > start.max(gloas_from) {
                    let parent = snap.stored(&root)?.ok_or(ReadError::Internal)?.parent;
                    if snap.stored(&parent)?.is_none() {
                        return Err(ReadError::Unavailable);
                    }
                }
                let bid = if slot >= gloas_from {
                    Some(blocks::bid_hashes(ssz).ok_or(ReadError::Internal)?)
                } else {
                    None
                };
                if let (Some((at, full, payload)), Some((_, builds_on))) = (before.take(), bid) {
                    if payload == builds_on {
                        let Some(row) = snap.envelope(&full)? else {
                            return Ok(ControlFlow::Break(()));
                        };
                        if !answer.take(at, full, &row.ssz) {
                            return Ok(ControlFlow::Break(()));
                        }
                    }
                }
                answer.next = slot.min(end);
                if slot >= end {
                    return Ok(ControlFlow::Break(()));
                }
                before = bid.map(|(payload, _)| (slot, root, payload));
                Ok(ControlFlow::Continue(()))
            })?;
            Ok(answer)
        })
    }

    /// The stored envelopes of the blocks at `roots` that the stamp finalizes, in request order.
    ///
    /// # Errors
    ///
    /// [`ReadError`].
    pub fn envelopes_by_root(
        &self,
        roots: &[Root],
        deadline: &Deadline,
    ) -> Result<Stamped<Envelopes<usize>>, ReadError> {
        self.read(deadline, |snap, stamp| {
            let mut answer = Envelopes {
                served: Vec::new(),
                next: 0,
            };
            for root in roots {
                snap.step()?;
                if let Some(row) = snap.envelope(root)? {
                    let finalized = snap.finalized(stamp, row.slot, *root)?;
                    if finalized && !answer.take(row.slot, *root, &row.ssz) {
                        break;
                    }
                }
                answer.next += 1;
            }
            Ok(answer)
        })
    }
}

#[cfg(test)]
#[path = "envelopes_tests.rs"]
mod tests;
