//! The bytes that a range sync holds.
//!
//! Only the number of blocks in an answer has a bound that a peer must keep, and a block can have
//! [`MAX_PAYLOAD_SIZE`]. So all blocks share one budget of [`RANGE_BYTES`], from their arrival until the
//! receiver drops them.
//!
//! - **A share first.** A request takes its share before it goes out: what its slots can have, at most
//!   [`ANSWER_BYTES`]. A whole answer gives back what it did not use. So an answer never waits for
//!   bytes while it arrives.
//! - **The first batch can always go on.** A request for a later batch must leave [`ANSWER_BYTES`] free.
//!   So the later batches never hold what the first one needs. Only the batches that the receiver still
//!   has can make it wait.
//! - **An answer over its share** is dropped, and its batch is cut in half. Nothing in the answer chooses
//!   the cut: the peer could make it one slot. A batch of at most [`ALWAYS_FIT`] slots has a share for the
//!   largest blocks and is never cut. So 128 slots come to at most 32 pieces of 4.
//! - **An answer over the cap of cl-p2p** does not arrive, and its batch is cut the same way. cl-p2p counts
//!   the decoded blocks too, so its cap can come before our share. It looked at no block, so the peer can
//!   have caused the cut. The limit of [`ALWAYS_FIT`] slots holds here too: below it, the request failed.

use super::batch::Batch;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use ethswarm_proto::common::Envelope;
use std::ops::Deref;
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// `(range, answer, payload)` for the next budget. Tests scale the real limits down.
static TEST_BUDGET: Mutex<(usize, usize, usize)> =
    Mutex::new((RANGE_BYTES, ANSWER_BYTES, MAX_PAYLOAD_SIZE));

/// The next range sync uses these limits instead of [`RANGE_BYTES`] and [`ANSWER_BYTES`].
pub fn set_test_budget(range: usize, answer: usize, payload: usize) {
    *TEST_BUDGET.lock().expect("budget limits") = (range, answer, payload);
}

/// The SSZ bytes of all blocks that a range sync holds, at most \[est\].
///
/// The budgets here must fit in 1 GiB. cl-sync has `MemoryMax=1536M` (`cl-node`, `units.rs`), but the rest
/// is for the anchor fetch only. The sum:
///
/// - 384 MiB: this budget.
/// - 60 MiB: for each of the 2 open answers, one message of 10 MiB in the buffer of gRPC, which can have
///   twice that size while it grows, and the block that is decoded from it and not kept yet.
/// - 128 MiB: the blocks of backfill ([`BACKFILL_BYTES`]). It asks for none while range sync runs, and
///   what its receiver has can stay.
/// - 96 MiB: a range and the backfill can have one `ImportBatch` request open each, with at most 16 MiB of
///   blocks. They are there three times: the copy, the message, and the buffer of gRPC.
/// - 356 MiB of the 1 GiB are left for the rest of the process.
pub const RANGE_BYTES: usize = 384 << 20;

/// The SSZ bytes of all blocks that block backfill holds, at most \[est\]: the answer that is on its way,
/// and one that the receiver has.
pub const BACKFILL_BYTES: usize = 2 * ANSWER_BYTES;

/// The largest share of one answer \[est\]: 128 blocks of 512 KiB, or 6 of the largest size.
pub const ANSWER_BYTES: usize = 64 << 20;

/// The most slots whose blocks always fit one answer, here and in cl-p2p.
pub const ALWAYS_FIT: u64 = (ANSWER_BYTES / MAX_PAYLOAD_SIZE) as u64;

/// What is free of [`RANGE_BYTES`].
#[derive(Debug)]
pub(crate) struct Budget {
    permits: Arc<Semaphore>,
    answer: usize,
    payload: usize,
}

impl Budget {
    pub(super) fn new() -> Self {
        let (range, answer, payload) = *TEST_BUDGET.lock().expect("budget limits");
        Self {
            permits: Arc::new(Semaphore::new(range)),
            answer,
            payload,
        }
    }

    /// The budget of block backfill: [`BACKFILL_BYTES`].
    pub(crate) fn backfill() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(BACKFILL_BYTES)),
            answer: ANSWER_BYTES,
            payload: MAX_PAYLOAD_SIZE,
        }
    }

    /// The share of a request for `batch`, which is the first one or not. `Err` is how many bytes must
    /// be free for it.
    pub(crate) fn reserve(&self, batch: &Batch, first: bool) -> Result<Blocks, usize> {
        let slots = usize::try_from(batch.count()).unwrap_or(usize::MAX);
        let share = slots.saturating_mul(self.payload).min(self.answer);
        let need = if first { share } else { share + self.answer };
        if self.permits.available_permits() < need {
            return Err(need);
        }
        let share = Arc::clone(&self.permits).try_acquire_many_owned(share as u32);
        Ok(Blocks {
            blocks: Vec::new(),
            bytes: 0,
            share: share.map_err(|_| need)?,
        })
    }

    /// Waits until `bytes` are free.
    pub(crate) async fn free(&self, bytes: usize) {
        let _ = self.permits.acquire_many(bytes as u32).await;
    }
}

/// The blocks of one answer. Their bytes count in the budget of the range sync until this is dropped, so
/// a receiver that keeps it slows the download down.
#[derive(Debug)]
pub struct Blocks {
    blocks: Vec<Envelope>,
    bytes: usize,
    share: OwnedSemaphorePermit,
}

impl Blocks {
    /// `block` fits in the share that is left.
    pub(super) fn fits(&self, block: &Envelope) -> bool {
        self.bytes.saturating_add(block.ssz.len()) <= self.share.num_permits()
    }

    /// Keeps `block`. `false` if it does not fit into the share.
    pub(super) fn push(&mut self, block: Envelope) -> bool {
        let bytes = self.bytes.saturating_add(block.ssz.len());
        if bytes > self.share.num_permits() {
            return false;
        }
        self.bytes = bytes;
        self.blocks.push(block);
        true
    }

    /// No more blocks come: the rest of the share is free.
    pub(super) fn finish(mut self) -> Self {
        let rest = self.share.num_permits() - self.bytes;
        drop(self.share.split(rest));
        self
    }
}

impl Deref for Blocks {
    type Target = [Envelope];

    fn deref(&self) -> &[Envelope] {
        &self.blocks
    }
}
