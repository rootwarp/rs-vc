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
//!   the cut: the peer could make it one slot. A batch of at most `ANSWER_BYTES / MAX_PAYLOAD_SIZE` slots,
//!   which is 6, has a share for the largest blocks and is never cut. So 128 slots come to at most 32
//!   pieces of 4.

use super::batch::Batch;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use ethswarm_proto::common::Envelope;
use std::ops::Deref;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The SSZ bytes of all blocks that a range sync holds, at most \[est\].
///
/// cl-sync has `MemoryMax=1G` (`cl-node`, `units.rs`). The sum:
///
/// - 384 MiB: this budget.
/// - 60 MiB: for each of the 2 open answers, one message of 10 MiB in the buffer of gRPC, which can have
///   twice that size while it grows, and the block that is decoded from it and not kept yet.
/// - 580 MiB are left for the rest of the process.
pub const RANGE_BYTES: usize = 384 << 20;

/// The largest share of one answer \[est\]: 128 blocks of 512 KiB, or 6 of the largest size.
pub const ANSWER_BYTES: usize = 64 << 20;

/// What is free of [`RANGE_BYTES`].
#[derive(Debug)]
pub(super) struct Budget(Arc<Semaphore>);

impl Budget {
    pub(super) fn new() -> Self {
        Self(Arc::new(Semaphore::new(RANGE_BYTES)))
    }

    /// The share of a request for `batch`, which is the first one or not. `Err` is how many bytes must
    /// be free for it.
    pub(super) fn reserve(&self, batch: &Batch, first: bool) -> Result<Blocks, usize> {
        let slots = usize::try_from(batch.count()).unwrap_or(usize::MAX);
        let share = slots.saturating_mul(MAX_PAYLOAD_SIZE).min(ANSWER_BYTES);
        let free = if first { share } else { share + ANSWER_BYTES };
        if self.0.available_permits() < free {
            return Err(free);
        }
        let share = Arc::clone(&self.0).try_acquire_many_owned(share as u32);
        Ok(Blocks {
            blocks: Vec::new(),
            bytes: 0,
            share: share.map_err(|_| free)?,
        })
    }

    /// Waits until `bytes` are free.
    pub(super) async fn free(&self, bytes: usize) {
        let _ = self.0.acquire_many(bytes as u32).await;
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
