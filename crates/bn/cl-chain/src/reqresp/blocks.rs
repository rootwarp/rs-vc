//! `ReqRespService/BlocksByRange`: the blocks cl-p2p serves a peer's BeaconBlocksByRange v2
//! request above cl-store's finalized slot from (#146; `phase0/p2p-interface.md` L1485–1575,
//! `gloas/p2p-interface.md` L1356–1374).
//!
//! The canonical chain is the one of the stamp, whose head is the one of fork choice in node mode. One
//! read transaction of cl-chain's own env reads the stamp, then walks the parents down from the stamp's head
//! to the range's start ([`store_schema::blocks::walk`], the walker cl-store reads by too). The
//! answer is the blocks of that chain in the range, ascending (skipped slots have none, a block
//! off the head's chain is never served), one `PAYLOAD_TYPE_SIGNED_BEACON_BLOCK` envelope per
//! block: its root, the stored SSZ and the fork digest of its slot's epoch. With no stamp there
//! is nothing to serve: `ERROR_CODE_RESOURCE_UNAVAILABLE`. It is the same if the stored chain ends
//! above the start of the range: without its first blocks, the answer would say that these slots have
//! no block. cl-p2p asks only for slots above
//! cl-store's finalized slot, so the walk is bounded by non-finality (and one write of the
//! store's lag). It also visits at most [`MAX_WALK_VISITS`] blocks: `count` limits the blocks of the
//! answer, not the blocks above them. A range that needs more is `ERROR_CODE_OVERLOADED`, which
//! cl-p2p answers `2: ServerError`. It is never `3: ResourceUnavailable`: we hold these blocks, and a
//! peer can ban a node for that code. The walk has a read place of its own kind
//! ([`super::MAX_BLOCK_READS`]), not one of the column reads, and stops at [`super::READ_DEADLINE`].
//!
//! `ReqRespService/BlocksByRoot` ([`unfinalized_blocks`]): the requested blocks cl-p2p serves a
//! peer's BeaconBlocksByRoot v2 request from before it asks cl-store for the rest. Every block
//! stored above the stamp's finalized slot is served, on any branch (an orphan the env still
//! holds included), in request order and each once: a point lookup in `block_index` per root,
//! in one read transaction. A root not stored, or stored at or below the finalized slot, gets
//! nothing: cl-store serves the finalized chain.
//!
//! Each answer holds at most [`DEFAULT_MAX_RESPONSE_BYTES`], but at least one block. It ends before
//! the block that passes that ("Clients MAY limit the number of blocks in the response"). It is read in
//! full before it is streamed: that budget, for each of [`super::MAX_BLOCK_ANSWERS`], is what bounds
//! the blocks in memory here. The send budget of cl-p2p does not count them.

use super::{Refusal, DEFAULT_MAX_RESPONSE_BYTES, MAX_REQUEST_BLOCKS_DENEB};
use cl_chain_columns::{ColumnReader, ColumnWriter};
use ethswarm_proto::common::{Envelope, PayloadType};
use ipc::Link;
use std::borrow::Cow;
use std::ops::ControlFlow;
use std::time::Instant;
use store_schema::env::{RoTxn, WriterEnv};
use store_schema::keys::Root;

/// The blocks that the parent walk of one answer visits at most \[est\]: 32,768, so 1,024 epochs of 32
/// with no skipped slot. It limits what one request for an old range costs while finality stalls. The
/// walks of `BlocksByRange` and of `PayloadEnvelopesByRange` have it.
pub const MAX_WALK_VISITS: usize = 32_768;

/// The blocks env as the req/resp server reads it: cl-chain's own, the column store's.
pub trait BlockStore: Send + Sync + 'static {
    /// One read transaction of the env.
    ///
    /// # Errors
    ///
    /// The transaction did not begin.
    fn read_txn(&self) -> Result<RoTxn<'_>, String>;
}

impl BlockStore for ColumnWriter {
    fn read_txn(&self) -> Result<RoTxn<'_>, String> {
        self.reader().read_txn().map_err(|e| e.to_string())
    }
}

impl BlockStore for WriterEnv {
    fn read_txn(&self) -> Result<RoTxn<'_>, String> {
        self.begin_ro_txn().map_err(|e| e.to_string())
    }
}

impl BlockStore for ColumnReader {
    fn read_txn(&self) -> Result<RoTxn<'_>, String> {
        ColumnReader::read_txn(self).map_err(|e| e.to_string())
    }
}

impl From<store_schema::Error> for Refusal {
    fn from(e: store_schema::Error) -> Self {
        Self::Store(e.to_string())
    }
}

/// One block of an answer, or the payload envelope of one, as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBlock {
    /// Its slot.
    pub slot: u64,
    /// `hash_tree_root(block.message)`.
    pub root: Root,
    /// The `SignedBeaconBlock` or `SignedExecutionPayloadEnvelope` SSZ, as stored.
    pub ssz: Vec<u8>,
}

/// The objects of an answer, at most [`DEFAULT_MAX_RESPONSE_BYTES`] of them, but at least one.
#[derive(Debug, Default)]
pub(super) struct Answer(pub(super) Vec<StoredBlock>);

impl Answer {
    /// Takes the object unless it passes the budget of one answer. `false`: it does not fit.
    pub(super) fn take(&mut self, slot: u64, root: Root, ssz: Cow<'_, [u8]>) -> bool {
        let held: usize = self.0.iter().map(|e| e.ssz.len()).sum();
        if !self.0.is_empty() && held + ssz.len() > DEFAULT_MAX_RESPONSE_BYTES {
            return false;
        }
        let ssz = ssz.into_owned();
        self.0.push(StoredBlock { slot, root, ssz });
        true
    }
}

/// A read that goes on at `deadline` fails.
pub(super) fn in_time(deadline: Instant) -> Result<(), Refusal> {
    if Instant::now() >= deadline {
        return Err(Refusal::Store("the read passed its deadline".into()));
    }
    Ok(())
}

/// Counts one block of a parent walk that may visit `left` more. A spent budget is
/// [`Refusal::Overloaded`] and not [`Refusal::Unavailable`]: the blocks are there.
pub(super) fn visit(left: &mut usize) -> Result<(), Refusal> {
    let spent = Refusal::Overloaded("the parent walk visited too many blocks");
    *left = left.checked_sub(1).ok_or(spent)?;
    Ok(())
}

/// The canonical blocks of `[start, start + count)`, ascending: those on the parent walk down
/// from the stamp's head, read in one transaction, stopping at `deadline`.
///
/// # Errors
///
/// [`Refusal::Invalid`] for a `count` over `MAX_REQUEST_BLOCKS_DENEB`;
/// [`Refusal::Unavailable`] with no stamp, or if the stored chain does not come down to `start`;
/// [`Refusal::Overloaded`] if the walk to `start` visits more than [`MAX_WALK_VISITS`] blocks;
/// [`Refusal::Store`] for a failed read or one past `deadline`.
pub fn canonical_blocks(
    store: &dyn BlockStore,
    start: u64,
    count: u64,
    deadline: Instant,
) -> Result<Vec<StoredBlock>, Refusal> {
    canonical_within(store, start, count, deadline, MAX_WALK_VISITS)
}

/// [`canonical_blocks`], with a walk of at most `visits` blocks.
pub(super) fn canonical_within(
    store: &dyn BlockStore,
    start: u64,
    count: u64,
    deadline: Instant,
    mut visits: usize,
) -> Result<Vec<StoredBlock>, Refusal> {
    if count > MAX_REQUEST_BLOCKS_DENEB as u64 {
        return Err(Refusal::Invalid(format!("count {count} is over 128")));
    }
    let txn = store.read_txn().map_err(Refusal::Store)?;
    let stamp = store_schema::stamp::read(&txn)?
        .ok_or_else(|| Refusal::Unavailable("nothing is stamped yet".into()))?;
    let end = start
        .saturating_add(count)
        .min(stamp.head_slot.saturating_add(1));
    let mut answer = Answer::default();
    if start >= end {
        return Ok(answer.0);
    }
    let (mut chain, mut covered) = (Vec::new(), false);
    store_schema::blocks::walk(&txn, stamp.head_root, 0, |slot, root, _| {
        in_time(deadline)?;
        visit(&mut visits)?;
        if (start..end).contains(&slot) {
            chain.push(root);
        }
        covered = slot <= start;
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
    for root in chain.iter().rev() {
        in_time(deadline)?;
        let block = store_schema::blocks::stored(&txn, root)?;
        if !block.is_some_and(|b| answer.take(b.slot, *root, b.ssz)) {
            break;
        }
    }
    Ok(answer.0)
}

/// The blocks of `roots` stored above the stamp's finalized slot, in request order, each once,
/// read in one transaction, stopping at `deadline`.
///
/// # Errors
///
/// [`Refusal::Invalid`] for more than `MAX_REQUEST_BLOCKS_DENEB` roots;
/// [`Refusal::Unavailable`] with no stamp; [`Refusal::Store`] for a failed read or one past
/// `deadline`.
pub fn unfinalized_blocks(
    store: &dyn BlockStore,
    roots: &[Root],
    deadline: Instant,
) -> Result<Vec<StoredBlock>, Refusal> {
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
        let block = store_schema::blocks::stored(&txn, root)?;
        let block = block.filter(|b| b.slot > stamp.finalized_slot);
        if block.is_some_and(|b| !answer.take(b.slot, *root, b.ssz)) {
            break;
        }
    }
    Ok(answer.0)
}

/// `blocks`, objects of the type `kind`, as the envelopes of a chain.v1 response, `seq` from 1, each
/// with the digest of its slot's epoch on `link`.
pub(super) fn envelopes(
    link: &Link,
    blocks: Vec<StoredBlock>,
    kind: PayloadType,
) -> Result<Vec<Envelope>, Refusal> {
    (1u64..)
        .zip(blocks)
        .map(|(seq, b)| {
            let digest = link
                .fork_digest_at_slot(b.slot)
                .ok_or_else(|| Refusal::Store(format!("no fork digest for slot {}", b.slot)))?;
            Ok(Envelope {
                fork_digest: digest.to_vec(),
                slot: b.slot,
                root: b.root.to_vec(),
                ssz: b.ssz,
                payload_type: kind as i32,
                trace_id: Vec::new(),
                seq,
            })
        })
        .collect()
}
