//! Backfill: the history below the anchor.
//!
//! [`blocks`] gets the blocks from the peers, and `fill` brings them to cl-chain in the service. The rest
//! of this module fills the custody columns of blocks that are imported already.
//!
//! # Custody columns
//!
//! [`Job`] has the checkpoint, the custody indexes, and the blocks already imported. Planning
//! turns that into `DataColumnSidecarsByRange` batches. No batch holds sidecar bytes. [`run`]
//! holds one answer's SSZ until each complete slot is verified and imported, then drops it.
//! Nothing here is written to disk, and no task is spawned.
//!
//! A slot is complete when every custody index arrived, each cell's `VerifyKzg` settled `VALID`,
//! and `ImportBatch` accepted those sidecars (`backfill` set, no blocks). [`Progress::earliest_available_slot`]
//! starts at the slot after the newest block and steps down only through complete slots. A slot
//! with no block is complete. A missing column leaves the claim at the slot after the hole.
//!
//! No binary calls this. cl-chain's `ImportBatch` still refuses `data_columns`
//! (`no import of data columns yet`). The caller that accepts the batch is the test's chain.

pub mod blocks;
mod column;
pub(crate) mod fill;
mod plan;
mod rpc;
mod walk;

pub use blocks::Backfill;

use column::Bad;
use consensus_types::caps::NetworkCaps;
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::EthSpec;
use ipc::{ContractError, Link};
use plan::{earliest, Batch};
use rpc::{Imported, Services, Verdict};
use std::collections::{BTreeMap, BTreeSet};
use tonic::client::GrpcService;
use tonic::codegen::{Body, Bytes, StdError};

/// Slots in one `ImportBatch`, and at most [`IMPORT_FRAME_BYTES`] once protobuf overhead is counted.
const IMPORT_SLOTS: usize = 32;
pub(crate) const IMPORT_FRAME_BYTES: usize = 64 * 1024 * 1024;
const IMPORT_HEAD: usize = 128;
const IMPORT_COLUMN_OVERHEAD: usize = 96;

/// One block already imported, and the blob commitments a column of it is checked against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownBlock {
    /// `beacon_block_root` the sidecar must name.
    pub root: [u8; 32],
    /// `blob_kzg_commitments` of the block's bid, one per cell.
    pub commitments: Vec<[u8; 48]>,
}

/// The slots to fill: `checkpoint` through the newest block, for `columns`.
#[derive(Debug)]
pub struct Job {
    checkpoint: u64,
    columns: Vec<u64>,
    blocks: BTreeMap<u64, KnownBlock>,
}

impl Job {
    /// `columns` are the custody indexes, each below `NUMBER_OF_COLUMNS` and unique.
    ///
    /// # Errors
    ///
    /// [`Error::Custody`] when an index is repeated or out of range.
    pub fn new(
        checkpoint: u64,
        columns: impl IntoIterator<Item = u64>,
        blocks: BTreeMap<u64, KnownBlock>,
    ) -> Result<Self, Error> {
        let mut columns: Vec<u64> = columns.into_iter().collect();
        columns.sort_unstable();
        if let Some(index) = columns
            .windows(2)
            .find(|pair| pair[0] == pair[1])
            .map(|pair| pair[0])
        {
            return Err(Error::Custody(index));
        }
        if let Some(&index) = columns.iter().find(|index| **index >= NUMBER_OF_COLUMNS) {
            return Err(Error::Custody(index));
        }
        Ok(Self {
            checkpoint,
            columns,
            blocks,
        })
    }

    fn through(&self) -> Option<u64> {
        self.blocks
            .range(self.checkpoint..)
            .filter(|(_, block)| !block.commitments.is_empty())
            .map(|(slot, _)| *slot)
            .next_back()
    }

    fn block(&self, slot: u64) -> Option<&KnownBlock> {
        self.blocks
            .get(&slot)
            .filter(|block| !block.commitments.is_empty())
    }

    fn plan(&self, done: &BTreeSet<u64>) -> Vec<Batch> {
        let Some(through) = self.through() else {
            return Vec::new();
        };
        plan::batches(self.checkpoint, through, &self.columns, |slot| {
            self.block(slot).is_some() && !done.contains(&slot)
        })
    }
}

/// How far backfill has filled, and the claim it would publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The lowest slot from which every custody column is held. It moves down only when the slot
    /// it steps onto is complete.
    pub earliest_available_slot: u64,
    /// `(slot, column index)` pairs `ImportBatch` accepted.
    pub imported: BTreeSet<(u64, u64)>,
    complete: BTreeSet<u64>,
}

impl Progress {
    /// Nothing filled. The claim is the slot after the newest block, or the checkpoint when
    /// there is no block.
    #[must_use]
    pub fn start(job: &Job) -> Self {
        let mut complete = BTreeSet::new();
        if let Some(through) = job.through() {
            for slot in job.checkpoint..=through {
                if job.block(slot).is_none() {
                    complete.insert(slot);
                }
            }
        }
        Self {
            earliest_available_slot: earliest(job.checkpoint, job.through(), &complete),
            imported: BTreeSet::new(),
            complete,
        }
    }
}

/// Why backfill stopped.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A custody index is repeated or not below `NUMBER_OF_COLUMNS`.
    #[error("column index {0} is outside the custody set")]
    Custody(u64),
    /// cl-p2p, cl-verify, or cl-chain broke the call. The peer is not blamed for this.
    #[error("{0}: {1}")]
    Call(&'static str, ContractError),
}

/// Fills `job` from `progress` onward.
///
/// `network` caps each sidecar: a column will not decode without one. One peer. A short answer
/// is not a fault: the missing columns stay incomplete and the next call asks for those slots
/// again. A sidecar that does not decode, names another block, or fails `VerifyKzg` is one
/// penalty and does not complete its slot.
///
/// # Errors
///
/// The stream to cl-p2p, cl-verify, or cl-chain failed. Slots accepted before that stay in the
/// caller's previous `progress` only when this returns `Err`: import of a later slot is not
/// rolled back on the chain, and the caller may run again.
pub async fn run<E, T>(
    job: &Job,
    mut progress: Progress,
    link: &Link,
    network: &NetworkCaps,
    transport: T,
    peer: &str,
) -> Result<Progress, Error>
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let batches = job.plan(&progress.complete);
    if batches.is_empty() {
        return Ok(progress);
    }
    let mut services = Services::connect(transport, link).await?;
    for batch in &batches {
        let answer = services.columns(peer, batch).await?;
        if answer.invalid {
            services.report(peer, "invalid").await?;
            continue;
        }
        if answer.dropped {
            services.report(peer, "envelope").await?;
        }
        if let Some(reason) = answer.fault {
            services.report(peer, reason).await?;
            continue;
        }
        let mut by_slot: BTreeMap<u64, BTreeMap<u64, ethswarm_proto::common::Envelope>> =
            BTreeMap::new();
        for column in answer.columns {
            let Some(index) = column::peek_index(&column.ssz) else {
                services.report(peer, Bad::Decode.reason()).await?;
                continue;
            };
            if !batch.slots().contains(&column.slot) || !batch.columns.contains(&index) {
                continue;
            }
            by_slot
                .entry(column.slot)
                .or_default()
                .entry(index)
                .or_insert(column);
        }
        let mut ready = Vec::new();
        for slot in batch.slots().rev() {
            if progress.complete.contains(&slot) {
                continue;
            }
            let Some(block) = job.block(slot) else {
                continue;
            };
            let Some(mut got) = by_slot.remove(&slot) else {
                continue;
            };
            if !job.columns.iter().all(|index| got.contains_key(index)) {
                continue;
            }
            let mut columns = Vec::with_capacity(job.columns.len());
            let mut failed = false;
            for index in &job.columns {
                let envelope = got.remove(index).expect("the custody index was present");
                let decoded = match column::decode::<E>(link, network, &envelope) {
                    Ok(decoded) => decoded,
                    Err(bad) => {
                        services.report(peer, bad.reason()).await?;
                        failed = true;
                        break;
                    }
                };
                if decoded.slot != slot || decoded.index != *index {
                    services.report(peer, Bad::Slot.reason()).await?;
                    failed = true;
                    break;
                }
                if decoded.root != block.root {
                    services.report(peer, Bad::Root.reason()).await?;
                    failed = true;
                    break;
                }
                let proofs = match column::into_proofs(decoded, &block.commitments) {
                    Ok(proofs) => proofs,
                    Err(bad) => {
                        services.report(peer, bad.reason()).await?;
                        failed = true;
                        break;
                    }
                };
                match services.verify(proofs).await? {
                    Verdict::Valid => columns.push((*index, envelope)),
                    Verdict::Reject => {
                        services.report(peer, "kzg").await?;
                        failed = true;
                        break;
                    }
                    Verdict::Retry => {
                        failed = true;
                        break;
                    }
                }
            }
            if !failed {
                ready.push((slot, columns));
            }
        }
        while !ready.is_empty() {
            let chunk = import_chunk(&mut ready);
            if chunk.is_empty() {
                break;
            }
            let pending: BTreeSet<u64> = ready.iter().map(|(slot, _)| *slot).collect();
            let envelopes = chunk
                .iter()
                .flat_map(|(_, columns)| columns.iter().map(|(_, env)| env.clone()))
                .collect();
            match services.import(envelopes).await? {
                Imported::Accepted => {}
                Imported::Reject => {
                    services.report(peer, "import").await?;
                    continue;
                }
                Imported::Retry => continue,
            }
            for (slot, columns) in chunk {
                for (index, _) in &columns {
                    progress.imported.insert((slot, *index));
                }
                if !pending.contains(&slot) {
                    progress.complete.insert(slot);
                }
            }
            progress.earliest_available_slot =
                earliest(job.checkpoint, job.through(), &progress.complete);
        }
    }
    Ok(progress)
}

/// At most [`IMPORT_SLOTS`] whole slots, under [`IMPORT_FRAME_BYTES`]. A wide slot is split.
pub(crate) fn import_chunk(
    ready: &mut Vec<(u64, Vec<(u64, ethswarm_proto::common::Envelope)>)>,
) -> Vec<(u64, Vec<(u64, ethswarm_proto::common::Envelope)>)> {
    let mut out = Vec::new();
    let mut used = IMPORT_HEAD;
    while out.len() < IMPORT_SLOTS && !ready.is_empty() {
        let add = import_frame_len(&ready[0].1).saturating_sub(IMPORT_HEAD);
        if used.saturating_add(add) <= IMPORT_FRAME_BYTES {
            used = used.saturating_add(add);
            out.push(ready.remove(0));
            continue;
        }
        if !out.is_empty() {
            break;
        }
        let (slot, columns) = ready.remove(0);
        let mut take = Vec::new();
        let mut rest = Vec::new();
        for column in columns {
            let n = column.1.ssz.len().saturating_add(IMPORT_COLUMN_OVERHEAD);
            if rest.is_empty() && used.saturating_add(n) <= IMPORT_FRAME_BYTES {
                used = used.saturating_add(n);
                take.push(column);
            } else {
                rest.push(column);
            }
        }
        if take.is_empty() {
            ready.insert(0, (slot, rest));
            break;
        }
        if !rest.is_empty() {
            ready.insert(0, (slot, rest));
        }
        out.push((slot, take));
        break;
    }
    out
}

pub(crate) fn import_frame_len(columns: &[(u64, ethswarm_proto::common::Envelope)]) -> usize {
    IMPORT_HEAD
        + columns
            .iter()
            .map(|(_, column)| column.ssz.len().saturating_add(IMPORT_COLUMN_OVERHEAD))
            .sum::<usize>()
}

#[cfg(test)]
mod tests;
