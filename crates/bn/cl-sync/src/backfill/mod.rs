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
//! The service keeps [`Progress`] in `data_dir`. No task is spawned.
//!
//! A slot is complete when every custody index arrived, each cell's `VerifyKzg` settled `VALID`,
//! and `ImportBatch` accepted those sidecars (`backfill` set, no blocks). [`Progress::earliest_available_slot`]
//! starts at the slot after the newest block and steps down only through complete slots. A slot
//! with no block is complete. A missing column leaves the claim at the slot after the hole.

pub mod blocks;
mod column;
pub(crate) mod fill;
mod peer;
pub(crate) mod plan;
mod rpc;
mod walk;

pub use blocks::Backfill;

use column::Bad;
use consensus_types::caps::NetworkCaps;
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::EthSpec;
use ethswarm_proto::common::ErrorCode;
use ipc::{ContractError, Link};
use plan::{earliest, Batch};
use rpc::{Imported, Services, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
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
    /// `parent_root` of the block. A later block continues the chain only when it names the previous root.
    pub parent: [u8; 32],
    /// `blob_kzg_commitments` of a Fulu body or a Gloas bid, one per cell.
    pub commitments: Vec<[u8; 48]>,
    /// Signature of the stored block. A Fulu sidecar header must carry the same bytes.
    pub signature: [u8; 96],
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
        Self::census(job, true)
    }

    /// A slot with no blob block is complete when `trust_gaps` is set, or when the census holds
    /// that slot and its block has no blobs. A short block answer keeps `trust_gaps` clear, so
    /// an omitted slot stays incomplete.
    pub(crate) fn census(job: &Job, trust_gaps: bool) -> Self {
        let mut complete = BTreeSet::new();
        if let Some(through) = job.through() {
            for slot in job.checkpoint..=through {
                if job.block(slot).is_some() {
                    continue;
                }
                if trust_gaps || job.blocks.contains_key(&slot) {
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

    pub(crate) fn save(&self, path: &Path, checkpoint: u64) -> std::io::Result<()> {
        let saved = Saved {
            checkpoint,
            earliest_available_slot: self.earliest_available_slot,
            imported: self.imported.iter().copied().collect(),
            complete: self.complete.iter().copied().collect(),
        };
        std::fs::write(
            path,
            serde_json::to_vec(&saved).map_err(std::io::Error::other)?,
        )
    }

    pub(crate) fn load(path: &Path, checkpoint: u64) -> std::io::Result<Option<Self>> {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(why) if why.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(why) => return Err(why),
        };
        let saved: Saved = serde_json::from_slice(&bytes).map_err(std::io::Error::other)?;
        if saved.checkpoint > checkpoint {
            return Ok(None);
        }
        Ok(Some(Self {
            earliest_available_slot: saved.earliest_available_slot.max(checkpoint),
            imported: saved
                .imported
                .into_iter()
                .filter(|(s, _)| *s >= checkpoint)
                .collect(),
            complete: saved
                .complete
                .into_iter()
                .filter(|s| *s >= checkpoint)
                .collect(),
        }))
    }

    #[cfg(test)]
    pub(crate) fn on_job(job: &Job, saved: Self) -> Self {
        Self::merge(job, saved, true)
    }

    /// Keeps imported columns. A saved complete slot stays complete when its columns are in, or
    /// when it still has no blob block. A slot that now has a blob block, and lacks a column,
    /// does not stay complete.
    pub(crate) fn merge(job: &Job, saved: Self, trust_gaps: bool) -> Self {
        let mut next = Self::census(job, trust_gaps);
        let through = job.through().unwrap_or(job.checkpoint.saturating_sub(1));
        let keep = |slot: u64| slot >= job.checkpoint && slot <= through;
        next.imported = saved
            .imported
            .into_iter()
            .filter(|(slot, _)| keep(*slot))
            .collect();
        for slot in saved.complete {
            if !keep(slot) {
                continue;
            }
            if columns_imported(job, slot, &next.imported) {
                next.complete.insert(slot);
                continue;
            }
            if job.block(slot).is_some() {
                continue;
            }
            if trust_gaps || job.blocks.contains_key(&slot) {
                next.complete.insert(slot);
            }
        }
        next.earliest_available_slot = earliest(job.checkpoint, job.through(), &next.complete);
        next
    }
}

/// Every custody column of `slot` is in `imported`.
fn columns_imported(job: &Job, slot: u64, imported: &BTreeSet<(u64, u64)>) -> bool {
    !job.columns.is_empty()
        && job
            .columns
            .iter()
            .all(|index| imported.contains(&(slot, *index)))
}

/// The progress of one round, and the error that stopped it.
pub(crate) struct Filled {
    pub progress: Progress,
    pub error: Option<Error>,
}

impl Filled {
    fn ok(progress: Progress) -> Self {
        Self {
            progress,
            error: None,
        }
    }

    fn result(self) -> Result<Progress, Error> {
        match self.error {
            Some(error) => Err(error),
            None => Ok(self.progress),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Saved {
    checkpoint: u64,
    earliest_available_slot: u64,
    imported: Vec<(u64, u64)>,
    complete: Vec<u64>,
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
pub async fn run<E, T>(
    job: &Job,
    progress: Progress,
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
    run_peers::<E, _>(job, progress, link, network, transport, &[peer]).await
}

pub(crate) async fn run_peers<E, T>(
    job: &Job,
    progress: Progress,
    link: &Link,
    network: &NetworkCaps,
    transport: T,
    peers: &[&str],
) -> Result<Progress, Error>
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    run_peers_filled::<E, _>(job, progress, link, network, transport, peers)
        .await
        .result()
}

pub(crate) async fn run_peers_filled<E, T>(
    job: &Job,
    progress: Progress,
    link: &Link,
    network: &NetworkCaps,
    transport: T,
    peers: &[&str],
) -> Filled
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let batches = job.plan(&progress.complete);
    if batches.is_empty() {
        return Filled::ok(progress);
    }
    let services = match Services::connect(transport, link).await {
        Ok(services) => services,
        Err(error) => {
            return Filled {
                progress,
                error: Some(error),
            }
        }
    };
    fill::<E, _, _>(job, progress, link, network, services, peers, None, |_| {}).await
}

pub(crate) struct Sources<'a> {
    pub peers: &'a [String],
    pub custody_group_count: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_on_chain_custody<E, T, F>(
    job: &Job,
    progress: Progress,
    link: &Link,
    network: &NetworkCaps,
    chain: T,
    p2p: T,
    sources: Sources<'_>,
    on_progress: F,
) -> Filled
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    F: FnMut(&Progress),
{
    let batches = job.plan(&progress.complete);
    if batches.is_empty() {
        return Filled::ok(progress);
    }
    let names: Vec<&str> = sources.peers.iter().map(String::as_str).collect();
    let services = match Services::connect_split(chain, p2p, link).await {
        Ok(services) => services,
        Err(error) => {
            return Filled {
                progress,
                error: Some(error),
            }
        }
    };
    fill::<E, _, _>(
        job,
        progress,
        link,
        network,
        services,
        &names,
        sources.custody_group_count,
        on_progress,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn fill<E, T, F>(
    job: &Job,
    mut progress: Progress,
    link: &Link,
    network: &NetworkCaps,
    services: Services<T>,
    peers: &[&str],
    custody_group_count: Option<u64>,
    mut on_progress: F,
) -> Filled
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    F: FnMut(&Progress),
{
    let error = drive::<E, _, _>(
        job,
        &mut progress,
        link,
        network,
        services,
        peers,
        custody_group_count,
        &mut on_progress,
    )
    .await
    .err();
    on_progress(&progress);
    Filled { progress, error }
}

#[allow(clippy::too_many_arguments)]
async fn drive<E, T, F>(
    job: &Job,
    progress: &mut Progress,
    link: &Link,
    network: &NetworkCaps,
    mut services: Services<T>,
    peers: &[&str],
    custody_group_count: Option<u64>,
    on_progress: &mut F,
) -> Result<(), Error>
where
    E: EthSpec,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
    F: FnMut(&Progress),
{
    let mut pending: Vec<plan::Batch> = job.plan(&progress.complete);
    pending.reverse();
    while let Some(batch) = pending.pop() {
        let mut by_slot: BTreeMap<u64, BTreeMap<u64, (String, ethswarm_proto::common::Envelope)>> =
            BTreeMap::new();
        let mut overloaded = false;
        for peer in peers {
            if batch_full(&batch, &by_slot) {
                break;
            }
            let mut asked = batch.clone();
            if let Some(cgc) = custody_group_count {
                if let Some(held) = peer::custody(peer, cgc) {
                    asked.columns.retain(|index| held.contains(index));
                    if asked.columns.is_empty() {
                        continue;
                    }
                }
            }
            let answer = match services.columns(peer, &asked).await {
                Ok(answer) => answer,
                Err(why) if peer_miss(&why) => continue,
                Err(why) => return Err(why),
            };
            if answer.overloaded {
                overloaded = true;
                break;
            }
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
            for column in answer.columns {
                let Some(index) = column::peek_index(&column.ssz) else {
                    services.report(peer, Bad::Decode.reason()).await?;
                    continue;
                };
                if !batch.slots().contains(&column.slot) || !asked.columns.contains(&index) {
                    continue;
                }
                by_slot
                    .entry(column.slot)
                    .or_default()
                    .entry(index)
                    .or_insert(((*peer).to_owned(), column));
            }
        }
        if overloaded {
            if batch.count <= 1 {
                let why = ContractError::new(
                    ethswarm_proto::common::ErrorCode::Overloaded,
                    "the column pool has no room for one slot",
                );
                return Err(Error::Call("cl-p2p", why));
            }
            let half = batch.count / 2;
            pending.push(plan::Batch {
                start_slot: batch.start_slot,
                count: half,
                columns: batch.columns.clone(),
            });
            pending.push(plan::Batch {
                start_slot: batch.start_slot.saturating_add(half),
                count: batch.count.saturating_sub(half),
                columns: batch.columns,
            });
            continue;
        }
        let peer = peers.first().copied().unwrap_or("");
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
                let (from, envelope) = got.remove(index).expect("the custody index was present");
                let decoded = match column::decode::<E>(link, network, &envelope) {
                    Ok(decoded) => decoded,
                    Err(bad) => {
                        services.report(&from, bad.reason()).await?;
                        failed = true;
                        break;
                    }
                };
                if decoded.slot != slot || decoded.index != *index {
                    services.report(&from, Bad::Slot.reason()).await?;
                    failed = true;
                    break;
                }
                if decoded.root != block.root {
                    services.report(&from, Bad::Root.reason()).await?;
                    failed = true;
                    break;
                }
                if let Err(bad) =
                    column::check_fulu::<E>(&decoded, block.signature, &block.commitments)
                {
                    services.report(&from, bad.reason()).await?;
                    failed = true;
                    break;
                }
                let proofs = match column::into_proofs(decoded, &block.commitments) {
                    Ok(proofs) => proofs,
                    Err(bad) => {
                        services.report(&from, bad.reason()).await?;
                        failed = true;
                        break;
                    }
                };
                match services.verify(proofs).await? {
                    Verdict::Valid => columns.push((*index, envelope)),
                    Verdict::Reject => {
                        services.report(&from, "kzg").await?;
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
        let before = progress.imported.len();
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
        if progress.imported.len() != before {
            on_progress(progress);
        }
    }
    Ok(())
}

/// One peer failure is an empty answer from that peer. A contract break still stops the round.
fn peer_miss(error: &Error) -> bool {
    match error {
        Error::Call(_, why) => why.code() != ErrorCode::ContractViolation,
        Error::Custody(_) => false,
    }
}

/// Every slot of `batch` already has each column in `by_slot`.
fn batch_full(
    batch: &plan::Batch,
    by_slot: &BTreeMap<u64, BTreeMap<u64, (String, ethswarm_proto::common::Envelope)>>,
) -> bool {
    batch.slots().all(|slot| {
        batch.columns.iter().all(|index| {
            by_slot
                .get(&slot)
                .is_some_and(|got| got.contains_key(index))
        })
    })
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
