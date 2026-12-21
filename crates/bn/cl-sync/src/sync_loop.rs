//! The loop of the service: it gives cl-chain an anchor if cl-chain has none, then the blocks up to the
//! finalized checkpoint of the peers, and then those up to their head. Beside it, `backfill::fill` brings
//! the blocks below the anchor while the state is SYNCED.
//!
//! Each round starts with `ImportService/GetChainStatus` of cl-chain:
//!
//! | cl-chain | What the round does |
//! |---|---|
//! | has an anchor | gets the finalized range or the head range. It fetches no anchor, also after a restart |
//! | says that it has none (`ERROR_CODE_NOT_FOUND`) | fetches the anchor of the operator, and hands it over |
//! | does not answer, or answers with another error | waits. It fetches nothing, because cl-chain can have an anchor |
//!
//! # The finalized range
//!
//! `range::finalized` brings the blocks up to the last epoch that more than half of the peers of cl-p2p
//! finalized. With no peer, and after a run that ended early, the state is STALLED with the reason until the
//! next run. After a run that ended early the wait is at most [`Waits::retry_max`].
//!
//! Each run starts at the finalized checkpoint of cl-chain, whatever its head is: the head can be on another
//! branch. There is no run while that checkpoint is at the target of the peers. Else there is one for each
//! new target, so one in an epoch, and one more for each epoch of the clock in which the target stays. This
//! last one is there because the slots before a target can be empty, and a peer that leaves its blocks out
//! says the same. Blocks that cl-chain has already go through again, and cost it little.
//!
//! The report does not go back while a range runs, or after it ended early: the next `GetChainStatus` says
//! what is true then.
//!
//! # The head range
//!
//! With each finalized block, the target is the last slot that the heads of more than half of the peers
//! reached. A head after the slot of the clock is a false claim. So empty slots before now leave no gap:
//! the head of the peers stays behind the clock too.
//!
//! | The head of cl-chain | The state |
//! |---|---|
//! | at most 32 slots before the target | SYNCED. Gossip and the parent fetch of cl-chain bring the blocks, and the loop only looks |
//! | further behind | RANGE. `range::head` brings the blocks, in rounds with a bound on time and on requests |
//!
//! So SYNCED says only how far the head is. The EL can still have no verdict on it: `optimistic` and
//! `el_offline` are in `GetChainStatus` of cl-chain, and `GetSyncProgressResponse` has no field for them.
//!
//! After a round that reached the target the head can stay behind, because fork choice prefers another
//! branch. Then, and after a round in which no peer helped, the state is STALLED, with the waits of a
//! finalized range that ended early. The loop asks cl-chain in such a wait too. When gossip brought it to
//! where the range had to bring it, the wait ends, and the next round says what is left.
//!
//! One range runs at a time, so the ranges have one `ImportBatch` stream. The backfill opens one for each of
//! its requests.
//!
//! # The backfill in the report
//!
//! `backfill_slot` is the slot of the lowest block that cl-chain stored. The state stays SYNCED during the
//! backfill, and its reason says why the backfill waits or stopped.
//!
//! # The fetch
//!
//! [`checkpoint::fetch`](crate::checkpoint::fetch) takes the weak-subjectivity checkpoint of the
//! operator, and both providers must confirm it. One provider alone never gives an anchor. A
//! provider that cannot be reached is tried again, at most [`Waits::retry_max`] apart. Each other
//! error ends the loop: a wrong or mismatched anchor needs the operator. The service then stays up and
//! says why in `GetSyncProgress` and in the log. A restart tries again.
//!
//! # The files
//!
//! The anchor is in a directory of its own. A fetch starts with an empty one: an anchor of an earlier
//! run goes, because nobody checked its age since. One that this run fetched goes to cl-chain again
//! while it is younger than [`MAX_ANCHOR_AGE`]. When cl-chain has an anchor, the files go, as a state
//! can have 512 MiB. If they cannot go, each round tries again.

use crate::backfill::fill::Fill;
use crate::bootstrap::{hand_over, HandOverError};
use crate::checkpoint::checks::Chain;
use crate::checkpoint::fetch::{self, AnchorError};
use crate::range::finalized::{self, FinalizedRange};
use crate::range::head::{Ended, HeadRange, HeadWalk, MAX_LAG};
use crate::range::p2p::P2p;
use crate::range::peers::PeerId;
use crate::settings::Checkpoint;
use consensus_types::primitives::{Root, Slot};
use ethswarm_proto::chain as chain_pb;
use ethswarm_proto::chain::import_service_client::ImportServiceClient;
use ethswarm_proto::sync as pb;
use ipc::{error::ErrorCode, ContractError, Link};
use network_config::digest::current_epoch;
use network_config::{ChainConfig, Genesis};
use state_transition::Preset;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{watch, Notify};
use tokio::time::{sleep, timeout, Instant};
use tonic::codegen::{Body, Bytes, StdError};

/// What `GetSyncProgress` answers. An error is `RESOURCE_UNAVAILABLE`: the state is not known.
pub type Report = Result<pb::GetSyncProgressResponse, ContractError>;

/// The time for one `GetChainStatus`.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// How long after its fetch an anchor can go to cl-chain again \[est\]. It is short next to each
/// weak-subjectivity period, which has 256 epochs at least.
pub const MAX_ANCHOR_AGE: Duration = Duration::from_secs(3600);

/// Why the state is STALLED while no peer says how far the chain is.
pub const NO_PEER: &str =
    "cl-p2p has no peer with a finalized checkpoint and a head that can be true";

/// Why the state is STALLED if the blocks up to the target do not move the head.
pub const HEAD_STAYS: &str =
    "cl-chain has blocks up to the head of the peers, and its own head is on another branch";

/// Why the state is STALLED if no claim of a peer can be judged.
pub const BEFORE_GENESIS: &str = "the clock of this host is before the genesis of the network";

/// Why the state is STALLED if the config names no checkpoint.
pub const NO_CHECKPOINT: &str = "cl-chain has no anchor, and [sync] has no ws_checkpoint";

/// The waits of the loop.
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    /// Between two rounds.
    pub poll: Duration,
    /// After the first fetch that did not reach a provider, or the first range that ended early. It
    /// doubles with each one.
    pub retry: Duration,
    /// The longest wait between two of them.
    pub retry_max: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(5),
            retry: Duration::from_secs(10),
            retry_max: Duration::from_secs(300),
        }
    }
}

/// The loop. `T` is the transport to cl-chain and to cl-p2p.
#[derive(Debug)]
pub struct SyncLoop<T> {
    /// The transport to cl-chain.
    pub chain: T,
    /// The transport to cl-p2p.
    pub p2p: T,
    /// The link of the streams to both.
    pub link: Link,
    /// The config of the network.
    pub config: ChainConfig,
    /// The genesis of the network.
    pub genesis: Genesis,
    /// The clock that the age of an anchor and the claims of the peers are judged by.
    pub clock: fn() -> SystemTime,
    /// The checkpoint of the operator and its two providers.
    pub checkpoint: Option<Checkpoint>,
    /// Where the fetch writes: a directory for the anchor only. Its parent must be there.
    pub anchor_dir: PathBuf,
    /// The waits.
    pub waits: Waits,
    /// What `GetSyncProgress` answers.
    pub progress: watch::Sender<Report>,
    /// `StartBackfill`: a backfill that waits or stopped tries again now.
    pub start_backfill: Arc<Notify>,
    pub node_id: Option<consensus_types::primitives::U256>,
    pub custody_group_count: u64,
}

/// The report before the first round.
pub fn not_started() -> Report {
    unknown("cl-chain was not asked yet")
}

/// The report of a sync that stands still because of `reason`.
pub fn stalled(reason: &str) -> Report {
    Ok(pb::GetSyncProgressResponse {
        state: pb::SyncState::Stalled.into(),
        reason: bounded(reason),
        ..Default::default()
    })
}

fn unknown(why: impl Into<String>) -> Report {
    Err(ContractError::new(ErrorCode::ResourceUnavailable, why))
}

/// `reason` within the limit of the proto, which is the one of an error detail.
fn bounded(reason: &str) -> String {
    ipc::error::wire_error(ErrorCode::ResourceUnavailable, reason).detail
}

/// What `GetChainStatus` says.
pub(crate) struct ChainStatus {
    sync: chain_pb::SyncStatus,
    /// `None` if cl-chain cannot say it now.
    pub(crate) backfill: Option<chain_pb::BackfillProgress>,
}

/// What the loop knows of the ranges.
#[derive(Default)]
struct Place {
    /// The target of the last finalized range that came to it, and the slot of the clock then.
    reached: Option<(Slot, Slot)>,
    /// The peers that said that the last slots before a target are empty.
    empty_tail: BTreeSet<PeerId>,
    /// The last slot that cl-chain took in the last run.
    imported: Slot,
    /// The same of the last run that ended early.
    stood_at: Slot,
    walk: HeadWalk,
    /// `None` if no range ran in the last round.
    enough: Option<Enough>,
}

/// Where cl-chain needs the last range no more.
enum Enough {
    /// Its finalized checkpoint is here.
    Finalized(Slot),
    /// Its head is here.
    Head(Slot),
}

impl Enough {
    fn is_there<E: Preset>(&self, status: &chain_pb::SyncStatus) -> bool {
        match self {
            Self::Finalized(slot) => start::<E>(status).is_ok_and(|(at, _)| at >= *slot),
            Self::Head(slot) => status.head_slot >= *slot,
        }
    }
}

impl Place {
    /// The target that a run came to less than `epoch` slots before `now`, or 0. Its last slots can be empty,
    /// so the status of cl-chain does not say it.
    fn reached(&self, now: Slot, epoch: u64) -> Slot {
        let holds = |at: Slot| now.checked_sub(at).is_some_and(|age| age < epoch);
        let reached = self.reached.filter(|(_, at)| holds(*at));
        reached.map_or(0, |(target, _)| target)
    }
}

/// What the anchor needs next.
enum Next {
    /// Another round after the poll wait.
    Round,
    /// Another round after the retry wait.
    Retry,
    /// The operator.
    Stop(String),
}

impl<T> SyncLoop<T>
where
    T: tonic::client::GrpcService<tonic::body::Body> + Clone + Send + Sync,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Runs until the operator has to act. The last report says why.
    pub async fn run<E: Preset>(self) {
        let p2p = P2p::new(self.p2p.clone(), self.link.clone());
        let (why, backfill) = watch::channel(String::new());
        let fill = Fill {
            sync: &self,
            p2p: &p2p,
            why,
        };
        tokio::select! {
            () = self.rounds::<E>(&p2p, &backfill) => {}
            never = fill.run::<E>() => match never {},
        }
    }

    /// [`Self::run`] without the backfill, which says in `backfill` why it waits.
    async fn rounds<E: Preset>(&self, p2p: &P2p<T>, backfill: &watch::Receiver<String>) {
        let mut client = ImportServiceClient::new(self.chain.clone());
        // Files can be there: those of an earlier run, or of this one.
        let mut files = true;
        // Why they stay, if the last try failed.
        let mut stay = String::new();
        let mut fetched: Option<Instant> = None;
        let mut retry = self.waits.retry;
        let mut place = Place::default();
        loop {
            let status = match chain_status(&mut client).await {
                Ok(status) => status,
                Err(why) => {
                    self.tell(unknown(format!("the status of cl-chain: {why}")));
                    sleep(self.waits.poll).await;
                    continue;
                }
            };
            if let Some(status) = status {
                if files {
                    let why = match fetch::discard(&self.anchor_dir) {
                        Ok(()) => String::new(),
                        Err(e) => e.to_string(),
                    };
                    if !why.is_empty() && why != stay {
                        tracing::warn!(error = why, "the files of the anchor stay");
                    }
                    (files, fetched, stay) = (!why.is_empty(), None, why);
                }
                match self.range::<E>(p2p, &status, &mut place, backfill).await {
                    Ok(()) => {
                        retry = self.waits.retry;
                        sleep(self.waits.poll).await;
                    }
                    Err(why) => {
                        self.change(|progress| {
                            progress.set_state(pb::SyncState::Stalled);
                            progress.reason = bounded(&why);
                        });
                        if place.imported > place.stood_at {
                            (place.stood_at, retry) = (place.imported, self.waits.retry);
                        }
                        self.wait::<E>(&mut client, retry, place.enough.as_ref())
                            .await;
                        retry = (retry * 2).min(self.waits.retry_max);
                    }
                }
                continue;
            }
            place = Place::default();
            let Some(checkpoint) = &self.checkpoint else {
                return self.stop(NO_CHECKPOINT);
            };
            files = true;
            match self.anchor::<E>(checkpoint, &mut fetched).await {
                Next::Round => {
                    retry = self.waits.retry;
                    sleep(self.waits.poll).await;
                }
                Next::Retry => {
                    sleep(retry).await;
                    retry = (retry * 2).min(self.waits.retry_max);
                }
                Next::Stop(why) => return self.stop(&why),
            }
        }
    }

    /// Brings the blocks up to the finalized checkpoint of the peers, or else up to their head, if cl-chain
    /// does not have them. The error says why a range ended early.
    async fn range<E: Preset>(
        &self,
        p2p: &P2p<T>,
        status: &ChainStatus,
        place: &mut Place,
        backfill: &watch::Receiver<String>,
    ) -> Result<(), String> {
        place.enough = None;
        let view = match finalized::peers(p2p).await {
            Ok(view) => view,
            Err(why) => {
                self.still(status, 0, &why);
                return Ok(());
            }
        };
        let peers = view.count();
        let Some(now) = self.slot() else {
            self.still(status, peers, BEFORE_GENESIS);
            return Ok(());
        };
        let epoch = E::slots_per_epoch();
        let finalized = view.finalized_epoch(now, epoch);
        let Some((finalized, head)) = finalized.zip(view.head_slot(now, epoch)) else {
            self.still(status, peers, NO_PEER);
            return Ok(());
        };
        let start = match start::<E>(&status.sync) {
            Ok(start) => start,
            Err(why) => {
                self.still(status, peers, &why);
                return Err(why);
            }
        };
        let finalized = finalized.saturating_mul(epoch);
        let is_finalized = finalized > start.0.max(place.reached(now, epoch));
        let target = if is_finalized { finalized } else { head };
        let at = pb::GetSyncProgressResponse {
            target_slot: target,
            peers: count(peers),
            ..anchored(status)
        };
        if !is_finalized && is_near(&status.sync, target) {
            place.walk.end();
            self.tell(Ok(pb::GetSyncProgressResponse {
                state: pb::SyncState::Synced.into(),
                reason: bounded(&backfill.borrow()),
                ..at
            }));
            return Ok(());
        }
        self.tell(Ok(pb::GetSyncProgressResponse {
            state: pb::SyncState::Range.into(),
            ..at
        }));
        let last = AtomicU64::new(0);
        let imported = |slot| {
            last.fetch_max(slot, Relaxed);
            self.change(|progress| progress.head_slot = progress.head_slot.max(slot));
        };
        if is_finalized {
            place.enough = Some(Enough::Finalized(target));
            let range = FinalizedRange {
                chain: self.chain.clone(),
                p2p,
                start,
                target,
                poll: self.waits.poll,
                imported: &imported,
                connected: &|peers| self.change(|progress| progress.peers = count(peers)),
            };
            let end = range.run::<E>(view, &mut place.empty_tail).await;
            place.imported = last.load(Relaxed);
            end?;
            place.reached = Some((target, self.slot().unwrap_or(now)));
            return Ok(());
        }
        place.enough = Some(Enough::Head(target.saturating_sub(MAX_LAG)));
        let range = HeadRange {
            chain: self.chain.clone(),
            p2p,
            head: status.sync.head_slot,
            checkpoint: start.0,
            target,
            now,
            imported: &imported,
        };
        let end = range.run::<E>(view, &mut place.walk).await;
        place.imported = last.load(Relaxed);
        if end? == Ended::Paused {
            return Ok(());
        }
        match chain_status(&mut ImportServiceClient::new(self.chain.clone())).await {
            Ok(Some(ChainStatus { sync: status, .. })) if !is_near(&status, target) => {
                // A later target alone is no progress.
                place.imported = status.head_slot;
                self.change(|progress| progress.head_slot = status.head_slot);
                Err(HEAD_STAYS.into())
            }
            // The next round asks again.
            _ => Ok(()),
        }
    }

    /// Waits for `time` after a range that ended early, or until cl-chain is at `enough`. An answer with no
    /// head ends the wait too: the next round says what it means.
    async fn wait<E: Preset>(
        &self,
        client: &mut ImportServiceClient<T>,
        time: Duration,
        enough: Option<&Enough>,
    ) {
        let by = Instant::now() + time;
        loop {
            let left = by.saturating_duration_since(Instant::now());
            sleep(left.min(self.waits.poll)).await;
            if Instant::now() >= by {
                return;
            }
            match chain_status(client).await {
                Ok(Some(ChainStatus { sync: status, .. }))
                    if !enough.is_some_and(|e| e.is_there::<E>(&status)) =>
                {
                    self.change(|progress| progress.head_slot = status.head_slot);
                }
                _ => return,
            }
        }
    }

    /// Says that a cl-chain with `status` gets no blocks now, and why. cl-p2p has `peers` peers.
    fn still(&self, status: &ChainStatus, peers: usize, why: &str) {
        self.tell(Ok(pb::GetSyncProgressResponse {
            peers: count(peers),
            reason: bounded(why),
            ..anchored(status)
        }));
    }

    /// Reports what `change` makes of the last report.
    fn change(&self, change: impl FnOnce(&mut pb::GetSyncProgressResponse)) {
        let mut report = self.progress.borrow().clone();
        if let Ok(progress) = &mut report {
            change(progress);
        }
        self.tell(report);
    }

    /// The slot of now, or `None` before the genesis.
    pub(crate) fn slot(&self) -> Option<Slot> {
        let now = (self.clock)().duration_since(UNIX_EPOCH).ok()?;
        let slot_ms = self.config.slot_duration_ms();
        // With one slot in each epoch, the epoch is the slot.
        current_epoch(self.genesis.genesis_time, slot_ms, 1, now.as_millis()).ok()
    }

    /// Fetches the anchor of `checkpoint`, unless `fetched` says when this run did, and hands it
    /// over.
    async fn anchor<E: Preset>(
        &self,
        checkpoint: &Checkpoint,
        fetched: &mut Option<Instant>,
    ) -> Next {
        let ws = checkpoint.ws;
        if fetched.is_none_or(|at| at.elapsed() > MAX_ANCHOR_AGE) {
            *fetched = None;
            self.fetching::<E>(checkpoint, "");
            let chain = Chain {
                config: &self.config,
                genesis: self.genesis,
                clock: &self.clock,
            };
            let anchor = match fetch::discard(&self.anchor_dir) {
                Ok(()) => {
                    let (config, dir) = (&checkpoint.providers, &self.anchor_dir);
                    fetch::run_config::<E>(config, dir, ws, &chain).await
                }
                Err(e) => Err(e),
            };
            match anchor {
                Ok(anchor) => {
                    let (slot, root) = (anchor.slot, anchor.block_root);
                    tracing::info!(slot, %root, "both providers confirm the anchor");
                    *fetched = Some(Instant::now());
                }
                Err(e) if unreachable(&e) => {
                    let why = format!("{}: {e}", e.name());
                    self.fetching::<E>(checkpoint, &why);
                    return Next::Retry;
                }
                Err(e) => return Next::Stop(refused(&e)),
            }
        }
        match hand_over(self.chain.clone(), &self.link, &self.anchor_dir).await {
            Ok(status) => {
                tracing::info!(slot = status.anchor_slot, "cl-chain has the anchor");
                Next::Round
            }
            Err(e @ HandOverError::NoAnswer(_)) => {
                self.fetching::<E>(checkpoint, &e.to_string());
                Next::Round
            }
            Err(e) => Next::Stop(format!("hand_over: {e}")),
        }
    }

    /// Says that the anchor is on its way, and what holds it up.
    fn fetching<E: Preset>(&self, checkpoint: &Checkpoint, reason: &str) {
        self.tell(Ok(pb::GetSyncProgressResponse {
            state: pb::SyncState::CheckpointFetch.into(),
            target_slot: checkpoint.ws.epoch.saturating_mul(E::slots_per_epoch()),
            reason: bounded(reason),
            ..Default::default()
        }));
    }

    /// The last report.
    fn stop(&self, why: &str) {
        let _ = self.progress.send_replace(stalled(why));
        tracing::error!(
            reason = why,
            "the sync stopped: correct the cause, then restart cl-sync"
        );
    }

    /// Reports, with a log line if more than the slots changed.
    fn tell(&self, report: Report) {
        let what = |report: &Report| match report {
            Ok(progress) => (Some(progress.state()), progress.reason.clone()),
            Err(why) => (None, why.detail().to_owned()),
        };
        let last = self.progress.send_replace(report.clone());
        if what(&last) == what(&report) {
            return;
        }
        match &report {
            Ok(progress) => tracing::info!(
                state = progress.state().as_str_name(),
                head_slot = progress.head_slot,
                anchor_slot = progress.anchor_slot,
                reason = progress.reason,
                "sync"
            ),
            Err(why) => tracing::warn!(error = %why, "the sync waits for cl-chain"),
        }
    }
}

/// Whether the head of a cl-chain with `status` needs no range to the head `target` of the peers.
fn is_near(status: &chain_pb::SyncStatus, target: Slot) -> bool {
    target.saturating_sub(status.head_slot) <= MAX_LAG
}

fn count(peers: usize) -> u32 {
    u32::try_from(peers).unwrap_or(u32::MAX)
}

/// The progress of a cl-chain with `status` that stands still. The caller gives the reason.
fn anchored(status: &ChainStatus) -> pb::GetSyncProgressResponse {
    let ChainStatus { sync, backfill } = status;
    let oldest = backfill.as_ref().map(|backfill| backfill.oldest_slot);
    pb::GetSyncProgressResponse {
        state: pb::SyncState::Stalled.into(),
        head_slot: sync.head_slot,
        anchor_slot: sync.anchor_slot,
        backfill_slot: oldest.unwrap_or(sync.anchor_slot),
        ..Default::default()
    }
}

/// Where the finalized range of a cl-chain with `status` starts: the finalized checkpoint. Until the
/// chain finalizes an epoch after the anchor, the checkpoint is the anchor. Its block can be later than
/// the start of its epoch then, and the range starts after that block.
fn start<E: Preset>(status: &chain_pb::SyncStatus) -> Result<(Slot, Root), String> {
    let no_root = || "cl-chain: a status with no finalized root".to_owned();
    let finalized = status.finalized.as_ref().ok_or_else(no_root)?;
    let root: [u8; 32] = finalized
        .root
        .as_slice()
        .try_into()
        .map_err(|_| no_root())?;
    let slot = finalized.epoch.saturating_mul(E::slots_per_epoch());
    Ok((slot.max(status.anchor_slot), root.into()))
}

/// The status of cl-chain, or `None` if it says that it has no anchor.
pub(crate) async fn chain_status<T>(
    client: &mut ImportServiceClient<T>,
) -> Result<Option<ChainStatus>, ContractError>
where
    T: tonic::client::GrpcService<tonic::body::Body>,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let call = client.get_chain_status(chain_pb::GetChainStatusRequest {});
    let answer = timeout(STATUS_TIMEOUT, call).await.map_err(|_| {
        let why = format!("no answer in {STATUS_TIMEOUT:?}");
        ContractError::new(ErrorCode::DeadlineExceeded, why)
    })?;
    match answer {
        Ok(answer) => {
            let chain_pb::GetChainStatusResponse { status, backfill } = answer.into_inner();
            let sync =
                status.ok_or_else(|| ContractError::violation("an answer with no status"))?;
            Ok(Some(ChainStatus { sync, backfill }))
        }
        Err(status) => match ContractError::from_status(&status) {
            why if why.code() == ErrorCode::NotFound => Ok(None),
            why => Err(why),
        },
    }
}

/// Whether a provider did not answer, so that the same fetch can work later.
fn unreachable(error: &AnchorError) -> bool {
    matches!(
        error,
        AnchorError::Transport { .. }
            | AnchorError::Timeout { .. }
            | AnchorError::HttpStatus { .. }
    )
}

/// Why no anchor comes from this fetch, for the operator.
fn refused(error: &AnchorError) -> String {
    match error.refusal() {
        Some(reason) => format!(
            "{}: {}: {error}. {}",
            reason.code(),
            error.name(),
            reason.operator_text()
        ),
        None => format!("{}: {error}", error.name()),
    }
}
