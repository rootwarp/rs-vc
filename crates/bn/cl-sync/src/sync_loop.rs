//! The loop of the service: it gives cl-chain an anchor if cl-chain has none.
//!
//! Each round starts with `ImportService/GetChainStatus` of cl-chain:
//!
//! | cl-chain | What the round does |
//! |---|---|
//! | has an anchor | nothing more. It fetches no anchor, also after a restart |
//! | says that it has none (`ERROR_CODE_NOT_FOUND`) | fetches the anchor of the operator, and hands it over |
//! | does not answer, or answers with another error | waits. It fetches nothing, because cl-chain can have an anchor |
//!
//! There is no range sync yet (#1778). So the loop only follows the status of cl-chain after that.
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

use crate::bootstrap::{hand_over, HandOverError};
use crate::checkpoint::checks::Chain;
use crate::checkpoint::fetch::{self, AnchorError};
use crate::settings::Checkpoint;
use ethswarm_proto::chain as chain_pb;
use ethswarm_proto::chain::import_service_client::ImportServiceClient;
use ethswarm_proto::sync as pb;
use ipc::{error::ErrorCode, ContractError, Link};
use network_config::{ChainConfig, Genesis};
use state_transition::Preset;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tokio::time::{sleep, timeout, Instant};
use tonic::codegen::{Body, Bytes, StdError};

/// What `GetSyncProgress` answers. An error is `RESOURCE_UNAVAILABLE`: the state is not known.
pub type Report = Result<pb::GetSyncProgressResponse, ContractError>;

/// The time for one `GetChainStatus`.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// How long after its fetch an anchor can go to cl-chain again \[est\]. It is short next to each
/// weak-subjectivity period, which has 256 epochs at least.
pub const MAX_ANCHOR_AGE: Duration = Duration::from_secs(3600);

/// Why the state is STALLED while cl-chain has an anchor.
pub const NO_RANGE_SYNC: &str =
    "cl-chain has an anchor, and this version of cl-sync has no range sync";

/// Why the state is STALLED if the config names no checkpoint.
pub const NO_CHECKPOINT: &str = "cl-chain has no anchor, and [sync] has no ws_checkpoint";

/// The waits of the loop.
#[derive(Clone, Copy, Debug)]
pub struct Waits {
    /// Between two rounds.
    pub poll: Duration,
    /// After the first fetch that did not reach a provider. It doubles with each one.
    pub retry: Duration,
    /// The longest wait between two fetches.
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

/// The loop. `T` is the transport to cl-chain.
#[derive(Debug)]
pub struct SyncLoop<T> {
    /// The transport to cl-chain.
    pub chain: T,
    /// The link of the streams to cl-chain.
    pub link: Link,
    /// The config of the network.
    pub config: ChainConfig,
    /// The genesis of the network.
    pub genesis: Genesis,
    /// The clock that the age of an anchor is judged by.
    pub clock: fn() -> SystemTime,
    /// The checkpoint of the operator and its two providers.
    pub checkpoint: Option<Checkpoint>,
    /// Where the fetch writes: a directory for the anchor only. Its parent must be there.
    pub anchor_dir: PathBuf,
    /// The waits.
    pub waits: Waits,
    /// What `GetSyncProgress` answers.
    pub progress: watch::Sender<Report>,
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
    T: tonic::client::GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// Runs until the operator has to act. The last report says why.
    pub async fn run<E: Preset>(self) {
        let mut client = ImportServiceClient::new(self.chain.clone());
        // Files can be there: those of an earlier run, or of this one.
        let mut files = true;
        // Why they stay, if the last try failed.
        let mut stay = String::new();
        let mut fetched: Option<Instant> = None;
        let mut retry = self.waits.retry;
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
                self.tell(Ok(pb::GetSyncProgressResponse {
                    state: pb::SyncState::Stalled.into(),
                    head_slot: status.head_slot,
                    anchor_slot: status.anchor_slot,
                    backfill_slot: status.anchor_slot,
                    reason: NO_RANGE_SYNC.into(),
                    ..Default::default()
                }));
                sleep(self.waits.poll).await;
                continue;
            }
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

/// The status of cl-chain, or `None` if it says that it has no anchor.
async fn chain_status<T>(
    client: &mut ImportServiceClient<T>,
) -> Result<Option<chain_pb::SyncStatus>, ContractError>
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
        Ok(answer) => match answer.into_inner().status {
            Some(status) => Ok(Some(status)),
            None => Err(ContractError::violation("an answer with no status")),
        },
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
