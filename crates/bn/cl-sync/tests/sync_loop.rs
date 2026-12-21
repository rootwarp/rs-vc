//! The loop of the service against a scripted cl-chain and the fixture checkpoint providers: when it
//! fetches an anchor, when it does not, and what it tells. `tests/bootstrap.rs` has the way to the real
//! cl-chain.

use cl_sync::checkpoint::config::Config;
use cl_sync::checkpoint::fetch::{ANCHOR_FILE, BLOCK_FILE, LOCK_FILE, RUN_LOG_FILE, STATE_FILE};
use cl_sync::settings::Checkpoint;
use cl_sync::sync_loop::{not_started, stalled, Report, SyncLoop, Waits, NO_CHECKPOINT};
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::sync::{GetSyncProgressResponse, SyncState};
use ipc::stub::StubStream;
use ipc::testkit::fixture::v1_link;
use ipc::testkit::{Connection, Mode, Server};
use ipc::ContractError;
use network_config::Genesis;
use pb::import_service_server::{ImportService, ImportServiceServer};
use std::future::Future;
use std::net::{Ipv6Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;
use testkit::anchor::fixtures::pinned_export;
use testkit::checkpoint_server::{CheckpointServer, Mode as Provider};
use tokio::sync::watch;
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};

mod support;

type Answer = Result<Option<pb::SyncStatus>, Status>;

/// How long one step may take.
const WAIT: Duration = Duration::from_secs(60);

/// A cl-chain that gives one answer to each `GetChainStatus`, and refuses each anchor.
struct Chain {
    answer: Answer,
    /// The calls of `GetChainStatus`.
    asked: AtomicU64,
    /// The calls of `BootstrapStream`.
    anchors: AtomicU64,
}

impl Chain {
    async fn start(answer: Answer) -> (Arc<Self>, Connection) {
        let chain = Arc::new(Self {
            answer,
            asked: AtomicU64::new(0),
            anchors: AtomicU64::new(0),
        });
        let service = ImportServiceServer::from_arc(Arc::clone(&chain));
        let server = Server::new(Routes::new(service));
        (chain, Mode::InProcess.connect(server).await)
    }
}

#[tonic::async_trait]
impl ImportService for Chain {
    type BootstrapStreamStream = StubStream<pb::BootstrapStreamResponse>;
    type ImportBatchStream = StubStream<pb::ImportBatchResponse>;

    async fn get_chain_status(
        &self,
        _: Request<pb::GetChainStatusRequest>,
    ) -> Result<Response<pb::GetChainStatusResponse>, Status> {
        let head_slot = self.asked.fetch_add(1, SeqCst);
        let mut status = self.answer.clone()?;
        // So that each answer is another report.
        if let Some(status) = &mut status {
            status.head_slot = head_slot;
        }
        Ok(Response::new(pb::GetChainStatusResponse {
            status,
            backfill: None,
        }))
    }

    async fn bootstrap(
        &self,
        _: Request<pb::BootstrapRequest>,
    ) -> Result<Response<pb::BootstrapResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn bootstrap_stream(
        &self,
        _: Request<Streaming<pb::BootstrapStreamRequest>>,
    ) -> Result<Response<Self::BootstrapStreamStream>, Status> {
        self.anchors.fetch_add(1, SeqCst);
        Err(ContractError::new(ErrorCode::Invalid, "scripted").to_status())
    }

    async fn import_batch(
        &self,
        _: Request<Streaming<pb::ImportBatchRequest>>,
    ) -> Result<Response<Self::ImportBatchStream>, Status> {
        Err(Status::unimplemented("not here"))
    }
}

/// The answer of a cl-chain with no anchor.
fn no_anchor() -> Answer {
    Err(ContractError::new(ErrorCode::NotFound, "no anchor").to_status())
}

/// A checkpoint of `operator` whose providers are at the URLs `a` and `b`.
fn checkpoint(operator: &CheckpointServer, a: &str, b: &str) -> Checkpoint {
    Checkpoint {
        ws: operator.anchor().ws_checkpoint().parse().unwrap(),
        providers: Config::from_toml(&support::providers("", a, b)).unwrap(),
    }
}

/// A checkpoint whose providers do not listen.
async fn nobody() -> Checkpoint {
    let operator = CheckpointServer::start(Provider::Match).await.unwrap();
    checkpoint(&operator, "http://127.0.0.1:1", "http://[::1]:1")
}

/// Runs the loop against `chain` in `dir` until `until`, which gets the reports, has its report, or
/// until the loop ends with its last one.
async fn run<F: Future<Output = Report>>(
    chain: &Connection,
    dir: &Path,
    checkpoint: Option<Checkpoint>,
    until: impl FnOnce(watch::Receiver<Report>) -> F,
) -> Report {
    run_at(support::GENESIS, chain, dir, checkpoint, until).await
}

/// [`run`] on a devnet with the genesis `genesis`.
async fn run_at<F: Future<Output = Report>>(
    genesis: Genesis,
    chain: &Connection,
    dir: &Path,
    checkpoint: Option<Checkpoint>,
    until: impl FnOnce(watch::Receiver<Report>) -> F,
) -> Report {
    let (progress, reports) = watch::channel(not_started());
    let sync = SyncLoop {
        chain: chain.transport.clone(),
        p2p: chain.transport.clone(),
        link: v1_link(),
        config: pinned_export().unwrap().config,
        genesis,
        clock: support::clock,
        checkpoint,
        anchor_dir: anchor_dir(dir),
        waits: Waits {
            poll: Duration::from_millis(1),
            retry: Duration::from_millis(1),
            retry_max: Duration::from_millis(4),
        },
        progress,
        start_backfill: Arc::default(),
        node_id: None,
        custody_group_count: 4,
    };
    tokio::select! {
        report = until(reports.clone()) => report,
        () = sync.run::<Minimal>() => reports.borrow().clone(),
        () = tokio::time::sleep(WAIT) => panic!("{:?}", reports.borrow()),
    }
}

/// For a loop that must end.
async fn the_end(_: watch::Receiver<Report>) -> Report {
    std::future::pending().await
}

fn anchor_dir(dir: &Path) -> PathBuf {
    dir.join("anchor")
}

/// A chain with an anchor gets no fetch, also after a restart. The files of an earlier run go.
#[tokio::test]
async fn a_chain_with_an_anchor_gets_no_other() {
    let status = pb::SyncStatus {
        anchor_slot: 7,
        ..Default::default()
    };
    let (chain, server) = Chain::start(Ok(Some(status))).await;
    let dir = tempfile::tempdir().unwrap();
    let files = [ANCHOR_FILE, BLOCK_FILE, STATE_FILE].map(|f| anchor_dir(dir.path()).join(f));
    std::fs::create_dir(anchor_dir(dir.path())).unwrap();
    for file in &files {
        std::fs::write(file, "x").unwrap();
    }
    let third = |mut reports: watch::Receiver<Report>| async move {
        let third = |report: &Report| report.as_ref().is_ok_and(|p| p.head_slot >= 2);
        let report = reports.wait_for(third).await.unwrap().clone();
        report
    };
    let last = run(&server, dir.path(), Some(nobody().await), third).await;
    let last = last.unwrap();
    let want = GetSyncProgressResponse {
        state: SyncState::Stalled.into(),
        head_slot: last.head_slot,
        backfill_slot: 7,
        anchor_slot: 7,
        reason: last.reason.clone(),
        ..Default::default()
    };
    assert_eq!(last, want);
    // The server has no cl-p2p.
    assert!(last.reason.starts_with("cl-p2p: "), "{}", last.reason);
    assert_eq!(chain.anchors.load(SeqCst), 0);
    assert!(!anchor_dir(dir.path()).join(RUN_LOG_FILE).exists());
    for file in files {
        assert!(!file.exists(), "{}", file.display());
    }
}

/// Files that cannot go, as another process has the directory, go in a later round.
#[tokio::test]
async fn the_files_go_once_the_directory_is_free() {
    let (_, server) = Chain::start(Ok(Some(pb::SyncStatus::default()))).await;
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(anchor_dir(dir.path())).unwrap();
    let state = anchor_dir(dir.path()).join(STATE_FILE);
    std::fs::write(&state, "x").unwrap();
    let lock = std::fs::File::create(anchor_dir(dir.path()).join(LOCK_FILE)).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let file = state.clone();
    let gone = |mut reports: watch::Receiver<Report>| async move {
        let third = |report: &Report| report.as_ref().is_ok_and(|p| p.head_slot >= 2);
        let report = reports.wait_for(third).await.unwrap().clone();
        assert!(file.exists(), "the lock does not hold");
        drop(lock);
        while file.exists() {
            reports.changed().await.unwrap();
        }
        report
    };
    run(&server, dir.path(), None, gone).await.unwrap();
    assert!(!state.exists());
}

/// Only NOT_FOUND says that there is no anchor. cl-chain can have one behind each other answer.
#[tokio::test]
async fn an_unclear_answer_starts_no_fetch() {
    let error = |code| Err(ContractError::new(code, "scripted").to_status());
    for (answer, why) in [
        (Err(Status::unavailable("no anchor yet")), "no anchor yet"),
        (Err(Status::not_found("a proxy")), "a proxy"),
        (Err(Status::permission_denied("off the ACL")), "off the ACL"),
        (error(ErrorCode::ResourceUnavailable), "scripted"),
        (error(ErrorCode::DeadlineExceeded), "scripted"),
        (Ok(None), "an answer with no status"),
    ] {
        let (chain, server) = Chain::start(answer).await;
        let dir = tempfile::tempdir().unwrap();
        let asked = Arc::clone(&chain);
        let third = |mut reports: watch::Receiver<Report>| async move {
            while asked.asked.load(SeqCst) < 3 {
                reports.changed().await.unwrap();
            }
            let report = reports.borrow().clone();
            report
        };
        let last = run(&server, dir.path(), Some(nobody().await), third).await;
        let last = last.expect_err(why);
        assert_eq!(last.code(), ErrorCode::ResourceUnavailable, "{why}");
        assert!(last.detail().contains(why), "{why}: {last}");
        assert!(!anchor_dir(dir.path()).exists(), "{why}: a fetch");
        assert_eq!(chain.anchors.load(SeqCst), 0, "{why}");
    }
}

#[tokio::test]
async fn without_a_checkpoint_the_sync_stops() {
    let (_, server) = Chain::start(no_anchor()).await;
    let dir = tempfile::tempdir().unwrap();
    let last = run(&server, dir.path(), None, the_end).await;
    assert_eq!(last, stalled(NO_CHECKPOINT));
    assert!(!anchor_dir(dir.path()).exists());
}

/// A wrong anchor ends the loop with the reason, and cl-chain gets none.
#[tokio::test]
async fn a_wrong_anchor_stops_the_sync() {
    use Provider::{Match, MismatchBlockRoot, MismatchStateRoot, Stale, WrongNetwork};
    let stale = Stale { epochs_past: 1 };
    for ([operator, a, b], reason) in [
        ([Match, Match, MismatchBlockRoot], "provider_mismatch: "),
        ([Match, MismatchBlockRoot, Match], "provider_mismatch: "),
        (
            [Match, MismatchBlockRoot, MismatchBlockRoot],
            "provider_mismatch: ws_root_mismatch: ",
        ),
        (
            [Match, Match, MismatchStateRoot],
            "provider_mismatch: state_root_mismatch: ",
        ),
        ([stale; 3], "stale: "),
        ([WrongNetwork; 3], "wrong_network: "),
    ] {
        let (chain, server) = Chain::start(no_anchor()).await;
        let dir = tempfile::tempdir().unwrap();
        let operator = CheckpointServer::start(operator).await.unwrap();
        let a = CheckpointServer::start(a).await.unwrap();
        let b = CheckpointServer::start_on(Ipv6Addr::LOCALHOST.into(), b);
        let b = b.await.unwrap();
        let checkpoint = checkpoint(&operator, &a.url(), &b.url());
        let genesis = match reason {
            "stale: " => support::stale_genesis(1),
            _ => support::GENESIS,
        };
        let last = run_at(genesis, &server, dir.path(), Some(checkpoint), the_end).await;
        let last = last.expect(reason);
        assert_eq!(last.state(), SyncState::Stalled, "{reason}");
        assert!(last.reason.starts_with(reason), "{reason}: {}", last.reason);
        assert_eq!(chain.anchors.load(SeqCst), 0, "{reason}");
        assert!(!anchor_dir(dir.path()).join(ANCHOR_FILE).exists());
    }
}

/// With one provider out of reach the loop tries again, and the other one alone gives no anchor.
#[tokio::test]
async fn one_provider_alone_gives_no_anchor() {
    let (chain, server) = Chain::start(no_anchor()).await;
    let dir = tempfile::tempdir().unwrap();
    let a = CheckpointServer::start(Provider::Match).await.unwrap();
    // Bound and not accepting HTTP: each connection to it ends.
    let closed = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
    let b = format!("http://{}", closed.local_addr().unwrap());
    std::thread::spawn(move || closed.incoming().for_each(drop));
    let log = anchor_dir(dir.path()).join(RUN_LOG_FILE);
    let runs = || {
        let log = std::fs::read_to_string(&log).unwrap_or_default();
        log.matches("\"event\":\"start\"").count()
    };
    let third = |mut reports: watch::Receiver<Report>| async move {
        while runs() < 3 {
            reports.changed().await.unwrap();
        }
        let held_up = |report: &Report| report.as_ref().is_ok_and(|p| !p.reason.is_empty());
        let report = reports.wait_for(held_up).await.unwrap().clone();
        report
    };
    let checkpoint = checkpoint(&a, &a.url(), &b);
    let last = run(&server, dir.path(), Some(checkpoint), third)
        .await
        .unwrap();
    assert_eq!(last.state(), SyncState::CheckpointFetch);
    // The first slot of epoch 2 of the Minimal preset.
    assert_eq!(last.target_slot, 16);
    assert!(last.reason.starts_with("transport: b: "), "{}", last.reason);
    assert_eq!(chain.anchors.load(SeqCst), 0);
    assert!(!anchor_dir(dir.path()).join(ANCHOR_FILE).exists());
}

/// cl-chain has the last word on an anchor that both providers confirm.
#[tokio::test]
async fn an_anchor_that_cl_chain_refuses_stops_the_sync() {
    let (chain, server) = Chain::start(no_anchor()).await;
    let dir = tempfile::tempdir().unwrap();
    let a = CheckpointServer::start(Provider::Match).await.unwrap();
    let b = CheckpointServer::start_on(Ipv6Addr::LOCALHOST.into(), Provider::Match);
    let b = b.await.unwrap();
    let checkpoint = checkpoint(&a, &a.url(), &b.url());
    let last = run(&server, dir.path(), Some(checkpoint), the_end)
        .await
        .unwrap();
    assert_eq!(last.state(), SyncState::Stalled);
    let want = "hand_over: cl-chain does not take the anchor: ";
    assert!(last.reason.starts_with(want), "{}", last.reason);
    assert_eq!(chain.anchors.load(SeqCst), 1);
}
