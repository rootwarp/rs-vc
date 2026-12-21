//! The hand-over of an anchor directory to cl-chain: to its real `BootstrapStream` server, and to a
//! scripted one that fails or lies.

use cl_chain::core::publish::Publisher;
use cl_chain::core::{queue, ChainCore};
use cl_chain::events::ChainEvents;
use cl_chain::import::bootstrap::{BootstrapError, InstallAnchor};
use cl_chain::import::install::{Installer, Parts};
use cl_chain::import::service::ImportServer;
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::persist::budget::{Budget, DiskBudget};
use cl_chain::persist::durable::FileSet;
use cl_chain::verify::client::BlsOutcome;
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use cl_chain::verify::key_feeds::KeyFeeds;
use cl_sync::bootstrap::{hand_over, HandOverError, ATTEMPTS};
use cl_sync::checkpoint::config::Config;
use cl_sync::checkpoint::fetch::{
    root_hex, Anchor, FileRecord, ANCHOR_FILE, BLOCK_FILE, STATE_FILE,
};
use cl_sync::settings::Checkpoint;
use cl_sync::sync_loop::{not_started, SyncLoop, Waits};
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ethswarm_proto::sync::SyncState;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ipc::error::wire_error;
use ipc::fence::{FencedRequest, FencedResult};
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{tempdir, Connection, Mode, Server};
use ipc::{ContractError, Link};
use pb::bootstrap_stream_request::Frame;
use pb::bootstrap_stream_request_body::Part;
use pb::bootstrap_stream_response_body::Result as Answer;
use pb::import_service_server::{ImportService, ImportServiceServer};
use sha2::{Digest, Sha256};
use state_transition::SignatureSet;
use std::collections::VecDeque;
use std::net::Ipv6Addr;
use std::path::Path;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
use testkit::anchor::fixtures::pinned_export;
use testkit::checkpoint_server::{self, CheckpointServer, CLOCK};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::service::Routes;
use tonic::transport::Endpoint;
use tonic::{Request, Response, Status, Streaming};

mod support;

/// The first Gloas slot of the fixture schedule.
const SLOT: u64 = 353_024 * SLOTS_PER_EPOCH;
const ROOT: Root = Root::repeat_byte(0xab);

/// An anchor directory with `state`. cl-chain gets its bytes as they are, so they need not decode.
fn anchor_dir(state: Vec<u8>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, bytes: &[u8]| {
        std::fs::write(dir.path().join(name), bytes).unwrap();
        FileRecord {
            file: name.into(),
            sha256: alloy_primitives::hex::encode(Sha256::digest(bytes)),
            bytes: bytes.len() as u64,
            provider: "a".into(),
        }
    };
    let record = Anchor {
        ws_checkpoint: String::new(),
        block_root: root_hex(&ROOT),
        slot: SLOT,
        epoch: SLOT / SLOTS_PER_EPOCH,
        finalized_epoch: SLOT / SLOTS_PER_EPOCH,
        state_root: root_hex(&Root::ZERO),
        fork: "gloas".into(),
        block: file(BLOCK_FILE, b"block"),
        state: file(STATE_FILE, &state),
        providers: Vec::new(),
        fetched_at: String::new(),
    };
    let record = serde_json::to_vec(&record).unwrap();
    std::fs::write(dir.path().join(ANCHOR_FILE), record).unwrap();
    dir
}

/// The status of a chain that has the anchor and nothing more.
fn status() -> pb::SyncStatus {
    pb::SyncStatus {
        head_slot: SLOT,
        head_root: ROOT.0.to_vec(),
        anchor_slot: SLOT,
        ..Default::default()
    }
}

/// An install that keeps what it gets, and refuses it if `refuse`.
#[derive(Default)]
struct Install {
    refuse: bool,
    got: Mutex<Vec<pb::BootstrapRequest>>,
}

impl InstallAnchor for Install {
    fn install(&self, anchor: pb::BootstrapRequest) -> Result<pb::SyncStatus, BootstrapError> {
        self.got.lock().unwrap().push(anchor);
        if self.refuse {
            let (block, computed) = (ROOT, Root::ZERO);
            return Err(BootstrapError::RootMismatch { block, computed });
        }
        Ok(status())
    }

    fn may_have_anchor(&self) -> bool {
        false
    }
}

/// The real cl-chain server with `install`.
async fn chain(install: Arc<dyn InstallAnchor>, link: &Link, mode: &Mode) -> Connection {
    serve(link, mode, |imports| imports.with_anchor_install(install)).await
}

/// The real cl-chain server with the parts that `with` gives it.
async fn serve(
    link: &Link,
    mode: &Mode,
    with: impl FnOnce(ImportServer<Minimal>) -> ImportServer<Minimal>,
) -> Connection {
    let (stop, stopped) = watch::channel(false);
    // The server ends its streams when the sender is gone.
    std::mem::forget(stop);
    let (core, _) = queue::<Minimal>(1);
    let imports = with(ImportServer::new(link.clone(), core, stopped));
    mode.connect(Server::new(Routes::new(imports.into_service())))
        .await
}

#[tokio::test(flavor = "multi_thread")]
async fn an_anchor_of_three_chunks_reaches_the_install_whole() {
    let state: Vec<u8> = (0..2 * MAX_PAYLOAD_SIZE + 1).map(|i| i as u8).collect();
    let dir = anchor_dir(state.clone());
    let sockets = tempdir();
    for mode in [Mode::InProcess, Mode::over_uds(sockets.path())] {
        let install = Arc::new(Install::default());
        let server = chain(install.clone(), &v1_link(), &mode).await;
        let got = hand_over(server.transport.clone(), &v1_link(), dir.path()).await;
        assert_eq!(got.unwrap(), status(), "{}", mode.name());
        let got = install.got.lock().unwrap();
        let [anchor] = got.as_slice() else {
            panic!("{}: {} installs", mode.name(), got.len());
        };
        let part = |envelope: &Option<Envelope>| {
            let envelope = envelope.clone().unwrap();
            (envelope.payload_type(), envelope.slot, envelope.ssz)
        };
        let want = (PayloadType::SignedBeaconBlock, SLOT, b"block".to_vec());
        assert_eq!(part(&anchor.block), want);
        let (kind, slot, ssz) = part(&anchor.state);
        assert_eq!((kind, slot), (PayloadType::BeaconState, SLOT));
        assert!(ssz == state, "{}: other state bytes", mode.name());
        assert_eq!(anchor.payload_envelope, None);
    }
}

struct AllValid;

impl DepositVerifier for AllValid {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        Box::pin(async move { vec![BlsOutcome::Valid; sets.len()] })
    }
}

/// The whole way: the fetch from two providers, the hand-over, and the real install. With an empty
/// boundary slot the providers also serve the state that was advanced to it, and the anchor is the
/// block before it with its post-state.
#[tokio::test(flavor = "multi_thread")]
async fn a_fetched_anchor_starts_the_core() {
    use checkpoint_server::Mode::{EmptyBoundary, Match, NonEmptyBoundary};
    for (mode, slot) in [(Match, 16), (NonEmptyBoundary, 16), (EmptyBoundary, 15)] {
        starts_the_core(mode, slot).await;
    }
}

async fn starts_the_core(honest: checkpoint_server::Mode, slot: u64) {
    let (dir, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let out = dir.path().join("out");
    let anchor = support::fetch_at([honest; 3], support::GENESIS, CLOCK, &out)
        .await
        .unwrap();
    assert_eq!((anchor.slot, anchor.finalized_epoch), (slot, 2));

    let (server, link, cores) = new_chain(data.path()).await;
    for time in ["first", "second"] {
        let got = hand_over(server.transport.clone(), &link, &out).await;
        let got = got.unwrap_or_else(|e| panic!("{time}: {e}"));
        assert_eq!(got.anchor_slot, anchor.slot, "{time}");
        let root = Root::from_slice(&got.head_root);
        assert_eq!(format!("{root:#x}"), anchor.block_root, "{time}");
    }
    assert_eq!(cores.try_iter().count(), 1, "one core");
    let base = FileSet::open(data.path()).unwrap().1.base.unwrap();
    let fetched = std::fs::read(out.join(STATE_FILE)).unwrap();
    assert!(base.state == fetched, "{honest:?}: the state as it came");
}

/// The real cl-chain with no anchor, and its files in `data`: `GetChainStatus` and `BootstrapStream`
/// as node mode serves them. The core that an install starts goes out.
async fn new_chain(data: &Path) -> (Connection, Link, Receiver<ChainCore<Minimal>>) {
    let config = pinned_export().unwrap().config;
    let net = ChainNetwork::new("cl-sync/test", config.clone(), support::GENESIS).unwrap();
    let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
    let max_size = MIN_MAX_SIZE;
    let env = open_writer(&data.join("env"), WriterOptions { max_size }).unwrap();
    let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
    let parts = Parts {
        config,
        genesis: support::GENESIS,
        env: Arc::new(env),
        deposits: Arc::new(AllValid),
        feeds: KeyFeeds::new(
            VerifyServiceClient::new(nowhere),
            link.clone(),
            watch::channel(false).1,
        ),
        runtime: Handle::current(),
        disk_budget: Arc::new(Budget::new(DiskBudget::default().caps())),
    };
    let (files, loaded) = FileSet::open(data).unwrap();
    let (started, cores) = std::sync::mpsc::channel();
    let (publisher, views) = Publisher::new(ChainEvents::new(link.slots_per_epoch()));
    let installer = Installer::<Minimal>::new(parts, files, &loaded, move |core| {
        let core = core.with_publisher(publisher);
        started.send(core.map_err(std::io::Error::other)?).unwrap();
        Ok(())
    })
    .unwrap();
    let server = serve(&link, &Mode::InProcess, |imports| {
        imports
            .with_anchor_install(Arc::new(installer))
            .with_status(views)
    })
    .await;
    (server, link, cores)
}

/// The whole way of the service: cl-chain says that it has no anchor, so the loop fetches the one of
/// the operator and hands it over. The status then has it, and the files are gone.
#[tokio::test(flavor = "multi_thread")]
async fn the_loop_gives_a_new_chain_its_anchor() {
    let (dir, data) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (server, link, cores) = new_chain(data.path()).await;
    let a = CheckpointServer::start(checkpoint_server::Mode::Match);
    let a = a.await.unwrap();
    let b = CheckpointServer::start_on(Ipv6Addr::LOCALHOST.into(), checkpoint_server::Mode::Match);
    let b = b.await.unwrap();
    let anchor_dir = dir.path().join("anchor");
    let (progress, mut reports) = watch::channel(not_started());
    let sync = SyncLoop {
        chain: server.transport.clone(),
        p2p: server.transport.clone(),
        link,
        config: pinned_export().unwrap().config,
        genesis: support::GENESIS,
        clock: support::clock,
        checkpoint: Some(Checkpoint {
            ws: a.anchor().ws_checkpoint().parse().unwrap(),
            providers: Config::from_toml(&support::providers("", &a.url(), &b.url())).unwrap(),
        }),
        anchor_dir: anchor_dir.clone(),
        waits: Waits {
            poll: Duration::from_millis(10),
            ..Waits::default()
        },
        progress,
        start_backfill: Arc::default(),
        node_id: None,
        custody_group_count: 4,
    };
    let anchored = reports.wait_for(|report| match report {
        // Then it asks for the peers, and the server has no cl-p2p.
        Ok(progress) => progress.reason.starts_with("cl-p2p: "),
        Err(_) => false,
    });
    let anchored = tokio::select! {
        anchored = anchored => anchored.unwrap().clone().unwrap(),
        () = sync.run::<Minimal>() => panic!("the loop ended"),
        () = tokio::time::sleep(Duration::from_secs(120)) => panic!("no anchor in time"),
    };
    assert_eq!(anchored.state(), SyncState::Stalled);
    assert_eq!((anchored.head_slot, anchored.anchor_slot), (16, 16));
    assert_eq!(cores.try_iter().count(), 1, "one core");
    for file in [ANCHOR_FILE, BLOCK_FILE, STATE_FILE] {
        assert!(!anchor_dir.join(file).exists(), "{file} stays");
    }
}

/// `anchor.json` is the commit marker of a fetch, and it names the bytes of both files.
#[tokio::test]
async fn only_the_files_that_the_record_names_are_handed_over() {
    let whole = vec![7; MAX_PAYLOAD_SIZE + 1];
    let write =
        |dir: &Path, file: &str, bytes: &[u8]| std::fs::write(dir.join(file), bytes).unwrap();
    let edited = || {
        let mut state = whole.clone();
        *state.last_mut().unwrap() = 8;
        state
    };
    type Edit<'a> = Box<dyn Fn(&Path) + 'a>;
    let cases: [(&str, Edit, &str); 8] = [
        (
            "no record",
            Box::new(|d| std::fs::remove_file(d.join(ANCHOR_FILE)).unwrap()),
            "has no anchor.json",
        ),
        (
            "no directory",
            Box::new(|d| std::fs::remove_dir_all(d).unwrap()),
            "has no anchor.json",
        ),
        (
            "a broken record",
            Box::new(|d| write(d, ANCHOR_FILE, b"{")),
            "anchor.json: EOF",
        ),
        (
            "no state",
            Box::new(|d| std::fs::remove_file(d.join(STATE_FILE)).unwrap()),
            "state.ssz: No such file",
        ),
        (
            "another block",
            Box::new(|d| write(d, BLOCK_FILE, b"blocj")),
            "block.ssz: sha256 ",
        ),
        (
            "a longer block",
            Box::new(|d| write(d, BLOCK_FILE, b"block.")),
            "block.ssz: 6 bytes, and anchor.json says 5",
        ),
        (
            "another last byte",
            Box::new(|d| write(d, STATE_FILE, &edited())),
            "state.ssz: sha256 ",
        ),
        (
            "a shorter state",
            Box::new(|d| write(d, STATE_FILE, &whole[1..])),
            "state.ssz: 10485760 bytes, and anchor.json says 10485761",
        ),
    ];
    for (what, edit, want) in cases {
        let dir = anchor_dir(whole.clone());
        edit(dir.path());
        let install = Arc::new(Install::default());
        let server = chain(install.clone(), &v1_link(), &Mode::InProcess).await;
        let got = hand_over(server.transport.clone(), &v1_link(), dir.path()).await;
        let why = got.expect_err(what).to_string();
        assert!(why.contains(want), "{what}: {why}");
        assert!(install.got.lock().unwrap().is_empty(), "{what}");
        assert_eq!(dir.path().exists(), what != "no directory", "{what}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_refused_anchor_is_not_sent_again() {
    let install = Arc::new(Install {
        refuse: true,
        ..Default::default()
    });
    let server = chain(install.clone(), &v1_link(), &Mode::InProcess).await;
    let dir = anchor_dir(b"state".to_vec());
    let got = hand_over(server.transport.clone(), &v1_link(), dir.path()).await;
    match got {
        Err(HandOverError::Refused(why)) => assert_eq!(why.code(), ErrorCode::Invalid),
        other => panic!("{other:?}"),
    }
    assert_eq!(install.got.lock().unwrap().len(), 1);
}

type Edit = fn(&mut pb::BootstrapStreamResponseBody);

/// What the scripted cl-chain does with one stream.
enum Act {
    /// Reads all of it and answers, with an edit of the right answer.
    Answer(Edit),
    /// The same, after the start and with no read of the state.
    Early(Edit),
    /// Reads all of it and fails the stream.
    Fail(Status),
    /// Reads all of it and ends the stream.
    End,
    /// Reads nothing after the start, and says nothing.
    Hang,
    /// Fails the call.
    Busy,
}

/// A cl-chain that does one act for each stream. A stream past the script ends.
struct Script(Arc<Mutex<VecDeque<Act>>>);

impl Script {
    async fn start(acts: impl IntoIterator<Item = Act>) -> (Connection, Arc<Mutex<VecDeque<Act>>>) {
        let acts = Arc::new(Mutex::new(acts.into_iter().collect()));
        let service =
            ImportServiceServer::new(Self(Arc::clone(&acts))).max_decoding_message_size(usize::MAX);
        let server = Server::new(Routes::new(service));
        (Mode::InProcess.connect(server).await, acts)
    }
}

#[tonic::async_trait]
impl ImportService for Script {
    type BootstrapStreamStream = StubStream<pb::BootstrapStreamResponse>;
    type ImportBatchStream = StubStream<pb::ImportBatchResponse>;

    async fn bootstrap(
        &self,
        _: Request<pb::BootstrapRequest>,
    ) -> Result<Response<pb::BootstrapResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn get_chain_status(
        &self,
        _: Request<pb::GetChainStatusRequest>,
    ) -> Result<Response<pb::GetChainStatusResponse>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn import_batch(
        &self,
        _: Request<Streaming<pb::ImportBatchRequest>>,
    ) -> Result<Response<Self::ImportBatchStream>, Status> {
        Err(Status::unimplemented("not here"))
    }

    async fn bootstrap_stream(
        &self,
        request: Request<Streaming<pb::BootstrapStreamRequest>>,
    ) -> Result<Response<Self::BootstrapStreamStream>, Status> {
        let act = self.0.lock().unwrap().pop_front().unwrap_or(Act::End);
        if matches!(act, Act::Busy) {
            return Err(Status::resource_exhausted("a bootstrap runs already"));
        }
        let mut requests = request.into_inner();
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            let (_, hello) = stream_hello(&v1_link().local()).unwrap();
            let _ = tx.send(Ok(pb::BootstrapStreamResponse::hello(hello))).await;
            let start = loop {
                match requests.message().await {
                    Ok(Some(pb::BootstrapStreamRequest {
                        frame: Some(Frame::Body(body)),
                    })) => match body.part {
                        Some(Part::Start(start)) => break start,
                        other => panic!("the start, got {other:?}"),
                    },
                    Ok(Some(_)) => {}
                    _ => return,
                }
            };
            let answer = |edit: Edit| {
                let mut body = pb::BootstrapStreamResponseBody {
                    request_id: start.request_id,
                    result: Some(Answer::Status(status())),
                    ..Default::default()
                };
                body.stamp(&start.result_fences());
                edit(&mut body);
                Ok(pb::BootstrapStreamResponse::body(body))
            };
            match act {
                Act::Hang => return tx.closed().await,
                Act::Early(edit) => {
                    let _ = tx.send(answer(edit)).await;
                    return tx.closed().await;
                }
                _ => while let Ok(Some(_)) = requests.message().await {},
            }
            let _ = match act {
                Act::Answer(edit) => tx.send(answer(edit)).await,
                Act::Fail(status) => tx.send(Err(status)).await,
                _ => Ok(()),
            };
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

fn error(body: &mut pb::BootstrapStreamResponseBody, code: ErrorCode) {
    body.result = Some(Answer::Error(wire_error(code, "scripted")));
}

/// A client with no answer does not know if cl-chain has the anchor. The same anchor again is a
/// success if it has.
#[tokio::test(start_paused = true)]
async fn the_anchor_goes_again_until_there_is_an_answer() {
    let stopping = ContractError::new(ErrorCode::ResourceUnavailable, "cl-chain stops");
    let (server, acts) = Script::start([
        Act::Fail(stopping.to_status()),
        Act::End,
        Act::Busy,
        Act::Hang,
        Act::Answer(|body| error(body, ErrorCode::ResourceUnavailable)),
        Act::Answer(|_| {}),
    ])
    .await;
    let dir = anchor_dir(vec![7; 3 * MAX_PAYLOAD_SIZE]);
    let got = hand_over(server.transport.clone(), &v1_link(), dir.path()).await;
    assert_eq!(got.unwrap(), status());
    assert!(acts.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_attempts_end() {
    let acts = (0..ATTEMPTS + 1).map(|_| Act::End);
    let (server, acts) = Script::start(acts).await;
    let dir = anchor_dir(b"state".to_vec());
    let got = hand_over(server.transport.clone(), &v1_link(), dir.path()).await;
    match got {
        Err(HandOverError::NoAnswer(why)) => {
            assert_eq!(why.code(), ErrorCode::ResourceUnavailable);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(acts.lock().unwrap().len(), 1);
}

/// cl-chain reads nothing more, so the rest of the state has no place to go.
#[tokio::test(start_paused = true)]
async fn an_early_answer_ends_the_sending() {
    let refusal: Edit = |body| error(body, ErrorCode::ForkDigestMismatch);
    let (server, _) = Script::start([Act::Early(refusal)]).await;
    let dir = anchor_dir(vec![7; 3 * MAX_PAYLOAD_SIZE]);
    let before = Instant::now();
    let got = hand_over(server.transport.clone(), &v1_link(), dir.path()).await;
    match got {
        Err(HandOverError::Refused(why)) => assert_eq!(why.code(), ErrorCode::ForkDigestMismatch),
        other => panic!("{other:?}"),
    }
    assert_eq!(before.elapsed().as_secs(), 0, "no limit ran out");
}

#[tokio::test(start_paused = true)]
async fn an_answer_that_does_not_fit_is_no_success() {
    let cases: [(&str, Edit, bool); 7] = [
        ("no fence", |b| b.fence = None, false),
        (
            "the fence of another start",
            |b| b.fence.as_mut().unwrap().item_hash = vec![1; 32],
            false,
        ),
        ("no result", |b| b.result = None, false),
        (
            "another anchor slot",
            |b| {
                b.result = Some(Answer::Status(pb::SyncStatus {
                    anchor_slot: SLOT - 1,
                    ..status()
                }));
            },
            true,
        ),
        (
            "another block at the anchor slot",
            |b| {
                b.result = Some(Answer::Status(pb::SyncStatus {
                    head_root: vec![1; 32],
                    ..status()
                }));
            },
            true,
        ),
        // The answer describes the chain as the anchor left it, so no other block is the head.
        (
            "a head after the anchor",
            |b| {
                b.result = Some(Answer::Status(pb::SyncStatus {
                    head_slot: SLOT + 1,
                    head_root: vec![1; 32],
                    ..status()
                }));
            },
            true,
        ),
        (
            "a head before the anchor",
            |b| {
                b.result = Some(Answer::Status(pb::SyncStatus {
                    head_slot: SLOT - 1,
                    ..status()
                }));
            },
            true,
        ),
    ];
    for (what, edit, other_anchor) in cases {
        let (server, acts) = Script::start([Act::Answer(edit), Act::Answer(|_| {})]).await;
        let dir = anchor_dir(b"state".to_vec());
        let got = hand_over(server.transport.clone(), &v1_link(), dir.path()).await;
        match got {
            Err(HandOverError::OtherAnchor { .. }) if other_anchor => {}
            Err(HandOverError::Refused(why)) if !other_anchor => {
                assert_eq!(why.code(), ErrorCode::ContractViolation, "{what}");
            }
            other => panic!("{what}: {other:?}"),
        }
        assert_eq!(acts.lock().unwrap().len(), 1, "{what}: one attempt");
    }
}
