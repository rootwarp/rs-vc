//! Tests of the fetch of the custody columns (`cl_chain::da::fetch`) against a mock p2p.v1 service
//! and a fake cl-verify, on the paused clock of tokio.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::da::fetch::{
    until_payload_due, BadColumn, ColumnFetch, CommittedBlock, FetchLimits, FetchResult, Fetcher,
    GossipColumn, Inputs,
};
use cl_chain::da::sampling::DaStatus;
use cl_chain::da::source::{ColumnSource, P2pColumns};
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::{Column, ColumnWriter};
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, KZGCommitment, Root, Slot};
use consensus_types::Minimal;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ethswarm_proto::verify::KzgCellProof;
use ipc::frame::OutFrame;
use ipc::stub::StubStream;
use ipc::testkit::fixture::{digest_epochs, v1_link};
use ipc::testkit::{Connection, Mode, Server};
use ipc::{ContractError, Link};
use pb::network_service_server::{NetworkService, NetworkServiceServer};
use pb::response_chunk::Result as Item;
use ssz::{Decode, Encode};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

const GOSSIP_WAIT: Duration = Duration::from_secs(9);
/// `RESP_TIMEOUT`.
const REQUEST: Duration = Duration::from_secs(10);
const CUSTODY: [ColumnIndex; 4] = [1, 47, 87, 102];
const BAD_PROOF: u8 = 0xbb;
const NO_VERDICT: u8 = 0xee;

/// What a mock peer does with a request.
#[derive(Clone, Debug)]
enum Act {
    /// Sends those of the columns that are asked, after this time.
    HasAfter(Duration, Vec<ColumnIndex>),
    /// Never answers.
    Silent,
    /// Sends exactly these bytes.
    Sends(Vec<Vec<u8>>),
    /// Sends exactly these bytes, and does not end its answer.
    Stalls(Vec<Vec<u8>>),
}

/// A peer that answers at once with those of `columns` that are asked.
fn has(columns: impl Into<Vec<ColumnIndex>>) -> Act {
    Act::HasAfter(Duration::ZERO, columns.into())
}

/// What the mock does with `ConfirmDataColumns` and with `DisconnectPeer`.
#[derive(Clone, Copy, Debug, Default)]
enum Confirm {
    #[default]
    Takes,
    Refuses,
    Hangs,
}

#[derive(Clone, Debug)]
struct Asked {
    peer: String,
    root: Vec<u8>,
    columns: Vec<ColumnIndex>,
    at: Instant,
}

/// cl-p2p with `peers`: it asks the first that is not excluded, and none before `busy_until`.
#[derive(Clone)]
struct MockP2p {
    link: Link,
    peers: Arc<Mutex<Vec<(&'static str, Act)>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
    busy_until: Arc<Mutex<Option<Instant>>>,
    confirm: Arc<Mutex<Confirm>>,
    confirmed: Arc<Mutex<Vec<pb::ConfirmDataColumnsRequest>>>,
    /// Each call, also one without an answer.
    disconnected: Arc<Mutex<Vec<pb::DisconnectPeerRequest>>>,
}

type Answer<T> = Result<Response<T>, Status>;
type Frames<T> = Answer<StubStream<T>>;

/// The service with one RPC; the others answer `UNIMPLEMENTED`.
macro_rules! mock_p2p {
    (
        [$($rpc:ident($request:ident) -> $response:ident as $stream:ident,)*]
        $($unary:ident($ask:ident) -> $answer:ident;)*
    ) => {
        #[tonic::async_trait]
        impl NetworkService for MockP2p {
            $(
                type $stream = StubStream<pb::$response>;
                async fn $rpc(&self, _: Request<pb::$request>) -> Frames<pb::$response> {
                    Err(Status::unimplemented("not in this mock"))
                }
            )*
            type RequestDataColumnsByRootStream = StubStream<pb::RequestDataColumnsByRootResponse>;
            async fn request_data_columns_by_root(
                &self,
                request: Request<pb::RequestDataColumnsByRootRequest>,
            ) -> Frames<pb::RequestDataColumnsByRootResponse> {
                self.by_root(request.into_inner()).await
            }
            async fn confirm_data_columns(
                &self,
                request: Request<pb::ConfirmDataColumnsRequest>,
            ) -> Answer<pb::ConfirmDataColumnsResponse> {
                let confirm = *self.confirm.lock().unwrap();
                match confirm {
                    Confirm::Takes => self.confirmed.lock().unwrap().push(request.into_inner()),
                    Confirm::Refuses => return Err(Status::permission_denied("a mock")),
                    Confirm::Hangs => std::future::pending().await,
                }
                Ok(Response::new(pb::ConfirmDataColumnsResponse {}))
            }
            async fn disconnect_peer(
                &self,
                request: Request<pb::DisconnectPeerRequest>,
            ) -> Answer<pb::DisconnectPeerResponse> {
                self.disconnected.lock().unwrap().push(request.into_inner());
                let confirm = *self.confirm.lock().unwrap();
                match confirm {
                    Confirm::Takes => Ok(Response::new(pb::DisconnectPeerResponse {})),
                    Confirm::Refuses => Err(Status::permission_denied("a mock")),
                    Confirm::Hangs => std::future::pending().await,
                }
            }
            $(
                async fn $unary(&self, _: Request<pb::$ask>) -> Answer<pb::$answer> {
                    Err(Status::unimplemented("not in this mock"))
                }
            )*
        }
    };
}

mock_p2p! {
    [request_blocks_by_range(RequestBlocksByRangeRequest) -> RequestBlocksByRangeResponse as RequestBlocksByRangeStream,
    request_blocks_by_root(RequestBlocksByRootRequest) -> RequestBlocksByRootResponse as RequestBlocksByRootStream,
    request_data_columns_by_range(RequestDataColumnsByRangeRequest) -> RequestDataColumnsByRangeResponse as RequestDataColumnsByRangeStream,
    request_payload_envelopes_by_range(RequestPayloadEnvelopesByRangeRequest) -> RequestPayloadEnvelopesByRangeResponse as RequestPayloadEnvelopesByRangeStream,
    request_payload_envelopes_by_root(RequestPayloadEnvelopesByRootRequest) -> RequestPayloadEnvelopesByRootResponse as RequestPayloadEnvelopesByRootStream,]
    list_peers(ListPeersRequest) -> ListPeersResponse;
    report_peer(ReportPeerRequest) -> ReportPeerResponse;
    get_node_identity(GetNodeIdentityRequest) -> GetNodeIdentityResponse;
    list_node_peers(ListNodePeersRequest) -> ListNodePeersResponse;
}

impl MockP2p {
    async fn by_root(
        &self,
        request: pb::RequestDataColumnsByRootRequest,
    ) -> Frames<pb::RequestDataColumnsByRootResponse> {
        self.link.negotiate(&request.hello.unwrap()).unwrap();
        let target = request.target.unwrap();
        let [id] = &request.ids[..] else {
            panic!("one block for each request");
        };
        let excluded = |peer: &str| target.exclude.iter().any(|e| e.id == peer);
        let peers = self.peers.lock().unwrap().clone();
        let picked = peers.into_iter().find(|(peer, _)| !excluded(peer));
        let (tx, rx) = mpsc::channel(200);
        let hello = pb::RequestDataColumnsByRootResponse::hello(self.link.local());
        tx.send(Ok(hello)).await.unwrap();
        let answer: Frames<_> = Ok(Response::new(Box::pin(ReceiverStream::new(rx))));
        let error = |code: ErrorCode| Item::Error(ContractError::new(code, "a mock").to_wire());
        let busy = *self.busy_until.lock().unwrap() > Some(Instant::now());
        let Some((peer, act)) = picked.filter(|_| !busy) else {
            let codes = [ErrorCode::ResourceUnavailable, ErrorCode::Overloaded];
            send(&tx, None, error(codes[usize::from(busy)])).await;
            return answer;
        };
        self.asked.lock().unwrap().push(Asked {
            peer: peer.into(),
            root: id.block_root.clone(),
            columns: id.columns.clone(),
            at: Instant::now(),
        });
        let root = Root::from_slice(&id.block_root);
        let wanted = id.columns.clone();
        let timeout = Duration::from_millis(target.timeout_ms.into());
        let digest = digest_epochs().last().unwrap().digest.to_vec();
        tokio::spawn(async move {
            let stalls = matches!(act, Act::Stalls(_));
            let sent: Vec<Vec<u8>> = match act {
                Act::HasAfter(wait, columns) => {
                    tokio::time::sleep(wait).await;
                    let asked = columns.into_iter().filter(|i| wanted.contains(i));
                    asked.map(|i| sidecar(root, i, 1)).collect()
                }
                Act::Sends(sent) | Act::Stalls(sent) => sent,
                Act::Silent => {
                    tokio::time::sleep(timeout).await;
                    return send(&tx, Some(peer), error(ErrorCode::DeadlineExceeded)).await;
                }
            };
            let came = sent.len();
            for (seq, ssz) in (1..).zip(sent) {
                let chunk = Item::Chunk(Envelope {
                    fork_digest: digest.clone(),
                    slot: slot_of(root),
                    root: root.to_vec(),
                    ssz,
                    payload_type: PayloadType::DataColumnSidecar as i32,
                    trace_id: Vec::new(),
                    seq,
                });
                send(&tx, Some(peer), chunk).await;
            }
            if stalls {
                std::future::pending::<()>().await;
            }
            if came < wanted.len() {
                send(&tx, Some(peer), error(ErrorCode::ResourceUnavailable)).await;
            }
        });
        answer
    }
}

async fn send(
    tx: &mpsc::Sender<Result<pb::RequestDataColumnsByRootResponse, Status>>,
    peer: Option<&str>,
    item: Item,
) {
    let body = pb::RequestDataColumnsByRootResponseBody {
        item: Some(pb::ResponseChunk {
            peer: peer.map(|id| PeerId { id: id.into() }),
            result: Some(item),
        }),
    };
    let _ = tx
        .send(Ok(pb::RequestDataColumnsByRootResponse::body(body)))
        .await;
}

/// cl-verify: the first byte of the first proof says the verdict.
#[derive(Default)]
struct FakeKzg(Mutex<Vec<ColumnIndex>>);

impl KzgVerifier for FakeKzg {
    async fn verify_cells(&self, cells: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        self.0.lock().unwrap().push(cells[0].cell_index);
        match cells[0].proof[0] {
            BAD_PROOF => KzgOutcome::Invalid,
            NO_VERDICT => KzgOutcome::NoVerdict("a mock".into()),
            _ => KzgOutcome::Valid,
        }
    }
}

/// The first Gloas slot of the fixture network.
fn gloas() -> Slot {
    digest_epochs().last().unwrap().epoch * 32
}

/// The root of the test block `n` slots after [`gloas`].
fn root(n: u8) -> Root {
    Root::repeat_byte(n)
}

fn slot_of(root: Root) -> Slot {
    gloas() + Slot::from(root[0])
}

fn sidecar(root: Root, index: ColumnIndex, proof: u8) -> Vec<u8> {
    DataColumnSidecar::<Minimal> {
        index,
        column: vec![vec![0; 2048].try_into().unwrap()].try_into().unwrap(),
        kzg_proofs: vec![[proof; 48]].try_into().unwrap(),
        slot: slot_of(root),
        beacon_block_root: root,
    }
    .as_ssz_bytes()
}

fn block(n: u8) -> CommittedBlock {
    CommittedBlock {
        root: root(n),
        parent: root(n - 1),
        slot: slot_of(root(n)),
        commitments: [KZGCommitment::from([7; 48])].into(),
    }
}

/// Only the valid columns of an answer are confirmed to cl-p2p.
#[tokio::test(start_paused = true)]
async fn the_valid_columns_are_confirmed() {
    let sent = [(1, 1), (47, BAD_PROOF), (87, 1), (102, NO_VERDICT)];
    let sent = sent.map(|(index, proof)| sidecar(root(1), index, proof));
    let node = Node::new(vec![("a", Act::Sends(sent.into()))]).await;
    node.fetch.committed(block(1));
    tokio::time::sleep(GOSSIP_WAIT + Duration::from_millis(500)).await;
    let confirmed = node.confirmed.lock().unwrap();
    let want = pb::ConfirmDataColumnsRequest {
        peer: Some(PeerId { id: "a".into() }),
        ids: vec![pb::ColumnsIdentifier {
            block_root: root(1).to_vec(),
            columns: vec![1, 87],
        }],
    };
    assert_eq!(*confirmed, [want]);
}

/// Each column that a peer was asked for is confirmed, also if gossip was faster.
#[tokio::test(start_paused = true)]
async fn a_column_that_gossip_brought_first_is_confirmed_too() {
    let slow = Act::HasAfter(Duration::from_secs(3), CUSTODY.into());
    let node = Node::new(vec![("a", slow)]).await;
    node.fetch.committed(block(1));
    tokio::time::sleep(GOSSIP_WAIT + Duration::from_secs(1)).await;
    node.gossip(1, CUSTODY[0]);
    assert_eq!(node.result(1).await, FetchResult::Complete);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let confirmed = node.confirmed.lock().unwrap();
    let columns: Vec<_> = confirmed.iter().map(|c| &c.ids[0].columns[..]).collect();
    assert_eq!(columns, [CUSTODY]);
}

/// The block is complete at once when cl-p2p does not take the confirmation, or does not answer it.
#[tokio::test(start_paused = true)]
async fn the_columns_are_stored_without_a_confirmation() {
    for confirm in [Confirm::Refuses, Confirm::Hangs] {
        let node = Node::new(vec![("a", has(CUSTODY))]).await;
        *node.confirm.lock().unwrap() = confirm;
        node.fetch.committed(block(1));
        assert_eq!(node.result(1).await, FetchResult::Complete);
        let took = node.start.elapsed();
        let limit = GOSSIP_WAIT + Duration::from_millis(500);
        assert!(took < limit, "{confirm:?}: {took:?}");
    }
}

/// `DisconnectPeer` names the sender of a bad column and the reason. It comes once for an answer, also if
/// two of its columns are bad.
#[tokio::test(start_paused = true)]
async fn the_sender_of_a_bad_column_is_disconnected() {
    let bad = |index| sidecar(root(1), index, BAD_PROOF);
    let twice = Act::Sends(vec![bad(1), bad(47)]);
    let node = Node::new(vec![("a", twice), ("b", has(CUSTODY))]).await;
    node.fetch.committed(block(1));
    node.unchecked("gossip", 1, 87, bad(87));
    assert_eq!(node.result(1).await, FetchResult::Complete);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let want = ["gossip", "a"].map(|id| pb::DisconnectPeerRequest {
        peer: Some(PeerId { id: id.into() }),
        reason: pb::DisconnectReason::InvalidKzg as i32,
    });
    assert_eq!(*node.disconnected.lock().unwrap(), want);
    assert_eq!(node.bad.lock().unwrap().len(), 3);
}

/// While cl-p2p does not answer `DisconnectPeer`, the valid columns are stored at once: those of gossip,
/// where only two writes have a place, and those of the same answer.
#[tokio::test(start_paused = true)]
async fn a_disconnect_without_an_answer_holds_no_valid_column() {
    let sent = [(1, BAD_PROOF), (47, 1), (102, 1)];
    let sent = sent.map(|(index, proof)| sidecar(root(1), index, proof));
    let node = Node::new(vec![("a", Act::Sends(sent.into()))]).await;
    *node.confirm.lock().unwrap() = Confirm::Hangs;
    node.fetch.committed(block(1));
    for (index, proof) in [(1, BAD_PROOF), (47, BAD_PROOF), (87, 1)] {
        node.unchecked("gossip", 1, index, sidecar(root(1), index, proof));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(node.disconnected.lock().unwrap().len(), 2);
    assert_eq!(node.stored(1), [87]);
    tokio::time::sleep(GOSSIP_WAIT).await;
    assert_eq!(node.stored(1), [47, 87, 102]);
}

/// The payload is due while cl-p2p still has no answer to `DisconnectPeer`. The first request does not go
/// to the sender of the bad gossip column.
#[tokio::test(start_paused = true)]
async fn the_sender_of_a_bad_gossip_column_is_not_asked() {
    let node = Node::new(vec![("a", has(CUSTODY)), ("b", has(CUSTODY))]).await;
    *node.confirm.lock().unwrap() = Confirm::Hangs;
    node.fetch.committed(block(1));
    tokio::time::sleep(GOSSIP_WAIT - Duration::from_millis(100)).await;
    node.unchecked("a", 1, 47, sidecar(root(1), 47, BAD_PROOF));
    assert_eq!(node.result(1).await, FetchResult::Complete);
    assert_eq!(node.peers(), ["b"]);
    let waited = node.asks(1)[0] - node.start;
    assert!(
        waited < GOSSIP_WAIT + Duration::from_millis(500),
        "{waited:?}"
    );
}

/// An answer past 16 MiB is cut while it comes, and the fetch does not wait for the rest of it.
#[tokio::test(start_paused = true)]
async fn a_long_answer_is_cut_while_it_comes() {
    const MIB: usize = 1 << 20;
    let node = Node::new(vec![("a", Act::Stalls(vec![vec![0; MIB]; 17]))]).await;
    let source = P2pColumns::new(node.p2p.transport.clone(), v1_link());
    let answer = source.by_root(root(1), BTreeSet::from(CUSTODY), Vec::new(), REQUEST);
    let answer = tokio::time::timeout(Duration::from_secs(1), answer).await;
    let answer = answer.expect("the rest of the answer is waited for");
    assert_eq!(answer.peer.as_deref(), Some("a"));
    assert_eq!(answer.columns.len(), 16);
}

/// The wait after the first round.
const ROUND_WAIT: Duration = Duration::from_secs(1);

struct Node {
    fetch: ColumnFetch,
    peers: Arc<Mutex<Vec<(&'static str, Act)>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
    busy_until: Arc<Mutex<Option<Instant>>>,
    confirm: Arc<Mutex<Confirm>>,
    confirmed: Arc<Mutex<Vec<pb::ConfirmDataColumnsRequest>>>,
    disconnected: Arc<Mutex<Vec<pb::DisconnectPeerRequest>>>,
    kzg: Arc<FakeKzg>,
    bad: Arc<Mutex<Vec<BadColumn>>>,
    store: Arc<ColumnWriter>,
    custody: watch::Sender<BTreeSet<ColumnIndex>>,
    head: watch::Sender<Option<Root>>,
    finalized: watch::Sender<Slot>,
    /// The first slot of the window.
    window: Arc<AtomicU64>,
    start: Instant,
    p2p: Connection,
    _dir: tempfile::TempDir,
}

impl Node {
    async fn new(peers: Vec<(&'static str, Act)>) -> Self {
        Self::with(peers, FetchLimits::default(), &[]).await
    }

    /// A node whose store holds `stored` of block 1 before the fetcher starts.
    async fn with(
        peers: Vec<(&'static str, Act)>,
        limits: FetchLimits,
        stored: &[ColumnIndex],
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        for index in stored {
            let ssz = &sidecar(root(1), *index, 1)[..];
            let column = Column { index: *index, ssz };
            let slot = slot_of(root(1));
            store.write_columns(slot, &root(1).0, &[column]).unwrap();
        }
        let link = v1_link();
        let p2p = MockP2p {
            link: link.clone(),
            peers: Arc::new(Mutex::new(peers)),
            asked: Arc::default(),
            busy_until: Arc::default(),
            confirm: Arc::default(),
            confirmed: Arc::default(),
            disconnected: Arc::default(),
        };
        let confirm = Arc::clone(&p2p.confirm);
        let confirmed = Arc::clone(&p2p.confirmed);
        let disconnected = Arc::clone(&p2p.disconnected);
        let (asked, busy_until) = (Arc::clone(&p2p.asked), Arc::clone(&p2p.busy_until));
        let peers = Arc::clone(&p2p.peers);
        let routes = tonic::service::Routes::new(NetworkServiceServer::new(p2p));
        let p2p = Mode::InProcess.connect(Server::new(routes)).await;
        let source = P2pColumns::new(p2p.transport.clone(), link);
        let (custody, custody_rx) = watch::channel(BTreeSet::from(CUSTODY));
        let (head, head_rx) = watch::channel(None);
        let (finalized, finalized_rx) = watch::channel(gloas());
        let inputs = Inputs {
            sampling: custody_rx,
            head: head_rx,
            finalized: finalized_rx,
        };
        let (kzg, bad) = (Arc::new(FakeKzg::default()), Arc::default());
        let fetcher = Fetcher::<Minimal, _, _>::new(
            Arc::new(source),
            Arc::clone(&kzg),
            Arc::clone(&store),
            inputs,
            Arc::new(|_| GOSSIP_WAIT),
        );
        let log: Arc<Mutex<Vec<BadColumn>>> = Arc::clone(&bad);
        let window = Arc::new(AtomicU64::new(0));
        let from = Arc::clone(&window);
        let fetch = fetcher
            .with_limits(limits)
            .with_window(Arc::new(move || from.load(Ordering::SeqCst)))
            .on_bad_column(move |column| log.lock().unwrap().push(column))
            .spawn();
        Self {
            fetch,
            peers,
            asked,
            busy_until,
            confirm,
            confirmed,
            disconnected,
            kzg,
            bad,
            store,
            custody,
            head,
            finalized,
            window,
            start: Instant::now(),
            p2p,
            _dir: dir,
        }
    }

    fn gossip(&self, n: u8, index: ColumnIndex) {
        self.fetch.gossip(GossipColumn {
            block_root: root(n),
            index,
            ssz: sidecar(root(n), index, 1),
            source: None,
        });
    }

    /// `peer` publishes the column `ssz`, which had no verdict.
    fn unchecked(&self, peer: &str, n: u8, index: ColumnIndex, ssz: Vec<u8>) {
        self.fetch.gossip(GossipColumn {
            block_root: root(n),
            index,
            ssz,
            source: Some(peer.into()),
        });
    }

    /// The result of block `n`, once there is one.
    async fn result(&self, n: u8) -> FetchResult {
        let mut results = self.fetch.results();
        let found = results.wait_for(|results| results.contains_key(&root(n)));
        let results = tokio::time::timeout(Duration::from_secs(600), found).await;
        let results = results.expect("a job lives for ever").unwrap();
        results[&root(n)]
    }

    /// Waits until block `n` is complete, also after another result.
    async fn completes(&self, n: u8) {
        let mut results = self.fetch.results();
        let complete = results.wait_for(|r| r.get(&root(n)) == Some(&FetchResult::Complete));
        let complete = tokio::time::timeout(Duration::from_secs(600), complete).await;
        complete.expect("the block is given up").unwrap();
    }

    fn now(&self, n: u8) -> Option<FetchResult> {
        self.fetch.results().borrow().get(&root(n)).copied()
    }

    fn peers(&self) -> Vec<String> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|asked| asked.peer.clone()).collect()
    }

    /// When a peer was asked for columns of block `n`.
    fn asks(&self, n: u8) -> Vec<Instant> {
        let asked = self.asked.lock().unwrap();
        let of = asked.iter().filter(|asked| asked.root == root(n).to_vec());
        of.map(|asked| asked.at).collect()
    }

    fn columns_asked(&self) -> Vec<Vec<ColumnIndex>> {
        let asked = self.asked.lock().unwrap();
        asked.iter().map(|asked| asked.columns.clone()).collect()
    }

    fn stored(&self, n: u8) -> Vec<ColumnIndex> {
        let columns = self.store.reader().columns_for_root(&root(n).0).unwrap();
        columns.into_iter().map(|(index, _)| index).collect()
    }
}

#[tokio::test(start_paused = true)]
async fn gossip_then_by_root() {
    // kat_exempt: the name is from #1514; the test computes no root.
    let node = Node::new(vec![("a", has(CUSTODY))]).await;
    // One column passes its block on the way to the fetcher.
    node.gossip(1, 47);
    node.fetch.committed(block(1));
    node.gossip(1, 1);
    // Not a custody column.
    node.gossip(1, 5);

    assert_eq!(node.result(1).await, FetchResult::Complete);

    assert_eq!(node.columns_asked(), [[87, 102]]);
    let asked = node.asked.lock().unwrap()[0].clone();
    assert_eq!(asked.root, root(1).to_vec());
    let waited = asked.at - node.start;
    assert!(waited >= GOSSIP_WAIT, "{waited:?}");
    assert_eq!(node.stored(1), CUSTODY);
    assert_eq!(*node.kzg.0.lock().unwrap(), [87, 102]);
}

/// A round asks three peers. The block is not final, so the next rounds ask the others.
#[tokio::test(start_paused = true)]
async fn a_round_asks_three_peers_and_the_next_one_asks_others() {
    let mut peers = ["a", "b", "c", "d", "e", "f", "g"].map(|peer| (peer, has([])));
    peers[6].1 = has(CUSTODY);
    let node = Node::new(peers.into()).await;
    node.fetch.committed(block(1));

    assert_eq!(node.result(1).await, FetchResult::GaveUp);
    assert_eq!(node.peers(), ["a", "b", "c"]);
    node.completes(1).await;

    assert_eq!(node.peers(), ["a", "b", "c", "d", "e", "f", "g"]);
    let asked = node.asked.lock().unwrap();
    assert!(asked[3].at - asked[2].at >= ROUND_WAIT);
    assert!(asked[6].at - asked[5].at >= 2 * ROUND_WAIT);
    assert!(node.bad.lock().unwrap().is_empty(), "an honest peer");
}

/// No peer has the columns. The rounds go on with longer waits, so the requests stay few, and they
/// end with finality.
#[tokio::test(start_paused = true)]
async fn the_rounds_of_a_block_without_columns_back_off_until_finality() {
    let node = Node::new(vec![("a", has([])), ("b", has([]))]).await;
    node.fetch.committed(block(1));
    tokio::time::sleep(Duration::from_secs(600)).await;
    let times: Vec<_> = node.asked.lock().unwrap().iter().map(|a| a.at).collect();
    assert_eq!(times.len() % 2, 0, "each round asks both");
    let waits: Vec<_> = times.windows(2).map(|w| w[1] - w[0]).step_by(2).collect();
    assert!(waits.iter().all(|wait| *wait < ROUND_WAIT), "{waits:?}");
    let rounds: Vec<_> = times.iter().step_by(2).collect();
    let waits: Vec<_> = rounds
        .windows(2)
        .map(|w| (*w[1] - *w[0]).as_secs())
        .collect();
    assert_eq!(waits[..8], [1, 2, 4, 8, 16, 32, 64, 64]);
    assert_eq!(node.now(1), Some(FetchResult::GaveUp));

    node.finalized.send_replace(slot_of(root(1)));
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(node.asked.lock().unwrap().len(), times.len());
}

/// After long waits, a block that becomes the head is asked for again at once.
#[tokio::test(start_paused = true)]
async fn a_new_head_starts_a_round() {
    let node = Node::new(vec![("a", has([]))]).await;
    node.fetch.committed(block(1));
    tokio::time::sleep(Duration::from_secs(180)).await;
    let before = node.asked.lock().unwrap().len();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(node.asked.lock().unwrap().len(), before);
    *node.peers.lock().unwrap() = vec![("a", has(CUSTODY))];
    node.head.send_replace(Some(root(1)));
    tokio::time::timeout(Duration::from_secs(2), node.completes(1))
        .await
        .expect("the head does not wait");
}

/// So does one whose payload another block needs, after a shorter wait than the next round has.
#[tokio::test(start_paused = true)]
async fn a_block_that_another_one_needs_starts_a_round() {
    let node = Node::new(vec![("a", has([]))]).await;
    node.fetch.committed(block(1));
    tokio::time::sleep(Duration::from_secs(180)).await;
    let before = node.asked.lock().unwrap().len();
    node.fetch.needed(block(1));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(node.asked.lock().unwrap().len(), before + 1);
    // Told again and again, it waits between the rounds.
    for _ in 0..80 {
        node.fetch.needed(block(1));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let more = node.asked.lock().unwrap().len() - before;
    assert!((2..=3).contains(&more), "{more} rounds");
}

/// Blocks without columns hold every place, and their later rounds make room for a new block.
#[tokio::test(start_paused = true)]
async fn a_new_block_goes_before_the_later_rounds_of_others() {
    let limits = FetchLimits {
        max_jobs: 2,
        ..FetchLimits::default()
    };
    let node = Node::with(vec![("a", Act::Silent)], limits, &[]).await;
    for n in 1..=8 {
        node.fetch.committed(block(n));
    }
    tokio::time::sleep(Duration::from_secs(300)).await;
    node.fetch.committed(block(20));
    tokio::time::sleep(GOSSIP_WAIT + Duration::from_secs(1)).await;
    let last = node.asked.lock().unwrap().last().unwrap().root.clone();
    assert_eq!(last, root(20).to_vec());
    for n in 1..=8 {
        let of = root(n).to_vec();
        let asked = node
            .asked
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.root == of)
            .count();
        assert!(asked >= 1, "block {n} never had a round");
    }
}

/// The round of a block that another one needs keeps its place for a new block, and another later round
/// makes room. Without that the older block 1 does.
#[tokio::test(start_paused = true)]
async fn a_needed_block_keeps_its_place() {
    let limits = FetchLimits {
        max_jobs: 2,
        ..FetchLimits::default()
    };
    let node = Node::with(vec![("a", Act::Silent)], limits, &[]).await;
    for n in [1, 2] {
        node.fetch.committed(block(n));
    }
    // The second round of both runs until 30 s.
    tokio::time::sleep(Duration::from_secs(22)).await;
    assert_eq!((node.asks(1).len(), node.asks(2).len()), (2, 2));
    node.fetch.needed(block(1));
    tokio::time::sleep(Duration::from_millis(1)).await;
    node.fetch.committed(block(20));
    // Block 2 gets the place of block 1, whose next round is 2 s after its end.
    tokio::time::sleep(Duration::from_millis(9_500)).await;
    assert_eq!((node.asks(1).len(), node.asks(2).len()), (2, 3));
    assert_eq!(node.asks(20).len(), 1);
}

/// A later round of a needed block makes room for a new block if no other job can.
#[tokio::test(start_paused = true)]
async fn a_needed_block_makes_room_if_no_other_job_can() {
    let limits = FetchLimits {
        max_jobs: 2,
        ..FetchLimits::default()
    };
    let node = Node::with(vec![("a", Act::Silent)], limits, &[]).await;
    node.fetch.committed(block(1));
    // Block 1 is in its second round, and block 3 in its first one.
    tokio::time::sleep(Duration::from_secs(22)).await;
    assert_eq!(node.asks(1).len(), 2);
    node.fetch.needed(block(1));
    node.fetch.committed(block(3));
    tokio::time::sleep(Duration::from_millis(1)).await;
    node.fetch.committed(block(20));
    tokio::time::sleep(Duration::from_millis(1)).await;
    let results = node.fetch.results();
    let results = results.borrow();
    let gave_up = [1, 3, 20].map(|n| results.get(&root(n)) == Some(&FetchResult::GaveUp));
    assert_eq!(gave_up, [true, false, false], "block 20 has a place");
}

/// A round that lost its place to the head does not count for the next wait.
#[tokio::test(start_paused = true)]
async fn a_round_that_lost_its_place_does_not_count() {
    let limits = FetchLimits {
        max_jobs: 1,
        ..FetchLimits::default()
    };
    let node = Node::with(vec![("a", Act::Silent)], limits, &[]).await;
    node.fetch.committed(block(1));
    // In its second round.
    tokio::time::sleep(Duration::from_secs(22)).await;
    assert_eq!(node.asks(1).len(), 2);
    *node.peers.lock().unwrap() = vec![("a", has(CUSTODY))];
    node.head.send_replace(Some(root(2)));
    node.fetch.committed(block(2));
    node.completes(2).await;
    *node.peers.lock().unwrap() = vec![("a", has([]))];
    tokio::time::sleep(Duration::from_secs(60)).await;
    let asks = node.asks(1);
    let waits = asks[2..].windows(2).map(|w| (w[1] - w[0]).as_secs());
    assert_eq!(waits.take(3).collect::<Vec<_>>(), [2, 4, 8]);
}

/// A full table keeps a complete block until its payload is verified. A block that it dropped comes
/// back when another one needs it, with its stored columns. The head stays.
#[tokio::test(start_paused = true)]
async fn a_dropped_block_comes_back_when_it_is_needed() {
    let limits = FetchLimits {
        max_blocks: 3,
        ..FetchLimits::default()
    };
    let node = Node::with(vec![("a", has(CUSTODY))], limits, &[]).await;
    let known = || {
        let statuses = node.fetch.statuses();
        let statuses = statuses.borrow();
        let known = (1..=5).filter(|n| statuses.get(&root(*n)) == Some(&DaStatus::Available));
        known.collect::<Vec<u8>>()
    };
    for n in 1..=3 {
        node.fetch.committed(block(n));
        node.completes(n).await;
    }
    node.fetch.verified(root(2));
    tokio::time::sleep(Duration::from_millis(1)).await;
    node.fetch.committed(block(4));
    node.completes(4).await;
    assert_eq!(known(), [1, 3, 4], "the payload of block 2 is verified");
    node.head.send_replace(Some(root(3)));
    node.fetch.committed(block(5));
    node.completes(5).await;
    assert_eq!(known(), [3, 4, 5], "then the oldest one");

    let asked = node.peers().len();
    node.fetch.needed(block(1));
    node.completes(1).await;
    assert_eq!(known(), [1, 3, 5], "the head is older than block 4");
    assert_eq!(node.peers().len(), asked, "its columns are stored");
}

/// An answer with a column that was missing uses no attempt: six peers with one or two each are one
/// round.
#[tokio::test(start_paused = true)]
async fn a_new_column_uses_no_attempt() {
    let node = Node::new(vec![
        ("a", has([CUSTODY[0]])),
        ("b", has([CUSTODY[1]])),
        ("c", has([])),
        ("d", has([CUSTODY[2]])),
        ("e", has([])),
        ("f", has([CUSTODY[3]])),
    ])
    .await;
    node.fetch.committed(block(1));
    assert_eq!(node.result(1).await, FetchResult::Complete);
    assert_eq!(node.peers(), ["a", "b", "c", "d", "e", "f"]);
}

#[tokio::test(start_paused = true)]
async fn rotation_on_timeout() {
    let node = Node::new(vec![("a", Act::Silent), ("b", has(CUSTODY))]).await;
    node.fetch.committed(block(1));

    assert_eq!(node.result(1).await, FetchResult::Complete);

    assert_eq!(node.peers(), ["a", "b"]);
    let asked = node.asked.lock().unwrap();
    assert!(asked[1].at - asked[0].at >= REQUEST);
    assert!(node.bad.lock().unwrap().is_empty(), "silence is no proof");
}

#[tokio::test(start_paused = true)]
async fn one_job_per_root() {
    // kat_exempt: counts the jobs of one block; the test computes no root.
    let node = Node::new(vec![("a", has(CUSTODY))]).await;
    for _ in 0..5 {
        node.fetch.committed(block(1));
    }
    assert_eq!(node.result(1).await, FetchResult::Complete);
    // Told again after its end.
    node.fetch.committed(block(1));
    tokio::time::sleep(Duration::from_secs(120)).await;

    assert_eq!(node.peers(), ["a"]);
    assert_eq!(node.now(1), Some(FetchResult::Complete));
}

#[tokio::test(start_paused = true)]
async fn a_block_without_a_place_waits_for_one() {
    let limits = FetchLimits {
        max_jobs: 2,
        ..FetchLimits::default()
    };
    let node = Node::with(vec![("a", has(CUSTODY))], limits, &[]).await;
    for n in 1..=3 {
        node.fetch.committed(block(n));
    }
    // Full: block 3 waits, and the first two keep their jobs.
    assert_eq!(node.result(3).await, FetchResult::GaveUp);
    assert_eq!((node.now(1), node.now(2)), (None, None));

    // It becomes the head: it takes the place of the oldest.
    node.head.send_replace(Some(root(3)));
    assert_eq!(node.result(1).await, FetchResult::GaveUp);
    assert_eq!(node.now(3), None);
    // A block that is the head when it comes takes a place at once.
    node.head.send_replace(Some(root(4)));
    node.fetch.committed(block(4));
    assert_eq!(node.result(2).await, FetchResult::GaveUp);

    // A block that lost its place gets one again.
    for n in [3, 4, 1, 2] {
        node.completes(n).await;
    }
}

/// A bad answer names its peer and column, and the good columns beside it are kept. One without a
/// verdict of cl-verify is not bad, but it does not count either: it is asked for again.
#[tokio::test(start_paused = true)]
async fn a_bad_column_is_dropped_and_names_its_peer() {
    let bad_proof = sidecar(root(1), 47, BAD_PROOF);
    let twice = sidecar(root(1), 1, 1);
    let no_verdict = sidecar(root(1), 102, NO_VERDICT);
    let mut sent = vec![twice.clone(), bad_proof, twice, no_verdict];
    let breaks: [fn(&mut DataColumnSidecar<Minimal>); 4] = [
        |column| column.slot += 1,
        |column| column.column = Default::default(),
        |column| column.kzg_proofs = Default::default(),
        |column| (column.column, column.kzg_proofs) = Default::default(),
    ];
    for edit in breaks {
        let mut column = DataColumnSidecar::from_ssz_bytes(&sidecar(root(1), 87, 1)).unwrap();
        edit(&mut column);
        sent.push(column.as_ssz_bytes());
    }
    let peers = vec![
        ("other", Act::Sends(vec![sidecar(root(2), 1, 1)])),
        ("bad", Act::Sends(sent)),
        ("good", has(CUSTODY)),
    ];
    let node = Node::new(peers).await;
    node.fetch.committed(block(1));

    assert_eq!(node.result(1).await, FetchResult::Complete);

    let bad = node.bad.lock().unwrap().clone();
    let peers: Vec<_> = bad.iter().map(|bad| &bad.peer[..]).collect();
    assert_eq!(peers, ["other", "bad", "bad", "bad", "bad", "bad"]);
    assert!(bad[1].why.contains("column 47"), "{}", bad[1].why);
    assert_eq!(bad[1].block_root, root(1));
    assert_eq!(node.columns_asked()[2], [47, 87, 102]);
    // The second copy of column 1 is not checked, nor is one with a wrong slot or length.
    assert_eq!(*node.kzg.0.lock().unwrap(), [1, 47, 102, 47, 87, 102]);
}

#[tokio::test(start_paused = true)]
async fn gossip_can_end_a_job_during_a_request() {
    let slow = Act::HasAfter(Duration::from_secs(5), CUSTODY.into());
    let node = Node::new(vec![("a", slow)]).await;
    node.fetch.committed(block(1));
    tokio::time::sleep(GOSSIP_WAIT + Duration::from_secs(1)).await;
    assert_eq!(node.peers(), ["a"]);
    for column in CUSTODY {
        node.gossip(1, column);
    }

    assert_eq!(node.result(1).await, FetchResult::Complete);
    let took = node.start.elapsed();
    assert!(took < GOSSIP_WAIT + Duration::from_secs(5), "{took:?}");
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(node.kzg.0.lock().unwrap().is_empty(), "the late answer");
}

/// Hostile peers can hold every byte that cl-p2p has for columns for 10 s. No attempt is used up
/// then, and the job still has the time for two silent peers and a third that has the columns.
#[tokio::test(start_paused = true)]
async fn an_overloaded_p2p_is_asked_again() {
    let slow = Act::HasAfter(Duration::from_secs(9), CUSTODY.into());
    let peers = vec![("a", Act::Silent), ("b", Act::Silent), ("c", slow)];
    let node = Node::new(peers).await;
    let free = node.start + GOSSIP_WAIT + REQUEST;
    *node.busy_until.lock().unwrap() = Some(free);
    node.fetch.committed(block(1));

    assert_eq!(node.result(1).await, FetchResult::Complete);

    assert_eq!(node.peers(), ["a", "b", "c"]);
    let first = node.asked.lock().unwrap()[0].at;
    let late = FetchLimits::default().retry_every + Duration::from_millis(10);
    assert!(first >= free && first <= free + late, "{:?}", first - free);
}

/// With no peer to ask, an attempt is not used up, and the deadline ends the job.
#[tokio::test(start_paused = true)]
async fn a_job_without_a_peer_ends_at_its_deadline() {
    let node = Node::new(vec![]).await;
    node.fetch.committed(block(1));
    assert_eq!(node.result(1).await, FetchResult::GaveUp);
    let took = node.start.elapsed();
    let end = GOSSIP_WAIT + FetchLimits::default().job_time;
    assert!(took >= end && took < end + REQUEST, "{took:?}");
    // Late gossip still completes the block.
    for column in CUSTODY {
        node.gossip(1, column);
    }
    node.completes(1).await;
}

#[tokio::test(start_paused = true)]
async fn finality_ends_a_job_without_a_result() {
    let node = Node::new(vec![("a", has(CUSTODY))]).await;
    node.fetch.committed(block(1));
    node.fetch.committed(block(2));
    tokio::time::sleep(Duration::from_secs(1)).await;
    node.finalized.send_replace(slot_of(root(1)));

    assert_eq!(node.result(2).await, FetchResult::Complete);
    assert_eq!(node.now(1), None);
    assert_eq!(node.asked.lock().unwrap().len(), 1);
    assert!(node.stored(1).is_empty());

    // The store orphaned block 3: its columns are refused, and its job ends.
    node.store.prune_orphaned(&[root(3).0]).unwrap();
    node.fetch.committed(block(3));
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(node.now(3), None);
    assert_eq!(node.asked.lock().unwrap().len(), 2);
}

/// Peers must serve the columns of the first slot of the window, and not those of the slot before it.
#[tokio::test(start_paused = true)]
async fn only_a_block_of_the_window_needs_its_columns() {
    let node = Node::new(vec![("a", has([]))]).await;
    node.window.store(slot_of(root(2)), Ordering::SeqCst);
    node.fetch.committed(block(1));
    node.fetch.committed(block(2));
    assert_eq!(node.result(2).await, FetchResult::GaveUp);
    let status = |n| node.fetch.is_data_available(root(n));
    assert_eq!(status(1), DaStatus::Available);
    assert_eq!(status(2), DaStatus::Unavailable);
    // Neither a new sampling set nor a block on it starts a fetch.
    node.custody.send_replace((0..40).collect());
    node.fetch.needed(block(1));
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!((node.asks(1).len(), node.now(1)), (0, None));
    assert_eq!(status(1), DaStatus::Available);
}

/// The fetch ends when its block leaves the window, without finality: in a request and between rounds.
/// The fetch of a block that is still in the window goes on.
#[tokio::test(start_paused = true)]
async fn a_fetch_ends_when_its_block_leaves_the_window() {
    for (peer, time) in [(has([]), 600), (Act::Silent, 12)] {
        let node = Node::new(vec![("a", peer)]).await;
        node.fetch.committed(block(1));
        node.fetch.committed(block(2));
        tokio::time::sleep(Duration::from_secs(time)).await;
        let status = |n| node.fetch.is_data_available(root(n));
        assert_ne!(status(1), DaStatus::Available);
        node.window.store(slot_of(root(1)), Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(13)).await;
        assert_ne!(
            status(1),
            DaStatus::Available,
            "the first slot of the window"
        );

        node.window.store(slot_of(root(2)), Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(13)).await;
        assert_eq!((status(1), node.now(1)), (DaStatus::Available, None));
        let asked = [1, 2].map(|n| node.asks(n).len());
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(node.asks(1).len(), asked[0]);
        assert!(node.asks(2).len() > asked[1]);
        assert_ne!(status(2), DaStatus::Available);
    }
}

#[tokio::test(start_paused = true)]
async fn a_restart_asks_only_for_what_is_not_stored() {
    let node = Node::with(vec![("a", has(CUSTODY))], FetchLimits::default(), &[1, 87]).await;
    node.fetch.committed(block(1));
    assert_eq!(node.result(1).await, FetchResult::Complete);
    assert_eq!(node.columns_asked(), [[47, 102]]);
}

#[tokio::test(start_paused = true)]
async fn a_job_follows_the_custody_set() {
    let every = has(Vec::from_iter(0..128));
    let node = Node::new(vec![("a", Act::Silent), ("b", every)]).await;
    node.fetch.committed(block(1));
    tokio::time::sleep(GOSSIP_WAIT + Duration::from_secs(1)).await;
    assert_eq!(node.peers(), ["a"]);
    // More than one transaction of the store.
    let more: BTreeSet<_> = (0..40).chain(CUSTODY).collect();
    node.custody.send_replace(more.clone());

    assert_eq!(node.result(1).await, FetchResult::Complete);
    assert_eq!(node.columns_asked()[1], Vec::from_iter(more.clone()));
    assert_eq!(node.stored(1), Vec::from_iter(more));
}

#[tokio::test(start_paused = true)]
async fn a_block_without_blobs_gets_no_job() {
    let node = Node::new(vec![("a", has(CUSTODY))]).await;
    node.fetch.committed(CommittedBlock {
        commitments: [].into(),
        ..block(1)
    });
    assert_eq!(node.result(1).await, FetchResult::Complete);
    assert_eq!(node.start.elapsed(), Duration::ZERO);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert!(node.peers().is_empty());
}

/// A block without blobs has no columns, so an empty one is bad: its sender is disconnected, and nothing
/// is stored or goes to cl-verify.
#[tokio::test(start_paused = true)]
async fn a_column_of_a_block_without_blobs_is_bad() {
    let node = Node::new(vec![("a", has(CUSTODY))]).await;
    let ssz = sidecar(root(1), 1, 1);
    let mut column = DataColumnSidecar::<Minimal>::from_ssz_bytes(&ssz).unwrap();
    (column.column, column.kzg_proofs) = Default::default();
    node.unchecked("gossip", 1, 1, column.as_ssz_bytes());
    node.fetch.committed(CommittedBlock {
        commitments: [].into(),
        ..block(1)
    });
    assert_eq!(node.result(1).await, FetchResult::Complete);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let bad = node.bad.lock().unwrap().clone();
    let bad: Vec<_> = bad.iter().map(|bad| (&bad.peer[..], bad.index)).collect();
    assert_eq!(bad, [("gossip", 1)]);
    assert_eq!(node.disconnected.lock().unwrap().len(), 1);
    assert!(node.kzg.0.lock().unwrap().is_empty());
    assert!(node.stored(1).is_empty());
    assert!(node.peers().is_empty());
    assert_eq!(node.fetch.is_data_available(root(1)), DaStatus::Available);
}

#[test]
fn gossip_has_until_the_payload_is_due() {
    let wait = |now| until_payload_due(1_000, 12_000, 2, now);
    // Slot 2 starts at 25 s, and its payload is due 9 s later.
    assert_eq!(wait(25_000), Duration::from_secs(9));
    assert_eq!(wait(33_999), Duration::from_millis(1));
    assert_eq!(wait(34_000), Duration::ZERO);
    assert_eq!(wait(90_000), Duration::ZERO);
}
