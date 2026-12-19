// A range sync over a scripted cl-p2p: its peers, its answers and the clock are in the hands of the test.
//
// The bytes that it holds are measured: a global allocator counts the large allocations of the thread.
// That includes the messages on their way and those of the scripted server.

// Counting GlobalAlloc for the byte budget. Test file only.

#[path = "chain_blocks.rs"]
mod chain_blocks;

use chain_blocks::{encoded_deposits, use_deposits, Chain, ANCHOR};
use cl_sync::range::budget::{set_test_budget, ANSWER_BYTES, RANGE_BYTES};
use cl_sync::range::download::{download, Clock, DownloadError, Downloaded, ANSWER_TIMEOUT};
use cl_sync::range::p2p::P2p;
use cl_sync::range::peers::PeerView;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::Mainnet;
use ethswarm_proto::common::{Checkpoint, Envelope, ErrorCode, Hello, PayloadType, PeerId};
use ethswarm_proto::p2p as pb;
use ipc::error::wire_error;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::testkit::fixture::{v1_link, SLOTS_PER_EPOCH};
use ipc::testkit::{Connection, Mode, Server, Transport};
use ipc::ContractError;
use pb::network_service_server::{NetworkService, NetworkServiceServer};
use pb::response_chunk::Result as Item;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tonic::codegen::tokio_stream::wrappers::{ReceiverStream, UnboundedReceiverStream};
use tonic::service::Routes;
use tonic::{Request, Response, Status};

/// The first slot of the range: an edge of the batches, in Gloas.
const START: u64 = 353_024 * SLOTS_PER_EPOCH;

/// `range_validate.rs` and `backfill.rs` include this file. That copy of these tests returns at once.
fn scheduler_host() -> bool {
    env!("CARGO_CRATE_NAME") == "range_scheduler"
}

type Frame = Result<pb::RequestBlocksByRangeResponse, Status>;

/// One `RequestBlocksByRange` at the server.
struct Call {
    peer: String,
    start: u64,
    count: u64,
    frames: mpsc::Sender<Frame>,
}

impl Call {
    async fn send(&self, peer: &str, item: Item) {
        let item = pb::ResponseChunk {
            peer: Some(PeerId { id: peer.into() }),
            result: Some(item),
        };
        let body = pb::RequestBlocksByRangeResponseBody { item: Some(item) };
        let frame = pb::RequestBlocksByRangeResponse::body(body);
        let _ = self.frames.send(Ok(frame)).await;
    }

    /// A large block in each slot, on the stable chain, for as long as the client takes them.
    async fn answer_stable(self, chain: Arc<Mutex<Chain>>, stop_at_peak: bool) {
        let peer = self.peer.clone();
        for i in 0..self.count {
            if stop_at_peak && PEAK.get() > LIMIT {
                return self.frames.closed().await;
            }
            if self.frames.is_closed() {
                return;
            }
            let mut block = chain.lock().unwrap().stable(self.start + i, true);
            block.seq = i + 1;
            self.send(&peer, Item::Chunk(block)).await;
        }
    }
}

/// An envelope the link may drop or the checker may refuse. Not a block.
fn raw(slot: u64, seq: u64) -> Envelope {
    Envelope {
        fork_digest: v1_link().fork_digest_at_slot(slot).unwrap().to_vec(),
        slot,
        payload_type: PayloadType::SignedBeaconBlock as i32,
        seq,
        ssz: slot.to_le_bytes().to_vec(),
        ..Default::default()
    }
}

struct Report {
    peer: String,
    delta: i32,
    reason: String,
}

/// A cl-p2p with `peers`. Each request for blocks goes to the test.
struct Script {
    peers: Arc<Mutex<Vec<pb::PeerInfo>>>,
    calls: mpsc::UnboundedSender<Call>,
    reports: Arc<Mutex<Vec<Report>>>,
}

/// The calls that no test makes. `async_trait` does not see into a macro, so this is its output.
macro_rules! not_here {
    ($($rpc:ident($request:ident) -> $answer:ty;)*) => {$(
        fn $rpc<'a, 'b>(&'a self, _: Request<pb::$request>) -> Unimplemented<'b, $answer>
        where
            'a: 'b,
            Self: 'b,
        {
            Box::pin(async { Err(Status::unimplemented("not here")) })
        }
    )*};
}

type Unimplemented<'b, T> = Pin<Box<dyn Future<Output = Result<Response<T>, Status>> + Send + 'b>>;

#[tonic::async_trait]
impl NetworkService for Script {
    type RequestBlocksByRangeStream = StubStream<pb::RequestBlocksByRangeResponse>;
    type RequestBlocksByRootStream = StubStream<pb::RequestBlocksByRootResponse>;
    type RequestDataColumnsByRangeStream = StubStream<pb::RequestDataColumnsByRangeResponse>;
    type RequestDataColumnsByRootStream = StubStream<pb::RequestDataColumnsByRootResponse>;
    type RequestPayloadEnvelopesByRangeStream =
        StubStream<pb::RequestPayloadEnvelopesByRangeResponse>;
    type RequestPayloadEnvelopesByRootStream =
        StubStream<pb::RequestPayloadEnvelopesByRootResponse>;

    async fn list_peers(
        &self,
        _: Request<pb::ListPeersRequest>,
    ) -> Result<Response<pb::ListPeersResponse>, Status> {
        let peers = self.peers.lock().unwrap().clone();
        Ok(Response::new(pb::ListPeersResponse { peers }))
    }

    async fn request_blocks_by_range(
        &self,
        request: Request<pb::RequestBlocksByRangeRequest>,
    ) -> Result<Response<Self::RequestBlocksByRangeStream>, Status> {
        let request = request.into_inner();
        let link = v1_link();
        link.accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, hello): (_, Hello) = stream_hello(&link.local()).unwrap();
        let (frames, answer) = mpsc::channel(1);
        let hello = pb::RequestBlocksByRangeResponse::hello(hello);
        frames.send(Ok(hello)).await.unwrap();
        let call = Call {
            peer: request.target.unwrap().peer.unwrap().id,
            start: request.start_slot,
            count: request.count,
            frames,
        };
        let _ = self.calls.send(call);
        Ok(Response::new(Box::pin(ReceiverStream::new(answer))))
    }

    not_here! {
        request_blocks_by_root(RequestBlocksByRootRequest) -> Self::RequestBlocksByRootStream;
        request_data_columns_by_range(RequestDataColumnsByRangeRequest)
            -> Self::RequestDataColumnsByRangeStream;
        request_data_columns_by_root(RequestDataColumnsByRootRequest)
            -> Self::RequestDataColumnsByRootStream;
        request_payload_envelopes_by_range(RequestPayloadEnvelopesByRangeRequest)
            -> Self::RequestPayloadEnvelopesByRangeStream;
        request_payload_envelopes_by_root(RequestPayloadEnvelopesByRootRequest)
            -> Self::RequestPayloadEnvelopesByRootStream;
        confirm_data_columns(ConfirmDataColumnsRequest) -> pb::ConfirmDataColumnsResponse;
        disconnect_peer(DisconnectPeerRequest) -> pb::DisconnectPeerResponse;
        get_node_identity(GetNodeIdentityRequest) -> pb::GetNodeIdentityResponse;
        list_node_peers(ListNodePeersRequest) -> pb::ListNodePeersResponse;
    }

    async fn report_peer(
        &self,
        request: Request<pb::ReportPeerRequest>,
    ) -> Result<Response<pb::ReportPeerResponse>, Status> {
        let request = request.into_inner();
        self.reports.lock().unwrap().push(Report {
            peer: request.peer.unwrap().id,
            delta: request.delta,
            reason: request.reason,
        });
        Ok(Response::new(pb::ReportPeerResponse {}))
    }
}

/// A clock that stands still until the test says that the time of each sleep is over.
#[derive(Clone, Default)]
struct MockClock(Arc<Mutex<Vec<Sleep>>>);

/// Its time, and what ends it.
type Sleep = (Duration, oneshot::Sender<()>);

impl MockClock {
    fn sleeps(&self) -> Vec<Duration> {
        let mut sleeps = self.0.lock().unwrap();
        sleeps.retain(|(_, end)| !end.is_closed());
        sleeps.iter().map(|(time, _)| *time).collect()
    }

    fn ring(&self) {
        for (_, end) in self.0.lock().unwrap().drain(..) {
            let _ = end.send(());
        }
    }
}

impl Clock for MockClock {
    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send {
        let (end, over) = oneshot::channel();
        self.0.lock().unwrap().push((time, end));
        async move { over.await.expect("the clock is there") }
    }
}

fn peer(id: &str, finalized_epoch: u64, earliest_available_slot: u64) -> pb::PeerInfo {
    pb::PeerInfo {
        peer: Some(PeerId { id: id.into() }),
        status: Some(pb::PeerStatus {
            finalized: Some(Checkpoint {
                epoch: finalized_epoch,
                ..Default::default()
            }),
            head_slot: u64::MAX,
            earliest_available_slot,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// A peer that can serve each batch.
fn full(id: &str) -> pb::PeerInfo {
    peer(id, u64::MAX, 0)
}

enum Next {
    Call(Call),
    Batch(Downloaded),
}

/// A range sync that runs, and all that it talks to.
struct Sync {
    run: JoinHandle<Result<u64, DownloadError>>,
    peers: Arc<Mutex<Vec<pb::PeerInfo>>>,
    p2p: P2p<Transport>,
    views: mpsc::UnboundedSender<PeerView>,
    target: watch::Sender<u64>,
    calls: mpsc::UnboundedReceiver<Call>,
    batches: mpsc::Receiver<Downloaded>,
    clock: MockClock,
    chain: Arc<Mutex<Chain>>,
    reports: Arc<Mutex<Vec<Report>>>,
    _server: Connection,
}

impl Sync {
    /// From `START` to `target`, with no Status update so far.
    async fn start(target: u64) -> Self {
        let peers = Arc::new(Mutex::new(Vec::new()));
        let reports = Arc::new(Mutex::new(Vec::new()));
        let chain = Arc::new(Mutex::new(Chain::new(START - 1)));
        let (calls_tx, calls) = mpsc::unbounded_channel();
        let script = Script {
            peers: Arc::clone(&peers),
            calls: calls_tx,
            reports: Arc::clone(&reports),
        };
        let routes = Routes::new(NetworkServiceServer::new(script));
        let server = Mode::InProcess.connect(Server::new(routes)).await;
        let p2p = P2p::new(server.transport.clone(), v1_link());
        let (views, view_stream) = mpsc::unbounded_channel();
        let (target, target_rx) = watch::channel(target);
        let (batches_tx, batches) = mpsc::channel(1);
        let clock = MockClock::default();
        let (p2p_run, clock_run) = (p2p.clone(), clock.clone());
        let run = tokio::spawn(async move {
            let views = UnboundedReceiverStream::new(view_stream);
            let anchor = START - 1;
            download::<Mainnet, _, _>(
                &p2p_run,
                &clock_run,
                anchor,
                ANCHOR,
                target_rx,
                views,
                &batches_tx,
            )
            .await
        });
        Self {
            run,
            peers,
            p2p,
            views,
            target,
            calls,
            batches,
            clock,
            chain,
            reports,
            _server: server,
        }
    }

    async fn answer(&self, call: Call, n: u64) {
        for i in 0..n {
            let mut block = self.chain.lock().unwrap().next(call.start + i);
            block.seq = i + 1;
            call.send(&call.peer, Item::Chunk(block)).await;
        }
    }

    fn reports(&self) -> Vec<(String, i32, String)> {
        self.reports
            .lock()
            .unwrap()
            .iter()
            .map(|report| (report.peer.clone(), report.delta, report.reason.clone()))
            .collect()
    }

    /// A Status update: the peers of cl-p2p are `peers` now.
    async fn update(&self, peers: Vec<pb::PeerInfo>) {
        *self.peers.lock().unwrap() = peers;
        let view = self.p2p.list_peers().await.unwrap();
        let _ = self.views.send(view);
    }

    /// Waits until no task has work. The time is paused, so it moves only then.
    async fn idle(&self) {
        tokio::time::sleep(Duration::from_secs(86_400)).await;
    }

    /// What comes next, a request or a batch. `None` if no task has work and neither came.
    async fn next(&mut self) -> Option<Next> {
        let next = async {
            tokio::select! {
                call = self.calls.recv() => Next::Call(call.expect("the server is there")),
                got = self.batches.recv() => Next::Batch(got.expect("the download runs")),
            }
        };
        let idle = Duration::from_secs(86_400);
        tokio::time::timeout(idle, next).await.ok()
    }

    /// The next request. It fails if no task has work and none came.
    async fn call(&mut self) -> Call {
        let next = tokio::time::timeout(Duration::from_secs(86_400), self.calls.recv());
        next.await.expect("a request").expect("the server is there")
    }
}

/// The criterion of #1499. The mock clock shows that nothing waits for a time: only the Status update
/// can end the wait.
#[tokio::test(start_paused = true)]
async fn no_eligible_peer_parks() {
    if !scheduler_host() {
        return;
    }
    let target = START + 127;
    let epoch = target.div_ceil(SLOTS_PER_EPOCH);
    let mut sync = Sync::start(target).await;
    for peers in [
        vec![],
        vec![peer("late", epoch, START + 1)],
        vec![peer("late", epoch, START + 1), peer("behind", epoch - 1, 0)],
    ] {
        sync.update(peers).await;
        sync.idle().await;
        assert!(sync.calls.try_recv().is_err(), "no request goes out");
        assert_eq!(sync.clock.sleeps(), [], "and no timer runs");
        assert!(!sync.run.is_finished());
    }

    sync.update(vec![
        peer("late", epoch, START + 1),
        peer("ok", epoch, START),
    ])
    .await;
    let call = sync.call().await;
    assert_eq!(
        (call.peer.as_str(), call.start, call.count),
        ("ok", START, 128)
    );
    sync.answer(call, 128).await;
    let got = sync.batches.recv().await.unwrap();
    assert_eq!(got.blocks.len(), 128);
    assert_eq!(sync.run.await.unwrap().unwrap(), target);
    assert!(sync.calls.try_recv().is_err(), "one request in all");
}

/// Two requests are open at most. The answers come in another order, and the batches leave in slot
/// order, also if the target moves meanwhile.
#[tokio::test(start_paused = true)]
async fn batches_leave_in_slot_order() {
    if !scheduler_host() {
        return;
    }
    let mut sync = Sync::start(START + 200).await;
    sync.update(vec![full("a"), full("b"), full("c")]).await;
    let (first, second) = (sync.call().await, sync.call().await);
    assert_eq!((first.start, first.count), (START, 128));
    assert_eq!((second.start, second.count), (START + 128, 73));
    assert_ne!(first.peer, second.peer);
    sync.target.send(START + 300).unwrap();
    sync.idle().await;
    assert!(sync.calls.try_recv().is_err(), "two are open");

    let (first_peer, second_peer) = (first.peer.clone(), second.peer.clone());
    sync.answer(second, 0).await;
    let third = sync.call().await;
    assert_eq!((third.start, third.count), (START + 201, 55));
    sync.idle().await;
    assert!(sync.batches.try_recv().is_err(), "the first one is open");
    sync.answer(first, 3).await;
    sync.answer(third, 1).await;
    let fourth = sync.call().await;
    sync.answer(fourth, 2).await;

    let mut got = Vec::new();
    while let Some(Downloaded { batch, blocks }) = sync.batches.recv().await {
        let slots: Vec<u64> = blocks.iter().map(|b| b.slot - START).collect();
        got.push((
            batch.start_slot() - START,
            slots,
            format!("{:?}", batch.state()),
        ));
    }
    let slots: Vec<_> = got
        .iter()
        .map(|(start, slots, _)| (*start, slots.clone()))
        .collect();
    let want = [
        (0, vec![0, 1, 2]),
        (128, vec![]),
        (201, vec![201]),
        (256, vec![256, 257]),
    ];
    assert_eq!(slots, want);
    assert!(got[0].2.contains(&first_peer) && got[1].2.contains(&second_peer));
    assert_eq!(sync.run.await.unwrap().unwrap(), START + 300);
}

/// The large allocations of this thread: those of 1 MiB and more. Each test has one thread.
struct Counting;

/// The budget, and what is on its way: for each of the two open answers one message at the server, two in
/// the buffers between, and one that is decoded and not kept.
const LIMIT: usize = RANGE_BYTES + 2 * 4 * (MAX_PAYLOAD_SIZE + (1 << 20));

thread_local! {
    static HELD: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

static COUNT_AT: AtomicUsize = AtomicUsize::new(1 << 20);

fn count(freed: usize, allocated: usize) {
    let min = COUNT_AT.load(Ordering::Relaxed);
    let large = |size| if size < min { 0 } else { size };
    let _ = HELD.try_with(|held| {
        held.set(held.get().saturating_sub(large(freed)) + large(allocated));
        PEAK.with(|peak| peak.set(peak.get().max(held.get())));
    });
}

// SAFETY: each call goes to the system allocator as it came.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(0, layout.size());
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(layout.size(), 0);
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        count(layout.size(), size);
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// The P0 of the review of #1734, scaled to the same 384 : 64 : 10 ratio so a debug run stays short.
/// The first batch is slow, or no peer has it, and a peer fills the later ones. The bytes stay within
/// the budget, the first batch finishes, and each delivered block's parent is the previous root.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn large_answers_do_not_fill_the_memory() {
    if !scheduler_host() {
        return;
    }
    let (range, answer, payload) = (384 << 10, 64 << 10, 10 << 10);
    let limit = range + 2 * 4 * (payload + (1 << 10));
    set_test_budget(range, answer, payload);
    let n = (40..64)
        .find(|n| {
            let len = encoded_deposits(*n);
            len > answer / 7 && len <= payload
        })
        .expect("a block between answer/7 and the payload cap");
    use_deposits(Some(n));
    COUNT_AT.store(8 << 10, Ordering::Relaxed);
    let end = START + 255;
    for parked in [false, true] {
        let mut sync = Sync::start(end).await;
        let late = peer("late", u64::MAX, START + 1);
        let peers = if parked { vec![late] } else { vec![full("a")] };
        sync.update(peers).await;
        let first = if parked {
            None
        } else {
            Some(sync.call().await)
        };
        assert!(first.as_ref().is_none_or(|call| call.start == START));
        PEAK.set(0);
        while let Ok(call) = {
            sync.idle().await;
            sync.calls.try_recv()
        } {
            assert_ne!(call.start, START);
            let chain = Arc::clone(&sync.chain);
            tokio::spawn(call.answer_stable(chain, true));
        }
        assert!(PEAK.get() <= limit, "{parked}: {} bytes", PEAK.get());
        let held = HELD.get();
        assert!(held > range - 3 * answer, "{parked}: only {held} bytes");

        sync.update(vec![full("b")]).await;
        if let Some(call) = first {
            call.frames.closed().await;
        }
        let call = sync.call().await;
        assert_eq!((call.peer.as_str(), call.start), ("b", START), "{parked}");
        let chain = Arc::clone(&sync.chain);
        tokio::spawn(call.answer_stable(chain, false));
        let mut next = START;
        while next <= end {
            match sync.next().await.expect("it goes on") {
                Next::Call(call) => {
                    let chain = Arc::clone(&sync.chain);
                    call.answer_stable(chain, false).await;
                }
                Next::Batch(Downloaded { batch, blocks }) => {
                    assert_eq!(batch.start_slot(), next, "{parked}");
                    let chain = sync.chain.lock().expect("chain");
                    for block in blocks.iter() {
                        let parent = chain.parent(block.slot);
                        assert_eq!(&block.ssz[116..148], parent.as_slice(), "{parked}");
                    }
                    next = batch.last_slot() + 1;
                }
            }
        }
        assert!(sync.reports().is_empty(), "{parked}");
        assert!(sync.run.await.unwrap().is_ok());
        assert_eq!(HELD.get(), 0, "{parked}: all of it is free again");
    }
    set_test_budget(RANGE_BYTES, ANSWER_BYTES, MAX_PAYLOAD_SIZE);
    use_deposits(None);
    COUNT_AT.store(1 << 20, Ordering::Relaxed);
}

/// An honest chain can have the largest block in each slot. One peer gives it, with no failure.
#[tokio::test(start_paused = true)]
async fn a_range_of_large_blocks_completes() {
    if !scheduler_host() {
        return;
    }
    let mut sync = Sync::start(START + 149).await;
    sync.update(vec![full("a")]).await;
    let mut next = START;
    while next < START + 150 {
        match sync.next().await.expect("it goes on") {
            Next::Call(call) => {
                let chain = Arc::clone(&sync.chain);
                drop(tokio::spawn(call.answer_stable(chain, false)));
            }
            Next::Batch(Downloaded { batch, blocks }) => {
                assert_eq!(batch.failures(), []);
                for block in blocks.iter() {
                    assert_eq!(block.slot, next);
                    assert!(block.ssz.len() > 8 << 20 && block.ssz.len() <= MAX_PAYLOAD_SIZE);
                    next += 1;
                }
                assert_eq!(next, batch.last_slot() + 1);
            }
        }
    }
    assert!(sync.reports().is_empty());
    assert!(sync.run.await.unwrap().is_ok());
    assert!(PEAK.get() <= LIMIT, "{} bytes", PEAK.get());
}

/// The finding of the review of #1736: small blocks and then 7 of the largest size, which is one too many.
/// The number of blocks that fit must not choose the cut. If it does, each answer cuts off one slot.
#[tokio::test(start_paused = true)]
async fn a_peer_does_not_choose_where_a_batch_is_cut() {
    if !scheduler_host() {
        return;
    }
    let mut sync = Sync::start(START + 127).await;
    sync.update(vec![full("a")]).await;
    let (mut cuts, mut smallest, mut next) = (0, u64::MAX, START);
    while next < START + 128 {
        match sync.next().await.expect("it goes on") {
            Next::Call(call) => {
                if call.count > 4 {
                    cuts += 1;
                }
                let chain = Arc::clone(&sync.chain);
                tokio::spawn(call.answer_stable(chain, false));
            }
            Next::Batch(Downloaded { batch, .. }) => {
                assert_eq!((batch.start_slot(), batch.failures()), (next, &[][..]));
                smallest = smallest.min(batch.count());
                next = batch.last_slot() + 1;
            }
        }
    }
    // 128 slots are cut into 32 pieces of 4.
    assert_eq!((cuts, smallest), (31, 4), "(cuts, smallest piece)");
    assert!(sync.reports().is_empty());
    assert!(sync.run.await.unwrap().is_ok());
}

/// A whole answer holds only its bytes, and not its share. More small batches than there are shares fit.
#[tokio::test(start_paused = true)]
async fn small_batches_that_the_receiver_keeps_do_not_stop_the_download() {
    if !scheduler_host() {
        return;
    }
    let batches = 2 * RANGE_BYTES / ANSWER_BYTES;
    let mut sync = Sync::start(START + 128 * batches as u64 - 1).await;
    sync.update(vec![full("a")]).await;
    let mut kept = Vec::new();
    while kept.len() < batches {
        match sync.next().await.expect("it goes on") {
            Next::Call(call) => sync.answer(call, 1).await,
            Next::Batch(got) => kept.push(got),
        }
    }
    assert!(sync.run.await.unwrap().is_ok());
}

/// What the receiver has counts too. The download waits for it, and goes on when it drops one.
#[tokio::test(start_paused = true)]
async fn a_receiver_that_keeps_the_batches_stops_the_download() {
    if !scheduler_host() {
        return;
    }
    let mut sync = Sync::start(START + 99).await;
    sync.update(vec![full("a")]).await;
    let (mut kept, mut slots, mut stops) = (Vec::new(), 0, 0);
    while slots < 100 {
        match sync.next().await {
            Some(Next::Call(call)) => {
                let chain = Arc::clone(&sync.chain);
                drop(tokio::spawn(call.answer_stable(chain, false)));
            }
            Some(Next::Batch(got)) => {
                slots += got.batch.count();
                kept.push(got);
            }
            None => {
                assert!(!kept.is_empty(), "it waits for nothing");
                kept.clear();
                stops += 1;
            }
        }
    }
    assert!(stops > 0, "the receiver had it all");
    assert!(PEAK.get() <= LIMIT, "{} bytes", PEAK.get());
    assert!(sync.run.await.unwrap().is_ok());
}

/// Each request takes a share of the budget. After more requests than there are shares, the next one
/// still goes out.
#[tokio::test(start_paused = true)]
async fn a_request_that_ends_gives_its_share_back() {
    if !scheduler_host() {
        return;
    }
    for end in ["a failure", "a timeout", "a peer that leaves"] {
        let mut sync = Sync::start(START + 127).await;
        for round in 0..2 * RANGE_BYTES / ANSWER_BYTES {
            sync.update(vec![full(&format!("peer {round}"))]).await;
            let call = sync.call().await;
            assert_eq!(call.start, START, "{end}, round {round}");
            match end {
                "a failure" => {
                    let why = Item::Error(wire_error(ErrorCode::Invalid, "scripted"));
                    call.send(&call.peer, why).await;
                }
                "a timeout" => sync.clock.ring(),
                _ => sync.update(vec![]).await,
            }
            call.frames.closed().await;
        }
    }
}

enum Bad {
    Item(Item),
    Status(ErrorCode),
    TooMany,
    /// No answer, until the time is over.
    Silent,
}

/// Each failure sends the batch to the other peer, and nothing of the bad answer is kept.
#[tokio::test(start_paused = true)]
async fn a_bad_answer_sends_the_batch_to_another_peer() {
    if !scheduler_host() {
        return;
    }
    let other_digest = Envelope {
        fork_digest: vec![0; 4],
        ..raw(START, 1)
    };
    let a_state = Envelope {
        payload_type: PayloadType::BeaconState as i32,
        ..raw(START, 1)
    };
    let too_long = Envelope {
        ssz: vec![0; MAX_PAYLOAD_SIZE + 1],
        ..raw(START, 1)
    };
    let contract_code = Item::Error(wire_error(ErrorCode::ContractViolation, "scripted"));
    let cases = [
        (
            "an error chunk",
            Bad::Item(Item::Error(wire_error(ErrorCode::Invalid, "scripted"))),
        ),
        ("a contract code", Bad::Item(contract_code)),
        ("a block that is too long", Bad::Item(Item::Chunk(too_long))),
        (
            "a failed stream",
            Bad::Status(ErrorCode::ResourceUnavailable),
        ),
        ("cl-p2p is full", Bad::Status(ErrorCode::Overloaded)),
        (
            "a digest of another fork",
            Bad::Item(Item::Chunk(other_digest)),
        ),
        ("a state", Bad::Item(Item::Chunk(a_state))),
        ("too many blocks", Bad::TooMany),
        ("no answer", Bad::Silent),
    ];
    for (what, bad) in cases {
        let mut sync = Sync::start(START + 9).await;
        sync.update(vec![full("a"), full("b")]).await;
        let call = sync.call().await;
        let asked = call.peer.clone();
        let mut silent = None;
        match bad {
            Bad::Item(item) => call.send(&asked, item).await,
            Bad::Status(code) => {
                let status = ContractError::new(code, "scripted").to_status();
                call.frames.send(Err(status)).await.unwrap();
            }
            Bad::TooMany => {
                for seq in 1..=11 {
                    call.send(&asked, Item::Chunk(raw(START, seq))).await;
                }
            }
            Bad::Silent => {
                assert_eq!(sync.clock.sleeps(), [ANSWER_TIMEOUT]);
                sync.clock.ring();
                silent = Some(call);
            }
        }
        let next = sync.call().await;
        assert_ne!(next.peer, asked, "{what}");
        assert_eq!((next.start, next.count), (START, 10), "{what}");
        sync.answer(next, 2).await;
        let got = sync.batches.recv().await.unwrap();
        assert_eq!(got.blocks.len(), 2, "{what}");
        assert_eq!(got.batch.failures().len(), 1, "{what}");
        assert!(sync.run.await.unwrap().is_ok(), "{what}");
        assert!(silent.is_none_or(|call| call.frames.is_closed()), "{what}");
    }
}

/// If all peers fail, the batch does not go round and round. It waits for a Status update.
#[tokio::test(start_paused = true)]
async fn peers_that_all_fail_are_asked_once_for_each_update() {
    if !scheduler_host() {
        return;
    }
    let mut sync = Sync::start(START + 9).await;
    for (update, requests) in [(1, 2), (2, 1), (3, 1)] {
        sync.update(vec![full("a"), full("b")]).await;
        for _ in 0..requests {
            let call = sync.call().await;
            let status = ContractError::new(ErrorCode::ResourceUnavailable, "scripted").to_status();
            call.frames.send(Err(status)).await.unwrap();
        }
        sync.idle().await;
        assert!(sync.calls.try_recv().is_err(), "update {update}");
        assert_eq!(sync.clock.sleeps(), [], "update {update}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_leaves_gives_its_batch_back() {
    if !scheduler_host() {
        return;
    }
    let mut sync = Sync::start(START + 9).await;
    sync.update(vec![full("a")]).await;
    let gone = sync.call().await;
    sync.update(vec![full("b")]).await;
    let next = sync.call().await;
    assert_eq!((next.peer.as_str(), next.start), ("b", START));
    gone.frames.closed().await;
    sync.answer(next, 1).await;
    let got = sync.batches.recv().await.unwrap();
    assert_eq!(got.batch.failures(), [], "to leave is no failure");
    assert!(sync.run.await.unwrap().is_ok());
}

/// With an open request, and with none.
#[tokio::test(start_paused = true)]
async fn the_end_of_the_status_updates_is_seen() {
    if !scheduler_host() {
        return;
    }
    for peers in [vec![], vec![full("a")]] {
        let sync = Sync::start(START + 9).await;
        sync.update(peers).await;
        sync.idle().await;
        drop(sync.views);
        let end = sync.run.await.unwrap();
        assert!(matches!(end, Err(DownloadError::StatusEnded)), "{end:?}");
    }
}

/// No other peer can help if cl-p2p and cl-sync do not agree on the contract.
#[tokio::test(start_paused = true)]
async fn a_broken_contract_ends_the_download() {
    if !scheduler_host() {
        return;
    }
    for wrong_peer in [true, false] {
        let mut sync = Sync::start(START + 9).await;
        sync.update(vec![full("a"), full("b")]).await;
        let call = sync.call().await;
        if wrong_peer {
            call.send("c", Item::Chunk(raw(START, 1))).await;
        } else {
            let status = ContractError::version_mismatch("scripted").to_status();
            call.frames.send(Err(status)).await.unwrap();
        }
        let end = sync.run.await.unwrap();
        assert!(matches!(end, Err(DownloadError::P2p(_))), "{end:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_empty_range_needs_no_peer() {
    if !scheduler_host() {
        return;
    }
    for target in [START - 1, START - 2, 0] {
        let mut sync = Sync::start(target).await;
        assert!(sync.batches.recv().await.is_none());
        assert_eq!(sync.run.await.unwrap().unwrap(), target);
    }
}

#[tokio::test(start_paused = true)]
async fn a_download_with_no_receiver_ends() {
    if !scheduler_host() {
        return;
    }
    let mut sync = Sync::start(START + 9).await;
    sync.update(vec![full("a")]).await;
    sync.batches.close();
    let call = sync.call().await;
    sync.answer(call, 1).await;
    let end = sync.run.await.unwrap();
    assert!(matches!(end, Err(DownloadError::ReceiverGone)), "{end:?}");
}
