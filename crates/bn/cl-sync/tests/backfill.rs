//! Block backfill over a scripted cl-p2p. The peers, their answers and the clock are in the hands of the
//! test.

include!("range_scheduler.rs");
use cl_sync::backfill::blocks::{
    stop_slot, BackfillError, Filled, Linked, Load, Lowest, SlotClock,
};
use cl_sync::backfill::Backfill;
use cl_sync::range::p2p::{DISCONNECT_DELTA, PENALTY_DELTA};
use consensus_types::primitives::{Root, B256};
use network_config::{ChainConfig, ForkName, Network};
use p2p_wire::testkit::{fulu_block, gloas_block};
use ssz::Encode;
use std::sync::atomic::AtomicU64;
use tree_hash::TreeHash;

/// [`START`] is the first slot of Gloas on Sepolia. It is an edge of the batches.
const GLOAS: u64 = START;
/// `compute_min_epochs_for_block_requests()` from Gloas on.
const WINDOW: u64 = 14_299 * SLOTS_PER_EPOCH;
/// Longer than each timer. The time is paused, so it passes only when no task has work.
const IDLE: Duration = Duration::from_secs(86_400);

/// Nothing but the test moves its slot, or ends a sleep.
#[derive(Clone, Default)]
struct Time {
    sleeps: MockClock,
    slot: Arc<AtomicU64>,
}

impl Clock for Time {
    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send {
        self.sleeps.sleep(time)
    }
}

impl SlotClock for Time {
    fn slot(&self) -> u64 {
        self.slot.load(Ordering::Relaxed)
    }
}

#[derive(Clone)]
struct Block {
    slot: u64,
    parent: Root,
    root: Root,
    envelope: Envelope,
}

/// A block of the fork of `slot`.
fn block(slot: u64, parent: Root) -> Block {
    let (root, ssz) = if slot < GLOAS {
        let mut block = fulu_block::<Mainnet>(slot);
        block.message.parent_root = parent;
        (block.message.tree_hash_root(), block.as_ssz_bytes())
    } else {
        let mut block = gloas_block::<Mainnet>(slot);
        block.message.parent_root = parent;
        (block.message.tree_hash_root(), block.as_ssz_bytes())
    };
    let digest = v1_link().fork_digest_at_slot(slot).expect("scheduled");
    let envelope = Envelope {
        fork_digest: digest.to_vec(),
        slot,
        payload_type: PayloadType::SignedBeaconBlock as i32,
        ssz,
        ..Default::default()
    };
    Block {
        slot,
        parent,
        root,
        envelope,
    }
}

/// A block in each of `slots`, the oldest first, each the parent of the next.
fn chain(slots: impl IntoIterator<Item = u64>) -> Vec<Block> {
    let mut parent = B256::repeat_byte(0x11);
    let blocks = slots.into_iter().map(|slot| {
        let block = block(slot, parent);
        parent = block.root;
        block
    });
    blocks.collect()
}

/// The answer of a peer that has `chain`, whole.
async fn answer(call: Call, chain: &[Block]) {
    let slots = call.start..call.start + call.count;
    let blocks = chain
        .iter()
        .filter(|block| slots.contains(&block.slot))
        .cloned();
    send(call, blocks.collect()).await;
}

async fn send(call: Call, blocks: Vec<Block>) {
    for (i, block) in blocks.into_iter().enumerate() {
        let envelope = Envelope {
            seq: i as u64 + 1,
            ..block.envelope
        };
        call.send(&call.peer, Item::Chunk(envelope)).await;
    }
}

/// A backfill that runs, and all that it talks to. Its peers have each block.
struct Fill {
    run: JoinHandle<Result<Filled, BackfillError>>,
    peers: Arc<Mutex<Vec<pb::PeerInfo>>>,
    p2p: P2p<Transport>,
    views: mpsc::UnboundedSender<PeerView>,
    load: watch::Sender<Load>,
    calls: mpsc::UnboundedReceiver<Call>,
    linked: mpsc::Receiver<Linked>,
    time: Time,
    reports: Arc<Mutex<Vec<Report>>>,
    _server: Connection,
}

impl Fill {
    /// From `anchor` down to slot `stop` of the Sepolia window. The head is at the clock, and range sync
    /// does not run.
    async fn start(anchor: u64, tip: Root, stop: u64) -> Self {
        Self::on(Network::Sepolia, anchor, tip, stop + WINDOW).await
    }

    async fn on(network: Network, anchor: u64, tip: Root, now: u64) -> Self {
        let peers = Arc::new(Mutex::new(Vec::new()));
        let reports = Arc::new(Mutex::new(Vec::new()));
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
        let (load, load_rx) = watch::channel(Load {
            range_sync: false,
            head_slot: now,
        });
        let (linked_tx, linked) = mpsc::channel(1);
        let time = Time::default();
        time.slot.store(now, Ordering::Relaxed);
        let (p2p_run, time_run) = (p2p.clone(), time.clone());
        let run = tokio::spawn(async move {
            let config = ChainConfig::load(network).expect("an embedded config");
            let backfill = Backfill {
                p2p: &p2p_run,
                clock: &time_run,
                config: &config,
            };
            let from = Lowest {
                slot: anchor,
                parent_root: tip,
            };
            let views = UnboundedReceiverStream::new(view_stream);
            backfill
                .run::<Mainnet>(from, load_rx, views, &linked_tx)
                .await
        });
        Self {
            run,
            peers,
            p2p,
            views,
            load,
            calls,
            linked,
            time,
            reports,
            _server: server,
        }
    }

    async fn update(&self, peers: Vec<pb::PeerInfo>) {
        *self.peers.lock().unwrap() = peers;
        let view = self.p2p.list_peers().await.unwrap();
        let _ = self.views.send(view);
    }

    async fn call(&mut self) -> Call {
        let next = tokio::time::timeout(IDLE, self.calls.recv());
        next.await.expect("a request").expect("the server is there")
    }

    /// No task has work, and no request came.
    async fn quiet(&mut self, why: &str) {
        tokio::time::sleep(IDLE).await;
        assert!(self.calls.try_recv().is_err(), "a request went out: {why}");
    }

    async fn linked(&mut self) -> Linked {
        let next = tokio::time::timeout(IDLE, self.linked.recv());
        next.await
            .expect("linked blocks")
            .expect("the backfill runs")
    }

    fn reports(&self) -> Vec<(String, i32, String)> {
        let reports = self.reports.lock().unwrap();
        let reports = reports
            .iter()
            .map(|r| (r.peer.clone(), r.delta, r.reason.clone()));
        reports.collect()
    }

    fn set_load(&self, range_sync: bool, head_slot: u64) {
        self.load
            .send(Load {
                range_sync,
                head_slot,
            })
            .unwrap();
    }

    async fn end(self) -> Result<Filled, BackfillError> {
        tokio::time::timeout(IDLE, self.run)
            .await
            .expect("it ends")
            .unwrap()
    }
}

fn slots(linked: &Linked) -> Vec<u64> {
    linked.blocks.iter().map(|block| block.slot).collect()
}

fn lowest(block: &Block) -> Lowest {
    Lowest {
        slot: block.slot,
        parent_root: block.parent,
    }
}

fn wrong_parent(peer: &str) -> (String, i32, String) {
    (peer.into(), DISCONNECT_DELTA, "wrong_parent".into())
}

/// Three batches, the newest first, link by parent root to the anchor. The first answer does not link: it
/// is refused, its peer is reported, and another peer gets the same batch.
#[tokio::test(start_paused = true)]
async fn chains_to_anchor() {
    let blocks = chain([0, 127, 128, 255, 256, 383].map(|n| GLOAS + n));
    let anchor = GLOAS + 384;
    let mut fill = Fill::start(anchor, blocks[5].root, GLOAS).await;
    fill.update(vec![full("a"), full("b")]).await;

    let call = fill.call().await;
    assert_eq!((call.start, call.count), (GLOAS + 256, 128));
    let liar = call.peer.clone();
    let mut other = vec![block(GLOAS + 256, B256::repeat_byte(0x22))];
    other.push(block(GLOAS + 383, other[0].root));
    send(call, other).await;

    for (n, first) in [(256, 4), (128, 2), (0, 0)] {
        let call = fill.call().await;
        assert_eq!((call.start, call.count), (GLOAS + n, 128));
        if n == 256 {
            assert_ne!(call.peer, liar, "the batch goes to another peer");
            // No other block can be in the slot just below the anchor, so no second answer is needed.
            assert_eq!(fill.reports(), [wrong_parent(&liar)]);
        }
        let peer = call.peer.clone();
        answer(call, &blocks).await;
        let got = fill.linked().await;
        assert_eq!(slots(&got), [GLOAS + n, GLOAS + n + 127]);
        assert_eq!(got.peer.to_string(), peer);
        assert_eq!(got.lowest, lowest(&blocks[first]));
    }
    assert_eq!(fill.reports(), [wrong_parent(&liar)]);
    let filled = fill.end().await.unwrap();
    assert_eq!((filled.lowest, filled.stop), (lowest(&blocks[0]), GLOAS));
}

/// `current_epoch - compute_min_epochs_for_block_requests()`, with the values of the spec and not those
/// of the function under test.
#[tokio::test(start_paused = true)]
async fn window_from_config() {
    for network in [Network::Sepolia, Network::Hoodi] {
        let config = ChainConfig::load(network).unwrap();
        let gloas = config.fork_schedule().fork_epoch(ForkName::Gloas).unwrap();
        let stop = |epoch| stop_slot::<Mainnet>(&config, epoch * SLOTS_PER_EPOCH + 31).unwrap();
        assert_eq!(stop(gloas - 1), (gloas - 1 - 33_024) * SLOTS_PER_EPOCH);
        assert_eq!(stop(gloas), (gloas - 14_299) * SLOTS_PER_EPOCH);
        // The genesis block has no signature, and no peer is asked for it.
        assert_eq!(stop(33_024), 1);

        let current = gloas + 20_000;
        let first = (current - 14_299) * SLOTS_PER_EPOCH;
        let now = current * SLOTS_PER_EPOCH + 31;
        let mut fill = Fill::on(network, first + 5, B256::ZERO, now).await;
        fill.update(vec![full("a")]).await;
        let call = fill.call().await;
        assert_eq!((call.start, call.count), (first, 5), "{network:?}");
        answer(call, &[]).await;
        assert_eq!(fill.end().await.unwrap().stop, first, "{network:?}");
    }
}

/// No request goes out while range sync runs, or if the head is more than 2 slots behind the clock.
#[tokio::test(start_paused = true)]
async fn yields_to_head() {
    let blocks = chain([GLOAS, GLOAS + 127, GLOAS + 128, GLOAS + 255]);
    let mut fill = Fill::start(GLOAS + 256, blocks[3].root, GLOAS).await;
    let now = fill.time.slot();
    fill.set_load(true, now);
    fill.update(vec![full("a")]).await;
    fill.quiet("range sync runs").await;
    fill.set_load(false, now - 3);
    fill.quiet("3 slots behind").await;

    fill.set_load(false, now - 2);
    let call = fill.call().await;
    assert_eq!(call.start, GLOAS + 128);
    fill.quiet("one request is open").await;

    // Range sync needs the peer: the open request ends, and it is no failure of the peer.
    fill.set_load(true, now);
    fill.quiet("range sync runs again").await;
    assert!(call.frames.is_closed(), "the open request ends");
    fill.set_load(false, now);
    let call = fill.call().await;
    assert_eq!((call.peer.as_str(), call.start), ("a", GLOAS + 128));

    // The clock goes on while the request is open, and the head does not.
    fill.time.slot.store(now + 3, Ordering::Relaxed);
    answer(call, &blocks).await;
    assert_eq!(slots(&fill.linked().await), [GLOAS + 128, GLOAS + 255]);
    fill.quiet("the clock is 3 slots ahead").await;
    fill.set_load(false, now + 1);
    let call = fill.call().await;
    assert_eq!(call.start, GLOAS);
    answer(call, &blocks).await;
    assert_eq!(slots(&fill.linked().await), [GLOAS, GLOAS + 127]);
    assert!(fill.reports().is_empty());
    assert!(fill.end().await.is_ok());
}

/// The fork is an edge of the batches. The first batch has Gloas blocks only, the two below it have Fulu
/// blocks only, and the parent roots link through the fork.
#[tokio::test(start_paused = true)]
async fn fulu_blocks_decode() {
    let blocks = chain([-256, -129, -128, -3, -1, 0, 4].map(|n| GLOAS.wrapping_add_signed(n)));
    let mut fill = Fill::start(GLOAS + 5, blocks[6].root, GLOAS - 256).await;
    fill.update(vec![full("a")]).await;
    let mut got = Vec::new();
    for _ in 0..3 {
        let call = fill.call().await;
        answer(call, &blocks).await;
        let linked = fill.linked().await;
        got.push(
            slots(&linked)
                .iter()
                .map(|slot| *slot as i64 - GLOAS as i64)
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(got, [vec![0, 4], vec![-128, -3, -1], vec![-256, -129]]);
    assert!(fill.reports().is_empty());
    assert_eq!(fill.end().await.unwrap().lowest, lowest(&blocks[0]));
}

/// Peer `a` leaves out its oldest block, so the next batch, which is right, does not link. Both are asked
/// again, each at the other peer, and only `a` is reported, once the chain shows the block.
#[tokio::test(start_paused = true)]
async fn an_omitted_block_is_found_and_its_peer_is_reported() {
    let blocks = chain([GLOAS + 100, GLOAS + 130, GLOAS + 200]);
    let mut fill = Fill::start(GLOAS + 256, blocks[2].root, GLOAS).await;
    fill.update(vec![full("a"), full("b")]).await;
    let call = fill.call().await;
    assert_eq!(call.peer, "a");
    send(call, vec![blocks[2].clone()]).await;
    assert_eq!(slots(&fill.linked().await), [GLOAS + 200]);
    let call = fill.call().await;
    assert_eq!((call.peer.as_str(), call.start), ("b", GLOAS));
    answer(call, &blocks).await;

    let call = fill.call().await;
    assert_eq!(
        (call.peer.as_str(), call.start, call.count),
        ("b", GLOAS + 128, 72)
    );
    assert!(fill.reports().is_empty(), "nobody is proven wrong yet");
    answer(call, &blocks).await;
    assert_eq!(slots(&fill.linked().await), [GLOAS + 130]);
    assert_eq!(fill.reports(), [wrong_parent("a")]);
    let call = fill.call().await;
    assert_eq!(
        (call.peer.as_str(), call.start, call.count),
        ("a", GLOAS, 128)
    );
    answer(call, &blocks).await;
    assert_eq!(slots(&fill.linked().await), [GLOAS + 100]);
    // Nothing below proves that the last 100 slots are empty. The other peer says so too.
    let call = fill.call().await;
    assert_eq!(
        (call.peer.as_str(), call.start, call.count),
        ("b", GLOAS, 100)
    );
    answer(call, &blocks).await;
    assert_eq!(fill.reports().len(), 1);
    let filled = fill.end().await.unwrap();
    assert_eq!((filled.lowest.slot, filled.stop), (GLOAS + 100, GLOAS));
}

/// Empty batches are kept back until a block below them links. At the stop slot nothing can prove them:
/// the end says so.
#[tokio::test(start_paused = true)]
async fn empty_batches_wait_for_a_block_that_links() {
    let blocks = chain([GLOAS + 200, GLOAS + 600]);
    let mut fill = Fill::start(GLOAS + 640, blocks[1].root, GLOAS).await;
    fill.update(vec![full("a")]).await;
    for (start, linked) in [
        (512, Some(600)),
        (384, None),
        (256, None),
        (128, Some(200)),
        (0, None),
    ] {
        let call = fill.call().await;
        assert_eq!(call.start, GLOAS + start);
        answer(call, &blocks).await;
        if let Some(linked) = linked {
            assert_eq!(slots(&fill.linked().await), [GLOAS + linked]);
        }
    }
    assert!(fill.reports().is_empty());
    let filled = fill.end().await.unwrap();
    assert_eq!((filled.lowest.slot, filled.stop), (GLOAS + 200, GLOAS));
}

/// Each case is a failed answer, and what cl-p2p is told of the peer.
#[tokio::test(start_paused = true)]
async fn a_bad_answer_goes_to_another_peer() {
    let blocks = chain([GLOAS, GLOAS + 9]);
    let out_of_range = || {
        Item::Chunk(Envelope {
            seq: 1,
            ..block(GLOAS + 20, B256::ZERO).envelope
        })
    };
    let penalty = |reason: &str| vec![("a".to_string(), PENALTY_DELTA, reason.to_string())];
    let cases = [
        (
            "invalid",
            Some(Item::Error(wire_error(ErrorCode::Invalid, "scripted"))),
            penalty("invalid"),
        ),
        (
            "busy",
            Some(Item::Error(wire_error(ErrorCode::Overloaded, "scripted"))),
            vec![],
        ),
        (
            "out of range",
            Some(out_of_range()),
            penalty("out_of_range"),
        ),
        ("silent", None, vec![]),
    ];
    for (what, item, reports) in cases {
        let mut fill = Fill::start(GLOAS + 10, blocks[1].root, GLOAS).await;
        fill.update(vec![full("a"), full("b")]).await;
        let call = fill.call().await;
        assert_eq!(call.peer, "a");
        match item {
            Some(item) => {
                call.send("a", item).await;
                drop(call);
            }
            None => {
                assert_eq!(fill.time.sleeps.sleeps(), [ANSWER_TIMEOUT]);
                fill.time.sleeps.ring();
                call.frames.closed().await;
            }
        }
        let call = fill.call().await;
        assert_eq!(
            (call.peer.as_str(), call.start, call.count),
            ("b", GLOAS, 10),
            "{what}"
        );
        answer(call, &blocks).await;
        assert_eq!(slots(&fill.linked().await).len(), 2, "{what}");
        assert_eq!(fill.reports(), reports, "{what}");
        assert!(fill.end().await.is_ok(), "{what}");
    }
}

/// A peer that fails is asked once for each Status update.
#[tokio::test(start_paused = true)]
async fn a_peer_that_fails_waits_for_a_status_update() {
    let blocks = chain([GLOAS, GLOAS + 9]);
    let mut fill = Fill::start(GLOAS + 10, blocks[1].root, GLOAS).await;
    for _ in 0..6 {
        fill.update(vec![full("a")]).await;
        let call = fill.call().await;
        let why = Item::Error(wire_error(ErrorCode::Overloaded, "scripted"));
        call.send("a", why).await;
        drop(call);
        fill.quiet("no Status update").await;
    }
    fill.update(vec![full("a")]).await;
    let call = fill.call().await;
    answer(call, &blocks).await;
    assert_eq!(slots(&fill.linked().await).len(), 2);
    assert!(fill.end().await.is_ok());
}

/// Only a peer that has the batch, and that finalized the anchor, is asked. One that leaves gives its
/// batch back.
#[tokio::test(start_paused = true)]
async fn only_a_peer_that_has_the_batch_is_asked() {
    let blocks = chain([GLOAS, GLOAS + 9]);
    let mut fill = Fill::start(GLOAS + 10, blocks[1].root, GLOAS).await;
    let epoch = GLOAS / SLOTS_PER_EPOCH + 1;
    let others = || vec![peer("late", epoch, GLOAS + 1), peer("behind", epoch - 1, 0)];
    fill.update(others()).await;
    fill.quiet("no peer can serve it").await;
    let mut peers = others();
    peers.push(peer("ok", epoch, GLOAS));
    fill.update(peers).await;
    let call = fill.call().await;
    assert_eq!(call.peer, "ok");
    fill.update(vec![full("new")]).await;
    call.frames.closed().await;
    let call = fill.call().await;
    assert_eq!(call.peer, "new");
    answer(call, &blocks).await;
    assert_eq!(slots(&fill.linked().await).len(), 2);
    assert!(fill.end().await.is_ok());
}

/// The window moves with the clock, and peers drop what is below it. A batch that waits moves too.
#[tokio::test(start_paused = true)]
async fn the_window_moves_while_a_batch_waits() {
    let mut fill = Fill::start(GLOAS + 100, B256::ZERO, GLOAS).await;
    let now = fill.time.slot();
    fill.update(vec![peer("a", u64::MAX, GLOAS + 64)]).await;
    fill.quiet("it has not the first slots").await;
    let later = now + 2 * SLOTS_PER_EPOCH;
    fill.time.slot.store(later, Ordering::Relaxed);
    fill.set_load(false, later);
    let call = fill.call().await;
    assert_eq!((call.start, call.count), (GLOAS + 64, 36));
    answer(call, &[]).await;
    assert_eq!(fill.end().await.unwrap().stop, GLOAS + 64);
}

/// An answer over our byte limit is cut. The newer half is next, as only that one can link.
#[tokio::test(start_paused = true)]
async fn a_large_answer_is_cut() {
    let mut fill = Fill::start(GLOAS + 128, B256::ZERO, GLOAS).await;
    fill.update(vec![full("a")]).await;
    let call = fill.call().await;
    assert_eq!((call.start, call.count), (GLOAS, 128));
    let mut fat = Chain::new(GLOAS - 1);
    for n in 0..7 {
        let mut block = fat.stable(GLOAS + n, true);
        block.seq = n + 1;
        call.send("a", Item::Chunk(block)).await;
    }
    let call = fill.call().await;
    assert_eq!((call.start, call.count), (GLOAS + 64, 64));
    answer(call, &[]).await;
    let call = fill.call().await;
    assert_eq!((call.start, call.count), (GLOAS, 64));
    assert!(fill.reports().is_empty());
}

/// What the receiver keeps counts in the byte budget. Two answers fill it, and the next request waits
/// until one is dropped.
#[tokio::test(start_paused = true)]
async fn a_receiver_that_keeps_the_blocks_stops_the_requests() {
    let mut parent = B256::repeat_byte(0x11);
    let mut blocks = Vec::new();
    for slot in [128, 256]
        .iter()
        .flat_map(|n| (0..6).map(move |i| GLOAS + n + i))
    {
        let (envelope, root) = Chain::fat(slot, parent);
        blocks.push(Block {
            slot,
            parent,
            root,
            envelope,
        });
        parent = root;
    }
    let mut fill = Fill::start(GLOAS + 384, parent, GLOAS).await;
    fill.update(vec![full("a")]).await;
    let mut kept = Vec::new();
    for n in [256, 128] {
        let call = fill.call().await;
        assert_eq!(call.start, GLOAS + n);
        answer(call, &blocks).await;
        kept.push(fill.linked().await);
    }
    fill.quiet("the receiver has it all").await;
    kept.pop();
    assert_eq!(fill.call().await.start, GLOAS);
}

/// The next request waits until the receiver took the blocks.
#[tokio::test(start_paused = true)]
async fn a_slow_receiver_stops_the_requests() {
    let blocks = chain([0, 127, 128, 255, 256, 383, 384, 511].map(|n| GLOAS + n));
    let mut fill = Fill::start(GLOAS + 512, blocks[7].root, GLOAS).await;
    fill.update(vec![full("a")]).await;
    for _ in 0..2 {
        let call = fill.call().await;
        answer(call, &blocks).await;
    }
    fill.quiet("the channel has one, and the next one waits")
        .await;
    fill.linked().await;
    assert_eq!(fill.call().await.start, GLOAS + 128);
}

/// A shutdown in the middle. Nobody reads the channel, which is full, and there is more to fill.
#[tokio::test(start_paused = true)]
async fn a_full_channel_does_not_hide_the_end_of_an_input() {
    let blocks = chain([0, 127, 128, 255, 256, 383].map(|n| GLOAS + n));
    for (input, error) in [
        ("views", "Err(Download(StatusEnded))"),
        ("load", "Err(LoadEnded)"),
    ] {
        let mut fill = Fill::start(GLOAS + 384, blocks[5].root, GLOAS).await;
        fill.update(vec![full("a")]).await;
        for _ in 0..2 {
            let call = fill.call().await;
            answer(call, &blocks).await;
        }
        fill.quiet("the channel is full").await;
        let Fill {
            run,
            views,
            load,
            linked: _linked,
            ..
        } = fill;
        let (mut views, mut load) = (Some(views), Some(load));
        match input {
            "views" => drop(views.take()),
            _ => drop(load.take()),
        }
        tokio::time::sleep(IDLE).await;
        assert!(run.is_finished(), "{input}: it waits for the receiver");
        assert_eq!(format!("{:?}", run.await.unwrap()), error);
        drop((views, load));
    }
}

/// The last blocks wait for the receiver, and all that could end the backfill with an error is gone. They
/// are the last ones from the start, or because the window moved while they waited.
#[tokio::test(start_paused = true)]
async fn the_last_blocks_are_not_lost_at_the_end() {
    for moved in [0, 128] {
        let stop = GLOAS + moved;
        let blocks = chain([stop, stop + 128]);
        let mut fill = Fill::start(stop + 129, blocks[1].root, GLOAS).await;
        fill.update(vec![full("a")]).await;
        for _ in 0..2 {
            let call = fill.call().await;
            answer(call, &blocks).await;
        }
        fill.quiet("the channel is full").await;
        fill.time.slot.fetch_add(moved, Ordering::Relaxed);
        let Fill {
            run,
            views,
            load,
            mut linked,
            ..
        } = fill;
        drop((views, load));
        tokio::time::sleep(IDLE).await;
        assert_eq!(slots(&linked.recv().await.unwrap()), [stop + 128]);
        assert_eq!(
            slots(&linked.recv().await.expect("the last blocks")),
            [stop]
        );
        let filled = run.await.unwrap().unwrap();
        assert_eq!((filled.lowest.slot, filled.stop), (stop, stop));
    }
}

#[tokio::test(start_paused = true)]
async fn it_ends_when_it_cannot_go_on() {
    let blocks = chain([GLOAS, GLOAS + 9]);
    let start = || Fill::start(GLOAS + 10, blocks[1].root, GLOAS);

    let is = |end: Result<Filled, BackfillError>, error: &str| {
        assert!(
            format!("{end:?}").starts_with(&format!("Err({error}")),
            "{end:?}"
        );
    };
    let Fill {
        run,
        views,
        load: _load,
        ..
    } = start().await;
    drop(views);
    is(run.await.unwrap(), "Download(StatusEnded");
    let Fill {
        run,
        views: _views,
        load,
        ..
    } = start().await;
    drop(load);
    is(run.await.unwrap(), "LoadEnded");

    let mut fill = start().await;
    fill.update(vec![full("a")]).await;
    let call = fill.call().await;
    fill.linked.close();
    answer(call, &blocks).await;
    is(fill.end().await, "Download(ReceiverGone");

    let mut fill = start().await;
    fill.update(vec![full("a")]).await;
    let call = fill.call().await;
    let status = ContractError::version_mismatch("scripted").to_status();
    call.frames.send(Err(status)).await.unwrap();
    is(fill.end().await, "Download(P2p");
}

/// An anchor at or below the window has nothing to fill, and no peer is needed.
#[tokio::test(start_paused = true)]
async fn nothing_to_fill_ends_at_once() {
    for anchor in [GLOAS, GLOAS - 1] {
        let fill = Fill::start(anchor, B256::ZERO, GLOAS).await;
        assert_eq!(fill.end().await.unwrap().lowest.slot, anchor);
    }
}
