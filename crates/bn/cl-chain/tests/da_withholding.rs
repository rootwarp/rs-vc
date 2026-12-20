//! #1523: withheld columns never accept an envelope, and a timeout never promotes availability.
//!
//! Peers are `testkit::da_peers` in `Withhold` mode. The peer serves Fulu sidecars; the fetcher
//! checks Gloas sidecars, so the source keeps the indices the peer actually returned and rebuilds
//! those columns in the Gloas container. A withheld index is absent. `timeout_never_promotes`
//! runs on a paused clock. The envelope tests use a multi-thread runtime, because the core
//! thread blocks on it, and the peers answer without a wait.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cl_chain::core::{
    ChainCore, DaMetrics, Head, Outcome, MAX_BLOCK_CHECKS_PER_PEER, MISSING_ALERT_SLOTS,
};
use cl_chain::da::fetch::{
    ColumnFetch, CommittedBlock, FetchLimits, Fetcher, GossipColumn, Inputs, ROUND_WAIT,
};
use cl_chain::da::sampling::DaStatus;
use cl_chain::da::source::{ColumnSource, Fetched, P2pColumns};
use cl_chain::engine::fcu::PayloadStatus;
use cl_chain::gossip::Dispatch;
use cl_chain::import::block::PermitAll;
use cl_chain::import::store::ImportStore;
use cl_chain::persist::budget::{Branch, Budget, Caps, Kind};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier, KzgOutcome, KzgVerifier};
use cl_chain_columns::{ColumnWriter, WriterOptions};
use consensus_types::gloas::{
    DataColumnSidecar, ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests,
    SignedExecutionPayloadEnvelope, Transaction,
};
use consensus_types::primitives::{Address, Bytes32, ColumnIndex, Hash32, Root, Slot, U256};
use consensus_types::{ForkName, Minimal};
use el::{
    block_item, commit_all, envelope, full_child, hash, root, sealed, step, Block, El, Item, State,
    ENGINE_TIMEOUT,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{PayloadType, PeerId, Verdict as Wire};
use ethswarm_proto::p2p::network_service_server::NetworkServiceServer;
use ethswarm_proto::verify::{BlsSet, KzgCellProof};
use fork_choice::testing::set_latest_message;
use fork_choice::LatestMessage;
use ipc::testkit::fixture::{digest_epochs, v1_link};
use ipc::testkit::{Mode as TransportMode, Server};
use ipc::Link;
use p2p_wire::testkit::fulu_sidecar;
use prometheus_client::encoding::text::encode;
use prometheus_client::registry::Registry;
use ssz::{Decode, Encode};
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};
use support::{clock_at, envelope_of, fixture, Answer, FakeVerify, Fixture, QUEUE};
use testkit::da_peers::{Custody, DaPeer, Mode};
use tokio::runtime::Handle;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::Instant;
use tree_hash::TreeHash;

const SAMPLE: [ColumnIndex; 3] = [1, 2, 3];
const WITHHELD: ColumnIndex = 2;
const JOB: Duration = Duration::from_secs(30);

fn sampling() -> BTreeSet<ColumnIndex> {
    SAMPLE.into_iter().collect()
}

fn limits() -> FetchLimits {
    FetchLimits {
        max_jobs: 4,
        max_blocks: 8,
        max_attempts: 3,
        request_time: Duration::from_secs(3_600),
        job_time: JOB,
        retry_every: Duration::from_millis(10),
    }
}

fn fulu_slot(link: &Link) -> Slot {
    let epoch = digest_epochs()
        .iter()
        .find(|row| row.fork == ForkName::Fulu)
        .expect("the fixture schedule has a Fulu epoch")
        .epoch;
    epoch * link.slots_per_epoch()
}

fn gloas(root: Root, slot: Slot, index: ColumnIndex) -> Vec<u8> {
    DataColumnSidecar::<Minimal> {
        index,
        column: vec![vec![0u8; 2048].try_into().unwrap()]
            .try_into()
            .unwrap(),
        kzg_proofs: vec![[0x11; 48]].try_into().unwrap(),
        slot,
        beacon_block_root: root,
    }
    .as_ssz_bytes()
}

/// The indices `peer` actually served for `root`. A withheld index is not among them.
async fn served(
    peer: &DaPeer<Minimal>,
    link: &Link,
    root: Root,
    columns: BTreeSet<ColumnIndex>,
) -> Vec<ColumnIndex> {
    let routes = tonic::service::Routes::new(NetworkServiceServer::new(peer.clone()));
    let conn = TransportMode::InProcess.connect(Server::new(routes)).await;
    let source = P2pColumns::new(conn.transport.clone(), link.clone());
    let fetched = source
        .by_root(root, columns, Vec::new(), Duration::from_secs(5))
        .await;
    let mut indices = Vec::new();
    for ssz in fetched.columns {
        let Ok(sidecar) = consensus_types::fulu::DataColumnSidecar::<Minimal>::from_ssz_bytes(&ssz)
        else {
            continue;
        };
        indices.push(sidecar.index);
    }
    indices
}

struct AnyKzg;

impl KzgVerifier for AnyKzg {
    async fn verify_cells(&self, _: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        KzgOutcome::Valid
    }
}

/// Three peers, each withholding [`WITHHELD`]. `hold` blocks the answer so a deadline can pass
/// while the request is in flight. After the hold, `complete_after_hold` returns every requested
/// index, which is what a late answer would do if the deadline had promoted it.
struct Peers {
    peers: Vec<(String, DaPeer<Minimal>)>,
    link: Link,
    chain_slot: Slot,
    hold: Option<watch::Receiver<bool>>,
    complete_after_hold: bool,
}

impl Peers {
    fn withhold(root: Root, chain_slot: Slot, names: &[&str]) -> Self {
        let link = v1_link();
        let slot = fulu_slot(&link);
        let peers = names
            .iter()
            .map(|name| {
                let held = SAMPLE
                    .into_iter()
                    .map(|index| Custody {
                        block_root: root,
                        sidecar: fulu_sidecar::<Minimal>(slot, index),
                    })
                    .collect();
                let peer = DaPeer::new(Mode::Withhold {
                    columns: BTreeSet::from([WITHHELD]),
                })
                .hold(held)
                .on(link.clone());
                ((*name).to_owned(), peer)
            })
            .collect();
        Self {
            peers,
            link,
            chain_slot,
            hold: None,
            complete_after_hold: false,
        }
    }
}

impl ColumnSource for Peers {
    async fn by_root(
        &self,
        root: Root,
        columns: BTreeSet<ColumnIndex>,
        exclude: Vec<String>,
        _: Duration,
    ) -> Fetched {
        let Some((name, peer)) = self
            .peers
            .iter()
            .find(|(name, _)| !exclude.iter().any(|id| id == name))
        else {
            return Fetched {
                none_left: true,
                ..Fetched::default()
            };
        };
        let got = served(peer, &self.link, root, columns.clone()).await;
        if let Some(hold) = &self.hold {
            let mut hold = hold.clone();
            let _ = hold.wait_for(|go| *go).await;
        }
        let indices = if self.complete_after_hold {
            columns.into_iter().collect::<Vec<_>>()
        } else {
            got
        };
        Fetched {
            peer: Some(name.clone()),
            columns: indices
                .into_iter()
                .map(|index| gloas(root, self.chain_slot, index))
                .collect(),
            none_left: false,
        }
    }
}

fn open_fetch(peers: Peers) -> (ColumnFetch, tempfile::TempDir) {
    open_fetch_from(peers, Arc::default())
}

/// [`open_fetch`], where peers must serve the columns from the slot `window` on.
fn open_fetch_from(peers: Peers, window: Arc<AtomicU64>) -> (ColumnFetch, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
    (open_fetch_on(store, peers, window), dir)
}

/// A fetch that stores the columns in `store`.
fn open_fetch_on(store: Arc<ColumnWriter>, peers: Peers, window: Arc<AtomicU64>) -> ColumnFetch {
    let (_sampling, sampling_rx) = watch::channel(sampling());
    Fetcher::<Minimal, _, _>::new(
        Arc::new(peers),
        Arc::new(AnyKzg),
        store,
        Inputs {
            sampling: sampling_rx,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        },
        Arc::new(|_| Duration::ZERO),
    )
    .with_limits(limits())
    .with_window(Arc::new(move || window.load(Ordering::SeqCst)))
    .spawn()
}

async fn until_status(fetch: &ColumnFetch, root: Root, want: DaStatus) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        if fetch.is_data_available(root) == want {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "status stayed {:?}",
            fetch.is_data_available(root)
        );
        tokio::task::yield_now().await;
    }
}

fn blob_block(f: &Fixture, n: u8, graffiti: u8) -> (Block, State) {
    let mut block = f.block.clone();
    let requests_root = block
        .message
        .body
        .parent_execution_requests
        .tree_hash_root();
    block.message.body.graffiti = Bytes32::repeat_byte(graffiti);
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.block_hash = hash(n);
    bid.execution_requests_root = requests_root;
    bid.blob_kzg_commitments = vec![[0xc0; 48]].try_into().unwrap();
    let anchor = f.core.state(&f.anchor.block_root).unwrap().clone();
    sealed(&anchor, block, &f.config)
}

fn execution_payload_gossip(slot: u64, ssz: Vec<u8>) -> pb::GossipMessage {
    let payload_type = PayloadType::SignedExecutionPayloadEnvelope;
    gossip(pb::Topic::ExecutionPayload, payload_type, slot, ssz)
}

fn gossip(
    topic: pb::Topic,
    payload_type: PayloadType,
    slot: u64,
    ssz: Vec<u8>,
) -> pb::GossipMessage {
    pb::GossipMessage {
        topic: topic as i32,
        payload: Some(ethswarm_proto::common::Envelope {
            slot,
            payload_type: payload_type as i32,
            ssz,
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn signed(byte: u8) -> SignedExecutionPayloadEnvelope<Minimal> {
    let transactions =
        ProgressiveVariableList::new(vec![Transaction::new(vec![0]).unwrap()]).unwrap();
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: Hash32::ZERO,
                fee_recipient: Address::ZERO,
                state_root: Hash32::ZERO,
                receipts_root: Hash32::ZERO,
                logs_bloom: FixedVector::from_elem(0),
                prev_randao: Hash32::ZERO,
                block_number: 1,
                gas_limit: 1,
                gas_used: 0,
                timestamp: 1,
                extra_data: VariableList::empty(),
                base_fee_per_gas: U256::from(0u64),
                block_hash: Hash32::ZERO,
                transactions,
                withdrawals: ProgressiveVariableList::new(vec![]).unwrap(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: ProgressiveVariableList::new(vec![]).unwrap(),
                slot_number: 1,
            },
            execution_requests: ExecutionRequests {
                deposits: ProgressiveVariableList::new(vec![]).unwrap(),
                withdrawals: ProgressiveVariableList::new(vec![]).unwrap(),
                consolidations: ProgressiveVariableList::new(vec![]).unwrap(),
                builder_deposits: ProgressiveVariableList::new(vec![]).unwrap(),
                builder_exits: ProgressiveVariableList::new(vec![]).unwrap(),
            },
            builder_index: 0,
            beacon_block_root: Root::repeat_byte(byte),
            parent_beacon_block_root: Root::ZERO,
        },
        signature: [0; 96],
    }
}

struct Scene {
    fetch: ColumnFetch,
    window: Arc<AtomicU64>,
    el: El,
    root: Root,
    payload: Hash32,
    sender: cl_chain::core::CoreSender<Minimal>,
    dispatch: Dispatch<Minimal, FakeVerify>,
    writer: std::thread::JoinHandle<cl_chain::core::ChainCore<Minimal>>,
    _dir: tempfile::TempDir,
}

impl Scene {
    async fn join(self) -> cl_chain::core::ChainCore<Minimal> {
        let Scene {
            dispatch,
            sender,
            writer,
            ..
        } = self;
        drop(dispatch);
        drop(sender);
        tokio::task::spawn_blocking(move || writer.join().unwrap())
            .await
            .unwrap()
    }
}

/// A committed blob block whose columns are withheld, and its gossip envelope parked.
async fn parked_envelope() -> Scene {
    // The core thread blocks on this runtime, so the flavor is multi-thread and
    // `tokio::time::pause` is not available. The peers answer at once, and the job
    // gives up by attempts; `timeout_never_promotes` is the paused-clock case.
    let el = El::start().await;
    let f = fixture();
    let (block, post) = blob_block(&f, 0xb1, 1);
    let block_root = root(&block);
    let Fixture {
        core,
        config,
        anchor,
        ..
    } = f;
    let genesis_ms = u128::from(core.state(&anchor.block_root).unwrap().genesis_time) * 1000;
    let slot_ms = u128::from(config.slot_duration_ms());
    let core = core.with_clock(clock_at(genesis_ms + slot_ms));
    let peers = Peers::withhold(block_root, block.message.slot, &["a", "b", "c"]);
    let window = Arc::default();
    let (fetch, dir) = open_fetch_from(peers, Arc::clone(&window));
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[&block], &verify).await;
    fetch.committed(CommittedBlock::new(block_root, &block));
    until_status(&fetch, block_root, DaStatus::Unavailable).await;
    assert!(
        fetch.gave_up_total() >= 1,
        "withholding ends the job as gave up"
    );
    let envelope = envelope_of(&block, &post, &config);
    let payload = envelope.message.payload.block_hash;
    let slot = envelope.message.payload.slot_number;
    let bytes = envelope.as_ssz_bytes();
    let core = core
        .with_column_fetch(fetch.clone())
        .with_engine(el.client())
        .with_engine_timeout(ENGINE_TIMEOUT);
    let (sender, queue) = cl_chain::core::queue::<Minimal>(QUEUE);
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&verify), *config.fork_schedule());
    let writer = core
        .spawn(queue, Arc::clone(&verify), Handle::current())
        .unwrap();
    let (wire, why) = dispatch
        .verdict(execution_payload_gossip(slot, bytes))
        .await;
    assert_eq!(wire, Wire::Accept, "{why}");
    sender.gossip().unwrap().await.unwrap();
    assert!(
        el.new_payloads().is_empty(),
        "a withheld envelope is not sent to the EL"
    );
    Scene {
        fetch,
        window,
        el,
        root: block_root,
        payload,
        sender,
        dispatch,
        writer,
        _dir: dir,
    }
}

/// A cl-verify for imports that says VALID once its semaphore has a permit. It tells of its first call.
struct Hold(Semaphore, Notify);

impl BlsVerifier for Hold {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        self.1.notify_one();
        drop(self.0.acquire().await);
        BlsOutcome::Valid
    }
}

/// While an import holds the core, one peer sends more copies of an envelope than its share, so one is
/// IGNORE. The copy of another peer waits for its turn, and one copy is accepted and kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_past_its_share_of_envelopes_does_not_hold_up_another_peer() {
    let f = fixture();
    let (block, post) = blob_block(&f, 0xb1, 1);
    let (other, _) = blob_block(&f, 0xb2, 2);
    let envelope = envelope_of(&block, &post, &f.config).as_ssz_bytes();
    let genesis_time = f.core.state(&f.anchor.block_root).unwrap().genesis_time;
    let now = u128::from(genesis_time) * 1000 + u128::from(f.config.slot_duration_ms());
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(f.core.with_clock(clock_at(now)), &[&block], &verify).await;
    let (sender, queue) = cl_chain::core::queue::<Minimal>(4 * MAX_BLOCK_CHECKS_PER_PEER);
    let hold = Arc::new(Hold(Semaphore::new(0), Notify::new()));
    let (fetch, _dir) = open_fetch(Peers::withhold(root(&block), 1, &["a"]));
    let core = core.with_verify_timeout(Duration::from_secs(30));
    let el = El::start().await;
    let core = core.with_column_fetch(fetch).with_engine(el.client());
    let writer = core.spawn(queue, Arc::clone(&hold), Handle::current());
    let dispatch = Dispatch::new(sender.clone(), verify, *f.config.fork_schedule());
    let dispatch = dispatch.with_timeout(Duration::from_secs(20));
    let import = sender.import(other).unwrap();
    hold.1.notified().await;
    let verdict = |peer: &str| {
        let mut message = execution_payload_gossip(1, envelope.clone());
        message.propagation_source = Some(PeerId { id: peer.into() });
        let dispatch = dispatch.clone();
        async move { dispatch.verdict(message).await }
    };
    let mut of_one = tokio::task::JoinSet::new();
    for _ in 0..=MAX_BLOCK_CHECKS_PER_PEER {
        of_one.spawn(verdict("a"));
    }
    let (wire, why) = of_one.join_next().await.unwrap().unwrap();
    assert_eq!(wire, Wire::Ignore);
    assert!(why.contains("share"), "{why}");
    let honest = tokio::spawn(verdict("b"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!honest.is_finished());

    hold.0.add_permits(1);
    import.await.unwrap();
    let mut verdicts = of_one.join_all().await;
    verdicts.push(honest.await.unwrap());
    let accepted = verdicts.iter().filter(|(wire, _)| *wire == Wire::Accept);
    assert_eq!(accepted.count(), 1, "{verdicts:?}");
    assert!(verdicts.iter().all(|(_, why)| !why.contains("share")));
    drop((dispatch, sender));
    let core = tokio::task::spawn_blocking(move || writer.unwrap().join().unwrap());
    assert!(core.await.unwrap().envelope_is_parked(&root(&block)));
}

/// An envelope keeps its place while cl-verify checks it. With one place in the queue, the envelope
/// of another peer is refused, and the first one is accepted and kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_keeps_its_place_until_it_is_admitted() {
    let f = fixture();
    let (block, post) = blob_block(&f, 0xb1, 1);
    let envelope = envelope_of(&block, &post, &f.config).as_ssz_bytes();
    let genesis_time = f.core.state(&f.anchor.block_root).unwrap().genesis_time;
    let now = u128::from(genesis_time) * 1000 + u128::from(f.config.slot_duration_ms());
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(f.core.with_clock(clock_at(now)), &[&block], &verify).await;
    let (sender, queue) = cl_chain::core::queue::<Minimal>(2);
    let (fetch, _dir) = open_fetch(Peers::withhold(root(&block), 1, &["a"]));
    let el = El::start().await;
    let core = core.with_column_fetch(fetch).with_engine(el.client());
    let writer = core.spawn(queue, verify, Handle::current());
    let gate = Arc::new(Hold(Semaphore::new(0), Notify::new()));
    let schedule = *f.config.fork_schedule();
    let dispatch = Dispatch::new(sender.clone(), Arc::clone(&gate), schedule);
    let dispatch = dispatch.with_timeout(Duration::from_secs(20));
    let verdict = |peer: &str| {
        let mut message = execution_payload_gossip(1, envelope.clone());
        message.propagation_source = Some(PeerId { id: peer.into() });
        let dispatch = dispatch.clone();
        async move { dispatch.verdict(message).await }
    };
    let first = tokio::spawn(verdict("a"));
    gate.1.notified().await;
    let (wire, why) = verdict("b").await;
    assert_eq!(wire, Wire::Ignore);
    assert!(why.contains("full"), "{why}");
    gate.0.add_permits(1);
    let (wire, why) = first.await.unwrap();
    assert_eq!(wire, Wire::Accept, "{why}");
    drop((dispatch, sender));
    let core = tokio::task::spawn_blocking(move || writer.unwrap().join().unwrap());
    assert!(core.await.unwrap().envelope_is_parked(&root(&block)));
}

/// The core tells the fetch of a block that it does not know: the new head, and the parent whose
/// payload a block of an import or of gossip needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_core_tells_the_fetch_of_the_head_and_of_a_needed_parent() {
    for (is_head, by_gossip) in [(true, false), (false, false), (false, true)] {
        let f = fixture();
        let (block, post) = blob_block(&f, 0xb2, 1);
        let child = full_child(&f, &block, &post, 0xb3).0;
        let block_root = root(&block);
        let Fixture {
            core,
            config,
            anchor,
            ..
        } = f;
        let genesis_ms = u128::from(core.state(&anchor.block_root).unwrap().genesis_time) * 1000;
        let slot_ms = u128::from(config.slot_duration_ms());
        let core = core.with_clock(clock_at(genesis_ms + 2 * slot_ms));
        let peers = Peers::withhold(block_root, block.message.slot, &["a", "b", "c"]);
        let (fetch, _dir) = open_fetch(peers);
        let verify = FakeVerify::new(Answer::Valid);
        let known = || fetch.statuses().borrow().contains_key(&block_root);
        if is_head {
            let core = core.with_column_fetch(fetch.clone());
            let core = commit_all(core, &[&block], &verify).await;
            assert_eq!(core.head().block_root, block_root);
        } else {
            let core = commit_all(core, &[&block], &verify).await;
            let core = core.with_column_fetch(fetch.clone());
            assert!(!known(), "the head does not change");
            if by_gossip {
                let (sender, queue) = cl_chain::core::queue::<Minimal>(QUEUE);
                let dispatch = Dispatch::new(sender, Arc::clone(&verify), *config.fork_schedule());
                let writer = core.spawn(queue, verify, Handle::current()).unwrap();
                let (topic, kind) = (pb::Topic::BeaconBlock, PayloadType::SignedBeaconBlock);
                let message = gossip(topic, kind, child.message.slot, child.as_ssz_bytes());
                let (wire, why) = dispatch.verdict(message).await;
                assert_eq!(wire, Wire::Ignore, "{why}");
                until_status(&fetch, block_root, DaStatus::Unavailable).await;
                drop(dispatch);
                let ended = tokio::task::spawn_blocking(move || writer.join().map(drop));
                assert!(ended.await.unwrap().is_ok(), "the core panicked");
                continue;
            }
            let (outcome, _) = step(core, block_item(&child), &verify).await;
            let needs = Outcome::ParentPayloadUnverified {
                parent_root: block_root,
                parent_slot: 1,
            };
            assert_eq!(outcome, needs);
        }
        until_status(&fetch, block_root, DaStatus::Unavailable).await;
    }
}

/// The core tells the fetch of a block that does not become the head too: a later block can build on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_core_tells_the_fetch_of_a_block_beside_the_head() {
    let f = fixture();
    let mut blocks = [0xb4, 0xb5].map(|n| blob_block(&f, n, n).0);
    // The higher root wins between two blocks without a vote.
    blocks.sort_by_key(|block| std::cmp::Reverse(root(block)));
    let [head, side] = &blocks;
    let peers = Peers::withhold(root(side), side.message.slot, &["a", "b", "c"]);
    let (fetch, _dir) = open_fetch(peers);
    let core = f.core.with_column_fetch(fetch.clone());
    let core = commit_all(core, &[head, side], &FakeVerify::new(Answer::Valid)).await;
    assert_eq!(core.head().block_root, root(head));
    until_status(&fetch, root(side), DaStatus::Unavailable).await;
}

fn metric_text(fetch: &ColumnFetch, core: ChainCore<Minimal>) -> String {
    let mut registry = Registry::default();
    fetch.register_metrics(&mut registry);
    let _core = core.with_da_metrics(DaMetrics::register(&mut registry));
    let mut text = String::new();
    encode(&mut text, &registry).unwrap();
    text
}

/// The columns of a block beside the head do not fit in the budget, so its payload does not count. After a
/// start with a larger cap, the next block on that payload makes the node ask for them, and its branch can
/// become the head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_branch_past_the_column_cap_can_become_the_head_after_a_start_with_a_larger_cap() {
    let f = fixture();
    let mut made = [0xb6, 0xb7].map(|n| blob_block(&f, n, n));
    // The higher root wins between two blocks without a vote.
    made.sort_by_key(|(block, _)| std::cmp::Reverse(root(block)));
    let [(head, _), (side, post)] = &made;
    let child = full_child(&f, side, post, 0xb8).0;
    let payload = envelope(&f.config, side, post);
    let side_root = root(side);
    let peers = || {
        let mut peers = Peers::withhold(side_root, side.message.slot, &["a", "b", "c"]);
        peers.complete_after_hold = true;
        peers
    };
    let dir = tempfile::tempdir().unwrap();
    let open = |cap| {
        let mut caps = Caps::unlimited();
        caps.bytes[Kind::Columns as usize] = cap;
        let budget = Arc::new(Budget::new(caps));
        ColumnWriter::open_with_budget(dir.path(), WriterOptions::default(), budget).unwrap()
    };

    let small = open(Some(1));
    small.seed_stamp().unwrap();
    let small = Arc::new(small);
    let fetch = open_fetch_on(Arc::clone(&small), peers(), Arc::default());
    fetch.committed(CommittedBlock::new(side_root, side));
    until_status(&fetch, side_root, DaStatus::Unavailable).await;
    assert!(small.budget().refusals(Kind::Columns, Branch::Side) > 0);
    drop(fetch);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while Arc::strong_count(&small) > 1 {
        assert!(std::time::Instant::now() < deadline, "the fetch goes on");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(small);

    let fetch = open_fetch_on(Arc::new(open(None)), peers(), Arc::default());
    let el = El::start().await;
    let genesis = f.core.state(&f.anchor.block_root).unwrap().genesis_time;
    let slot_ms = u128::from(f.config.slot_duration_ms());
    let core = f
        .core
        .with_clock(clock_at(u128::from(genesis) * 1000 + 2 * slot_ms));
    let verify = FakeVerify::new(Answer::Valid);
    let core = commit_all(core, &[head, side], &verify).await;
    let core = core
        .with_column_fetch(fetch.clone())
        .with_engine(el.client())
        .with_engine_timeout(ENGINE_TIMEOUT);
    assert_eq!(core.head().block_root, root(head));
    assert!(!fetch.statuses().borrow().contains_key(&side_root));

    let (outcome, core) = step(core, block_item(&child), &verify).await;
    let needs = Outcome::ParentPayloadUnverified {
        parent_root: side_root,
        parent_slot: 1,
    };
    assert_eq!(outcome, needs);
    until_status(&fetch, side_root, DaStatus::Available).await;
    let (outcome, core) = step(core, payload, &verify).await;
    assert!(
        matches!(outcome, Outcome::PayloadVerified { .. }),
        "{outcome:?}"
    );
    let vote = LatestMessage {
        slot: 1,
        root: side_root,
        payload_present: false,
    };
    let voters = post.validators.len() as u64;
    let core = core.with_fork_choice(|store| {
        (0..voters).for_each(|voter| set_latest_message(store, voter, vote));
    });
    let core = commit_all(core, &[&child], &verify).await;
    assert_eq!(core.head().block_root, root(&child));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withheld_column_envelope_never_accepted() {
    let scene = parked_envelope().await;
    let fetch = scene.fetch.clone();
    let root = scene.root;
    let core = scene.join().await;
    assert!(!core.payload_verified(&root), "the envelope never imports");
    assert_eq!(core.parked_envelopes(), 1);
    assert!(core.envelope_is_parked(&root));
    assert_eq!(
        core.head(),
        Head {
            block_root: root,
            slot: 1,
            state_root: core.head().state_root,
            payload_status: PayloadStatus::Empty,
        }
    );
    assert_eq!(fetch.is_data_available(root), DaStatus::Unavailable);
    let text = metric_text(&fetch, core);
    assert!(text.contains("da_jobs_gave_up_total"), "{text}");
    assert!(text.contains("da_envelopes_parked 1"), "{text}");
}

#[tokio::test(start_paused = true)]
async fn timeout_never_promotes() {
    let root = Root::repeat_byte(0x52);
    let mut peers = Peers::withhold(root, 1, &["a"]);
    let (go, hold) = watch::channel(false);
    peers.hold = Some(hold);
    peers.complete_after_hold = true;
    let (fetch, _dir) = open_fetch(peers);
    fetch.committed(CommittedBlock {
        root,
        parent: Root::ZERO,
        slot: 1,
        commitments: Arc::from(vec![[0xc0; 48]]),
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(fetch.is_data_available(root), DaStatus::Pending);
    tokio::time::sleep(JOB + ROUND_WAIT / 2).await;
    assert_eq!(fetch.is_data_available(root), DaStatus::Unavailable);
    let gave_up = fetch.gave_up_total();
    assert!(gave_up >= 1, "the deadline gives the job up");
    go.send_replace(true);
    tokio::time::sleep(ROUND_WAIT / 4).await;
    assert_eq!(
        fetch.is_data_available(root),
        DaStatus::Unavailable,
        "a late answer after the deadline does not promote availability"
    );
    assert_eq!(fetch.gave_up_total(), gave_up);
    let mut registry = Registry::default();
    fetch.register_metrics(&mut registry);
    let mut text = String::new();
    encode(&mut text, &registry).unwrap();
    assert!(
        text.contains(&format!("da_jobs_gave_up_total {gave_up}")),
        "{text}"
    );
    tokio::time::sleep(ROUND_WAIT).await;
    assert_eq!(
        fetch.is_data_available(root),
        DaStatus::Available,
        "the next round asks again"
    );
}

/// Waits until the EL has `payload`.
async fn until_payload(el: &El, payload: Hash32) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while !el.new_payloads().contains(&payload) {
        assert!(
            std::time::Instant::now() < deadline,
            "the parked envelope was not imported"
        );
        tokio::task::yield_now().await;
    }
}

/// A block that leaves the window needs no column any more: the envelope and the EL decide about its
/// payload, without finality.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payload_before_the_window_imports_without_columns() {
    let scene = parked_envelope().await;
    let (root, payload) = (scene.root, scene.payload);
    scene.window.store(1, Ordering::SeqCst);
    let other = |n| CommittedBlock {
        root: Root::repeat_byte(n),
        parent: Root::ZERO,
        slot: 1,
        commitments: [].into(),
    };
    // Each block wakes the fetch, which then reads the window.
    scene.fetch.committed(other(1));
    until_status(&scene.fetch, other(1).root, DaStatus::Available).await;
    assert_ne!(scene.fetch.is_data_available(root), DaStatus::Available);
    assert!(scene.el.new_payloads().is_empty());

    scene.window.store(2, Ordering::SeqCst);
    scene.fetch.committed(other(2));
    until_status(&scene.fetch, root, DaStatus::Available).await;
    until_payload(&scene.el, payload).await;
    let core = scene.join().await;
    assert!(core.payload_verified(&root));
    assert_eq!(core.head().payload_status, PayloadStatus::Full);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_columns_recover() {
    let scene = parked_envelope().await;
    let root = scene.root;
    let payload = scene.payload;
    scene.fetch.gossip(GossipColumn {
        block_root: root,
        index: WITHHELD,
        ssz: gloas(root, 1, WITHHELD),
        source: None,
    });
    until_status(&scene.fetch, root, DaStatus::Available).await;
    until_payload(&scene.el, payload).await;
    let fetch = scene.fetch.clone();
    let core = scene.join().await;
    assert!(core.payload_verified(&root), "the parked envelope imports");
    assert_eq!(core.parked_envelopes(), 0);
    assert_eq!(core.head().block_root, root);
    assert_eq!(core.head().payload_status, PayloadStatus::Full);
    assert_eq!(fetch.is_data_available(root), DaStatus::Available);
}

#[test]
fn park_queue_bounded() {
    let mut core = fixture().core.with_park_cap(2);
    assert!(core.park_verified(signed(1), 1));
    assert!(core.park_verified(signed(2), 2));
    assert!(core.park_verified(signed(3), 3));
    assert!(!core.envelope_is_parked(&Root::repeat_byte(1)));
    assert!(core.envelope_is_parked(&Root::repeat_byte(2)));
    assert!(core.envelope_is_parked(&Root::repeat_byte(3)));
    assert_eq!(core.envelope_park_dropped(), 1);
    assert_eq!(core.parked_envelopes(), 2);
    let mut registry = Registry::default();
    let _core = core.with_da_metrics(DaMetrics::register(&mut registry));
    let mut text = String::new();
    encode(&mut text, &registry).unwrap();
    assert!(text.contains("da_envelopes_parked 2"), "{text}");
}

/// The alert for the columns of the anchor, with the fetch of node mode: none while they are pending, none
/// after the first round, and one once they did not come for some rounds while a block waits for them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn withheld_columns_of_the_anchor_are_an_alert_after_some_rounds() {
    let f = fixture();
    let (block, post) = blob_block(&f, 0xb4, 1);
    let child = full_child(&f, &block, &post, 0xb5).0;
    let anchor = root(&block);
    let envelope = envelope_of(&block, &post, &f.config);
    let at = |slot: u64| clock_at(support::slot_start(&f, slot));
    let late = 2 + MISSING_ALERT_SLOTS;
    let clocks = [2, late, late + MISSING_ALERT_SLOTS].map(at);
    let mut peers = Peers::withhold(anchor, block.message.slot, &["a", "b", "c"]);
    let (go, hold) = watch::channel(false);
    peers.hold = Some(hold);
    let (fetch, _dir) = open_fetch(peers);
    let verify = FakeVerify::new(Answer::Valid);
    let core = ChainCore::from_anchor(post, block, f.config.clone())
        .unwrap()
        .with_import_store(ImportStore::memory_only())
        .with_payload_gate(PermitAll)
        .with_column_fetch(fetch.clone())
        .with_anchor_envelope(envelope);
    let [first, later, due] = clocks;

    let (_, core) = step(core.with_clock(first), block_item(&child), &verify).await;
    assert_eq!(core.blocks_on_anchor(), 1);
    let (_, core) = step(core.with_clock(later), Item::Gossip, &verify).await;
    assert_eq!(fetch.is_data_available(anchor), DaStatus::Pending);
    assert_eq!(core.anchor_alerts(), 0, "the columns are pending");

    go.send_replace(true);
    until_status(&fetch, anchor, DaStatus::Unavailable).await;
    let (_, core) = step(core, Item::Gossip, &verify).await;
    assert_eq!(core.anchor_alerts(), 0, "one round is not enough");
    let (_, core) = step(core.with_clock(due), Item::Gossip, &verify).await;
    assert_eq!(core.anchor_alerts(), 1);
}
