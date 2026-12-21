//! The loop of cl-sync against a cl-chain process in node mode with the real cl-verify. The cl-p2p is
//! scripted: `node::OnePeer`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/el.rs"]
mod el;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/host.rs"]
mod host;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/node.rs"]
mod node;
#[allow(dead_code)]
#[path = "../../../bn/cl-chain/tests/support/mod.rs"]
mod support;

use cl_sync::sync_loop::{not_started, Report, SyncLoop, Waits};
use consensus_types::Minimal;
use ethswarm_proto::sync::{GetSyncProgressResponse, SyncState};
use host::{connect, me, stop, WAIT};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::time::{sleep, timeout, Instant};
use tonic::transport::Channel;

/// The program of a [`host::Host`].
const CL_CHAIN: &str = env!("CARGO_BIN_EXE_bn-e2e-cl-chain");

/// The slot of the last block: too far from the anchor for the parent fetch of cl-chain.
const HEAD: u64 = 40;

/// The head range brings each block up to the head of the peer.
#[tokio::test(flavor = "multi_thread")]
async fn cl_sync_brings_a_node_to_the_head() {
    brings(0, HEAD).await;
}

/// The finalized range brings each block up to the checkpoint of the peer. The head is near then, so no head
/// range runs.
#[tokio::test(flavor = "multi_thread")]
async fn cl_sync_brings_a_node_to_the_finalized_checkpoint() {
    brings(4, 32).await;
}

/// A node with the anchor only gets the blocks up to slot `want` from a peer that finalized the epoch
/// `finalized`, and is SYNCED. The block at slot 2 is on the payload of its parent: cl-chain takes it after it
/// got that payload itself.
async fn brings(finalized: u64, want: u64) {
    let network = node::Net::begun(HEAD + 2);
    let el = el::El::start_on(network.link()).await;
    let floor = "[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let extra = format!("socket = \"{}\"\n\n{floor}", el.socket().display());
    let host = node::patient_host(&network, &extra);
    let verify = node::ClVerify::start(&host.verify, &network);

    let (first, post) = network.signed_child(11);
    let envelope = network.signed_envelope(&first, &post);
    let mut tip = network.signed_on_payload_at(&first, &post, 2, 12);
    let mut blocks = vec![first, tip.0.clone()];
    for slot in 3..=HEAD {
        let n = 10 + u8::try_from(slot).unwrap();
        tip = network.signed_on(&tip.0, &tip.1, slot, n);
        blocks.push(tip.0.clone());
    }
    let last = el::root(&blocks[usize::try_from(want).unwrap() - 1]);
    node::OnePeer::start_at(finalized, &host, &network, blocks, vec![envelope]);

    let (child, chain) = anchored(&host, &verify, &network).await;
    let found = run(&host, &chain, &network, SystemTime::now, |_| true).await;
    let found = found.unwrap_or_else(|last| panic!("{last:?}\n{}", child.log()));
    assert_eq!((found.head_slot, found.target_slot), (want, HEAD));
    let status = node::status(&chain).await.unwrap();
    assert_eq!(status.head_root, last.to_vec());
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// The genesis time of [`at_slot_16`].
static GENESIS: AtomicU64 = AtomicU64::new(0);

/// The clock of a cl-sync at slot 16 of the export, whose slots have 6 s.
fn at_slot_16() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(GENESIS.load(SeqCst) + 16 * 6)
}

/// The backfill brings each block of the export below the anchor, down to slot 1. The real cl-verify finds their
/// signatures VALID.
#[tokio::test(flavor = "multi_thread")]
async fn cl_sync_fills_the_blocks_below_the_anchor() {
    let network = node::Net::at_checkpoint(15);
    GENESIS.store(network.times().genesis_time, SeqCst);
    let floor = "\n[chain.disk_budget]\nfloor_min_mib = 1\nfloor_percent = 0\n";
    let host = node::patient_host(&network, floor);
    let verify = node::ClVerify::start(&host.verify, &network);
    // Slot 3 is empty.
    let slots = (1..=16).filter(|slot| *slot != 3);
    let blocks = slots.map(support::export_block).collect();
    node::OnePeer::start_at(2, &host, &network, blocks, Vec::new());

    let (child, chain) = anchored(&host, &verify, &network).await;
    assert_eq!(node::backfilled(&chain).await.oldest_slot, 15);
    let filled = |progress: &GetSyncProgressResponse| progress.backfill_slot == 1;
    let found = run(&host, &chain, &network, at_slot_16, filled).await;
    let found = found.unwrap_or_else(|last| panic!("{last:?}\n{}", child.log()));
    assert_eq!((found.anchor_slot, found.reason.as_str()), (15, ""));
    let progress = node::backfilled(&chain).await;
    assert_eq!((progress.oldest_slot, progress.window_complete), (1, true));
    let (code, log) = stop(child).await;
    assert_eq!(code, Some(0), "{log}");
}

/// A cl-chain that has the anchor of `network` and a view of it.
async fn anchored(
    host: &host::Host,
    verify: &node::ClVerify,
    network: &node::Net,
) -> (host::Owned, Channel) {
    let child = host.start();
    let chain = connect(&host.socket, &child).await;
    let installed = node::bootstrap(&chain, network, &network.anchor).await;
    installed.unwrap();
    verify.holds(network.state.validators.len() as u64).await;
    let by = Instant::now() + WAIT;
    while node::status(&chain).await.is_err() {
        assert!(Instant::now() < by, "no status:\n{}", child.log());
        sleep(Duration::from_millis(20)).await;
    }
    (child, chain)
}

/// Runs the loop of cl-sync beside `chain` until it is SYNCED and the report is `wanted`. The error is the last
/// report.
async fn run(
    host: &host::Host,
    chain: &Channel,
    network: &node::Net,
    clock: fn() -> SystemTime,
    wanted: impl Fn(&GetSyncProgressResponse) -> bool,
) -> Result<GetSyncProgressResponse, Report> {
    let p2p = host.verify.with_file_name("cl-p2p.sock");
    let dir = tempfile::tempdir().unwrap();
    let (progress, mut reports) = watch::channel(not_started());
    let sync = SyncLoop {
        chain: chain.clone(),
        p2p: ipc::uds::connect_path(p2p, me().0).await.unwrap(),
        link: network.link(),
        config: network.config(),
        genesis: network.times(),
        clock,
        checkpoint: None,
        anchor_dir: dir.path().join("anchor"),
        waits: Waits {
            poll: Duration::from_millis(100),
            retry: Duration::from_millis(100),
            retry_max: Duration::from_secs(1),
        },
        progress,
        start_backfill: Arc::default(),
        node_id: None,
        custody_group_count: 4,
    };
    let running = tokio::spawn(sync.run::<Minimal>());
    let synced = |report: &Report| {
        let report = report.as_ref();
        report.is_ok_and(|progress| progress.state() == SyncState::Synced && wanted(progress))
    };
    let found = timeout(Duration::from_secs(180), reports.wait_for(synced)).await;
    let found = found.map(|report| report.unwrap().clone().unwrap());
    running.abort();
    found.map_err(|_| reports.borrow().clone())
}
