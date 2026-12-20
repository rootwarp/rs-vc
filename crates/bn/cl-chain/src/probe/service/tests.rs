#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::network::testkit::devnet;
use crate::verify::client::KzgOutcome;
use consensus_types::Minimal;
use ethswarm_proto::verify::KzgCellProof;
use ssz::Encode;
use std::path::Path;

/// Passes every cell.
struct Valid;

impl KzgVerifier for Valid {
    async fn verify_cells(&self, _: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        KzgOutcome::Valid
    }
}

#[test]
fn the_acl_admits_cl_p2p_to_its_methods_only() {
    let acl = chain_acl(990).unwrap();
    assert_eq!(acl.methods().collect::<Vec<_>>().len(), CHAIN_METHODS.len());
    for method in CHAIN_METHODS {
        assert!(acl.allows(method, 990), "{method}");
        assert!(!acl.allows(method, 991), "{method}");
    }
    assert!(acl.allows("/ethswarm.chain.v1.GossipService/Validate", 990));
    assert!(acl.allows("/ethswarm.chain.v1.ReqRespService/BlocksByRoot", 990));
    assert!(!acl.allows("/ethswarm.chain.v1.ReqRespService/GetMetadata", 990));
    assert!(!acl.allows("/ethswarm.chain.v1.GossipService/WatchPublish", 990));
}

fn watch_request(link: &Link) -> Request<pb::WatchSubscriptionsRequest> {
    Request::new(pb::WatchSubscriptionsRequest {
        hello: Some(link.local()),
    })
}

fn plan(dir: &Path, cgc_set_slot: u64) -> ProbePlan<Valid> {
    let net = devnet();
    ProbePlan {
        link: chain_link::<Minimal>(&net, system_ms()).unwrap(),
        node_id: U256::from(7u64),
        columns_dir: dir.to_owned(),
        // Nothing listens there: the follower retries, the Status has no sample.
        reference: BeaconApi::new("http://127.0.0.1:1", Duration::from_millis(200)).unwrap(),
        kzg: Valid,
        verify_timeout: DEFAULT_VERIFY_TIMEOUT,
        cgc_set_slot,
        anchor: Some(anchor()),
        disk_budget: Default::default(),
    }
}

/// After a restart the store is opened again, with the custody of its first start: the same
/// columns, and the `cgc_set_slot` it was first given, which the Status floor follows.
#[tokio::test]
async fn a_service_opened_again_keeps_its_custody() {
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let first =
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 40), &mut Registry::default())
            .unwrap();
    let columns = first.custody_columns().to_vec();
    assert_eq!(columns.len(), 4, "4 custody groups of one column each");
    assert_eq!(first.custody_group_count(), 4);
    assert_eq!(first.cgc_set_slot(), 40);
    assert_eq!(first.status_floor().unwrap(), 40);
    drop(first);
    let again =
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 900), &mut Registry::default())
            .unwrap();
    assert_eq!(again.custody_columns(), columns);
    assert_eq!(again.cgc_set_slot(), 40);
    assert_eq!(again.status_floor().unwrap(), 40);
    assert_eq!(again.earliest_available_slot(), None);
    // While one runs, a second one cannot open the store.
    let second =
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 900), &mut Registry::default());
    assert!(second.is_err());
}

/// The reference's finalized block in these tests: a Fulu block at slot 8 of the devnet.
fn anchor() -> Anchor {
    use tree_hash::TreeHash;
    let block = p2p_wire::testkit::fulu_block::<Minimal>(8);
    Anchor {
        root: block.message.tree_hash_root().0,
        ssz: block.as_ssz_bytes(),
    }
}

/// The env's stamp and the `blocks` row at `(slot, root)`, read once the service is gone.
fn stored(
    dir: &Path,
    slot: u64,
    root: &crate::probe::Root,
) -> (Option<store_schema::stamp::Stamp>, Option<Vec<u8>>) {
    let env = store_schema::env::open_reader(dir).unwrap();
    let txn = env.begin_ro_txn().unwrap();
    let stamp = store_schema::stamp::read(&txn).unwrap();
    let blocks = txn.open_table(Some(store_schema::tables::BLOCKS)).unwrap();
    let key = store_schema::keys::slot_root_key(slot, root);
    (stamp, txn.get::<Vec<u8>>(&blocks, &key).unwrap())
}

/// Probe mode has no chain head: a new store is stamped with `Update::New` from its anchor,
/// the reference's finalized block (the head and the finalized block of the stamp, at event
/// 1), stored with it, before its first custody or column write. Every write txn of the store
/// carries that stamp. Opened again, the store keeps it and needs no anchor.
#[tokio::test]
async fn a_new_store_is_stamped_from_its_anchor_before_its_first_write() {
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let anchor = anchor();
    let first = ProbeService::<Minimal, Valid>::open(
        &net,
        ProbePlan {
            anchor: Some(anchor.clone()),
            ..plan(dir.path(), 40)
        },
        &mut Registry::default(),
    )
    .unwrap();
    let committed = first.writer.rw_txns_committed();
    assert!(committed >= 2, "the stamp, then the custody: {committed}");
    assert_eq!(
        first.writer.stamped_txns_committed(),
        committed,
        "a write txn before the stamp"
    );
    drop(first);
    let want = store_schema::stamp::Stamp {
        head_seq: 1,
        head_root: anchor.root,
        head_slot: 8,
        finalized_root: anchor.root,
        finalized_slot: 8,
    };
    assert_eq!(
        stored(dir.path(), 8, &anchor.root),
        (Some(want), Some(anchor.ssz.clone()))
    );

    let again =
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 900), &mut Registry::default())
            .unwrap();
    assert_eq!(again.cgc_set_slot(), 40);
    assert_eq!(
        again.writer.stamped_txns_committed(),
        again.writer.rw_txns_committed()
    );
    drop(again);
    assert_eq!(stored(dir.path(), 8, &anchor.root).0, Some(want));
}

/// A column sidecar is handed to the store only on the topic of its slot's digest, and only
/// a Gloas one; another digest is dropped before it is decoded.
#[tokio::test]
async fn a_column_needs_the_digest_of_its_slot() {
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let service =
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 0), &mut Registry::default())
            .unwrap();
    let gloas = p2p_wire::testkit::gloas_sidecar::<Minimal>(24, 3).as_ssz_bytes();
    let d = |e| net.digest_at(e).unwrap();
    assert!(service.accept_column(d(3), 3, &gloas));
    assert!(!service.accept_column(d(0), 3, &gloas));
    let fulu = p2p_wire::testkit::fulu_sidecar::<Minimal>(1, 3).as_ssz_bytes();
    assert!(!service.accept_column(d(0), 3, &fulu));
    assert!(!service.accept_column(d(3), 3, &[1, 2, 3]));
    // Through the hand-off of Validate: the envelope's slot must be the sidecar's own.
    let hand_off = service.column_hand_off();
    let column = |slot, fork_digest, ssz| GossipColumnBytes {
        fork_digest,
        slot,
        subnet_id: 3,
        ssz,
    };
    assert_eq!(
        hand_off.hand_over(column(24, d(3), &gloas)),
        HandOff::Stored
    );
    assert_eq!(
        hand_off.hand_over(column(8, d(1), &gloas)),
        HandOff::Dropped("probe: IGNORE: the sidecar's slot is not its envelope's")
    );
    assert!(matches!(
        hand_off.hand_over(column(24, d(0), &gloas)),
        HandOff::Dropped(_)
    ));
    assert!(matches!(
        hand_off.hand_over(column(1, d(0), &fulu)),
        HandOff::Dropped(_)
    ));
    // From the stop on, nothing more is handed over, so no hand-off holds the store open.
    service.stream_stop().end_streams();
    assert_eq!(
        hand_off.hand_over(column(24, d(3), &gloas)),
        HandOff::Dropped("probe: IGNORE: cl-chain is stopping")
    );
    // Once the service is gone, the hand-off holds no store: nothing more is handed over.
    drop(service);
    assert_eq!(
        hand_off.hand_over(column(24, d(3), &gloas)),
        HandOff::Dropped("probe: IGNORE: cl-chain is stopping")
    );
}

/// The routes serve `WatchSubscriptions` from the custody, not the stub.
#[tokio::test]
async fn the_routes_serve_the_custody_subscriptions() {
    use pb::gossip_service_client::GossipServiceClient;
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let service =
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 0), &mut Registry::default())
            .unwrap();
    let socket = dir.path().join("chain.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let stop = service.stream_stop();
    let (done, finished) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(ipc::stub::serve_uds(listener, service.routes(), async {
        let _ = finished.await;
    }));
    let channel = ipc::uds::connect_path(&socket, ipc::uds::Ownership::current().uid)
        .await
        .unwrap();
    let mut client = GossipServiceClient::new(channel);
    let mut stream = client
        .watch_subscriptions(watch_request(service.link()))
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_some(), "our hello");
    match stream.message().await.unwrap().and_then(|m| m.frame) {
        Some(pb::watch_subscriptions_response::Frame::Body(body)) => {
            assert_eq!(body.custody_columns, service.custody_columns());
        }
        other => panic!("a body, got {other:?}"),
    }
    stop.end_streams();
    assert_eq!(
        stream.message().await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    let _ = done.send(());
    server.await.unwrap().unwrap();
}

/// The routes serve `EventsService/Subscribe`, not the stub: the probe runs no fork choice, so a
/// stream gets our hello and then nothing until the stream stop ends it with `UNAVAILABLE`, which
/// lets the drain finish.
#[tokio::test]
async fn the_routes_end_event_streams_at_the_stream_stop() {
    use pb::events_service_client::EventsServiceClient;
    let dir = tempfile::tempdir().unwrap();
    let service = ProbeService::<Minimal, Valid>::open(
        &devnet(),
        plan(dir.path(), 0),
        &mut Registry::default(),
    )
    .unwrap();
    let socket = dir.path().join("chain.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let stop = service.stream_stop();
    let (done, finished) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(ipc::stub::serve_uds(listener, service.routes(), async {
        let _ = finished.await;
    }));
    let channel = ipc::uds::connect_path(&socket, ipc::uds::Ownership::current().uid)
        .await
        .unwrap();
    let mut stream = EventsServiceClient::new(channel)
        .subscribe(pb::SubscribeRequest {
            kinds: vec![pb::EventKind::Head as i32],
            resume_from_seq: 0,
            hello: Some(service.link().local()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(stream.message().await.unwrap().is_some(), "our hello");
    stop.end_streams();
    assert_eq!(
        stream.message().await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    let _ = done.send(());
    server.await.unwrap().unwrap();
}

/// The service closes its store only once no hand-off holds it, so the store closes within the
/// drop that `close_within` times.
#[tokio::test(flavor = "multi_thread")]
async fn the_store_closes_only_once_no_hand_off_holds_it() {
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let service =
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 0), &mut Registry::default())
            .unwrap();
    // As a hand-off in the middle of a column holds it.
    let held = Arc::clone(&service.ingest);
    let (done, closed) = std::sync::mpsc::channel();
    let dropper = std::thread::spawn(move || {
        drop(service);
        done.send(()).unwrap();
    });
    assert!(
        closed.recv_timeout(Duration::from_millis(300)).is_err(),
        "the service went while a hand-off held its store"
    );
    drop(held);
    closed.recv_timeout(Duration::from_secs(30)).unwrap();
    dropper.join().unwrap();
}
