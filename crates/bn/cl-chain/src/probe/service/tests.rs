#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::verify::client::KzgOutcome;
use consensus_types::Minimal;
use ethswarm_proto::common::ErrorCode;
use ethswarm_proto::verify::KzgCellProof;
use ipc::testkit::devnet::{DEVNET_CONFIG, DEVNET_GENESIS};
use ssz::Encode;
use tokio_stream::StreamExt;

/// The fixture devnet (minimal preset, 6 s slots, 8-slot epochs; its digest changes at epochs
/// 1 and 2), with the serve range's config value.
fn devnet() -> ProbeNetwork {
    let yaml = format!("{DEVNET_CONFIG}MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096\n");
    let config = ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap();
    ProbeNetwork::new("cl-chain/test", config, DEVNET_GENESIS).unwrap()
}

/// Unix milliseconds at the start of `epoch` of the fixture devnet.
fn epoch_ms(epoch: u64) -> u128 {
    devnet().epoch_start_ms(epoch)
}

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

#[test]
fn the_network_names_its_epochs_and_digests() {
    let net = devnet();
    assert_eq!(net.slots_per_epoch(), 8);
    assert_eq!(net.preset(), Preset::Minimal);
    assert_eq!(net.genesis(), DEVNET_GENESIS);
    assert_eq!(net.epoch_at(epoch_ms(3) + 1).unwrap(), 3);
    assert!(net.epoch_at(epoch_ms(0) - 1).is_err());
    assert_eq!(net.slot_at(epoch_ms(2) + 6_000), Some(17));
    assert_eq!(net.slot_at(epoch_ms(0) - 1), None);
    let digests: Vec<_> = (0..4).map(|e| net.digest_at(e).unwrap()).collect();
    assert_ne!(digests[0], digests[1]);
    assert_ne!(digests[1], digests[2]);
    assert_eq!(digests[2], digests[3]);
    assert_eq!(net.probe_chain().slots_per_epoch, 8);
    let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
    assert_eq!(link.local().current_fork_digest, digests[3].to_vec());
    assert!(chain_link::<Minimal>(&net, epoch_ms(0) - 1).is_err());
}

/// The body names the digest of the wall clock and each digest whose change comes within
/// [`SUBSCRIBE_AHEAD`] epochs: two changes one epoch apart each get the full lead.
#[test]
fn subscriptions_name_each_digest_ahead_of_its_change() {
    let net = devnet();
    let subs = Subscriptions::new(&net, vec![3, 70]);
    let d = |e| net.digest_at(e).unwrap().to_vec();
    let digests = |epoch| subs.body_at(epoch_ms(epoch)).unwrap().fork_digests;
    // The changes at epochs 1 and 2 are both within 2 epochs of epoch 0.
    assert_eq!(digests(0), [d(0), d(1), d(2)]);
    assert_eq!(digests(1), [d(1), d(2)]);
    assert_eq!(digests(2), [d(2)]);
    assert_eq!(digests(9), [d(2)]);
    let body = subs.body_at(epoch_ms(5)).unwrap();
    assert_eq!(body.custody_columns, [3, 70]);
    assert!(body.attnets.is_empty() && body.syncnets.is_empty());
    assert_eq!(subs.body_at(epoch_ms(0) - 1), None);
    // The next look is at the next epoch start; before genesis, at genesis.
    assert_eq!(
        subs.wait_from(epoch_ms(4) + 10_000),
        Duration::from_millis(38_000)
    );
    assert_eq!(
        subs.wait_from(epoch_ms(0) - 5_000),
        Duration::from_millis(5_000)
    );
}

fn watch_request(link: &Link) -> Request<pb::WatchSubscriptionsRequest> {
    Request::new(pb::WatchSubscriptionsRequest {
        hello: Some(link.local()),
    })
}

/// The stream sends our hello, then a body each time the digests change, and ends with
/// `UNAVAILABLE` when cl-chain stops.
#[tokio::test(start_paused = true)]
async fn watch_subscriptions_sends_each_change_then_ends_at_the_stop() {
    use pb::watch_subscriptions_response::Frame;
    let net = devnet();
    let start = tokio::time::Instant::now();
    let base = epoch_ms(0);
    let clock: WallMs = Arc::new(move || base + start.elapsed().as_millis());
    let (stop, stopped) = watch::channel(false);
    let link = chain_link::<Minimal>(&net, base).unwrap();
    let server = GossipServer::new(
        link.clone(),
        Subscriptions::new(&net, vec![3]),
        clock,
        stopped,
    );
    let mut stream = server
        .watch_subscriptions(watch_request(&link))
        .await
        .unwrap()
        .into_inner();
    match stream.next().await.unwrap().unwrap().frame {
        Some(Frame::Hello(h)) => assert_ne!(h.generation, 0),
        other => panic!("first frame {other:?}"),
    }
    let d = |e| net.digest_at(e).unwrap().to_vec();
    for want in [vec![d(0), d(1), d(2)], vec![d(1), d(2)], vec![d(2)]] {
        match stream.next().await.unwrap().unwrap().frame {
            Some(Frame::Body(body)) => assert_eq!(body.fork_digests, want),
            other => panic!("a body, got {other:?}"),
        }
    }
    stop.send_replace(true);
    let end = stream.next().await.unwrap().unwrap_err();
    assert_eq!(end.code(), tonic::Code::Unavailable);
    assert!(stream.next().await.is_none());
    // A stream opened after the stop ends at once, after its hello.
    let mut late = server
        .watch_subscriptions(watch_request(&link))
        .await
        .unwrap()
        .into_inner();
    assert!(late.next().await.unwrap().is_ok());
    assert_eq!(
        late.next().await.unwrap().unwrap_err().code(),
        tonic::Code::Unavailable
    );
}

/// The attestation subnets of our node ID come with the MetaData `seq_number`, which goes up by one
/// for each change that peers can see: at a rotation (here at epoch 2, with the fork digest), after
/// a restart in the same period not at all, and once for the periods that the node missed.
#[tokio::test]
async fn the_attestation_subnets_rotate_once_per_period_also_across_restarts() {
    // Offset 254: the node rotates at epoch 2, 258, 514, ...
    let node_id = (U256::MAX << 8) | U256::from(254u64);
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let open = || {
        let plan = ProbePlan {
            node_id,
            ..plan(dir.path(), 0)
        };
        ProbeService::<Minimal, Valid>::open(&net, plan, &mut Registry::default()).unwrap()
    };
    let told = |service: &ProbeService<Minimal, Valid>, epoch| {
        let body = service.subscriptions().body_at(epoch_ms(epoch)).unwrap();
        let current = net.digest_at(epoch).unwrap().to_vec();
        assert_eq!(body.fork_digests[0], current, "epoch {epoch}");
        let want = compute_subscribed_subnets::<Minimal>(node_id, epoch);
        let got: Vec<u64> = body.attnets.iter().map(|&n| n.into()).collect();
        let mut want = want.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "epoch {epoch}");
        (body.attnets, body.metadata_seq)
    };
    let service = open();
    let (first, seq) = told(&service, 0);
    assert_eq!(seq, 1, "from no subnet to the first two");
    assert_eq!(told(&service, 1), (first.clone(), 1));
    assert_ne!(net.digest_at(1), net.digest_at(2));
    let (second, seq) = told(&service, 2);
    assert_ne!(second, first);
    assert_eq!(seq, 2);
    assert_eq!(told(&service, 257), (second.clone(), 2));
    drop(service);

    let service = open();
    assert_eq!(told(&service, 100), (second.clone(), 2), "the same period");
    // Three rotations were missed: peers see one change.
    let (later, seq) = told(&service, 2 + 3 * 256);
    assert_ne!(later, second);
    assert_eq!(seq, 3);
    let stopped = service.subscriptions();
    drop(service);
    assert_eq!(stopped.body_at(epoch_ms(0)), None, "no store, no body");
}

/// The host slept: the wall clock is in another period, but the timers of the runtime did not
/// move. The stream sees it within [`CLOCK_CHECK`], not at the end of the old wait.
#[tokio::test(start_paused = true)]
async fn a_watch_stream_finds_the_epoch_after_a_sleep() {
    use std::sync::atomic::{AtomicU64, Ordering};
    #[derive(Debug)]
    struct Epochs;
    impl Backbone for Epochs {
        fn at(&self, epoch: Epoch) -> Option<Attnets> {
            Some(Attnets {
                bits: 0b11 << (epoch / 256),
                metadata_seq: epoch / 256,
            })
        }
    }
    let net = devnet();
    let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let now = Arc::new(AtomicU64::new(epoch_ms(3) as u64));
    let clock: WallMs = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst).into())
    };
    let subs = Subscriptions::new(&net, vec![3]).with_backbone(Arc::new(Epochs));
    let mut stream = GossipServer::new(link.clone(), subs, clock, stopped)
        .watch_subscriptions(watch_request(&link))
        .await
        .unwrap()
        .into_inner();
    assert!(stream.next().await.unwrap().is_ok(), "our hello");
    let mut attnets = async || {
        let frame = stream.next().await.unwrap().unwrap().frame;
        match frame {
            Some(pb::watch_subscriptions_response::Frame::Body(b)) => (b.attnets, b.metadata_seq),
            other => panic!("a body, got {other:?}"),
        }
    };
    assert_eq!(attnets().await, (vec![0, 1], 0));
    now.store(epoch_ms(600) as u64, Ordering::SeqCst);
    let next = tokio::time::timeout(CLOCK_CHECK * 2, attnets()).await;
    assert_eq!(next.expect("within the check"), (vec![2, 3], 2));
}

/// A stream ends when the service is gone, and a request without a hello is a contract
/// violation.
#[tokio::test(start_paused = true)]
async fn watch_subscriptions_ends_with_the_service_and_needs_a_hello() {
    let net = devnet();
    let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
    let (stop, stopped) = watch::channel(false);
    let server = GossipServer::new(
        link.clone(),
        Subscriptions::new(&net, vec![3]),
        Arc::new(move || epoch_ms(3)),
        stopped,
    );
    let mut stream = server
        .watch_subscriptions(watch_request(&link))
        .await
        .unwrap()
        .into_inner();
    assert!(stream.next().await.unwrap().is_ok());
    assert!(stream.next().await.unwrap().is_ok());
    drop(stop);
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().code(),
        tonic::Code::Unavailable
    );
    let refused = server
        .watch_subscriptions(Request::new(pb::WatchSubscriptionsRequest { hello: None }))
        .await
        .err()
        .expect("refused");
    assert_eq!(
        ipc::ContractError::from_status(&refused).code(),
        ErrorCode::ContractViolation
    );
}

/// A temp directory with no symlink on its path and no ancestor that other users can write,
/// as the store's parent check needs.
fn closed_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .tempdir_in(svc_runtime::owned::testkit::config_root())
        .unwrap()
}

#[test]
fn the_store_dir_is_created_once_and_opened_again() {
    use std::os::unix::fs::PermissionsExt;
    let uid = ipc::uds::Ownership::current().uid;
    let dir = closed_tempdir();
    let store = dir.path().join("columns");
    open_store_dir(&store, uid).unwrap();
    let mode = std::fs::metadata(&store).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700);
    // A restart: the same directory again.
    open_store_dir(&store, uid).unwrap();
    // Another user's store, or one that others can write: refused.
    assert!(open_store_dir(&store, uid + 1).is_err());
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o770)).unwrap();
    let err = open_store_dir(&store, uid).unwrap_err();
    assert!(err.contains("mode 0770"), "{err}");
    // A symlink in its place, a file, a relative path, and a parent others can write.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&store, &link).unwrap();
    assert!(open_store_dir(&link, uid)
        .unwrap_err()
        .contains("not a directory"));
    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    assert!(open_store_dir(&file, uid).is_err());
    assert!(open_store_dir(Path::new("columns"), uid)
        .unwrap_err()
        .contains("absolute"));
    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = open_store_dir(&open.join("columns"), uid).unwrap_err();
    assert!(err.contains("column store parent"), "{err}");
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

/// At most [`MAX_WATCHERS`] `WatchSubscriptions` streams are open at once; one more is
/// `RESOURCE_EXHAUSTED`, and a place comes back when a stream ends.
#[tokio::test]
async fn the_open_watch_streams_are_bounded() {
    let net = devnet();
    let link = chain_link::<Minimal>(&net, epoch_ms(3)).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let server = GossipServer::new(
        link.clone(),
        Subscriptions::new(&net, vec![3]),
        Arc::new(move || epoch_ms(3)),
        stopped,
    );
    let mut open = Vec::new();
    for _ in 0..MAX_WATCHERS {
        let mut stream = server
            .watch_subscriptions(watch_request(&link))
            .await
            .unwrap()
            .into_inner();
        assert!(stream.next().await.unwrap().is_ok(), "the hello");
        open.push(stream);
    }
    let refused = server
        .watch_subscriptions(watch_request(&link))
        .await
        .err()
        .expect("refused");
    assert_eq!(refused.code(), tonic::Code::ResourceExhausted);
    drop(open.pop());
    let by = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if server
            .watch_subscriptions(watch_request(&link))
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < by,
            "the place never came back"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The store keeps the node ID of its first open ([`NODE_ID_FILE`], mode 0600). Opened again
/// with the same one it goes on; with another one it is refused, with a message that tells the
/// operator to clear the store.
#[tokio::test]
async fn a_store_keeps_the_node_id_of_its_first_open() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let open = |node: u64| {
        let mut p = plan(dir.path(), 40);
        p.node_id = U256::from(node);
        ProbeService::<Minimal, Valid>::open(&net, p, &mut Registry::default())
    };
    drop(open(7).unwrap());
    let marker = dir.path().join(NODE_ID_FILE);
    let mode = std::fs::metadata(&marker).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        std::fs::read_to_string(&marker).unwrap().trim(),
        format!("0x{}07", "00".repeat(31))
    );
    drop(open(7).unwrap());
    match open(9) {
        Err(e @ OpenError::NodeIdChanged { .. }) => {
            let text = e.to_string();
            assert!(text.contains("clear the store"), "{text}");
            assert!(text.contains(&format!("0x{}07", "00".repeat(31))), "{text}");
        }
        other => panic!("refused, got {:?}", other.err()),
    }
    // A marker that is not a node ID: refused, never overwritten.
    std::fs::write(&marker, "nonsense").unwrap();
    assert!(matches!(open(7), Err(OpenError::Failed(_))));
    // A symlink in its place: refused.
    std::fs::remove_file(&marker).unwrap();
    std::os::unix::fs::symlink("/etc/hosts", &marker).unwrap();
    assert!(matches!(open(7), Err(OpenError::Failed(_))));
}

/// cl-chain's link follows the clock: a caller that starts after a fork or BPO digest change
/// sends the new digest, and the server that started before the change accepts it. A caller
/// still on the old digest is a version mismatch.
#[tokio::test]
async fn a_caller_that_starts_after_a_digest_change_is_accepted() {
    use std::sync::atomic::{AtomicU64, Ordering};
    let net = devnet();
    let now = Arc::new(AtomicU64::new(u64::try_from(epoch_ms(0)).unwrap()));
    let clock: ipc::hello::Clock = {
        let now = Arc::clone(&now);
        Arc::new(move || u128::from(now.load(Ordering::SeqCst)))
    };
    let link = chain_link_on::<Minimal>(&net, Arc::clone(&clock)).unwrap();
    let (_stop, stopped) = watch::channel(false);
    let server = GossipServer::new(link, Subscriptions::new(&net, vec![3]), clock, stopped);
    let hello_at = |ms: u128| net.hello().at(ms).unwrap();
    let ask = |hello| {
        server.watch_subscriptions(Request::new(pb::WatchSubscriptionsRequest {
            hello: Some(hello),
        }))
    };
    assert!(ask(hello_at(epoch_ms(0))).await.is_ok());
    // The clock passes the changes at epochs 1 and 2; a caller starts now.
    now.store(u64::try_from(epoch_ms(2)).unwrap() + 1, Ordering::SeqCst);
    assert!(ask(hello_at(epoch_ms(2))).await.is_ok());
    let stale = ask(hello_at(epoch_ms(0))).await.err().expect("refused");
    assert_eq!(
        ipc::ContractError::from_status(&stale).code(),
        ErrorCode::VersionMismatch
    );
}

/// A store of an older build has a custody record but no node-ID marker: its custody follows a
/// node ID nobody recorded, so it is refused (with the message to clear the store), never
/// taken as this node ID's.
#[tokio::test]
async fn a_store_without_its_node_id_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let net = devnet();
    let open = || {
        ProbeService::<Minimal, Valid>::open(&net, plan(dir.path(), 40), &mut Registry::default())
    };
    drop(open().unwrap());
    std::fs::remove_file(dir.path().join(NODE_ID_FILE)).unwrap();
    match open() {
        Err(e @ OpenError::NodeIdUnknown { .. }) => {
            assert!(e.to_string().contains("clear the store"), "{e}");
        }
        other => panic!("refused, got {:?}", other.err()),
    }
    assert!(!dir.path().join(NODE_ID_FILE).exists(), "nothing written");
}

/// The cl-verify directory's check tells apart what a wait can fix from what it cannot: a
/// directory not there yet under closed directories, or one that another user still owns
/// (systemd makes it, then gives it to its user), is retried; an ancestor that others can
/// write is refused at once, whether or not the directory under it is there.
#[test]
fn the_verify_dir_check_tells_apart_what_a_wait_can_fix() {
    use std::os::unix::fs::PermissionsExt;
    let uid = ipc::uds::Ownership::current().uid;
    let root = closed_tempdir();
    let sock = |dir: &str| root.path().join(dir).join("cl-verify.sock");
    // Not there yet, under closed directories.
    assert!(matches!(
        verify_dir_state(&sock("absent"), uid),
        Err(VerifyDirError::Missing(_))
    ));
    // Not there, under a directory that others can write: refused.
    let open = root.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        verify_dir_state(&sock("open/absent"), uid),
        Err(VerifyDirError::Refused(_))
    ));
    // There, closed, and ours.
    let ours = root.path().join("verify");
    std::fs::create_dir(&ours).unwrap();
    std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(verify_dir_state(&sock("verify"), uid).is_ok());
    // There and closed, but of another user than cl-verify's: retried.
    assert!(matches!(
        verify_dir_state(&sock("verify"), uid + 1),
        Err(VerifyDirError::Owner(_))
    ));
    // There, but writable by the group: refused.
    std::fs::set_permissions(&ours, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(
        verify_dir_state(&sock("verify"), uid),
        Err(VerifyDirError::Refused(_))
    ));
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
