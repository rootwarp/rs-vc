#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::rpc::blocks::{Blocks, Half, Lookup, RootItems};
use crate::rpc::codec::{Deadlines, ReceivedChunk, RpcCodec, RpcRequest};
use crate::rpc::envelopes_range::EnvelopePart;
use crate::rpc::envelopes_root::EnvelopeRootPart;
use crate::rpc::inbound::SharedStatus;
use consensus_types::das::CUSTODY_REQUIREMENT;
use ipc::testkit::devnet::{kurtosis_config, DEVNET_GENESIS};
use libp2p::request_response::{Event, Message, OutboundFailure};
use p2p_wire::gossip::{GossipKind, GossipTopic};
use p2p_wire::rpc::messages::{
    BlocksByRangeV2Request, EnvelopesByRangeV1Request, EnvelopesByRootV1Request, StatusV2,
};
use p2p_wire::rpc::protocols::{Request, ResponseChunk, ResultCode};
use prometheus_client::registry::Registry;

pub(super) fn body(columns: Vec<u64>, digests: &[[u8; 4]]) -> pb::WatchSubscriptionsResponseBody {
    pb::WatchSubscriptionsResponseBody {
        custody_columns: columns,
        fork_digests: digests.iter().map(|d| d.to_vec()).collect(),
        ..Default::default()
    }
}

/// The node ID is keccak256 of the key's uncompressed public key: the custody columns of the
/// key follow it. (devnet-probe checks it against the discv5 record's node ID.)
#[test]
fn the_custody_check_holds_cl_chain_to_our_key() {
    let key = Keypair::generate_secp256k1();
    let id = node_id(&key).unwrap();
    let ours = custody_columns(id, CUSTODY_REQUIREMENT).unwrap();
    let subs = CustodySubscriptions::from_chain(&body(ours.clone(), &[[1; 4]])).unwrap();
    assert_eq!(check_custody(id, &subs), Ok(CUSTODY_REQUIREMENT));
    // Another key's columns: refused, naming both.
    let other = node_id(&Keypair::generate_secp256k1()).unwrap();
    let theirs = custody_columns(other, CUSTODY_REQUIREMENT).unwrap();
    let subs = CustodySubscriptions::from_chain(&body(theirs.clone(), &[[1; 4]])).unwrap();
    let err = check_custody(id, &subs).unwrap_err();
    assert_eq!(
        err,
        CustodyError::NotOurs {
            chain: theirs,
            ours
        }
    );
    assert!(node_id(&Keypair::generate_ed25519()).is_none());
}

/// Fewer custody groups than `CUSTODY_REQUIREMENT` break the spec, even when the columns are our
/// key's: refused. More are accepted (a supernode custodies all 128).
#[test]
fn the_custody_check_wants_the_custody_requirement() {
    let id = node_id(&Keypair::generate_secp256k1()).unwrap();
    for groups in [1, CUSTODY_REQUIREMENT - 1] {
        let columns = custody_columns(id, groups).unwrap();
        let subs = CustodySubscriptions::from_chain(&body(columns, &[[1; 4]])).unwrap();
        assert_eq!(
            check_custody(id, &subs),
            Err(CustodyError::TooFew { groups }),
            "{groups} groups"
        );
    }
    let all = custody_columns(id, NUMBER_OF_CUSTODY_GROUPS).unwrap();
    let subs = CustodySubscriptions::from_chain(&body(all, &[[1; 4]])).unwrap();
    assert_eq!(check_custody(id, &subs), Ok(NUMBER_OF_CUSTODY_GROUPS));
}

/// The topics of a digest: the topic list under the first two digests, and the custody
/// subnets under each; each once.
#[test]
fn the_topics_are_the_list_and_the_custody_subnets() {
    let text = "topics = [\"beacon_block\", \"data_column_sidecar_3\"]\n";
    let list = crate::gossip::TopicList::parse(text).unwrap();
    let subs =
        CustodySubscriptions::from_chain(&body(vec![3, 70], &[[1; 4], [2; 4], [3; 4]])).unwrap();
    let digests = digests::DigestTopics::new(list, Duration::from_secs(1), subs);
    let names = |digest, index| -> Vec<String> {
        digests
            .topics_under(digest, index)
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    let topic = |digest, kind| GossipTopic::new(digest, kind).to_string();
    let column = |subnet_id| GossipKind::DataColumnSidecar { subnet_id };
    for (digest, index) in [([1; 4], 0), ([2; 4], 1)] {
        assert_eq!(
            names(digest, index),
            [
                topic(digest, GossipKind::BeaconBlock),
                topic(digest, column(3)),
                topic(digest, column(70)),
            ]
        );
    }
    assert_eq!(
        names([3; 4], 2),
        [topic([3; 4], column(3)), topic([3; 4], column(70))]
    );
}

/// The swarm's metrics go to the service's registry without a prefix, under the names the run
/// reports read: `p2p_peers`, `p2p_goodbye_received_total`, and gossipsub's own families on the
/// same registry. gossipsub writes its `topic_msg_*` families with their first message (absent
/// reads 0); `gossip::tests` reads them by these names with traffic.
#[tokio::test]
async fn the_metric_names_the_reports_read() {
    let config = kurtosis_config();
    let mut registry = Registry::default();
    let digest = network_config::digest::compute_fork_digest(
        &config,
        &DEVNET_GENESIS.genesis_validators_root,
        0,
    )
    .unwrap();
    let sources = swarm::Sources {
        status: Arc::new(SharedStatus::new(None)),
        metadata: swarm::fixed_metadata(CUSTODY_REQUIREMENT),
        columns: None,
        blocks: None,
        envelopes: None,
    };
    let plan = swarm::SwarmPlan {
        listen: Vec::new(),
        idle: IDLE_CONNECTION_TIMEOUT,
        bypass: Vec::new(),
        muxer_observer: None,
        ping_interval: crate::rpc::inbound::PING_INTERVAL,
        gossip: None,
        limits: RpcLimits::default(),
    };
    let gossip = swarm::Gossip {
        topics: vec![GossipTopic::new(digest, GossipKind::BeaconBlock)],
        handler: None,
        thresholds: crate::peers::scoring::ScoreThresholds {
            graylist: -17_000.5,
            ..Default::default()
        },
    };
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let writer = std::sync::Mutex::new(std::fs::File::create(&log).unwrap());
    let logged = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(writer)
        .finish();
    let _logged = tracing::subscriber::set_default(logged);
    let _swarm = swarm::serving_swarm::<Minimal>(
        &config,
        &DEVNET_GENESIS,
        Keypair::generate_secp256k1(),
        sources,
        plan,
        Some(gossip),
        &mut registry,
    )
    .unwrap();
    let _peers = PeerMetrics::register(&mut registry);
    let mut text = String::new();
    prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
    for name in [
        "# TYPE mesh_peer_counts gauge",
        "# TYPE topic_subscription_status gauge",
        "# TYPE p2p_peers gauge",
        "# TYPE p2p_goodbye_received counter",
        "# TYPE p2p_goodbye_sent counter",
    ] {
        assert!(text.contains(name), "{name} missing:\n{text}");
    }
    assert!(
        text.contains("p2p_peers{direction=\"inbound\",transport=\"tcp\"} 0"),
        "{text}"
    );
    assert!(
        text.contains("p2p_peers{direction=\"inbound\",transport=\"quic\"} 0"),
        "{text}"
    );
    assert!(!text.contains("ethswarm_"), "{text}");
    // The active thresholds, the configured one too, are on `/metrics` and in the log.
    let log = std::fs::read_to_string(&log).unwrap();
    for (threshold, value) in [
        ("gossip", "-4000.0"),
        ("publish", "-8000.0"),
        ("graylist", "-17000.5"),
        ("accept_px", "100.0"),
        ("opportunistic_graft", "5.0"),
    ] {
        let series = format!("p2p_score_threshold{{threshold=\"{threshold}\"}} {value}");
        assert!(text.contains(&series), "{series} missing:\n{text}");
        let field = format!("{threshold}={value}");
        assert!(log.contains(&field), "{field} missing:\n{log}");
    }
}

/// The peer score of the service's swarm: an IP address has room for the peers that the caps of the
/// mode admit, 8 inbound and the dials to one subnet or to one devnet host, and for each static
/// peer, which no cap holds; one more costs a peer its score. Thresholds in the wrong order are
/// refused.
#[tokio::test]
async fn static_peers_make_room_on_an_ip() {
    use crate::peers::scoring::{tests::connect, ScoreThresholds};
    use p2p_wire::ip::NetworkMode;
    let build = |thresholds, mode| {
        swarm::serving_swarm_in::<Minimal>(
            &kurtosis_config(),
            &DEVNET_GENESIS,
            Keypair::generate_secp256k1(),
            swarm::Sources {
                status: Arc::new(SharedStatus::new(None)),
                metadata: swarm::fixed_metadata(CUSTODY_REQUIREMENT),
                columns: None,
                blocks: None,
                envelopes: None,
            },
            swarm::SwarmPlan {
                listen: Vec::new(),
                idle: IDLE_CONNECTION_TIMEOUT,
                bypass: vec![libp2p::PeerId::random(), libp2p::PeerId::random()],
                muxer_observer: None,
                ping_interval: crate::rpc::inbound::PING_INTERVAL,
                gossip: None,
                limits: RpcLimits::default(),
            },
            Some((
                swarm::Gossip {
                    topics: vec![GossipTopic::new([1; 4], GossipKind::BeaconBlock)],
                    handler: None,
                    thresholds,
                },
                mode,
            )),
            &mut Registry::default(),
        )
    };
    for (mode, most) in [
        (NetworkMode::Public, 8 + 2 + 2),
        (NetworkMode::Devnet, 8 + 32 + 2),
        (NetworkMode::Local, 8 + 32 + 2),
    ] {
        let mut swarm = build(ScoreThresholds::default(), mode).unwrap();
        let gossip = swarm.behaviour_mut().gossipsub.as_mut().unwrap();
        for n in 1..=most + 1 {
            let peer = libp2p::PeerId::random();
            connect(gossip, peer, n, "/ip4/203.0.113.7/tcp/9000", true);
            let score = gossip.gossipsub().peer_score(&peer).unwrap();
            assert_eq!(score < 0.0, n > most, "{mode:?}, {n} peers: {score}");
        }
    }

    let reversed = ScoreThresholds {
        graylist: -1.0,
        ..ScoreThresholds::default()
    };
    let why = build(reversed, NetworkMode::Public).err().unwrap();
    assert!(why.starts_with("score_thresholds: graylist"), "{why}");
}

#[test]
fn exit_codes_follow_the_unit() {
    use svc_runtime::RuntimeError;
    assert_eq!(ServeError::Unavailable(String::new()).exit_code(), 69);
    assert_eq!(ServeError::Config(String::new()).exit_code(), 2);
    assert_eq!(ServeError::Failed(String::new()).exit_code(), 1);
    // A thread that could not start may start after a restart.
    assert_eq!(ServeError::Software(String::new()).exit_code(), 70);
    // A restart can fix a fault of the run (70), not the socket's bind or the ACL (1).
    let runtime = |e| ServeError::Runtime(e).exit_code();
    assert_eq!(
        runtime(RuntimeError::Bind(ipc::uds::BindError::Service("X".into()))),
        1
    );
    assert_eq!(runtime(RuntimeError::UnservedMethods(Vec::new())), 1);
    assert_eq!(runtime(RuntimeError::Exited), 70);
    assert_eq!(
        runtime(RuntimeError::DrainTimeout(Duration::from_secs(1))),
        70
    );
    assert_eq!(
        runtime(RuntimeError::LogWriter(
            std::io::ErrorKind::WouldBlock.into()
        )),
        71
    );
    assert!(![1, 2, 64].contains(&EXIT_SOFTWARE));
    assert_eq!(
        svc_runtime::config::config_path(SERVICE).to_str(),
        Some(CONFIG_PATH)
    );
}

/// A swarm on Sepolia with `CUSTODY_REQUIREMENT` groups that listens on `listen`.
pub(super) fn sepolia_swarm(
    status: Arc<dyn StatusSource>,
    listen: Vec<libp2p::Multiaddr>,
    gossip: Option<swarm::Gossip>,
    registry: &mut Registry,
) -> Swarm<SpecBehaviour<Mainnet>> {
    let network = network_config::Network::Sepolia;
    swarm::serving_swarm::<Mainnet>(
        &network_config::ChainConfig::load(network).unwrap(),
        &network.genesis().unwrap(),
        Keypair::generate_secp256k1(),
        swarm::Sources {
            status,
            metadata: swarm::fixed_metadata(CUSTODY_REQUIREMENT),
            columns: None,
            blocks: None,
            envelopes: None,
        },
        swarm::SwarmPlan {
            listen,
            idle: IDLE_CONNECTION_TIMEOUT,
            bypass: Vec::new(),
            muxer_observer: None,
            ping_interval: crate::rpc::inbound::PING_INTERVAL,
            gossip: None,
            limits: RpcLimits::default(),
        },
        gossip,
        registry,
    )
    .unwrap()
}

/// An owner of a swarm on Sepolia with no gossip, for the key of `node` with
/// `CUSTODY_REQUIREMENT` groups; its feed's receiver.
pub(super) fn sepolia_owner(
    status: Arc<dyn StatusSource>,
    node: U256,
    registry: &mut Registry,
) -> (Owner<Mainnet>, mpsc::Receiver<feed::FeedEvent>) {
    let swarm = sepolia_swarm(Arc::clone(&status), Vec::new(), None, registry);
    let (feed_tx, feed_rx) = mpsc::channel(64);
    let first = CustodySubscriptions::from_chain(&body(Vec::new(), &[[1; 4]])).unwrap();
    let owner = Owner {
        graylist: GraylistWatch::new(&swarm),
        swarm,
        calls: mpsc::channel(1).1,
        node_calls: mpsc::channel(1).1,
        connected: node::ConnectedPeers::default(),
        record: watch::channel(None).1,
        peer_metrics: PeerMetrics::register(registry),
        dialer: peers::Dialer::new(1, Vec::new(), p2p_wire::ip::NetworkMode::Public),
        feed: FeedSender::new(feed_tx, registry),
        status,
        topics: digests::DigestTopics::new(
            crate::gossip::TopicList::parse("topics = [\"beacon_block\"]\n").unwrap(),
            Duration::from_secs(1),
            first,
        ),
        metadata: swarm::fixed_metadata(CUSTODY_REQUIREMENT),
        enr: watch::channel(record::EnrValues { attnets: 0, cgc: 0 }).0,
        node,
        groups: CUSTODY_REQUIREMENT,
        fallbacks: Fallback::new(),
        banned: watch::channel(Vec::new()).0,
        faulted: mpsc::channel(1).0,
        verdicts: mpsc::unbounded_channel().1,
        peer_db: None,
        known: std::collections::HashMap::new(),
        health: std::sync::Arc::new(crate::chain_link::Health::new(Duration::from_secs(12), 32)),
        target_peers: 1,
        publishes: mpsc::channel(1).1,
        cap_hits: crate::gossip::CapHits::default(),
    };
    (owner, feed_rx)
}

/// Every subscriptions body is held to our key, not only the first: a cl-chain that starts to name
/// another key's columns, or fewer groups than before, stops the owner with a fault that a restart
/// can fix (exit 70, so systemd starts the unit again and its start checks the first body with exit
/// 2). A body equal to the first goes on, and so does one with more groups.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_body_of_another_key_stops_the_owner() {
    let id = node_id(&Keypair::generate_secp256k1()).unwrap();
    let ours = custody_columns(id, CUSTODY_REQUIREMENT).unwrap();
    let other = node_id(&Keypair::generate_secp256k1()).unwrap();
    let theirs = custody_columns(other, CUSTODY_REQUIREMENT).unwrap();
    let more = custody_columns(id, CUSTODY_REQUIREMENT * 2).unwrap();
    for (second, later, why) in [
        (ours.clone(), theirs, "set cl-chain's node_id"),
        (more, ours.clone(), "custody group count from 8 to 4"),
    ] {
        let mut registry = Registry::default();
        let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(None));
        let (owner, _feed) = sepolia_owner(status, id, &mut registry);
        let (subs, subs_rx) = mpsc::channel(4);
        let (_candidates, candidates_rx) = mpsc::channel(1);
        let (_stop, stopped) = watch::channel(false);
        for columns in [ours.clone(), second, later.clone()] {
            let body = CustodySubscriptions::from_chain(&body(columns, &[[1; 4]])).unwrap();
            subs.send(body).await.unwrap();
        }
        let driving = tokio::spawn(owner.drive(candidates_rx, subs_rx, stopped));
        let err = tokio::time::timeout(Duration::from_secs(10), driving)
            .await
            .expect("the owner stopped")
            .unwrap()
            .unwrap_err();
        assert_eq!(err.exit_code(), EXIT_SOFTWARE, "{err}");
        assert!(err.to_string().contains(why), "{err}");
        assert!(
            err.to_string().contains(&format!("{later:?}")) || later == ours,
            "names the later columns: {err}"
        );
    }
}

/// New attestation subnets and more custody groups in a body reach our MetaData with their
/// `seq_number`, and the task that keeps our ENR gets the same values. The same body again tells nobody.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_with_new_values_changes_the_metadata_and_the_enr() {
    use crate::rpc::inbound::MetaDataSource as _;
    let id = node_id(&Keypair::generate_secp256k1()).unwrap();
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(None));
    let (owner, _feed) = sepolia_owner(status, id, &mut Registry::default());
    let metadata = Arc::clone(&owner.metadata);
    let mut enr = owner.enr.subscribe();
    let (subs, subs_rx) = mpsc::channel(1);
    let (_candidates, candidates_rx) = mpsc::channel(1);
    let (stop, stopped) = watch::channel(false);
    let driving = tokio::spawn(owner.drive(candidates_rx, subs_rx, stopped));
    let body = |attnets: [u32; 2], groups, metadata_seq| {
        let body = pb::WatchSubscriptionsResponseBody {
            attnets: attnets.to_vec(),
            metadata_seq,
            ..body(custody_columns(id, groups).unwrap(), &[[1; 4]])
        };
        CustodySubscriptions::from_chain(&body).unwrap()
    };
    for (attnets, groups, seq) in [([5, 6], 4, 7), ([63, 0], 4, 8), ([63, 0], 128, 9)] {
        subs.send(body(attnets, groups, seq)).await.unwrap();
        let changed = tokio::time::timeout(Duration::from_secs(30), enr.changed());
        changed.await.expect("the ENR task was told").unwrap();
        let want = record::EnrValues {
            attnets: body(attnets, groups, seq).attnets(),
            cgc: groups,
        };
        assert_eq!(*enr.borrow_and_update(), want);
        let ours = metadata.metadata();
        assert_eq!(ours.seq_number, seq);
        assert_eq!(ours.custody_group_count, groups);
        let set = |subnet: &u32| ours.attnets.get(*subnet as usize).unwrap();
        assert!(attnets.iter().all(set) && ours.attnets.num_set_bits() == 2);
    }
    subs.send(body([63, 0], 128, 9)).await.unwrap();
    // The queue has one place: it is free once the owner took the body.
    drop(subs.reserve().await.unwrap());
    stop.send_replace(true);
    driving.await.unwrap().unwrap();
    // A new value would come before the error that the owner is gone.
    assert!(enr.changed().await.is_err(), "told the same values again");
    assert_eq!(metadata.metadata().seq_number, 9);
}

/// The owner loop dials a candidate once there is a Status, hands the peer's judged Status to
/// the ledger's feed, and at the stop says Goodbye 1 to the peer.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_dials_feeds_the_ledger_and_says_goodbye() {
    use crate::rpc::inbound::ControlEvent;
    use crate::testkit::StatusPeer;
    let peer = StatusPeer::echoing(p2p_wire::testkit::status()).await;
    let pinned = peer.pinned();
    let status: Arc<dyn StatusSource> =
        Arc::new(SharedStatus::new(Some(p2p_wire::testkit::status())));
    let mut registry = Registry::default();
    let (owner, mut feed_rx) = sepolia_owner(status, U256::ZERO, &mut registry);
    let (candidates, candidates_rx) = mpsc::channel(4);
    let (_subscriptions, subscriptions_rx) = mpsc::channel(1);
    let (stop, stopped) = watch::channel(false);
    candidates
        .send(peers::Candidate {
            peer: pinned.peer_id,
            addrs: vec![pinned.addr.clone()],
            enr: None,
        })
        .await
        .unwrap();
    let driving = tokio::spawn(owner.drive(candidates_rx, subscriptions_rx, stopped));
    let judged = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match feed_rx.recv().await {
                Some(feed::FeedEvent::Control(ControlEvent::Status {
                    peer, relevance, ..
                })) if peer == pinned.peer_id => {
                    return relevance;
                }
                Some(_) => {}
                None => panic!("the feed closed"),
            }
        }
    })
    .await
    .expect("the peer's Status reached the feed");
    assert!(judged.is_relevant(), "{judged:?}");
    assert!(!peer.requests().is_empty(), "our Status reached the peer");
    stop.send_replace(true);
    tokio::time::timeout(Duration::from_secs(10), driving)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut text = String::new();
    prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
    // The family's series come in no fixed order: one of reason 1 reads 1.
    let sent = text
        .lines()
        .filter(|l| l.starts_with("p2p_goodbye_sent_total{reason=\"1\""))
        .any(|l| l.ends_with(" 1"));
    assert!(sent, "{text}");
    assert!(
        text.contains("p2p_peers{direction=\"outbound\",transport=\"tcp\"}"),
        "{text}"
    );
}

/// The owner loop takes a column request of `ethswarm.p2p.v1`: with no peer it is answered at
/// once, not at its deadline.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_takes_the_column_requests() {
    use ethswarm_proto::common::ErrorCode;
    use ethswarm_proto::p2p as p2p_pb;
    use p2p_pb::network_service_server::NetworkService as _;
    use p2p_pb::request_data_columns_by_root_response::Frame;
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(None));
    let (mut owner, _feed) = sepolia_owner(status, U256::ZERO, &mut Registry::default());
    let sepolia = network_config::Network::Sepolia;
    let config = network_config::ChainConfig::load(sepolia).unwrap();
    let network = NetworkHello::new(BUILD, &config, sepolia.genesis().unwrap()).unwrap();
    let link = Link::network(Arc::new(network), 1).unwrap();
    let (server, calls) = network::NetworkServer::new(link.clone());
    owner.calls = calls;
    let (_candidates, candidates_rx) = mpsc::channel(1);
    let (_subscriptions, subscriptions_rx) = mpsc::channel(1);
    let (_stop, stopped) = watch::channel(false);
    tokio::spawn(owner.drive(candidates_rx, subscriptions_rx, stopped));
    let request = p2p_pb::RequestDataColumnsByRootRequest {
        target: None,
        ids: vec![p2p_pb::ColumnsIdentifier {
            block_root: vec![1; 32],
            columns: vec![3],
        }],
        hello: Some(link.local()),
    };
    let answer = server
        .request_data_columns_by_root(tonic::Request::new(request))
        .await
        .unwrap();
    let frames: Vec<_> = answer.into_inner().collect().await;
    let last = frames.last().unwrap().as_ref().unwrap().frame.clone();
    let Some(Frame::Body(body)) = last else {
        panic!("{frames:?}");
    };
    match body.item.unwrap().result.unwrap() {
        p2p_pb::response_chunk::Result::Error(e) => {
            assert_eq!(e.code, ErrorCode::ResourceUnavailable as i32, "{e:?}");
        }
        chunk => panic!("{chunk:?}"),
    }
}

/// The owner answers cl-api: our identity with the record that cl-discv5 gave, and no identity
/// before that; the peer that it dialled, with the address and the side of the connection and with
/// its record, also after the dialer forgot the candidate, or a newer one; and not the peer after it left.
#[tokio::test(flavor = "multi_thread")]
async fn the_owner_answers_the_reads_of_cl_api() {
    use crate::testkit::{record_text, StatusPeer};
    use ethswarm_proto::p2p as p2p_pb;
    use p2p_pb::network_service_server::NetworkService as _;
    let peer = StatusPeer::echoing(p2p_wire::testkit::status()).await;
    let (id, addr) = (peer.id, peer.addr.clone());
    let status: Arc<dyn StatusSource> =
        Arc::new(SharedStatus::new(Some(p2p_wire::testkit::status())));
    let (mut owner, _feed) = sepolia_owner(status, U256::ZERO, &mut Registry::default());
    let hello = ipc::testkit::devnet::devnet_hello("test");
    let link = Link::network(Arc::new(hello), 1).unwrap();
    let (server, calls) = network::NetworkServer::<Mainnet>::new(link);
    let (server, node_calls) = server.with_node_calls();
    let (record_tx, record) = watch::channel(None);
    (owner.calls, owner.node_calls, owner.record) = (calls, node_calls, record);
    let local = owner.swarm.local_peer_id().to_base58();
    let (candidates, candidates_rx) = mpsc::channel(1);
    let (_subscriptions, subscriptions_rx) = mpsc::channel(1);
    let (_stop, stopped) = watch::channel(false);
    tokio::spawn(owner.drive(candidates_rx, subscriptions_rx, stopped));

    let who = || server.get_node_identity(tonic::Request::new(p2p_pb::GetNodeIdentityRequest {}));
    assert!(who().await.is_err(), "no record yet");
    let text = record_text(&[(b"id", b"v4")]);
    let read = node::LocalRecord::read(text.clone()).unwrap();
    record_tx.send_replace(Some(read));
    let identity = who().await.unwrap().into_inner();
    assert_eq!((identity.peer_id, identity.enr), (local, text));
    let groups = identity.metadata.unwrap().custody_group_count;
    assert_eq!(groups, CUSTODY_REQUIREMENT);

    let connected = p2p_pb::PeerConnectionState::Connected as i32;
    let listed = |wanted: bool| {
        let server = server.clone();
        async move {
            let by = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                let request = tonic::Request::new(p2p_pb::ListNodePeersRequest {});
                let list = server.list_node_peers(request).await.unwrap();
                let list = list.into_inner().peers;
                if list.iter().any(|p| p.state == connected) == wanted {
                    return list;
                }
                assert!(tokio::time::Instant::now() < by, "{list:?}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    let enr = record_text(&[(b"cgc", &[4])]);
    let candidate = |peer, addr, enr: Option<&str>| peers::Candidate {
        peer,
        addrs: vec![addr],
        enr: enr.map(Arc::from),
    };
    let first = candidate(id, addr.clone(), Some(&enr));
    candidates.send(first).await.unwrap();
    let expected = p2p_pb::NodePeer {
        peer_id: id.to_base58(),
        enr,
        last_seen_p2p_address: format!("{addr}/p2p/{id}"),
        state: connected,
        direction: p2p_pb::PeerConnectionDirection::Outbound as i32,
    };
    assert_eq!(listed(true).await, std::slice::from_ref(&expected));
    // Newer candidates of its subnet take its place in the dialer. The last two sends show that the
    // owner took all the others.
    for _ in 0..peers::MAX_CANDIDATES_PER_SUBNET + 2 {
        let newer = candidate(
            PeerId::random(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            None,
        );
        candidates.send(newer).await.unwrap();
    }
    let list = listed(true).await;
    let kept: Vec<_> = list.iter().filter(|p| p.state == connected).collect();
    assert_eq!(kept, [&expected], "the record stays");
    // A newer record of the peer is shown while it is connected.
    let text = record_text(&[(b"cgc", &[8])]);
    let again = candidate(id, addr.clone(), Some(&text));
    candidates.send(again).await.unwrap();
    let by = tokio::time::Instant::now() + Duration::from_secs(30);
    while !listed(true).await.iter().any(|p| p.enr == text) {
        assert!(tokio::time::Instant::now() < by, "the newer record");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cut_off = p2p_pb::ReportPeerRequest {
        peer: Some(ethswarm_proto::common::PeerId { id: id.to_base58() }),
        delta: i32::MIN,
        reason: String::new(),
    };
    let reported = server.report_peer(tonic::Request::new(cut_off)).await;
    reported.unwrap();
    let left = listed(false).await;
    assert!(
        left.iter().all(|p| p.peer_id != expected.peer_id),
        "{left:?}"
    );
}

/// The owner bans the peer that a fatal report cuts off: the list goes to the disk and to
/// cl-discv5, the call waits for the disk, the peer is no longer a candidate, and it does not
/// become one again. A static peer is cut off and its call answered, with no ban.
#[tokio::test]
async fn the_owner_bans_a_cut_off_peer() {
    use crate::peers::bans::Bans;
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(None));
    let (mut owner, _feed) = sepolia_owner(status, U256::ZERO, &mut Registry::default());
    let key = || Keypair::generate_secp256k1().public().to_peer_id();
    let (peer, fixed) = (key(), key());
    let statics = std::collections::HashSet::from([fixed]);
    owner.swarm.behaviour_mut().bans = Bans::new(Vec::new(), statics);
    let (faulted, mut unsaved) = mpsc::channel(1);
    owner.faulted = faulted;
    let mut banned = owner.banned.subscribe();
    let candidate = |peer| peers::Candidate {
        peer,
        addrs: vec!["/ip4/203.0.113.7/tcp/9000".parse().unwrap()],
        enr: None,
    };
    owner.add_candidate(candidate(peer));

    let (fault, settled) = network::Fault::for_test(fixed);
    owner.ban(fault);
    settled.await.unwrap().unwrap();
    assert!(!banned.has_changed().unwrap() && unsaved.try_recv().is_err());

    let (fault, settled) = network::Fault::for_test(peer);
    owner.ban(fault);
    let told: Vec<_> = banned.borrow_and_update().iter().map(|b| b.peer).collect();
    assert_eq!(told, [peer]);
    assert_eq!(unsaved.try_recv().unwrap().peer, peer, "the call waits");
    assert!(settled.await.is_err(), "nobody else answered it");
    owner.add_candidate(candidate(peer));
    assert_eq!(owner.dialer.due(tokio::time::Instant::now()), []);
    let other = key();
    owner.add_candidate(candidate(other));
    let due = owner.dialer.due(tokio::time::Instant::now());
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].0, other);

    // The disk does not keep up: the call is answered, and the ban is in the list all the same.
    let (one, two) = (key(), key());
    let (fault, _waits) = network::Fault::for_test(one);
    owner.ban(fault);
    let (fault, settled) = network::Fault::for_test(two);
    owner.ban(fault);
    settled.await.unwrap().unwrap();
    assert_eq!(banned.borrow().len(), 3);
}

/// A peer that sends invalid messages crosses the graylist threshold, and the owner disconnects it
/// within two heartbeats and bans it for an hour. The peer beside it stays.
#[tokio::test(start_paused = true)]
async fn the_owner_cuts_off_an_invalid_sender() {
    use crate::peers::bans::BAN_DURATION;
    use crate::peers::scoring::{tests as scored, ScoreThresholds, Scoring, TopicParams};
    use libp2p::gossipsub::IdentTopic;
    let topic = GossipTopic::new([1; 4], GossipKind::BeaconBlock);
    let mut cfg = scored::fast_config(32, &ScoreThresholds::default());
    cfg.topics = vec![topic];
    // Mainnet's slots: a count that decays once in the test still leaves the peer graylisted.
    let params = TopicParams::gloas::<Mainnet>(12_000, crate::peers::scoring::ACTIVE_VALIDATORS);
    cfg.scoring = Scoring::new(12_000, 32, cfg.scoring.thresholds).with_topics(params);
    let (mut node, _) = scored::node(&cfg);
    let addr = scored::listen(&mut node).await;
    let known = cfg.topic_set().unwrap();
    let peer = |signs| {
        let key = Keypair::generate_secp256k1();
        let mut peer = scored::peer(key, &known, &cfg.topics, signs);
        peer.dial(addr.clone()).unwrap();
        peer
    };
    // Each message of a peer that signs is invalid.
    let (mut honest, mut liar) = (peer(false), peer(true));
    scored::join(&mut node, &mut honest).await;
    scored::join(&mut node, &mut liar).await;
    let bad = *liar.local_peer_id();

    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(None));
    let (mut owner, _feed) = sepolia_owner(status, U256::ZERO, &mut Registry::default());
    owner.graylist = GraylistWatch::new(&node);
    owner.swarm = node;
    let banned = owner.banned.subscribe();
    let (_candidates, candidates_rx) = mpsc::channel(1);
    let (_subscriptions, subscriptions_rx) = mpsc::channel(1);
    let (_stop, stopped) = watch::channel(false);
    tokio::spawn(owner.drive(candidates_rx, subscriptions_rx, stopped));

    let sent = tokio::time::Instant::now();
    for n in 0..8u8 {
        let gossip = liar.behaviour_mut();
        let ident = IdentTopic::new(topic.to_string());
        gossip.publish(ident, vec![n; 8]).unwrap();
    }
    while !matches!(
        liar.select_next_some().await,
        SwarmEvent::ConnectionClosed { .. }
    ) {}
    let took = sent.elapsed();
    assert!(took <= 2 * cfg.heartbeat_interval, "{took:?}");
    let bans = banned.borrow().clone();
    assert_eq!(bans.len(), 1, "{bans:?}");
    assert_eq!((bans[0].peer, bans[0].reason.as_str()), (bad, GRAYLISTED));
    assert!(bans[0].until >= sent + BAN_DURATION, "{bans:?}");
    let closes = async {
        while !matches!(
            honest.select_next_some().await,
            SwarmEvent::ConnectionClosed { .. }
        ) {}
    };
    let closed = tokio::time::timeout(5 * cfg.heartbeat_interval, closes).await;
    assert!(closed.is_err(), "the honest peer stays");
}

/// One check bans every graylisted peer, with the address that it is connected from, also one that
/// had another Goodbye from us. The next check finds nobody new and does not give the list again.
#[tokio::test]
async fn graylisted_peers_are_banned_with_their_address() {
    use crate::behaviour::GossipsubSlot;
    use crate::gossip::IgnoreAll;
    use crate::peers::scoring::{tests as scored, ScoreThresholds, DEFAULT_GRAYLIST_THRESHOLD};
    use crate::testkit::StatusPeer;
    use std::net::{IpAddr, Ipv4Addr};
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(None));
    let (mut owner, _feed) = sepolia_owner(status, U256::ZERO, &mut Registry::default());
    let cfg = scored::fast_config(32, &ScoreThresholds::default());
    let gossip = IgnoreAll::new(&cfg, &mut Registry::default()).unwrap();
    owner.swarm.behaviour_mut().gossipsub = GossipsubSlot::from(Some(gossip));
    let mut peers = Vec::new();
    for _ in 0..3 {
        let pinned = StatusPeer::echoing(p2p_wire::testkit::status())
            .await
            .pinned();
        owner.swarm.dial(pinned.addr).unwrap();
        peers.push(pinned.peer_id);
    }
    let connects = async {
        while !peers.iter().all(|peer| owner.swarm.is_connected(peer)) {
            owner.swarm.select_next_some().await;
        }
    };
    let connected = tokio::time::timeout(Duration::from_secs(30), connects).await;
    connected.expect("three connections");

    let candidate = |peer| peers::Candidate {
        peer,
        addrs: vec!["/ip4/203.0.113.7/tcp/9000".parse().unwrap()],
        enr: None,
    };
    owner.add_candidate(candidate(peers[1]));
    let behaviour = owner.swarm.behaviour_mut();
    behaviour.req_resp.goodbye(peers[0], GOODBYE_SHUTDOWN);
    let gossip = behaviour.gossipsub.as_mut().unwrap();
    for peer in &peers {
        assert!(gossip.set_application_score(peer, DEFAULT_GRAYLIST_THRESHOLD - 1.0));
    }
    let mut banned = owner.banned.subscribe();
    owner.cut_graylisted();
    let bans = banned.borrow_and_update().clone();
    assert_eq!(bans.len(), 3, "{bans:?}");
    for peer in &peers {
        let ban = bans.iter().find(|ban| ban.peer == *peer).unwrap();
        assert_eq!(ban.ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), "{ban:?}");
        assert_eq!(ban.reason, GRAYLISTED);
    }
    assert_eq!(owner.dialer.due(tokio::time::Instant::now()), []);

    owner.cut_graylisted();
    assert!(!banned.has_changed().unwrap());
}

/// The table of `text`.
fn asn_table(text: &str) -> Arc<AsnTable> {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), text).unwrap();
    let sha256 = <sha2::Sha256 as sha2::Digest>::digest(text).into();
    Arc::new(AsnTable::load(file.path(), &sha256).unwrap())
}

/// One AS gets a quarter of the 160 connections and of `target_peers`. A static peer is dialled past
/// that. Without a table there is no limit.
#[test]
fn the_cap_of_an_as_follows_the_settings() {
    use libp2p::core::Endpoint;
    use libp2p::swarm::{ConnectionId, NetworkBehaviour as _};
    let table = asn_table("198.51.100.0 24 64500\n");
    let fixed = PinnedPeer {
        peer_id: libp2p::PeerId::random(),
        addr: "/ip4/198.51.100.1/tcp/9000".parse().unwrap(),
    };
    let statics = [fixed.clone()];
    assert_eq!(asn_caps(None, 32, &statics).limits(), None);
    let limits = asn_caps(Some(Arc::clone(&table)), 32, &statics).limits();
    let (total, outbound) = (40, 8);
    assert_eq!(limits, Some(AsnLimits { total, outbound }));

    let mut caps = asn_caps(Some(table), 4, &statics);
    let mut dials = |n, peer| {
        let addrs = [fixed.addr.clone()];
        let id = ConnectionId::new_unchecked(n);
        caps.handle_pending_outbound_connection(id, Some(peer), &addrs, Endpoint::Dialer)
            .is_ok()
    };
    assert!(dials(1, libp2p::PeerId::random()));
    assert!(!dials(2, libp2p::PeerId::random()));
    assert!(dials(3, fixed.peer_id));
}

/// The owner dials one peer of an AS that has room for one, and passes over the others for a peer of
/// another AS. The swarm refuses a dial over the limit also when the dialer did not ask. Nothing is
/// polled here, so no dial leaves the host.
#[tokio::test]
async fn the_owner_dials_within_the_cap_of_an_as() {
    use crate::peers::ip_asn::AsnCapExceeded;
    use crate::transport::dial_opts;
    use libp2p::swarm::DialError;
    use std::collections::HashSet;
    let table = asn_table("198.51.100.0 24 64500\n203.0.113.0 24 64500\n");
    let status: Arc<dyn StatusSource> =
        Arc::new(SharedStatus::new(Some(p2p_wire::testkit::status())));
    let (mut owner, _feed) = sepolia_owner(status, U256::ZERO, &mut Registry::default());
    let limits = AsnLimits {
        total: 8,
        outbound: 1,
    };
    owner.swarm.behaviour_mut().asn = AsnCaps::new(table, limits, Default::default());
    owner.dialer = peers::Dialer::new(3, Vec::new(), p2p_wire::ip::NetworkMode::Public);
    let candidate = |addr: &str| peers::Candidate {
        peer: libp2p::PeerId::random(),
        addrs: vec![addr.parse().unwrap()],
        enr: None,
    };
    let other = candidate("/ip4/192.0.2.1/tcp/9000");
    let old = candidate("/ip4/198.51.100.1/tcp/9000");
    let new = candidate("/ip4/203.0.113.1/tcp/9000");
    for known in [&other, &old, &new] {
        owner.add_candidate(known.clone());
    }
    for _ in 0..2 {
        owner.dial();
        let dialling: HashSet<_> = owner.dialer.dialling().map(|(peer, _)| *peer).collect();
        assert_eq!(dialling, HashSet::from([other.peer, new.peer]));
    }
    let refused = owner.swarm.dial(dial_opts(old.peer, old.addrs));
    let Err(DialError::Denied { cause }) = refused else {
        panic!("{refused:?}");
    };
    let over = cause.downcast::<AsnCapExceeded>().unwrap();
    assert_eq!(over, AsnCapExceeded::Outbound(1));
}

/// As many candidates of one AS as the dialer remembers do not push out an older one of another AS.
#[tokio::test]
async fn the_candidates_of_an_as_do_not_push_out_the_others() {
    let status: Arc<dyn StatusSource> =
        Arc::new(SharedStatus::new(Some(p2p_wire::testkit::status())));
    let (mut owner, _feed) = sepolia_owner(status, U256::ZERO, &mut Registry::default());
    let limits = AsnLimits::share_of(160, 4);
    let table = asn_table("198.18.0.0 15 64500\n");
    owner.swarm.behaviour_mut().asn = AsnCaps::new(table, limits, Default::default());
    owner.dialer = peers::Dialer::new(4, Vec::new(), NetworkMode::Public);
    let candidate = |ip: [u8; 4]| peers::Candidate {
        peer: libp2p::PeerId::random(),
        addrs: vec![libp2p::Multiaddr::from(std::net::IpAddr::from(ip))
            .with(libp2p::multiaddr::Protocol::Tcp(9000))],
        enr: None,
    };
    let other = candidate([192, 0, 2, 1]);
    owner.add_candidate(other.clone());
    for n in 0..peers::MAX_CANDIDATES {
        let [high, low] = u16::try_from(n % 512).unwrap().to_be_bytes();
        owner.add_candidate(candidate([198, 18 + high, low, 1]));
    }
    owner.dial();
    let dialling: Vec<_> = owner.dialer.dialling().map(|(peer, _)| *peer).collect();
    assert_eq!(dialling.len(), 2);
    assert!(dialling.contains(&other.peer));
}

/// cl-chain's socket that is not there yet is a restart (69); a server of another user is a
/// refusal that a restart cannot fix (1).
#[tokio::test]
async fn a_cl_chain_of_another_user_is_a_failed_start() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("cl-chain.sock");
    let me = ipc::uds::Ownership::current().uid;
    let missing = ipc::uds::connect_path_waiting(&socket, me, Duration::ZERO, || {})
        .await
        .unwrap_err();
    assert_eq!(chain_unreachable(&socket, &missing).exit_code(), 69);
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(ipc::stub::serve_uds(
        listener,
        tonic::service::Routes::default(),
        std::future::pending(),
    ));
    let other = ipc::uds::connect_path_waiting(&socket, me + 1, Duration::from_secs(5), || {})
        .await
        .unwrap_err();
    assert_eq!(chain_unreachable(&socket, &other).exit_code(), 1);
}

/// The swarm's tasks that do not end within their limit after the drain are a fault a restart
/// can fix (70); tasks that end are a clean stop.
#[tokio::test]
async fn tasks_that_do_not_end_in_time_are_70() {
    let err = tasks_end(std::future::pending::<()>(), Duration::from_millis(20))
        .await
        .unwrap_err();
    assert_eq!(err.exit_code(), 70);
    assert!(tasks_end(async {}, Duration::from_secs(5)).await.is_ok());
}

/// The swarm's tasks get what the drain left of its deadline, which counts from the stop. A
/// drain that used it up leaves them [`TASKS_END`], and so does a run that ended without a stop.
#[test]
fn the_swarms_tasks_get_the_rest_of_the_drain_deadline() {
    let secs = Duration::from_secs;
    let drain = secs(60);
    for (since_the_stop, limit) in [
        (Some(secs(0)), drain),
        (Some(secs(42)), secs(18)),
        (Some(drain - TASKS_END), TASKS_END),
        (Some(drain - secs(1)), TASKS_END),
        (Some(drain + secs(1)), TASKS_END),
        (None, TASKS_END),
    ] {
        assert_eq!(
            tasks_limit(drain, since_the_stop),
            limit,
            "{since_the_stop:?}"
        );
    }
}

/// Finalized at slot 100, with no payload on the chain.
struct NoPayloads;

impl BlockSource for NoPayloads {
    fn finalized_slot(&self) -> Lookup<u64> {
        Box::pin(std::future::ready(Ok(100)))
    }

    fn blocks(&self, _: Half, _: u64, _: u64) -> Lookup<Blocks> {
        unreachable!("no block is asked for")
    }

    fn by_head(&self, _: [u8; 32], _: u64) -> Lookup<Blocks> {
        unreachable!("no block is asked for")
    }

    fn by_root(&self, _: Half, _: Vec<[u8; 32]>) -> Lookup<RootItems> {
        unreachable!("no block is asked for")
    }

    fn envelopes(&self, _: Half, start: u64, count: u64) -> Lookup<EnvelopePart> {
        let next_slot = start + count;
        Box::pin(std::future::ready(Ok(EnvelopePart {
            next_slot,
            ..Default::default()
        })))
    }

    fn envelopes_by_root(&self, _: Half, roots: Vec<[u8; 32]>) -> Lookup<EnvelopeRootPart> {
        let next_index = roots.len();
        Box::pin(std::future::ready(Ok(EnvelopeRootPart {
            next_index,
            ..Default::default()
        })))
    }
}

/// The serving swarm listens for the two envelope protocols only with a source of envelopes, and
/// refuses a finalized start below the window of the envelopes. The network is at its genesis
/// here, so the window of the blocks starts at slot 0 and that of the envelopes at the Gloas fork.
/// It listens for BlocksByRange only with a source of blocks (#1858); with one, `step` 0 gets `1`.
#[tokio::test(flavor = "multi_thread")]
async fn the_swarm_serves_ranges_and_envelopes_only_from_their_source() {
    let network = network_config::Network::Sepolia;
    let config = network_config::ChainConfig::load(network).unwrap();
    let mut genesis = network.genesis().unwrap();
    genesis.genesis_time = u64::try_from(ipc::hello::system_ms() / 1000).unwrap();
    let source = || Some(Arc::new(NoPayloads) as Arc<dyn BlockSource>);
    let range = |start_slot| {
        Request::EnvelopesByRange(EnvelopesByRangeV1Request {
            start_slot,
            count: 4,
        })
    };
    let roots = || {
        let roots = vec![[7; 32].into(), [8; 32].into()];
        Request::EnvelopesByRoot(EnvelopesByRootV1Request(roots.try_into().unwrap()))
    };
    let blocks = |step| {
        Request::BlocksByRange(BlocksByRangeV2Request {
            start_slot: 0,
            count: 4,
            step,
        })
    };
    for (stored, envelopes, request, want) in [
        (None, None, blocks(1), None),
        (
            source(),
            None,
            blocks(0),
            Some(vec![ResultCode::InvalidRequest]),
        ),
        (source(), None, range(0), None),
        (source(), None, roots(), None),
        (
            source(),
            source(),
            range(0),
            Some(vec![ResultCode::ResourceUnavailable]),
        ),
        (source(), source(), range(101), Some(vec![])),
        (source(), source(), roots(), Some(vec![])),
    ] {
        let status = StatusV2 {
            earliest_available_slot: 0,
            ..p2p_wire::testkit::status()
        };
        let sources = swarm::Sources {
            status: Arc::new(SharedStatus::new(Some(status))),
            metadata: swarm::fixed_metadata(CUSTODY_REQUIREMENT),
            columns: None,
            blocks: stored,
            envelopes,
        };
        let plan = swarm::SwarmPlan {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            idle: IDLE_CONNECTION_TIMEOUT,
            bypass: Vec::new(),
            muxer_observer: None,
            ping_interval: crate::rpc::inbound::PING_INTERVAL,
            gossip: None,
            limits: RpcLimits::default(),
        };
        let key = Keypair::generate_secp256k1();
        let registry = &mut Registry::default();
        let mut ours =
            swarm::serving_swarm::<Mainnet>(&config, &genesis, key, sources, plan, None, registry)
                .unwrap();
        let contexts = Arc::new(crate::rpc::network_context_table(
            &config,
            &genesis.genesis_validators_root,
        ));
        let codec = RpcCodec::<Mainnet>::new(contexts, Deadlines::default());
        let mut peer = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                Default::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|_| crate::rpc::outbound_behaviour(request.protocol(), codec))
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(IDLE_CONNECTION_TIMEOUT))
            .build();
        let node = *ours.local_peer_id();
        let exchange = async {
            loop {
                tokio::select! {
                    event = ours.select_next_some() => {
                        if let SwarmEvent::NewListenAddr { address, .. } = event {
                            peer.dial(address).unwrap();
                        }
                    }
                    event = peer.select_next_some() => match event {
                        SwarmEvent::ConnectionEstablished { .. } => {
                            let request = RpcRequest::Valid(request.clone());
                            peer.behaviour_mut().send_request(&node, request);
                        }
                        SwarmEvent::Behaviour(Event::Message {
                            message: Message::Response { response, .. },
                            ..
                        }) => return Ok(response),
                        SwarmEvent::Behaviour(Event::OutboundFailure { error, .. }) => {
                            return Err(error)
                        }
                        _ => {}
                    },
                }
            }
        };
        let got = tokio::time::timeout(Duration::from_secs(20), exchange).await;
        let code = |chunk: ReceivedChunk<Mainnet>| match chunk.chunk {
            ResponseChunk::Error { code, .. } => code,
            ResponseChunk::Success(_) => ResultCode::Success,
        };
        match (got.expect("an end"), want) {
            (Err(OutboundFailure::UnsupportedProtocols), None) => {}
            (Ok(chunks), Some(want)) => {
                let codes: Vec<_> = chunks.into_iter().map(code).collect();
                assert_eq!(codes, want, "{request:?}");
            }
            (got, want) => panic!("{request:?}: {got:?}, not {want:?}"),
        }
    }
}

/// #1858: Identify names BlocksByRange only when the swarm has a source of blocks, so a peer does
/// not choose a node without one for its range sync. BlocksByHead is named with and without it.
#[tokio::test(flavor = "multi_thread")]
async fn identify_names_blocks_by_range_only_with_a_source() {
    use libp2p::identify;
    for (blocks, listed) in [
        (None, false),
        (Some(Arc::new(NoPayloads) as Arc<dyn BlockSource>), true),
    ] {
        let sources = swarm::Sources {
            status: Arc::new(SharedStatus::new(None)),
            metadata: swarm::fixed_metadata(CUSTODY_REQUIREMENT),
            columns: None,
            blocks,
            envelopes: None,
        };
        let plan = swarm::SwarmPlan {
            listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
            idle: IDLE_CONNECTION_TIMEOUT,
            bypass: Vec::new(),
            muxer_observer: None,
            ping_interval: crate::rpc::inbound::PING_INTERVAL,
            gossip: None,
            limits: RpcLimits::default(),
        };
        let mut ours = swarm::serving_swarm::<Minimal>(
            &kurtosis_config(),
            &DEVNET_GENESIS,
            Keypair::generate_secp256k1(),
            sources,
            plan,
            None,
            &mut Registry::default(),
        )
        .unwrap();
        let mut peer = libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                Default::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .unwrap()
            .with_behaviour(|key| {
                let version = crate::behaviour::IDENTIFY_PROTOCOL_VERSION.to_owned();
                identify::Behaviour::new(identify::Config::new(version, key.public()))
            })
            .unwrap()
            .with_swarm_config(|c| c.with_idle_connection_timeout(IDLE_CONNECTION_TIMEOUT))
            .build();
        let told = async {
            loop {
                tokio::select! {
                    event = ours.select_next_some() => {
                        if let SwarmEvent::NewListenAddr { address, .. } = event {
                            peer.dial(address).unwrap();
                        }
                    }
                    event = peer.select_next_some() => {
                        if let SwarmEvent::Behaviour(identify::Event::Received { info, .. }) = event {
                            return info.protocols;
                        }
                    }
                }
            }
        };
        let told = tokio::time::timeout(Duration::from_secs(20), told).await;
        let told: Vec<String> = told.unwrap().iter().map(ToString::to_string).collect();
        let names = |id: &str| told.iter().any(|p| p == id);
        assert_eq!(
            names("/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy"),
            listed,
            "{told:?}"
        );
        assert!(
            names("/eth2/beacon_chain/req/beacon_blocks_by_head/1/ssz_snappy"),
            "{told:?}"
        );
    }
}

fn grace_status() -> StatusV2 {
    StatusV2 {
        fork_digest: [1, 2, 3, 4],
        finalized_root: [7; 32].into(),
        finalized_epoch: 1,
        head_root: [8; 32].into(),
        head_slot: 32,
        earliest_available_slot: 0,
    }
}

/// After the grace ends, inbound req/resp keeps only Status and Ping. When chain.v1
/// recovers, the owner must serve the full req/resp set again.
#[tokio::test]
async fn grace_restores_full_req_resp_when_chain_v1_recovers() {
    tokio::time::pause();
    let mut registry = Registry::default();
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(Some(grace_status())));
    let id = node_id(&Keypair::generate_secp256k1()).unwrap();
    let (mut owner, _feed) = sepolia_owner(status, id, &mut registry);

    owner.health.missed_deadline();
    owner.apply_grace();
    assert!(
        !owner.swarm.behaviour().req_resp.status_ping_only(),
        "During the grace, req/resp must still serve more than Status and Ping."
    );

    tokio::time::advance(owner.health.grace() + owner.health.slot()).await;
    owner.apply_grace();
    assert!(
        owner.swarm.behaviour().req_resp.status_ping_only(),
        "After the grace, req/resp must keep only Status and Ping."
    );

    owner.health.recovered();
    owner.apply_grace();
    assert!(
        !owner.swarm.behaviour().req_resp.status_ping_only(),
        "After chain.v1 recovers, req/resp must serve the full set again."
    );
}

/// After the grace ends, the owner must not dial above the minimum peer count. A later
/// dial toward `target_peers` would reconnect the peers that the trim just cut.
#[tokio::test]
async fn grace_does_not_dial_above_the_minimum_peer_count() {
    tokio::time::pause();
    let mut registry = Registry::default();
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(Some(grace_status())));
    let id = node_id(&Keypair::generate_secp256k1()).unwrap();
    let (mut owner, _feed) = sepolia_owner(status, id, &mut registry);
    owner.target_peers = 12;
    owner.dialer = peers::Dialer::new(12, Vec::new(), p2p_wire::ip::NetworkMode::Devnet);
    owner
        .swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    for i in 0..12 {
        owner.dialer.add(peers::Candidate {
            peer: libp2p::PeerId::random(),
            addrs: vec![format!("/ip4/127.0.0.1/tcp/{}", 9100 + i).parse().unwrap()],
            enr: None,
        });
    }

    owner.dial();
    let before = owner.dialer.dialling().count();
    assert!(
        before > crate::chain_link::MIN_PEERS,
        "Without the grace, the owner must dial more than the minimum peer count."
    );

    let mut registry = Registry::default();
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(Some(grace_status())));
    let id = node_id(&Keypair::generate_secp256k1()).unwrap();
    let (mut owner, _feed) = sepolia_owner(status, id, &mut registry);
    owner.target_peers = 12;
    owner.dialer = peers::Dialer::new(12, Vec::new(), p2p_wire::ip::NetworkMode::Devnet);
    owner
        .swarm
        .listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap())
        .unwrap();
    for i in 0..12 {
        owner.dialer.add(peers::Candidate {
            peer: libp2p::PeerId::random(),
            addrs: vec![format!("/ip4/127.0.0.1/tcp/{}", 9200 + i).parse().unwrap()],
            enr: None,
        });
    }

    owner.health.missed_deadline();
    tokio::time::advance(owner.health.grace() + owner.health.slot()).await;
    owner.apply_grace();
    owner.dial();
    let after = owner.dialer.dialling().count();
    assert!(
        after <= crate::chain_link::MIN_PEERS,
        "After the grace, the owner must not dial above the minimum peer count."
    );

    owner.health.recovered();
    owner.dial();
    let recovered = owner.dialer.dialling().count();
    assert!(
        recovered > crate::chain_link::MIN_PEERS,
        "After chain.v1 recovers, the owner must dial toward the configured peer count again."
    );
}
