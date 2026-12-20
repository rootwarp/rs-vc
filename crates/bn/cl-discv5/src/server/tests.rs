#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::enr::{build_local_enr, quic4, CombinedKey, Enr, LocalAddr, DEFAULT_QUIC_PORT};
use crate::service::ServiceError;
use crate::subnet_query::Wanted;
use ethswarm_proto::common::ErrorCode;
use ipc::testkit::devnet::{devnet_config, devnet_hello, DEVNET_GENESIS};
use p2p_wire::enr::ForkFields;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use tokio_stream::StreamExt;

fn fork() -> ForkFields {
    ForkFields::from_schedule(&devnet_config(), &DEVNET_GENESIS.genesis_validators_root, 3).unwrap()
}

fn record(ip: Ipv4Addr, tcp: u16) -> Enr {
    on_subnets(ip, tcp, None)
}

/// [`record`] with `attnets` set to `attnets`, if any.
fn on_subnets(ip: Ipv4Addr, tcp: u16, attnets: Option<u64>) -> Enr {
    signed(&CombinedKey::generate_secp256k1(), ip, tcp, attnets)
}

fn signed(key: &CombinedKey, ip: Ipv4Addr, tcp: u16, attnets: Option<u64>) -> Enr {
    let addr = LocalAddr {
        ip,
        tcp_port: tcp,
        udp_port: 9000,
        quic_port: DEFAULT_QUIC_PORT,
    };
    let mut enr = build_local_enr(key, &fork(), 4, &addr).unwrap();
    if let Some(attnets) = attnets {
        let value = alloy_rlp::Bytes::from(attnets.to_le_bytes().to_vec());
        enr.insert("attnets", &value, key).unwrap();
    }
    enr
}

#[test]
fn base58btc_matches_its_vectors() {
    assert_eq!(base58btc(b""), "");
    assert_eq!(base58btc(b"Hello World!"), "2NEpo7TZRRrLZSi2U");
    assert_eq!(base58btc(&[0, 0, 1]), "112");
    assert_eq!(
        base58btc(b"The quick brown fox jumps over the lazy dog."),
        "USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z"
    );
}

/// A candidate is the record, its peer ID, its QUIC address then its TCP address, `cgc` and
/// `nfd`. QUIC is what cl-p2p dials first. A record with no IP is none. (devnet-probe checks
/// the peer ID against libp2p's own.)
#[test]
fn a_candidate_carries_what_cl_p2p_dials() {
    let enr = record(Ipv4Addr::new(10, 0, 0, 2), 9001);
    let c = candidate(&enr).unwrap();
    assert!(c.peer_id.starts_with("16Uiu2"), "{}", c.peer_id);
    assert_eq!(c.peer_id.len(), 53);
    assert_eq!(
        c.multiaddrs,
        ["/ip4/10.0.0.2/udp/9001/quic-v1", "/ip4/10.0.0.2/tcp/9001",]
    );
    assert_eq!(quic4(&enr), Some(DEFAULT_QUIC_PORT));
    assert_eq!(c.custody_group_count, 4);
    assert_eq!(c.next_fork_digest, fork().nfd.to_vec());
    assert_eq!(c.enr.unwrap().text, enr.to_base64());
    // No IP in the record (unspecified): nothing to dial.
    assert!(candidate(&record(Ipv4Addr::UNSPECIFIED, 9001)).is_none());
}

/// A record that names only QUIC is still a candidate, and an IPv6 `quic6` address leads.
#[test]
fn a_quic_only_record_and_quic6_are_dialable() {
    let key = CombinedKey::generate_secp256k1();
    let v4 = Enr::builder()
        .ip4(Ipv4Addr::new(10, 0, 0, 2))
        .add_value(crate::enr::QUIC_KEY, &9001_u16)
        .build(&key)
        .unwrap();
    assert_eq!(
        candidate(&v4).unwrap().multiaddrs,
        ["/ip4/10.0.0.2/udp/9001/quic-v1"]
    );
    let v6 = Enr::builder()
        .ip6("2001:db8::2".parse().unwrap())
        .tcp6(9000)
        .add_value(crate::enr::QUIC6_KEY, &9001_u16)
        .build(&key)
        .unwrap();
    assert_eq!(
        candidate(&v6).unwrap().multiaddrs,
        [
            "/ip6/2001:db8::2/udp/9001/quic-v1",
            "/ip6/2001:db8::2/tcp/9000",
        ]
    );
}

/// A fixed table and local record; a lookup finds the table, or fails while `fail` is set.
struct Fixed {
    key: CombinedKey,
    local: Mutex<Enr>,
    table: Mutex<Vec<Enr>>,
    fail: std::sync::atomic::AtomicBool,
    banned: Mutex<Vec<(NodeId, Duration)>>,
}

impl PeerSource for Fixed {
    fn local_enr(&self) -> Enr {
        self.local.lock().unwrap().clone()
    }

    fn set_attnets_and_cgc(&self, attnets: u64, cgc: Option<u64>) -> Result<bool, ServiceError> {
        let mut local = self.local.lock().unwrap();
        crate::enr::set_attnets_and_cgc(&mut local, &self.key, attnets, cgc)
            .map_err(|e| ServiceError::UpdateEnr(e.to_string()))
    }

    fn set_banned(&self, nodes: &[(NodeId, Duration)]) {
        *self.banned.lock().unwrap() = nodes.to_vec();
    }

    fn is_banned(&self, node: &NodeId) -> bool {
        self.banned.lock().unwrap().iter().any(|(id, _)| id == node)
    }

    fn table_records(&self) -> Vec<Enr> {
        self.table.lock().unwrap().clone()
    }

    fn fork_digest(&self) -> ForkDigest {
        fork().eth2.fork_digest
    }

    /// The table's records that `wanted` matches, as a lookup that finds the whole table.
    async fn find_matching(&self, wanted: Wanted, max: usize) -> Result<Vec<Enr>, ServiceError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ServiceError::Query("no session".into()));
        }
        let table = self.table.lock().unwrap().clone();
        Ok(table
            .into_iter()
            .filter(|enr| wanted.matches(enr))
            .take(max)
            .collect())
    }
}

type Served = (DiscoveryServer<Fixed>, PeerFeed, watch::Sender<bool>, Link);

fn server(table: Vec<Enr>) -> Served {
    let key = CombinedKey::generate_secp256k1();
    serve(Fixed {
        local: Mutex::new(signed(&key, Ipv4Addr::new(10, 0, 0, 1), 9000, None)),
        key,
        table: Mutex::new(table),
        fail: false.into(),
        banned: Mutex::default(),
    })
    .0
}

fn serve(source: Fixed) -> (Served, Arc<Fixed>) {
    let source = Arc::new(source);
    let link = Link::network(Arc::new(devnet_hello("cl-discv5/test")), 1).unwrap();
    let feed = PeerFeed::default();
    let (stop, stopped) = watch::channel(false);
    let server = DiscoveryServer::new(
        link.clone(),
        Arc::clone(&source),
        feed.clone(),
        stopped,
        Arc::new(|| 0),
    );
    ((server, feed, stop, link), source)
}

fn peer_of(frame: Result<pb::WatchPeersResponse, Status>) -> String {
    match frame.unwrap().frame {
        Some(pb::watch_peers_response::Frame::Body(body)) => body.candidate.unwrap().peer_id,
        other => panic!("a body, got {other:?}"),
    }
}

/// The stream: our hello, the table's records, then each reported record; it ends with
/// `UNAVAILABLE` at the stop.
#[tokio::test]
async fn watch_peers_sends_the_table_then_the_feed() {
    let known = record(Ipv4Addr::new(10, 0, 0, 3), 9000);
    let (server, feed, stop, link) = server(vec![known.clone()]);
    let mut stream = server
        .watch_peers(Request::new(pb::WatchPeersRequest {
            hello: Some(link.local()),
        }))
        .await
        .unwrap()
        .into_inner();
    match stream.next().await.unwrap().unwrap().frame {
        Some(pb::watch_peers_response::Frame::Hello(h)) => assert_ne!(h.generation, 0),
        other => panic!("first frame {other:?}"),
    }
    assert_eq!(
        peer_of(stream.next().await.unwrap()),
        peer_id_text(&known).unwrap()
    );
    let found = record(Ipv4Addr::new(10, 0, 0, 4), 9000);
    // No TCP address: not sent; the next one is.
    feed.send(record(Ipv4Addr::UNSPECIFIED, 9000));
    // Nor is a node that was banned after the feed took it.
    let banned = record(Ipv4Addr::new(10, 0, 0, 5), 9000);
    server.source.set_banned(&[(banned.node_id(), MAX_BAN)]);
    feed.send(banned);
    feed.send(found.clone());
    assert_eq!(
        peer_of(stream.next().await.unwrap()),
        peer_id_text(&found).unwrap()
    );
    stop.send_replace(true);
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().code(),
        tonic::Code::Unavailable
    );
    assert!(stream.next().await.is_none());
}

/// `UpdateEnr` sets the attestation subnets and the custody group count, once for each change, and
/// answers with the record that `GetLocalEnr` gives. Without a count the record keeps its own. A
/// request for more than that is refused and changes nothing.
#[tokio::test]
async fn update_enr_sets_the_attestation_subnets_and_the_custody_only() {
    let (server, _feed, _stop, _link) = server(Vec::new());
    let update = async |request: pb::UpdateEnrRequest| -> Result<Enr, Status> {
        let answer = server.update_enr(Request::new(request)).await?;
        let text = answer.into_inner().enr.unwrap().text;
        assert_eq!(text, server.source.local_enr().to_base64());
        Ok(text.parse().unwrap())
    };
    let values = |bits: u64, cgc| pb::UpdateEnrRequest {
        attnets: bits.to_le_bytes().to_vec(),
        cgc,
        ..Default::default()
    };
    let before = server.source.local_enr();
    for (bits, cgc, held, seq) in [
        (0b11 << 40, 4, 4, 1),
        (0b11 << 40, 4, 4, 1),
        (0b11 << 7, 4, 4, 2),
        (0b11 << 7, 128, 128, 3),
        (0b11 << 7, 128, 128, 3),
        (0b11 << 7, 0, 128, 3),
        // Both at once are one change.
        (0b11 << 20, 64, 64, 4),
    ] {
        let enr = update(values(bits, cgc)).await.unwrap();
        assert_eq!(enr.seq(), before.seq() + seq);
        let read = EnrFields::read(&enr).unwrap();
        assert_eq!(read.attnets, bits);
        assert_eq!(read.cgc, Some(held));
    }
    let held = server.source.local_enr();
    for refused in [
        pb::UpdateEnrRequest::default(),
        pb::UpdateEnrRequest {
            attnets: vec![0; 7],
            ..Default::default()
        },
        values(1, 3),
        values(1, 129),
        pb::UpdateEnrRequest {
            eth2: vec![0; 16],
            ..values(1, 4)
        },
        pb::UpdateEnrRequest {
            tcp_port: 9001,
            ..values(1, 4)
        },
    ] {
        let err = update(refused.clone()).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{refused:?}");
    }
    assert_eq!(server.source.local_enr(), held);
}

/// `SetBannedNodes` gives the source the whole list, and an empty one too. A list past a limit of
/// `discovery.proto` changes nothing.
#[tokio::test]
async fn set_banned_nodes_replaces_the_list_within_its_limits() {
    let (server, _feed, _stop, _link) = server(Vec::new());
    let set = async |nodes: Vec<pb::BannedNode>| {
        let request = Request::new(pb::SetBannedNodesRequest { nodes });
        server.set_banned_nodes(request).await.map(drop)
    };
    let held = || server.source.banned.lock().unwrap().clone();
    let node = |id: Vec<u8>, remaining_ms| pb::BannedNode {
        node_id: id,
        remaining_ms,
    };
    let day = MAX_BAN.as_millis() as u64;
    set(vec![node(vec![1; 32], 1), node(vec![2; 32], day)])
        .await
        .unwrap();
    let want = vec![
        (NodeId::new(&[1; 32]), Duration::from_millis(1)),
        (NodeId::new(&[2; 32]), MAX_BAN),
    ];
    assert_eq!(held(), want);
    for bad in [
        vec![node(vec![3; 32], 0)],
        vec![node(vec![3; 32], day + 1)],
        vec![node(vec![3; 31], 1)],
        vec![node(vec![3; 32], 1), node(Vec::new(), 1)],
        vec![node(vec![3; 32], 1); MAX_BANNED_NODES + 1],
    ] {
        let shown = format!("{} nodes, the last {:?}", bad.len(), bad.last());
        let err = set(bad).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument, "{shown}");
        assert_eq!(held(), want, "{shown}");
    }
    set(vec![node(vec![3; 32], 1); MAX_BANNED_NODES])
        .await
        .unwrap();
    assert_eq!(held().len(), MAX_BANNED_NODES);
    set(Vec::new()).await.unwrap();
    assert_eq!(held(), []);
}

/// A request of more than [`MAX_REQUEST_BYTES`] is refused before it is decoded, and the largest
/// `SetBannedNodes` of the contract is not.
#[tokio::test]
async fn an_oversized_request_is_refused() {
    let (server, _feed, _stop, link) = server(Vec::new());
    let source = Arc::clone(&server.source);
    let mut client =
        pb::discovery_service_client::DiscoveryServiceClient::new(server.into_service());
    let node = pb::BannedNode {
        node_id: vec![1; 32],
        remaining_ms: MAX_BAN.as_millis() as u64,
    };
    let nodes = vec![node; MAX_BANNED_NODES];
    client
        .set_banned_nodes(pb::SetBannedNodesRequest { nodes })
        .await
        .unwrap();
    assert_eq!(source.banned.lock().unwrap().len(), MAX_BANNED_NODES);

    // A small one gets the answer of the server: a list too long.
    for (entries, code) in [
        (65, tonic::Code::InvalidArgument),
        (MAX_REQUEST_BYTES, tonic::Code::OutOfRange),
    ] {
        let request = find(&vec![1; entries], 1, Some(link.local()));
        let refused = client.find_peers(request).await.err();
        assert_eq!(refused.map(|s| s.code()), Some(code), "{entries} entries");
    }
}

#[tokio::test]
async fn get_local_enr_and_the_hello_rule() {
    let (server, _feed, _stop, _link) = server(Vec::new());
    let enr = server
        .get_local_enr(Request::new(pb::GetLocalEnrRequest {}))
        .await
        .unwrap()
        .into_inner()
        .enr
        .unwrap();
    assert!(enr.text.starts_with("enr:"), "{}", enr.text);
    let refused = server
        .watch_peers(Request::new(pb::WatchPeersRequest { hello: None }))
        .await
        .err()
        .expect("refused");
    assert_eq!(
        ipc::ContractError::from_status(&refused).code(),
        ErrorCode::ContractViolation
    );
}

fn find(
    attnets: &[u32],
    target: u32,
    hello: Option<ethswarm_proto::common::Hello>,
) -> Request<pb::FindPeersRequest> {
    Request::new(pb::FindPeersRequest {
        attnets: attnets.to_vec(),
        target,
        hello,
        ..Default::default()
    })
}

/// A `FindPeers` answer cached for the slot does not name a node that was banned after it.
#[tokio::test]
async fn find_peers_leaves_a_banned_node_out_of_a_cached_answer() {
    let on = |last| on_subnets(Ipv4Addr::new(10, 0, 0, last), 9000, Some(0b10));
    let (banned, other) = (on(3), on(4));
    let (server, _feed, _stop, link) = server(vec![banned.clone(), other.clone()]);
    let ask = async || {
        let request = find(&[1], 16, Some(link.local()));
        let answer = server.find_peers(request).await.unwrap().into_inner();
        let mut peers: Vec<_> = answer.skip(1).map(found).collect().await;
        peers.sort();
        peers
    };
    assert_eq!(ask().await.len(), 2);
    server.source.set_banned(&[(banned.node_id(), MAX_BAN)]);
    assert_eq!(ask().await, [peer_id_text(&other).unwrap()]);
}

fn found(frame: Result<pb::FindPeersResponse, Status>) -> String {
    match frame.unwrap().frame {
        Some(pb::find_peers_response::Frame::Body(body)) => body.candidate.unwrap().peer_id,
        other => panic!("a body, got {other:?}"),
    }
}

/// Our hello, then one candidate per dialable record that serves a wanted subnet, at most
/// `target`, then the end of the stream.
#[tokio::test]
async fn find_peers_sends_the_hello_then_only_matching_candidates() {
    let on_0 = on_subnets(Ipv4Addr::new(10, 0, 0, 3), 9000, Some(1));
    let on_5 = on_subnets(Ipv4Addr::new(10, 0, 0, 4), 9000, Some(1 << 5));
    let undialable = on_subnets(Ipv4Addr::UNSPECIFIED, 9000, Some(1));
    let none = record(Ipv4Addr::new(10, 0, 0, 5), 9000);
    let (server, _feed, _stop, link) = server(vec![undialable, none, on_5, on_0.clone()]);
    let mut stream = server
        .find_peers(find(&[0], 4, Some(link.local())))
        .await
        .unwrap()
        .into_inner();
    match stream.next().await.unwrap().unwrap().frame {
        Some(pb::find_peers_response::Frame::Hello(h)) => assert_ne!(h.generation, 0),
        other => panic!("first frame {other:?}"),
    }
    assert_eq!(
        found(stream.next().await.unwrap()),
        peer_id_text(&on_0).unwrap()
    );
    assert!(stream.next().await.is_none());

    // Two match, one is wanted.
    let stream = server
        .find_peers(find(&[0, 5], 1, Some(link.local())))
        .await
        .unwrap()
        .into_inner();
    let frames: Vec<_> = stream.collect().await;
    assert_eq!(frames.len(), 2, "{frames:?}");
}

#[tokio::test]
async fn find_peers_needs_a_hello() {
    let (server, _feed, _stop, _link) = server(Vec::new());
    let refused = server
        .find_peers(find(&[0], 1, None))
        .await
        .err()
        .expect("refused");
    assert_eq!(
        ipc::ContractError::from_status(&refused).code(),
        ErrorCode::ContractViolation
    );
}

/// A malformed request is `INVALID_ARGUMENT`, another fork digest `FAILED_PRECONDITION`, both
/// before any frame.
#[tokio::test]
async fn find_peers_refuses_bad_requests() {
    let (server, _feed, _stop, link) = server(Vec::new());
    let ok = || find(&[0], 1, Some(link.local())).into_inner();
    let other = fork().eth2.fork_digest.map(|b| !b).to_vec();
    for (request, code) in [
        (
            pb::FindPeersRequest {
                attnets: vec![64],
                ..ok()
            },
            tonic::Code::InvalidArgument,
        ),
        (
            pb::FindPeersRequest {
                syncnets: vec![4],
                ..ok()
            },
            tonic::Code::InvalidArgument,
        ),
        (
            pb::FindPeersRequest {
                custody_columns: vec![128],
                ..ok()
            },
            tonic::Code::InvalidArgument,
        ),
        (
            pb::FindPeersRequest {
                attnets: vec![],
                ..ok()
            },
            tonic::Code::InvalidArgument,
        ),
        (
            pb::FindPeersRequest { target: 0, ..ok() },
            tonic::Code::InvalidArgument,
        ),
        (
            pb::FindPeersRequest {
                fork_digest: vec![1, 2, 3],
                ..ok()
            },
            tonic::Code::InvalidArgument,
        ),
        (
            pb::FindPeersRequest {
                fork_digest: other,
                ..ok()
            },
            tonic::Code::FailedPrecondition,
        ),
    ] {
        let refused = server.find_peers(Request::new(request.clone())).await.err();
        assert_eq!(refused.map(|s| s.code()), Some(code), "{request:?}");
    }
}

/// A failed lookup ends the stream with `UNAVAILABLE` after our hello, and is not cached: the
/// same request in the same slot looks up again.
#[tokio::test]
async fn find_peers_ends_unavailable_when_the_lookup_fails() {
    let on_0 = on_subnets(Ipv4Addr::new(10, 0, 0, 3), 9000, Some(1));
    let ((server, _feed, _stop, link), source) = serve(Fixed {
        key: CombinedKey::generate_secp256k1(),
        local: Mutex::new(record(Ipv4Addr::new(10, 0, 0, 1), 9000)),
        table: Mutex::new(vec![on_0.clone()]),
        fail: true.into(),
        banned: Mutex::default(),
    });
    let mut stream = server
        .find_peers(find(&[0], 1, Some(link.local())))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().frame,
        Some(pb::find_peers_response::Frame::Hello(_))
    ));
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().code(),
        tonic::Code::Unavailable
    );
    assert!(stream.next().await.is_none());

    source
        .fail
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut stream = server
        .find_peers(find(&[0], 1, Some(link.local())))
        .await
        .unwrap()
        .into_inner();
    stream.next().await.unwrap().unwrap();
    assert_eq!(
        found(stream.next().await.unwrap()),
        peer_id_text(&on_0).unwrap()
    );
}

/// At the stop, the stream sends our hello and ends with `UNAVAILABLE`.
#[tokio::test]
async fn find_peers_ends_unavailable_at_the_stop() {
    let on_0 = on_subnets(Ipv4Addr::new(10, 0, 0, 3), 9000, Some(1));
    let (server, _feed, stop, link) = server(vec![on_0]);
    stop.send_replace(true);
    let mut stream = server
        .find_peers(find(&[0], 1, Some(link.local())))
        .await
        .unwrap()
        .into_inner();
    assert!(matches!(
        stream.next().await.unwrap().unwrap().frame,
        Some(pb::find_peers_response::Frame::Hello(_))
    ));
    assert_eq!(
        stream.next().await.unwrap().unwrap_err().code(),
        tonic::Code::Unavailable
    );
    assert!(stream.next().await.is_none());
}

/// The `grpc-timeout` is 1 to 8 digits and a unit, as tonic's server reads it; none without one
/// or for one that does not parse.
#[test]
fn the_grpc_timeout_is_parsed_as_tonic_does() {
    let mut request = Request::new(());
    assert_eq!(grpc_timeout(request.metadata()), None);
    request.set_timeout(Duration::from_millis(1500));
    assert_eq!(
        grpc_timeout(request.metadata()),
        Some(Duration::from_millis(1500))
    );
    let secs = Duration::from_secs;
    for (value, want) in [
        ("2H", Some(secs(7200))),
        ("3M", Some(secs(180))),
        ("4S", Some(secs(4))),
        ("5m", Some(Duration::from_millis(5))),
        ("6u", Some(Duration::from_micros(6))),
        ("7n", Some(Duration::from_nanos(7))),
        ("99999999S", Some(secs(99_999_999))),
        ("123456789S", None),
        ("", None),
        ("S", None),
        ("5", None),
        ("5x", None),
        ("+5S", None),
        ("-5S", None),
        ("5 S", None),
    ] {
        let request = with_timeout(value);
        assert_eq!(grpc_timeout(request.metadata()), want, "{value:?}");
    }
}

fn with_timeout(value: &str) -> Request<()> {
    let mut request = Request::new(());
    request
        .metadata_mut()
        .insert("grpc-timeout", value.parse().unwrap());
    request
}

/// The deadline is the call's `grpc-timeout` from now, at most [`MAX_REQUEST_TIME`], which is
/// also that of a call without one or with one that does not parse.
#[tokio::test(start_paused = true)]
async fn the_deadline_is_the_grpc_timeout_up_to_the_limit() {
    let now = Instant::now();
    assert_eq!(MAX_REQUEST_TIME, Duration::from_secs(60));
    let none = Request::new(());
    assert_eq!(deadline(none.metadata()), now + MAX_REQUEST_TIME);
    for (value, secs) in [
        ("4S", 4),
        ("59S", 59),
        ("61S", 60),
        ("99999999H", 60),
        ("x", 60),
    ] {
        let request = with_timeout(value);
        let want = now + Duration::from_secs(secs);
        assert_eq!(deadline(request.metadata()), want, "{value:?}");
    }
}
