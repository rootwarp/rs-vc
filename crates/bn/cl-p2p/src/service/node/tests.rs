#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::m2a_session::PinnedPeer;
use crate::service::network::NetworkServer;
use crate::service::peers::{Candidate, MAX_CANDIDATES_PER_SUBNET};
use crate::service::swarm::fixed_metadata;
use crate::testkit::record_text;
use ethswarm_proto::common::ErrorCode;
use ipc::acl::AclTables;
use ipc::ContractError;
use libp2p::identity::Keypair;
use p2p_wire::ip::NetworkMode;
use pb::network_service_server::NetworkService as _;
use prost::Message as _;
use prost_types::field_descriptor_proto::{Label, Type};
use prost_types::{DescriptorProto, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet};
use serde_json::Value;
use std::time::Duration;

/// The Beacon API's schemas of the two routes, at the pinned commit.
fn api(schema: &str) -> Value {
    let text = include_str!("../../../tests/fixtures/beacon-apis-01e99a6-node.json");
    let fixture: Value = serde_json::from_str(text).unwrap();
    fixture["schemas"][schema].clone()
}

fn p2p_proto() -> FileDescriptorProto {
    let set = FileDescriptorSet::decode(ethswarm_proto::FILE_DESCRIPTOR_SET).unwrap();
    let mut files = set.file.into_iter();
    files.find(|f| f.package() == "ethswarm.p2p.v1").unwrap()
}

/// Fields by name, each with its type: `repeated ` for a list, then the scalar, the message or
/// the enum.
type Fields = BTreeSet<(String, String)>;

fn fields(message: &DescriptorProto) -> Fields {
    let field = |f: &FieldDescriptorProto| {
        let list = if f.label() == Label::Repeated {
            "repeated "
        } else {
            ""
        };
        let of = match f.r#type() {
            Type::Message | Type::Enum => f.type_name().rsplit('.').next().unwrap(),
            scalar => scalar.as_str_name(),
        };
        (f.name().to_owned(), format!("{list}{of}"))
    };
    message.field.iter().map(field).collect()
}

/// The type in `p2p.v1` for a property of the API: `null` is the empty string.
fn expected_type(property: &Value) -> String {
    if property["type"] == "array" {
        return format!("repeated {}", expected_type(&property["items"]));
    }
    let of = property["oneOf"].as_array().map_or(property, |of| {
        of.iter().find(|of| of["type"] != "null").unwrap()
    });
    match of["$ref"].as_str().unwrap() {
        "PeerId" | "ENR" | "Multiaddr" => "TYPE_STRING",
        "Uint64" => "TYPE_UINT64",
        "Bitvector" => "TYPE_BYTES",
        "MetaData" => "NodeMetaData",
        of => ENUMS.iter().find(|(name, _)| *name == of).unwrap().0,
    }
    .to_owned()
}

/// The fields of `message`, and those that the API's `schema` needs.
fn both(message: &str, schema: &str) -> (Fields, Fields) {
    let proto = p2p_proto();
    let message = proto.message_type.iter().find(|m| m.name() == message);
    let schema = api(schema);
    let properties = schema["properties"].as_object().unwrap();
    let theirs = properties.iter();
    let theirs = theirs.map(|(name, property)| (name.clone(), expected_type(property)));
    (fields(message.unwrap()), theirs.collect())
}

/// Each message of the answers, with the API's schema of it.
const MAPPED: [(&str, &str); 3] = [
    ("GetNodeIdentityResponse", "NetworkIdentity"),
    ("NodeMetaData", "MetaData"),
    ("NodePeer", "Peer"),
];

/// The enums of `NodePeer`, with the prefix of their values and the API's schema.
const ENUMS: [(&str, &str); 2] = [
    ("PeerConnectionState", "PEER_CONNECTION_STATE_"),
    ("PeerConnectionDirection", "PEER_CONNECTION_DIRECTION_"),
];

fn enum_values(name: &str, prefix: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let proto = p2p_proto();
    let found = proto.enum_type.iter().find(|e| e.name() == name).unwrap();
    let ours = found.value.iter().filter(|v| v.number() != 0);
    let ours = ours.map(|v| v.name().strip_prefix(prefix).unwrap().to_lowercase());
    let schema = api(name);
    let theirs = schema["enum"].as_array().unwrap().iter();
    (
        ours.collect(),
        theirs.map(|v| v.as_str().unwrap().to_owned()).collect(),
    )
}

/// Each field of the API's `node/identity` and `node/peers` has a source field of the same name
/// and of its type.
#[test]
fn identity_fields_cover_api() {
    for (message, schema) in MAPPED {
        let (ours, theirs) = both(message, schema);
        assert!(!theirs.is_empty(), "{schema}");
        let missing: Vec<_> = theirs.difference(&ours).collect();
        assert!(missing.is_empty(), "{message} has no {missing:?}");
    }
    for (name, prefix) in ENUMS {
        let (ours, theirs) = enum_values(name, prefix);
        let missing: Vec<_> = theirs.difference(&ours).collect();
        assert!(missing.is_empty(), "{name} has no {missing:?}");
    }
}

/// No field of the answers is without a field of the API, so none can carry key material, a score
/// or a Status. The list itself has the peers only: `meta.count` is its length.
#[test]
fn no_extra_fields() {
    for (message, schema) in MAPPED {
        let (ours, theirs) = both(message, schema);
        let extra: Vec<_> = ours.difference(&theirs).collect();
        assert!(extra.is_empty(), "{message} has {extra:?}");
    }
    for (name, prefix) in ENUMS {
        let (ours, theirs) = enum_values(name, prefix);
        let extra: Vec<_> = ours.difference(&theirs).collect();
        assert!(extra.is_empty(), "{name} has {extra:?}");
    }
    let proto = p2p_proto();
    let named = |name: &str| {
        let mut messages = proto.message_type.iter();
        messages.find(|m| m.name() == name).unwrap().clone()
    };
    assert_eq!(
        fields(&named("ListNodePeersResponse")),
        [("peers".to_owned(), "repeated NodePeer".to_owned())].into()
    );
    // Each message or enum that an answer holds is one that the checks above cover.
    let covered: Vec<&str> = MAPPED.iter().chain(&ENUMS).map(|(name, _)| *name).collect();
    for answer in ["GetNodeIdentityResponse", "ListNodePeersResponse"] {
        for message in [named(answer), named("NodePeer"), named("NodeMetaData")] {
            for field in message.field.iter().filter(|f| !f.type_name().is_empty()) {
                let of = field.type_name().rsplit('.').next().unwrap();
                assert!(covered.contains(&of), "{}: {of}", field.name());
            }
        }
    }
}

fn addr(text: &str) -> Multiaddr {
    text.parse().unwrap()
}

fn record(pairs: &[(&[u8], &[u8])]) -> Result<Vec<String>, EnrError> {
    let record = LocalRecord::read(record_text(pairs))?;
    Ok(record.discovery.iter().map(ToString::to_string).collect())
}

/// The discovery addresses are the UDP addresses of the record: one port for both IP versions
/// without `udp6`, and no address without an IP or a port.
#[test]
fn the_discovery_addresses_are_the_record_s() {
    let (v4, v6) = ([203, 0, 113, 7], [0x20; 16]);
    let v6_text = std::net::Ipv6Addr::from(v6);
    let (udp, udp6) = (9000u16.to_be_bytes(), 9001u16.to_be_bytes());
    assert_eq!(
        record(&[
            (b"ip", &v4),
            (b"ip6", &v6),
            (b"udp", &udp),
            (b"udp6", &udp6)
        ])
        .unwrap(),
        [
            "/ip4/203.0.113.7/udp/9000".to_owned(),
            format!("/ip6/{v6_text}/udp/9001")
        ]
    );
    assert_eq!(
        record(&[(b"ip6", &v6), (b"udp", &udp)]).unwrap(),
        [format!("/ip6/{v6_text}/udp/9000")]
    );
    assert_eq!(
        record(&[(b"ip", &v4), (b"udp", &[53])]).unwrap(),
        ["/ip4/203.0.113.7/udp/53"]
    );
    for none in [
        &[(&b"udp"[..], &udp[..])][..],
        &[(b"ip", &v4)],
        &[(b"ip", &v4), (b"udp", &[0, 0])],
        &[(b"ip", &v4), (b"udp", &[1, 2, 3])],
        &[(b"ip", &v4[..3]), (b"udp", &udp)],
    ] {
        assert!(record(none).unwrap().is_empty(), "{none:?}");
    }
    assert_eq!(
        LocalRecord::read("enr:".repeat(200)),
        Err(EnrError::TextTooLong(800))
    );
    assert_eq!(LocalRecord::read(String::new()), Err(EnrError::Text));
}

/// The identity is our peer ID, the record as it is, each listen address once and at most
/// [`MAX_P2P_ADDRESSES`], and our MetaData. An address that is too long is left out.
#[test]
fn the_identity_is_ours_and_bounded() {
    use crate::rpc::inbound::MetaDataSource as _;
    let local = Keypair::generate_secp256k1().public().to_peer_id();
    let text = record_text(&[(b"ip", &[203, 0, 113, 7]), (b"udp", &[0x23, 0x28])]);
    let mut metadata = fixed_metadata(4).metadata();
    metadata.seq_number = 7;
    metadata.attnets.set(9, true).unwrap();
    metadata.syncnets.set(1, true).unwrap();
    let listeners = [
        addr("/ip4/10.0.0.1/tcp/9000"),
        addr("/ip4/10.0.0.1/tcp/9000"),
        addr(&format!("/ip4/10.0.0.1/udp/9001/quic-v1/p2p/{local}")),
    ];
    let identity = |listeners: &[Multiaddr]| {
        let identity = Identity {
            local,
            record: LocalRecord::read(text.clone()).unwrap(),
            listeners: listeners.to_vec(),
            metadata: metadata.clone(),
        };
        identity.answer()
    };
    let expected = pb::GetNodeIdentityResponse {
        peer_id: local.to_string(),
        enr: text.clone(),
        p2p_addresses: vec![
            format!("/ip4/10.0.0.1/tcp/9000/p2p/{local}"),
            format!("/ip4/10.0.0.1/udp/9001/quic-v1/p2p/{local}"),
        ],
        discovery_addresses: vec![format!("/ip4/203.0.113.7/udp/9000/p2p/{local}")],
        metadata: Some(pb::NodeMetaData {
            seq_number: 7,
            attnets: vec![0, 2, 0, 0, 0, 0, 0, 0],
            syncnets: vec![2],
            custody_group_count: 4,
        }),
    };
    assert_eq!(identity(&listeners), expected);
    assert_eq!(identity(&[long_address(local, 1)]).p2p_addresses, [""; 0]);

    let many: Vec<_> = (1..=MAX_P2P_ADDRESSES + 1)
        .map(|n| addr(&format!("/ip4/10.0.0.{n}/tcp/9000")))
        .collect();
    assert_eq!(identity(&many).p2p_addresses.len(), MAX_P2P_ADDRESSES);
}

/// An address whose text with `/p2p/<peer>` is `over` bytes longer than [`MAX_ADDRESS_LEN`].
fn long_address(peer: PeerId, over: usize) -> Multiaddr {
    let rest = format!("/dns4//tcp/9000/p2p/{peer}").len();
    let name = "a".repeat(MAX_ADDRESS_LEN + over - rest);
    Multiaddr::empty()
        .with(Protocol::Dns4(name.into()))
        .with(Protocol::Tcp(9000))
}

/// A peer whose address has the longest text is in the list, and one with a longer text is not.
/// The longest ID of a key, 42 bytes, is in its bound. The longest [`PeerId`], a SHA-256 multihash
/// with a digest of 64 bytes, is not, and the peer is not in the list.
#[test]
fn the_texts_of_a_peer_are_bounded() {
    let multihash = |code, len: u8| {
        let digest = vec![0xff; len.into()];
        PeerId::from_bytes(&[vec![code, len], digest].concat())
    };
    let id = multihash(0x00, 42).unwrap();
    assert!(multihash(0x00, 43).is_err());
    let answer_of = |id, address| {
        let mut connected = ConnectedPeers::default();
        connected.opened(id, address, Direction::Inbound, None);
        listed(&connected, &no_dials())
    };
    let at = || addr("/ip4/10.0.0.1/tcp/9000");
    let longest = multihash(0x12, 64).unwrap();
    assert_eq!(longest.to_base58().len(), 90);
    assert_eq!(answer_of(longest, at()), []);
    assert_eq!(answer_of(multihash(0x12, 32).unwrap(), at()).len(), 1);
    let answer = |over| answer_of(id, long_address(id, over));
    let [peer] = &answer(0)[..] else {
        panic!("the longest address");
    };
    assert_eq!(peer.last_seen_p2p_address.len(), MAX_ADDRESS_LEN);
    assert_eq!(peer.peer_id.len(), 60);
    assert_eq!(answer(1), []);
}

fn no_dials() -> Dialer {
    Dialer::new(1, Vec::new(), NetworkMode::Devnet)
}

/// The peers in the answer to `ListNodePeers`.
fn listed(connected: &ConnectedPeers, dialer: &Dialer) -> Vec<pb::NodePeer> {
    let peers = peers(connected, dialer).into_iter();
    peers.filter_map(Peer::answer).collect()
}

/// A connected peer keeps the record of its candidate when newer candidates of its subnet take
/// the place of the candidate. A record that comes after the connection opened is shown too.
#[test]
fn a_connected_peer_keeps_its_record_after_an_eviction() {
    // Only a public network limits the candidates of a subnet.
    let mut dialer = Dialer::new(1, Vec::new(), NetworkMode::Public);
    let text = record_text(&[(b"id", b"v4")]);
    let known = candidate("/ip4/8.8.8.1/tcp/9000", Some(&text));
    let (peer, at) = (known.peer, known.addrs[0].clone());
    dialer.add(known);
    let mut connected = ConnectedPeers::default();
    let enr = dialer.enr(&peer).cloned();
    connected.opened(peer, at, Direction::Outbound, enr);
    for n in 2..=MAX_CANDIDATES_PER_SUBNET + 1 {
        dialer.add(candidate(&format!("/ip4/8.8.8.{n}/tcp/9000"), None));
    }
    assert_eq!(dialer.enr(&peer), None, "evicted");
    assert_eq!(listed(&connected, &dialer)[0].enr, text);

    let later = record_text(&[(b"cgc", &[8])]);
    connected.learned(&peer, &later.as_str().into());
    connected.learned(&PeerId::random(), &text.as_str().into());
    let list = listed(&connected, &dialer);
    assert_eq!((list.len(), &list[0].enr), (1, &later));
}

fn candidate(at: &str, enr: Option<&str>) -> Candidate {
    Candidate {
        peer: Keypair::generate_secp256k1().public().to_peer_id(),
        addrs: vec![addr(at)],
        enr: enr.map(Arc::from),
    }
}

/// A connected peer has its address, its side and the record of its candidate, or none. A peer
/// that we dial is connecting, and once only when it dialled us first. A peer that left is gone.
#[test]
fn the_peers_are_the_connected_and_the_dialled_ones() {
    use pb::{PeerConnectionDirection as Side, PeerConnectionState as State};
    let mut dialer = Dialer::new(8, Vec::new(), NetworkMode::Devnet);
    let enr = record_text(&[(b"id", b"v4")]);
    let known = candidate("/ip4/10.0.0.1/tcp/9000", Some(&enr));
    let coming = candidate("/ip4/10.0.0.2/tcp/9000", None);
    let both = candidate("/ip4/10.0.0.3/tcp/9000", None);
    for candidate in [&known, &coming, &both] {
        dialer.add(candidate.clone());
    }
    assert_eq!(dialer.due(tokio::time::Instant::now()).len(), 3);
    let mut connected = ConnectedPeers::default();
    dialer.connected(known.peer, true);
    let at = known.addrs[0].clone();
    connected.opened(known.peer, at, Direction::Outbound, known.enr.clone());
    let from = addr("/ip4/10.0.0.3/tcp/40000");
    connected.opened(both.peer, from.clone(), Direction::Inbound, None);
    let gone = candidate("/ip4/10.0.0.4/tcp/9000", None);
    connected.opened(gone.peer, gone.addrs[0].clone(), Direction::Inbound, None);
    connected.closed(&gone.peer);

    let peer = |id: PeerId, enr: &str, at: &Multiaddr, state: State, side: Side| pb::NodePeer {
        peer_id: id.to_string(),
        enr: enr.to_owned(),
        last_seen_p2p_address: format!("{at}/p2p/{id}"),
        state: state as i32,
        direction: side as i32,
    };
    let at = &known.addrs[0];
    let mut up = [
        (
            known.peer,
            peer(known.peer, &enr, at, State::Connected, Side::Outbound),
        ),
        (
            both.peer,
            peer(both.peer, "", &from, State::Connected, Side::Inbound),
        ),
    ];
    up.sort_by_key(|(id, _)| *id);
    let [(_, first), (_, second)] = up;
    let at = &coming.addrs[0];
    let third = peer(coming.peer, "", at, State::Connecting, Side::Outbound);
    assert_eq!(listed(&connected, &dialer), [first, second, third]);
}

/// The list stops at its bound, and the connected peers come first.
#[test]
fn the_peer_list_is_bounded() {
    let at = addr("/ip4/10.0.0.1/tcp/9000");
    let pinned = |_| PinnedPeer {
        peer_id: PeerId::random(),
        addr: at.clone(),
    };
    let statics = (0..MAX_NODE_PEERS).map(pinned).collect();
    let mut dialer = Dialer::new(1, statics, NetworkMode::Devnet);
    dialer.due(tokio::time::Instant::now());
    let mut connected = ConnectedPeers::default();
    let count = |list: &[pb::NodePeer], state: pb::PeerConnectionState| {
        list.iter().filter(|p| p.state == state as i32).count()
    };
    connected.opened(PeerId::random(), at.clone(), Direction::Inbound, None);
    let list = listed(&connected, &dialer);
    assert_eq!(list.len(), MAX_NODE_PEERS);
    assert_eq!(count(&list, pb::PeerConnectionState::Connected), 1);
    for _ in 0..MAX_NODE_PEERS {
        connected.opened(PeerId::random(), at.clone(), Direction::Inbound, None);
    }
    let list = listed(&connected, &dialer);
    assert_eq!(
        count(&list, pb::PeerConnectionState::Connected),
        MAX_NODE_PEERS
    );
    assert_eq!(list.len(), MAX_NODE_PEERS);
}

/// Only the UID of cl-api may have the two methods. The other methods are not cl-api's concern.
#[test]
fn only_cl_api_may_have_the_node_methods() {
    const LIST: &str = "/ethswarm.p2p.v1.NetworkService/ListPeers";
    let callers = BTreeMap::from([("cl-api".to_owned(), 995), ("cl-sync".to_owned(), 994)]);
    let check = |callers: &BTreeMap<String, u32>, grants: &[(&str, &[&str])]| {
        let methods = grants.iter().map(|(method, names)| {
            let names = names.iter().map(|n| (*n).to_owned()).collect();
            ((*method).to_owned(), names)
        });
        let tables = AclTables {
            callers: callers.clone(),
            methods: methods.collect(),
        };
        let acl = MethodAcl::from_tables("cl-p2p", &tables).unwrap();
        check_acl(&acl, callers)
    };
    assert_eq!(check(&callers, &[(LIST, &["cl-sync"])]), Ok(()));
    for method in NODE_METHODS {
        let granted: [(&str, &[&str]); 2] = [(method, &["cl-api"]), (LIST, &["cl-sync"])];
        assert_eq!(check(&callers, &granted), Ok(()));
        for names in [&["cl-sync"][..], &["cl-api", "cl-sync"]] {
            let refused = check(&callers, &[(method, names)]).unwrap_err();
            assert!(refused.contains(method), "{refused}");
            assert!(refused.contains("not UID 994"), "{refused}");
        }
        // The UID is the one of cl-api, but a second caller has it too.
        let shared = BTreeMap::from([("cl-api".to_owned(), 994), ("cl-sync".to_owned(), 994)]);
        for names in [&["cl-sync"][..], &["cl-api"]] {
            let refused = check(&shared, &[(method, names)]).unwrap_err();
            assert!(refused.contains("[callers] cl-sync"), "{refused}");
        }
        let no_api = BTreeMap::from([("cl-sync".to_owned(), 994)]);
        assert!(check(&no_api, &[(method, &["cl-sync"])]).is_err());
    }
}

fn link() -> ipc::Link {
    let hello = ipc::testkit::devnet::devnet_hello("test");
    ipc::Link::network(std::sync::Arc::new(hello), 1).unwrap()
}

fn code(status: &tonic::Status) -> ErrorCode {
    ContractError::from_status(status).code()
}

/// The reads of cl-api have a queue of their own: a full one refuses the next read at once and
/// takes no place of cl-chain and cl-sync. An owner that stopped, and no record yet, are
/// `RESOURCE_UNAVAILABLE`.
#[tokio::test]
async fn the_node_reads_have_their_own_queue() {
    let (server, mut calls) = NetworkServer::<consensus_types::Minimal>::new(link());
    let (server, mut reads) = server.with_node_calls();
    let ask = || tonic::Request::new(pb::ListNodePeersRequest {});
    let who = || tonic::Request::new(pb::GetNodeIdentityRequest {});
    let waiting: Vec<_> = (0..NODE_QUEUE)
        .map(|_| {
            let server = server.clone();
            tokio::spawn(async move { server.list_node_peers(ask()).await })
        })
        .collect();
    while reads.len() < NODE_QUEUE {
        tokio::task::yield_now().await;
    }
    let at_once = Duration::from_secs(10);
    let refused = tokio::time::timeout(at_once, server.list_node_peers(ask())).await;
    let refused = refused.expect("not queued").unwrap_err();
    assert_eq!(code(&refused), ErrorCode::Overloaded);
    let refused = server.get_node_identity(who()).await.unwrap_err();
    assert_eq!(code(&refused), ErrorCode::Overloaded);
    assert!(calls.try_recv().is_err(), "a place of the other callers");
    for task in waiting {
        let Some(NodeCall::Peers(reply)) = reads.recv().await else {
            panic!("a peer list");
        };
        let mut one = ConnectedPeers::default();
        let at = addr("/ip4/10.0.0.1/tcp/9000");
        one.opened(PeerId::random(), at, Direction::Inbound, None);
        reply.send(peers(&one, &no_dials())).unwrap();
        assert_eq!(task.await.unwrap().unwrap().into_inner().peers.len(), 1);
    }
    let asking = {
        let server = server.clone();
        tokio::spawn(async move { server.get_node_identity(who()).await })
    };
    let Some(NodeCall::Identity(reply)) = reads.recv().await else {
        panic!("an identity");
    };
    reply.send(None).unwrap();
    let refused = asking.await.unwrap().unwrap_err();
    assert_eq!(code(&refused), ErrorCode::ResourceUnavailable);
    assert!(refused.message().contains("cl-discv5"), "{refused:?}");
    drop(reads);
    let refused = server.list_node_peers(ask()).await.unwrap_err();
    assert_eq!(code(&refused), ErrorCode::ResourceUnavailable);
}
