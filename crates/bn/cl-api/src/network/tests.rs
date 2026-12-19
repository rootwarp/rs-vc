use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::testing::{node_peer, peer_id_text, wire_identity, WITHIN};
use pb::{PeerConnectionDirection as Side, PeerConnectionState as State};
use tokio::sync::Semaphore;

/// `text` made `len` bytes long by `x`s after `at` bytes.
fn padded(text: &str, at: usize, len: usize) -> String {
    let (head, tail) = text.split_at(at);
    format!("{head}{}{tail}", "x".repeat(len - text.len()))
}

#[test]
fn a_peer_id_is_a_known_multihash_in_base58() {
    let id = |code: u8, n: u8, digest: usize| {
        let bytes = [vec![code, n], vec![0xff; digest]].concat();
        bs58::encode(bytes).into_string()
    };
    for good in [
        "QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N".to_owned(),
        peer_id_text(1),
        id(0x12, 32, 32),
        id(0x00, 42, 42),
        // libp2p takes a SHA-256 digest of any length.
        id(0x12, 44, 44),
    ] {
        assert!(is_peer_id(&good), "{good}");
    }
    for bad in [
        String::new(),
        "localhost".to_owned(),
        "1".to_owned(),
        "0OIl".to_owned(),
        id(0x12, 32, 31),
        id(0x12, 32, 33),
        id(0x00, 43, 43),
        id(0x13, 32, 32),
        // 90 characters.
        id(0x12, 64, 64),
        "1".repeat(MAX_PEER_ID_LEN + 1),
        "1".repeat(1 << 20),
    ] {
        assert!(!is_peer_id(&bad), "{bad:.80}");
    }
}

/// Each limit of `GetNodeIdentityResponse` in `network.proto`: an answer at the limit passes, and
/// one past it is refused, whatever cl-p2p promises.
#[test]
fn an_identity_past_a_limit_is_refused() {
    type Change = Box<dyn Fn(&mut pb::GetNodeIdentityResponse)>;
    let id = wire_identity().peer_id;
    let at = format!("/ip4/10.0.0.1/tcp/9000/p2p/{id}");
    let enr = wire_identity().enr;
    let metadata = |change: fn(&mut pb::NodeMetaData)| -> Change {
        Box::new(move |wire| change(wire.metadata.as_mut().unwrap()))
    };
    let p2p = |texts: Vec<String>| -> Change {
        Box::new(move |wire| wire.p2p_addresses.clone_from(&texts))
    };
    let discovery = |texts: Vec<String>| -> Change {
        Box::new(move |wire| wire.discovery_addresses.clone_from(&texts))
    };
    let record = |text: String| -> Change { Box::new(move |wire| wire.enr.clone_from(&text)) };
    let good: Vec<(&str, Change)> = vec![
        ("as it is", Box::new(|_| {})),
        ("32 addresses", p2p(vec![at.clone(); 32])),
        ("2 addresses", discovery(vec![at.clone(); 2])),
        ("no address", discovery(Vec::new())),
        ("512 bytes", p2p(vec![padded(&at, 5, 512)])),
        ("a record of 512 bytes", record(padded(&enr, 4, 512))),
        ("all syncnets", metadata(|m| m.syncnets = vec![0x0f])),
    ];
    for (name, change) in good {
        let mut wire = wire_identity();
        change(&mut wire);
        assert!(Identity::read(wire).is_ok(), "{name}");
    }
    let bad: Vec<(&str, Change)> = vec![
        ("no peer ID", Box::new(|wire| wire.peer_id.clear())),
        // Its addresses are the ones of the bad ID, so only the ID is wrong.
        ("a bad ID", {
            Box::new(|wire| {
                wire.peer_id = "<b>".into();
                wire.p2p_addresses = vec!["/ip4/10.0.0.1/tcp/9000/p2p/<b>".into()];
                wire.discovery_addresses.clear();
            })
        }),
        ("33 addresses", p2p(vec![at.clone(); 33])),
        ("3 addresses", discovery(vec![at.clone(); 3])),
        ("513 bytes", p2p(vec![padded(&at, 5, 513)])),
        ("513 bytes", discovery(vec![padded(&at, 5, 513)])),
        ("no address text", p2p(vec![String::new()])),
        ("only an ID", p2p(vec![format!("/p2p/{id}")])),
        ("no ID", p2p(vec!["/ip4/10.0.0.1/tcp/9000".into()])),
        ("a control character", p2p(vec![padded("/\n", 1, 2) + &at])),
        (
            "another ID",
            p2p(vec![format!("/ip4/10.0.0.1/tcp/1/p2p/{}", peer_id_text(9))]),
        ),
        ("no record", record(String::new())),
        ("an empty record", record("enr:".into())),
        ("another text", record("<script>".into())),
        ("not base64url", record("enr:a+b/c=".into())),
        ("a record of 513 bytes", record(padded(&enr, 4, 513))),
        ("no metadata", Box::new(|wire| wire.metadata = None)),
        ("7 bytes", metadata(|m| m.attnets.truncate(7))),
        ("9 bytes", metadata(|m| m.attnets.push(0))),
        ("no syncnets", metadata(|m| m.syncnets.clear())),
        ("2 bytes", metadata(|m| m.syncnets.push(0))),
        ("a fifth subnet", metadata(|m| m.syncnets = vec![0x10])),
    ];
    for (name, change) in bad {
        let mut wire = wire_identity();
        change(&mut wire);
        assert!(Identity::read(wire).is_err(), "{name}");
    }
}

/// Each limit of `ListNodePeersResponse`: one bad peer refuses the list. A state or a direction
/// that this version does not know leaves out its peer only.
#[test]
fn a_peer_list_past_a_limit_is_refused() {
    type Change = Box<dyn Fn(&mut pb::NodePeer)>;
    let read = |peers| read_peers(pb::ListNodePeersResponse { peers });
    let one = |n| node_peer(n, State::Connected, Side::Inbound);
    let many = |n: u16| (0..n).map(one).collect::<Vec<_>>();
    assert_eq!(read(many(256)).unwrap().len(), 256);
    assert!(read(many(257)).is_err());
    let bad: Vec<(&str, Change)> = vec![
        ("no ID", Box::new(|p| p.peer_id.clear())),
        ("a bad ID", {
            Box::new(|p| {
                p.peer_id = "<b>".into();
                p.last_seen_p2p_address = "/ip4/10.0.0.1/tcp/9000/p2p/<b>".into();
            })
        }),
        (
            "another ID",
            Box::new(|p| p.peer_id = node_peer(9, State::Connected, Side::Inbound).peer_id),
        ),
        ("no address", Box::new(|p| p.last_seen_p2p_address.clear())),
        (
            "513 bytes",
            Box::new(|p| p.last_seen_p2p_address = padded(&p.last_seen_p2p_address, 5, 513)),
        ),
        ("a bad record", Box::new(|p| p.enr = "enr:<".into())),
        ("a record of 513 bytes", {
            Box::new(|p| p.enr = padded("enr:a", 4, 513))
        }),
        ("no state", Box::new(|p| p.state = 0)),
        ("no direction", Box::new(|p| p.direction = 0)),
    ];
    for (name, change) in bad {
        let mut peers = many(3);
        change(&mut peers[1]);
        assert!(read(peers).is_err(), "{name}");
    }
    let mut peers = many(4);
    (peers[0].state, peers[1].direction) = (5, 3);
    peers[2].enr = String::new();
    peers[2].last_seen_p2p_address = padded(&peers[2].last_seen_p2p_address, 5, 512);
    let got = read(peers).unwrap();
    let ids: Vec<_> = got.iter().map(|peer| peer.peer_id.clone()).collect();
    assert_eq!(ids, [peer_id_text(2), peer_id_text(3)]);
    assert_eq!(got[0].enr, None);
}

/// A network whose peer list call waits for a permit, and the calls so far.
fn gated() -> (NodeNetwork, Arc<Semaphore>, Arc<AtomicUsize>) {
    let (gate, calls) = (Arc::new(Semaphore::new(0)), Arc::new(AtomicUsize::new(0)));
    let (open, count) = (Arc::clone(&gate), Arc::clone(&calls));
    let peers = move || {
        count.fetch_add(1, Ordering::SeqCst);
        let open = Arc::clone(&open);
        async move {
            open.acquire().await.unwrap().forget();
            Ok(pb::ListNodePeersResponse {
                peers: vec![node_peer(1, State::Connected, Side::Inbound)],
            })
        }
    };
    let identity = || async { Err(tonic::Status::unavailable("not asked")) };
    (NodeNetwork::calling(identity, peers), gate, calls)
}

/// A flood of requests is one call, while it runs and for [`KEEP`] after its answer. Clients that
/// go away do not cause a second one.
#[tokio::test(start_paused = true)]
async fn a_flood_of_requests_is_one_call() {
    let (network, gate, calls) = gated();
    let ask = |n: usize| {
        let ask = |_| {
            let network = network.clone();
            tokio::spawn(async move { network.peers().await })
        };
        (0..n).map(ask).collect::<Vec<_>>()
    };
    let gone = ask(100);
    tokio::task::yield_now().await;
    gone.iter().for_each(tokio::task::JoinHandle::abort);
    let waiting = ask(500);
    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    gate.add_permits(1);
    for request in waiting {
        assert_eq!(request.await.unwrap().unwrap().len(), 1);
    }
    tokio::time::advance(KEEP - Duration::from_millis(1)).await;
    for request in ask(500) {
        assert!(request.await.unwrap().is_ok());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "the answer is kept");
    tokio::time::advance(Duration::from_millis(1)).await;
    gate.add_permits(1);
    assert!(network.peers().await.is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 2, "and then it is too old");
}

/// A call without an answer ends after [`CALL_TIMEOUT`] for every request, and the failure is kept
/// too: cl-p2p gets no call for each request while it is in trouble.
#[tokio::test(start_paused = true)]
async fn a_slow_call_is_unavailable_and_not_repeated_at_once() {
    let (network, gate, calls) = gated();
    let start = Instant::now();
    assert_eq!(network.peers().await, Err(P2P_DOWN));
    assert_eq!(start.elapsed(), CALL_TIMEOUT);
    for _ in 0..100 {
        assert_eq!(network.peers().await, Err(P2P_DOWN));
    }
    assert_eq!(start.elapsed(), CALL_TIMEOUT, "at once");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(KEEP).await;
    gate.add_permits(1);
    assert!(network.peers().await.is_ok(), "cl-p2p answers again");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// A failure that goes on is one WARN for each method and then one each [`WARN_EVERY`], however
/// often it is asked. Another cause is said at once, and so is the end of the failure.
#[tokio::test(start_paused = true)]
async fn a_failure_that_goes_on_is_not_logged_at_each_call() {
    let (log, _logged) = crate::testing::Log::start();
    let cause = Arc::new(std::sync::Mutex::new(Some("refused")));
    let now = Arc::clone(&cause);
    let identity = move || {
        let cause = *now.lock().unwrap();
        async move { cause.map_or(Ok(wire_identity()), |why| Err(tonic::Status::unknown(why))) }
    };
    let peers = || async { Err(tonic::Status::unavailable("no peers")) };
    let network = NodeNetwork::calling(identity, peers);
    // Asks for `seconds`, with one call in each.
    let ask = |seconds: u64| {
        let network = network.clone();
        async move {
            for _ in 0..seconds {
                let _ = network.identity().await;
                tokio::time::advance(KEEP).await;
            }
        }
    };
    let warnings = |why| log.lines(why).iter().filter(|l| l.contains("WARN")).count();

    ask(WARN_EVERY.as_secs()).await;
    assert_eq!(warnings("refused"), 1, "in the first hour");
    // Not a whole hour: the other cause below must not come when a line is due anyway.
    ask(10).await;
    assert_eq!(warnings("refused"), 2, "in the second one");
    assert!(log.lines("refused")[0].contains("GetNodeIdentity"));
    let _ = network.peers().await;
    assert_eq!(
        warnings("no peers"),
        1,
        "the other method has its own state"
    );

    *cause.lock().unwrap() = Some("down");
    ask(10).await;
    assert_eq!(warnings("down"), 1, "another cause");
    assert!(log.lines("again").is_empty());
    *cause.lock().unwrap() = None;
    ask(10).await;
    assert_eq!(log.lines("again").len(), 1, "the end of the failure");
    *cause.lock().unwrap() = Some("down");
    ask(10).await;
    assert_eq!(warnings("down"), 2, "a new failure");
}

/// A call that panics does not stop the route: its requests are refused, and the next one calls
/// again.
#[tokio::test]
async fn a_call_that_panics_is_not_the_last_one() {
    let calls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&calls);
    let identity = move || {
        let first = count.fetch_add(1, Ordering::SeqCst) == 0;
        async move {
            assert!(!first, "the first call panics");
            Ok(wire_identity())
        }
    };
    let peers = || async { Err(tonic::Status::unavailable("not asked")) };
    let network = NodeNetwork::calling(identity, peers);
    let within = |read| tokio::time::timeout(WITHIN, read);
    assert_eq!(within(network.identity()).await.unwrap(), Err(P2P_DOWN));
    assert!(within(network.identity()).await.unwrap().is_ok());
    assert_eq!(network.peers().await, Err(P2P_DOWN));
    assert_eq!(NodeNetwork::absent().peers().await, Err(P2P_ABSENT));
    assert_eq!(NodeNetwork::absent().identity().await, Err(P2P_ABSENT));
}
