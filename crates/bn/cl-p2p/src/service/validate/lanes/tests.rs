#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The lanes against a cl-chain that names its verdicts, and the swarm of the service with them.

use super::super::tests::{eventually, link, net, serve, Answer, FakeChain};
use super::*;
use crate::custody::CustodySubscriptions;
use crate::gossip::tests::Neighbour;
use crate::gossip::{Handled, TopicList};
use crate::rpc::inbound::SharedStatus;
use crate::rpc::limits::largest_column_sidecar;
use crate::service::tests::{body, sepolia_owner, sepolia_swarm};
use crate::service::{digests, swarm};
use consensus_types::caps::NetworkCaps;
use consensus_types::primitives::U256;
use consensus_types::{Mainnet, Minimal};
use ethswarm_proto::common::Verdict as V;
use ipc::hello::NetworkHello;
use libp2p::futures::StreamExt;
use libp2p::swarm::SwarmEvent;
use p2p_wire::testkit as wire;
use pb::gossip_service_server::GossipServiceServer;
use ssz::Encode;
use std::sync::atomic::{AtomicUsize, Ordering};

const WAIT: Duration = Duration::from_secs(30);

fn captured(digest: [u8; 4], kind: GossipKind, source: PeerId, data: Vec<u8>) -> Captured {
    Captured {
        recv_mono: Instant::now(),
        recv_wall: std::time::SystemTime::now(),
        topic: GossipTopic::new(digest, kind).to_string(),
        message_id: data.iter().rev().take(20).copied().collect(),
        source,
        data,
    }
}

/// A ticket whose verdict goes to `verdicts`.
pub(in crate::service::validate) fn ticket(verdicts: mpsc::UnboundedSender<Judged>) -> Ticket {
    let source = PeerId::random();
    Ticket {
        id: MessageId(vec![1; 20]),
        topic: GossipTopic::new([0; 4], GossipKind::BeaconBlock),
        source,
        received: Instant::now(),
        verdict: V::Ignore,
        verdicts,
        place: Room::new(Lane::Blocks.limits()).take(source, 1).unwrap(),
    }
}

/// The lanes to a cl-chain that answers as `answer`, and the digest of the messages of slot 24.
struct Running {
    judging: Judging,
    digest: [u8; 4],
    registry: Registry,
    /// Our side of the link.
    link: Link,
    /// The streams that cl-chain got.
    streams: Arc<AtomicUsize>,
    _stop: watch::Sender<bool>,
    _dir: tempfile::TempDir,
}

impl Running {
    /// With each lane open.
    async fn start(answer: Answer, limits: HandOffLimits) -> Self {
        let running = Self::opening(answer, limits).await;
        let open = |lane: Lane| format!("p2p_gossip_stream_open{{lane=\"{}\"}} 1", lane.name());
        eventually(|| {
            let text = running.metrics();
            Lane::ALL.into_iter().all(|lane| text.contains(&open(lane)))
        })
        .await;
        running
    }

    async fn opening(answer: Answer, limits: HandOffLimits) -> Self {
        let net = net();
        let fake = FakeChain {
            link: link(&net),
            answer,
            streams: Arc::default(),
            columns: Arc::default(),
        };
        let (link, streams) = (link(&net), Arc::clone(&fake.streams));
        let routes = tonic::service::Routes::new(GossipServiceServer::new(fake));
        let (channel, dir) = serve(routes).await;
        let mut registry = Registry::default();
        let (stop, stopped) = watch::channel(false);
        let mut judging = start::<Minimal>(&channel, &link, || 24, limits, &mut registry, &stopped);
        judging.handler = crate::gossip::bridge::with_prefilter(
            p2p_wire::gossip::Prefilter::<Minimal>::new(
                &ipc::testkit::devnet::kurtosis_config(),
                &ipc::testkit::devnet::DEVNET_GENESIS,
            ),
            judging.handler,
        );
        Self {
            judging,
            digest: net.digest_at(3).unwrap(),
            registry,
            link,
            streams,
            _stop: stop,
            _dir: dir,
        }
    }

    fn metrics(&self) -> String {
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &self.registry).unwrap();
        text
    }

    /// Hands over a message of `kind` whose verdict at cl-chain is `last`.
    fn hand(&mut self, kind: GossipKind, last: i32) -> bool {
        let data = match kind {
            GossipKind::BeaconBlock => {
                let mut block = wire::gloas_block::<Minimal>(24);
                block.message.proposer_index = 100 + u64::try_from(last).unwrap();
                block.as_ssz_bytes()
            }
            GossipKind::ExecutionPayload => {
                wire::gloas_envelope::<Minimal>(24, Vec::new()).as_ssz_bytes()
            }
            _ => wire::single_attestation(24).as_ssz_bytes(),
        };
        let mut captured = captured(self.digest, kind, PeerId::random(), data);
        captured.message_id[0] = u8::try_from(last).unwrap();
        matches!((self.judging.handler)(captured), Handled::Later)
    }

    async fn verdict(&mut self) -> Judged {
        let next = tokio::time::timeout(WAIT, self.judging.verdicts.recv());
        next.await.expect("in time").expect("a verdict")
    }
}

fn is(judged: &Judged, want: MessageAcceptance) -> bool {
    std::mem::discriminant(&judged.acceptance) == std::mem::discriminant(&want)
}

/// Each kind goes to cl-chain as its topic, with its payload type and its subnet, and with the slot
/// that its bytes name.
#[test]
fn each_kind_names_its_topic_and_its_slot() {
    use pb::Topic as T;
    use GossipKind as K;
    use PayloadType as P;
    let block = wire::gloas_block::<Minimal>(24).as_ssz_bytes();
    let envelope = wire::gloas_envelope::<Minimal>(24, Vec::new()).as_ssz_bytes();
    let aggregate = wire::gloas_aggregate::<Minimal>(24).as_ssz_bytes();
    let vote = wire::single_attestation(24).as_ssz_bytes();
    let column = wire::gloas_sidecar::<Minimal>(24, 3).as_ssz_bytes();
    let ptc = wire::payload_attestation_message(24).as_ssz_bytes();
    let att = K::BeaconAttestation { subnet_id: 5 };
    let col = K::DataColumnSidecar { subnet_id: 3 };
    let bid = P::SignedExecutionPayloadBid;
    let rows = [
        (
            K::BeaconBlock,
            T::BeaconBlock,
            P::SignedBeaconBlock,
            0,
            Some(block),
        ),
        (
            K::ExecutionPayload,
            T::ExecutionPayload,
            P::SignedExecutionPayloadEnvelope,
            0,
            Some(envelope),
        ),
        (
            K::BeaconAggregateAndProof,
            T::BeaconAggregateAndProof,
            P::SignedAggregateAndProof,
            0,
            Some(aggregate),
        ),
        (
            att,
            T::BeaconAttestation,
            P::SingleAttestation,
            5,
            Some(vote),
        ),
        (
            col,
            T::DataColumnSidecar,
            P::DataColumnSidecar,
            3,
            Some(column),
        ),
        (
            K::PayloadAttestationMessage,
            T::PayloadAttestationMessage,
            P::PayloadAttestationMessage,
            0,
            Some(ptc),
        ),
        (K::ExecutionPayloadBid, T::ExecutionPayloadBid, bid, 0, None),
        (
            K::VoluntaryExit,
            T::VoluntaryExit,
            P::SignedVoluntaryExit,
            0,
            None,
        ),
        (
            K::ProposerSlashing,
            T::ProposerSlashing,
            P::ProposerSlashing,
            0,
            None,
        ),
        (
            K::AttesterSlashing,
            T::AttesterSlashing,
            P::AttesterSlashing,
            0,
            None,
        ),
    ];
    for (kind, topic, payload_type, subnet, ssz) in rows {
        let has_slot = ssz.is_some();
        let one = captured([7; 4], kind, PeerId::random(), ssz.unwrap_or(vec![9; 300]));
        let slot = peek_slot::<Minimal>(kind, &one.data);
        assert_eq!(slot, has_slot.then_some(24), "{kind:?}");
        let parsed = GossipTopic::parse(&one.topic).unwrap();
        let built = gossip_message(&parsed, one.clone(), 24);
        assert_eq!(
            (built.topic(), built.subnet_id),
            (topic, subnet),
            "{kind:?}"
        );
        assert_eq!(built.message_id, one.message_id);
        assert_eq!(built.propagation_source.unwrap().id, one.source.to_string());
        let payload = built.payload.unwrap();
        assert_eq!(payload.payload_type(), payload_type, "{kind:?}");
        assert_eq!((payload.slot, &payload.ssz), (24, &one.data));
        assert_eq!(payload.fork_digest, [7; 4]);
    }
    assert_eq!(peek_slot::<Minimal>(GossipKind::BeaconBlock, &[1; 3]), None);
}

/// Near a change of the digest, an object without a slot gets one of its topic's digest. With a
/// digest that no near epoch has, it gets the current slot.
#[test]
fn an_object_without_a_slot_gets_one_of_its_digest() {
    let network = ipc::testkit::devnet::devnet_hello("test");
    let link = Link::network(Arc::new(network), 1).unwrap();
    let epoch = link.slots_per_epoch();
    let at = |slot| link.fork_digest_at_slot(slot);
    let change = (1..200)
        .map(|n| n * epoch)
        .find(|slot| at(*slot).is_some() && at(slot - 1).is_some() && at(*slot) != at(slot - 1))
        .expect("the config changes its digest");
    let (old, new) = (at(change - 1).unwrap(), at(change).unwrap());
    assert_eq!(slot_of_digest(&link, new, change), change);
    assert_eq!(at(slot_of_digest(&link, old, change)), Some(old));
    assert_eq!(at(slot_of_digest(&link, new, change - 1)), Some(new));
    assert_eq!(slot_of_digest(&link, [0xee; 4], change), change);
}

/// The column room holds two slots of 128 column subnets at the largest blob count.
/// Each message comes from a different peer, so the share of one peer does not bind.
#[test]
fn the_column_room_holds_128_subnets_at_the_largest_blob_count() {
    const SUBNETS: usize = 128;
    const SLOTS: usize = 2;
    const BLOBS: u64 = 21;
    let sidecar = largest_column_sidecar::<Minimal>(&NetworkCaps::from_blob_schedule(BLOBS, &[]));
    let room = Room::new(column_room::<Minimal>(SUBNETS, BLOBS));
    let mut places = Vec::new();
    for i in 0..(SUBNETS * SLOTS) {
        let place = room.take(PeerId::random(), sidecar);
        assert!(
            place.is_some(),
            "Column {i} of {SUBNETS} subnets at {BLOBS} blobs must fit in the column room."
        );
        places.push(place);
    }
}

/// The column room follows the subnet count and the blob count. A blob count that needs more
/// than the cap gets the cap.
#[test]
fn the_column_room_follows_the_subnets_and_the_blobs_up_to_the_cap() {
    let small = column_room::<Minimal>(32, 9);
    let large = column_room::<Minimal>(128, 21);
    assert!(
        large.bytes > small.bytes,
        "128 subnets at 21 blobs need more room than 32 subnets at 9 blobs."
    );
    let capped = column_room::<Minimal>(128, 4_096);
    assert_eq!(
        capped.bytes, COLUMN_BYTES_CAP,
        "A blob count past the cap must get the cap."
    );
    assert!(
        large.bytes <= COLUMN_BYTES_CAP,
        "The room of 128 subnets at 21 blobs must stay at or under the cap."
    );
}

/// The blob limit of the test link is the largest blob count of its schedules.
#[test]
fn the_blob_limit_of_the_test_link_is_the_largest_of_its_schedules() {
    let network = net();
    let link = link(&network);
    assert_eq!(
        blob_limit(&link),
        21,
        "The test link must give the largest blob count of its schedules."
    );
}

/// One peer fills its quarter of a room and no more, and another peer still has room. One message
/// larger than the quarter fits alone. A place that drops is free again.
#[test]
fn a_peer_fills_only_its_share() {
    let limit = Size {
        messages: 8,
        bytes: 800,
    };
    let room = Room::new(limit);
    let [a, b, c] = [(); 3].map(|()| PeerId::random());
    let one = room.take(a, 10).unwrap();
    let two = room.take(a, 10).unwrap();
    assert!(room.take(a, 10).is_none(), "two of eight messages");
    let large = room.take(b, 700).unwrap();
    assert!(room.take(b, 1).is_none(), "past its bytes");
    assert!(room.take(c, 81).is_none(), "past the bytes of the room");
    drop((one, large));
    assert!(room.take(a, 10).is_some());
    drop(two);
    let held = room.held.lock().unwrap();
    assert_eq!(held.all, Size::default());
    assert!(held.peers.is_empty());
}

/// Each message gets the verdict that cl-chain gives it, and is counted by it. An unknown one is
/// IGNORE.
#[tokio::test(flavor = "multi_thread")]
async fn each_message_gets_the_verdict_of_cl_chain() {
    let now = Answer::Late(Duration::ZERO);
    let mut running = Running::start(now, HandOffLimits::default()).await;
    for (last, want) in [
        (V::Accept as i32, MessageAcceptance::Accept),
        (V::Reject as i32, MessageAcceptance::Reject),
        (V::Ignore as i32, MessageAcceptance::Ignore),
        (99, MessageAcceptance::Ignore),
    ] {
        assert!(running.hand(GossipKind::BeaconBlock, last));
        let judged = running.verdict().await;
        assert!(is(&judged, want), "{last}: {judged:?}");
        assert_eq!(
            i32::from(judged.id.0[0]),
            last,
            "the verdict of this message"
        );
    }
    let text = running.metrics();
    for count in [
        "p2p_gossip_handoff_total{lane=\"blocks\",result=\"answered\"} 4",
        "p2p_gossip_verdicts_total{lane=\"blocks\",verdict=\"accept\"} 1",
        "p2p_gossip_verdicts_total{lane=\"blocks\",verdict=\"reject\"} 1",
        "p2p_gossip_verdicts_total{lane=\"blocks\",verdict=\"ignore\"} 2",
    ] {
        assert!(text.contains(count), "{count}: {text}");
    }
}

/// A warning about cl-chain names the lane, and for a REJECT the topic.
#[tokio::test]
async fn a_warning_names_its_lane_and_its_topic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let writer = std::sync::Mutex::new(std::fs::File::create(&path).unwrap());
    let logged = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(writer)
        .finish();
    let _logged = tracing::subscriber::set_default(logged);
    let mut running = Running::start(Answer::Late(Duration::ZERO), HandOffLimits::default()).await;
    let topic = GossipTopic::new(running.digest, GossipKind::ExecutionPayload);
    let line = |what: &str| {
        let log = std::fs::read_to_string(&path).unwrap();
        log.lines().find(|l| l.contains(what)).map(str::to_owned)
    };
    for (last, what) in [
        (V::Reject, "cl-chain rejects a gossip message"),
        (V::Unspecified, "cl-chain's Validate stream failed"),
    ] {
        assert!(running.hand(topic.kind, last as i32));
        running.verdict().await;
        eventually(|| line(what).is_some()).await;
        let line = line(what).unwrap();
        assert!(line.contains("lane=\"envelopes\""), "{line}");
        let names_topic = line.contains(&format!("topic={topic}"));
        assert_eq!(names_topic, last == V::Reject, "{line}");
    }
}

/// An unspecified verdict breaks the contract: it is recorded, the message is IGNORE, and the stream
/// is opened again.
#[tokio::test(flavor = "multi_thread")]
async fn an_unspecified_verdict_fails_the_stream() {
    let limits = HandOffLimits {
        first_backoff: Duration::from_millis(10),
        ..HandOffLimits::default()
    };
    let mut running = Running::start(Answer::Late(Duration::ZERO), limits).await;
    assert_eq!(running.streams.load(Ordering::SeqCst), Lane::ALL.len());
    assert!(running.hand(GossipKind::BeaconBlock, V::Unspecified as i32));
    let judged = running.verdict().await;
    assert!(is(&judged, MessageAcceptance::Ignore), "{judged:?}");
    let streams = || running.streams.load(Ordering::SeqCst);
    eventually(|| streams() == Lane::ALL.len() + 1).await;
    assert_eq!(running.link.metrics().counts().contract_violations, 1);
    let answered = "p2p_gossip_handoff_total{lane=\"blocks\",result=\"answered\"} 0";
    assert!(running.metrics().contains(answered));
}

/// While a stream does not open, each message is IGNORE at once. After the time limit the stream is
/// opened again.
#[tokio::test(flavor = "multi_thread")]
async fn a_stream_that_does_not_open_is_ignore() {
    let mut limits = HandOffLimits {
        open_timeout: WAIT * 10,
        first_backoff: Duration::from_millis(10),
        ..HandOffLimits::default()
    };
    let mut running = Running::opening(Answer::NoStream, limits).await;
    assert!(running.hand(GossipKind::BeaconBlock, V::Accept as i32));
    let judged = running.verdict().await;
    assert!(is(&judged, MessageAcceptance::Ignore), "{judged:?}");

    limits.open_timeout = Duration::from_millis(100);
    let running = Running::opening(Answer::NoStream, limits).await;
    eventually(|| running.streams.load(Ordering::SeqCst) > 2 * Lane::ALL.len()).await;
}

/// A verdict that does not come, or comes after the deadline, is IGNORE, and a late ACCEPT does not
/// follow it.
#[tokio::test(flavor = "multi_thread")]
async fn timeout_is_ignore() {
    for answer in [Answer::Silent, Answer::Late(Duration::from_millis(300))] {
        let limits = HandOffLimits {
            deadline: Duration::from_millis(100),
            ..HandOffLimits::default()
        };
        let mut running = Running::start(answer, limits).await;
        assert!(running.hand(GossipKind::BeaconBlock, V::Accept as i32));
        let judged = running.verdict().await;
        assert!(is(&judged, MessageAcceptance::Ignore), "{judged:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(running.judging.verdicts.try_recv().is_err());
    }
}

/// Neither votes nor an envelope that wait for their verdicts hold up a block.
#[tokio::test(flavor = "multi_thread")]
async fn a_lane_that_waits_does_not_hold_up_another() {
    let limits = HandOffLimits {
        deadline: WAIT,
        ..HandOffLimits::default()
    };
    let vote = GossipKind::BeaconAttestation { subnet_id: 5 };
    for (kind, topic) in [
        (vote, pb::Topic::BeaconAttestation),
        (GossipKind::ExecutionPayload, pb::Topic::ExecutionPayload),
    ] {
        let mut running = Running::start(Answer::NotFor(topic), limits).await;
        assert!(running.hand(kind, V::Accept as i32));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(running.hand(GossipKind::BeaconBlock, V::Accept as i32));
        let judged = running.verdict().await;
        assert!(is(&judged, MessageAcceptance::Accept), "{judged:?}");
        assert!(running.judging.verdicts.try_recv().is_err(), "{kind:?}");
    }
}

/// A message past its deadline keeps its place while cl-chain can still send the late verdict.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_message_keeps_its_place_while_cl_chain_has_it() {
    let limits = HandOffLimits {
        deadline: Duration::from_millis(100),
        ..HandOffLimits::default()
    };
    let mut running = Running::start(Answer::Late(Duration::from_secs(2)), limits).await;
    assert!(running.hand(GossipKind::BeaconBlock, V::Accept as i32));
    let judged = running.verdict().await;
    assert!(is(&judged, MessageAcceptance::Ignore), "{judged:?}");
    let place = Arc::downgrade(&judged._place);
    drop(judged);
    assert!(place.upgrade().is_some(), "cl-chain has the message");
    eventually(|| place.upgrade().is_none()).await;
}

/// After a stream failed, a message is IGNORE at once, and does not wait for the next stream. The
/// verdict of the first message comes once the stream is closed, so the second one is in the wait.
#[tokio::test(flavor = "multi_thread")]
async fn no_stream_is_ignore() {
    let limits = HandOffLimits {
        deadline: WAIT * 10,
        first_backoff: WAIT * 10,
        max_backoff: WAIT * 10,
        ..HandOffLimits::default()
    };
    let mut running = Running::start(Answer::Substituted, limits).await;
    for result in ["ignored", "unsent"] {
        assert!(running.hand(GossipKind::BeaconBlock, V::Accept as i32));
        let judged = running.verdict().await;
        assert!(is(&judged, MessageAcceptance::Ignore), "{judged:?}");
        let text = running.metrics();
        for line in [
            format!("p2p_gossip_handoff_total{{lane=\"blocks\",result=\"{result}\"}} 1"),
            "p2p_gossip_stream_open{lane=\"blocks\"} 0".into(),
        ] {
            assert!(text.contains(&line), "{line}: {text}");
        }
    }
    assert_eq!(running.streams.load(Ordering::SeqCst), Lane::ALL.len());
}

/// The swarm of the service with the lanes between four peers that know only us: each block that
/// cl-chain ACCEPTs goes to the other peers, and none that it REJECTs, IGNOREs or does not answer
/// does. The peer whose block it REJECTs, and no other, gets a score below 0, and so leaves the mesh.
#[tokio::test(flavor = "multi_thread")]
async fn only_an_accepted_message_is_forwarded() {
    let sepolia = network_config::Network::Sepolia;
    let config = network_config::ChainConfig::load(sepolia).unwrap();
    let network = NetworkHello::new("test", &config, sepolia.genesis().unwrap()).unwrap();
    let slot_now = crate::service::current_slot(&network);
    let slot = slot_now();
    let link = Link::network(Arc::new(network), 1).unwrap();
    let digest = link.fork_digest_at_slot(slot).unwrap();
    let fake = FakeChain {
        link: link.clone(),
        answer: Answer::Late(Duration::ZERO),
        streams: Arc::default(),
        columns: Arc::default(),
    };
    let routes = tonic::service::Routes::new(GossipServiceServer::new(fake));
    let (channel, _dir) = serve(routes).await;
    let mut registry = Registry::default();
    let (stop, stopped) = watch::channel(false);
    // Time for a busy host, and less than gossipsub keeps a message (6 heartbeats): a late ACCEPT of the
    // block without a verdict would still forward it.
    let limits = HandOffLimits {
        deadline: Duration::from_secs(2),
        ..HandOffLimits::default()
    };
    let mut judging = start::<Mainnet>(&channel, &link, slot_now, limits, &mut registry, &stopped);
    judging.handler = crate::gossip::bridge::with_prefilter(
        p2p_wire::gossip::Prefilter::<Mainnet>::new(&config, &sepolia.genesis().unwrap()),
        judging.handler,
    );

    let status: Arc<dyn crate::rpc::inbound::StatusSource> = Arc::new(SharedStatus::new(None));
    let (mut owner, _feed) = sepolia_owner(Arc::clone(&status), U256::ZERO, &mut registry);
    let topic = GossipTopic::new(digest, GossipKind::BeaconBlock);
    let gossip = swarm::Gossip {
        topics: vec![topic],
        handler: Some(judging.handler),
        thresholds: Default::default(),
    };
    let listen = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    let mut of_swarm = Registry::default();
    owner.swarm = sepolia_swarm(status, listen, Some(gossip), &mut of_swarm);
    owner.verdicts = judging.verdicts;
    let named = CustodySubscriptions::from_chain(&body(Vec::new(), &[digest])).unwrap();
    let list = TopicList::parse("topics = [\"beacon_block\"]\n").unwrap();
    owner.topics = digests::DigestTopics::new(list, WAIT, named);
    owner.topics.start_topics();
    let center = *owner.swarm.local_peer_id();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = owner.swarm.select_next_some().await {
            break address;
        }
    };
    let (_candidates, candidates) = mpsc::channel(1);
    let (_subscriptions, subscriptions) = mpsc::channel(1);
    tokio::spawn(owner.drive(candidates, subscriptions, stopped));

    let mut peers = Vec::new();
    for _ in 0..4 {
        let peer = Neighbour::spawn_on(topic).await;
        peer.dial(addr.clone()).await;
        peer.wait_for_mesh_with(center).await;
        peers.push(peer);
    }
    let [honest, bad, others @ ..] = &peers[..] else {
        unreachable!("four peers");
    };
    let name = topic.to_string();
    let got = |peer: &Neighbour| peer.metrics().sum_matching("topic_msg_recv_counts", &name);
    let all_got = || peers.iter().map(got).collect::<Vec<_>>();
    let shows = |registry: &Registry, count: &str| {
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, registry).unwrap();
        text.lines().any(|line| line.contains(count))
    };
    let block = |index: u64| {
        let mut block = wire::gloas_block::<Mainnet>(slot);
        block.message.proposer_index = index;
        block.as_ssz_bytes()
    };

    let open = "p2p_gossip_stream_open{lane=\"blocks\"} 1";
    eventually(|| shows(&registry, open)).await;
    honest.publish(block(0)).await;
    eventually(|| all_got() == [0, 1, 1, 1]).await;

    for (index, count) in [
        (1, "verdicts_total{lane=\"blocks\",verdict=\"ignore\"} 1"),
        (2, "handoff_total{lane=\"blocks\",result=\"ignored\"} 1"),
    ] {
        honest.publish(block(index)).await;
        eventually(|| shows(&registry, count)).await;
    }
    bad.publish(block(3)).await;
    bad.wait_for_no_mesh_with(center).await;
    let below = format!("score_per_mesh_bucket{{le=\"-1000.0\",hash=\"{name}\"}} 1");
    assert!(shows(&of_swarm, &below), "one peer, one time");
    for peer in others.iter().chain([honest]) {
        peer.wait_for_mesh_with(center).await;
    }

    // The last block comes after the others had their time, and is the only one that travels.
    honest.publish(block(4)).await;
    eventually(|| others.iter().all(|peer| got(peer) >= 2)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    // The bad peer can still ask for the last block (IWANT), because its score is above the gossip
    // threshold.
    let got = all_got();
    assert!(
        matches!(got[..], [0, 1 | 2, 2, 2]),
        "only the accepted blocks: {got:?}"
    );
    stop.send_replace(true);
}

/// SSZ that does not decode is REJECT. The handler does not take it, and cl-chain does not get it.
#[tokio::test(flavor = "multi_thread")]
async fn invalid_ssz_is_reject_without_validate() {
    let mut running = Running::start(Answer::Late(Duration::ZERO), HandOffLimits::default()).await;
    let taken = (running.judging.handler)(captured(
        running.digest,
        GossipKind::BeaconBlock,
        PeerId::random(),
        vec![0xff; 8],
    ));
    assert_eq!(
        taken,
        Handled::Reject,
        "SSZ that does not decode must be REJECT."
    );
    assert!(
        running.judging.verdicts.try_recv().is_err(),
        "A message that the prefilter REJECTs must not go to cl-chain."
    );
}
