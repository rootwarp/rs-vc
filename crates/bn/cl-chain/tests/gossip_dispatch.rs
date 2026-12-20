#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `GossipService/Validate` of the chain core over a Unix socket: the `beacon_block`,
//! `beacon_aggregate_and_proof`, `beacon_attestation_{subnet_id}` and `payload_attestation_message`
//! topics and the three operation topics, with a fake cl-verify for the signatures. The block is
//! the slot 1 block of the pinned export, on its genesis anchor. Each test settles the fences of
//! its verdicts as cl-p2p does.

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, CoreSender, Outcome, MAX_BLOCK_CHECKS_PER_PEER};
use cl_chain::engine::client::FcuOutcome;
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink};
use cl_chain::fetch::{self, wanted_parents, ChainView, ParentFetch};
use cl_chain::gossip::{Dispatch, GossipServer, MAX_BATCH_MESSAGES};
use cl_chain::import::block::PermitAll;
use cl_chain::import::store::ImportStore;
use cl_chain::network::{chain_link, ChainNetwork};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use consensus_types::common::{
    AttestationData, BeaconBlockHeader, Checkpoint, ProposerSlashing, SignedBeaconBlockHeader,
    SignedVoluntaryExit, SingleAttestation, VoluntaryExit,
};
use consensus_types::das::{compute_subnet_for_attestation, ATTESTATION_SUBNET_COUNT};
use consensus_types::gloas::{
    AggregateAndProof, Attestation, AttesterSlashing, BeaconState, IndexedAttestation,
    PayloadAttestationData, PayloadAttestationMessage, SignedAggregateAndProof, SignedBeaconBlock,
};
use consensus_types::primitives::{Gwei, Root, ValidatorIndex};
use consensus_types::{EthSpec, Minimal};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, PeerId, Verdict};
use ethswarm_proto::engine::{ForkchoiceUpdatedResponse, PayloadStatus, PayloadStatusKind};
use ethswarm_proto::verify::{BlsSet, KeyNamespace, Signer};
use fork_choice::testing::{remove_checkpoint_state, set_latest_message};
use fork_choice::{
    get_head, get_weight, on_attestation, on_payload_attestation_message, ForkChoiceNode,
    LatestMessage, SignatureVerifier, StateProvider, Store,
};
use gossip_validation::Seen;
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::{system_ms, Generation};
use network_config::Genesis;
use pb::gossip_service_client::GossipServiceClient;
use prometheus_client::registry::Registry;
use ssz::{BitVector, Encode, ProgressiveBitList};
use state_transition::caches::CommitteeCache;
use state_transition::{BackendError, SignatureSet, StfError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use support::{
    anchored, fixture, proposer_set, Answer, FakeVerify, Fixture, HoldCore, PayloadVerified,
};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch, Barrier, Notify};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};
use tree_hash::TreeHash;

/// The slot of the block of the tests.
const SLOT: u64 = 1;
/// The time of each message: more than in production, so that a slow machine is in time.
const TIMEOUT: Duration = Duration::from_millis(1_500);

/// A chain core behind the served `GossipService`, and the open `Validate` stream of cl-p2p.
struct Served {
    net: ChainNetwork,
    block: SignedBeaconBlock<Minimal>,
    core: CoreSender<Minimal>,
    writer: JoinHandle<ChainCore<Minimal>>,
    tx: mpsc::Sender<pb::ValidateRequest>,
    rx: Streaming<pb::ValidateResponse>,
    out: Outstanding,
    /// The `Envelope.seq` of the last message.
    seq: u64,
    stop: watch::Sender<bool>,
    _server: oneshot::Sender<()>,
    _dir: tempfile::TempDir,
}

impl Served {
    /// The core of `f`. `verifier` has the calls of gossip. Those of an import are VALID at once.
    async fn new<V: BlsVerifier + 'static>(f: Fixture, verifier: Arc<V>) -> Self {
        let state = f.core.state(&f.anchor.block_root).unwrap();
        let genesis = Genesis {
            genesis_time: state.genesis_time,
            genesis_validators_root: *state.genesis_validators_root,
        };
        let net = ChainNetwork::new("cl-chain/test", f.config, genesis).unwrap();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let (core, items) = queue::<Minimal>(2 * MAX_BLOCK_CHECKS_PER_PEER);
        let imports = FakeVerify::new(Answer::Valid);
        let writer = f.core.spawn(items, imports, Handle::current()).unwrap();
        let (stop, stopped) = watch::channel(false);
        let dispatch = Dispatch::new(core.clone(), verifier, *net.config().fork_schedule())
            .with_timeout(TIMEOUT);
        let server = GossipServer::new(link.clone(), dispatch, stopped);
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("chain.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let routes = tonic::service::Routes::new(server.into_service());
        let (server, gone) = oneshot::channel::<()>();
        tokio::spawn(ipc::stub::serve_uds(listener, routes, async {
            let _ = gone.await;
        }));
        let uid = ipc::uds::Ownership::current().uid;
        let channel = ipc::uds::connect_path(&socket, uid).await.unwrap();
        let (tx, frames) = mpsc::channel(8);
        tx.send(pb::ValidateRequest::hello(link.local()))
            .await
            .unwrap();
        let mut rx = GossipServiceClient::new(channel)
            .validate(ReceiverStream::new(frames))
            .await
            .unwrap()
            .into_inner();
        let Some(pb::validate_response::Frame::Hello(hello)) =
            rx.message().await.unwrap().unwrap().frame
        else {
            panic!("the first frame is not hello");
        };
        Self {
            net,
            block: f.block,
            core,
            writer,
            tx,
            rx,
            out: Outstanding::new(Generation::from_hello(&hello).unwrap(), 4),
            seq: 0,
            stop,
            _server: server,
            _dir: dir,
        }
    }

    /// The message of `block`, received now.
    fn message(&mut self, block: &SignedBeaconBlock<Minimal>) -> pb::GossipMessage {
        let (topic, kind) = (pb::Topic::BeaconBlock, PayloadType::SignedBeaconBlock);
        self.message_of(topic, kind, block.message.slot, block.as_ssz_bytes())
    }

    /// The message of `op`, received now, under the digest of `slot`.
    fn operation(&mut self, op: &Op, slot: u64) -> pb::GossipMessage {
        let (topic, kind, ssz) = op.parts();
        self.message_of(topic, kind, slot, ssz)
    }

    /// The message of `ssz`, received now. Its message ID is its `Envelope.seq`.
    fn message_of(
        &mut self,
        topic: pb::Topic,
        payload_type: PayloadType,
        slot: u64,
        ssz: Vec<u8>,
    ) -> pb::GossipMessage {
        self.seq += 1;
        let epoch = Minimal::epoch_at_slot(slot);
        pb::GossipMessage {
            message_id: vec![u8::try_from(self.seq).unwrap(); 20],
            topic: topic as i32,
            payload: Some(Envelope {
                fork_digest: self.net.digest_at(epoch).unwrap().to_vec(),
                slot,
                ssz,
                payload_type: payload_type as i32,
                seq: self.seq,
                ..Default::default()
            }),
            received_unix_ms: u64::try_from(system_ms()).unwrap(),
            ..Default::default()
        }
    }

    async fn send(&mut self, messages: Vec<pb::GossipMessage>) {
        let (_, request) = self
            .out
            .issue(|tag| {
                let body = pb::ValidateBatch {
                    messages,
                    request_id: tag.request_id,
                    generation: tag.generation.get(),
                };
                let hashes = body.item_hashes();
                (body, hashes)
            })
            .unwrap();
        let frame = pb::ValidateRequest::body(request);
        self.tx.send(frame).await.unwrap();
    }

    /// The verdicts of the next frame, with the fences of the request.
    async fn verdicts(&mut self) -> Result<Vec<pb::GossipVerdict>, Status> {
        let frame = self.rx.message().await?.expect("a frame").frame;
        let Some(pb::validate_response::Frame::Verdicts(batch)) = frame else {
            panic!("a verdict batch, got {frame:?}");
        };
        self.out.settle_body(&batch).expect("fenced verdicts");
        Ok(batch.verdicts)
    }

    /// The verdict and the reason of `block` alone.
    async fn validate(&mut self, block: &SignedBeaconBlock<Minimal>) -> (Verdict, String) {
        let message = self.message(block);
        self.judge(message).await
    }

    /// The verdict and the reason of `message` alone.
    async fn judge(&mut self, message: pb::GossipMessage) -> (Verdict, String) {
        self.send(vec![message]).await;
        let one = self.verdicts().await.unwrap().remove(0);
        (one.verdict(), one.reason)
    }

    /// Imports `block` as sync does, so that it is the head.
    async fn imports(&self, block: SignedBeaconBlock<Minimal>) {
        let outcome = self.core.import(block).unwrap().await.unwrap().outcome;
        assert!(matches!(outcome, Outcome::Committed { .. }), "{outcome:?}");
    }

    /// Ends the stream, and gives the core after its thread stops.
    async fn into_core(self) -> ChainCore<Minimal> {
        let writer = self.writer;
        drop((self.core, self.tx, self.rx, self.stop, self._server));
        tokio::task::spawn_blocking(move || writer.join().unwrap())
            .await
            .unwrap()
    }
}

/// `true` if `seen` has the block of the tests.
fn has_block(seen: &Seen, block: &SignedBeaconBlock<Minimal>) -> bool {
    seen.has_beacon_block(block.message.slot, block.message.proposer_index)
}

/// `block` with another signature.
fn signed_again(block: &SignedBeaconBlock<Minimal>) -> SignedBeaconBlock<Minimal> {
    let mut other = block.clone();
    other.signature[95] ^= 1;
    other
}

#[tokio::test(flavor = "multi_thread")]
async fn a_valid_block_is_accepted_once() {
    let f = fixture();
    let mut set = proposer_set(f.core.state(&f.anchor.block_root).unwrap(), &f.block);
    // Gossip sends the index of the signer only.
    set.signers[0].inline_pubkey = Vec::new();
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let block = served.block.clone();
    assert_eq!(served.validate(&block).await.0, Verdict::Accept);
    assert_eq!(verify.calls(), vec![vec![set]]);
    let (verdict, why) = served.validate(&block).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("BeaconBlockAlreadySeen"), "{why}");
    assert_eq!(verify.calls().len(), 1, "a copy costs no VerifyBls call");
    let core = served.into_core().await;
    assert!(has_block(core.seen(), &block));
}

/// A cl-verify that holds its answers, VALID, until the test opens it.
struct Hold {
    called: Notify,
    open: watch::Sender<bool>,
}

impl Hold {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            called: Notify::new(),
            open: watch::Sender::new(false),
        })
    }

    async fn is_called(&self) {
        let called = tokio::time::timeout(Duration::from_secs(30), self.called.notified());
        called.await.expect("a VerifyBls call");
    }
}

impl BlsVerifier for Hold {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        self.called.notify_one();
        let _ = self.open.subscribe().wait_for(|open| *open).await;
        BlsOutcome::Valid
    }
}

/// A chain core and its dispatch, with no service before them.
struct Direct<V> {
    core: CoreSender<Minimal>,
    dispatch: Dispatch<Minimal, V>,
    writer: JoinHandle<ChainCore<Minimal>>,
}

impl<V: BlsVerifier + 'static> Direct<V> {
    /// The core of `f`, whose own VerifyBls calls go to `imports`. `verifier` has those of gossip.
    fn new<I: BlsVerifier + 'static>(f: Fixture, imports: Arc<I>, verifier: Arc<V>) -> Self {
        let (core, items) = queue::<Minimal>(4 * MAX_BLOCK_CHECKS_PER_PEER);
        let chain = f.core.with_verify_timeout(Duration::from_secs(30));
        let writer = chain.spawn(items, imports, Handle::current()).unwrap();
        let dispatch = Dispatch::new(core.clone(), verifier, *f.config.fork_schedule());
        Self {
            core,
            dispatch: dispatch.with_timeout(Duration::from_secs(20)),
            writer,
        }
    }

    /// The verdict of `block`, on a task of its own.
    fn verdict(
        &self,
        block: &SignedBeaconBlock<Minimal>,
    ) -> tokio::task::JoinHandle<(Verdict, String)> {
        self.verdict_from("", block)
    }

    /// [`Self::verdict`], where the block comes from the peer `id`.
    fn verdict_from(
        &self,
        id: &str,
        block: &SignedBeaconBlock<Minimal>,
    ) -> tokio::task::JoinHandle<(Verdict, String)> {
        let message = pb::GossipMessage {
            propagation_source: Some(PeerId { id: id.to_owned() }),
            topic: pb::Topic::BeaconBlock as i32,
            payload: Some(Envelope {
                slot: block.message.slot,
                ssz: block.as_ssz_bytes(),
                payload_type: PayloadType::SignedBeaconBlock as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let dispatch = self.dispatch.clone();
        tokio::spawn(async move { dispatch.verdict(message).await })
    }

    /// The core after the imports that gossip started, and after its thread stops.
    async fn into_core(self) -> ChainCore<Minimal> {
        drop((self.core, self.dispatch));
        let writer = self.writer;
        tokio::task::spawn_blocking(move || writer.join().unwrap())
            .await
            .unwrap()
    }
}

/// The verdict of a block comes while its import waits for cl-verify, and the block is imported.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_is_imported_after_its_accept_and_the_verdict_does_not_wait() {
    let f = fixture();
    let (block, imports) = (f.block.clone(), Hold::new());
    let direct = Direct::new(f, Arc::clone(&imports), FakeVerify::new(Answer::Valid));
    let (verdict, why) = direct.verdict(&block).await.unwrap();
    assert_eq!(verdict, Verdict::Accept, "{why}");
    imports.is_called().await;
    imports.open.send_replace(true);
    let core = direct.into_core().await;
    assert!(core.state(&block.message.tree_hash_root()).is_some());
}

/// Gossip takes a block up to 500 ms before its slot, and the import of the core does not: it waits
/// for the start of the slot.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_before_its_slot_is_imported_at_the_start_of_the_slot() {
    let mut f = fixture();
    let start = support::slot_start(&f, SLOT);
    f.core = f.core.with_clock(support::tokio_clock(start - 450));
    let (block, verify) = (f.block.clone(), FakeVerify::new(Answer::Valid));
    let direct = Direct::new(f, Arc::clone(&verify), verify);
    let (verdict, why) = direct.verdict(&block).await.unwrap();
    assert_eq!(verdict, Verdict::Accept, "{why}");
    let core = direct.into_core().await;
    assert!(core.state(&block.message.tree_hash_root()).is_some());
}

/// A block that is not ACCEPT is not imported.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_without_an_accept_is_not_imported() {
    for (answer, want) in [
        (Answer::Invalid, Verdict::Reject),
        (Answer::AtDeadline, Verdict::Ignore),
    ] {
        let f = fixture();
        let (block, imports) = (f.block.clone(), FakeVerify::new(Answer::Valid));
        let mut direct = Direct::new(f, Arc::clone(&imports), FakeVerify::new(answer));
        direct.dispatch = direct.dispatch.with_timeout(TIMEOUT);
        assert_eq!(direct.verdict(&block).await.unwrap().0, want);
        let core = direct.into_core().await;
        assert_eq!(core.seen(), &Seen::default());
        assert!(imports.calls().is_empty(), "{answer:?}: no import");
    }
}

/// With no place in the import queue a valid block is IGNORE and not ACCEPT, and `Seen` stays as it
/// was: a later copy is ACCEPT.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_with_no_place_for_its_import_is_ignored() {
    let f = fixture();
    let (block, imports, gate) = (f.block.clone(), Hold::new(), Arc::new(Gate::default()));
    let direct = Direct::new(f, Arc::clone(&imports), Arc::clone(&gate));
    let verdict = direct.verdict(&block);
    gate.is_called().await;
    // This import waits for cl-verify, so nothing leaves the queue.
    let first = direct.core.import(signed_again(&block)).unwrap();
    imports.is_called().await;
    while direct.core.import(block.clone()).is_ok() {}
    gate.open.notify_one();
    let (verdict, why) = verdict.await.unwrap();
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("queue is full"), "{why}");

    imports.open.send_replace(true);
    first.await.unwrap();
    let last = loop {
        match direct.core.import(block.clone()) {
            Ok(last) => break last,
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    };
    last.await.unwrap();
    gate.open.notify_one();
    let (verdict, why) = direct.verdict(&block).await.unwrap();
    assert_eq!(verdict, Verdict::Accept, "{why}");
}

/// `true` if `verdict` still waits, for a core that does not answer now.
async fn waits(verdict: &mut tokio::task::JoinHandle<(Verdict, String)>) -> bool {
    let time = Duration::from_millis(100);
    tokio::time::timeout(time, verdict).await.is_err()
}

/// While the core is busy, one peer has only its share of blocks in the queue, and the block
/// of another peer waits for its turn.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_past_its_share_is_ignored_and_another_peer_is_not() {
    let (hold, mut f) = (HoldCore::default(), fixture());
    let clock = hold.fixture_clock(&f);
    f.core = f.core.with_clock(clock);
    let (block, verify) = (f.block.clone(), FakeVerify::new(Answer::Valid));
    let direct = Direct::new(f, Arc::clone(&verify), verify);
    hold.hold(&direct.core).await;
    let mut of_one = tokio::task::JoinSet::new();
    for _ in 0..=MAX_BLOCK_CHECKS_PER_PEER {
        let verdict = direct.verdict_from("a", &block);
        of_one.spawn(async move { verdict.await.unwrap() });
    }
    let (verdict, why) = of_one.join_next().await.unwrap().unwrap();
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("share"), "{why}");
    let mut other = direct.verdict_from("b", &block);
    assert!(waits(&mut other).await);

    hold.release();
    let mut verdicts = vec![other.await.unwrap()];
    verdicts.extend(of_one.join_all().await);
    let accepted = verdicts.iter().filter(|(v, _)| *v == Verdict::Accept);
    assert_eq!(accepted.count(), 1, "{verdicts:?}");
    assert!(verdicts.iter().all(|(_, why)| !why.contains("share")));
}

/// A queue that is full of other messages does not refuse the commit of a valid block.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_gossip_queue_does_not_stop_a_valid_block() {
    let (hold, mut f) = (HoldCore::default(), fixture());
    let clock = hold.fixture_clock(&f);
    f.core = f.core.with_clock(clock);
    let (block, gate) = (f.block.clone(), Arc::new(Gate::default()));
    let direct = Direct::new(f, FakeVerify::new(Answer::Valid), Arc::clone(&gate));
    let mut verdict = direct.verdict(&block);
    gate.is_called().await;
    hold.hold(&direct.core).await;
    while direct.core.gossip().is_ok() {}
    gate.open.notify_one();
    assert!(waits(&mut verdict).await);
    hold.release();
    let (verdict, why) = verdict.await.unwrap();
    assert_eq!(verdict, Verdict::Accept, "{why}");
}

/// A VALID verdict of cl-verify at or after the deadline, or none: IGNORE, and `Seen` stays as it
/// was, so that a later copy of the block is ACCEPT.
#[tokio::test(flavor = "multi_thread")]
async fn late_verdict_ignores() {
    for answer in [Answer::Late, Answer::AtDeadline, Answer::Never] {
        let verify = FakeVerify::new(answer);
        let mut served = Served::new(fixture(), Arc::clone(&verify)).await;
        let block = served.block.clone();
        let (verdict, why) = served.validate(&block).await;
        assert_eq!(verdict, Verdict::Ignore, "{answer:?}: {why}");
        assert!(why.contains("no verdict by the deadline"), "{why}");
        assert_eq!(verify.calls().len(), 1, "{answer:?}");
        let core = served.into_core().await;
        assert_eq!(core.seen(), &Seen::default(), "{answer:?}");
    }
    let verify = FakeVerify::answers(vec![Answer::Late, Answer::Valid]);
    let mut served = Served::new(fixture(), verify).await;
    let block = served.block.clone();
    assert_eq!(served.validate(&block).await.0, Verdict::Ignore);
    assert_eq!(served.validate(&block).await.0, Verdict::Accept);
}

/// A cl-verify that holds its answer, VALID, until the test opens it.
#[derive(Default)]
struct Gate {
    called: Notify,
    open: Notify,
}

impl Gate {
    async fn is_called(&self) {
        let called = tokio::time::timeout(Duration::from_secs(30), self.called.notified());
        called.await.expect("a VerifyBls call");
    }
}

impl BlsVerifier for Gate {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        self.called.notify_one();
        self.open.notified().await;
        BlsOutcome::Valid
    }
}

/// The verdict is in time, but the core is busy until after the deadline. The block is
/// IGNORE at the deadline, and the core does not add its key later.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_core_ignores_and_does_not_add_the_key_later() {
    let (hold, mut f) = (HoldCore::default(), fixture());
    let clock = hold.fixture_clock(&f);
    f.core = f.core.with_clock(clock);
    let gate = Arc::new(Gate::default());
    let mut served = Served::new(f, Arc::clone(&gate)).await;
    let (block, core) = (served.block.clone(), served.core.clone());
    let busy = async {
        gate.is_called().await;
        hold.hold(&core).await;
        gate.open.notify_one();
    };
    let ((), (verdict, why)) = tokio::join!(busy, served.validate(&block));
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("chain core"), "{why}");
    hold.release();
    drop(core);
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_signature_rejects_and_the_valid_copy_is_accepted() {
    let verify = FakeVerify::answers(vec![Answer::Invalid, Answer::Valid]);
    let mut served = Served::new(fixture(), verify).await;
    let block = served.block.clone();
    let (verdict, why) = served.validate(&signed_again(&block)).await;
    assert_eq!(verdict, Verdict::Reject);
    assert_eq!(why, "gloas/beacon_block: REJECT InvalidSignature");
    assert_eq!(served.validate(&block).await.0, Verdict::Accept);
}

/// One batch with a message for each answer that needs no signature check, then the valid block. The
/// verdicts keep the order of the messages. REJECT is only for the two proofs.
#[tokio::test(flavor = "multi_thread")]
async fn each_message_gets_its_own_verdict_in_order() {
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(fixture(), Arc::clone(&verify)).await;
    let block = served.block.clone();
    let mut batch = Vec::new();
    let mut expected = Vec::new();
    let mut add = |message, verdict, why| {
        batch.push(message);
        expected.push((verdict, why));
    };
    let mut other_topic = served.message(&block);
    // execution_payload is judged. This topic still has no rule.
    other_topic.topic = pb::Topic::ExecutionPayloadBid as i32;
    add(other_topic, Verdict::Ignore, "no validation");
    let mut unknown_topic = served.message(&block);
    unknown_topic.topic = 99;
    add(unknown_topic, Verdict::Ignore, "no validation");
    let mut other_type = served.message(&block);
    envelope(&mut other_type).payload_type = PayloadType::DataColumnSidecar as i32;
    add(other_type, Verdict::Ignore, "no payload of the topic");
    // No block, but the contract layer drops it first: the digest is of no epoch.
    let mut other_digest = served.message(&block);
    envelope(&mut other_digest).fork_digest = vec![1; 4];
    envelope(&mut other_digest).ssz.truncate(200);
    add(other_digest, Verdict::Ignore, "dropped undecoded");
    // The digest is right for the slot of the envelope, which is not the slot of the block.
    let mut other_slot = served.message(&block);
    envelope(&mut other_slot).slot = SLOT + 1;
    envelope(&mut other_slot).ssz.truncate(200);
    add(other_slot, Verdict::Ignore, "the slot of its envelope");
    let mut waited = served.message(&block);
    waited.received_unix_ms -= u64::try_from(TIMEOUT.as_millis()).unwrap();
    add(waited, Verdict::Ignore, "deadline");
    let mut no_ssz = served.message(&block);
    envelope(&mut no_ssz).ssz.truncate(200);
    add(no_ssz, Verdict::Reject, "gloas/beacon_block: REJECT");
    let mut unknown_proposer = block.clone();
    unknown_proposer.message.proposer_index = u64::MAX;
    let unknown_proposer = served.message(&unknown_proposer);
    add(unknown_proposer, Verdict::Reject, "UnknownValidator");
    let valid = served.message(&block);
    add(valid, Verdict::Accept, "gloas/beacon_block: ACCEPT");
    let ids: Vec<_> = batch.iter().map(|m| m.message_id.clone()).collect();
    served.send(batch).await;
    let verdicts = served.verdicts().await.unwrap();
    assert_eq!(verdicts.len(), expected.len());
    for ((one, id), (verdict, why)) in verdicts.iter().zip(ids).zip(expected) {
        assert_eq!(one.message_id, id);
        assert_eq!(one.verdict(), verdict, "{one:?}");
        assert!(one.reason.contains(why), "{why}: {one:?}");
        assert!(one.reason.len() <= 256, "{one:?}");
    }
    assert_eq!(verify.calls().len(), 1, "only the valid block is checked");
}

fn envelope(message: &mut pb::GossipMessage) -> &mut Envelope {
    message.payload.as_mut().unwrap()
}

/// A full batch of copies: one is ACCEPT, and the others are duplicates or over the queue of the
/// core. None is REJECT.
#[tokio::test(flavor = "multi_thread")]
async fn copies_in_one_batch_are_accepted_once() {
    let mut served = Served::new(fixture(), FakeVerify::new(Answer::Valid)).await;
    let block = served.block.clone();
    let message = served.message(&block);
    let batch = (1..)
        .map(|seq| {
            let mut copy = message.clone();
            envelope(&mut copy).seq = seq;
            copy
        })
        .take(MAX_BATCH_MESSAGES)
        .collect();
    served.send(batch).await;
    let verdicts = served.verdicts().await.unwrap();
    let count = |verdict| verdicts.iter().filter(|v| v.verdict() == verdict).count();
    assert_eq!(count(Verdict::Accept), 1);
    assert_eq!(count(Verdict::Ignore), MAX_BATCH_MESSAGES - 1);
}

/// A stop while a verdict is out ends the stream, and the block is not in `Seen`.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_ends_the_stream_without_the_verdict() {
    let gate = Arc::new(Gate::default());
    let mut served = Served::new(fixture(), Arc::clone(&gate)).await;
    let block = served.block.clone();
    let message = served.message(&block);
    served.send(vec![message]).await;
    gate.is_called().await;
    served.stop.send_replace(true);
    let status = served.verdicts().await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable);
    gate.open.notify_one();
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
}

/// The EL's answer INVALID_BLOCK_HASH to a forkchoiceUpdated: an EL contradiction.
struct Contradicts;

impl ForkchoiceSink for Contradicts {
    fn send(&self, _: ForkchoiceArgs) {}

    fn take_outcome(&self) -> Option<FcuOutcome> {
        let status = PayloadStatus {
            status: PayloadStatusKind::InvalidBlockHash as i32,
            ..Default::default()
        };
        Some(FcuOutcome {
            seq: 1,
            args: ForkchoiceArgs {
                head_block_hash: Default::default(),
                safe_block_hash: Default::default(),
                finalized_block_hash: Default::default(),
                custody_columns: Default::default(),
            },
            response: ForkchoiceUpdatedResponse {
                status: Some(status),
                ..Default::default()
            },
        })
    }

    fn halt(&self) {}
}

/// After an EL contradiction the core gives no gossip verdict. A block on a payload that is not
/// verified is IGNORE too, only after its signature.
#[tokio::test(flavor = "multi_thread")]
async fn a_core_that_cannot_judge_ignores() {
    let verify = FakeVerify::new(Answer::Valid);
    let mut f = fixture();
    f.core = f.core.with_forkchoice_sink(Contradicts, Default::default());
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let block = served.block.clone();
    let (verdict, why) = served.validate(&block).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("the EL contradicted itself"), "{why}");
    assert_eq!(verify.calls().len(), 0);

    let mut served = Served::new(anchored(), Arc::clone(&verify)).await;
    let (verdict, why) = served.validate(&block).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("ParentPayloadNotVerified"), "{why}");
    assert_eq!(verify.calls().len(), 1);
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
}

/// A block on a payload that is not verified is IGNORE, and the parent fetch asks its sender for it. One
/// without a VALID signature starts no lookup. The import of the fetch says that the payload is missing.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_that_needs_the_payload_of_its_parent_is_asked_for() {
    let (mut f, imports) = (anchored(), FakeVerify::new(Answer::Valid));
    f.core = f.core.with_payload_gate(PermitAll);
    let (block, schedule) = (f.block.clone(), *f.config.fork_schedule());
    let verify = FakeVerify::answers(vec![Answer::Invalid, Answer::Valid]);
    let mut direct = Direct::new(f, imports, verify);
    let (parents, wanted) = wanted_parents();
    direct.dispatch = direct.dispatch.with_parent_fetch(parents);
    let view = ChainView {
        digest_at: Arc::new(|_| [0; 4]),
        known: Arc::new(|_| false),
        finalized: Arc::new(|| 0),
        head: Arc::new(|| 0),
    };
    let fetch = ParentFetch::<Minimal>::new(schedule, view, &mut Registry::default());
    let (tell, mut asked) = mpsc::unbounded_channel();
    let ask = move |query: fetch::BlocksQuery| {
        tell.send((query.roots, query.peer)).unwrap();
        std::future::pending()
    };
    let import = |block: fetch::HeldBlock| std::future::ready((block, Ok(())));
    let run = tokio::spawn(fetch.run(ask, import, wanted));

    let mut forged = block.clone();
    forged.message.body.graffiti.0[0] ^= 1;
    let (verdict, why) = direct.verdict(&forged).await.unwrap();
    assert_eq!(verdict, Verdict::Reject, "{why}");
    let (verdict, why) = direct.verdict_from("a", &block).await.unwrap();
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("ParentPayloadNotVerified"), "{why}");
    let first = tokio::time::timeout(Duration::from_secs(10), asked.recv()).await;
    let root = block.message.tree_hash_root();
    assert_eq!(first.unwrap().unwrap(), (vec![root], Some("a".to_owned())));
    let imported = fetch::submit_import(&direct.core, &block.as_ssz_bytes(), &schedule).await;
    assert_eq!(imported, Err(fetch::ImportRefusal::NoPayload));
    run.abort();
    assert_eq!(direct.into_core().await.seen(), &Seen::default());
}

/// A message of an operation topic.
enum Op {
    Exit(SignedVoluntaryExit),
    Proposer(ProposerSlashing),
    Attester(AttesterSlashing<Minimal>),
}

impl Op {
    fn parts(&self) -> (pb::Topic, PayloadType, Vec<u8>) {
        match self {
            Self::Exit(exit) => (
                pb::Topic::VoluntaryExit,
                PayloadType::SignedVoluntaryExit,
                exit.as_ssz_bytes(),
            ),
            Self::Proposer(slashing) => (
                pb::Topic::ProposerSlashing,
                PayloadType::ProposerSlashing,
                slashing.as_ssz_bytes(),
            ),
            Self::Attester(slashing) => (
                pb::Topic::AttesterSlashing,
                PayloadType::AttesterSlashing,
                slashing.as_ssz_bytes(),
            ),
        }
    }

    /// The name in the reasons of the topic.
    fn name(&self) -> &'static str {
        match self {
            Self::Exit(_) => "gloas/voluntary_exit",
            Self::Proposer(_) => "gloas/proposer_slashing",
            Self::Attester(_) => "gloas/attester_slashing",
        }
    }

    /// `true` if `seen` has validator 5, who does each of [`operations`].
    fn is_in(&self, seen: &Seen) -> bool {
        match self {
            Self::Exit(_) => seen.has_voluntary_exit(5),
            Self::Proposer(_) => seen.has_proposer_slashing(5),
            Self::Attester(_) => seen.has_attester_slashing(5),
        }
    }
}

fn exit(validator_index: ValidatorIndex) -> Op {
    Op::Exit(SignedVoluntaryExit {
        message: VoluntaryExit {
            epoch: 0,
            validator_index,
        },
        signature: [1; 96],
    })
}

/// Two headers of slot 3 by `proposer_index`.
fn headers(proposer_index: ValidatorIndex) -> ProposerSlashing {
    let header = |n: u8| SignedBeaconBlockHeader {
        message: BeaconBlockHeader {
            slot: 3,
            proposer_index,
            parent_root: Root::ZERO,
            state_root: Root::ZERO,
            body_root: Root::repeat_byte(n),
        },
        signature: [n; 96],
    };
    ProposerSlashing {
        signed_header_1: header(1),
        signed_header_2: header(2),
    }
}

/// Validator 5 exits, proposes twice, and votes twice: a message of each topic that is valid on
/// [`aged`].
fn operations() -> [Op; 3] {
    [
        exit(5),
        Op::Proposer(headers(5)),
        Op::Attester(votes(&[2, 5], &[5, 7])),
    ]
}

/// A double vote of target epoch 0: `first` and `second` attest to two blocks.
fn votes(first: &[ValidatorIndex], second: &[ValidatorIndex]) -> AttesterSlashing<Minimal> {
    let checkpoint = || Checkpoint {
        epoch: 0,
        root: Root::ZERO,
    };
    let vote = |indices: &[ValidatorIndex], n: u8| IndexedAttestation {
        attesting_indices: indices.to_vec().try_into().unwrap(),
        data: AttestationData {
            slot: 1,
            index: 0,
            beacon_block_root: Root::repeat_byte(n),
            source: checkpoint(),
            target: checkpoint(),
        },
        signature: [n; 96],
    };
    AttesterSlashing {
        attestation_1: vote(first, 1),
        attestation_2: vote(second, 2),
    }
}

/// The slot of the anchor of [`aged`]: the start of epoch 64 (`SHARD_COMMITTEE_PERIOD` of the
/// minimal config), the first in which a genesis validator can exit.
const AGED_SLOT: u64 = 64 * 8;

/// The fixture on an anchor of [`AGED_SLOT`].
fn aged() -> Fixture {
    anchor_at(AGED_SLOT, |_| ())
}

/// The fixture on an anchor of `slot`: the genesis state with that slot and `edit`.
fn anchor_at(slot: u64, edit: impl FnOnce(&mut BeaconState<Minimal>)) -> Fixture {
    let f = fixture();
    let mut state = f.core.state(&f.anchor.block_root).unwrap().clone();
    let genesis_ms = u128::from(state.genesis_time) * 1_000;
    let slot_ms = u128::from(f.config.slot_duration_ms());
    state.slot = slot;
    edit(&mut state);
    let mut block = f.block.clone();
    block.message.slot = slot;
    block.message.state_root = state_transition::state_root(&mut state).unwrap();
    let core = ChainCore::from_anchor(state, block, f.config.clone())
        .unwrap()
        .with_clock(support::slot_start_clock(genesis_ms, slot_ms));
    let anchor = core.head();
    Fixture { core, anchor, ..f }
}

/// `f` with a clock that stands `slots` after the slot of its head.
fn behind(f: Fixture, slots: u64) -> Fixture {
    let clock = support::clock_at(support::slot_start(&f, f.anchor.slot + slots));
    let core = f.core.with_clock(clock);
    Fixture { core, ..f }
}

/// The operation topics: ACCEPT once, with one VerifyBls call that names each signer by its index
/// only.
#[tokio::test(flavor = "multi_thread")]
async fn a_valid_operation_is_accepted_once() {
    let signer = |validator_index| Signer {
        validator_index,
        namespace: KeyNamespace::Validator as i32,
        ..Default::default()
    };
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(aged(), Arc::clone(&verify)).await;
    let signers = [
        vec![vec![signer(5)]],
        vec![vec![signer(5)], vec![signer(5)]],
        vec![vec![signer(2), signer(5)], vec![signer(5), signer(7)]],
    ];
    for (i, (op, signers)) in operations().iter().zip(signers).enumerate() {
        let message = served.operation(op, AGED_SLOT);
        let want = (Verdict::Accept, format!("{}: ACCEPT", op.name()));
        assert_eq!(served.judge(message).await, want);
        let calls = verify.calls();
        assert_eq!(calls.len(), i + 1, "{}", op.name());
        let sent: Vec<_> = calls[i].iter().map(|set| set.signers.clone()).collect();
        assert_eq!(sent, signers, "{}", op.name());

        let copy = served.operation(op, AGED_SLOT);
        let (verdict, why) = served.judge(copy).await;
        assert_eq!(verdict, Verdict::Ignore);
        assert!(why.contains("AlreadySeen"), "{why}");
        assert_eq!(
            verify.calls().len(),
            i + 1,
            "a copy costs no VerifyBls call"
        );
    }
    let core = served.into_core().await;
    assert!(operations().iter().all(|op| op.is_in(core.seen())));
}

/// An INVALID signature is REJECT, and no verdict is IGNORE. Both leave `Seen` and fork choice as
/// they were, and a later valid copy is ACCEPT.
#[tokio::test(flavor = "multi_thread")]
async fn an_operation_without_a_valid_signature_changes_nothing() {
    for op in operations() {
        for (answer, want, reason) in [
            (Answer::Invalid, Verdict::Reject, "InvalidSignature"),
            (Answer::Late, Verdict::Ignore, "no verdict by the deadline"),
        ] {
            let mut served = Served::new(aged(), FakeVerify::new(answer)).await;
            let message = served.operation(&op, AGED_SLOT);
            let (verdict, why) = served.judge(message).await;
            assert_eq!(verdict, want, "{why}");
            assert!(why.starts_with(op.name()) && why.contains(reason), "{why}");
            let core = served.into_core().await;
            assert_eq!(core.seen(), &Seen::default());
            assert!(core.fork_choice().equivocating_indices().is_empty());
        }
        let verify = FakeVerify::answers(vec![Answer::Invalid, Answer::Valid]);
        let mut served = Served::new(aged(), verify).await;
        for want in [Verdict::Reject, Verdict::Accept] {
            let message = served.operation(&op, AGED_SLOT);
            assert_eq!(served.judge(message).await.0, want);
        }
    }
}

/// The verdicts of an operation that need no signature check. REJECT is only for the two proofs.
#[tokio::test(flavor = "multi_thread")]
async fn an_operation_is_judged_before_its_signature() {
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(behind(fixture(), 0), Arc::clone(&verify)).await;
    for op in operations() {
        let mut other_type = served.operation(&op, 0);
        envelope(&mut other_type).payload_type = PayloadType::SignedBeaconBlock as i32;
        let mut no_ssz = served.operation(&op, 0);
        envelope(&mut no_ssz).ssz.truncate(7);
        let mut waited = served.operation(&op, 0);
        waited.received_unix_ms -= u64::try_from(TIMEOUT.as_millis()).unwrap();
        for (message, want, reason) in [
            (other_type, Verdict::Ignore, "no payload of the topic"),
            (no_ssz, Verdict::Reject, "REJECT ssz:"),
            (waited, Verdict::Ignore, "deadline"),
        ] {
            let (verdict, why) = served.judge(message).await;
            assert_eq!(verdict, want, "{why}");
            assert!(why.starts_with(op.name()) && why.contains(reason), "{why}");
        }
    }
    // No validator can exit in epoch 0.
    let [exit, ..] = operations();
    let message = served.operation(&exit, 0);
    let (verdict, why) = served.judge(message).await;
    assert_eq!(verdict, Verdict::Reject, "{why}");
    assert!(why.contains("ExitTooEarly"), "{why}");
    assert_eq!(verify.calls().len(), 0);
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
}

/// A head of up to an epoch behind the clock proves that the registry does not allow an operation. An older
/// one does not: the chain can have the validator, and have it as active. What is wrong on each state up to
/// the clock is REJECT on both.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_head_does_not_reject_an_operation_for_its_state() {
    /// Active since the epoch before the one of the head.
    const YOUNG: ValidatorIndex = 6;
    /// Active from the second epoch after the one of the head: not slashable for a head that is not old.
    const NEXT: ValidatorIndex = 8;
    /// Active, and slashed already.
    const SLASHED: ValidatorIndex = 9;
    /// Withdrawable since the epoch of the head.
    const WITHDRAWABLE: ValidatorIndex = 10;
    let epoch = Minimal::epoch_at_slot(AGED_SLOT);
    let unknown = u64::MAX;
    let not_slashable = [NEXT, SLASHED, WITHDRAWABLE];
    let state_says = [
        (exit(unknown), "UnknownValidator"),
        (exit(NEXT), "ExitNotActive"),
        (Op::Proposer(headers(unknown)), "UnknownValidator"),
        (Op::Proposer(headers(NEXT)), "ValidatorNotSlashable"),
        (Op::Proposer(headers(SLASHED)), "ValidatorNotSlashable"),
        (Op::Proposer(headers(WITHDRAWABLE)), "ValidatorNotSlashable"),
        (
            Op::Attester(votes(&not_slashable, &not_slashable)),
            "NoValidatorSlashed",
        ),
        (Op::Attester(votes(&[5, unknown], &[5])), "UnknownValidator"),
    ];
    let mut same = headers(5);
    same.signed_header_2 = same.signed_header_1.clone();
    let mut one_vote = votes(&[5], &[5]);
    one_vote.attestation_2 = one_vote.attestation_1.clone();
    let wrong = [
        (exit(YOUNG), "ExitTooEarly"),
        (Op::Proposer(same), "ProposerSlashingSameHeaders"),
        (Op::Attester(one_vote), "NotSlashableAttestationData"),
        (
            Op::Attester(votes(&[5, 2], &[5])),
            "InvalidIndexedAttestation",
        ),
    ];
    let spe = Minimal::slots_per_epoch();
    for (slots, is_old) in [(0, false), (spe, false), (spe + 1, true), (9 * spe, true)] {
        let f = anchor_at(AGED_SLOT, |state| {
            for (index, active_from) in [(YOUNG, epoch - 1), (NEXT, epoch + 2)] {
                let validator = state.validators.get_mut(index as usize).unwrap();
                validator.activation_epoch = active_from;
            }
            let slashed = state.validators.get_mut(SLASHED as usize).unwrap();
            slashed.slashed = true;
            let withdrawable = state.validators.get_mut(WITHDRAWABLE as usize).unwrap();
            withdrawable.exit_epoch = epoch;
            withdrawable.withdrawable_epoch = epoch;
        });
        let verify = FakeVerify::answers(vec![Answer::Invalid, Answer::Valid]);
        let mut served = Served::new(behind(f, slots), verify).await;
        for (op, reason) in &state_says {
            let message = served.operation(op, AGED_SLOT);
            let (verdict, why) = served.judge(message).await;
            let (want, reason) = if is_old {
                (Verdict::Ignore, "more than an epoch behind the clock")
            } else {
                (Verdict::Reject, *reason)
            };
            assert_eq!(verdict, want, "{slots} slots: {why}");
            assert!(why.contains(reason), "{slots} slots: {why}");
        }
        for (op, reason) in &wrong {
            let message = served.operation(op, AGED_SLOT);
            let (verdict, why) = served.judge(message).await;
            assert_eq!(verdict, Verdict::Reject, "{slots} slots: {why}");
            assert!(why.contains(reason), "{slots} slots: {why}");
        }
        for (want, reason) in [
            (Verdict::Reject, "InvalidSignature"),
            (Verdict::Accept, "ACCEPT"),
        ] {
            let message = served.operation(&exit(5), AGED_SLOT);
            let (verdict, why) = served.judge(message).await;
            assert_eq!(verdict, want, "{slots} slots: {why}");
            assert!(why.contains(reason), "{slots} slots: {why}");
        }
    }
}

/// The first slot of the epoch N of [`around_epoch`]: N is 66. The transitions to N-1 and to N begin no period
/// of the sync committee, whose keys the state transition of these tests cannot aggregate.
const EPOCH_SLOT: u64 = 66 * 8;

/// A core on an anchor at the start of the epoch N-1, and the blocks of the last slot of N-1 and of the first
/// slot of N. `edit` is for the state under the anchor.
fn around_epoch(
    clock: &support::SetClock,
    edit: impl FnOnce(&mut BeaconState<Minimal>),
) -> (Fixture, [SignedBeaconBlock<Minimal>; 2]) {
    let spe = Minimal::slots_per_epoch();
    let f = fixture();
    let (mut parent, mut pre) = el::payload_block(&f, 0x51, 1);
    pre.slot = EPOCH_SLOT - spe - 1;
    // Fork choice takes only blocks whose justified checkpoint is at most two epochs old.
    pre.current_justified_checkpoint.epoch = Minimal::epoch_at_slot(pre.slot);
    edit(&mut pre);
    parent.message.state_root = state_transition::state_root(&mut pre).unwrap();
    let child = |parent: &el::Block, pre: &el::State, slot, n| {
        el::empty_child(&f.config, parent, pre, slot, n)
    };
    let (block, state) = child(&parent, &pre, EPOCH_SLOT - spe, 0x52);
    let (last, post) = child(&block, &state, EPOCH_SLOT - 1, 0x53);
    let (first, _) = child(&last, &post, EPOCH_SLOT, 0x54);
    let core = ChainCore::from_anchor(state, block, f.config.clone())
        .unwrap()
        .with_import_store(ImportStore::memory_only())
        .with_payload_gate(PermitAll)
        .with_clock(clock.clock());
    let anchor = core.head();
    (Fixture { core, anchor, ..f }, [last, first])
}

/// The head is the last block of epoch N-1, and the first block of N is late. An exit that is valid from N on
/// is REJECT until a peer can be in N, then IGNORE, and the same exit is ACCEPT after the head moves to N. One
/// that is valid from N+1 on is REJECT at each of these times.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_of_the_epoch_of_the_clock_waits_for_the_head() {
    /// Active for long enough from N on, and from N+1 on.
    const NOW: ValidatorIndex = 5;
    const LATER: ValidatorIndex = 6;
    let start = support::slot_start(&fixture(), EPOCH_SLOT);
    let clock = support::SetClock::at(support::slot_start(&fixture(), EPOCH_SLOT - 1));
    let (f, [last, first]) = around_epoch(&clock, |state| {
        for (index, active_from) in [(NOW, 2), (LATER, 3)] {
            let validator = state.validators.get_mut(index as usize).unwrap();
            validator.activation_epoch = active_from;
        }
    });
    let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
    served.imports(last).await;
    let too_early = (Verdict::Reject, "ExitTooEarly");
    let waits = (Verdict::Ignore, "before the first epoch of the exit");
    for (now, want) in [
        (start - 501, too_early),
        (start - 500, waits),
        (start, waits),
    ] {
        clock.set(now);
        for (index, (want, reason)) in [(NOW, want), (LATER, too_early)] {
            let message = served.operation(&exit(index), EPOCH_SLOT - 1);
            let (verdict, why) = served.judge(message).await;
            assert_eq!(verdict, want, "{index}: {why}");
            assert!(why.contains(reason), "{index}: {why}");
        }
    }

    served.imports(first).await;
    for (index, want) in [(LATER, Verdict::Reject), (NOW, Verdict::Accept)] {
        let message = served.operation(&exit(index), EPOCH_SLOT - 1);
        let (verdict, why) = served.judge(message).await;
        assert_eq!(verdict, want, "{index}: {why}");
    }
    let core = served.into_core().await;
    assert!(core.seen().has_voluntary_exit(NOW) && !core.seen().has_voluntary_exit(LATER));
}

/// The head is the last block of epoch N-1, and the first block of N is late. A slashing of a validator that
/// becomes active in N is REJECT until a peer can be in N, then IGNORE, and the same slashing is ACCEPT after
/// the head moves to N. One of a validator that becomes active in N+1 is REJECT at each of these times.
#[tokio::test(flavor = "multi_thread")]
async fn a_slashing_of_the_epoch_of_the_clock_waits_for_the_head() {
    /// Active from N on, and from N+1 on.
    const NOW: ValidatorIndex = 5;
    const LATER: ValidatorIndex = 6;
    let start = support::slot_start(&fixture(), EPOCH_SLOT);
    let clock = support::SetClock::at(support::slot_start(&fixture(), EPOCH_SLOT - 1));
    let (f, [last, first]) = around_epoch(&clock, |state| {
        let epoch = Minimal::epoch_at_slot(EPOCH_SLOT);
        for (index, active_from) in [(NOW, epoch), (LATER, epoch + 1)] {
            let validator = state.validators.get_mut(index as usize).unwrap();
            validator.activation_epoch = active_from;
        }
    });
    // Validators 2 and 7 are active, and each is in one attestation only. One slashable validator in both is
    // enough.
    let later = [
        Op::Proposer(headers(LATER)),
        Op::Attester(votes(&[2, LATER], &[LATER, 7])),
    ];
    let now_active = [
        Op::Proposer(headers(NOW)),
        Op::Attester(votes(&[2, NOW, LATER], &[NOW, LATER, 7])),
    ];
    let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
    served.imports(last).await;
    let not_slashable = ["ValidatorNotSlashable", "NoValidatorSlashed"];
    let waits = ["before the activation of the slashed validator"; 2];
    for (now, verdict_now, reasons_now) in [
        (start - 501, Verdict::Reject, not_slashable),
        (start - 500, Verdict::Ignore, waits),
        (start, Verdict::Ignore, waits),
    ] {
        clock.set(now);
        for (ops, want, reasons) in [
            (&now_active, verdict_now, reasons_now),
            (&later, Verdict::Reject, not_slashable),
        ] {
            for (op, reason) in ops.iter().zip(reasons) {
                let message = served.operation(op, EPOCH_SLOT - 1);
                let (verdict, why) = served.judge(message).await;
                assert_eq!(verdict, want, "{}: {why}", op.name());
                assert!(why.contains(reason), "{}: {why}", op.name());
            }
        }
    }

    served.imports(first).await;
    // The key of the second attester slashing has LATER too, so the slashings of LATER come first.
    for (ops, want) in [(&later, Verdict::Reject), (&now_active, Verdict::Accept)] {
        for op in ops {
            let message = served.operation(op, EPOCH_SLOT - 1);
            let (verdict, why) = served.judge(message).await;
            assert_eq!(verdict, want, "{}: {why}", op.name());
        }
    }
    let core = served.into_core().await;
    assert!(now_active.iter().all(|op| op.is_in(core.seen())));
    assert!(!core.seen().has_proposer_slashing(LATER));
}

/// A clock that is behind the head does not make a validator slashable again: one that is withdrawable since
/// the epoch of the head is REJECT, also with the clock in the epoch before.
#[tokio::test(flavor = "multi_thread")]
async fn a_clock_behind_the_head_does_not_make_a_validator_slashable() {
    const WITHDRAWABLE: ValidatorIndex = 5;
    let epoch = Minimal::epoch_at_slot(AGED_SLOT);
    for slot in [AGED_SLOT - Minimal::slots_per_epoch(), AGED_SLOT] {
        let f = anchor_at(AGED_SLOT, |state| {
            let validator = state.validators.get_mut(WITHDRAWABLE as usize).unwrap();
            validator.exit_epoch = epoch;
            validator.withdrawable_epoch = epoch;
        });
        let clock = support::clock_at(support::slot_start(&f, slot));
        let core = f.core.with_clock(clock);
        let verify = FakeVerify::new(Answer::Valid);
        let mut served = Served::new(Fixture { core, ..f }, verify).await;
        for (op, reason) in [
            (Op::Proposer(headers(WITHDRAWABLE)), "ValidatorNotSlashable"),
            (
                Op::Attester(votes(&[WITHDRAWABLE], &[WITHDRAWABLE])),
                "NoValidatorSlashed",
            ),
        ] {
            let message = served.operation(&op, AGED_SLOT);
            let (verdict, why) = served.judge(message).await;
            assert_eq!(verdict, Verdict::Reject, "slot {slot}: {why}");
            assert!(why.contains(reason), "slot {slot}: {why}");
        }
    }
}

/// The weight of the block `root`.
fn weight(store: &Store<Minimal>, root: Root) -> Gwei {
    let node = ForkChoiceNode {
        root,
        payload_status: fork_choice::PayloadStatus::Pending,
    };
    get_weight(store, &node).unwrap()
}

/// Validators 2, 5, 6 and 7 voted for the head. After a validated slashing of 5 and 6, their votes
/// have no weight, and the votes of 2 and 7, each in one attestation only, still count.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_attester_slashing_removes_the_weight_of_the_equivocators() {
    let mut f = fixture();
    let root = f.anchor.block_root;
    let vote = LatestMessage {
        slot: 1,
        root,
        payload_present: false,
    };
    f.core = f.core.with_fork_choice(|store| {
        for index in [2, 5, 6, 7] {
            set_latest_message(store, index, vote);
        }
    });
    let balance = |index| {
        let state = f.core.state(&root).unwrap();
        state.validators.get(index).unwrap().effective_balance
    };
    let (slashed, honest) = (balance(5) + balance(6), balance(2) + balance(7));
    assert!(slashed > 0 && honest > 0);
    assert_eq!(weight(f.core.fork_choice(), root), slashed + honest);

    let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
    let op = Op::Attester(votes(&[2, 5, 6], &[5, 6, 7]));
    let message = served.operation(&op, 0);
    let (verdict, why) = served.judge(message).await;
    assert_eq!(verdict, Verdict::Accept, "{why}");
    let core = served.into_core().await;
    let store = core.fork_choice();
    assert_eq!(store.equivocating_indices(), &[5, 6].into());
    assert_eq!(weight(store, root), honest);
}

/// A gossip check reads the head that the core keeps, and runs no `get_head`: here it would fail,
/// and a check without a head state is IGNORE.
#[tokio::test(flavor = "multi_thread")]
async fn a_gossip_check_does_not_compute_the_head() {
    let mut f = fixture();
    f.core = f.core.with_fork_choice(|store| {
        let justified = store.justified_checkpoint().clone();
        remove_checkpoint_state(store, &justified);
    });
    assert!(get_head(f.core.fork_choice()).is_err());
    let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
    let mut block = served.block.clone();
    block.message.proposer_index = u64::MAX;
    let (verdict, why) = served.validate(&block).await;
    assert_eq!(verdict, Verdict::Reject, "{why}");
    assert!(why.contains("UnknownValidator"), "{why}");
    let [_, slashing, _] = operations();
    let message = served.operation(&slashing, 0);
    let (verdict, why) = served.judge(message).await;
    assert_eq!(verdict, Verdict::Accept, "{why}");
}

/// The fixture at the start of slot 2, with the clock stopped.
fn at_slot_2() -> Fixture {
    let mut f = fixture();
    let clock = support::clock_at(support::slot_start(&f, 2));
    f.core = f.core.with_clock(clock);
    f
}

/// An aggregate of committee 0 of slot 1 for the anchor of `f`, whose members vote with `index` and
/// whose first member aggregates, and its committee. Each committee has fewer than 32 members, so
/// each selection proof selects its validator.
fn aggregate(f: &Fixture, index: u64) -> (SignedAggregateAndProof<Minimal>, Vec<ValidatorIndex>) {
    let root = f.anchor.block_root;
    let committees = CommitteeCache::new(f.core.state(&root).unwrap(), 0).unwrap();
    let committee = committees.committee(SLOT, 0).unwrap().to_vec();
    let mut aggregation_bits = ProgressiveBitList::with_capacity(committee.len());
    (0..committee.len()).for_each(|i| aggregation_bits.set(i, true).unwrap());
    let mut committee_bits = BitVector::new();
    committee_bits.set(0, true).unwrap();
    let checkpoint = || Checkpoint { epoch: 0, root };
    let signed = SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: committee[0],
            aggregate: Attestation {
                aggregation_bits,
                data: AttestationData {
                    slot: SLOT,
                    index,
                    beacon_block_root: root,
                    source: checkpoint(),
                    target: checkpoint(),
                },
                signature: [1; 96],
                committee_bits,
            },
            selection_proof: [2; 96],
        },
        signature: [3; 96],
    };
    (signed, committee)
}

impl Served {
    /// The message of `signed`, received now.
    fn aggregate(&mut self, signed: &SignedAggregateAndProof<Minimal>) -> pb::GossipMessage {
        let topic = pb::Topic::BeaconAggregateAndProof;
        let kind = PayloadType::SignedAggregateAndProof;
        let slot = signed.message.aggregate.data.slot;
        self.message_of(topic, kind, slot, signed.as_ssz_bytes())
    }

    /// The verdict and the reason of `signed`, once the first shuffle of the core is done.
    async fn judge_aggregate(
        &mut self,
        signed: &SignedAggregateAndProof<Minimal>,
    ) -> (Verdict, String) {
        self.judge_vote(|served| served.aggregate(signed)).await
    }

    /// The verdict and the reason of the vote `message`, once the first shuffle of the core is done.
    async fn judge_vote(
        &mut self,
        message: impl Fn(&mut Self) -> pb::GossipMessage,
    ) -> (Verdict, String) {
        for _ in 0..40 {
            let message = message(self);
            let (verdict, why) = self.judge(message).await;
            if !why.contains("NoTargetState") {
                return (verdict, why);
            }
            assert_eq!(verdict, Verdict::Ignore, "{why}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("no committees");
    }
}

/// One VerifyBls call has the three signature sets, with the index of each signer only.
#[tokio::test(flavor = "multi_thread")]
async fn a_valid_aggregate_is_accepted_once() {
    let f = at_slot_2();
    let (signed, committee) = aggregate(&f, 0);
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let want = (
        Verdict::Accept,
        "gloas/beacon_aggregate_and_proof: ACCEPT".to_owned(),
    );
    assert_eq!(served.judge_aggregate(&signed).await, want);
    let calls = verify.calls();
    assert_eq!(calls.len(), 1);
    let indices = |set: &BlsSet| -> Vec<_> {
        assert!(set.signers.iter().all(|s| s.inline_pubkey.is_empty()));
        set.signers.iter().map(|s| s.validator_index).collect()
    };
    let mut signers: Vec<_> = calls[0].iter().map(indices).collect();
    let mut members = signers.pop().unwrap();
    members.sort_unstable();
    let mut sorted = committee.clone();
    sorted.sort_unstable();
    assert_eq!(members, sorted);
    assert_eq!(signers, vec![vec![committee[0]]; 2]);
    let (verdict, why) = served.judge_aggregate(&signed).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("AlreadySeen"), "{why}");
    assert_eq!(verify.calls().len(), 1, "a copy costs no VerifyBls call");
    let core = served.into_core().await;
    assert!(core.seen().has_aggregator(0, committee[0]));
}

/// An INVALID signature is REJECT, and no verdict is IGNORE. Both leave `Seen` as it was, and a later
/// valid copy is ACCEPT.
#[tokio::test(flavor = "multi_thread")]
async fn an_aggregate_without_three_valid_signatures_changes_nothing() {
    for (answer, want, reason) in [
        (Answer::Invalid, Verdict::Reject, "InvalidSignature"),
        (Answer::Late, Verdict::Ignore, "no verdict by the deadline"),
    ] {
        let f = at_slot_2();
        let (signed, committee) = aggregate(&f, 0);
        let verify = FakeVerify::answers(vec![answer, Answer::Valid]);
        let mut served = Served::new(f, verify).await;
        let (verdict, why) = served.judge_aggregate(&signed).await;
        assert_eq!(verdict, want, "{why}");
        assert!(why.contains(reason), "{why}");
        assert_eq!(served.judge_aggregate(&signed).await.0, Verdict::Accept);
        let core = served.into_core().await;
        assert!(core.seen().has_aggregator(0, committee[0]));
    }
}

/// A full batch of copies: one is ACCEPT at most, and none is REJECT.
#[tokio::test(flavor = "multi_thread")]
async fn copies_of_an_aggregate_are_accepted_once() {
    let f = at_slot_2();
    let (signed, _) = aggregate(&f, 0);
    let verify = FakeVerify::answers(vec![Answer::Invalid, Answer::Valid]);
    let mut served = Served::new(f, verify).await;
    // The committees are there after this one.
    assert_eq!(served.judge_aggregate(&signed).await.0, Verdict::Reject);
    let batch = (0..4).map(|_| served.aggregate(&signed)).collect();
    served.send(batch).await;
    let verdicts = served.verdicts().await.unwrap();
    let count = |verdict| verdicts.iter().filter(|v| v.verdict() == verdict).count();
    assert_eq!((count(Verdict::Accept), count(Verdict::Ignore)), (1, 3));
}

/// The verdicts of an aggregate that need no signature check. REJECT is only for the two proofs.
#[tokio::test(flavor = "multi_thread")]
async fn an_aggregate_is_judged_before_its_signature() {
    let f = at_slot_2();
    let (signed, _) = aggregate(&f, 0);
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let mut other_type = served.aggregate(&signed);
    envelope(&mut other_type).payload_type = PayloadType::SignedBeaconBlock as i32;
    let mut no_ssz = served.aggregate(&signed);
    envelope(&mut no_ssz).ssz.truncate(7);
    let mut other_slot = served.aggregate(&signed);
    envelope(&mut other_slot).slot = SLOT + 1;
    let mut waited = served.aggregate(&signed);
    waited.received_unix_ms -= u64::try_from(TIMEOUT.as_millis()).unwrap();
    let mut other_index = signed.clone();
    other_index.message.aggregate.data.index = 2;
    let other_index = served.aggregate(&other_index);
    for (message, want, reason) in [
        (other_type, Verdict::Ignore, "no payload of the topic"),
        (no_ssz, Verdict::Reject, "REJECT ssz:"),
        (other_slot, Verdict::Ignore, "the slot of its envelope"),
        (waited, Verdict::Ignore, "deadline"),
        (other_index, Verdict::Reject, "AggregateDataIndex"),
    ] {
        let (verdict, why) = served.judge(message).await;
        assert_eq!(verdict, want, "{why}");
        assert!(why.contains(reason), "{why}");
    }
    assert_eq!(verify.calls().len(), 0);
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
}

/// A vote for a payload takes its verdict from the EL's verdicts of the core, after the signatures.
#[tokio::test(flavor = "multi_thread")]
async fn a_vote_for_a_payload_takes_the_verdict_of_the_el() {
    for (f, reason) in [
        (fixture(), "PayloadOptimistic"),
        (anchored(), "PayloadNotVerified"),
    ] {
        let clock = support::clock_at(support::slot_start(&f, 2));
        let f = Fixture {
            core: f.core.with_clock(clock),
            ..f
        };
        let (signed, _) = aggregate(&f, 1);
        let verify = FakeVerify::new(Answer::Valid);
        let mut served = Served::new(f, Arc::clone(&verify)).await;
        let (verdict, why) = served.judge_aggregate(&signed).await;
        assert_eq!(verdict, Verdict::Ignore, "{why}");
        assert!(why.contains(reason), "{why}");
        assert_eq!(verify.calls().len(), 1);
    }
}

/// The spec's `process_slots` is not needed for a target of the epoch of the anchor, and each
/// signature is valid.
struct Spec;

impl StateProvider<Minimal> for Spec {
    fn state_transition(
        &self,
        _: &mut BeaconState<Minimal>,
        _: &SignedBeaconBlock<Minimal>,
    ) -> Result<(), StfError> {
        panic!("no block goes to the store")
    }

    fn process_slots(&self, _: &mut BeaconState<Minimal>, _: u64) -> Result<(), StfError> {
        panic!("the target is of the epoch of the anchor")
    }
}

impl SignatureVerifier<Minimal> for Spec {
    fn verify_signature_sets(
        &self,
        _: &BeaconState<Minimal>,
        _: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        Ok(true)
    }
}

/// An accepted aggregate of slot 1 has no weight in slot 1. After the next slot start it has the
/// weight that the spec's `on_attestation` gives, and a copy adds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_aggregate_votes_from_the_next_slot_start() {
    for moves in [false, true] {
        let mut f = fixture();
        let root = f.anchor.block_root;
        let before_slot_2 = support::slot_start(&f, 2) - 1_500;
        let start = std::time::Instant::now();
        let now = move || match moves {
            true => before_slot_2 + start.elapsed().as_millis(),
            false => before_slot_2,
        };
        f.core = f.core.with_clock(Arc::new(now));
        let slot_ms = u128::from(f.config.slot_duration_ms());
        let (signed, committee) = aggregate(&f, 0);
        let mut spec = f.core.fork_choice().clone();
        let slot_2 = u64::try_from(before_slot_2 + 1_500).unwrap();
        fork_choice::on_tick(&mut spec, slot_2).unwrap();
        on_attestation(&mut spec, &Spec, &signed.message.aggregate, false).unwrap();

        let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
        assert_eq!(served.judge_aggregate(&signed).await.0, Verdict::Accept);
        assert_eq!(served.judge_aggregate(&signed).await.0, Verdict::Ignore);
        if moves {
            // To the next slot start after the ACCEPT, and a little more.
            let into_slot = (now() - before_slot_2 + slot_ms - 1_500) % slot_ms;
            let wait = slot_ms - into_slot + 500;
            tokio::time::sleep(Duration::from_millis(u64::try_from(wait).unwrap())).await;
        }
        let core = served.into_core().await;
        let store = core.fork_choice();
        assert_eq!(core.dropped_votes(), 0);
        if moves {
            assert!(weight(&spec, root) > 0);
            assert_eq!(weight(store, root), weight(&spec, root));
            for index in committee {
                assert_eq!(store.latest_message(index), spec.latest_message(index));
            }
            assert_eq!(get_head(store), get_head(&spec));
        } else {
            assert_eq!(weight(store, root), 0);
        }
    }
}

/// The slot of a late aggregate is over, so its votes do not wait for the next slot start: the clock
/// stays in slot 2 here.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_aggregate_votes_at_once() {
    let mut f = at_slot_2();
    let slot_2 = u64::try_from(support::slot_start(&f, 2)).unwrap();
    f.core = f
        .core
        .with_fork_choice(|store| fork_choice::on_tick(store, slot_2).unwrap());
    let root = f.anchor.block_root;
    let (signed, committee) = aggregate(&f, 0);
    let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
    let (verdict, why) = served.judge_aggregate(&signed).await;
    assert_eq!(verdict, Verdict::Accept, "{why}");
    let core = served.into_core().await;
    let vote = LatestMessage {
        slot: 1,
        root,
        payload_present: false,
    };
    for index in committee {
        assert_eq!(core.fork_choice().latest_message(index), Some(&vote));
    }
    assert_eq!(core.dropped_votes(), 0);
}

/// The attestation of the first member of committee 0 of slot 1 for the anchor of `f`, whose data
/// index is `index`, and its subnet.
fn single(f: &Fixture, index: u64) -> (SingleAttestation, u32) {
    let (signed, committee) = aggregate(f, index);
    let state = f.core.state(&f.anchor.block_root).unwrap();
    let count = CommitteeCache::new(state, 0).unwrap().committees_per_slot();
    let subnet = compute_subnet_for_attestation::<Minimal>(count, SLOT, 0);
    assert_ne!(subnet, 0, "0 is also the subnet of a message without one");
    let attestation = SingleAttestation {
        committee_index: 0,
        attester_index: committee[0],
        data: signed.message.aggregate.data,
        signature: [4; 96],
    };
    (attestation, u32::try_from(subnet).unwrap())
}

impl Served {
    /// The message of `vote` on its subnet, received now.
    fn single(&mut self, (vote, subnet_id): &(SingleAttestation, u32)) -> pb::GossipMessage {
        let (topic, kind) = (pb::Topic::BeaconAttestation, PayloadType::SingleAttestation);
        pb::GossipMessage {
            subnet_id: *subnet_id,
            ..self.message_of(topic, kind, vote.data.slot, vote.as_ssz_bytes())
        }
    }

    async fn judge_single(&mut self, vote: &(SingleAttestation, u32)) -> (Verdict, String) {
        self.judge_vote(|served| served.single(vote)).await
    }
}

/// One VerifyBls call has the one signature set, with the index of the attester and no key.
#[tokio::test(flavor = "multi_thread")]
async fn a_valid_attestation_is_accepted_once() {
    let f = at_slot_2();
    let vote = single(&f, 0);
    let attester = vote.0.attester_index;
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let accept = "gloas/beacon_attestation: ACCEPT".to_owned();
    assert_eq!(served.judge_single(&vote).await, (Verdict::Accept, accept));
    let calls = verify.calls();
    let [set] = &calls.concat()[..] else {
        panic!("one set, got {calls:?}");
    };
    let signer = Signer {
        validator_index: attester,
        namespace: KeyNamespace::Validator as i32,
        ..Default::default()
    };
    assert_eq!(set.signers, vec![signer]);
    let (verdict, why) = served.judge_single(&vote).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("AttestationAlreadySeen"), "{why}");
    assert_eq!(verify.calls().len(), 1, "a copy costs no VerifyBls call");
    let core = served.into_core().await;
    assert!(core.seen().has_attestation(0, attester));
}

/// An INVALID signature is REJECT, and no verdict is IGNORE. Both leave `Seen` and fork choice as they
/// were, and the same core then takes a valid copy.
#[tokio::test(flavor = "multi_thread")]
async fn an_attestation_without_a_valid_signature_changes_nothing() {
    for (answer, want, reason) in [
        (Answer::Invalid, Verdict::Reject, "InvalidSignature"),
        (Answer::Late, Verdict::Ignore, "no verdict by the deadline"),
    ] {
        let f = at_slot_2();
        let (vote, anchor) = (single(&f, 0), f.anchor);
        let (block, config) = (f.block.clone(), f.config.clone());
        let mut served = Served::new(f, FakeVerify::new(answer)).await;
        let (verdict, why) = served.judge_single(&vote).await;
        assert_eq!(verdict, want, "{why}");
        assert!(why.contains(reason), "{why}");
        let core = served.into_core().await;
        assert_eq!(core.seen(), &Seen::default(), "{answer:?}");
        assert_eq!(weight(core.fork_choice(), anchor.block_root), 0);

        let f = Fixture {
            core,
            anchor,
            block,
            config,
        };
        let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
        assert_eq!(served.judge_single(&vote).await.0, Verdict::Accept);
    }
}

/// The verdicts of an attestation that need no signature check. A subnet that does not exist is a
/// fault of the caller, so it is no proof.
#[tokio::test(flavor = "multi_thread")]
async fn an_attestation_is_judged_before_its_signature() {
    let f = at_slot_2();
    let vote = single(&f, 0);
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let mut other_index = vote.clone();
    other_index.0.data.index = 2;
    // The first verdict that needs the committees waits for them.
    let wrong_subnet = (vote.0.clone(), vote.1 + 1);
    let (verdict, why) = served.judge_single(&wrong_subnet).await;
    assert_eq!(verdict, Verdict::Reject, "{why}");
    assert!(why.contains("WrongSubnet"), "{why}");
    let no_subnet = (
        vote.0.clone(),
        u32::try_from(ATTESTATION_SUBNET_COUNT).unwrap(),
    );
    let mut other_type = served.single(&vote);
    envelope(&mut other_type).payload_type = PayloadType::Attestation as i32;
    let mut no_ssz = served.single(&vote);
    envelope(&mut no_ssz).ssz.truncate(7);
    let mut other_slot = served.single(&vote);
    envelope(&mut other_slot).slot = SLOT + 1;
    let mut waited = served.single(&vote);
    waited.received_unix_ms -= u64::try_from(TIMEOUT.as_millis()).unwrap();
    for (message, want, reason) in [
        (other_type, Verdict::Ignore, "no payload of the topic"),
        (no_ssz, Verdict::Reject, "REJECT ssz:"),
        (other_slot, Verdict::Ignore, "the slot of its envelope"),
        (waited, Verdict::Ignore, "deadline"),
        (
            served.single(&no_subnet),
            Verdict::Ignore,
            "no attestation subnet",
        ),
        (
            served.single(&other_index),
            Verdict::Reject,
            "AttestationDataIndex",
        ),
    ] {
        let (verdict, why) = served.judge(message).await;
        assert_eq!(verdict, want, "{why}");
        assert!(why.contains(reason), "{why}");
    }
    assert_eq!(verify.calls().len(), 0);
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
}

/// A vote for a payload takes its verdict from the EL's verdicts of the core, after the signature.
#[tokio::test(flavor = "multi_thread")]
async fn an_attestation_for_a_payload_takes_the_verdict_of_the_el() {
    let f = at_slot_2();
    let vote = single(&f, 1);
    let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
    let (verdict, why) = served.judge_single(&vote).await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("PayloadOptimistic"), "{why}");
}

/// An accepted attestation of slot 1 has no weight in slot 1. Once slot 1 is over, it has the weight
/// that the spec's `on_attestation` gives for its one attester, and a copy adds nothing. The clock is
/// stopped, so no turn of the core waits for a slot start.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_attestation_changes_the_fork_choice_weights() {
    for over in [false, true] {
        let mut f = fixture();
        let root = f.anchor.block_root;
        let slot = if over { SLOT + 1 } else { SLOT };
        let start = support::slot_start(&f, slot);
        let tick = u64::try_from(start).unwrap();
        f.core = f
            .core
            .with_clock(support::clock_at(start))
            .with_fork_choice(|store| fork_choice::on_tick(store, tick).unwrap());
        let vote = single(&f, 0);
        let attester = vote.0.attester_index;
        let mut spec = f.core.fork_choice().clone();
        assert_eq!(weight(&spec, root), 0);
        if over {
            // The aggregate of the same data with the bit of the first member only.
            let (signed, committee) = aggregate(&f, 0);
            let mut one = signed.message.aggregate;
            one.aggregation_bits = ProgressiveBitList::with_capacity(committee.len());
            one.aggregation_bits.set(0, true).unwrap();
            on_attestation(&mut spec, &Spec, &one, false).unwrap();
            let validator = f
                .core
                .state(&root)
                .unwrap()
                .validators
                .get(attester as usize);
            assert_eq!(weight(&spec, root), validator.unwrap().effective_balance);
        }

        let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
        let (verdict, why) = served.judge_single(&vote).await;
        assert_eq!(verdict, Verdict::Accept, "{why}");
        assert_eq!(served.judge_single(&vote).await.0, Verdict::Ignore);
        let core = served.into_core().await;
        let store = core.fork_choice();
        assert_eq!(core.dropped_votes(), 0);
        assert_eq!(weight(store, root), weight(&spec, root), "over: {over}");
        assert_eq!(
            store.latest_message(attester),
            spec.latest_message(attester)
        );
        assert_eq!(get_head(store), get_head(&spec));
    }
}

/// The PTC of [`SLOT`] on [`ptc_anchor`]. Validator 12 has three positions.
const PTC: [ValidatorIndex; 16] = [
    10, 11, 12, 13, 14, 15, 16, 12, 18, 19, 20, 21, 22, 23, 24, 12,
];

/// An anchor at [`SLOT`] with the committee [`PTC`] and a verified payload, 4.5 s into its slot. The
/// clock is stopped.
fn ptc_anchor() -> Fixture {
    let mut f = anchor_at(SLOT, |state| {
        // `get_ptc`: the window starts with the previous epoch.
        let at = usize::try_from(Minimal::slots_per_epoch() + SLOT).unwrap();
        *state.ptc_window.get_mut(at).unwrap() = PTC.to_vec().try_into().unwrap();
    });
    let clock = support::clock_at(support::slot_start(&f, SLOT) + 4_500);
    f.core = f
        .core
        .with_clock(clock)
        .with_payload_verified(f.anchor.block_root);
    f
}

/// A message of `validator` for the anchor of `f`: no blob data, and the payload if `present`.
fn ptc_message(f: &Fixture, validator: ValidatorIndex, present: bool) -> PayloadAttestationMessage {
    PayloadAttestationMessage {
        validator_index: validator,
        data: PayloadAttestationData {
            beacon_block_root: f.anchor.block_root,
            slot: SLOT,
            payload_present: present,
            blob_data_available: false,
        },
        signature: [7; 96],
    }
}

/// `payload_timeliness_vote` and `payload_data_availability_vote` of the head block of `core`.
fn ptc_votes(core: &ChainCore<Minimal>) -> [Vec<Option<bool>>; 2] {
    let (store, root) = (core.fork_choice(), core.head().block_root);
    [
        store.payload_timeliness_vote(root).unwrap().to_vec(),
        store.payload_data_availability_vote(root).unwrap().to_vec(),
    ]
}

/// The votes of [`ptc_votes`] with `present` and no blob data at the positions of `validator`.
fn votes_of(validator: ValidatorIndex, present: bool) -> [Vec<Option<bool>>; 2] {
    [present, false].map(|vote| PTC.map(|one| (one == validator).then_some(vote)).to_vec())
}

const NO_VOTES: [Option<bool>; 16] = [None; 16];

impl Served {
    /// The message of `message`, received now.
    fn ptc(&mut self, message: &PayloadAttestationMessage) -> pb::GossipMessage {
        let topic = pb::Topic::PayloadAttestationMessage;
        let kind = PayloadType::PayloadAttestationMessage;
        self.message_of(topic, kind, message.data.slot, message.as_ssz_bytes())
    }

    async fn judge_ptc(&mut self, message: &PayloadAttestationMessage) -> (Verdict, String) {
        let message = self.ptc(message);
        self.judge(message).await
    }
}

/// An accepted message votes in its own slot, at each position of its validator, as in the spec's
/// `on_payload_attestation_message`. Its one VerifyBls call has the index of the signer only. The
/// message does not move the head: that is the work of the next slot start.
#[tokio::test(flavor = "multi_thread")]
async fn ptc_message_reaches_fork_choice() {
    let f = ptc_anchor();
    let (anchor, message) = (f.anchor, ptc_message(&f, 12, true));
    let mut spec = f.core.fork_choice().clone();
    on_payload_attestation_message(&mut spec, &Spec, &message, false).unwrap();
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let accept = "gloas/payload_attestation_message: ACCEPT".to_owned();
    assert_eq!(served.judge_ptc(&message).await, (Verdict::Accept, accept));
    let calls = verify.calls();
    let [set] = &calls.concat()[..] else {
        panic!("one set, got {calls:?}");
    };
    let signer = Signer {
        validator_index: 12,
        namespace: KeyNamespace::Validator as i32,
        ..Default::default()
    };
    assert_eq!(set.signers, vec![signer]);

    let core = served.into_core().await;
    assert!(core.seen().has_payload_attestation(SLOT, 12));
    assert_eq!(ptc_votes(&core), votes_of(12, true));
    let (store, root) = (core.fork_choice(), anchor.block_root);
    assert_eq!(
        store.payload_timeliness_vote(root),
        spec.payload_timeliness_vote(root)
    );
    assert_eq!(
        store.payload_data_availability_vote(root),
        spec.payload_data_availability_vote(root)
    );
    assert_eq!(core.dropped_votes(), 0);
    assert_eq!(core.head(), anchor);
    let computed = get_head(store).unwrap();
    assert_eq!(computed.payload_status, fork_choice::PayloadStatus::Full);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_validator_outside_the_ptc_is_rejected() {
    let f = ptc_anchor();
    let message = ptc_message(&f, 17, true);
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let (verdict, why) = served.judge_ptc(&message).await;
    assert_eq!(verdict, Verdict::Reject, "{why}");
    assert!(why.contains("NotInPtc"), "{why}");
    assert_eq!(verify.calls().len(), 0);
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
    assert_eq!(ptc_votes(&core), [NO_VOTES; 2]);
}

/// The second message of a validator in a slot does not change its vote.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_ptc_message_of_the_slot_is_ignored() {
    let f = ptc_anchor();
    let [first, second] = [true, false].map(|present| ptc_message(&f, 12, present));
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    assert_eq!(served.judge_ptc(&first).await.0, Verdict::Accept);
    for copy in [&first, &second] {
        let (verdict, why) = served.judge_ptc(copy).await;
        assert_eq!(verdict, Verdict::Ignore, "{why}");
        assert!(why.contains("PayloadAttestationAlreadySeen"), "{why}");
    }
    assert_eq!(verify.calls().len(), 1, "a copy costs no VerifyBls call");
    let core = served.into_core().await;
    assert_eq!(ptc_votes(&core), votes_of(12, true));
}

/// A cl-verify that answers VALID once two calls wait for it.
struct Pair(Barrier);

impl BlsVerifier for Pair {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        self.0.wait().await;
        BlsOutcome::Valid
    }
}

/// Two messages of one validator are at cl-verify at the same time: one is ACCEPT, and only that one
/// votes.
#[tokio::test(flavor = "multi_thread")]
async fn two_ptc_messages_at_once_give_one_vote() {
    let f = ptc_anchor();
    let both = [true, false];
    let messages = both.map(|present| ptc_message(&f, 12, present));
    let mut served = Served::new(f, Arc::new(Pair(Barrier::new(2)))).await;
    let batch = messages.iter().map(|one| served.ptc(one)).collect();
    served.send(batch).await;
    let verdicts = served.verdicts().await.unwrap();
    let accepted = verdicts.iter().position(|v| v.verdict() == Verdict::Accept);
    let accepted = accepted.expect("one ACCEPT");
    let other = &verdicts[1 - accepted];
    assert_eq!(other.verdict(), Verdict::Ignore);
    let why = &other.reason;
    assert!(why.contains("PayloadAttestationAlreadySeen"), "{why}");
    let core = served.into_core().await;
    assert_eq!(ptc_votes(&core), votes_of(12, both[accepted]));
}

/// An INVALID signature is REJECT, and no verdict is IGNORE. Neither leaves a trace: the same core then
/// takes a valid copy.
#[tokio::test(flavor = "multi_thread")]
async fn a_ptc_message_without_a_valid_signature_changes_nothing() {
    for (answer, want, reason) in [
        (Answer::Invalid, Verdict::Reject, "InvalidSignature"),
        (Answer::Never, Verdict::Ignore, "no verdict by the deadline"),
        (Answer::Late, Verdict::Ignore, "no verdict by the deadline"),
    ] {
        let f = ptc_anchor();
        let message = ptc_message(&f, 12, true);
        let (anchor, block, config) = (f.anchor, f.block.clone(), f.config.clone());
        let mut served = Served::new(f, FakeVerify::new(answer)).await;
        let (verdict, why) = served.judge_ptc(&message).await;
        assert_eq!(verdict, want, "{why}");
        assert!(why.contains(reason), "{why}");
        let core = served.into_core().await;
        assert_eq!(core.seen(), &Seen::default(), "{answer:?}");
        assert_eq!(ptc_votes(&core), [NO_VOTES; 2], "{answer:?}");

        let f = Fixture {
            core,
            anchor,
            block,
            config,
        };
        let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
        assert_eq!(served.judge_ptc(&message).await.0, Verdict::Accept);
    }
}

/// The verdicts that need no signature check. REJECT is only for the two proofs.
#[tokio::test(flavor = "multi_thread")]
async fn a_ptc_message_is_judged_before_its_signature() {
    let f = ptc_anchor();
    let message = ptc_message(&f, 12, true);
    let verify = FakeVerify::new(Answer::Valid);
    let mut served = Served::new(f, Arc::clone(&verify)).await;
    let mut other_type = served.ptc(&message);
    envelope(&mut other_type).payload_type = PayloadType::SignedBeaconBlock as i32;
    let mut other_fork = served.ptc(&message);
    envelope(&mut other_fork).fork_digest = vec![1; 4];
    let mut other_slot = served.ptc(&message);
    envelope(&mut other_slot).slot = SLOT + 1;
    let mut waited = served.ptc(&message);
    waited.received_unix_ms -= u64::try_from(TIMEOUT.as_millis()).unwrap();
    let mut unknown_block = message.clone();
    unknown_block.data.beacon_block_root = Root::repeat_byte(9);
    let unknown_block = served.ptc(&unknown_block);
    let mut no_ssz = served.ptc(&message);
    envelope(&mut no_ssz).ssz.truncate(7);
    let mut past_registry = message.clone();
    past_registry.validator_index = u64::MAX;
    let past_registry = served.ptc(&past_registry);
    for (message, want, reason) in [
        (other_type, Verdict::Ignore, "no payload of the topic"),
        (other_fork, Verdict::Ignore, "dropped undecoded"),
        (other_slot, Verdict::Ignore, "the slot of its envelope"),
        (waited, Verdict::Ignore, "deadline"),
        (unknown_block, Verdict::Ignore, "UnknownBlock"),
        (no_ssz, Verdict::Reject, "REJECT ssz:"),
        (past_registry, Verdict::Reject, "UnknownValidator"),
    ] {
        let (verdict, why) = served.judge(message).await;
        assert_eq!(verdict, want, "{why}");
        assert!(why.contains(reason), "{why}");
    }
    assert_eq!(verify.calls().len(), 0);
    let core = served.into_core().await;
    assert_eq!(core.seen(), &Seen::default());
    assert_eq!(ptc_votes(&core), [NO_VOTES; 2]);
}

/// In the first 500 ms of the next slot, gossip still takes a message, and fork choice does not: the
/// spec's `on_payload_attestation_message` wants the current slot. The verdict stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_ptc_message_after_its_slot_is_accepted_without_a_vote() {
    let mut f = ptc_anchor();
    let slot_2 = support::slot_start(&f, SLOT + 1);
    let tick = u64::try_from(slot_2).unwrap();
    f.core = f
        .core
        .with_clock(support::clock_at(slot_2 + 400))
        .with_fork_choice(|store| fork_choice::on_tick(store, tick).unwrap());
    let message = ptc_message(&f, 12, true);
    let mut served = Served::new(f, FakeVerify::new(Answer::Valid)).await;
    let (verdict, why) = served.judge_ptc(&message).await;
    assert_eq!(verdict, Verdict::Accept, "{why}");
    let core = served.into_core().await;
    assert_eq!(ptc_votes(&core), [NO_VOTES; 2]);
    assert_eq!(core.dropped_votes(), 1);
}
