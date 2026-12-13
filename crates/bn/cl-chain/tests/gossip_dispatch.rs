#![allow(clippy::unwrap_used, clippy::expect_used)]

//! `GossipService/Validate` of the chain core over a Unix socket: the `beacon_block` topic, with a
//! fake cl-verify for the signatures. The block is the slot 1 block of the pinned export, on its
//! genesis anchor. Each test settles the fences of its verdicts as cl-p2p does.

#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, CoreSender};
use cl_chain::engine::client::FcuOutcome;
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink};
use cl_chain::gossip::{Dispatch, GossipServer, MAX_BATCH_MESSAGES};
use cl_chain::probe::service::{chain_link, ProbeNetwork};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use consensus_types::gloas::SignedBeaconBlock;
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, Verdict};
use ethswarm_proto::engine::{ForkchoiceUpdatedResponse, PayloadStatus, PayloadStatusKind};
use ethswarm_proto::verify::BlsSet;
use gossip_validation::Seen;
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::{system_ms, Generation};
use network_config::Genesis;
use pb::gossip_service_client::GossipServiceClient;
use ssz::Encode;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use support::{anchored, fixture, proposer_set, Answer, FakeVerify, Fixture, QUEUE};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

/// The slot of the block of the tests.
const SLOT: u64 = 1;
/// The time of each message: more than in production, so that a slow machine is in time.
const TIMEOUT: Duration = Duration::from_millis(1_500);

/// A chain core behind the served `GossipService`, and the open `Validate` stream of cl-p2p.
struct Served {
    net: ProbeNetwork,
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
    /// The core of `f`, whose own VerifyBls calls take 2 s and end VALID. `verifier` has the calls
    /// of gossip.
    async fn new<V: BlsVerifier + 'static>(f: Fixture, verifier: Arc<V>) -> Self {
        let state = f.core.state(&f.anchor.block_root).unwrap();
        let genesis = Genesis {
            genesis_time: state.genesis_time,
            genesis_validators_root: *state.genesis_validators_root,
        };
        let net = ProbeNetwork::new("cl-chain/test", f.config, genesis).unwrap();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let (core, items) = queue::<Minimal>(QUEUE);
        let slow = FakeVerify::new(Answer::ValidAfter(Duration::from_secs(2)));
        let writer = f.core.spawn(items, slow, Handle::current()).unwrap();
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

    /// The message of `block`, received now. Its message ID is its `Envelope.seq`.
    fn message(&mut self, block: &SignedBeaconBlock<Minimal>) -> pb::GossipMessage {
        self.seq += 1;
        pb::GossipMessage {
            message_id: vec![u8::try_from(self.seq).unwrap(); 20],
            topic: pb::Topic::BeaconBlock as i32,
            payload: Some(Envelope {
                fork_digest: self.net.digest_at(0).unwrap().to_vec(),
                slot: block.message.slot,
                ssz: block.as_ssz_bytes(),
                payload_type: PayloadType::SignedBeaconBlock as i32,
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
        self.send(vec![message]).await;
        let one = self.verdicts().await.unwrap().remove(0);
        (one.verdict(), one.reason)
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
async fn a_valid_block_is_accepted_once_and_not_imported() {
    let f = fixture();
    let mut set = proposer_set(f.core.state(&f.anchor.block_root).unwrap(), &f.block);
    // Gossip sends the index of the signer only.
    set.signers[0].inline_pubkey = Vec::new();
    let (anchor, verify) = (f.anchor, FakeVerify::new(Answer::Valid));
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
    support::assert_head_stays(&core, anchor);
    assert_eq!(core.pre_states(), 1, "the block is not imported");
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

/// The verdict is in time, but an import holds the core until after the deadline. The block is
/// IGNORE at the deadline, and the core does not add its key later.
#[tokio::test(flavor = "multi_thread")]
async fn a_busy_core_ignores_and_does_not_add_the_key_later() {
    let gate = Arc::new(Gate::default());
    let mut served = Served::new(fixture(), Arc::clone(&gate)).await;
    let block = served.block.clone();
    let import = served.core.clone();
    let hold = async {
        gate.is_called().await;
        // Each VerifyBls call of this import takes 2 s.
        let imported = import.import(block.clone()).unwrap();
        // The import goes before a gossip item, so it is in front of the commit.
        gate.open.notify_one();
        imported.await.unwrap();
    };
    let ((), (verdict, why)) = tokio::join!(hold, served.validate(&block));
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    assert!(why.contains("chain core"), "{why}");
    drop(import);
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
    other_topic.topic = pb::Topic::ExecutionPayload as i32;
    add(other_topic, Verdict::Ignore, "no validation");
    let mut unknown_topic = served.message(&block);
    unknown_topic.topic = 99;
    add(unknown_topic, Verdict::Ignore, "no validation");
    let mut other_type = served.message(&block);
    envelope(&mut other_type).payload_type = PayloadType::DataColumnSidecar as i32;
    add(other_type, Verdict::Ignore, "no block");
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
