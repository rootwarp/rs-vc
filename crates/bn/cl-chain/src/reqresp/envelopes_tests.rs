#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::core::publish::ChainView;
use crate::core::Head;
use crate::persist::durable::PayloadStatus;
use crate::persist::envelopes::envelope_of;
use crate::reqresp::tests::by_range::{digest, link, schedule, server, wire_code};
use crate::reqresp::{DEFAULT_MAX_READS, MAX_CALLER_ENVELOPE_ANSWERS, MAX_ENVELOPE_ANSWERS};
use consensus_types::common::Fork;
use consensus_types::gloas::Checkpoint;
use consensus_types::{forked, Minimal};
use ethswarm_proto::chain as pb;
use ethswarm_proto::chain::req_resp_service_client::ReqRespServiceClient;
use ethswarm_proto::chain::req_resp_service_server::ReqRespService;
use ethswarm_proto::common::{ErrorCode, PayloadType};
use ipc::stub::StubStream;
use p2p_wire::testkit::{fulu_block, gloas_block};
use ssz::Encode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use store_schema::env::{test_writer, RoTxn, WriterEnv};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use tokio::sync::watch;
use tokio_stream::StreamExt;
use tonic::{Code, Request};

/// The first slot of Gloas in [`schedule`].
const GLOAS: u64 = 32;
const FINALIZED: u64 = 34;
const HEAD: u64 = 40;
/// A block on 36 that the chain of the head does not have.
const SIDE: u64 = 37;

fn payload(slot: u64) -> Root {
    [u8::try_from(slot).unwrap(); 32]
}

/// Blocks on each other at 31 (Fulu), 32, 34, 35, 36, 38 and 40. The one at 36 builds on the payload
/// of 34, so 35 is EMPTY. Each Gloas block has an envelope of `pad` more bytes, also [`SIDE`], but not
/// the one at `lost`.
struct Chain {
    _dir: tempfile::TempDir,
    env: Arc<WriterEnv>,
    roots: Vec<(u64, Root)>,
}

impl Chain {
    fn new(lost: Option<u64>, pad: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let env = test_writer(dir.path()).unwrap();
        let txn = txn::begin(&env).unwrap();
        let mut fulu = fulu_block::<Minimal>(31);
        fulu.message.parent_root = [7; 32].into();
        let fulu = forked::SignedBeaconBlock::Fulu(fulu).as_ssz_bytes();
        let mut roots = vec![blocks::put::<Minimal>(&txn, &schedule(), &fulu).unwrap()];
        for (slot, parent, builds_on) in [
            (32, 31, 31),
            (34, 32, 32),
            (35, 34, 34),
            (36, 35, 34),
            (SIDE, 36, 36),
            (38, 36, 36),
            (HEAD, 38, 38),
        ] {
            let parent = roots.iter().find(|(at, _)| *at == parent).unwrap().1;
            let mut block = gloas_block::<Minimal>(slot);
            block.message.parent_root = parent.into();
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            bid.block_hash = payload(slot).into();
            bid.parent_block_hash = payload(builds_on).into();
            let ssz = block.as_ssz_bytes();
            let (_, root) = blocks::put::<Minimal>(&txn, &schedule(), &ssz).unwrap();
            roots.push((slot, root));
            if Some(slot) != lost {
                let mut ssz = envelope_of(&block.message, root.into(), 0).as_ssz_bytes();
                ssz.resize(ssz.len() + pad, 0);
                envelopes::put(&txn, &ssz).unwrap();
            }
        }
        let at = |slot| roots.iter().find(|(at, _)| *at == slot).unwrap().1;
        let stamp = Stamp {
            head_seq: 1,
            head_root: at(HEAD),
            head_slot: HEAD,
            finalized_root: at(FINALIZED),
            finalized_slot: FINALIZED,
        };
        txn::commit(txn, Update::New(stamp)).unwrap();
        Self {
            _dir: dir,
            env: Arc::new(env),
            roots,
        }
    }

    fn root(&self, slot: u64) -> Root {
        self.roots.iter().find(|(at, _)| *at == slot).unwrap().1
    }

    /// The slots of the answer for a range, and its next slot.
    fn range(&self, full: bool, gloas: u64, range: (u64, u64)) -> Result<(Vec<u64>, u64), Refusal> {
        let head = (self.root(HEAD), full);
        let (rows, next) = full_envelopes(self.env.as_ref(), head, gloas, range, soon())?;
        Ok((self.slots(&rows), next))
    }

    fn by_root(&self, roots: &[Root]) -> Result<(Vec<u64>, usize), Refusal> {
        let (rows, next) = unfinalized_envelopes(self.env.as_ref(), roots, soon())?;
        Ok((self.slots(&rows), next))
    }

    fn slots(&self, rows: &[StoredBlock]) -> Vec<u64> {
        let slot = |row: &StoredBlock| {
            assert_eq!(row.root, self.root(row.slot));
            let of = envelopes::slot_and_root(&row.ssz);
            assert_eq!(of, Some((row.slot, row.root)));
            row.slot
        };
        rows.iter().map(slot).collect()
    }
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(60)
}

#[test]
fn a_range_has_the_full_blocks_of_the_chain_of_the_head() {
    let chain = Chain::new(None, 0);
    let range = |full, start, count| chain.range(full, GLOAS, (start, count)).unwrap();
    assert_eq!(range(true, 31, 128), (vec![32, 34, 36, 38, HEAD], 159));
    assert_eq!(
        range(false, 31, 128),
        (vec![32, 34, 36, 38], 159),
        "EMPTY head"
    );
    assert_eq!(
        range(true, 0, 33),
        (vec![32], 33),
        "the blocks before Gloas"
    );
    assert_eq!(range(true, 33, 2), (vec![34], 35), "35 builds on 34");
    assert_eq!(range(true, 35, 1), (vec![], 36), "EMPTY");
    assert_eq!(range(true, SIDE, 1), (vec![], 38), "not on the chain");
    assert_eq!(range(true, HEAD + 1, 5), (vec![], 46));
    assert_eq!(range(true, 34, 0), (vec![], 34));
}

#[test]
fn a_range_ends_before_a_full_block_with_no_row() {
    let chain = Chain::new(Some(36), 0);
    let range = |start| chain.range(true, GLOAS, (start, 128)).unwrap();
    assert_eq!(range(32), (vec![32, 34], 36));
    assert_eq!(range(36), (vec![], 36));
    assert_eq!(range(37), (vec![38, HEAD], 165));
}

#[test]
fn a_range_below_the_stored_chain_is_unavailable() {
    let chain = Chain::new(None, 0);
    let env = chain.env.as_ref();
    let range = |head, start| {
        let answer = full_envelopes(env, (head, false), GLOAS, (start, 1), soon());
        answer.map(|(rows, next)| (rows.len(), next))
    };
    // Two chains whose first block has a parent that is not stored.
    for (slot, lowest) in [(HEAD + 8, HEAD + 8), (GLOAS, 0)] {
        let mut block = gloas_block::<Minimal>(slot);
        block.message.parent_root = [0xee; 32].into();
        let txn = txn::begin(env).unwrap();
        let ssz = block.as_ssz_bytes();
        let (_, root) = blocks::put::<Minimal>(&txn, &schedule(), &ssz).unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(range(root, lowest), Ok((0, lowest + 1)));
        let below = range(root, lowest.max(GLOAS + 1) - 1);
        assert_eq!(below.is_ok(), slot == GLOAS, "{below:?}");
    }
    let refused = range([0xee; 32], HEAD);
    assert!(
        matches!(refused, Err(Refusal::Unavailable(_))),
        "{refused:?}"
    );
}

/// The walk from the head down to the start of a range has a budget of visits: the blocks at 40, 38,
/// 36 and 35 here. One visit short of it, the answer is an overload and not `ResourceUnavailable`,
/// which the peer would get as `3`.
#[test]
fn a_range_past_the_visit_budget_is_overloaded() {
    let chain = Chain::new(None, 0);
    let (env, head) = (chain.env.as_ref(), (chain.root(HEAD), true));
    let range = |visits| {
        let answer = full_within(env, head, GLOAS, (35, 2), soon(), visits);
        answer.map(|(rows, next)| (chain.slots(&rows), next))
    };
    assert_eq!(range(4), Ok((vec![36], 37)));
    let refusal = range(3).unwrap_err();
    assert!(refusal.to_string().contains("walk"), "{refusal}");
    let code = wire_code(&refusal);
    assert_eq!(code, ErrorCode::Overloaded);
    assert_ne!(code, ErrorCode::ResourceUnavailable);
}

#[test]
fn an_answer_ends_at_its_budget() {
    // Two fit in one answer, and three do not.
    let chain = Chain::new(None, 3 << 20);
    assert_eq!(chain.range(true, GLOAS, (32, 128)), Ok((vec![32, 34], 36)));
    let roots = [38, 36, HEAD].map(|slot| chain.root(slot));
    assert_eq!(chain.by_root(&roots), Ok((vec![38, 36], 2)));
    // One alone is served over the budget.
    let chain = Chain::new(None, 9 << 20);
    assert_eq!(chain.range(true, GLOAS, (32, 128)), Ok((vec![32], 34)));
}

#[test]
fn by_root_has_each_envelope_above_finality_once() {
    let chain = Chain::new(Some(36), 0);
    let mut roots = [38, FINALIZED, SIDE, 38, 36, 35]
        .map(|slot| chain.root(slot))
        .to_vec();
    roots.push([0xee; 32]);
    assert_eq!(chain.by_root(&roots), Ok((vec![38, SIDE, 35], 7)));
    assert_eq!(chain.by_root(&[]), Ok((vec![], 0)));

    let dir = tempfile::tempdir().unwrap();
    let refused = unfinalized_envelopes(&test_writer(dir.path()).unwrap(), &roots, soon());
    assert!(matches!(refused, Err(Refusal::Unavailable(_))), "no stamp");
}

#[test]
fn a_request_over_128_is_invalid_and_a_late_read_fails() {
    let chain = Chain::new(None, 0);
    let refused = chain.range(true, GLOAS, (32, 129));
    assert!(matches!(refused, Err(Refusal::Invalid(_))), "{refused:?}");
    let refused = chain.by_root(&[[1; 32]; 129]);
    assert!(matches!(refused, Err(Refusal::Invalid(_))), "{refused:?}");

    let (env, head) = (chain.env.as_ref(), (chain.root(HEAD), true));
    let late = full_envelopes(env, head, GLOAS, (32, 1), Instant::now());
    assert!(matches!(late, Err(Refusal::Store(_))), "{late:?}");
    let late = unfinalized_envelopes(env, &[chain.root(38)], Instant::now());
    assert!(matches!(late, Err(Refusal::Store(_))), "{late:?}");
}

/// The view of a core whose head is the block at [`HEAD`].
fn view(chain: &Chain, payload_status: PayloadStatus) -> ChainView {
    let checkpoint = Checkpoint {
        epoch: 0,
        root: [0; 32].into(),
    };
    ChainView {
        head: Head {
            block_root: chain.root(HEAD).into(),
            slot: HEAD,
            state_root: [0; 32].into(),
            payload_status,
        },
        optimistic: false,
        anchor_slot: 31,
        finalized: checkpoint.clone(),
        finalized_slot: 31,
        fork: Fork {
            previous_version: [0; 4],
            current_version: [0; 4],
            epoch: 0,
        },
        state_justified: checkpoint.clone(),
        state_finalized: checkpoint,
        seq: 1,
    }
}

/// The frames of an answer: the slots of its envelopes, its last `next_*`, and its error code. Each
/// envelope must be as stored, with the digest of its epoch.
macro_rules! frames {
    ($chain:expr, $answer:expr, $frame:ident, $next:ident) => {{
        let mut stream = $answer.into_inner();
        let hello = stream.next().await.unwrap().unwrap().frame;
        assert!(matches!(hello, Some(pb::$frame::Frame::Hello(_))));
        let (mut rows, mut next, mut code) = (Vec::new(), None, None);
        while let Some(frame) = stream.next().await {
            let Some(pb::$frame::Frame::Body(body)) = frame.unwrap().frame else {
                panic!("a second hello");
            };
            assert_eq!((next, code), (None, None), "a body after the last one");
            next = body.$next;
            match body.item.and_then(|item| item.result) {
                Some(pb::response_chunk::Result::Chunk(e)) => {
                    assert_eq!(e.seq, rows.len() as u64 + 1);
                    assert_eq!(e.fork_digest, digest(e.slot));
                    let kind = PayloadType::SignedExecutionPayloadEnvelope;
                    assert_eq!(e.payload_type, kind as i32);
                    let root = e.root.try_into().unwrap();
                    let (slot, ssz) = (e.slot, e.ssz);
                    rows.push(StoredBlock { slot, root, ssz });
                }
                Some(pb::response_chunk::Result::Error(e)) => code = Some(e.code),
                None => assert!(next.is_some(), "an empty body"),
            }
        }
        ($chain.slots(&rows), next, code)
    }};
}

#[tokio::test]
async fn the_calls_stream_the_envelopes_and_close_with_the_next_one() {
    let chain = Chain::new(Some(36), 0);
    let hello = Some(link().local());
    let range = |start_slot, count| {
        Request::new(pb::PayloadEnvelopesByRangeRequest {
            start_slot,
            count,
            hello: hello.clone(),
        })
    };
    let by_root = |roots: Vec<Vec<u8>>| {
        Request::new(pb::PayloadEnvelopesByRootRequest {
            roots,
            hello: hello.clone(),
        })
    };

    let (_dir, stub) = server(None, DEFAULT_MAX_READS);
    let answer = stub.payload_envelopes_by_range(range(32, 8)).await;
    let last = answer.unwrap().into_inner().skip(1).next().await.unwrap();
    assert_eq!(last.unwrap_err().code(), Code::Unimplemented);
    let answer = stub.payload_envelopes_by_root(by_root(vec![])).await;
    let last = answer.unwrap().into_inner().skip(1).next().await.unwrap();
    assert_eq!(last.unwrap_err().code(), Code::Unimplemented);

    let (views, watched) = watch::channel(None);
    let served = stub.serving_envelopes(Arc::clone(&chain.env) as Arc<dyn BlockStore>, watched);
    macro_rules! ranged {
        ($start:expr, $count:expr) => {{
            let answer = served.payload_envelopes_by_range(range($start, $count));
            frames!(
                chain,
                answer.await.unwrap(),
                payload_envelopes_by_range_response,
                next_slot
            )
        }};
    }
    let unavailable = Some(ErrorCode::ResourceUnavailable as i32);
    assert_eq!(ranged!(32, 8), (vec![], None, unavailable), "no anchor");

    views.send_replace(Some(view(&chain, PayloadStatus::Full)));
    assert_eq!(ranged!(31, 128), (vec![32, 34], Some(36), None));
    assert_eq!(ranged!(37, 4), (vec![38, HEAD], Some(41), None));
    views.send_replace(Some(view(&chain, PayloadStatus::Empty)));
    assert_eq!(ranged!(37, 4), (vec![38], Some(41), None));

    let roots = [SIDE, FINALIZED, 38].map(|slot| chain.root(slot).to_vec());
    let answer = served.payload_envelopes_by_root(by_root(roots.to_vec()));
    let got = frames!(
        chain,
        answer.await.unwrap(),
        payload_envelopes_by_root_response,
        next_index
    );
    assert_eq!(got, (vec![SIDE, 38], Some(3), None));
    let answer = served.payload_envelopes_by_root(by_root(vec![vec![1; 31]]));
    let got = frames!(
        chain,
        answer.await.unwrap(),
        payload_envelopes_by_root_response,
        next_index
    );
    assert_eq!(got, (vec![], None, Some(ErrorCode::Invalid as i32)));
}

/// The env of a chain, whose reads wait while it is shut.
struct Gated {
    env: Arc<WriterEnv>,
    shut: AtomicBool,
}

impl BlockStore for Gated {
    fn read_txn(&self) -> Result<RoTxn<'_>, String> {
        while self.shut.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.env.read_txn()
    }
}

/// An answer that is open holds its place, and a call past the last place is refused with no read.
/// So does a read whose caller is gone.
#[tokio::test]
async fn an_open_envelope_answer_holds_its_place() {
    let chain = Chain::new(None, 0);
    let store = Arc::new(Gated {
        env: Arc::clone(&chain.env),
        shut: AtomicBool::new(false),
    });
    let (_dir, server) = server(None, DEFAULT_MAX_READS);
    let (_views, watched) = watch::channel(None);
    let server = server.serving_envelopes(Arc::clone(&store) as Arc<dyn BlockStore>, watched);
    let ask = || async {
        let request = pb::PayloadEnvelopesByRootRequest {
            roots: vec![chain.root(38).to_vec()],
            hello: Some(link().local()),
        };
        let answer = server.payload_envelopes_by_root(Request::new(request));
        answer.await.unwrap()
    };
    let mut open = Vec::new();
    for _ in 0..MAX_ENVELOPE_ANSWERS {
        open.push(ask().await);
    }
    type Answer = tonic::Response<StubStream<pb::PayloadEnvelopesByRootResponse>>;
    let read = |answer: Answer| async {
        frames!(
            chain,
            answer,
            payload_envelopes_by_root_response,
            next_index
        )
    };
    let refused = (vec![], None, Some(ErrorCode::Overloaded as i32));
    assert_eq!(read(ask().await).await, refused);
    open.pop();
    let served = (vec![38], Some(1), None);
    tokio::time::timeout(Duration::from_secs(1), async {
        while read(ask().await).await != served {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the place of the closed answer");

    drop(open);
    tokio::time::sleep(Duration::from_millis(50)).await;
    store.shut.store(true, Ordering::SeqCst);
    for _ in 0..MAX_ENVELOPE_ANSWERS {
        let gone = tokio::time::timeout(Duration::from_millis(20), ask()).await;
        assert!(gone.is_err(), "a read that waits");
    }
    let last = tokio::time::timeout(Duration::from_secs(1), ask()).await;
    store.shut.store(false, Ordering::SeqCst);
    assert_eq!(read(last.expect("no read")).await, refused);
}

/// The HTTP/2 layer keeps the bytes of an answer that its client does not read, after the last frame
/// is on its way. Such answers are bounded too, by range and by root together, for each caller UID:
/// another one still has a place. A client that goes away makes room.
#[tokio::test(flavor = "multi_thread")]
async fn the_answers_that_clients_do_not_read_are_bounded() {
    let chain = Chain::new(None, 4 << 20);
    let (_dir, server) = server(None, DEFAULT_MAX_READS);
    let (_views, watched) = watch::channel(Some(view(&chain, PayloadStatus::Full)));
    let server = server.serving_envelopes(Arc::clone(&chain.env) as Arc<dyn BlockStore>, watched);
    let places = server.answers.clone();
    let uid = ipc::peercred::effective_uid();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cl-chain.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let routes = tonic::service::Routes::new(server.into_service());
    let end = std::future::pending();
    tokio::spawn(ipc::stub::serve_uds(listener, routes, end));
    let free = |within| {
        let places = places.clone();
        let free = async move {
            while places.try_take(Some(uid)).is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(within, free)
    };
    let mut unread: Vec<Box<dyn std::any::Any>> = Vec::new();
    for n in 0..MAX_CALLER_ENVELOPE_ANSWERS {
        let place = free(Duration::from_secs(10)).await;
        assert!(place.is_ok(), "no place after {n} answers");
        let channel = ipc::uds::connect_path(&path, uid).await.unwrap();
        let mut client = ReqRespServiceClient::new(channel);
        let hello = Some(link().local());
        if n % 2 == 0 {
            let request = pb::PayloadEnvelopesByRangeRequest {
                start_slot: 38,
                count: 1,
                hello,
            };
            let answer = client.payload_envelopes_by_range(request).await.unwrap();
            unread.push(Box::new((client, answer)));
        } else {
            let request = pb::PayloadEnvelopesByRootRequest {
                roots: vec![chain.root(38).to_vec()],
                hello,
            };
            let answer = client.payload_envelopes_by_root(request).await.unwrap();
            unread.push(Box::new((client, answer)));
        }
    }
    assert!(free(Duration::from_secs(1)).await.is_err(), "a place more");
    assert!(places.try_take(None).is_some(), "the share of another one");
    unread.pop();
    let place = free(Duration::from_secs(10)).await;
    place.expect("the place of the client that is gone");
}
