//! BeaconBlocksByRoot answers over the `blocks::testing` fixture: the chain-first split with
//! its IPC calls, a block imported between them, half failures, deadlines, the store-stream
//! pool and the send budget.

use super::{cost, Held};
use crate::rpc::blocks::testing::{self as fixture, block, failed, Act, Fake, Step};
use crate::rpc::blocks::{
    ByRangeResponder, Half, RootItem, ServedBlock, BLOCK_LOOKUP_TIMEOUT, MAX_CHAIN_ANSWERS,
};
use crate::rpc::blocks_head::{
    MAX_BYHEAD_STORE_STREAMS, MAX_BYHEAD_STORE_STREAMS_PER_IP, STORE_STREAM_WAIT,
};
use crate::rpc::codec::{Answer, Deadlines, InboundCodec, ReceivedChunk, RpcCodec, RpcRequest};
use crate::rpc::limits::{DEFAULT_MAX_BLOCK_LOOKUPS_PER_IP, DEFAULT_MAX_QUEUED_BYTES_PER_PEER};
use crate::rpc::metrics::RpcMetrics;
use crate::rpc::responder::{testing, Responder, StreamedAnswer};
use consensus_types::caps::NetworkCaps;
use consensus_types::{forked, ForkName, Minimal};
use libp2p::request_response::Codec as _;
use p2p_wire::rpc::codec::max_response_chunk_len;
use p2p_wire::rpc::messages::{
    BlocksByHeadV1Request, BlocksByRangeV2Request, BlocksByRootV2Request,
};
use p2p_wire::rpc::protocols::{Protocol, Request, Response, ResponseChunk, ResultCode};
use p2p_wire::testkit::{self as wire, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST};
use prometheus_client::registry::Registry;
use proptest::prelude::*;
use ssz::Encode as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

type E = Minimal;
const ROOT: Protocol = Protocol::BlocksByRootV2;
const LOOKUPS: usize = 16;
const ROOMY: usize = 1 << 20;
const UNKNOWN: [u8; 32] = [0xee; 32];

fn by_root(roots: &[[u8; 32]]) -> Request {
    let roots: Vec<_> = roots.iter().map(|r| (*r).into()).collect();
    Request::BlocksByRoot(BlocksByRootV2Request(roots.try_into().unwrap()))
}

fn metrics() -> RpcMetrics {
    RpcMetrics::register(&mut Registry::default())
}

/// The production range responder over `fake` and the ByRoot responder it builds.
fn responders(fake: &Fake, metrics: &RpcMetrics) -> (Arc<dyn Responder<E>>, ByRangeResponder) {
    let range = ByRangeResponder::new(
        Arc::new(fake.clone()),
        LOOKUPS,
        DEFAULT_MAX_BLOCK_LOOKUPS_PER_IP,
        Some(metrics.clone()),
    );
    (Arc::new(range.root_responder()), range)
}

/// Writes `stream` as the stream's writer does, to a requester taking every write at once.
async fn write(stream: StreamedAnswer) -> Vec<u8> {
    let contexts = testing::serving_table(NetworkCaps::PRESET_BOUND);
    let mut writer = InboundCodec::new(RpcCodec::<E>::new(contexts, Deadlines::default()));
    let mut sent = futures::io::Cursor::new(Vec::new());
    let answer = Answer::streamed(stream, None, None);
    writer
        .write_response(&ROOT, &mut sent, answer)
        .await
        .unwrap();
    sent.into_inner()
}

/// `responder`'s answer to `request` from a fresh peer at `ip`, as the requester reads it.
async fn serve_from(
    responder: &Arc<dyn Responder<E>>,
    ip: Option<IpAddr>,
    request: Request,
) -> Vec<ReceivedChunk<E>> {
    let (stream, _, _) = testing::start_from(responder, ip, request.clone(), ROOMY);
    read_back(stream, request).await.1
}

/// The answer `stream` to `request` as written, and as the requester reads it.
async fn read_back(stream: StreamedAnswer, request: Request) -> (Vec<u8>, Vec<ReceivedChunk<E>>) {
    let wire = write(stream).await;
    let contexts = Arc::new(wire::context_table());
    let mut codec = RpcCodec::<E>::new(contexts, Deadlines::default());
    let mut sent = futures::io::sink();
    let valid = RpcRequest::Valid(request);
    codec.write_request(&ROOT, &mut sent, valid).await.unwrap();
    let chunks = codec.read_response(&ROOT, &mut &wire[..]).await.unwrap();
    (wire, chunks)
}

async fn serve(responder: &Arc<dyn Responder<E>>, request: Request) -> Vec<ReceivedChunk<E>> {
    serve_from(responder, None, request).await
}

/// The roots of the blocks of `chunks`, which must all be blocks.
fn roots_of(chunks: &[ReceivedChunk<E>]) -> Vec<[u8; 32]> {
    chunks
        .iter()
        .map(|c| match &c.chunk {
            ResponseChunk::Success(Response::Block(b)) => b.message_root().0,
            other => panic!("not a block: {other:?}"),
        })
        .collect()
}

fn only_error(chunks: &[ReceivedChunk<E>]) -> Option<ResultCode> {
    match chunks {
        [ReceivedChunk {
            context: None,
            chunk: ResponseChunk::Error { code, .. },
        }] => Some(*code),
        _ => None,
    }
}

/// The fork block at 36 (on 35, off the head's chain) and an orphan at 12 (on 11, below
/// the finalized slot 20), both held.
fn forks(fake: &Fake) -> (ServedBlock, ServedBlock) {
    let above = block(36, fixture::at(35).root, 9);
    let below = block(12, fixture::at(11).root, 7);
    fake.add(above.clone());
    fake.add(below.clone());
    (above, below)
}

fn at(slot: u64) -> [u8; 32] {
    fixture::at(slot).root
}

async fn closed(fake: &Fake) {
    for _ in 0..64 {
        if fake.open() == 0 {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("{} lookups still open", fake.open());
}

/// Chain first, then the store for the misses, one call each, in request order: an
/// unfinalized canonical root and the fork block above finality from cl-chain, finalized
/// roots (the finalized slot's own included) from cl-store; an unknown root and the orphan
/// below finality get no chunk, a duplicate is served once. Each chunk carries the digest
/// of its block's epoch and is the block as stored. A request cl-chain answers whole never
/// reaches cl-store.
#[tokio::test(start_paused = true)]
async fn byroot_chain_first_then_store() {
    let fake = Fake::new();
    let (fork, orphan) = forks(&fake);
    let (responder, range) = responders(&fake, &metrics());
    let asked = [
        at(30),
        at(10),
        fork.root,
        UNKNOWN,
        at(30),
        orphan.root,
        at(20),
    ];
    let chunks = serve(&responder, by_root(&asked)).await;
    assert_eq!(roots_of(&chunks), [at(30), at(10), fork.root, at(20)]);
    let unique = vec![at(30), at(10), fork.root, UNKNOWN, orphan.root, at(20)];
    let misses = vec![at(10), UNKNOWN, orphan.root, at(20)];
    assert_eq!(
        fake.root_calls(),
        [(Half::Chain, unique), (Half::Store, misses)],
        "one call per half, the store asked for the misses only"
    );
    for (chunk, slot) in chunks.iter().zip([30, 10, 36, 20]) {
        let (digest, fork_name) = match slot / 8 {
            0..=1 => (FULU_DIGEST, ForkName::Fulu),
            2..=3 => (FULU_BPO_DIGEST, ForkName::Fulu),
            _ => (GLOAS_DIGEST, ForkName::Gloas),
        };
        assert_eq!(chunk.context, Some(digest), "slot {slot}");
        let ResponseChunk::Success(Response::Block(b)) = &chunk.chunk else {
            panic!("a block");
        };
        assert_eq!((b.slot(), b.fork_name()), (slot, fork_name));
        let stored = if slot == 36 {
            fork.clone()
        } else {
            fixture::at(slot)
        };
        assert_eq!(b.as_ssz_bytes(), stored.ssz, "slot {slot}");
    }

    let chunks = serve(&responder, by_root(&[at(40), at(21), at(40)])).await;
    assert_eq!(roots_of(&chunks), [at(40), at(21)]);
    assert_eq!(
        fake.root_calls(),
        [(Half::Chain, vec![at(40), at(21)])],
        "nothing left for the store"
    );
    let chunks = serve(&responder, by_root(&[UNKNOWN])).await;
    assert!(chunks.is_empty(), "an unknown root: no chunk, {chunks:?}");
    assert_eq!(fake.root_calls().len(), 2);
    let chunks = serve(&responder, by_root(&[])).await;
    assert!(chunks.is_empty());
    assert_eq!(fake.root_calls(), [], "no root: nothing asked");
    closed(&fake).await;
    assert_eq!(range.free_lookups(), LOOKUPS);
    assert_eq!(range.held_store_streams(), 0);
}

/// cl-store reads after cl-chain, so a root it names as unfinalized that cl-chain did not serve was
/// imported between the two reads: it gets no chunk, cl-store is not asked again, and nothing is
/// counted as a failure. The rest of the answer is whole.
#[tokio::test(start_paused = true)]
async fn byroot_block_imported_between_the_halves_gets_no_chunk() {
    let metrics = metrics();
    let fake = Fake::new();
    let (responder, _) = responders(&fake, &metrics);
    let late = block(41, at(40), 3);
    fake.import_late(late.clone());
    let asked = [at(18), late.root, at(30), at(10)];
    let chunks = serve(&responder, by_root(&asked)).await;
    assert_eq!(roots_of(&chunks), [at(18), at(30), at(10)]);
    assert_eq!(
        fake.root_calls(),
        [
            (Half::Chain, asked.to_vec()),
            (Half::Store, vec![at(18), late.root, at(10)]),
        ],
        "one call per half"
    );
    let chunks = serve(&responder, by_root(&[late.root])).await;
    assert!(chunks.is_empty(), "an empty success: {chunks:?}");
    assert_eq!(fake.root_calls().len(), 2);
    assert_eq!(metrics.block_lookup_failures("store", "contract"), 0);
}

/// A half answers each root asked for at most once, as a block or as a name, in request order, and
/// each block is the one its envelope names. A half that breaks that adds nothing, not even the
/// good blocks before the break, and is counted as `contract`; the other half still goes out.
#[tokio::test(start_paused = true)]
async fn byroot_half_out_of_contract_adds_nothing() {
    let served = |slot| RootItem::Block(fixture::at(slot));
    let named = RootItem::Unfinalized;
    let renamed = |slot, root| {
        RootItem::Block(ServedBlock {
            root,
            ..fixture::at(slot)
        })
    };
    let asked = [at(10), at(30), at(11), at(12)];
    for (case, items) in [
        (
            "named twice",
            vec![served(10), named(at(11)), named(at(11))],
        ),
        ("served and named", vec![served(10), named(at(10))]),
        ("named and served", vec![named(at(10)), served(10)]),
        ("named, not asked for", vec![served(10), named(UNKNOWN)]),
        ("served, not asked for", vec![served(10), served(13)]),
        ("served twice", vec![served(10), served(10)]),
        ("blocks out of order", vec![served(11), served(10)]),
        ("names out of order", vec![served(12), named(at(11))]),
        ("another block", vec![served(10), renamed(13, at(11))]),
    ] {
        let metrics = metrics();
        let fake = Fake::new();
        let (responder, _) = responders(&fake, &metrics);
        fake.answer_roots(Half::Store, items);
        let chunks = serve(&responder, by_root(&asked)).await;
        assert_eq!(roots_of(&chunks), [at(30)], "{case}");
        let counted = metrics.block_lookup_failures("store", "contract");
        assert_eq!(counted, 1, "{case}");
    }

    let asked = [at(30), at(10), at(31)];
    for (case, items) in [
        ("another block", vec![served(30), renamed(32, at(31))]),
        ("out of order", vec![served(31), served(30)]),
    ] {
        let metrics = metrics();
        let fake = Fake::new();
        let (responder, _) = responders(&fake, &metrics);
        fake.answer_roots(Half::Chain, items);
        let chunks = serve(&responder, by_root(&asked)).await;
        assert_eq!(roots_of(&chunks), [at(10)], "{case}");
        let counted = metrics.block_lookup_failures("chain", "contract");
        assert_eq!(counted, 1, "{case}");
    }
}

/// A half that fails adds nothing and is counted; the other half's blocks still go out.
/// With none found the answer is `2`, whatever code the source gave (#1858). A half that answers a
/// block of a root it was not asked for breaks the contract: none of its blocks is served.
#[tokio::test(start_paused = true)]
async fn byroot_half_failures() {
    let metrics = metrics();
    let fake = Fake::new();
    let (responder, range) = responders(&fake, &metrics);
    let asked = [at(30), at(10)];
    let chain_down = failed(ResultCode::ServerError, "status");
    fake.script(Step::Open(Half::Chain), Act::Fail(chain_down.clone()));
    let chunks = serve(&responder, by_root(&asked)).await;
    assert_eq!(roots_of(&chunks), [at(10)], "the store's half");
    assert_eq!(fake.root_calls()[1], (Half::Store, asked.to_vec()));
    assert_eq!(metrics.block_lookup_failures("chain", "status"), 1);
    let chunks = serve(&responder, by_root(&[at(30)])).await;
    assert_eq!(only_error(&chunks), Some(ResultCode::ServerError));

    let fake = Fake::new();
    let (responder, _) = responders(&fake, &metrics);
    let store_down = failed(ResultCode::ResourceUnavailable, "status");
    fake.script(Step::Open(Half::Store), Act::Fail(store_down));
    let chunks = serve(&responder, by_root(&asked)).await;
    assert_eq!(roots_of(&chunks), [at(30)], "the chain's half");
    let chunks = serve(&responder, by_root(&[at(10)])).await;
    assert_eq!(only_error(&chunks), Some(ResultCode::ServerError));
    assert_eq!(metrics.block_lookup_failures("store", "status"), 2);
    fake.script(Step::Open(Half::Chain), Act::Fail(chain_down));
    let chunks = serve(&responder, by_root(&asked)).await;
    assert_eq!(
        only_error(&chunks),
        Some(ResultCode::ServerError),
        "both failed"
    );

    let fake = Fake::new();
    let (responder, _) = responders(&fake, &metrics);
    fake.replace(30, block(30, [9; 32], 5));
    let chunks = serve(&responder, by_root(&[at(30), at(31), at(10)])).await;
    assert_eq!(roots_of(&chunks), [at(10)], "nothing of the chain's half");
    assert_eq!(metrics.block_lookup_failures("chain", "contract"), 1);
    closed(&fake).await;
    assert_eq!(range.free_lookups(), LOOKUPS);
}

/// A half that stalls mid-request: nothing has gone out, so the stream's writer ends the
/// answer with `2: ServerError` at its first-byte deadline, and the answer's lookup, its
/// lookup slot and its store-stream permit all go with it.
#[tokio::test(start_paused = true)]
async fn byroot_deadline_mid_request() {
    for half in [Half::Chain, Half::Store] {
        let fake = Fake::new();
        let (responder, range) = responders(&fake, &metrics());
        fake.script(Step::Open(half), Act::Stall);
        let start = Instant::now();
        let chunks = serve(&responder, by_root(&[at(30), at(10)])).await;
        assert_eq!(
            only_error(&chunks),
            Some(ResultCode::ServerError),
            "{half:?}"
        );
        let took = Instant::now() - start;
        assert!(took < Duration::from_secs(5), "{half:?}: {took:?}");
        closed(&fake).await;
        assert_eq!(range.free_lookups(), LOOKUPS, "{half:?}");
        assert_eq!(range.held_store_streams(), 0, "{half:?}");
    }
}

/// The cl-store call takes a permit of the BlocksByHead pool: with all of it held by
/// stalled ByHead walks, a by-root answer that needs cl-store waits [`STORE_STREAM_WAIT`] and
/// is `2` (#1858: never `3`; counted as `{store, streams}`), or its cl-chain blocks alone; one
/// cl-chain serves whole is served whole after that wait, and nothing is counted.
#[tokio::test(start_paused = true)]
async fn byroot_store_stream_pool() {
    let metrics = metrics();
    let fake = Fake::new();
    let (responder, range) = responders(&fake, &metrics);
    let head: Arc<dyn Responder<E>> = Arc::new(range.head_responder());
    let walk = Request::BlocksByHead(BlocksByHeadV1Request {
        beacon_root: at(40).into(),
        count: 128,
    });
    let stalled: Vec<_> = (0..MAX_BYHEAD_STORE_STREAMS)
        .map(|i| {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, u8::try_from(i / 2).unwrap()));
            testing::start_from(&head, Some(ip), walk.clone(), ROOMY)
        })
        .collect();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(range.held_store_streams(), MAX_BYHEAD_STORE_STREAMS);
    let ip = Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)));
    let start = Instant::now();
    let chunks = serve_from(&responder, ip, by_root(&[at(10)])).await;
    assert_eq!(only_error(&chunks), Some(ResultCode::ServerError));
    assert_eq!(Instant::now() - start, STORE_STREAM_WAIT);
    assert_eq!(metrics.block_lookup_failures("store", "streams"), 1);
    let chunks = serve_from(&responder, ip, by_root(&[at(30), at(10)])).await;
    assert_eq!(roots_of(&chunks), [at(30)]);
    let chunks = serve_from(&responder, ip, by_root(&[at(30)])).await;
    assert_eq!(roots_of(&chunks), [at(30)]);
    assert_eq!(metrics.block_lookup_failures("store", "streams"), 2);
    drop(stalled);
    closed(&fake).await;
    let chunks = serve_from(&responder, ip, by_root(&[at(30), at(10)])).await;
    assert_eq!(roots_of(&chunks), [at(30), at(10)]);
    assert_eq!(range.held_store_streams(), 0, "given back after the call");
}

/// `n` ByHead walks of 128 blocks from `ip` that nobody reads, each with its store stream.
async fn stalled_walks(
    range: &ByRangeResponder,
    ip: IpAddr,
    n: usize,
) -> Vec<(
    StreamedAnswer,
    Arc<tokio::sync::Semaphore>,
    crate::rpc::responder::PeerBytes,
)> {
    let head: Arc<dyn Responder<E>> = Arc::new(range.head_responder());
    let walk = Request::BlocksByHead(BlocksByHeadV1Request {
        beacon_root: at(40).into(),
        count: 128,
    });
    let before = range.held_store_streams();
    let stalled = (0..n)
        .map(|_| testing::start_from(&head, Some(ip), walk.clone(), ROOMY))
        .collect();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(range.held_store_streams(), before + n);
    stalled
}

/// #1858 (review): an answer that waits for a store stream holds no lookup slot. One IP with its
/// share of the streams full sends as many by-root requests as there are lookup slots: every slot
/// stays free, and a peer at another IP is served at once, by root and by range.
#[tokio::test(start_paused = true)]
async fn byroot_waits_for_a_stream_without_a_lookup_slot() {
    let fake = Fake::new();
    let (responder, range) = responders(&fake, &metrics());
    let (crowd, other) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    let stalled = stalled_walks(&range, crowd.into(), MAX_BYHEAD_STORE_STREAMS_PER_IP).await;
    let _ = fake.root_calls();
    let waiting: Vec<_> = (0..LOOKUPS)
        .map(|_| testing::start_from(&responder, Some(crowd.into()), by_root(&[at(10)]), ROOMY))
        .collect();
    tokio::time::sleep(STORE_STREAM_WAIT / 2).await;
    assert_eq!(fake.root_calls(), [], "all of them wait");
    assert_eq!(range.free_lookups(), LOOKUPS, "and hold no lookup slot");

    let start = Instant::now();
    let chunks = serve_from(&responder, Some(other.into()), by_root(&[at(30), at(10)])).await;
    assert_eq!(roots_of(&chunks), [at(30), at(10)]);
    let ranges: Arc<dyn Responder<E>> = Arc::new(range.clone());
    let request = Request::BlocksByRange(BlocksByRangeV2Request {
        start_slot: 10,
        count: 1,
        step: 1,
    });
    let (stream, _, _) = testing::start_from(&ranges, Some(other.into()), request, ROOMY);
    assert_eq!(write(stream).await.first(), Some(&0), "a block by range");
    let took = Instant::now() - start;
    assert!(took < STORE_STREAM_WAIT / 2, "no wait: {took:?}");
    drop((waiting, stalled));
}

/// #1643 (review): an answer that waits for a chain-answer place holds no store stream. Stalled
/// readers of unfinalized ranges hold every place, and as many by-root requests as there are store
/// streams wait for one: every stream stays free, so a ByHead walk is served at once. The
/// requests are `2` after [`STORE_STREAM_WAIT`], counted as `{chain, streams}`.
#[tokio::test(start_paused = true)]
async fn byroot_waits_for_a_place_without_a_store_stream() {
    let metrics = metrics();
    let fake = Fake::new();
    let (responder, range) = responders(&fake, &metrics);
    let ranges: Arc<dyn Responder<E>> = Arc::new(range.clone());
    let unfinalized = Request::BlocksByRange(BlocksByRangeV2Request {
        start_slot: 21,
        count: 20,
        step: 1,
    });
    let stalled: Vec<_> = (0..MAX_CHAIN_ANSWERS)
        .map(|_| testing::start(&ranges, unfinalized.clone(), ROOMY))
        .collect();
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(range.held_chain_answers(), MAX_CHAIN_ANSWERS);

    let start = Instant::now();
    let waiting: Vec<_> = (0..MAX_BYHEAD_STORE_STREAMS)
        .map(|_| testing::start(&responder, by_root(&[at(10)]), ROOMY))
        .collect();
    tokio::time::sleep(STORE_STREAM_WAIT / 2).await;
    assert_eq!(range.held_store_streams(), 0, "no store stream held");

    let head: Arc<dyn Responder<E>> = Arc::new(range.head_responder());
    let walk = Request::BlocksByHead(BlocksByHeadV1Request {
        beacon_root: at(40).into(),
        count: 4,
    });
    let asked = Instant::now();
    let (stream, _, _) = testing::start(&head, walk, ROOMY);
    assert_eq!(write(stream).await.first(), Some(&0), "a block by head");
    assert_eq!(Instant::now(), asked, "no wait");

    for (stream, _, _) in waiting {
        assert_eq!(write(stream).await.first(), Some(&2), "a server error");
    }
    assert_eq!(Instant::now() - start, STORE_STREAM_WAIT);
    let refused = metrics.block_lookup_failures("chain", "streams");
    assert_eq!(refused, MAX_BYHEAD_STORE_STREAMS as u64);
    assert_eq!(fake.root_calls(), [], "neither half asked");
    drop(stalled);
    closed(&fake).await;
}

/// #1648: a by-root answer takes its lookup slot from the share of its peer's IP, one with the range
/// answers. With the share held it waits one IPC step, then is `2`, and neither half is asked. A
/// peer at another IP does not wait.
#[tokio::test(start_paused = true)]
async fn byroot_lookup_slot_is_of_its_ip_share() {
    let fake = Fake::new();
    fake.script(Step::Head, Act::Stall);
    let (responder, range) = responders(&fake, &metrics());
    let ranges: Arc<dyn Responder<E>> = Arc::new(range.clone());
    let (crowd, other) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
    let request = Request::BlocksByRange(BlocksByRangeV2Request {
        start_slot: 1,
        count: 4,
        step: 1,
    });
    let held: Vec<_> = (0..DEFAULT_MAX_BLOCK_LOOKUPS_PER_IP)
        .map(|_| testing::start_from(&ranges, Some(crowd.into()), request.clone(), ROOMY))
        .collect();
    tokio::time::sleep(Duration::from_millis(1)).await;
    let free = LOOKUPS - DEFAULT_MAX_BLOCK_LOOKUPS_PER_IP;
    assert_eq!(range.free_lookups(), free);
    let _ = fake.root_calls();

    let start = Instant::now();
    let chunks = serve_from(&responder, Some(other.into()), by_root(&[at(30), at(10)])).await;
    assert_eq!(roots_of(&chunks), [at(30), at(10)]);
    assert_eq!(Instant::now(), start, "another IP: no wait");
    assert_eq!(fake.root_calls().len(), 2);
    let chunks = serve_from(&responder, Some(crowd.into()), by_root(&[at(30)])).await;
    assert_eq!(only_error(&chunks), Some(ResultCode::ServerError));
    assert_eq!(Instant::now() - start, BLOCK_LOOKUP_TIMEOUT);
    assert_eq!(fake.root_calls(), [], "neither half asked");
    drop(held);
    closed(&fake).await;
}

/// #1643: an answer has no lookup slot while its blocks wait on the peer, but it keeps its
/// chain-answer place, because it holds those blocks until they went out.
#[tokio::test(start_paused = true)]
async fn byroot_stalled_reader_frees_its_lookup_slot() {
    let fake = Fake::new();
    let (responder, range) = responders(&fake, &metrics());
    let roots: Vec<[u8; 32]> = (21..=32).map(at).collect();
    let (stream, _, _) = testing::start(&responder, by_root(&roots), ROOMY);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(fake.root_reads(), roots, "every block read");
    assert_eq!(range.free_lookups(), LOOKUPS);
    assert_eq!(range.held_chain_answers(), 1);
    drop(stream);
    closed(&fake).await;
    tokio::time::sleep(Duration::from_millis(1)).await;
    assert_eq!(range.held_chain_answers(), 0);
}

/// #1858 (review): a by-root answer counts against the share of its peer's IP. With the share held
/// by stalled walks it waits [`STORE_STREAM_WAIT`] and is `2`, counted as `{store, ip_streams}`; a
/// permit that comes back during the wait serves it.
#[tokio::test(start_paused = true)]
async fn byroot_ip_share_frees_in_the_wait() {
    let metrics = metrics();
    let fake = Fake::new();
    let (responder, range) = responders(&fake, &metrics);
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let mut stalled = stalled_walks(&range, ip, MAX_BYHEAD_STORE_STREAMS_PER_IP).await;
    let start = Instant::now();
    let chunks = serve_from(&responder, Some(ip), by_root(&[at(10)])).await;
    assert_eq!(only_error(&chunks), Some(ResultCode::ServerError));
    assert_eq!(Instant::now() - start, STORE_STREAM_WAIT);
    assert_eq!(metrics.block_lookup_failures("store", "ip_streams"), 1);

    let last = stalled.pop();
    let gone = async {
        tokio::time::sleep(STORE_STREAM_WAIT / 2).await;
        drop(last);
    };
    let start = Instant::now();
    let (chunks, ()) = tokio::join!(
        serve_from(&responder, Some(ip), by_root(&[at(30), at(10)])),
        gone
    );
    assert_eq!(roots_of(&chunks), [at(30), at(10)]);
    assert!(Instant::now() - start < STORE_STREAM_WAIT);
    assert_eq!(metrics.block_lookup_failures("store", "ip_streams"), 1);
}

/// One token per root named, duplicates included.
#[test]
fn byroot_cost_is_the_roots_named() {
    let fake = Fake::new();
    let (responder, _) = responders(&fake, &metrics());
    assert_eq!(responder.cost(&by_root(&[at(30), at(30), UNKNOWN])), 3);
    assert_eq!(responder.cost(&by_root(&[])), 0);
}

const MIB: usize = 1 << 20;
/// The production send budget of one peer (`max_queued_bytes_per_peer`).
const BUDGET: usize = DEFAULT_MAX_QUEUED_BYTES_PER_PEER;

/// A Fulu block at `slot` carrying one transaction of `len` bytes, `salt` making it its own.
fn big(slot: u64, salt: u8, len: usize) -> ServedBlock {
    let mut b = wire::fulu_block::<E>(slot);
    b.message.proposer_index = salt.into();
    let tx = vec![salt; len].try_into().unwrap();
    b.message
        .body
        .execution_payload
        .transactions
        .push(tx)
        .unwrap();
    let block = forked::SignedBeaconBlock::Fulu(b);
    ServedBlock {
        slot,
        root: block.message_root().0,
        fork: ForkName::Fulu,
        ssz: block.as_ssz_bytes(),
    }
}

/// The most bytes `block` goes out as, one chunk.
fn chunk_bound(block: &ServedBlock) -> usize {
    max_response_chunk_len(block.ssz.len())
}

/// The request-order prefix of `found` whose chunks fit `budget`, as roots.
fn fitting(found: &[&ServedBlock], budget: usize) -> Vec<[u8; 32]> {
    let mut bytes = 0;
    found
        .iter()
        .take_while(|b| {
            bytes += chunk_bound(b);
            bytes <= budget
        })
        .map(|b| b.root)
        .collect()
}

/// An answer holds its blocks until the last one is read, so it holds at most the peer's send
/// budget of them (`max_queued_bytes_per_peer`, 4 MiB): it is the request-order prefix of the
/// blocks found whose chunks fit, cl-chain's and cl-store's mixed, and neither half is read
/// past it. Here 16 blocks of 1 to 2 MiB, about 24 MiB, come from both halves to a peer that
/// reads nothing. cl-chain's stream is dropped at its third block, the first that does not
/// fit; cl-store is asked only for the misses before it, and its first block, ahead in the
/// request, pushes cl-chain's second out; its stream is dropped at its first block past that.
/// Both streams are gone while the peer still reads nothing, what is queued is within the
/// budget, and so is the whole answer on the wire. A block whose chunk alone is over the
/// budget goes out alone, as the sink queues it alone: nothing after it is asked for.
#[tokio::test(start_paused = true)]
async fn byroot_answer_within_send_budget() {
    let fake = Fake::new();
    let (responder, range) = responders(&fake, &metrics());
    let (mut store, mut chain, mut asked) = (Vec::new(), Vec::new(), Vec::new());
    let store_sizes = [3 * MIB / 2, MIB, MIB, MIB, MIB, MIB, MIB, MIB];
    let chain_sizes = [
        MIB,
        2 * MIB,
        3 * MIB / 2,
        2 * MIB,
        MIB,
        2 * MIB,
        MIB,
        2 * MIB,
    ];
    for (i, (s, c)) in (0u8..).zip(store_sizes.into_iter().zip(chain_sizes)) {
        // Finalized (slot 10, at or below 20) from cl-store, above finality from cl-chain.
        let (s, c) = (big(10, 2 * i + 1, s), big(25, 2 * i + 2, c));
        fake.add_finalized(s.clone());
        fake.add(c.clone());
        asked.extend([s.root, c.root]);
        if i == 0 {
            asked.push(UNKNOWN);
        }
        store.push(s);
        chain.push(c);
    }
    let found: Vec<&ServedBlock> = asked
        .iter()
        .filter_map(|r| store.iter().chain(&chain).find(|b| b.root == *r))
        .collect();
    let total: usize = found.iter().map(|b| b.ssz.len()).sum();
    assert!(total > 5 * BUDGET, "{total} bytes in all");
    let want = fitting(&found, BUDGET);
    assert_eq!(want, [store[0].root, chain[0].root, store[1].root]);

    let request = by_root(&asked);
    let (answer, _, bytes) = testing::start_from(&responder, None, request.clone(), BUDGET);
    tokio::time::sleep(Duration::from_secs(1)).await;
    closed(&fake).await;
    let queued = BUDGET - bytes.available();
    assert!(queued > 0 && queued <= BUDGET, "{queued} bytes queued");
    assert_eq!(
        fake.root_reads(),
        [
            chain[0].root,
            chain[1].root,
            chain[2].root,
            store[0].root,
            store[1].root,
            store[2].root
        ],
        "each half read up to its first block past the budget, while the peer reads nothing"
    );
    let misses = vec![store[0].root, UNKNOWN, store[1].root, store[2].root];
    assert_eq!(
        fake.root_calls(),
        [(Half::Chain, asked.clone()), (Half::Store, misses)],
        "cl-store asked for the misses before the cut only"
    );
    let (wire, chunks) = read_back(answer, request).await;
    assert_eq!(roots_of(&chunks), want, "a request-order prefix");
    let held: usize = want
        .iter()
        .map(|r| chunk_bound(found.iter().find(|b| b.root == *r).unwrap()))
        .sum();
    assert!(
        wire.len() <= held && held <= BUDGET,
        "{} on the wire",
        wire.len()
    );

    let huge = big(26, 99, 5 * MIB);
    fake.add(huge.clone());
    assert!(chunk_bound(&huge) > BUDGET);
    let asked = [huge.root, store[1].root, chain[0].root];
    let request = by_root(&asked);
    let (answer, _, _) = testing::start_from(&responder, None, request.clone(), BUDGET);
    let (_, chunks) = read_back(answer, request).await;
    assert_eq!(roots_of(&chunks), [huge.root], "alone");
    assert_eq!(
        fake.root_calls(),
        [(Half::Chain, asked.to_vec())],
        "nothing fits after it"
    );
    assert_eq!(fake.root_reads(), [huge.root, chain[0].root]);
    closed(&fake).await;
    assert_eq!(range.free_lookups(), LOOKUPS);
    assert_eq!(range.held_store_streams(), 0);
}

/// A half that fails takes back the blocks it added, not the cut they made: cl-store's first
/// block pushes cl-chain's second out, then its stream fails, so the answer is cl-chain's
/// first block alone, and the failure is counted.
#[tokio::test(start_paused = true)]
async fn byroot_failed_half_keeps_the_cut() {
    let metrics = metrics();
    let fake = Fake::new();
    let (responder, _) = responders(&fake, &metrics);
    let (s0, s1) = (big(10, 1, 3 * MIB / 2), big(10, 3, MIB));
    let (c0, c1) = (big(25, 2, MIB), big(25, 4, 2 * MIB));
    for s in [&s0, &s1] {
        fake.add_finalized(s.clone());
    }
    for c in [&c0, &c1] {
        fake.add(c.clone());
    }
    let asked = [s0.root, c0.root, s1.root, c1.root];
    fake.script(
        Step::Item(Half::Store, 1),
        Act::Fail(failed(ResultCode::ServerError, "timeout")),
    );
    let request = by_root(&asked);
    let (answer, _, _) = testing::start_from(&responder, None, request.clone(), BUDGET);
    let (_, chunks) = read_back(answer, request).await;
    assert_eq!(roots_of(&chunks), [c0.root]);
    assert_eq!(fake.root_reads(), [c0.root, c1.root, s0.root]);
    assert_eq!(metrics.block_lookup_failures("store", "timeout"), 1);
    closed(&fake).await;
}

/// The root of place `at` in [`held_cases`]'s requests.
fn root_at(at: usize) -> [u8; 32] {
    [u8::try_from(at).unwrap(); 32]
}

/// A request of up to 16 roots, the size of each found one's block (`None`: not found), the
/// order the found ones are read in, and a budget.
fn held_cases() -> impl Strategy<Value = (Vec<Option<usize>>, Vec<usize>, usize)> {
    let found = prop::collection::vec(prop::option::of(0usize..6_000), 1..16);
    found.prop_flat_map(|found| {
        let places: Vec<usize> = (0..found.len()).filter(|at| found[*at].is_some()).collect();
        (Just(found), Just(places).prop_shuffle(), 0usize..24_000)
    })
}

proptest! {
    /// Whatever order the blocks are read in, what an answer holds stays within the budget
    /// (a block alone whatever its size), is every block read before the cut and nothing at
    /// or after it, and once every block was read is the request-order prefix of the found
    /// blocks that fits (or the first alone, if it alone is over).
    #[test]
    fn held_is_the_request_order_prefix_that_fits((found, order, budget) in held_cases()) {
        let block = |at: usize| ServedBlock {
            slot: 1,
            root: root_at(at),
            fork: ForkName::Fulu,
            ssz: vec![0; found[at].unwrap()],
        };
        let mut held = Held::new((0..found.len()).map(root_at).collect(), budget);
        let mut read = Vec::new();
        for at in order {
            let kept = held.hold(block(at));
            read.push(at);
            let places: Vec<usize> = held.blocks.keys().copied().collect();
            let bytes: usize = held.blocks.values().map(cost).sum();
            prop_assert_eq!(held.bytes, bytes);
            prop_assert!(bytes <= budget || places.len() == 1, "{} over {}", bytes, budget);
            let mut below: Vec<usize> = read.iter().copied().filter(|p| *p < held.cut).collect();
            below.sort_unstable();
            prop_assert_eq!(&places, &below, "the blocks read before the cut, cut {}", held.cut);
            prop_assert_eq!(kept.is_some(), places.contains(&at));
        }
        let mut want = Vec::new();
        let mut bytes = 0;
        for (at, len) in found.iter().enumerate() {
            let Some(len) = len else { continue };
            bytes += max_response_chunk_len(*len);
            if bytes > budget && !want.is_empty() {
                break;
            }
            want.push(at);
            if bytes >= budget {
                break;
            }
        }
        let places: Vec<usize> = held.blocks.keys().copied().collect();
        prop_assert_eq!(places, want);
        let misses = held.misses();
        prop_assert!(misses.iter().all(|r| found[usize::from(r[0])].is_none()));
        while held.next().is_some() {}
        prop_assert_eq!(held.bytes, 0);
    }
}
