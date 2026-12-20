use super::*;
use crate::rpc::blocks::{Blocks, Lookup, RootItems};
use crate::rpc::codec::{Answer, Deadlines, InboundCodec, RpcCodec, RpcRequest};
use crate::rpc::inbound::{SharedStatus, StatusLookup, StatusSource};
use crate::rpc::responder::{testing, Queued};
use consensus_types::caps::NetworkCaps;
use consensus_types::Minimal;
use libp2p::request_response::Codec as _;
use p2p_wire::rpc::messages::StatusV2;
use p2p_wire::rpc::protocols::ResponseChunk;
use p2p_wire::testkit::{self as wire, GLOAS_DIGEST};
use ssz::Encode as _;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;

type E = Minimal;

/// What the chain of the head has at a slot.
#[derive(Clone, Copy, PartialEq)]
enum At {
    /// A block with its payload, and the envelope.
    Full,
    /// A block without its payload.
    Empty,
    /// A block with its payload, and no envelope.
    Missing,
}

/// A source over one chain, as cl-store and cl-chain serve it: the store decides the slots below
/// its finalized one, a part ends after `per_part` envelopes and at a missing one.
struct Source {
    finalized: u64,
    per_part: usize,
    chain: BTreeMap<u64, At>,
    /// Envelopes served in place of the one at a slot.
    replaced: BTreeMap<u64, ServedEnvelope>,
    /// Every part has this `next_slot`.
    next_slot: Option<u64>,
    stalls: bool,
    /// The finalized slot cannot be read.
    down: bool,
    calls: Mutex<Vec<(Half, u64, u64)>>,
}

impl Source {
    /// Finalized at 40, from slot 32 on, with the slots 34 and 42 EMPTY and no block at 36.
    fn new() -> Self {
        let mut chain: BTreeMap<u64, At> = (32..=48).map(|slot| (slot, At::Full)).collect();
        chain.extend([(34, At::Empty), (42, At::Empty)]);
        chain.remove(&36);
        Self {
            finalized: 40,
            per_part: 128,
            chain,
            replaced: BTreeMap::new(),
            next_slot: None,
            stalls: false,
            down: false,
            calls: Mutex::default(),
        }
    }

    fn with(mut self, slot: u64, at: At) -> Self {
        self.chain.insert(slot, at);
        self
    }

    /// The envelope at `slot`, on the last payload before it.
    fn envelope(&self, slot: u64) -> ServedEnvelope {
        let mut payloads = self.chain.range(..slot).filter(|(_, at)| **at != At::Empty);
        let parent = payloads.next_back().map_or(0, |(slot, _)| *slot);
        envelope(slot, parent)
    }

    fn part(&self, half: Half, start: u64, count: u64) -> EnvelopePart {
        let mut end = start + count;
        if half == Half::Store {
            end = end.min(self.finalized).max(start);
        }
        let mut envelopes = Vec::new();
        for (&slot, at) in self.chain.range(start..end) {
            match at {
                At::Empty => continue,
                At::Full if envelopes.len() < self.per_part => {}
                _ => {
                    end = slot;
                    break;
                }
            }
            let stored = || self.envelope(slot);
            envelopes.push(self.replaced.get(&slot).cloned().unwrap_or_else(stored));
        }
        EnvelopePart {
            envelopes,
            next_slot: self.next_slot.unwrap_or(end),
        }
    }
}

/// The envelope of the block at `slot`, whose payload is on the one at `parent`.
fn envelope(slot: u64, parent: u64) -> ServedEnvelope {
    padded(slot, parent, vec![])
}

/// [`envelope`] with `transactions`.
fn padded(slot: u64, parent: u64, transactions: Vec<Vec<u8>>) -> ServedEnvelope {
    let hash = |slot: u64| [u8::try_from(slot).unwrap(); 32];
    let mut envelope = wire::gloas_envelope::<E>(slot, transactions);
    envelope.message.payload.parent_hash = hash(parent).into();
    envelope.message.payload.block_hash = hash(slot).into();
    ServedEnvelope {
        slot,
        root: envelope.message.beacon_block_root.0,
        ssz: envelope.as_ssz_bytes(),
    }
}

impl BlockSource for Source {
    fn finalized_slot(&self) -> Lookup<u64> {
        let down = || unavailable("unavailable", "the env is down".into());
        let finalized = (!self.down).then_some(self.finalized);
        Box::pin(std::future::ready(finalized.ok_or_else(down)))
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

    fn envelopes(&self, half: Half, start: u64, count: u64) -> Lookup<EnvelopePart> {
        self.calls.lock().unwrap().push((half, start, count));
        if self.stalls {
            return Box::pin(std::future::pending());
        }
        Box::pin(std::future::ready(Ok(self.part(half, start, count))))
    }
}

/// A responder over `source`, with our `earliest_available_slot` at `floor`.
fn responder(source: &Arc<Source>, floor: u64, window: u64) -> Arc<dyn Responder<E>> {
    let status = StatusV2 {
        earliest_available_slot: floor,
        ..wire::status()
    };
    Arc::new(EnvelopeRangeResponder::new(
        Arc::clone(source) as Arc<dyn BlockSource>,
        Arc::new(SharedStatus::new(Some(status))),
        Arc::new(move || Some(window)),
        &RpcLimits::default(),
        None,
    ))
}

fn range(start_slot: u64, count: u64) -> Request {
    Request::EnvelopesByRange(EnvelopesByRangeV1Request { start_slot, count })
}

/// The answer as the requester reads it: the slots served, then the code of an error chunk.
async fn serve(
    responder: &Arc<dyn Responder<E>>,
    start: u64,
    count: u64,
) -> (Vec<u64>, Option<ResultCode>) {
    serve_to(responder, None, start, count).await
}

/// [`serve`] for a peer at `ip`.
async fn serve_to(
    responder: &Arc<dyn Responder<E>>,
    ip: Option<IpAddr>,
    start: u64,
    count: u64,
) -> (Vec<u64>, Option<ResultCode>) {
    answer_to(responder, ip, range(start, count)).await
}

/// The answer to `request` as a requester at `ip` reads it: the slots served, then the code of an
/// error chunk.
pub(in crate::rpc) async fn answer_to(
    responder: &Arc<dyn Responder<E>>,
    ip: Option<IpAddr>,
    request: Request,
) -> (Vec<u64>, Option<ResultCode>) {
    let protocol = request.protocol();
    let (stream, _, _) = testing::start_from(responder, ip, request.clone(), 1 << 20);
    let contexts = testing::serving_table(NetworkCaps::PRESET_BOUND);
    let codec = RpcCodec::<E>::new(contexts, Deadlines::default());
    let mut sent = futures::io::Cursor::new(Vec::new());
    let answer = Answer::streamed(stream, None, None);
    let mut writer = InboundCodec::new(codec.clone());
    let written = writer.write_response(&protocol, &mut sent, answer).await;
    written.unwrap();
    let mut reader = codec;
    let mut sink = futures::io::sink();
    let asked = reader.write_request(&protocol, &mut sink, RpcRequest::Valid(request));
    asked.await.unwrap();
    let wire = sent.into_inner();
    let chunks = reader.read_response(&protocol, &mut &wire[..]).await;
    let (mut slots, mut code) = (Vec::new(), None);
    for received in chunks.unwrap() {
        match received.chunk {
            ResponseChunk::Success(Response::Envelope(envelope)) => {
                assert_eq!(received.context, Some(GLOAS_DIGEST));
                slots.push(envelope.key().slot);
            }
            ResponseChunk::Error { code: got, .. } => code = Some(got),
            other => panic!("{other:?}"),
        }
    }
    (slots, code)
}

const UNAVAILABLE: (Vec<u64>, Option<ResultCode>) =
    (Vec::new(), Some(ResultCode::ResourceUnavailable));

/// A finalized start below the window is refused, the whole request. One in the window, or
/// above finality, is served. A start below our `earliest_available_slot` is refused too.
#[tokio::test(start_paused = true)]
async fn envelopes_byrange_window() {
    let source = Arc::new(Source::new());
    let windowed = responder(&source, 0, 38);
    assert_eq!(serve(&windowed, 37, 4).await, UNAVAILABLE);
    assert_eq!(*source.calls.lock().unwrap(), [], "no envelope was read");
    assert_eq!(serve(&windowed, 38, 2).await, (vec![38, 39], None));
    let late = responder(&source, 0, 47);
    assert_eq!(serve(&late, 40, 2).await, UNAVAILABLE);
    assert_eq!(serve(&late, 41, 3).await, (vec![41, 43], None));
    let floored = responder(&source, 38, 0);
    assert_eq!(serve(&floored, 37, 4).await, UNAVAILABLE);
    assert_eq!(serve(&floored, 38, 1).await, (vec![38], None));
}

/// A Status source whose last stored Status is older than a later read.
struct StoredThenRead {
    stored: StatusV2,
    read: StatusV2,
}

impl StatusSource for StoredThenRead {
    fn status(&self) -> Option<StatusV2> {
        Some(self.stored.clone())
    }

    fn fresh(&self) -> Option<StatusLookup> {
        let read = self.read.clone();
        Some(Box::pin(async move { Some(read) }))
    }
}

/// #1956: the stored Status can keep `earliest_available_slot = head_slot + 1` after the
/// column follower has the head. An envelope range that starts at a slot that the node has
/// must use a Status that is not older than that head.
#[tokio::test(start_paused = true)]
async fn envelopes_byrange_uses_a_status_that_is_not_older_than_the_head() {
    let source = Arc::new(Source::new());
    let stored = StatusV2 {
        head_slot: 48,
        earliest_available_slot: 49,
        ..wire::status()
    };
    let read = StatusV2 {
        head_slot: 48,
        earliest_available_slot: 0,
        ..wire::status()
    };
    let responder: Arc<dyn Responder<E>> = Arc::new(EnvelopeRangeResponder::new(
        Arc::clone(&source) as Arc<dyn BlockSource>,
        Arc::new(StoredThenRead { stored, read }),
        Arc::new(|| Some(0)),
        &RpcLimits::default(),
        None,
    ));
    assert_eq!(
        serve(&responder, 38, 2).await,
        (vec![38, 39], None),
        "the node has these slots"
    );
}

/// The envelopes of the FULL blocks come from cl-store below the finalized slot and from
/// cl-chain from it, and each call goes on where the one before it ended. A block with no
/// payload has no chunk, and a range of such blocks is an empty success.
#[tokio::test(start_paused = true)]
async fn a_range_goes_on_from_cl_store_to_cl_chain() {
    let source = Arc::new(Source {
        per_part: 3,
        ..Source::new()
    });
    let responder = responder(&source, 0, 0);
    let served = vec![33, 35, 37, 38, 39, 40, 41, 43, 44];
    assert_eq!(serve(&responder, 33, 12).await, (served, None));
    let calls = std::mem::take(&mut *source.calls.lock().unwrap());
    assert_eq!(
        calls,
        [
            (Half::Store, 33, 12),
            (Half::Store, 38, 7),
            (Half::Store, 40, 5),
            (Half::Chain, 40, 5),
            (Half::Chain, 44, 1),
        ]
    );
    assert_eq!(serve(&responder, 42, 1).await, (vec![], None));
    assert_eq!(serve(&responder, 34, 1).await, (vec![], None));
}

/// An answer ends before a block whose payload is on the chain and whose envelope is missing.
/// With nothing sent, it is `3`: an empty success would say that the block has no payload.
#[tokio::test(start_paused = true)]
async fn an_answer_never_passes_a_missing_envelope() {
    let source = Source::new().with(35, At::Missing).with(43, At::Missing);
    let source = Arc::new(source);
    let responder = responder(&source, 0, 0);
    assert_eq!(serve(&responder, 32, 16).await, (vec![32, 33], None));
    assert_eq!(serve(&responder, 34, 14).await, UNAVAILABLE);
    assert_eq!(serve(&responder, 35, 1).await, UNAVAILABLE);
    assert_eq!(serve(&responder, 41, 7).await, (vec![41], None));
    source.calls.lock().unwrap().clear();
    assert_eq!(serve(&responder, 42, 6).await, UNAVAILABLE);
    // A second call could give the envelopes of another head, after a block that has a payload there.
    assert_eq!(*source.calls.lock().unwrap(), [(Half::Chain, 42, 6)]);
}

/// An envelope whose payload is not on the one before it ends the answer, also when it is the first
/// of the next part: the head of cl-chain changed between the two calls.
#[tokio::test(start_paused = true)]
async fn an_envelope_off_the_chain_ends_the_answer() {
    let mut source = Source::new();
    source.replaced.insert(38, envelope(38, 35));
    let responder = responder(&Arc::new(source), 0, 0);
    assert_eq!(serve(&responder, 33, 12).await, (vec![33, 35, 37], None));
    let mut source = Source::new();
    source.per_part = 3;
    source.replaced.insert(44, envelope(44, 40));
    let responder = self::responder(&Arc::new(source), 0, 0);
    assert_eq!(serve(&responder, 40, 8).await, (vec![40, 41, 43], None));
}

/// A part that breaks the contract is `2`: an envelope of another slot or block, one outside the
/// slots decided, SSZ that does not decode, and a `next_slot` outside the range.
#[tokio::test(start_paused = true)]
async fn a_part_that_breaks_the_contract_is_an_error() {
    let failed = (vec![], Some(ResultCode::ServerError));
    let good = envelope(38, 37);
    for wrong in [
        ServedEnvelope {
            slot: 39,
            ..good.clone()
        },
        ServedEnvelope {
            slot: 37,
            ..good.clone()
        },
        ServedEnvelope {
            root: [9; 32],
            ..good.clone()
        },
        ServedEnvelope {
            ssz: vec![0; 800],
            ..good.clone()
        },
    ] {
        let mut source = Source::new();
        source.replaced.insert(38, wrong.clone());
        let responder = responder(&Arc::new(source), 0, 0);
        assert_eq!(serve(&responder, 38, 2).await, failed, "{wrong:?}");
    }
    for next_slot in [37, 41] {
        let source = Arc::new(Source {
            next_slot: Some(next_slot),
            ..Source::new()
        });
        assert_eq!(serve(&responder(&source, 0, 0), 38, 2).await, failed);
    }
}

/// A valid envelope that is not the next one is not sent: one before the range, the same one again,
/// and one at `next_slot`.
#[tokio::test(start_paused = true)]
async fn an_envelope_out_of_order_is_not_sent() {
    let sent = |slots| (slots, None);
    let cases = [
        (
            38,
            envelope(36, 35),
            None,
            (vec![], Some(ResultCode::ServerError)),
        ),
        (37, envelope(37, 37), None, sent(vec![37])),
        (37, envelope(38, 37), Some(38), sent(vec![37])),
    ];
    for (start, next, next_slot, want) in cases {
        let mut source = Source::new();
        source.replaced.insert(38, next);
        source.next_slot = next_slot;
        let responder = responder(&Arc::new(source), 0, 0);
        assert_eq!(
            serve(&responder, start, 2).await,
            want,
            "{start} {next_slot:?}"
        );
    }
}

/// An answer that its peer does not read ends and gives its place back, long before its stream
/// ends. A peer that takes a chunk at each token gets the whole answer.
#[tokio::test(start_paused = true)]
async fn a_peer_that_does_not_read_loses_its_place() {
    let source = Arc::new(Source::new());
    let status = Arc::new(SharedStatus::new(Some(wire::status())));
    let typed = EnvelopeRangeResponder::new(
        Arc::clone(&source) as Arc<dyn BlockSource>,
        status,
        Arc::new(|| Some(0)),
        &RpcLimits::default(),
        None,
    );
    let responder: Arc<dyn Responder<E>> = Arc::new(typed.clone());
    let (mut stalled, _, _) = testing::start(&responder, range(40, 9), 1 << 20);
    tokio::time::sleep(SEND_WAIT).await;
    assert_eq!(typed.places.held(), 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(typed.places.held(), 0);
    let (mut reading, _, _) = testing::start(&responder, range(40, 9), 1 << 20);
    for (stream, want) in [(&mut stalled, 4), (&mut reading, 8)] {
        let mut chunks = 0;
        while let Some(Queued::Chunk { .. }) = stream.next().await {
            chunks += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(chunks, want);
    }
}

/// A peer a little faster than the pace gets the whole answer, also when its sends wait for much
/// longer than [`SEND_WAIT`] in all.
#[tokio::test(start_paused = true)]
async fn a_slow_peer_at_pace_gets_the_whole_answer() {
    let mut source = Source::new();
    // Bytes that do not compress, so each chunk takes the whole budget.
    let mut word = 1_u64;
    let noise = std::iter::repeat_with(|| {
        word ^= word << 13;
        word ^= word >> 7;
        word ^= word << 17;
        word.to_le_bytes()
    });
    let noise: Vec<u8> = noise.take(1 << 17).flatten().collect();
    for slot in 43..=48 {
        let parent = if slot == 43 { 41 } else { slot - 1 };
        let envelope = padded(slot, parent, vec![noise.clone()]);
        source.replaced.insert(slot, envelope);
    }
    let responder = responder(&Arc::new(source), 0, 0);
    let (mut stream, _, _) = testing::start(&responder, range(43, 6), 1 << 20);
    let began = Instant::now();
    let mut chunks = 0;
    while let Some(Queued::Chunk { held, .. }) = stream.next().await {
        chunks += 1;
        tokio::time::sleep(Duration::from_millis(550)).await;
        drop(held);
    }
    assert_eq!(chunks, 6);
    assert!(began.elapsed() > SEND_WAIT + Duration::from_secs(1));
}

/// The first chunk waits while another answer of the peer takes a chunk of the largest size, and no
/// longer.
#[tokio::test(start_paused = true)]
async fn the_first_chunk_waits_for_another_answer() {
    let responder = responder(&Arc::new(Source::new()), 0, 0);
    for (busy, want) in [(5, 8), (8, 0)] {
        let (mut stream, _, budget) = testing::start(&responder, range(40, 9), 1 << 20);
        let other = budget.hold(1 << 20).await;
        tokio::time::sleep(Duration::from_secs(busy)).await;
        drop(other);
        let mut chunks = 0;
        while let Some(Queued::Chunk { last: false, .. }) = stream.next().await {
            chunks += 1;
        }
        assert_eq!(chunks, want, "{busy} s");
    }
}

/// A finalized slot that cannot be read is `2`: it does not say that an envelope is missing.
#[tokio::test(start_paused = true)]
async fn a_store_that_is_down_is_a_server_error() {
    let source = Source {
        down: true,
        ..Source::new()
    };
    let responder = responder(&Arc::new(source), 0, 0);
    let failed = (vec![], Some(ResultCode::ServerError));
    assert_eq!(serve(&responder, 32, 8).await, failed);
}

/// At most two answers for one IP and eight in all. One past either waits for a place and is then
/// `2`, never `3`. At most one call runs for one IP, and two in all. A place comes back when its
/// answer ends.
#[tokio::test(start_paused = true)]
async fn the_answers_at_once_are_bounded() {
    let source = Arc::new(Source {
        stalls: true,
        ..Source::new()
    });
    let places = |responder: &EnvelopeRangeResponder| responder.places.held();
    let typed = EnvelopeRangeResponder::new(
        Arc::clone(&source) as Arc<dyn BlockSource>,
        Arc::new(SharedStatus::new(Some(StatusV2 {
            earliest_available_slot: 0,
            ..wire::status()
        }))),
        Arc::new(|| Some(0)),
        &RpcLimits::default(),
        None,
    );
    let responder: Arc<dyn Responder<E>> = Arc::new(typed.clone());
    let ip = |n: u8| Some(IpAddr::from(Ipv4Addr::new(10, 0, 0, n)));
    let start = |n: u8| testing::start_from(&responder, ip(n), range(33, 4), 1 << 20);
    let mut open = Vec::new();
    for (n, held) in [
        (1, 1),
        (1, 2),
        (1, 2),
        (2, 3),
        (2, 4),
        (3, 5),
        (3, 6),
        (4, 7),
        (4, 8),
        (5, 8),
    ] {
        open.push(start(n));
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(places(&typed), held, "peer of 10.0.0.{n}");
        let calls = source.calls.lock().unwrap().len();
        assert_eq!(calls, usize::from(n).min(MAX_ENVELOPE_CALLS));
    }
    // The open answers wait longer for a call than these two wait for a place.
    let busy = (vec![], Some(ResultCode::ServerError));
    let refused = tokio::join!(
        serve_to(&responder, ip(1), 33, 4),
        serve_to(&responder, ip(6), 33, 4)
    );
    assert_eq!(refused, (busy.clone(), busy));
    drop(open);
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(places(&typed), 0);
}
