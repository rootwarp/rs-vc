use super::*;
use crate::rpc::blocks::{BlockSource, Blocks, Lookup, RootItems};
use crate::rpc::envelopes_range::tests::answer_to;
use crate::rpc::envelopes_range::{EnvelopePart, MAX_ENVELOPE_ANSWERS_PER_IP};
use crate::rpc::inbound::SharedStatus;
use crate::rpc::limits::RpcLimits;
use crate::rpc::metrics::RpcMetrics;
use crate::rpc::responder::testing;
use consensus_types::Minimal;
use p2p_wire::rpc::messages::{EnvelopesByRangeV1Request, EnvelopesByRootV1Request};
use p2p_wire::testkit as wire;
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

type E = Minimal;

/// The slots whose envelopes a [`Source`] has.
const SLOTS: std::ops::RangeInclusive<u64> = 32..=48;
/// No source has an envelope of this slot's block.
const UNKNOWN: u64 = 99;

/// The root of the block at `slot`.
fn root(slot: u64) -> [u8; 32] {
    [u8::try_from(slot).unwrap(); 32]
}

fn envelope(slot: u64) -> ServedEnvelope {
    let mut envelope = wire::gloas_envelope::<E>(slot, vec![]);
    envelope.message.beacon_block_root = root(slot).into();
    ServedEnvelope {
        slot,
        root: root(slot),
        ssz: envelope.as_ssz_bytes(),
    }
}

/// cl-store with the envelopes to slot 40, and cl-chain with the ones above it.
struct Source {
    /// A part ends before the envelope after this many.
    per_part: usize,
    /// The halves that fail.
    down: Vec<Half>,
    /// What cl-chain answers with, in place of its envelopes.
    chain_part: Option<EnvelopeRootPart>,
    stalls: bool,
    /// The slots of each call.
    calls: Mutex<Vec<(Half, Vec<u64>)>>,
}

impl Source {
    fn new() -> Self {
        Self {
            per_part: 128,
            down: Vec::new(),
            chain_part: None,
            stalls: false,
            calls: Mutex::default(),
        }
    }

    fn part(&self, half: Half, roots: &[[u8; 32]]) -> EnvelopeRootPart {
        let mut part = EnvelopeRootPart::default();
        for root in roots {
            let slot = u64::from(root[0]);
            let of_half = if slot > 40 { Half::Chain } else { Half::Store };
            if SLOTS.contains(&slot) && half == of_half {
                if part.envelopes.len() == self.per_part {
                    break;
                }
                part.envelopes.push(envelope(slot));
            }
            part.next_index += 1;
        }
        part
    }
}

impl BlockSource for Source {
    fn finalized_slot(&self) -> Lookup<u64> {
        Box::pin(std::future::ready(Ok(40)))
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

    fn envelopes(&self, _: Half, _: u64, _: u64) -> Lookup<EnvelopePart> {
        Box::pin(std::future::pending())
    }

    fn envelopes_by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<EnvelopeRootPart> {
        let slots = roots.iter().map(|root| u64::from(root[0])).collect();
        self.calls.lock().unwrap().push((half, slots));
        if self.stalls {
            return Box::pin(std::future::pending());
        }
        let part = if self.down.contains(&half) {
            Err(Failed {
                code: ResultCode::ResourceUnavailable,
                kind: "refused",
                why: "down".into(),
            })
        } else {
            let replaced = self.chain_part.clone().filter(|_| half == Half::Chain);
            Ok(replaced.unwrap_or_else(|| self.part(half, &roots)))
        };
        Box::pin(std::future::ready(part))
    }
}

/// The by-range responder over `source`, with the window of the finalized envelopes from `window`.
fn range_responder(source: &Arc<Source>, window: u64) -> EnvelopeRangeResponder {
    counted_responder(source, window, None)
}

/// [`range_responder`] that counts in `metrics`.
fn counted_responder(
    source: &Arc<Source>,
    window: u64,
    metrics: Option<RpcMetrics>,
) -> EnvelopeRangeResponder {
    EnvelopeRangeResponder::new(
        Arc::clone(source) as Arc<dyn BlockSource>,
        Arc::new(SharedStatus::new(Some(wire::status()))),
        Arc::new(move || Some(window)),
        &RpcLimits::default(),
        metrics,
    )
}

/// A request for the envelopes of the blocks at `slots`.
fn by_root(slots: &[u64]) -> Request {
    let roots: Vec<_> = slots.iter().map(|slot| root(*slot).into()).collect();
    Request::EnvelopesByRoot(EnvelopesByRootV1Request(roots.try_into().unwrap()))
}

/// The answer of `source` for the blocks at `slots`: the slots served, then the code of an error
/// chunk.
async fn serve(source: &Arc<Source>, window: u64, slots: &[u64]) -> (Vec<u64>, Option<ResultCode>) {
    let responder = range_responder(source, window).root_responder();
    let responder: Arc<dyn Responder<E>> = Arc::new(responder);
    answer_to(&responder, None, by_root(slots)).await
}

const FAILED: (Vec<u64>, Option<ResultCode>) = (Vec::new(), Some(ResultCode::ServerError));

/// The envelopes of both sources come in the order of the request, each once. cl-store gets only the
/// roots that cl-chain does not have. An unknown root has no chunk and does not end the answer.
#[tokio::test(start_paused = true)]
async fn an_answer_is_in_the_order_of_the_request() {
    let source = Arc::new(Source::new());
    let asked = [42, 33, UNKNOWN, 41, 33, 38, 42];
    assert_eq!(
        serve(&source, 0, &asked).await,
        (vec![42, 33, 41, 38], None)
    );
    let calls = std::mem::take(&mut *source.calls.lock().unwrap());
    assert_eq!(
        calls,
        [
            (Half::Chain, vec![42, 33, UNKNOWN, 41, 38]),
            (Half::Store, vec![33, UNKNOWN, 38]),
        ]
    );
    assert_eq!(serve(&source, 0, &[UNKNOWN, 98]).await, (vec![], None));
    source.calls.lock().unwrap().clear();
    assert_eq!(serve(&source, 0, &[42]).await, (vec![42], None));
    assert_eq!(serve(&source, 0, &[]).await, (vec![], None));
    let calls = std::mem::take(&mut *source.calls.lock().unwrap());
    assert_eq!(calls, [(Half::Chain, vec![42])], "no call without a root");
}

/// Parts that end early are followed by the next ones, and the order stays.
#[tokio::test(start_paused = true)]
async fn an_answer_goes_on_after_a_part_that_ends_early() {
    let source = Arc::new(Source {
        per_part: 1,
        ..Source::new()
    });
    let asked = [33, 41, UNKNOWN, 38, 42, 34];
    let served = vec![33, 41, 38, 42, 34];
    assert_eq!(serve(&source, 0, &asked).await, (served, None));
    let calls = std::mem::take(&mut *source.calls.lock().unwrap());
    assert_eq!(
        calls,
        [
            (Half::Chain, vec![33, 41, UNKNOWN, 38, 42, 34]),
            (Half::Store, vec![33, UNKNOWN, 38]),
            (Half::Store, vec![38]),
            (Half::Chain, vec![42, 34]),
            (Half::Store, vec![34]),
        ]
    );
}

/// An unfinalized envelope older than the window is still served. A finalized one is not: it has no
/// chunk, and the answer goes on.
#[tokio::test(start_paused = true)]
async fn envelopes_byroot_nonfinal_outside_window() {
    let source = Arc::new(Source::new());
    assert_eq!(serve(&source, 47, &[38, 41]).await, (vec![41], None));
    assert_eq!(serve(&source, 47, &[38]).await, (vec![], None));
    assert_eq!(
        serve(&source, 38, &[37, 38, 41]).await,
        (vec![38, 41], None)
    );
}

/// A source that fails takes nothing from what the other one found. With no envelope at all the
/// answer is `2`, also when the source said `3`.
#[tokio::test(start_paused = true)]
async fn a_source_that_fails_is_never_resource_unavailable() {
    let down = |half| {
        Arc::new(Source {
            down: vec![half],
            ..Source::new()
        })
    };
    let chain = down(Half::Chain);
    assert_eq!(serve(&chain, 0, &[41, 38]).await, (vec![38], None));
    assert_eq!(serve(&chain, 0, &[41]).await, FAILED);
    let store = down(Half::Store);
    assert_eq!(serve(&store, 0, &[41, 38]).await, (vec![41], None));
    assert_eq!(serve(&store, 0, &[UNKNOWN]).await, FAILED);
}

/// Each failure of a source counts, also when the answer goes on with the other one.
#[tokio::test(start_paused = true)]
async fn a_source_that_fails_is_counted() {
    let source = Arc::new(Source {
        down: vec![Half::Chain],
        ..Source::new()
    });
    let metrics = RpcMetrics::register(&mut Registry::default());
    let responder = counted_responder(&source, 0, Some(metrics.clone()));
    let responder: Arc<dyn Responder<E>> = Arc::new(responder.root_responder());
    let counts = || ["chain", "store"].map(|half| metrics.block_lookup_failures(half, "refused"));
    let served = answer_to(&responder, None, by_root(&[38])).await;
    assert_eq!((served, counts()), ((vec![38], None), [1, 0]));
    let failed = answer_to(&responder, None, by_root(&[41])).await;
    assert_eq!((failed, counts()), (FAILED, [2, 0]));
}

/// A part of cl-chain that breaks the contract adds nothing: a `next_index` past the roots, an early
/// end with no envelope, an envelope that was not asked for, that comes twice, out of order or past
/// the end of the part, one of another block, and SSZ that does not decode.
#[tokio::test(start_paused = true)]
async fn a_part_that_breaks_the_contract_adds_nothing() {
    let part = |envelopes, next_index| EnvelopeRootPart {
        envelopes,
        next_index,
    };
    let other_slot = ServedEnvelope {
        slot: 43,
        ..envelope(41)
    };
    let other_root = ServedEnvelope {
        root: root(41),
        ..envelope(43)
    };
    let garbage = ServedEnvelope {
        ssz: vec![0; 800],
        ..envelope(41)
    };
    let good = part(vec![envelope(41), envelope(42)], 2);
    for (chain_part, want) in [
        (good, (vec![41, 42], None)),
        (part(vec![envelope(41)], 3), FAILED),
        (part(vec![], 1), FAILED),
        (part(vec![envelope(43)], 2), FAILED),
        (part(vec![envelope(41), envelope(41)], 2), FAILED),
        (part(vec![envelope(42), envelope(41)], 2), FAILED),
        (part(vec![envelope(42)], 1), FAILED),
        (part(vec![other_slot], 2), FAILED),
        (part(vec![other_root], 2), FAILED),
        (part(vec![garbage], 2), FAILED),
    ] {
        let source = Arc::new(Source {
            chain_part: Some(chain_part.clone()),
            ..Source::new()
        });
        let got = serve(&source, 0, &[41, 42]).await;
        assert_eq!(got, want, "next_index {}", chain_part.next_index);
    }
}

/// The answers by root and by range take the same places. One past them is `2`, and a place comes
/// back when its answer ends.
#[tokio::test(start_paused = true)]
async fn both_protocols_share_the_places() {
    let source = Arc::new(Source {
        stalls: true,
        ..Source::new()
    });
    let typed = range_responder(&source, 0);
    let ranges: Arc<dyn Responder<E>> = Arc::new(typed.clone());
    let roots: Arc<dyn Responder<E>> = Arc::new(typed.root_responder());
    let ip = Some(IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)));
    let settle = || async {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    };
    let mut open = Vec::new();
    for _ in 0..MAX_ENVELOPE_ANSWERS_PER_IP {
        open.push(testing::start_from(&roots, ip, by_root(&[41]), 1 << 20));
    }
    settle().await;
    assert_eq!(typed.places.held(), MAX_ENVELOPE_ANSWERS_PER_IP);
    assert_eq!(source.calls.lock().unwrap().len(), 1, "one call for one IP");
    let range = Request::EnvelopesByRange(EnvelopesByRangeV1Request {
        start_slot: 41,
        count: 1,
    });
    let refused = tokio::join!(
        answer_to(&roots, ip, by_root(&[41])),
        answer_to(&ranges, ip, range)
    );
    assert_eq!(refused, (FAILED, FAILED));
    drop(open);
    settle().await;
    assert_eq!(typed.places.held(), 0);
}
