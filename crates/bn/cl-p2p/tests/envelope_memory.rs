//! The heap of our envelope answers, measured: `EnvelopeCodec` reads them under a counting global
//! allocator that records the peak live heap of the measuring thread. The largest envelope of the
//! network fits, and the peak stays within `MAX_ENVELOPE_BYTES` for one answer and for several at
//! once.

// The counting allocator is test-only. The workspace lint denies unsafe_code.
#![allow(unsafe_code)]

use cl_p2p::rpc::codec::{Deadlines, ReadError};
use cl_p2p::rpc::envelopes::{
    envelope_share, AnswerEnd, EnvelopeCodec, EnvelopeProtocol, FetchedEnvelopes,
    MAX_ENVELOPE_BYTES,
};
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::{
    ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, SignedExecutionPayloadEnvelope,
    Transaction,
};
use consensus_types::primitives::{Address, Hash32, Root, U256};
use consensus_types::{EthSpec, ForkName, Minimal};
use futures::io::Cursor;
use futures::AsyncRead;
use libp2p::request_response::Codec as _;
use p2p_wire::rpc::codec::{encode_success_chunk, ContextTable};
use p2p_wire::rpc::messages::BlocksByRootV2Request;
use p2p_wire::testkit::GLOAS_DIGEST;
use ssz::Encode as _;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

struct Counting;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn record_alloc(size: usize) {
    let _ = ON.try_with(|on| {
        if on.get() {
            let live = LIVE.get() + size;
            LIVE.set(live);
            PEAK.set(PEAK.get().max(live));
        }
    });
}

fn record_free(size: usize) {
    let _ = ON.try_with(|on| {
        if on.get() {
            LIVE.set(LIVE.get().saturating_sub(size));
        }
    });
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_free(layout.size());
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // Both buffers are live while a growth step copies.
        record_alloc(new_size);
        record_free(layout.size());
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

type E = Minimal;

fn contexts() -> Arc<ContextTable> {
    let mut table = ContextTable::new();
    table.insert_from(0, GLOAS_DIGEST, ForkName::Gloas);
    Arc::new(table)
}

fn envelope(root: Root, transactions: Vec<Transaction>) -> Vec<u8> {
    SignedExecutionPayloadEnvelope::<E> {
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: Hash32::ZERO,
                fee_recipient: Address::ZERO,
                state_root: Hash32::ZERO,
                receipts_root: Hash32::ZERO,
                logs_bloom: Default::default(),
                prev_randao: Hash32::ZERO,
                block_number: 1,
                gas_limit: 1,
                gas_used: 0,
                timestamp: 1,
                extra_data: Default::default(),
                base_fee_per_gas: U256::from(0u64),
                block_hash: Hash32::ZERO,
                transactions: transactions.try_into().unwrap(),
                withdrawals: Default::default(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: Default::default(),
                slot_number: E::slots_per_epoch(),
            },
            execution_requests: ExecutionRequests {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: Default::default(),
                builder_deposits: Default::default(),
                builder_exits: Default::default(),
            },
            builder_index: 0,
            beacon_block_root: root,
            parent_beacon_block_root: Root::ZERO,
        },
        signature: [0; 96],
    }
    .as_ssz_bytes()
}

/// `n` bytes that snappy does not compress.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.to_le_bytes()
    };
    std::iter::repeat_with(&mut next)
        .flatten()
        .take(n)
        .collect()
}

/// The SSZ of an envelope of `len` bytes with one transaction, and no compression gain.
fn one_transaction(root: Root, len: usize) -> Vec<u8> {
    let rest = len - envelope(root, vec![Transaction::default()]).len();
    let ssz = envelope(root, vec![noise(rest).try_into().unwrap()]);
    assert_eq!(ssz.len(), len);
    ssz
}

/// The SSZ of the largest envelope that has only transactions of one byte. Its decoded form is the
/// largest for its SSZ.
fn small_transactions(root: Root) -> Vec<u8> {
    let fill = (MAX_PAYLOAD_SIZE - envelope(root, Vec::new()).len()) / 5;
    let ssz = envelope(root, vec![vec![7].try_into().unwrap(); fill]);
    assert!(MAX_PAYLOAD_SIZE - ssz.len() < 5);
    ssz
}

fn wire(ssz: &[u8]) -> Vec<u8> {
    encode_success_chunk(Some(GLOAS_DIGEST), ssz).unwrap()
}

/// Gives one frame's worth of bytes in each read, and lets the other streams run between two reads.
struct Slowly(Cursor<Vec<u8>>, bool);

impl AsyncRead for Slowly {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.1 = !self.1;
        if self.1 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = buf.len().min(64 << 10);
        Pin::new(&mut self.0).poll_read(cx, &mut buf[..n])
    }
}

type Outcome = io::Result<FetchedEnvelopes>;

/// Reads each answer of `wires` with a clone of `codec`, all at the same time. Each is asked for
/// `roots`. Returns the outcomes and the peak of the heap.
fn measure(codec: &EnvelopeCodec<E>, roots: &[Root], wires: Vec<Vec<u8>>) -> (Vec<Outcome>, usize) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let streams: Vec<_> = wires
        .into_iter()
        .map(|wire| (codec.clone(), Slowly(Cursor::new(wire), false)))
        .collect();
    let request = || BlocksByRootV2Request(roots.to_vec().try_into().unwrap());
    LIVE.set(0);
    PEAK.set(0);
    ON.set(true);
    let outcomes = runtime.block_on(futures::future::join_all(streams.into_iter().map(
        |(mut codec, mut stream)| async move {
            codec
                .write_request(&EnvelopeProtocol, &mut Cursor::new(Vec::new()), request())
                .await
                .unwrap();
            codec.read_response(&EnvelopeProtocol, &mut stream).await
        },
    )));
    ON.set(false);
    (outcomes, PEAK.get())
}

fn codec() -> EnvelopeCodec<E> {
    EnvelopeCodec::new(contexts(), Deadlines::default())
}

/// What the pool does not count, for each stream: the two frame buffers of the snappy decoder
/// (about 142 KB), the request and the runtime.
const SLACK: usize = 256 << 10;

fn is_our_limit(outcome: &Outcome) -> bool {
    let error = outcome.as_ref().err().and_then(io::Error::get_ref);
    matches!(
        error.and_then(|e| e.downcast_ref::<ReadError>()),
        Some(ReadError::EnvelopeShare { .. })
    )
}

/// One envelope of `MAX_PAYLOAD_SIZE` fits in an answer, whatever its transactions, and the read
/// takes no more than its share.
#[test]
fn one_envelope_of_max_payload_size_fits_within_its_share() {
    let root = Root::repeat_byte(1);
    for ssz in [
        one_transaction(root, MAX_PAYLOAD_SIZE),
        small_transactions(root),
    ] {
        let (mut outcomes, peak) = measure(&codec(), &[root], vec![wire(&ssz)]);
        let answer = outcomes.remove(0).expect("one envelope always fits");
        println!("{} bytes of SSZ: peak {peak}", ssz.len());
        assert_eq!(answer.envelopes.len(), 1);
        assert!(matches!(answer.end, AnswerEnd::Closed));
        assert!(answer.envelopes[0].ssz == ssz, "the bytes of the peer");
        assert!(peak <= envelope_share(ssz.len()) + SLACK, "peak {peak}");
    }
}

/// Two answers at once stay within the pool. Two of the largest envelopes do not fit together: one
/// comes, and the other is refused as our limit. It fits once the first answer is dropped.
#[test]
fn answers_at_once_stay_within_the_pool() {
    let root = Root::repeat_byte(1);
    let largest = wire(&one_transaction(root, MAX_PAYLOAD_SIZE));
    let codec = codec();
    let (mut outcomes, peak) = measure(&codec, &[root], vec![largest.clone(), largest.clone()]);
    println!("two of the largest: peak {peak}");
    assert!(peak <= MAX_ENVELOPE_BYTES + 2 * SLACK, "peak {peak}");
    outcomes.sort_by_key(Result::is_err);
    assert_eq!(outcomes[0].as_ref().unwrap().envelopes.len(), 1);
    assert!(
        is_our_limit(&outcomes[1]),
        "{:?}",
        outcomes[1].as_ref().err()
    );

    let (again, _) = measure(&codec, &[root], vec![largest.clone()]);
    assert!(is_our_limit(&again[0]), "the first answer is still held");
    drop(outcomes);
    let (again, _) = measure(&codec, &[root], vec![largest]);
    assert!(again[0].is_ok(), "{:?}", again[0].as_ref().err());

    // Two that fit together.
    let half = wire(&one_transaction(root, 7 << 20));
    let (outcomes, peak) = measure(&self::codec(), &[root], vec![half.clone(), half]);
    println!("two of 7 MiB: peak {peak}");
    assert!(outcomes.iter().all(Result::is_ok));
    assert!(peak <= MAX_ENVELOPE_BYTES + 2 * SLACK, "peak {peak}");
}

/// An answer with more than fits keeps the envelopes that came, and the peak stays in the pool.
#[test]
fn an_answer_past_the_pool_keeps_what_came() {
    let roots: Vec<Root> = (1..=8).map(Root::repeat_byte).collect();
    let chunks: Vec<u8> = roots
        .iter()
        .flat_map(|root| wire(&one_transaction(*root, 4 << 20)))
        .collect();
    let (mut outcomes, peak) = measure(&codec(), &roots, vec![chunks]);
    println!("eight of 4 MiB: peak {peak}");
    let answer = outcomes.remove(0).expect("a cut answer is no error");
    assert!(matches!(answer.end, AnswerEnd::NoRoom));
    let came: Vec<Root> = answer.envelopes.iter().map(|e| e.root).collect();
    assert_eq!(came, roots[..3]);
    assert!(peak <= MAX_ENVELOPE_BYTES + 2 * SLACK, "peak {peak}");
}
