//! Missing execution payload envelopes by root.
//!
//! The fetcher is driven with injected answers. Deadlines use paused tokio time.

use cl_chain::core;
use cl_chain::fetch::envelopes::{
    Answer, EnvelopeFetch, GotEnvelope, Limits, RefuseWhy, Reject, REQUEST_TIME, RETRY_EVERY,
};
use consensus_types::gloas::{
    ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Address, Hash32, Root, Slot, U256};
use consensus_types::Minimal;
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};
use std::sync::Arc;

type E = Minimal;

const BLOCK_SLOT: Slot = 40;
const PAYLOAD_SLOT: u64 = 1;
const BLOCK_DIGEST: [u8; 4] = [1, 1, 1, 1];
const PAYLOAD_DIGEST: [u8; 4] = [2, 2, 2, 2];

fn digest_at(slot: Slot) -> [u8; 4] {
    if slot == PAYLOAD_SLOT {
        PAYLOAD_DIGEST
    } else if slot == BLOCK_SLOT {
        BLOCK_DIGEST
    } else {
        [0, 0, 0, slot as u8]
    }
}

fn fetch() -> EnvelopeFetch<E> {
    let mut registry = Registry::default();
    EnvelopeFetch::new(Arc::new(digest_at), &mut registry)
}

fn limited(limits: Limits) -> EnvelopeFetch<E> {
    fetch().with_limits(limits)
}

fn root(byte: u8) -> Root {
    Root::repeat_byte(byte)
}

fn envelope(beacon_block_root: Root) -> SignedExecutionPayloadEnvelope<E> {
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: Hash32::ZERO,
                fee_recipient: Address::ZERO,
                state_root: Hash32::ZERO,
                receipts_root: Hash32::ZERO,
                logs_bloom: FixedVector::from_elem(0),
                prev_randao: Hash32::ZERO,
                block_number: 1,
                gas_limit: 1,
                gas_used: 0,
                timestamp: 1,
                extra_data: VariableList::empty(),
                base_fee_per_gas: U256::from(0u64),
                block_hash: Hash32::ZERO,
                transactions: ProgressiveVariableList::new(vec![]).expect("empty transactions"),
                withdrawals: ProgressiveVariableList::new(vec![]).expect("empty withdrawals"),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: ProgressiveVariableList::new(vec![]).expect("empty access list"),
                slot_number: PAYLOAD_SLOT,
            },
            execution_requests: ExecutionRequests {
                deposits: ProgressiveVariableList::new(vec![]).expect("empty deposits"),
                withdrawals: ProgressiveVariableList::new(vec![]).expect("empty withdrawals"),
                consolidations: ProgressiveVariableList::new(vec![]).expect("empty consolidations"),
                builder_deposits: ProgressiveVariableList::new(vec![]).expect("empty deposits"),
                builder_exits: ProgressiveVariableList::new(vec![]).expect("empty exits"),
            },
            builder_index: 0,
            beacon_block_root,
            parent_beacon_block_root: Root::ZERO,
        },
        signature: [0; 96],
    }
}

fn chunk(beacon_block_root: Root, digest: [u8; 4]) -> GotEnvelope {
    GotEnvelope {
        digest,
        beacon_block_root,
        ssz: envelope(beacon_block_root).as_ssz_bytes(),
    }
}

fn chunks(items: Vec<GotEnvelope>, peer: &str) -> Answer {
    Answer::Chunks {
        peer: Some(peer.to_owned()),
        chunks: items,
        cut: false,
    }
}

/// 129 roots: the first request names 128, and the one left is asked before a retry.
#[tokio::test]
async fn over_128_split() {
    let mut fetch = fetch();
    for n in 0..129u16 {
        fetch.enqueue(Root::repeat_byte(n as u8), BLOCK_SLOT);
    }
    let now = tokio::time::Instant::now();
    let first = fetch.next_query(now).expect("a request");
    assert_eq!(first.roots.len(), 128);
    assert!(!first.roots.contains(&root(128)));
    assert!(fetch.next_query(now).is_none(), "one request at a time");
    assert_eq!(fetch.on_answer(Answer::Missed { peer: None }, now), None);
    let second = fetch.next_query(now).expect("the root left behind");
    assert_eq!(second.roots.first().copied(), Some(root(128)));
    assert_eq!(second.roots.len(), 128);
    assert_ne!(second.roots, first.roots);
}

/// A root that is queued, but was not in this request, drops the answer.
#[tokio::test]
async fn unrequested_root_rejected() {
    let mut fetch = limited(Limits {
        max_roots: 1,
        ..Limits::default()
    });
    let asked = root(1);
    let other = root(2);
    fetch.enqueue(asked, BLOCK_SLOT);
    fetch.enqueue(other, BLOCK_SLOT);
    let now = tokio::time::Instant::now();
    let query = fetch.next_query(now).expect("one root");
    assert_eq!(query.roots, vec![asked]);
    let why = fetch.on_answer(chunks(vec![chunk(other, BLOCK_DIGEST)], "p"), now);
    assert_eq!(why, Some(Reject::Unrequested));
    assert!(!fetch.filled(other));
    assert!(!fetch.filled(asked));
    assert!(fetch.take_ready().is_empty());
}

/// The same root twice drops the answer, and nothing is imported.
#[tokio::test]
async fn duplicate_rejected() {
    let mut fetch = fetch();
    let asked = root(3);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = tokio::time::Instant::now();
    let _ = fetch.next_query(now);
    let why = fetch.on_answer(
        chunks(
            vec![chunk(asked, BLOCK_DIGEST), chunk(asked, BLOCK_DIGEST)],
            "p",
        ),
        now,
    );
    assert_eq!(why, Some(Reject::Duplicate));
    assert!(!fetch.filled(asked));
    assert!(fetch.take_ready().is_empty());
}

/// The digest of the payload's slot is not the digest of the queued block.
#[tokio::test]
async fn wrong_context_rejected() {
    let mut fetch = fetch();
    let asked = root(4);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = tokio::time::Instant::now();
    let _ = fetch.next_query(now);
    let why = fetch.on_answer(chunks(vec![chunk(asked, PAYLOAD_DIGEST)], "p"), now);
    assert_eq!(why, Some(Reject::WrongContext));
    assert!(!fetch.filled(asked), "payload.slot_number is not the block");
    assert!(fetch.take_ready().is_empty());
}

/// A digest that matches the queued block is ready for import, and import does not use gossip.
#[tokio::test]
async fn accepted_goes_to_import() {
    let mut fetch = fetch();
    let asked = root(5);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = tokio::time::Instant::now();
    let _ = fetch.next_query(now);
    assert_eq!(
        fetch.on_answer(chunks(vec![chunk(asked, BLOCK_DIGEST)], "p"), now),
        None
    );
    assert!(!fetch.filled(asked), "the wire check is not the import");
    assert!(fetch.contains(asked));
    let ready = fetch.take_ready();
    assert_eq!(ready.len(), 1);
    let decoded = ready[0].decode::<E>().expect("the check accepted it");
    assert_eq!(decoded.message.beacon_block_root, asked);
    assert_eq!(decoded.message.payload.slot_number, PAYLOAD_SLOT);
    fetch.imported(asked);
    assert!(fetch.filled(asked));
    assert!(!fetch.contains(asked));
    let (core, _queue) = core::queue::<E>(1);
    let sent = cl_chain::fetch::envelopes::submit_envelope(&core, decoded);
    assert!(sent.is_ok());
    let _ = core;
}

/// Three failures, the last one a paused deadline, abandon the root.
#[tokio::test(start_paused = true)]
async fn three_peers_then_stop() {
    let mut fetch = fetch();
    let asked = root(6);
    fetch.enqueue(asked, BLOCK_SLOT);
    for peer in ["a", "b"] {
        let now = tokio::time::Instant::now();
        assert!(fetch.next_query(now).is_some(), "{peer}");
        fetch.on_answer(
            Answer::Missed {
                peer: Some(peer.to_owned()),
            },
            now,
        );
    }
    let now = tokio::time::Instant::now();
    assert!(fetch.next_query(now).is_some());
    tokio::time::advance(REQUEST_TIME).await;
    fetch.on_time(tokio::time::Instant::now());
    assert_eq!(fetch.abandoned(), 1);
    assert!(!fetch.contains(asked));
    assert!(!fetch.filled(asked));
    assert!(fetch.take_ready().is_empty());
    assert!(fetch.next_query(tokio::time::Instant::now()).is_none());
}

/// At the cap the oldest root is dropped, and the pad bytes stay at the cap.
#[tokio::test]
async fn queue_bounded() {
    let cap = 3;
    let mut fetch = limited(Limits {
        max_pending: cap,
        ..Limits::default()
    });
    for byte in 0..5 {
        fetch.enqueue(root(byte), BLOCK_SLOT);
    }
    assert_eq!(fetch.len(), cap);
    assert_eq!(fetch.held_bytes(), cap * 64);
    assert!(!fetch.contains(root(0)));
    assert!(!fetch.contains(root(1)));
    assert!(fetch.contains(root(4)));
    let held = fetch.held_bytes();
    fetch.enqueue(root(9), BLOCK_SLOT);
    assert_eq!(fetch.len(), cap);
    assert_eq!(fetch.held_bytes(), held);
    assert!(!fetch.contains(root(2)));
    assert!(fetch.contains(root(9)));
}

/// The envelope pool, or a share that does not fit, is our limit. The attempt stays.
#[tokio::test]
async fn our_limit_keeps_the_attempt() {
    let mut fetch = fetch();
    let asked = root(8);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = tokio::time::Instant::now();
    assert!(fetch.next_query(now).is_some(), "a request");
    fetch.on_answer(Answer::NotSent, now);
    assert!(fetch.contains(asked), "the root stays queued");
    assert_eq!(fetch.abandoned(), 0);
    assert!(fetch.next_query(now).is_none(), "the retry waits");
    let again = fetch
        .next_query(now + RETRY_EVERY)
        .expect("the attempt was not used");
    assert!(again.exclude.is_empty());
    assert_eq!(again.roots, vec![asked]);
}

/// An answer that cl-p2p cut at its memory limit keeps what came. The other roots go out again at
/// once, of any peer: they were not missed.
#[tokio::test]
async fn a_cut_answer_keeps_its_envelopes_and_asks_for_the_rest_at_once() {
    let mut fetch = fetch();
    for byte in 1..=3 {
        fetch.enqueue(root(byte), BLOCK_SLOT);
    }
    let now = tokio::time::Instant::now();
    let mut asked = vec![root(1), root(2), root(3)];
    while let Some(first) = asked.first().copied() {
        let query = fetch.next_query(now).expect("the roots that are left");
        assert_eq!(query.roots, asked);
        assert!(query.exclude.is_empty(), "the peer has no fault");
        let answer = Answer::Chunks {
            peer: Some("p".to_owned()),
            chunks: vec![chunk(first, BLOCK_DIGEST)],
            cut: true,
        };
        assert_eq!(fetch.on_answer(answer, now), None);
        let ready = fetch.take_ready();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].root, first);
        asked.remove(0);
    }
    assert_eq!(fetch.abandoned(), 0);
}

/// One root that finds no memory in cl-p2p waits, however often, and is not given up.
#[tokio::test]
async fn one_root_that_finds_no_memory_is_not_given_up() {
    let mut fetch = fetch();
    let asked = root(1);
    fetch.enqueue(asked, BLOCK_SLOT);
    let mut now = tokio::time::Instant::now();
    for _ in 0..10 {
        assert_eq!(fetch.next_query(now).expect("the root").roots, vec![asked]);
        fetch.on_answer(Answer::NotSent, now);
        assert!(fetch.next_query(now).is_none(), "the retry waits");
        now += RETRY_EVERY;
    }
    assert!(fetch.contains(asked));
    assert_eq!(fetch.abandoned(), 0);
}

/// A forged envelope is not filled. Import refuses it, and another peer is asked.
#[tokio::test]
async fn a_forged_envelope_is_asked_of_another_peer() {
    let mut fetch = fetch();
    let asked = root(7);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = tokio::time::Instant::now();
    let first = fetch.next_query(now).expect("a request");
    assert!(first.exclude.is_empty());
    assert_eq!(
        fetch.on_answer(chunks(vec![chunk(asked, BLOCK_DIGEST)], "bad"), now),
        None
    );
    assert!(!fetch.filled(asked), "the wire check is not the import");
    assert!(fetch.contains(asked));
    assert_eq!(fetch.take_ready().len(), 1);
    fetch.refuse(asked, Some("bad".to_owned()), RefuseWhy::Invalid, now);
    assert!(!fetch.filled(asked));
    let again = fetch.next_query(now).expect("another peer");
    assert_eq!(again.roots, vec![asked]);
    assert_eq!(again.exclude, vec!["bad".to_owned()]);
}

/// Imported roots are remembered up to the cap. The oldest is dropped.
#[tokio::test]
async fn filled_stays_bounded() {
    let mut fetch = limited(Limits {
        max_filled: 3,
        ..Limits::default()
    });
    let now = tokio::time::Instant::now();
    for byte in 0..6 {
        let asked = root(byte);
        fetch.enqueue(asked, BLOCK_SLOT);
        assert!(fetch.next_query(now).is_some(), "{byte}");
        assert_eq!(
            fetch.on_answer(chunks(vec![chunk(asked, BLOCK_DIGEST)], "p"), now),
            None
        );
        assert!(!fetch.filled(asked), "import has not answered");
        fetch.imported(asked);
        assert!(fetch.filled(asked));
    }
    assert!(fetch.filled(root(5)));
    assert!(fetch.filled(root(4)));
    assert!(fetch.filled(root(3)));
    assert!(!fetch.filled(root(0)));
    assert!(!fetch.filled(root(1)));
    assert!(!fetch.filled(root(2)));
    fetch.enqueue(root(0), BLOCK_SLOT);
    assert!(
        fetch.contains(root(0)),
        "a forgotten root can be fetched again"
    );
}
