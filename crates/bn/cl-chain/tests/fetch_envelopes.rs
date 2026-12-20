//! Missing execution payload envelopes by root.
//!
//! The fetcher is driven with injected answers. Deadlines use paused tokio time.

use cl_chain::core::{self, BadEnvelope, Outcome};
use cl_chain::da::fetch::DaStatuses;
use cl_chain::da::sampling::DaStatus;
use cl_chain::fetch::envelopes::{
    lost_envelopes, Answer, AnswerEnd, EnvelopeFetch, EnvelopeQuery, GotEnvelope, Limits,
    ReadyEnvelope, RefuseWhy, Reject, ERROR_REST, LIMITED_WAIT, MAX_ATTEMPTS, MAX_HOLDS,
    MAX_HOLD_WAIT, MAX_REQUESTS, MAX_ROOTS, MAX_ROUND_WAIT, PEER_REST, PEER_ROOTS, PEER_ROOT_EVERY,
    REFUSED_ROUND_WAIT, REQUEST_TIME, RETRY_EVERY, ROUND_WAIT,
};
use consensus_types::gloas::{
    ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Address, Hash32, Root, Slot, U256};
use consensus_types::Minimal;
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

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

/// A fetcher that has the data of each block in `roots`.
fn fetch_of(roots: impl IntoIterator<Item = Root>) -> EnvelopeFetch<E> {
    let roots = roots.into_iter();
    fetch_with(roots.map(|root| (root, DaStatus::Available)).collect()).1
}

/// A fetcher on `statuses`, and what changes them.
fn fetch_with(statuses: DaStatuses) -> (watch::Sender<DaStatuses>, EnvelopeFetch<E>) {
    let (sender, data) = watch::channel(statuses);
    let mut registry = Registry::default();
    let fetch = EnvelopeFetch::new(Arc::new(digest_at), data, &mut registry);
    (sender, fetch)
}

/// The data of `root` is available from now on.
fn data_comes(statuses: &watch::Sender<DaStatuses>, root: Root) {
    statuses.send_modify(|all| {
        all.insert(root, DaStatus::Available);
    });
}

/// A fetcher that has the data of each [`root`].
fn fetch() -> EnvelopeFetch<E> {
    fetch_of((0..=u8::MAX).map(root))
}

fn limited(limits: Limits) -> EnvelopeFetch<E> {
    fetch().with_limits(limits)
}

fn root(byte: u8) -> Root {
    Root::repeat_byte(byte)
}

/// One of more roots than [`root`] has.
fn numbered(n: usize) -> Root {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
    Root::from(bytes)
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
    ended(items, peer, AnswerEnd::Short)
}

fn ended(items: Vec<GotEnvelope>, peer: &str, end: AnswerEnd) -> Answer {
    Answer::Chunks {
        peer: Some(peer.to_owned()),
        chunks: items,
        end,
    }
}

fn missed(peer: &str) -> Answer {
    Answer::Missed {
        peer: Some(peer.to_owned()),
    }
}

fn no_room(peer: &str) -> Answer {
    Answer::NoRoom {
        peer: Some(peer.to_owned()),
    }
}

/// Answers the oldest request that is out.
fn answer(fetch: &mut EnvelopeFetch<E>, answer: Answer, now: Instant) -> Option<Reject> {
    let id = fetch.open().next().expect("a request is out");
    fetch.on_answer(id, answer, now)
}

/// `root` with its envelope as the core gets it.
fn fetched(fetch: &mut EnvelopeFetch<E>, root: Root, now: Instant) -> ReadyEnvelope {
    fetch.enqueue(root, BLOCK_SLOT);
    assert_eq!(fetch.next_query(now).expect("a request").roots, [root]);
    let one = chunks(vec![chunk(root, BLOCK_DIGEST)], "p");
    assert_eq!(answer(fetch, one, now), None);
    fetch.hooked_next_ready(now).expect("the envelope")
}

/// The two requests that are out name no more roots than one peer is asked for at once.
#[tokio::test]
async fn the_requests_that_are_out_fit_the_limit_of_one_peer() {
    let mut fetch = fetch_of((0..200).map(numbered));
    for n in 0..200 {
        fetch.enqueue(numbered(n), BLOCK_SLOT);
    }
    let now = Instant::now();
    let first = fetch.next_query(now).expect("a request");
    let second = fetch.next_query(now).expect("a second one");
    let asked = [first.roots, second.roots].concat();
    assert_eq!(asked, (0..PEER_ROOTS).map(numbered).collect::<Vec<_>>());

    // Also with other bounds.
    let mut fetch = fetch_of((0..200).map(numbered)).with_limits(Limits {
        max_roots: 100,
        max_requests: 3,
        ..Limits::default()
    });
    for n in 0..200 {
        fetch.enqueue(numbered(n), BLOCK_SLOT);
    }
    let sizes = std::iter::from_fn(|| fetch.next_query(now)).map(|query| query.roots.len());
    assert_eq!(sizes.collect::<Vec<_>>(), [100, PEER_ROOTS - 100]);
}

/// Two requests are out at a time. Each answer goes to its own, and one past its time ends alone.
#[tokio::test]
async fn two_requests_are_out_at_a_time() {
    let mut fetch = limited(Limits {
        max_roots: 1,
        ..Limits::default()
    });
    for byte in 1..=4 {
        fetch.enqueue(root(byte), BLOCK_SLOT);
    }
    let start = Instant::now();
    let slow = fetch.next_query(start).expect("the first one");
    let later = start + Duration::from_secs(1);
    let fast = fetch.next_query(later).expect("a second one");
    assert_eq!(
        (&slow.roots[..], &fast.roots[..]),
        (&[root(1)][..], &[root(2)][..])
    );
    assert!(fetch.next_query(later).is_none(), "no third one");

    let came = chunks(vec![chunk(root(2), BLOCK_DIGEST)], "q");
    assert_eq!(fetch.on_answer(fast.id, came, later), None);
    assert_eq!(
        fetch.hooked_next_ready(later).expect("its own").root,
        root(2)
    );
    let next = fetch.next_query(later).expect("the place is free");
    assert_eq!(next.roots, [root(3)]);

    fetch.on_time(start + REQUEST_TIME);
    assert_eq!(fetch.open().collect::<Vec<_>>(), [next.id]);
    let late = chunks(vec![chunk(root(1), BLOCK_DIGEST)], "p");
    assert_eq!(fetch.on_answer(slow.id, late, start + REQUEST_TIME), None);
    assert!(fetch.contains(root(1)), "it is asked again");
}

/// A root that is queued, but was not in this request, is not taken.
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
    let now = Instant::now();
    let query = fetch.next_query(now).expect("one root");
    assert_eq!(query.roots, vec![asked]);
    let why = answer(
        &mut fetch,
        chunks(vec![chunk(other, BLOCK_DIGEST)], "p"),
        now,
    );
    assert_eq!(why, Some(Reject::Unrequested));
    assert!(!fetch.filled(other));
    assert!(!fetch.filled(asked));
    assert!(fetch.hooked_next_ready(now).is_none());
}

/// The first copy of a root is kept, and the second one is a fault.
#[tokio::test]
async fn duplicate_rejected() {
    let mut fetch = fetch();
    let asked = root(3);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = Instant::now();
    let _ = fetch.next_query(now);
    let twice = vec![chunk(asked, BLOCK_DIGEST), chunk(asked, BLOCK_DIGEST)];
    let why = answer(&mut fetch, chunks(twice, "p"), now);
    assert_eq!(why, Some(Reject::Duplicate));
    assert_eq!(
        fetch.hooked_next_ready(now).expect("the first copy").root,
        asked
    );
    assert!(fetch.hooked_next_ready(now).is_none());
}

/// The digest of the payload's slot is not the digest of the queued block.
#[tokio::test]
async fn wrong_context_rejected() {
    let mut fetch = fetch();
    let asked = root(4);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = Instant::now();
    let _ = fetch.next_query(now);
    let why = answer(
        &mut fetch,
        chunks(vec![chunk(asked, PAYLOAD_DIGEST)], "p"),
        now,
    );
    assert_eq!(why, Some(Reject::WrongContext));
    assert!(!fetch.filled(asked), "payload.slot_number is not the block");
    assert!(fetch.hooked_next_ready(now).is_none());
}

/// A digest that matches the queued block is ready for import, and import does not use gossip.
#[tokio::test]
async fn accepted_goes_to_import() {
    let mut fetch = fetch();
    let asked = root(5);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = Instant::now();
    let _ = fetch.next_query(now);
    assert_eq!(
        answer(
            &mut fetch,
            chunks(vec![chunk(asked, BLOCK_DIGEST)], "p"),
            now
        ),
        None
    );
    assert!(!fetch.filled(asked), "the wire check is not the import");
    assert!(fetch.contains(asked));
    let ready = fetch.hooked_next_ready(now).expect("one envelope");
    assert_eq!(ready.peer.as_deref(), Some("p"));
    let decoded = ready.decode::<E>().expect("the check accepted it");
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

/// A root that no peer has is asked again after each round, with longer waits, until finality is
/// past its block.
#[tokio::test(start_paused = true)]
async fn a_root_is_asked_in_rounds_until_finality() {
    let mut fetch = fetch();
    let asked = root(6);
    fetch.enqueue(asked, BLOCK_SLOT);
    let mut wait = ROUND_WAIT;
    for round in 0..8u32 {
        for n in 0..u32::from(MAX_ATTEMPTS) {
            let now = Instant::now();
            let query = fetch.next_query(now).expect("a peer is left");
            let before = round * u32::from(MAX_ATTEMPTS) + n;
            assert_eq!(query.exclude.len(), before as usize, "each peer once");
            if n == 1 {
                // This peer says nothing.
                assert!(query.time <= REQUEST_TIME);
                tokio::time::advance(REQUEST_TIME).await;
                let late = missed(&format!("{round}-{n}"));
                answer(&mut fetch, late, Instant::now());
            } else {
                answer(&mut fetch, missed(&format!("{round}-{n}")), now);
            }
        }
        let now = Instant::now();
        assert_eq!(fetch.next_wake(now), Some(now + wait), "round {round}");
        assert!(fetch.next_query(now).is_none(), "the round is over");
        tokio::time::advance(wait).await;
        wait = (wait * 2).min(MAX_ROUND_WAIT);
    }
    assert_eq!(wait, MAX_ROUND_WAIT);
    assert_eq!(fetch.abandoned(), 0);
    fetch.on_finalized(BLOCK_SLOT - 1);
    assert!(fetch.contains(asked));
    fetch.on_finalized(BLOCK_SLOT);
    assert!(!fetch.contains(asked));
    assert_eq!(fetch.abandoned(), 1);
    assert!(fetch.next_query(Instant::now()).is_none());
}

/// A request past its time uses an attempt and no peer, and the next one can start.
#[tokio::test(start_paused = true)]
async fn a_request_past_its_time_is_over() {
    let mut fetch = fetch();
    fetch.enqueue(root(1), BLOCK_SLOT);
    let start = Instant::now();
    let _ = fetch.next_query(start);
    assert_eq!(fetch.next_wake(start), Some(start + REQUEST_TIME));
    fetch.on_time(start + REQUEST_TIME - Duration::from_millis(1));
    assert!(fetch.next_query(start).is_none(), "it is out");
    fetch.on_time(start + REQUEST_TIME);
    assert!(fetch.next_query(start + REQUEST_TIME).is_some());
}

/// With each connected peer asked, the round ends, and the next one can ask them again. If no peer
/// was asked yet, the root waits only for a peer.
#[tokio::test]
async fn a_round_ends_when_no_peer_is_left() {
    let mut fetch = fetch();
    fetch.enqueue(root(1), BLOCK_SLOT);
    let now = Instant::now();
    let _ = fetch.next_query(now);
    answer(&mut fetch, Answer::NoPeer, now);
    let now = now + RETRY_EVERY;
    assert!(fetch.next_query(now).is_some(), "a peer can connect");
    answer(&mut fetch, missed("a"), now);
    assert_eq!(fetch.next_query(now).expect("a try").exclude, ["a"]);
    answer(&mut fetch, Answer::NoPeer, now);
    assert!(fetch.next_query(now + RETRY_EVERY).is_none());
    let again = fetch.next_query(now + ROUND_WAIT).expect("a new round");
    assert!(again.exclude.is_empty());
}

/// One bad chunk costs only its own root. The peer rests, for each root.
#[tokio::test]
async fn a_bad_chunk_costs_only_its_own_envelope() {
    let bad_digest = chunk(root(2), PAYLOAD_DIGEST);
    let mut bad_ssz = chunk(root(2), BLOCK_DIGEST);
    bad_ssz.ssz.truncate(50);
    let mut bad_root = chunk(root(9), BLOCK_DIGEST);
    bad_root.beacon_block_root = root(2);
    let not_asked = chunk(root(8), BLOCK_DIGEST);
    for (bad, want) in [
        (bad_digest, Reject::WrongContext),
        (bad_ssz, Reject::Undecoded),
        (bad_root, Reject::Undecoded),
        (not_asked, Reject::Unrequested),
    ] {
        let mut fetch = fetch();
        for byte in 1..=3 {
            fetch.enqueue(root(byte), BLOCK_SLOT);
        }
        let now = Instant::now();
        assert_eq!(fetch.next_query(now).expect("a request").roots.len(), 3);
        let items = vec![
            chunk(root(1), BLOCK_DIGEST),
            bad,
            chunk(root(3), BLOCK_DIGEST),
        ];
        assert_eq!(answer(&mut fetch, chunks(items, "p"), now), Some(want));
        let again = fetch.next_query(now).expect("the bad one");
        assert_eq!(again.roots, [root(2)], "{want:?}");
        assert_eq!(again.exclude, ["p"]);
        answer(&mut fetch, Answer::NotSent, now);
        for byte in [1, 3] {
            assert_eq!(
                fetch.hooked_next_ready(now).expect("a good one").root,
                root(byte)
            );
            fetch.imported(root(byte));
        }

        fetch.enqueue(root(4), BLOCK_SLOT);
        let other = fetch.next_query(now).expect("a root that it was not asked");
        assert_eq!(
            (other.roots, other.exclude),
            (vec![root(4)], vec!["p".to_owned()])
        );
        answer(&mut fetch, Answer::NotSent, now);
        let later = now + PEER_REST;
        fetch.enqueue(root(5), BLOCK_SLOT);
        let rested = fetch.next_query(later).expect("a request");
        assert!(rested.roots.contains(&root(5)) && rested.exclude.is_empty());
    }
}

/// A fault that cl-p2p found after the first chunk is the same.
#[tokio::test]
async fn a_fault_after_a_good_chunk_keeps_it() {
    let mut fetch = fetch();
    fetch.enqueue(root(1), BLOCK_SLOT);
    fetch.enqueue(root(2), BLOCK_SLOT);
    let now = Instant::now();
    let _ = fetch.next_query(now);
    let one = vec![chunk(root(1), BLOCK_DIGEST)];
    answer(&mut fetch, ended(one, "p", AnswerEnd::Fault), now);
    assert_eq!(
        fetch.hooked_next_ready(now).expect("the good one").root,
        root(1)
    );
    let again = fetch.next_query(now).expect("the other one");
    assert_eq!(
        (again.roots, again.exclude),
        (vec![root(2)], vec!["p".to_owned()])
    );
}

/// The core cannot take an envelope yet. It is tried again with longer waits and no request, and
/// after many tries another peer is asked.
#[tokio::test]
async fn an_envelope_that_the_core_gives_back_is_not_fetched_again() {
    let mut fetch = fetch();
    let mut now = Instant::now();
    let mut item = fetched(&mut fetch, root(1), now);
    let first = item.clone();
    let mut wait = RETRY_EVERY;
    for _ in 0..MAX_HOLDS {
        fetch.refuse(item, RefuseWhy::Later, now);
        assert_eq!(fetch.next_wake(now), Some(now + wait));
        assert!(fetch.hooked_next_ready(now).is_none(), "it waits");
        now += wait;
        assert!(fetch.next_query(now).is_none(), "it is here");
        item = fetch.hooked_next_ready(now).expect("the same envelope");
        assert_eq!(item, first);
        wait = (wait * 2).min(MAX_HOLD_WAIT);
    }
    fetch.refuse(item, RefuseWhy::Later, now);
    assert_eq!(fetch.next_query(now).expect("another peer").exclude, ["p"]);
}

/// The envelope of `root` with another payload, as a second one of its builder.
fn other_chunk(root: Root) -> GotEnvelope {
    let mut other = envelope(root);
    other.message.payload.gas_used = 1;
    GotEnvelope {
        ssz: other.as_ssz_bytes(),
        ..chunk(root, BLOCK_DIGEST)
    }
}

/// An envelope that did not import does not go to the core again in the same round, whoever sends it,
/// and its peers have no fault. Another one of the block still goes there. The rounds are minutes
/// apart. In the next one the same envelope goes to the core only if it was the EL that did not take
/// it: that can change.
#[tokio::test]
async fn an_envelope_that_did_not_import_goes_to_the_core_once_in_a_round() {
    let contents = Outcome::InvalidEnvelope(BadEnvelope::Contents("gas limit".into()));
    let not_taken = Outcome::EnvelopeNotTaken("params".into());
    for (outcome, again) in [(contents, false), (not_taken, true)] {
        let mut fetch = fetch();
        let mut now = Instant::now();
        let mut item = Some(fetched(&mut fetch, root(1), now));
        for _ in 0..3 {
            if let Some(item) = item {
                fetch.settle(item, Some(&outcome), now);
            }
            // The answer that cl-p2p cut uses an attempt of this root too.
            while let Some(query) = fetch.next_query(now) {
                let n = query.exclude.len();
                let end = [AnswerEnd::Cut, AnswerEnd::Short][n % 2];
                let same = vec![chunk(root(1), BLOCK_DIGEST)];
                let sent = ended(same, &format!("q{}", query.id), end);
                assert_eq!(answer(&mut fetch, sent, now), None);
                assert!(fetch.hooked_next_ready(now).is_none(), "{outcome:?}");
            }
            assert_eq!(fetch.next_wake(now), Some(now + REFUSED_ROUND_WAIT));
            now += REFUSED_ROUND_WAIT;
            assert!(fetch.next_query(now).is_some(), "the next round");
            let same = vec![chunk(root(1), BLOCK_DIGEST)];
            assert_eq!(answer(&mut fetch, chunks(same, "r"), now), None);
            item = fetch.hooked_next_ready(now);
            assert_eq!(item.is_some(), again, "{outcome:?}");
        }
        fetch.on_finalized(BLOCK_SLOT);
        assert!(fetch.is_empty());

        let mut fetch = self::fetch();
        let item = fetched(&mut fetch, root(1), now);
        fetch.settle(item, Some(&outcome), now);
        assert_eq!(fetch.next_query(now).expect("another peer").exclude, ["p"]);
        answer(&mut fetch, chunks(vec![other_chunk(root(1))], "q"), now);
        assert!(fetch.hooked_next_ready(now).is_some(), "the other one");
    }
}

/// An envelope that has no room beside the answer of the other request waits until that request
/// ends, and not for one that started later. It uses no attempt.
#[tokio::test]
async fn an_envelope_without_room_waits_for_the_end_of_the_other_request() {
    let mut fetch = limited(Limits {
        max_roots: 1,
        ..Limits::default()
    });
    for byte in 1..=3 {
        fetch.enqueue(root(byte), BLOCK_SLOT);
    }
    let start = Instant::now();
    let first = fetch.next_query(start).expect("the first root").id;
    for byte in [2, 3] {
        let query = fetch.next_query(start).expect("a root");
        assert_eq!(query.roots, [root(byte)]);
        assert_eq!(fetch.on_answer(query.id, no_room("q"), start), None);
    }
    let now = start + 10 * RETRY_EVERY;
    assert!(fetch.next_query(now).is_none(), "both wait");
    assert_eq!(fetch.next_wake(now), Some(start + REQUEST_TIME));

    // The other request ends: with an answer, or at its time.
    let mut now = now;
    fetch.on_answer(first, missed("p"), now);
    let second = fetch.next_query(now).expect("the second root");
    assert_eq!(
        (&second.roots[..], second.exclude.len()),
        (&[root(2)][..], 0)
    );
    let third = fetch.next_query(now).expect("the third root");
    assert_eq!(third.roots, [root(3)]);
    fetch.on_answer(third.id, no_room("q"), now);
    now += REQUEST_TIME;
    fetch.on_time(now);
    let again = fetch.next_query(now).expect("the third root");
    assert_eq!((&again.roots[..], again.exclude.len()), (&[root(3)][..], 0));

    // With no other request it is tried again after a short wait.
    let mut fetch = self::fetch();
    fetch.enqueue(root(1), BLOCK_SLOT);
    assert!(fetch.next_query(now).is_some(), "a request");
    answer(&mut fetch, no_room("q"), now);
    assert_eq!(fetch.next_wake(now), Some(now + RETRY_EVERY));
    assert!(fetch.next_query(now + RETRY_EVERY).is_some(), "again");
}

/// The EL called the payload of the bid INVALID, so no envelope of the block has a use.
#[tokio::test]
async fn an_invalid_payload_ends_the_fetch() {
    let mut fetch = fetch();
    let now = Instant::now();
    let item = fetched(&mut fetch, root(1), now);
    let invalid = Outcome::InvalidEnvelope(BadEnvelope::Payload("INVALID".into()));
    fetch.settle(item, Some(&invalid), now);
    fetch.enqueue(root(1), BLOCK_SLOT);
    assert!(fetch.is_empty());
    assert_eq!((fetch.abandoned(), fetch.waiting_bytes()), (0, 0));
}

/// A peer rests for each root after an envelope with a bad signature, and for a short time after an
/// error chunk. The short rest does not end a longer one.
#[tokio::test]
async fn a_peer_rests_after_a_bad_signature_and_after_an_error_chunk() {
    let mut fetch = fetch();
    let now = Instant::now();
    let item = fetched(&mut fetch, root(1), now);
    let forged = Outcome::InvalidEnvelope(BadEnvelope::Signature("not valid".into()));
    fetch.settle(item, Some(&forged), now);
    fetch.on_finalized(BLOCK_SLOT);
    let slot = BLOCK_SLOT + 1;
    for (peer, byte) in [("p", 2), ("q", 3)] {
        fetch.enqueue(root(byte), slot);
        assert!(fetch.next_query(now).is_some());
        answer(&mut fetch, ended(Vec::new(), peer, AnswerEnd::Refused), now);
        fetch.on_finalized(slot);
    }
    let slot = slot + 1;
    for (after, want) in [
        (Duration::ZERO, vec!["p", "q"]),
        (ERROR_REST, vec!["p"]),
        (PEER_REST, vec![]),
    ] {
        fetch.enqueue(root(4), slot);
        let mut exclude = fetch.next_query(now + after).expect("a request").exclude;
        exclude.sort_unstable();
        assert_eq!(exclude, want, "{after:?}");
        answer(&mut fetch, Answer::NotSent, now);
    }
}

/// One envelope is with the core at a time. No request starts while too many bytes wait, and an
/// envelope that the core gave back makes room.
#[tokio::test]
async fn the_bytes_that_wait_for_the_core_are_bounded() {
    let one = chunk(root(1), BLOCK_DIGEST).ssz.len();
    let mut fetch = limited(Limits {
        max_waiting_bytes: 2 * one,
        ..Limits::default()
    });
    let now = Instant::now();
    for byte in 1..=3 {
        fetch.enqueue(root(byte), BLOCK_SLOT);
    }
    let _ = fetch.next_query(now);
    let items = (1..=3).map(|byte| chunk(root(byte), BLOCK_DIGEST));
    answer(&mut fetch, chunks(items.collect(), "p"), now);
    assert_eq!(fetch.waiting_bytes(), 3 * one);
    fetch.enqueue(root(4), BLOCK_SLOT);
    let item = fetch.hooked_next_ready(now).expect("the first one");
    assert_eq!(item.root, root(1));
    assert!(fetch.hooked_next_ready(now).is_none(), "the core has one");
    assert_eq!(fetch.waiting_bytes(), 3 * one, "that one counts");
    assert!(fetch.next_query(now).is_none(), "too many bytes wait");

    fetch.refuse(item, RefuseWhy::Later, now);
    assert_eq!(fetch.next_query(now).expect("room").roots, [root(4)]);
    assert_eq!(fetch.waiting_bytes(), 2 * one);
    assert!(fetch.contains(root(1)), "it is asked again later");
    assert_eq!(
        fetch.hooked_next_ready(now).expect("the next one").root,
        root(2)
    );
}

/// Finality can pass a block while its request or its import is out.
#[tokio::test]
async fn finality_during_a_request_or_an_import_is_no_fault() {
    let now = Instant::now();
    let mut asked = fetch();
    asked.enqueue(root(1), BLOCK_SLOT);
    let _ = asked.next_query(now);
    asked.on_finalized(BLOCK_SLOT);
    let late = chunks(vec![chunk(root(1), BLOCK_DIGEST)], "p");
    assert_eq!(answer(&mut asked, late, now), None);
    assert!(asked.hooked_next_ready(now).is_none());

    let mut importing = fetch();
    let item = fetched(&mut importing, root(1), now);
    importing.on_finalized(BLOCK_SLOT);
    importing.refuse(item, RefuseWhy::Later, now);
    assert!(importing.is_empty());
    assert_eq!(importing.waiting_bytes(), 0);
    let _ = fetched(&mut importing, root(2), now);
}

/// The roots that the core lost go to the peers, and the envelopes to the core, one at a time. The
/// envelope that the core gives back is not asked for again.
#[tokio::test(start_paused = true)]
async fn the_driver_takes_a_lost_root_to_the_core() {
    let (roots, lost) = lost_envelopes();
    let hook = roots.hook();
    let (_finality, finalized) = watch::channel(0);
    let queries = Arc::new(Mutex::new(Vec::new()));
    let imports = Arc::new(Mutex::new(Vec::new()));
    let ask = {
        let queries = Arc::clone(&queries);
        move |query: EnvelopeQuery| {
            let mut queries = queries.lock().unwrap();
            queries.push(query.roots.clone());
            let first = queries.len() == 1;
            async move {
                if first {
                    return missed("a");
                }
                let items = query.roots.iter().map(|root| chunk(*root, BLOCK_DIGEST));
                chunks(items.collect(), "b")
            }
        }
    };
    let import = {
        let imports = Arc::clone(&imports);
        move |envelope: SignedExecutionPayloadEnvelope<E>| {
            let block_root = envelope.message.beacon_block_root;
            let mut imports = imports.lock().unwrap();
            imports.push(block_root);
            let outcome = match imports.len() {
                1 => Outcome::Ignored("no data".into()),
                _ => Outcome::PayloadVerified { block_root },
            };
            async move { Some(outcome) }
        }
    };
    let driver = tokio::spawn(fetch().run(ask, import, lost, finalized));
    hook(root(1), BLOCK_SLOT);
    roots.ask(root(2), BLOCK_SLOT);
    tokio::time::sleep(MAX_HOLD_WAIT).await;
    let asked = queries.lock().unwrap().clone();
    let mut seen = asked[1..].concat();
    seen.sort_unstable();
    assert_eq!(seen, [root(1), root(2)], "each one came once: {asked:?}");
    let first = imports.lock().unwrap()[0];
    let last = *imports.lock().unwrap().last().unwrap();
    assert_eq!((imports.lock().unwrap().len(), last), (3, first));
    drop((hook, roots));
    driver.await.expect("it ends with the core");
}

/// A peer that does not answer holds one request. The envelope of another root comes to the core in
/// the mean time.
#[tokio::test(start_paused = true)]
async fn a_slow_peer_does_not_hold_up_the_other_roots() {
    let (roots, lost) = lost_envelopes();
    let (_finality, finalized) = watch::channel(0);
    let ask = |query: EnvelopeQuery| async move {
        if query.roots.contains(&root(1)) {
            std::future::pending::<()>().await;
        }
        let items = query.roots.iter().map(|root| chunk(*root, BLOCK_DIGEST));
        chunks(items.collect(), "q")
    };
    let (done, mut imported) = tokio::sync::mpsc::unbounded_channel();
    let import = move |envelope: SignedExecutionPayloadEnvelope<E>| {
        let block_root = envelope.message.beacon_block_root;
        let _ = done.send(block_root);
        async move { Some(Outcome::PayloadVerified { block_root }) }
    };
    let driver = tokio::spawn(fetch().run(ask, import, lost, finalized));
    roots.ask(root(1), BLOCK_SLOT);
    tokio::time::sleep(Duration::from_secs(1)).await;
    roots.ask(root(2), BLOCK_SLOT);
    let got = tokio::time::timeout(Duration::from_secs(1), imported.recv()).await;
    assert_eq!(got.expect("it does not wait"), Some(root(2)));
    driver.abort();
}

/// At the cap the root with the most rounds is dropped, and the oldest of those.
#[tokio::test]
async fn queue_bounded() {
    let mut fetch = limited(Limits {
        max_pending: 3,
        max_attempts: 1,
        max_roots: 1,
        ..Limits::default()
    });
    let now = Instant::now();
    fetch.enqueue(root(0), BLOCK_SLOT);
    fetch.enqueue(root(1), BLOCK_SLOT);
    fetch.enqueue(root(2), BLOCK_SLOT);
    let _ = fetch.next_query(now);
    answer(&mut fetch, Answer::NotSent, now);
    assert_eq!(fetch.next_query(now).expect("the second").roots, [root(1)]);
    answer(&mut fetch, missed("a"), now);
    fetch.enqueue(root(3), BLOCK_SLOT);
    assert!(!fetch.contains(root(1)), "it had a round");
    fetch.enqueue(root(4), BLOCK_SLOT);
    assert!(!fetch.contains(root(0)), "the oldest");
    assert_eq!((fetch.len(), fetch.abandoned()), (3, 2));
}

/// The envelope pool is our limit. The attempt stays.
#[tokio::test]
async fn our_limit_keeps_the_attempt() {
    let mut fetch = fetch();
    let asked = root(8);
    fetch.enqueue(asked, BLOCK_SLOT);
    let now = Instant::now();
    assert!(fetch.next_query(now).is_some(), "a request");
    answer(&mut fetch, Answer::NotSent, now);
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
    let now = Instant::now();
    let mut asked = vec![root(1), root(2), root(3)];
    while let Some(first) = asked.first().copied() {
        let query = fetch.next_query(now).expect("the roots that are left");
        assert_eq!(query.roots, asked);
        assert!(query.exclude.is_empty(), "the peer has no fault");
        let cut = ended(vec![chunk(first, BLOCK_DIGEST)], "p", AnswerEnd::Cut);
        assert_eq!(answer(&mut fetch, cut, now), None);
        assert_eq!(fetch.hooked_next_ready(now).expect("one").root, first);
        fetch.imported(first);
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
    let mut now = Instant::now();
    for _ in 0..10 {
        assert_eq!(fetch.next_query(now).expect("the root").roots, vec![asked]);
        answer(&mut fetch, Answer::NotSent, now);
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
    let now = Instant::now();
    let first = fetch.next_query(now).expect("a request");
    assert!(first.exclude.is_empty());
    assert_eq!(
        answer(
            &mut fetch,
            chunks(vec![chunk(asked, BLOCK_DIGEST)], "bad"),
            now
        ),
        None
    );
    assert!(!fetch.filled(asked), "the wire check is not the import");
    assert!(fetch.contains(asked));
    let item = fetch.hooked_next_ready(now).expect("the forged one");
    fetch.refuse(item, RefuseWhy::Forged, now);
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
    let now = Instant::now();
    for byte in 0..6 {
        let asked = root(byte);
        fetch.enqueue(asked, BLOCK_SLOT);
        assert!(fetch.next_query(now).is_some(), "{byte}");
        assert_eq!(
            answer(
                &mut fetch,
                chunks(vec![chunk(asked, BLOCK_DIGEST)], "p"),
                now
            ),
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

/// A root goes out only while the data of its block is available. The wait uses no attempt, and it ends in
/// the turn in which the data comes.
#[tokio::test]
async fn a_root_waits_for_the_data_of_its_block() {
    for status in [None, Some(DaStatus::Pending), Some(DaStatus::Unavailable)] {
        let (statuses, mut fetch) = fetch_with(DaStatuses::new());
        data_comes(&statuses, root(2));
        if let Some(status) = status {
            statuses.send_modify(|all| {
                all.insert(root(1), status);
            });
        }
        fetch.enqueue(root(1), BLOCK_SLOT);
        fetch.enqueue(root(2), BLOCK_SLOT);
        let now = Instant::now();
        let query = fetch.next_query(now).expect("the root with data");
        assert_eq!(query.roots, [root(2)], "{status:?}");
        assert!(fetch.next_query(now + MAX_ROUND_WAIT).is_none());

        data_comes(&statuses, root(1));
        let query = fetch.next_query(now).expect("the data is there");
        assert_eq!((query.roots, query.exclude.len()), (vec![root(1)], 0));
    }
}

/// A root whose data never comes leaves at finality, or at the cap of those that have no place in the queue.
#[tokio::test]
async fn a_root_without_data_leaves_at_finality_and_at_the_cap() {
    let (_statuses, fetch) = fetch_with(DaStatuses::new());
    let mut fetch = fetch.with_limits(Limits {
        max_pending: 2,
        ..Limits::default()
    });
    for (byte, abandoned) in [(1, 0), (2, 0), (3, 0), (4, 0), (5, 1)] {
        fetch.enqueue(root(byte), BLOCK_SLOT);
        assert_eq!(fetch.abandoned(), abandoned, "{byte}");
    }
    assert!(fetch.contains(root(4)) && fetch.contains(root(5)));
    let now = Instant::now();
    assert!(fetch.next_query(now).is_none());
    assert_eq!(fetch.next_wake(now), None, "no poll");
    fetch.on_finalized(BLOCK_SLOT);
    assert_eq!((fetch.len(), fetch.abandoned()), (0, 5));
}

/// The driver asks in the instant in which the data comes, however late that is, and not at a later poll.
#[tokio::test(start_paused = true)]
async fn the_data_starts_the_request_at_once() {
    let (statuses, fetch) = fetch_with(DaStatuses::new());
    let (roots, lost) = lost_envelopes();
    let (_finality, finalized) = watch::channel(0);
    let (asks, mut asked) = mpsc::unbounded_channel();
    let ask = move |query: EnvelopeQuery| {
        asks.send((query.roots, Instant::now())).unwrap();
        std::future::pending()
    };
    let import = |_| async { None };
    let driver = tokio::spawn(fetch.run(ask, import, lost, finalized));
    roots.ask(root(1), BLOCK_SLOT);
    tokio::time::sleep(Duration::from_millis(3_600_123)).await;
    assert!(asked.try_recv().is_err(), "no data, no request");

    let came = Instant::now();
    data_comes(&statuses, root(1));
    let got = tokio::time::timeout(Duration::from_secs(60), asked.recv()).await;
    assert_eq!(got, Ok(Some((vec![root(1)], came))));
    driver.abort();
}

/// The data of a block can go away while its envelope is here. The envelope then waits for the data, with
/// no try used, and goes to the core when the data is back.
#[tokio::test]
async fn an_envelope_whose_data_went_away_is_kept() {
    let (statuses, mut fetch) = fetch_with(DaStatuses::new());
    data_comes(&statuses, root(1));
    let now = Instant::now();
    let mut item = fetched(&mut fetch, root(1), now);
    let first = item.clone();
    let no_data = Outcome::Ignored("no data".into());
    for _ in 0..=MAX_HOLDS {
        statuses.send_modify(DaStatuses::clear);
        fetch.settle(item, Some(&no_data), now);
        assert!(fetch.hooked_next_ready(now + MAX_HOLD_WAIT).is_none());
        assert_eq!(fetch.next_wake(now), None, "no poll");
        data_comes(&statuses, root(1));
        item = fetch.hooked_next_ready(now).expect("it goes on at once");
        assert_eq!(item, first);
    }
}

/// Envelopes that wait for their data do not stop the requests of the other roots: past the byte limit one
/// makes room. Its root goes out again in the turn in which the data is back.
#[tokio::test]
async fn an_envelope_whose_data_went_away_makes_room() {
    let one = chunk(root(1), BLOCK_DIGEST).ssz.len();
    let (statuses, fetch) = fetch_with(DaStatuses::new());
    let mut fetch = fetch.with_limits(Limits {
        max_waiting_bytes: one,
        ..Limits::default()
    });
    let now = Instant::now();
    for byte in 1..=2 {
        data_comes(&statuses, root(byte));
        fetch.enqueue(root(byte), BLOCK_SLOT);
    }
    let _ = fetch.next_query(now);
    let items = (1..=2).map(|byte| chunk(root(byte), BLOCK_DIGEST));
    answer(&mut fetch, chunks(items.collect(), "p"), now);
    fetch.enqueue(root(3), BLOCK_SLOT);
    data_comes(&statuses, root(3));
    assert!(fetch.next_query(now).is_none(), "both can go to the core");

    statuses.send_modify(|all| all.retain(|known, _| *known == root(3)));
    assert_eq!(fetch.next_query(now).expect("room").roots, [root(3)]);
    assert_eq!(fetch.waiting_bytes(), one);
    data_comes(&statuses, root(1));
    assert_eq!(fetch.next_query(now).expect("again").roots, [root(1)]);
}

/// `peer` sent the envelopes of [`PEER_ROOTS`] roots at `now`. The next root is `numbered(PEER_ROOTS)`.
fn full(peer: &str, now: Instant) -> EnvelopeFetch<E> {
    let mut fetch = fetch_of((0..=PEER_ROOTS).map(numbered));
    for n in 0..PEER_ROOTS {
        fetch.enqueue(numbered(n), BLOCK_SLOT);
    }
    while let Some(query) = fetch.next_query(now) {
        assert!(query.exclude.is_empty(), "there is room");
        let items = query.roots.iter().map(|root| chunk(*root, BLOCK_DIGEST));
        let sent = chunks(items.collect(), peer);
        assert_eq!(fetch.on_answer(query.id, sent, now), None);
    }
    fetch.enqueue(numbered(PEER_ROOTS), BLOCK_SLOT);
    fetch
}

/// A peer that was asked for [`PEER_ROOTS`] roots is asked for one more after [`PEER_ROOT_EVERY`], and not
/// before.
#[tokio::test]
async fn a_peer_at_its_limit_is_not_asked() {
    let now = Instant::now();
    let just_before = PEER_ROOT_EVERY - Duration::from_nanos(1);
    for (after, want) in [(just_before, vec!["p"]), (PEER_ROOT_EVERY, vec![])] {
        let query = full("p", now).next_query(now + after);
        assert_eq!(query.expect("a request").exclude, want, "{after:?}");
    }
}

/// With no peer left but one at its limit, the round does not end: that peer was not asked yet.
#[tokio::test]
async fn a_peer_at_its_limit_does_not_end_the_round() {
    let now = Instant::now();
    let mut fetch = full("p", now);
    assert!(fetch.next_query(now).is_some());
    answer(&mut fetch, missed("q"), now);
    let mut exclude = fetch.next_query(now).expect("another peer").exclude;
    exclude.sort_unstable();
    assert_eq!(exclude, ["p", "q"]);
    answer(&mut fetch, Answer::NoPeer, now);
    assert_eq!(fetch.next_wake(now), Some(now + LIMITED_WAIT));
    let again = fetch.next_query(now + LIMITED_WAIT).expect("p has room");
    assert_eq!(again.exclude, ["q"]);
}

/// An answer that had no room in cl-p2p counts, because its peer was asked. A request that went to no peer
/// does not.
#[tokio::test]
async fn only_a_request_that_a_peer_got_counts() {
    for (sent, want) in [(no_room("p"), vec!["p"]), (Answer::NotSent, vec![])] {
        let mut fetch = fetch_of((0..MAX_ROOTS).map(numbered));
        for n in 0..MAX_ROOTS {
            fetch.enqueue(numbered(n), BLOCK_SLOT);
        }
        let mut now = Instant::now();
        for _ in 0..MAX_REQUESTS {
            let query = fetch.next_query(now).expect("a request");
            assert_eq!((query.roots.len(), query.exclude.len()), (MAX_ROOTS, 0));
            let sent = match &sent {
                Answer::NoRoom { .. } => no_room("p"),
                _ => Answer::NotSent,
            };
            fetch.on_answer(query.id, sent, now);
            now += RETRY_EVERY;
        }
        let query = fetch.next_query(now).expect("a request");
        assert_eq!(query.exclude, want, "{sent:?}");
    }
}

/// With the only peer at its limit, cl-p2p gets one call in a second, however many roots are due, until that
/// peer has room.
#[tokio::test]
async fn cl_p2p_gets_one_call_in_a_second_while_each_peer_is_at_its_limit() {
    const ROOTS: usize = PEER_ROOTS + 10 * MAX_ROOTS;
    let mut fetch = fetch_of((0..ROOTS).map(numbered));
    let start = Instant::now();
    for n in 0..PEER_ROOTS {
        fetch.enqueue(numbered(n), BLOCK_SLOT);
    }
    while let Some(query) = fetch.next_query(start) {
        let items = query.roots.iter().map(|root| chunk(*root, BLOCK_DIGEST));
        fetch.on_answer(query.id, chunks(items.collect(), "p"), start);
    }
    for n in PEER_ROOTS..ROOTS {
        fetch.enqueue(numbered(n), BLOCK_SLOT);
    }
    assert_eq!(fetch.next_query(start).expect("a call").exclude, ["p"]);
    answer(&mut fetch, Answer::NoPeer, start);
    let mut now = start;
    for _ in 0..29 {
        let just_before = now + LIMITED_WAIT - Duration::from_nanos(1);
        assert!(fetch.next_query(just_before).is_none());
        assert_eq!(fetch.next_wake(now), Some(now + LIMITED_WAIT));
        now += LIMITED_WAIT;
        assert_eq!(fetch.next_query(now).expect("a call").exclude, ["p"]);
        assert!(fetch.next_query(now).is_none(), "one at a time");
        answer(&mut fetch, Answer::NoPeer, now);
    }
    now += LIMITED_WAIT;
    assert_eq!(now, start + PEER_ROOT_EVERY * MAX_ROOTS as u32);
    let query = fetch.next_query(now).expect("p has room");
    assert_eq!((query.roots.len(), query.exclude.len()), (MAX_ROOTS, 0));
}

/// While the requests that leave out a peer for its limit wait, the others go on.
#[tokio::test]
async fn a_request_that_leaves_out_no_peer_for_its_limit_goes_on() {
    let mut fetch = fetch_of((0..=PEER_ROOTS).map(numbered));
    let now = Instant::now();
    fetch.enqueue(numbered(0), BLOCK_SLOT);
    assert!(fetch.next_query(now).is_some());
    answer(&mut fetch, missed("p"), now);
    for n in 1..PEER_ROOTS {
        fetch.enqueue(numbered(n), BLOCK_SLOT);
    }
    for size in [MAX_ROOTS, PEER_ROOTS - 1 - MAX_ROOTS] {
        let query = fetch.next_query(now).expect("p has room");
        assert_eq!((query.roots.len(), query.exclude.len()), (size, 0));
        let items = query.roots.iter().map(|root| chunk(*root, BLOCK_DIGEST));
        answer(&mut fetch, chunks(items.collect(), "p"), now);
    }
    let new = numbered(PEER_ROOTS);
    fetch.enqueue(new, BLOCK_SLOT);
    assert_eq!(fetch.next_query(now).expect("a call").roots, [new]);
    answer(&mut fetch, Answer::NoPeer, now);
    let query = fetch.next_query(now).expect("p did not have this one");
    assert_eq!(query.roots, [numbered(0)]);
    assert_eq!(query.exclude, ["p"]);
    assert!(fetch.next_query(now).is_none(), "the new one waits");
}

/// At the cap a root without data makes room for one that can be fetched, whatever its rounds, and takes no
/// place of one. It is not lost: it goes out when its data comes.
#[tokio::test]
async fn a_root_that_had_no_place_goes_out_when_its_data_comes() {
    let (statuses, fetch) = fetch_with(DaStatuses::new());
    let mut fetch = fetch.with_limits(Limits {
        max_pending: 3,
        max_attempts: 1,
        ..Limits::default()
    });
    let [tried, first, second, new, late] = [1, 2, 3, 4, 5].map(root);
    let queued = |fetch: &EnvelopeFetch<E>| {
        [tried, first, second, new, late].map(|root| fetch.contains(root))
    };
    let now = Instant::now();
    data_comes(&statuses, tried);
    fetch.enqueue(tried, BLOCK_SLOT);
    assert!(fetch.next_query(now).is_some());
    answer(&mut fetch, missed("a"), now);
    fetch.enqueue(first, BLOCK_SLOT);
    fetch.enqueue(second, BLOCK_SLOT);
    data_comes(&statuses, new);
    fetch.enqueue(new, BLOCK_SLOT);
    assert_eq!(queued(&fetch), [true, false, true, true, false]);
    fetch.enqueue(first, BLOCK_SLOT);
    assert_eq!(queued(&fetch), [true, false, true, true, false], "no data");

    data_comes(&statuses, first);
    assert_eq!(fetch.next_query(now).expect("both").roots, [new, first]);
    assert_eq!(queued(&fetch), [true, true, false, true, false]);

    // Each other root can be fetched.
    fetch.enqueue(late, BLOCK_SLOT);
    assert_eq!(queued(&fetch), [true, true, false, true, false]);
    assert_eq!(fetch.abandoned(), 0, "none is lost");
    data_comes(&statuses, late);
    assert_eq!(fetch.next_query(now).expect("the late one").roots, [late]);
    assert_eq!(queued(&fetch), [false, true, false, true, true]);
    assert_eq!(fetch.abandoned(), 1, "the one with a round");
    fetch.on_finalized(BLOCK_SLOT);
    assert_eq!(fetch.abandoned(), 5, "also the one without a place");
}

/// The rate limiter of Prysm for one peer: 128 roots at once, and then 64 in 30 s.
struct OnlyPeer {
    /// When its count is zero.
    empty: Instant,
    refused: usize,
}

impl OnlyPeer {
    fn takes(&mut self, roots: usize) -> bool {
        let now = Instant::now();
        let full = Duration::from_secs(60);
        let empty = self.empty.max(now) + Duration::from_secs(30) * roots as u32 / 64;
        let takes = empty - now <= full;
        if takes {
            self.empty = empty;
        } else {
            self.refused += 1;
        }
        takes
    }
}

/// With one peer only, each envelope comes, as fast as that peer gives them, and the peer refuses nothing.
#[tokio::test(start_paused = true)]
async fn one_peer_gives_each_envelope_within_its_limit() {
    const ROOTS: usize = 300;
    let (roots, lost) = lost_envelopes();
    let (_finality, finalized) = watch::channel(0);
    let start = Instant::now();
    let peer = Arc::new(Mutex::new(OnlyPeer {
        empty: start,
        refused: 0,
    }));
    let ask = {
        let peer = Arc::clone(&peer);
        move |query: EnvelopeQuery| {
            let peer = Arc::clone(&peer);
            async move {
                if query.exclude.iter().any(|left_out| left_out == "p") {
                    return Answer::NoPeer;
                }
                let takes = peer.lock().unwrap().takes(query.roots.len());
                tokio::time::sleep(Duration::from_millis(100)).await;
                if !takes {
                    return missed("p");
                }
                let items = query.roots.iter().map(|root| chunk(*root, BLOCK_DIGEST));
                chunks(items.collect(), "p")
            }
        }
    };
    let (done, mut imported) = mpsc::unbounded_channel();
    let import = move |envelope: SignedExecutionPayloadEnvelope<E>| {
        let block_root = envelope.message.beacon_block_root;
        done.send(block_root).unwrap();
        async move { Some(Outcome::PayloadVerified { block_root }) }
    };
    let fetch = fetch_of((0..ROOTS).map(numbered));
    let driver = tokio::spawn(fetch.run(ask, import, lost, finalized));
    for n in 0..ROOTS {
        roots.ask(numbered(n), BLOCK_SLOT);
    }
    let mut came = Vec::new();
    let all = async {
        while came.len() < ROOTS {
            came.push(imported.recv().await.expect("the driver runs"));
        }
    };
    let in_time = tokio::time::timeout(Duration::from_secs(120), all).await;
    assert_eq!(peer.lock().unwrap().refused, 0);
    assert!(in_time.is_ok(), "{} of {ROOTS} came", came.len());
    came.sort_unstable();
    assert_eq!(came, (0..ROOTS).map(numbered).collect::<Vec<_>>());
    assert!(start.elapsed() >= PEER_ROOT_EVERY * (ROOTS - PEER_ROOTS) as u32);
    driver.abort();
}
