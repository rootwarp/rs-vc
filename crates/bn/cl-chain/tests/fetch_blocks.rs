//! Parent fetch: the queue, the walk, and the bytes it holds.
//!
//! The counting allocator is test-only. The workspace lint denies `unsafe_code`.

#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::fetch::{
    AnswerEnd, BlocksGot, ChainView, FetchEnd, GapWhy, GotBlock, Limits, ParentFetch, RangeGap,
    MAX_PENDING_BYTES, MAX_ROOTS_PER_REQUEST,
};
use consensus_types::fulu;
use consensus_types::primitives::{Root, Slot};
use consensus_types::Minimal;
use network_config::{ForkSchedule, ScheduledFork};
use p2p_wire::testkit::{fulu_block, gloas_block};
use prometheus_client::registry::Registry;
use ssz::Encode;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tree_hash::TreeHash;

type E = Minimal;

const DIGEST: [u8; 4] = [0xf0, 0x01, 0x00, 0x01];
/// One Fulu transaction. Eight of them are past 32 MiB; five of them fit.
const FAT: usize = 6_000_000;
/// Heap beside the retained SSZ. The green run stays under this. The red run does not.
const OTHER: usize = 8 << 20;

static LIVE: AtomicIsize = AtomicIsize::new(0);

struct Counting;

fn count(bytes: isize) {
    LIVE.fetch_add(bytes, Ordering::Relaxed);
}

// SAFETY: each call goes to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

fn mark() -> isize {
    LIVE.load(Ordering::Relaxed)
}

fn held_since(before: isize) -> usize {
    usize::try_from(LIVE.load(Ordering::Relaxed).saturating_sub(before)).unwrap_or(0)
}

fn root_n(n: u64) -> Root {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&n.to_le_bytes());
    Root::from(bytes)
}

fn schedule() -> ForkSchedule {
    let at = |epoch| ScheduledFork {
        version: [0, 0, 0, 1],
        epoch,
    };
    ForkSchedule::new(at(0), at(1)).expect("gloas after fulu")
}

fn machine(known: Root, finalized: Slot) -> ParentFetch<E> {
    let mut registry = Registry::default();
    let view = ChainView {
        digest_at: Arc::new(|_slot| DIGEST),
        known: Arc::new(move |root| root == known),
        finalized: Arc::new(move || finalized),
    };
    ParentFetch::new(schedule(), view, &mut registry)
}

fn gloas(proposer: u64, parent: Root, slot: Slot) -> (Root, Vec<u8>) {
    let mut block = gloas_block::<E>(slot);
    block.message.proposer_index = proposer;
    block.message.parent_root = parent;
    let root = block.message.tree_hash_root();
    (root, block.as_ssz_bytes())
}

/// `out[0]`'s parent is the anchor [`root_n`]`(1)`. `out` last is the block a child names.
fn chain(len: u64, slot: Slot) -> Vec<(Root, Vec<u8>)> {
    let mut parent = root_n(1);
    let mut out = Vec::new();
    for n in (1..=len).rev() {
        let built = gloas(n, parent, slot);
        parent = built.0;
        out.push(built);
    }
    out
}

fn anchored(n: usize, slot: Slot) -> Vec<(Root, Vec<u8>)> {
    (0..n)
        .map(|i| gloas(i as u64 + 10, root_n(1), slot))
        .collect()
}

fn got(peer: &str, blocks: Vec<Vec<u8>>, end: AnswerEnd) -> BlocksGot {
    BlocksGot {
        peer: Some(peer.to_owned()),
        blocks: blocks
            .into_iter()
            .map(|ssz| GotBlock {
                digest: DIGEST,
                ssz,
            })
            .collect(),
        end,
    }
}

fn deliver(fetch: &mut ParentFetch<E>, ssz: Vec<u8>, peer: &str, now: Instant) -> Root {
    let query = fetch.next_query(now).expect("a root is due");
    assert_eq!(query.roots.len(), 1);
    let root = query.roots[0];
    fetch.on_answer(got(peer, vec![ssz], AnswerEnd::Done), now);
    root
}

fn fat(byte: u8) -> (Root, Vec<u8>) {
    let mut block = fulu_block::<E>(7);
    block.message.parent_root = root_n(1);
    block.message.proposer_index = u64::from(byte);
    let tx: fulu::Transaction<E> = vec![byte; FAT].try_into().expect("the transaction fits");
    block.message.body.execution_payload.transactions =
        vec![tx].try_into().expect("one transaction");
    let root = block.message.tree_hash_root();
    (root, block.as_ssz_bytes())
}

#[test]
fn unrequested_root_rejected() {
    let (root, ssz) = gloas(4, root_n(1), 24);
    let (_other, extra) = gloas(5, root_n(1), 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(8), root, 48, now);
    let _ = fetch.next_query(now).unwrap();
    fetch.on_answer(got("peer-a", vec![ssz, extra], AnswerEnd::Done), now);
    assert_eq!(fetch.pending_bytes(), 0);
    assert!(fetch.next_import().is_none());
    assert_eq!(fetch.faults().len(), 1);
    assert_eq!(fetch.faults()[0].why, "was not asked");
    assert_eq!(fetch.faults()[0].peer, "peer-a");
}

#[test]
fn duplicate_rejected() {
    let (root, ssz) = gloas(4, root_n(1), 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(8), root, 48, now);
    let _ = fetch.next_query(now).unwrap();
    fetch.on_answer(got("peer-a", vec![ssz.clone(), ssz], AnswerEnd::Done), now);
    assert_eq!(fetch.pending_bytes(), 0);
    assert_eq!(fetch.faults().len(), 1);
    assert_eq!(fetch.faults()[0].why, "came twice");
    assert_eq!(fetch.faults()[0].peer, "peer-a");
}

#[test]
fn a_wrong_fork_digest_is_that_peers_fault() {
    let (root, ssz) = gloas(4, root_n(1), 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(8), root, 48, now);
    let _ = fetch.next_query(now).unwrap();
    let mut answer = got("peer-a", vec![ssz], AnswerEnd::Done);
    answer.blocks[0].digest = [0xde, 0xad, 0xbe, 0xef];
    fetch.on_answer(answer, now);
    assert_eq!(fetch.pending_bytes(), 0);
    assert_eq!(fetch.faults()[0].why, "wrong fork digest");
    assert_eq!(fetch.faults()[0].peer, "peer-a");
}

#[test]
fn over_128_split() {
    let made = anchored(130, 48);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    for (root, _) in &made {
        fetch.want(root_n(2), *root, 48, now);
    }
    let first = fetch.next_query(now).unwrap();
    assert_eq!(first.roots.len(), MAX_ROOTS_PER_REQUEST);
    assert!(first.roots.len() <= 128);
    fetch.on_answer(got("peer-a", vec![], AnswerEnd::Cut { asked: 2 }), now);
    assert!(fetch.faults().is_empty());

    let second = fetch.next_query(now).unwrap();
    assert_eq!(second.roots.len(), 128);
    assert_eq!(second.roots[..126], first.roots[2..]);
    let never: Vec<Root> = made
        .iter()
        .map(|(root, _)| *root)
        .filter(|root| !first.roots.contains(root))
        .collect();
    assert_eq!(second.roots[126..], never);

    let by_root: std::collections::HashMap<Root, Vec<u8>> = made.into_iter().collect();
    let bodies: Vec<Vec<u8>> = second
        .roots
        .iter()
        .map(|root| by_root[root].clone())
        .collect();
    fetch.on_answer(got("peer-b", bodies, AnswerEnd::Done), now);

    let third = fetch.next_query(now).unwrap();
    assert_eq!(third.roots, first.roots[..2]);
    assert!(third.roots.len() <= 128);
    assert!(fetch.faults().is_empty());
}

#[test]
fn three_unknown_parents_fetched() {
    let blocks = chain(3, 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(9), blocks[2].0, 48, now);
    for (root, ssz) in blocks.iter().rev() {
        assert_eq!(deliver(&mut fetch, ssz.clone(), "peer", now), *root);
    }
    for (root, _) in &blocks {
        let ready = fetch.next_import().expect("a parent is ready");
        assert_eq!(ready.root, *root);
        fetch.imported(ready.root);
    }
    assert!(fetch.next_import().is_none());
    assert!(fetch.faults().is_empty());
}

#[test]
fn depth_cap_defers_to_range_sync() {
    let blocks = chain(33, 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(9), blocks[32].0, 48, now);
    for (root, ssz) in blocks.iter().rev().take(32) {
        assert_eq!(deliver(&mut fetch, ssz.clone(), "peer", now), *root);
    }
    assert!(fetch.next_query(now).is_none());
    assert_eq!(
        fetch.gaps(),
        &[RangeGap {
            root: blocks[0].0,
            depth: 33,
            why: GapWhy::Depth
        }]
    );
    assert_eq!(fetch.range_syncs(), 1);
    assert!(fetch.faults().is_empty());
    assert!(!fetch.contains(blocks[0].0));
    assert_eq!(fetch.len(), 0);
    assert_eq!(fetch.pending_bytes(), 0);
}

#[test]
fn a_full_table_releases_the_held_child() {
    let (root, ssz) = gloas(4, root_n(9), 48);
    let mut fetch = machine(root_n(1), 0).with_limits(Limits {
        max_pending: 1,
        ..Limits::default()
    });
    let now = Instant::now();
    fetch.want(root_n(8), root, 48, now);
    let _ = fetch.next_query(now).unwrap();
    fetch.on_answer(got("peer", vec![ssz], AnswerEnd::Done), now);
    assert!(!fetch.contains(root));
    assert_eq!(fetch.pending_bytes(), 0);
}

#[test]
fn a_finalized_parent_is_not_requested() {
    let parent = root_n(9);
    let mut fetch = machine(root_n(1), 10);
    let now = Instant::now();
    fetch.want(root_n(8), parent, 10, now);
    fetch.want(root_n(8), parent, 11, now);
    assert!(fetch.next_query(now).is_none());
    assert_eq!(
        fetch.ends(),
        &[FetchEnd::Finalized(parent), FetchEnd::Finalized(parent)]
    );
    fetch.want(root_n(8), parent, 12, now);
    let query = fetch.next_query(now).unwrap();
    assert_eq!(query.roots, vec![parent]);
}

#[test]
fn three_attempts_then_the_lookup_leaves() {
    let parent = root_n(9);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(8), parent, 48, now);
    let peers = ["a", "b", "c"];
    for (i, peer) in peers.iter().enumerate() {
        let at = now + Duration::from_millis(u64::try_from(i).unwrap());
        let query = fetch.next_query(at).unwrap();
        assert_eq!(query.roots, vec![parent]);
        assert_eq!(
            query.exclude,
            peers[..i]
                .iter()
                .map(|id| (*id).to_owned())
                .collect::<Vec<_>>()
        );
        fetch.on_answer(
            BlocksGot {
                peer: Some((*peer).to_owned()),
                blocks: vec![],
                end: AnswerEnd::Missed,
            },
            at,
        );
    }
    assert!(!fetch.contains(parent));
    assert_eq!(fetch.ends(), &[FetchEnd::GaveUp(parent)]);
    assert!(fetch.faults().is_empty());
}

#[test]
fn a_timed_out_request_uses_an_attempt() {
    let parent = root_n(9);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(8), parent, 48, now);
    let query = fetch.next_query(now).unwrap();
    fetch.on_time(now + query.time);
    let again = fetch.next_query(now + query.time).unwrap();
    assert_eq!(again.roots, vec![parent]);
    assert!(again.exclude.is_empty());
}

#[test]
fn an_overload_keeps_the_attempt() {
    let parent = root_n(9);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(8), parent, 48, now);
    let _ = fetch.next_query(now).unwrap();
    fetch.on_answer(
        BlocksGot {
            peer: None,
            blocks: vec![],
            end: AnswerEnd::Retry,
        },
        now,
    );
    assert!(fetch.next_query(now).is_none());
    let again = fetch.next_query(now + Duration::from_millis(500)).unwrap();
    assert_eq!(again.roots, vec![parent]);
    assert!(again.exclude.is_empty());
    assert!(fetch.ends().is_empty());
}

#[test]
fn a_lookup_past_its_time_ends() {
    let parent = root_n(9);
    let limits = Limits {
        job_time: Duration::from_secs(5),
        ..Limits::default()
    };
    let mut fetch = machine(root_n(1), 0).with_limits(limits);
    let now = Instant::now();
    fetch.want(root_n(8), parent, 48, now);
    assert!(fetch.next_query(now + Duration::from_secs(5)).is_none());
    assert_eq!(fetch.ends(), &[FetchEnd::GaveUp(parent)]);
    assert!(!fetch.contains(parent));
}

#[test]
fn one_root_is_queued_once() {
    let parent = root_n(9);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(8), parent, 48, now);
    fetch.want(root_n(7), parent, 48, now);
    assert_eq!(fetch.len(), 1);
    assert_eq!(fetch.next_query(now).unwrap().roots, vec![parent]);
}

#[test]
fn a_chain_past_the_table_releases_its_blocks() {
    let limits = Limits {
        max_pending: 4,
        ..Limits::default()
    };
    let mut fetch = machine(root_n(1), 0).with_limits(limits);
    let now = Instant::now();
    let (m4, _) = gloas(4, root_n(1), 24);
    let (m3, s3) = gloas(3, m4, 24);
    let (m2, s2) = gloas(2, m3, 24);
    let (m1, s1) = gloas(1, m2, 24);
    let (anchored_root, anchored_ssz) = gloas(8, m1, 24);
    fetch.want(root_n(9), anchored_root, 48, now);
    assert_eq!(deliver(&mut fetch, anchored_ssz, "p", now), anchored_root);
    assert_eq!(deliver(&mut fetch, s1, "p", now), m1);
    assert_eq!(deliver(&mut fetch, s2, "p", now), m2);
    assert_eq!(deliver(&mut fetch, s3, "p", now), m3);
    assert!(!fetch.contains(anchored_root));
    assert_eq!(fetch.len(), 0);
    assert_eq!(fetch.pending_bytes(), 0);
}

#[test]
fn a_real_lookup_evicts_a_made_up_parent() {
    let limits = Limits {
        max_pending: 2,
        ..Limits::default()
    };
    let mut fetch = machine(root_n(1), 0).with_limits(limits);
    let now = Instant::now();
    let (made_up, _) = gloas(1, root_n(1), 24);
    let (anchored_root, anchored_ssz) = gloas(8, made_up, 24);
    let real = root_n(70);
    fetch.want(root_n(9), anchored_root, 48, now);
    assert_eq!(deliver(&mut fetch, anchored_ssz, "p", now), anchored_root);
    assert!(fetch.contains(made_up));
    fetch.want(root_n(9), real, 48, now);
    assert!(fetch.contains(anchored_root));
    assert!(fetch.contains(real));
    assert!(!fetch.contains(made_up));
    assert_eq!(fetch.len(), 2);
}

#[test]
fn a_bad_import_drops_descendants() {
    let blocks = chain(3, 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    fetch.want(root_n(9), blocks[2].0, 48, now);
    for (i, (root, ssz)) in blocks.iter().enumerate().rev() {
        let peer = format!("peer-{i}");
        assert_eq!(deliver(&mut fetch, ssz.clone(), &peer, now), *root);
    }
    let oldest = fetch.next_import().unwrap();
    assert_eq!(oldest.root, blocks[0].0);
    fetch.imported(oldest.root);
    let bad = fetch.next_import().unwrap();
    assert_eq!(bad.root, blocks[1].0);
    assert_eq!(bad.peer, "peer-1");
    fetch.refuse(&bad, "the block is invalid");
    assert!(fetch.next_import().is_none());
    assert!(!fetch.contains(blocks[2].0));
    assert_eq!(fetch.faults().len(), 1);
    assert_eq!(fetch.faults()[0].peer, "peer-1");
    assert_eq!(fetch.faults()[0].root, blocks[1].0);
}

#[test]
fn a_block_that_does_not_fit_is_not_a_fault() {
    let (root, ssz) = gloas(4, root_n(1), 48);
    let mut fetch = machine(root_n(1), 0).with_limits(Limits {
        max_bytes: 32,
        ..Limits::default()
    });
    let now = Instant::now();
    fetch.want(root_n(8), root, 48, now);
    let _ = fetch.next_query(now).unwrap();
    fetch.on_answer(
        BlocksGot {
            peer: Some("peer-a".to_owned()),
            blocks: vec![],
            end: AnswerEnd::DoesNotFit { asked: 2 },
        },
        now,
    );
    assert!(fetch.faults().is_empty());
    assert!(fetch.gaps().is_empty());
    assert!(fetch.contains(root));
    let again = fetch.next_query(now).unwrap();
    assert_eq!(again.exclude, ["peer-a".to_owned()]);
    fetch.on_answer(got("peer-b", vec![ssz], AnswerEnd::Done), now);
    assert!(fetch.faults().is_empty());
    assert!(!fetch.contains(root));
    assert_eq!(fetch.gaps().len(), 1);
    assert_eq!(fetch.gaps()[0].root, root);
    assert_eq!(fetch.gaps()[0].why, GapWhy::Bytes);
}

#[test]
fn a_declared_length_retries_without_blame() {
    let made = anchored(4, 48);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    for (root, _) in &made {
        fetch.want(root_n(2), *root, 48, now);
    }
    let first = fetch.next_query(now).unwrap();
    assert_eq!(first.roots.len(), 4);
    fetch.on_answer(
        BlocksGot {
            peer: Some("peer-a".to_owned()),
            blocks: vec![],
            end: AnswerEnd::DoesNotFit { asked: 2 },
        },
        now,
    );
    assert!(fetch.faults().is_empty());
    assert!(fetch.gaps().is_empty());
    assert!(made.iter().all(|(root, _)| fetch.contains(*root)));
    let second = fetch.next_query(now).unwrap();
    assert_eq!(second.roots, first.roots[2..]);
    assert!(second.exclude.is_empty());
}

#[test]
fn pending_blocks_stay_within_32_mib() {
    let blocks: Vec<(Root, Vec<u8>)> = (1..=8).map(fat).collect();
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    for (root, _) in &blocks {
        fetch.want(root_n(2), *root, 7, now);
    }
    let before = mark();
    let query = fetch.next_query(now).unwrap();
    assert_eq!(query.roots.len(), blocks.len());
    let answer = got(
        "peer",
        blocks.iter().map(|(_, ssz)| ssz.clone()).collect(),
        AnswerEnd::Done,
    );
    fetch.on_answer(answer, now);
    let held = held_since(before);
    println!("held {held}");
    assert!(held <= MAX_PENDING_BYTES + OTHER, "{held} bytes");
    assert!(held > 8 << 20, "{held}");
    assert!(fetch.faults().is_empty());
    assert!(fetch.pending_bytes() <= MAX_PENDING_BYTES);
    assert!(fetch.gaps().iter().any(|gap| gap.why == GapWhy::Bytes));
    assert!(fetch.range_syncs() >= 1);
}
