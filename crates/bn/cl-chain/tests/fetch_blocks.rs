//! Parent fetch: the queue, the walk, and the bytes it holds.
//!
//! The counting allocator is test-only. The workspace lint denies `unsafe_code`.

#![allow(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::core::PeerKey;
use cl_chain::fetch::{
    wanted_parents, AnswerEnd, BlocksGot, BlocksQuery, ChainView, FetchEnd, GapWhy, GotBlock,
    HeldBlock, ImportRefusal, Limits, ParentFetch, RangeGap, MAX_DEPTH, MAX_GOSSIP_LOOKUPS,
    MAX_LOOKUPS_PER_PEER, MAX_PENDING_BYTES, MAX_ROOTS_PER_REQUEST, SENDER_TIME,
};
use consensus_types::fulu;
use consensus_types::primitives::{Root, Slot};
use consensus_types::Minimal;
use network_config::{ForkSchedule, ScheduledFork};
use p2p_wire::testkit::{fulu_block, gloas_block};
use prometheus_client::registry::Registry;
use ssz::Encode;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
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
        head: Arc::new(move || finalized),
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
    assert!(fetch.next_import(now).is_none());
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
        let ready = fetch.next_import(now).expect("a parent is ready");
        assert_eq!(ready.root, *root);
        fetch.imported(ready.root);
    }
    assert!(fetch.next_import(now).is_none());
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
    let oldest = fetch.next_import(now).unwrap();
    assert_eq!(oldest.root, blocks[0].0);
    fetch.imported(oldest.root);
    let bad = fetch.next_import(now).unwrap();
    assert_eq!(bad.root, blocks[1].0);
    assert_eq!(bad.peer, "peer-1");
    fetch.refuse(&bad, "the block is invalid");
    assert!(fetch.next_import(now).is_none());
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

/// A gossip block gets a lookup only near the head. One peer fills its share and not the one of another,
/// all peers together leave room, and import needs no share.
#[test]
fn the_lookups_of_gossip_are_bounded() {
    let mut fetch = machine(root_n(1), 10);
    let now = Instant::now();
    let far = 10 + u64::from(MAX_DEPTH) + 1;
    for slot in [10, far] {
        fetch.want_block(root_n(2), slot, PeerKey::new("a"), now);
        assert!(fetch.is_empty(), "slot {slot}");
    }
    let mut roots = (100..).map(root_n);
    let mut fill = |fetch: &mut ParentFetch<E>, peer: &str| {
        for root in roots.by_ref().take(MAX_LOOKUPS_PER_PEER + 1) {
            fetch.want_block(root, far - 1, PeerKey::new(peer), now);
        }
        fetch.len()
    };
    assert_eq!(fill(&mut fetch, "a"), MAX_LOOKUPS_PER_PEER);
    assert_eq!(fill(&mut fetch, "b"), 2 * MAX_LOOKUPS_PER_PEER);
    for peer in 0..MAX_GOSSIP_LOOKUPS {
        fill(&mut fetch, &peer.to_string());
    }
    assert_eq!(fetch.len(), MAX_GOSSIP_LOOKUPS);
    fetch.want(root_n(8), root_n(9), 12, now);
    assert!(fetch.contains(root_n(9)));
}

/// The parent that import needs is in the next request when gossip has all of its lookups, and so is the
/// ancestor of that parent.
#[test]
fn import_goes_before_gossip() {
    let blocks = chain(2, 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    let gossip = |fetch: &mut ParentFetch<E>, roots: std::ops::Range<u64>| {
        for n in roots {
            let peer = PeerKey::new(&(n / 8).to_string());
            fetch.want_block(root_n(n), 24, peer, now);
        }
    };
    gossip(&mut fetch, 1000..1128);
    assert_eq!(fetch.len(), MAX_GOSSIP_LOOKUPS);
    fetch.want(root_n(9), blocks[1].0, 48, now);
    for (root, ssz) in blocks.iter().rev() {
        let query = fetch.next_query(now).unwrap();
        // cl-p2p takes two roots of a request.
        assert!(query.roots[..2].contains(root));
        let end = AnswerEnd::Cut { asked: 2 };
        fetch.on_answer(got("p", vec![ssz.clone()], end), now);
        gossip(&mut fetch, 2000..2128);
    }
    assert_eq!(fetch.next_import(now).unwrap().root, blocks[0].0);
}

/// Made-up blocks have each lookup of gossip, and take each place that is free. A walk of two blocks still
/// ends, in each order of the answers.
#[test]
fn a_full_gossip_share_does_not_end_a_walk() {
    let blocks = chain(2, 24);
    for asked in [2, MAX_ROOTS_PER_REQUEST] {
        let mut fetch = machine(root_n(1), 0);
        let now = Instant::now();
        let mut made_up = (1000..).map(root_n);
        let mut fill = |fetch: &mut ParentFetch<E>| {
            for peer in 0..16 {
                for root in made_up.by_ref().take(MAX_LOOKUPS_PER_PEER) {
                    fetch.want_block(root, 24, PeerKey::new(&peer.to_string()), now);
                }
            }
        };
        fetch.want_block(blocks[1].0, 24, PeerKey::new("honest"), now);
        fill(&mut fetch);
        assert_eq!(fetch.len(), MAX_GOSSIP_LOOKUPS);
        let mut left = vec![blocks[0].clone(), blocks[1].clone()];
        for _ in 0..200 {
            let query = fetch.next_query(now).unwrap();
            let asks = &query.roots[..asked.min(query.roots.len())];
            let next = left.pop_if(|(root, _)| asks.contains(root));
            let end = AnswerEnd::Cut { asked };
            let bodies = next.into_iter().map(|(_, ssz)| ssz).collect();
            fetch.on_answer(got("p", bodies, end), now);
            fill(&mut fetch);
            assert!(fetch.len() <= MAX_GOSSIP_LOOKUPS);
            if left.is_empty() {
                break;
            }
            assert!(fetch.contains(left[left.len() - 1].0), "the walk goes on");
        }
        for (root, _) in &blocks {
            let block = fetch.next_import(now).expect("the walk is whole");
            assert_eq!(block.root, *root);
            fetch.imported(block.root);
        }
    }
}

/// With only walks in the share of gossip, the ancestor of a short one takes the place of a long one.
#[test]
fn a_short_walk_takes_the_place_of_a_long_one() {
    let limits = Limits {
        max_attempts: u8::MAX,
        ..Limits::default()
    };
    let mut fetch = machine(root_n(1), 0).with_limits(limits);
    let now = Instant::now();
    let short = gloas(9, root_n(9), 24);
    fetch.want_block(short.0, 24, PeerKey::new("short"), now);
    let mut has = HashMap::new();
    let whole = u64::from(MAX_DEPTH);
    for (n, len) in (1..).zip([whole, whole, whole, whole - 1]) {
        // Nobody has the lowest parent, which is one of the `len` lookups.
        let mut parent = root_n(100 + n);
        for i in 1..len {
            let (root, ssz) = gloas(1000 * n + i, parent, 24);
            has.insert(root, ssz);
            parent = root;
        }
        fetch.want_block(parent, 24, PeerKey::new(&n.to_string()), now);
    }
    let answer = |fetch: &mut ParentFetch<E>, has: &HashMap<Root, Vec<u8>>| {
        let query = fetch.next_query(now).unwrap();
        let blocks = query.roots.iter().filter_map(|root| has.get(root).cloned());
        let mut answer = got("p", blocks.collect(), AnswerEnd::Done);
        answer.peer = None;
        fetch.on_answer(answer, now);
    };
    for _ in 1..whole {
        answer(&mut fetch, &has);
    }
    assert_eq!(fetch.len(), MAX_GOSSIP_LOOKUPS);
    has.insert(short.0, short.1);
    answer(&mut fetch, &has);
    assert!(fetch.contains(short.0) && fetch.contains(root_n(9)));
    assert!(
        fetch.contains(root_n(104)),
        "the walk that is not the longest"
    );
    assert_eq!(fetch.len(), MAX_GOSSIP_LOOKUPS - MAX_DEPTH as usize + 1);
}

/// Two roots of import are always due. Gossip leads each second request.
#[test]
fn gossip_leads_the_request_after_import() {
    let mut fetch = machine(root_n(1), 0);
    let mut now = Instant::now();
    fetch.want_block(root_n(70), 24, PeerKey::new("a"), now);
    for n in [8, 9] {
        fetch.want(root_n(7), root_n(n), 48, now);
    }
    let mut leads = Vec::new();
    for _ in 0..4 {
        let query = fetch.next_query(now).unwrap();
        leads.push(query.roots[0] == root_n(70));
        fetch.on_answer(got("p", vec![], AnswerEnd::Retry), now);
        now += Limits::default().retry_every;
    }
    assert_eq!(leads, [false, true, false, true]);
}

/// The ancestors of a gossip block count for its peer, and for gossip. They leave that share when import
/// needs them.
#[test]
fn the_ancestors_of_a_gossip_block_are_of_gossip() {
    let blocks = chain(u64::from(MAX_DEPTH), 24);
    let mut fetch = machine(root_n(1), 0);
    let now = Instant::now();
    let (last, _) = blocks.last().unwrap();
    fetch.want_block(*last, 24, PeerKey::new("a"), now);
    for (_, ssz) in blocks.iter().rev().take(MAX_LOOKUPS_PER_PEER - 1) {
        deliver(&mut fetch, ssz.clone(), "p", now);
    }
    assert_eq!(fetch.len(), MAX_LOOKUPS_PER_PEER);
    fetch.want_block(root_n(70), 24, PeerKey::new("a"), now);
    assert!(!fetch.contains(root_n(70)), "the share of the peer is full");
    fetch.want(root_n(9), *last, 48, now);
    fetch.want_block(root_n(70), 24, PeerKey::new("a"), now);
    assert!(fetch.contains(root_n(70)), "the walk is of import");
}

/// The blocks of gossip have half of the bytes, and leave when import needs them.
#[test]
fn import_takes_the_bytes_of_gossip() {
    let blocks = anchored(8, 24);
    let mut fetch = machine(root_n(1), 0).with_limits(Limits {
        max_bytes: 4 * blocks[0].1.len(),
        ..Limits::default()
    });
    let now = Instant::now();
    let (gossip, import) = blocks.split_at(3);
    let bodies = |blocks: &[(Root, Vec<u8>)]| blocks.iter().map(|(_, ssz)| ssz.clone()).collect();
    for (root, _) in gossip {
        fetch.want_block(*root, 24, PeerKey::new("a"), now);
    }
    let _ = fetch.next_query(now).unwrap();
    fetch.on_answer(got("p", bodies(gossip), AnswerEnd::Done), now);
    assert_eq!(fetch.len(), 2);
    for (root, _) in import {
        fetch.want(root_n(9), *root, 48, now);
    }
    let _ = fetch.next_query(now).unwrap();
    fetch.on_answer(got("p", bodies(import), AnswerEnd::Done), now);
    assert!(gossip.iter().all(|(root, _)| !fetch.contains(*root)));
    let held = import.iter().filter(|(root, _)| fetch.contains(*root));
    assert_eq!(held.count(), 4);
    assert_eq!(fetch.pending_bytes(), 4 * blocks[0].1.len());
}

/// The root of a block does not commit to its signature. So a block with an invalid one costs an attempt
/// and its peer, and another peer is asked. The blocks on it stay until no attempt is left.
#[test]
fn a_bad_signature_asks_another_peer() {
    let blocks = chain(2, 24);
    for peers in [&["bad", "good"][..], &["bad", "worse", "worst"]] {
        let mut fetch = machine(root_n(1), 0);
        let now = Instant::now();
        fetch.want(root_n(9), blocks[1].0, 48, now);
        deliver(&mut fetch, blocks[1].1.clone(), "p", now);
        for (n, peer) in peers.iter().enumerate() {
            let query = fetch.next_query(now).unwrap();
            assert_eq!(query.roots, [blocks[0].0]);
            assert_eq!(query.exclude, peers[..n]);
            fetch.on_answer(got(peer, vec![blocks[0].1.clone()], AnswerEnd::Done), now);
            let block = fetch.next_import(now).unwrap();
            assert_eq!(block.root, blocks[0].0);
            if *peer == "good" {
                fetch.imported(block.root);
                assert_eq!(fetch.next_import(now).unwrap().root, blocks[1].0);
            } else {
                fetch.bad_signature(&block, now);
                assert_eq!(fetch.faults()[n].peer, *peer);
            }
        }
        assert!(fetch.is_empty());
    }
}

/// A block that the core did not take waits longer after each try, and leaves with its lookup. No peer is
/// at fault.
#[test]
fn a_block_that_the_core_did_not_take_is_tried_again() {
    let blocks = chain(2, 24);
    let start = Instant::now();
    let end = start + Limits::default().job_time;
    let held = || {
        let mut fetch = machine(root_n(1), 0);
        fetch.want(root_n(9), blocks[1].0, 48, start);
        deliver(&mut fetch, blocks[1].1.clone(), "p", start);
        deliver(&mut fetch, blocks[0].1.clone(), "p", start);
        fetch
    };
    let left = |fetch: &ParentFetch<E>| {
        assert!(fetch.is_empty(), "its child leaves too");
        assert_eq!(fetch.pending_bytes(), 0);
        assert!(fetch.faults().is_empty());
    };
    let mut fetch = held();
    let (mut now, mut waits) = (start, Vec::new());
    while now < end {
        let block = fetch.next_import(now).expect("a try");
        assert_eq!(block.root, blocks[0].0);
        fetch.want(root_n(9), block.root, 48, now);
        assert!(!fetch.contains(block.root), "one lookup for a block");
        fetch.put_back(block, now);
        assert!(fetch.next_import(now).is_none());
        let next = fetch.next_wake(now).expect("a next try");
        waits.push((next - now).as_millis());
        now = next;
    }
    assert_eq!(waits[..6], [500, 1000, 2000, 4000, 8000, 8000]);
    assert!(fetch.next_query(now).is_none());
    left(&fetch);

    // The answer of the core comes after the time of the lookup.
    let mut fetch = held();
    let block = fetch.next_import(start).unwrap();
    fetch.put_back(block, end);
    left(&fetch);
}

/// A block that needs the payload of its parent is tried again soon, for the time of its lookup. Then it
/// leaves, and nobody is at fault.
#[test]
fn a_block_that_waits_for_a_payload_is_tried_again_soon() {
    let (root, ssz) = chain(1, 24).remove(0);
    let start = Instant::now();
    let end = start + Limits::default().job_time;
    let mut fetch = machine(root_n(1), 0);
    fetch.want_after_payload(root, 24, PeerKey::new("a"), start);
    deliver(&mut fetch, ssz, "p", start);
    let (mut now, mut waits) = (start, Vec::new());
    while now < end {
        let block = fetch.next_import(now).expect("a try");
        fetch.await_payload(block, now);
        let next = fetch.next_wake(now).expect("a next try");
        waits.push((next - now).as_millis());
        now = next;
    }
    assert_eq!(waits[..4], [500, 1000, 2000, 2000]);
    assert!(fetch.next_query(now).is_none());
    assert!(fetch.is_empty());
    assert_eq!(fetch.pending_bytes(), 0);
    assert!(fetch.faults().is_empty());
}

/// The driver keeps these short waits while the import says that the payload is missing.
#[tokio::test(start_paused = true)]
async fn the_driver_tries_a_block_again_soon_after_no_payload() {
    let (root, ssz) = chain(1, 24).remove(0);
    let ask =
        move |_: BlocksQuery| std::future::ready(got("p", vec![ssz.clone()], AnswerEnd::Done));
    let (tell, mut told) = mpsc::unbounded_channel();
    let import = move |block: HeldBlock| {
        tell.send(tokio::time::Instant::now()).unwrap();
        std::future::ready((block, Err(ImportRefusal::NoPayload)))
    };
    let (parents, wanted) = wanted_parents();
    let run = tokio::spawn(machine(root_n(1), 0).run(ask, import, wanted));
    parents.want_after_payload(root, 24, PeerKey::new("a"));
    let mut tries = Vec::new();
    while tries.len() < 6 {
        let next = tokio::time::timeout(Duration::from_secs(20), told.recv());
        tries.push(next.await.unwrap().unwrap());
    }
    // A timer can end up to some milliseconds late.
    let waits = tries.windows(2).map(|w| (w[1] - w[0]).as_millis() / 100);
    assert_eq!(waits.collect::<Vec<_>>(), [5, 10, 20, 20, 20]);
    run.abort();
}

/// The sender of a block that needs a payload is asked first, alone and for a short time. If it left, or
/// does not have the block, another peer is asked. The block can be far after the head.
#[test]
fn the_sender_of_a_block_that_waits_for_a_payload_is_asked_first() {
    for end in [AnswerEnd::Retry, AnswerEnd::Done] {
        let mut fetch = machine(root_n(1), 10);
        let mut now = Instant::now();
        let far = 10 + u64::from(MAX_DEPTH) + 1;
        fetch.want_after_payload(root_n(2), 10, PeerKey::new("a"), now);
        assert!(fetch.is_empty(), "a finalized slot");
        fetch.want_after_payload(root_n(3), far, PeerKey::new("a"), now);
        fetch.want_block(root_n(4), 24, PeerKey::new("b"), now);
        fetch.want_after_payload(root_n(5), 24, PeerKey::new(""), now);

        let first = fetch.next_query(now).unwrap();
        assert_eq!(first.roots, [root_n(3)]);
        assert_eq!(first.peer.as_deref(), Some("a"));
        assert_eq!(first.time, SENDER_TIME);
        fetch.on_answer(got("a", vec![], end), now);
        let others = fetch.next_query(now).unwrap();
        assert_eq!((others.roots.len(), others.peer), (2, None));
        fetch.on_answer(got("p", vec![], AnswerEnd::Retry), now);

        now += Limits::default().retry_every;
        let rest: Vec<BlocksQuery> = std::iter::from_fn(|| {
            let query = fetch.next_query(now)?;
            fetch.on_answer(got("p", vec![], AnswerEnd::Retry), now);
            Some(query)
        })
        .collect();
        let again = rest.iter().find(|query| query.roots.contains(&root_n(3)));
        let again = again.expect("another peer is asked");
        assert_eq!(again.peer, None);
        let is_asked = end == AnswerEnd::Done;
        assert_eq!(again.exclude.contains(&"a".to_owned()), is_asked);
    }
}

/// The driver asks for a gossip block and then for its parent, and imports the parent first. A refusal
/// that proves nothing is tried again. It ends with the last handle.
#[tokio::test(start_paused = true)]
async fn the_driver_imports_a_gossip_block_after_its_parent() {
    let blocks = chain(2, 24);
    let imported = Arc::new(Mutex::new(HashSet::from([root_n(1)])));
    let known = Arc::clone(&imported);
    let view = ChainView {
        digest_at: Arc::new(|_| DIGEST),
        known: Arc::new(move |root| known.lock().unwrap().contains(&root)),
        finalized: Arc::new(|| 0),
        head: Arc::new(|| 0),
    };
    let fetch = ParentFetch::<E>::new(schedule(), view, &mut Registry::default());
    let has: HashMap<Root, Vec<u8>> = blocks.iter().cloned().collect();
    let ask = move |query: BlocksQuery| {
        let found = query.roots.iter().filter_map(|root| has.get(root).cloned());
        std::future::ready(got("p", found.collect(), AnswerEnd::Done))
    };
    let (tell, mut told) = mpsc::unbounded_channel();
    let refused = Mutex::new(false);
    let import = move |block: HeldBlock| {
        let first = !std::mem::replace(&mut *refused.lock().unwrap(), true);
        let outcome = if first {
            Err(ImportRefusal::NotImported)
        } else {
            imported.lock().unwrap().insert(block.root);
            Ok(())
        };
        tell.send((block.root, outcome)).unwrap();
        std::future::ready((block, outcome))
    };
    let (parents, wanted) = wanted_parents();
    let run = tokio::spawn(fetch.run(ask, import, wanted));
    parents.want_block(blocks[1].0, 24, PeerKey::new("a"));
    for want in [
        (blocks[0].0, Err(ImportRefusal::NotImported)),
        (blocks[0].0, Ok(())),
        (blocks[1].0, Ok(())),
    ] {
        let next = tokio::time::timeout(Duration::from_secs(5), told.recv());
        assert_eq!(next.await.unwrap(), Some(want));
    }
    drop(parents);
    let ended = tokio::time::timeout(Duration::from_secs(5), run).await;
    ended.expect("no handle is left").unwrap();
}
