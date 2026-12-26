//! Live IWANT promises of a full swarm, measured with a counting allocator.
//!
//! gossipsub stores promises as `HashMap<MessageId, HashMap<PeerId, Instant>>`.
//! Each peer can add [`MAX_IHAVE_IDS`] new ids in one heartbeat. A promise lasts
//! [`IWANT_FOLLOWUP`], and gossipsub drops it at the next heartbeat, so the ids of
//! several heartbeats stay live together.

#![allow(unsafe_code)]

use cl_p2p::behaviour::ConnectionCaps;
use cl_p2p::gossip::config::{
    HEARTBEAT_INTERVAL, IWANT_FOLLOWUP, IWANT_PROMISE_BYTES, MAX_IHAVE_IDS,
};
use libp2p::gossipsub::MessageId;
use libp2p::identity::Keypair;
use libp2p::PeerId;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::time::Instant;

struct Counting;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn record_alloc(size: usize) {
    let _ = ON.try_with(|on| {
        if on.get() {
            LIVE.with(|live| {
                let now = live.get() + size;
                live.set(now);
                PEAK.with(|peak| peak.set(peak.get().max(now)));
            });
        }
    });
}

fn record_free(size: usize) {
    let _ = ON.try_with(|on| {
        if on.get() {
            LIVE.with(|live| live.set(live.get().saturating_sub(size)));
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
        record_free(layout.size());
        record_alloc(new_size);
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// The promise map of the pinned gossipsub, filled with distinct ids.
fn fill_promises(
    peer_ids: &[PeerId],
    ids_per_peer: usize,
) -> HashMap<MessageId, HashMap<PeerId, Instant>> {
    let mut promises: HashMap<MessageId, HashMap<PeerId, Instant>> = HashMap::new();
    let mut next = 0u64;
    for peer in peer_ids {
        for _ in 0..ids_per_peer {
            let mut id = [0u8; 20];
            id[..8].copy_from_slice(&next.to_le_bytes());
            next += 1;
            promises
                .entry(MessageId::new(&id))
                .or_default()
                .insert(*peer, Instant::now());
        }
    }
    promises
}

/// Heartbeats whose promises can be live together: the follow-up, plus one heartbeat
/// because gossipsub drops an expired promise at the next heartbeat.
fn live_heartbeats() -> usize {
    let span = IWANT_FOLLOWUP + HEARTBEAT_INTERVAL;
    usize::try_from(span.as_millis().div_ceil(HEARTBEAT_INTERVAL.as_millis()))
        .expect("the live window fits in usize")
}

#[test]
fn live_iwant_promises_of_a_full_swarm_fit_the_memory_budget() {
    let peers = ConnectionCaps::default().max_established as usize;
    let heartbeats = live_heartbeats();
    let ids_per_peer = MAX_IHAVE_IDS * heartbeats;
    let peer_ids: Vec<PeerId> = (0..peers)
        .map(|_| PeerId::from(Keypair::generate_ed25519().public()))
        .collect();

    LIVE.with(|live| live.set(0));
    PEAK.with(|peak| peak.set(0));
    ON.with(|on| on.set(true));
    let promises = fill_promises(&peer_ids, ids_per_peer);
    ON.with(|on| on.set(false));
    let peak = PEAK.with(Cell::get);
    let entries = promises.len();
    drop(promises);

    assert_eq!(peers, 160);
    assert_eq!(heartbeats, 6);
    assert_eq!(entries, peers * ids_per_peer);
    assert!(
        peak <= IWANT_PROMISE_BYTES,
        "Live IWANT promises of a full swarm must stay within {IWANT_PROMISE_BYTES} bytes: {peak} bytes for {entries} ids."
    );
}
