//! The heap that the encoding of a newPayload request takes next to the decoded envelope.

// Counting GlobalAlloc. Test file only.
#![allow(unsafe_code, clippy::unwrap_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::engine::client::new_payload_json;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::Transaction;
use el::{payload_block, Envelope};
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use support::{envelope_of, fixture};

/// Counts the live bytes of the current thread, and their peak. A `realloc` counts both buffers.
struct Counting;

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn took(bytes: usize) {
    let live = LIVE.get() + bytes as isize;
    LIVE.set(live);
    PEAK.set(PEAK.get().max(live));
}

fn gave(bytes: usize) {
    LIVE.set(LIVE.get() - bytes as isize);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        took(layout.size());
        unsafe { System.alloc(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        took(new_size);
        gave(layout.size());
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        gave(layout.size());
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// `envelope` with transactions of `len` bytes, up to the largest size that the network carries.
fn largest(mut envelope: Envelope, len: usize) -> Envelope {
    // Each transaction has an offset of 4 bytes.
    let count = (MAX_PAYLOAD_SIZE - envelope.ssz_bytes_len()) / (4 + len);
    let one = Transaction::new(vec![7; len]).unwrap();
    envelope.message.payload.transactions = ProgressiveVariableList::new(vec![one; count]).unwrap();
    envelope
}

/// The request takes one buffer of at most 2 times the SSZ, and no copy of the payload.
#[test]
fn a_request_is_encoded_without_a_copy_of_the_payload() {
    let f = fixture();
    let (block, post) = payload_block(&f, 0x81, 1);
    let bid = &block.message.body.signed_execution_payload_bid.message;
    for len in [1, 100, MAX_PAYLOAD_SIZE / 2] {
        let envelope = largest(envelope_of(&block, &post, &f.config), len);
        let ssz = envelope.ssz_bytes_len();
        assert!(ssz > MAX_PAYLOAD_SIZE / 2);
        let before = LIVE.get();
        PEAK.set(before);
        let json = new_payload_json(&envelope.message, bid).unwrap();
        let peak = usize::try_from(PEAK.get() - before).unwrap();
        eprintln!("{len}: SSZ {ssz}, JSON {}, peak {peak}", json.len());
        assert!(peak <= 2 * ssz + 64 * 1024, "{len}: {peak} for {ssz}");
    }
}
