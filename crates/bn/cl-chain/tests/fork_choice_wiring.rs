//! The pinned minimal Gloas export through the import path of the chain core.
//!
//! The export (`testing/replay.manifest.toml`) holds the blocks of slots 0 to 16, and slot 3 is
//! empty: two full epochs of the minimal preset, and the first slot of the next one. The test
//! imports each block at the start of its slot and reads the fork choice store of the core after
//! it. The expected blocks, the FULL blocks and the head come from the export only.
//!
//! The signatures are checked with real BLS: an in-process cl-verify behind the production
//! VerifyBls client.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;
#[allow(dead_code)]
#[path = "../src/testing.rs"]
mod testing;

/// [`testing`] names cl-chain's verify.v1 client by its path inside the library.
mod verify {
    pub use cl_chain::verify::client;
}

use cl_chain::core::{Head, Outcome};
use cl_chain::engine::fcu::PayloadStatus;
use cl_chain::import::block::PermitAll;
use consensus_types::gloas::SignedBeaconBlock;
use consensus_types::primitives::Root;
use consensus_types::{EthSpec, Minimal};
use fork_choice::{get_current_slot, get_head, is_payload_verified, ForkChoiceNode};
use ssz::Decode;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use support::{anchored, import_with, slot_start, Fixture, PayloadVerified, SetClock};
use testkit::anchor::fixtures::pinned_export;

type Block = SignedBeaconBlock<Minimal>;

/// The blocks of the export in slot order, the genesis block first, each with the root that the
/// manifest gives.
fn export_blocks() -> Vec<(Root, Block)> {
    let export = pinned_export().expect("the pinned export must open").export;
    let blocks = &export.manifest().blocks;
    blocks
        .iter()
        .map(|entry| {
            let ssz = export.block_ssz(entry).unwrap();
            (entry.root, Block::from_ssz_bytes(&ssz).unwrap())
        })
        .collect()
}

/// The roots of the FULL blocks of the export: the bid of the child builds on the `block_hash` of
/// the bid of the block. This reads the bids only, not fork choice.
fn full_blocks(blocks: &[(Root, Block)]) -> BTreeSet<Root> {
    let bid = |block: &Block| {
        let bid = &block.message.body.signed_execution_payload_bid.message;
        (bid.block_hash, bid.parent_block_hash)
    };
    let payloads: BTreeMap<Root, _> = blocks.iter().map(|(r, b)| (*r, bid(b).0)).collect();
    blocks
        .iter()
        .filter(|(_, b)| payloads.get(&b.message.parent_root) == Some(&bid(b).1))
        .map(|(_, b)| b.message.parent_root)
        .collect()
}

/// Each block of the export goes through `on_block` in its import: the store of the core holds it
/// only after the import, and `get_head` moves to it. After the last import, the head is the last
/// block of the export, on its EMPTY node: the export has no child that builds on its payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn devnet_epoch_head() {
    let blocks = export_blocks();
    let full = full_blocks(&blocks);
    let (genesis, _) = blocks[0];
    assert_eq!(
        full,
        BTreeSet::from([genesis]),
        "the FULL blocks of the export"
    );
    let (exported_head, last) = blocks.last().unwrap();
    assert_eq!((blocks.len(), last.message.slot), (16, 16));
    assert!(
        Minimal::epoch_at_slot(last.message.slot) >= 1,
        "the export must hold a full epoch"
    );

    let cl_verify = testing::ClVerify::start();
    let verifier = Arc::new(cl_verify.bls_client().await);
    let f = anchored();
    let starts: Vec<u128> = (0..=last.message.slot).map(|s| slot_start(&f, s)).collect();
    let Fixture { core, anchor, .. } = f;
    assert_eq!(anchor.block_root, genesis);
    let clock = SetClock::at(starts[0]);
    let mut core = core.with_payload_gate(PermitAll).with_clock(clock.clock());
    if full.contains(&genesis) {
        core = core.with_payload_verified(genesis);
    }

    for (root, block) in &blocks[1..] {
        let slot = block.message.slot;
        clock.set(starts[usize::try_from(slot).unwrap()]);
        assert_eq!(core.fork_choice().block(*root), None, "slot {slot}");
        let (outcome, imported) = import_with(core, block.clone(), Arc::clone(&verifier)).await;
        core = imported;
        assert_eq!(
            outcome,
            Outcome::Committed {
                block_root: *root,
                state_root: block.message.state_root,
            },
            "slot {slot}"
        );
        let store = core.fork_choice();
        assert_eq!(store.block(*root), Some(&block.message), "slot {slot}");
        assert_eq!(get_current_slot(store), slot);
        assert_eq!(
            get_head(store),
            Ok(ForkChoiceNode {
                root: *root,
                payload_status: fork_choice::PayloadStatus::Empty,
            }),
            "slot {slot}"
        );
        assert_eq!(
            core.head(),
            Head {
                block_root: *root,
                slot,
                state_root: block.message.state_root,
                payload_status: PayloadStatus::Empty,
            },
            "slot {slot}"
        );
        // The payload of a FULL block is verified after the block.
        if full.contains(root) {
            core = core.with_payload_verified(*root);
        }
    }

    let store = core.fork_choice();
    for (root, _) in &blocks {
        assert_eq!(is_payload_verified(store, *root), full.contains(root));
    }
    assert_eq!(
        get_head(store),
        Ok(ForkChoiceNode {
            root: *exported_head,
            payload_status: fork_choice::PayloadStatus::Empty,
        })
    );
    assert_eq!(core.head().block_root, *exported_head);
}
