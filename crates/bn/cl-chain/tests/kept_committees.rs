//! The committees that the imports of the chain core use: shuffled on another thread before the
//! block that needs them, and used for the next blocks (`core/committees.rs`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::{ChainCore, Outcome};
use consensus_types::{EthSpec, Minimal};
use el::{block_item, empty_child, root, step, Item};
use fork_choice::on_tick;
use std::sync::Arc;
use support::{fixture, slot_start, Answer, FakeVerify, SetClock};

/// Each shuffle that the core asked for is done: the runtime has one blocking thread, and it takes
/// its tasks in order.
async fn shuffled() {
    tokio::task::spawn_blocking(|| ()).await.unwrap();
}

/// A chain over four starts of an epoch. Each one needs the committees of one more epoch for the PTC
/// window. The core thread runs no shuffle for them, also if the last slot of the epoch is empty and
/// the head is the block before it.
#[test]
fn the_core_thread_runs_no_shuffle_at_the_start_of_an_epoch() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let f = fixture();
        let verify = FakeVerify::new(Answer::Valid);
        let starts: Vec<u128> = (0..40).map(|slot| slot_start(&f, slot)).collect();
        let clock = SetClock::at(starts[1]);
        let mut core: ChainCore<Minimal> = f.core.with_clock(clock.clock());
        let mut pre = core.state(&f.anchor.block_root).unwrap().clone();
        let mut block = f.block;
        let spe = Minimal::slots_per_epoch();
        for slot in 1..=4 * spe + 1 {
            // The last slot of epoch 1 is empty.
            if slot == 2 * spe - 1 {
                continue;
            }
            clock.set(starts[slot as usize]);
            if slot > 1 {
                block = empty_child(&f.config, &block, &pre, slot, slot as u8).0;
            }
            // The start of the slot, which comes before its block.
            let ms = u64::try_from(starts[slot as usize]).unwrap();
            core = core.with_fork_choice(|store| on_tick(store, ms).unwrap());
            core = step(core, Item::Gossip, &verify).await.1;
            shuffled().await;
            let (outcome, next) = step(core, block_item(&block), &verify).await;
            let want = Outcome::Committed {
                block_root: root(&block),
                state_root: block.message.state_root,
            };
            assert_eq!(outcome, want, "slot {slot}");
            core = next;
            shuffled().await;
            assert_eq!(core.import_shuffles(), 0, "slot {slot}");
            pre = core.state(&root(&block)).unwrap().clone();
        }
        assert_eq!(Minimal::epoch_at_slot(pre.slot), 4);
        assert_eq!(Arc::strong_count(&verify), 1);
    });
}
