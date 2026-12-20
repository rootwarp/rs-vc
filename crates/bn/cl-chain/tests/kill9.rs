//! cl-chain killed with SIGKILL at random points of a sync, and the start after each kill (#1589).
//!
//! A child process (this test binary, selected by `CHILD_DATA`) starts from the datadir as node mode
//! does: the MDBX env in `store/`, the durable file set beside it. It imports the blocks and the
//! envelopes of one chain in order, and says each acknowledgement on stdout. The parent kills it and
//! starts the next one on the same datadir. A start must have each acknowledged import, and it must ask
//! nobody for data.
//!
//! The points come from a seed (`CL_CHAIN_KILL9_SEED` sets another one), as a number of steps of the file
//! set. Each second point is a step of the advance of the restart base, and the kills reach each one of
//! its steps. The child stops there, so the kill is exactly at the step. It stops at half of the other
//! points too. At the rest it goes on, so the kill comes anywhere, also in an MDBX commit. The parent
//! waits for lines, and a child that says nothing more within 60 s fails the test.
//!
//! Before a third of the starts the fork-choice snapshots are deleted, so the start uses the base.
//!
//! The chain has full votes, so finality moves each epoch. It ends before slot 64: the sync committee
//! period ends there, and the local transition aggregates no keys.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[path = "support/kill9.rs"]
#[allow(dead_code)]
mod harness;
#[allow(dead_code)]
mod support;

use cl_chain::persist::durable::{ElStatus, FileSet, ImportRecord, PayloadStatus};
use consensus_types::Minimal;
use el::root;
use harness::{open_env, run_killed, start, Chain, Point};
use ssz::Encode;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::time::Instant as WallInstant;
use store_schema::tables::FC_SNAPSHOT;
use store_schema::txn::{self, Update};
use tokio::runtime::Runtime;

const SEED_VAR: &str = "CL_CHAIN_KILL9_SEED";

const KILLS: usize = 50;
const SEED: u64 = 0x1589;
/// The steps of one advance: the block, the state and the anchor are each written and synced, the dir is
/// synced and renamed, `CURRENT` is written, synced, renamed and swapped, and then the shorter
/// `import.log` is synced and renamed. Its write looks the same as the one of an append.
const ADVANCE_STEPS: u64 = 14;
/// The last slot of the chain, the last one of the first sync committee period.
const LAST_SLOT: u64 = 63;
/// The slot of the clock of each start: the chain is over. It is not years later, as fork choice ticks
/// each slot at each start.
const WALL_SLOT: u64 = 100;

/// Runs only in a child of [`run_killed`]. A normal run passes straight through.
#[test]
fn child_entry() {
    harness::child();
}

/// SplitMix64, so that a seed gives the same points on each host.
struct Random(u64);

impl Random {
    fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % end
    }
}

/// Deletes the fork-choice snapshots of `data`, which nothing has open.
fn forget_snapshots(data: &Path) {
    let env = open_env(data);
    let txn = txn::begin(&env).unwrap();
    let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
    let mut keys = Vec::new();
    for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
        keys.push(row.unwrap().0);
    }
    for key in keys {
        assert!(txn.del(&table, key, None).unwrap());
    }
    txn::commit(txn, Update::Carry).unwrap();
}

/// 50 kills at seeded points. Each start after one has every acknowledged import, at most the one more
/// that was under way, and it asks for nothing.
#[test]
fn random_points() {
    let begun = WallInstant::now();
    let chain = Chain::new(LAST_SLOT);
    let items = tempfile::tempdir().unwrap();
    chain.write_items(items.path(), LAST_SLOT);
    let all = 2 * chain.blocks.len();
    let built = begun.elapsed();

    let seed = std::env::var(SEED_VAR).map_or(SEED, |seed| seed.parse().unwrap());
    let mut random = Random(seed);
    // The steps of an advance that no kill reached yet, in a seeded order.
    let mut unreached: Vec<u64> = (1..=ADVANCE_STEPS).collect();
    for end in (2..=ADVANCE_STEPS).rev() {
        let (a, b) = (end - 1, random.below(end));
        unreached.swap(usize::try_from(a).unwrap(), usize::try_from(b).unwrap());
    }
    let mut data = chain.datadir();
    // What the chain in `data` has, and how often a child was killed in it.
    let (mut has, mut kills) = (0, 0);
    let (mut reached, mut on_finalized, mut without_snapshot) = (BTreeSet::new(), 0, 0);
    let mut checked = false;
    // The start after the last kill is checked too.
    while kills < KILLS || !checked {
        let in_advance = kills % 2 == 1;
        let steps = 1 + random.below(if in_advance { ADVANCE_STEPS } else { 16 });
        let point = Point {
            steps: unreached
                .last()
                .copied()
                .filter(|_| in_advance)
                .unwrap_or(steps),
            parks: in_advance || random.below(2) == 0,
            in_advance,
        };
        // A new datadir has no table yet.
        let forgets = random.below(3) == 0 && has > 0;
        if forgets {
            forget_snapshots(data.path());
        }
        // Before the child, so it is there if the child fails.
        println!("seed {seed}, kill {kills}, {point:?}, without snapshots: {forgets}");
        let run = run_killed(data.path(), items.path(), WALL_SLOT, point);
        let what = format!("seed {seed}, kill {kills}, {point:?}: {run:?}");
        println!("{what}");
        assert!(!(forgets && run.resumed.from_snapshot), "{what}");
        assert!(
            (has..=has + 1).contains(&run.resumed.next),
            "{has} items were there. {what}"
        );
        assert_eq!(run.resumed.root, chain.root_at(run.resumed.slot), "{what}");
        assert_eq!(run.asked, Vec::<String>::new(), "{what}");
        on_finalized += usize::from(run.resumed.finalized_base);
        without_snapshot += usize::from(run.resumed.finalized_base && !run.resumed.from_snapshot);
        if let Some(step) = run.died_in_advance {
            unreached.retain(|left| !in_advance || *left != point.steps);
            reached.insert(step);
        }
        checked = kills == KILLS;
        if run.resumed.next == all {
            // The start after the kill at the end of the chain. The next one has a new datadir.
            (data, has) = (chain.datadir(), 0);
            continue;
        }
        has = run.has;
        kills += usize::from(!checked);
    }
    assert_eq!(unreached, Vec::<u64>::new(), "seed {seed}: {reached:?}");
    assert_eq!(reached.len() as u64, ADVANCE_STEPS, "{reached:?}");
    assert!(without_snapshot > 0, "no start from the state of the base");
    println!(
        "seed {seed}: {kills} kills, {on_finalized} starts on a finalized base, {without_snapshot} of \
         them without a snapshot: {:?}, and {built:?} of it for the chain",
        begun.elapsed()
    );
}

/// The log names a stored block that does not lead to the anchor of the operator: no start. With the
/// block between them in the store and in the log, the same datadir starts.
#[test]
fn ws_ancestry_broken_refuses() {
    let chain = Chain::new(2);
    let data = chain.datadir();
    let runtime = Runtime::new().unwrap();
    let resume = || {
        let started = start(
            data.path(),
            &runtime,
            WALL_SLOT,
            |_, _| false,
            |_, _| (),
            |_| (),
            |core| core,
        );
        started.map(|(found, node)| {
            drop(node.stop());
            found
        })
    };
    let found = resume().unwrap();
    assert_eq!((found.next, found.root), (0, chain.root_at(0)));

    let import = |slot: u64| {
        let (block, _) = &chain.blocks[usize::try_from(slot).unwrap() - 1];
        let env = open_env(data.path());
        let txn = txn::begin(&env).unwrap();
        let schedule = chain.config.fork_schedule();
        store_schema::blocks::put::<Minimal>(&txn, schedule, &block.as_ssz_bytes()).unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        ImportRecord {
            root: root(block).0,
            slot,
            payload_status: PayloadStatus::Full,
            el_status: ElStatus::Valid,
        }
    };
    let log = |records: &[ImportRecord]| {
        let _ = fs::remove_file(data.path().join("durable/import.log"));
        let mut files = FileSet::open(data.path()).unwrap().0;
        for record in records {
            files.record_import(record).unwrap();
        }
    };
    let second = import(2);
    log(&[second]);
    let why = resume().expect_err("a chain that the operator did not name");
    let (from, operator) = (chain.root_at(1), chain.root_at(0));
    let want = format!("block {from} does not lead to the operator anchor {operator}");
    assert!(why.contains(&want), "{why}");

    log(&[import(1), second]);
    let found = resume().unwrap();
    assert_eq!((found.next, found.root), (4, chain.root_at(2)));
}
