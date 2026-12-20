//! The safe hash of the forkchoiceUpdated calls after cl-chain is killed with SIGKILL. The child process,
//! its datadir and its start are those of `support/kill9.rs`, and the calls go through the production
//! `FcuSender` and an in-process cl-engine to the mock EL of `support/el.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[path = "support/kill9.rs"]
#[allow(dead_code)]
mod harness;
#[allow(dead_code)]
mod support;

use cl_chain::core::{ChainCore, Outcome};
use cl_chain::engine::fcu::CUSTODY_COLUMN_BYTES;
use cl_chain::import::store::ImportStore;
use cl_chain::persist::durable::FileSet;
use consensus_types::primitives::{Hash32, Root, Slot};
use consensus_types::Minimal;
use el::{
    advanced, commit_all, empty_child, envelope, full_child, hash, payload_block, ready, root,
    step, Block, El, State,
};
use fork_choice::fcr::{
    get_block_slot, get_safe_execution_block_hash, BalanceSources, ExecutionStatus, FcrState,
};
use fork_choice::testing::set_latest_message;
use fork_choice::{get_current_slot, LatestMessage, StateProvider};
use harness::{open_env, pinned_config, run_killed, start, Chain, Node, Point};
use libmdbx::WriteFlags;
use network_config::ChainConfig;
use state_transition::caches::TransitionCaches;
use state_transition::StfError;
use std::path::Path;
use std::time::Duration;
use store_schema::keys::CONFIRMED_ROOT_KEY;
use store_schema::tables::META;
use store_schema::txn::{self, Update};
use support::{clock_at, fixture, slot_start, Answer, FakeVerify, SetClock};
use tokio::runtime::Runtime;

/// The last slot that the killed children import. Epoch 4 is justified there, and epoch 3 is finalized.
const IMPORTED: u64 = 40;
/// The last slot of the chain.
const LAST_SLOT: u64 = 42;
/// The confirmed block of before the kill. It is after the justified block, and almost an epoch of votes
/// supports it.
const CONFIRMED: u64 = 33;
/// The slot of the clock of each start, in the epoch after the one of the confirmed block: in a later
/// epoch the rule does not restore it. The clock stands there and only the test moves it, so a slow host
/// does not change the epoch.
const WALL_SLOT: u64 = LAST_SLOT;
/// How long the test waits for a call that must come.
const WAIT: Duration = Duration::from_secs(20);

/// Runs only in a child of [`run_killed`]. A normal run passes straight through.
#[test]
fn child_entry() {
    harness::child::<Minimal>(pinned_config());
}

/// The empty slots of the fast confirmation rule. It imports no block.
struct Slots<'a>(&'a ChainConfig);

impl StateProvider<Minimal> for Slots<'_> {
    fn state_transition(&self, _: &mut State, _: &Block) -> Result<(), StfError> {
        unreachable!("the rule imports no block")
    }

    fn process_slots(&self, state: &mut State, slot: Slot) -> Result<(), StfError> {
        *state = advanced(state, slot, self.0);
        Ok(())
    }
}

/// A child imports the chain up to `last_slot`, and is killed there.
fn import_and_kill(chain: &Chain, data: &Path, last_slot: u64) {
    let items = tempfile::tempdir().unwrap();
    chain.write_items(items.path(), last_slot);
    let run = run_killed(data, items.path(), WALL_SLOT, Point::AT_THE_END);
    assert_eq!(run.has as u64, 2 * last_slot, "{run:?}");
}

/// The update of the rule in `slot`, on a core that does not run. Gives the state, the confirmed root
/// and, with one, the safe hash of the spec.
fn update(
    core: ChainCore<Minimal>,
    config: &ChainConfig,
    slot: Slot,
) -> (ChainCore<Minimal>, FcrState, Option<(Root, Hash32)>) {
    let mut got = None;
    let core = core.with_confirmation(|store, confirmation| {
        assert_eq!(get_current_slot(store), slot);
        confirmation
            .on_slot(
                store,
                &mut TransitionCaches::default(),
                &mut BalanceSources::default(),
                &Slots(config),
                &|_| Some(ExecutionStatus::Valid),
                true,
            )
            .unwrap();
        let confirmed = confirmation.confirmed_root(store).map(|root| {
            let safe = get_safe_execution_block_hash(store, confirmation.fcr_store()).unwrap();
            (root, safe)
        });
        got = Some((confirmation.state(), confirmed));
    });
    let (state, confirmed) = got.unwrap();
    (core, state, confirmed)
}

/// Two kills: the second start must keep the confirmed root too. Then the forkchoiceUpdated calls have
/// the justified block as the safe block until the rule is rebuilt, and the confirmed block after that.
/// The rule is ready one slot after its first update, because that update restores the stored block and
/// the next one checks it.
#[test]
fn kill9_then_option_b_then_fcr() {
    let chain = Chain::new(LAST_SLOT);
    let data = chain.datadir();
    import_and_kill(&chain, data.path(), IMPORTED - 4);
    {
        let files = FileSet::open(data.path()).unwrap().0;
        let schedule = *chain.config.fork_schedule();
        let mut store = ImportStore::new(open_env(data.path()), files, schedule).unwrap();
        store
            .record_confirmed_root(chain.root_at(CONFIRMED))
            .unwrap();
    }
    import_and_kill(&chain, data.path(), IMPORTED);

    let runtime = Runtime::new().unwrap();
    let el = runtime.block_on(El::start());
    let genesis_ms = chain.state.genesis_time * 1000;
    let start_of = |slot: Slot| u128::from(genesis_ms + slot * chain.config.slot_duration_ms());
    let clock = SetClock::at(start_of(WALL_SLOT));
    let (found, node) = start::<Minimal>(
        data.path(),
        &runtime,
        chain.setup(WALL_SLOT),
        |_, _| false,
        |_, _| (),
        |_| (),
        |core| {
            core.with_clock(clock.clock())
                .with_forkchoice_sink(el.fcu(), [0; CUSTODY_COLUMN_BYTES])
        },
    )
    .unwrap();
    assert_eq!(found.root, chain.root_at(IMPORTED));

    // The block at `slot`, or its envelope.
    let import = |node: &Node, slot: u64, is_envelope: bool| {
        let (block, envelope) = &chain.blocks[usize::try_from(slot).unwrap() - 1];
        let reply = if is_envelope {
            node.sender.envelope(envelope.clone())
        } else {
            node.sender.import(block.clone())
        };
        let outcome = runtime.block_on(reply.unwrap()).unwrap().outcome;
        let done = matches!(
            outcome,
            Outcome::Committed { .. } | Outcome::PayloadVerified { .. }
        );
        assert!(done, "{outcome:?}");
    };
    // The mock EL got exactly `want`.
    let el_got = |want: &[[Hash32; 3]]| {
        runtime.block_on(async {
            let _ = tokio::time::timeout(WAIT, async {
                while el.forkchoice_updates().len() < want.len() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
        });
        assert_eq!(el.forkchoice_updates(), want);
    };
    // The payload of the block at each slot is `hash(slot)`, so block n is safe with payload n - 1.
    let (option_b, finalized) = (hash(31), hash(23));

    // Before the first update.
    import(&node, 41, false);
    let first = [hash(40), option_b, finalized];
    el_got(&[first]);
    let core = node.stop();
    let store = core.fork_choice();
    assert_eq!(store.justified_checkpoint().root, chain.root_at(32));
    assert_eq!(store.finalized_checkpoint().root, chain.root_at(24));

    // The first update restores the block. It is not checked, so the safe block stays.
    let (core, state, confirmed) = update(core, &chain.config, WALL_SLOT);
    assert_eq!((state, confirmed), (FcrState::Rebuilding, None));
    clock.set(start_of(WALL_SLOT + 1));
    let node = Node::spawn(core, runtime.handle()).unwrap();
    import(&node, 41, true);
    let second = [hash(41), option_b, finalized];
    el_got(&[first, second]);

    // The second update checks it.
    let (core, state, confirmed) = update(node.stop(), &chain.config, WALL_SLOT + 1);
    assert_eq!(state, FcrState::Ready);
    let (confirmed, safe) = confirmed.unwrap();
    let at = get_block_slot(core.fork_choice(), confirmed).unwrap();
    assert!((CONFIRMED..=41).contains(&at), "confirmed slot {at}");
    assert_eq!(safe, hash(u8::try_from(at).unwrap() - 1));
    let node = Node::spawn(core, runtime.handle()).unwrap();
    // The new head is on the EMPTY node, so only the safe hash differs.
    import(&node, 42, false);
    el_got(&[first, second, [hash(41), safe, finalized]]);
    drop(node.stop());
}

/// A confirmed root row that is not a root does not stop the start, and nothing is restored from it.
#[test]
fn a_corrupt_confirmed_root_does_not_stop_the_start() {
    let chain = Chain::new(1);
    let data = chain.datadir();
    let runtime = Runtime::new().unwrap();
    let resume = || {
        let (path, no_hook) = (data.path(), |_, _: &str| false);
        let setup = chain.setup(2);
        let started = start::<Minimal>(path, &runtime, setup, no_hook, |_, _| (), |_| (), |c| c);
        started.unwrap().1.stop()
    };
    drop(resume());
    {
        let env = open_env(data.path());
        let txn = txn::begin(&env).unwrap();
        let meta = txn.open_table(Some(META)).unwrap();
        txn.put(&meta, CONFIRMED_ROOT_KEY, [1; 31], WriteFlags::UPSERT)
            .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
    }
    let core = resume();
    let (_, state, confirmed) = update(core, &chain.config, 2);
    let anchor = chain.root_at(0);
    assert_eq!(state, FcrState::Ready);
    assert_eq!(confirmed.map(|(root, _)| root), Some(anchor));
}

/// The head goes to the sibling of the confirmed block before the next update of the rule. The call for
/// the new head has the justified block as the safe block: the confirmed one is not on its chain.
#[test]
fn a_reorg_inside_a_slot_does_not_send_the_confirmed_block() {
    let runtime = Runtime::new().unwrap();
    runtime.block_on(async {
        let el = El::start().await;
        let f = fixture();
        let (p, p_post) = payload_block(&f, 0x31, 1);
        let (c, c_post) = full_child(&f, &p, &p_post, 0x32);
        let (d, _) = empty_child(&f.config, &p, &p_post, 2, 0x33);
        let anchor = f.core.state(&f.anchor.block_root).unwrap();
        let voters = anchor.validators.len() as u64;
        let vote = |core: ChainCore<Minimal>, root: Root| {
            let message = LatestMessage {
                slot: 2,
                root,
                payload_present: false,
            };
            core.with_fork_choice(|store| {
                (0..voters).for_each(|voter| set_latest_message(store, voter, message));
            })
        };
        let sent = |core: &ChainCore<Minimal>| {
            let args = core.forkchoice_sent().unwrap();
            [args.head_block_hash, args.safe_block_hash]
        };
        let verify = FakeVerify::new(Answer::Valid);
        let at_3 = clock_at(slot_start(&f, 3));
        let core = ready(f.core, &el)
            .with_clock(at_3)
            .with_forkchoice_sink(el.fcu(), [0; CUSTODY_COLUMN_BYTES]);
        let core = commit_all(core, &[&p], &verify).await;
        let (_, core) = step(core, envelope(&f.config, &p, &p_post), &verify).await;
        let core = vote(commit_all(core, &[&c], &verify).await, root(&c));
        let (core, state, confirmed) = update(core, &f.config, 3);
        assert_eq!(state, FcrState::Ready);
        assert_eq!(confirmed, Some((root(&c), hash(0x31))));

        // The sibling comes, and the head stays.
        let core = commit_all(core, &[&d], &verify).await;
        assert_eq!(sent(&core), [hash(0x31); 2]);

        // The votes move in the same slot. The envelope is only a turn that reads the head again. The
        // sibling and the justified anchor build on no payload.
        let core = vote(core, root(&d));
        let (_, core) = step(core, envelope(&f.config, &c, &c_post), &verify).await;
        assert_eq!(get_current_slot(core.fork_choice()), 3);
        assert_eq!(core.head().block_root, root(&d));
        assert_eq!(sent(&core), [Hash32::ZERO; 2]);
    });
}
