//! The confirmed block of the fast confirmation rule in the `meta` table, on a temp MDBX env.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::import::store::ImportStore;
use cl_chain::persist::confirmed_root;
use cl_chain::persist::durable::FileSet;
use consensus_types::gloas::{BeaconBlock, BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{Root, Slot};
use consensus_types::{ForkSchedule, Minimal};
use fork_choice::fcr::{
    get_fast_confirmation_store, on_fast_confirmation, BalanceSources, ExecutionStatus,
    FastConfirmationStore,
};
use fork_choice::testing::set_latest_message;
use fork_choice::{
    get_forkchoice_store, on_block, on_tick, LatestMessage, StateProvider, Store as ForkChoice,
};
use libmdbx::WriteFlags;
use network_config::ScheduledFork;
use ssz::Encode;
use state_transition::caches::TransitionCaches;
use state_transition::testing::{genesis_state, signed_block};
use state_transition::{state_root, StfError};
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;
use store_schema::env::{test_writer, WriterEnv};
use store_schema::keys::CONFIRMED_ROOT_KEY;
use store_schema::stamp::{self, Stamp};
use store_schema::tables::META;
use store_schema::txn::{self, Update};
use store_schema::{blocks, Error};
use tree_hash::TreeHash;

const SLOT_MS: u64 = 6000;

struct Provider;

impl StateProvider<Minimal> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<Minimal>,
        block: &SignedBeaconBlock<Minimal>,
    ) -> Result<(), StfError> {
        state.slot = block.message.slot;
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<Minimal>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

/// A fork choice store with one block for each slot after the anchor, and each vote for the last one.
struct Chain {
    store: ForkChoice<Minimal>,
    fcr: FastConfirmationStore,
    anchor: SignedBeaconBlock<Minimal>,
    last: BeaconBlock<Minimal>,
}

impl Chain {
    fn new() -> Self {
        let mut state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        state.genesis_time = 0;
        let mut anchor = signed_block::<Minimal>(0, 0);
        anchor.message.state_root = state_root(&mut state).unwrap();
        let slot_duration = NonZeroU64::new(SLOT_MS).unwrap();
        let store = get_forkchoice_store(state, anchor.message.clone(), slot_duration).unwrap();
        Self {
            fcr: get_fast_confirmation_store(&store),
            store,
            last: anchor.message.clone(),
            anchor,
        }
    }

    /// Adds a block in the next slot with each vote, and updates the rule in the slot after it.
    fn confirm_next(&mut self) -> Root {
        let slot = self.last.slot + 1;
        on_tick(&mut self.store, slot * SLOT_MS).unwrap();
        let mut block = signed_block::<Minimal>(slot, 1);
        block.message.parent_root = self.last.tree_hash_root();
        // The EMPTY node of the parent: no payload is verified.
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.parent_block_hash = Root::repeat_byte(0xee);
        on_block(&mut self.store, &Provider, &block).unwrap();
        let root = block.message.tree_hash_root();
        let message = LatestMessage {
            slot,
            root,
            payload_present: false,
        };
        for validator in 0..64 {
            set_latest_message(&mut self.store, validator, message);
        }
        self.last = block.message;
        on_tick(&mut self.store, (slot + 1) * SLOT_MS).unwrap();
        on_fast_confirmation(
            &self.store,
            &mut TransitionCaches::default(),
            &mut self.fcr,
            &mut BalanceSources::default(),
            &Provider,
            &|_| Some(ExecutionStatus::Valid),
        )
        .unwrap();
        assert_eq!(self.fcr.confirmed_root(), root);
        root
    }
}

/// Opens `dir`. A new env gets `anchor` and the first stamp.
fn open(dir: &Path, anchor: &SignedBeaconBlock<Minimal>) -> (Arc<WriterEnv>, ImportStore) {
    let at = |version, epoch| ScheduledFork { version, epoch };
    let schedule = ForkSchedule::new(at([6, 0, 0, 1], 0), at([7, 0, 0, 1], 0)).unwrap();
    let env = Arc::new(test_writer(&dir.join("env")).unwrap());
    if stamp_of(&env).is_none() {
        let txn = txn::begin(&env).unwrap();
        let (slot, root) = blocks::put::<Minimal>(&txn, &schedule, &anchor.as_ssz_bytes()).unwrap();
        let stamp = Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        };
        txn::commit(txn, Update::New(stamp)).unwrap();
    }
    let (files, _) = FileSet::open(dir).unwrap();
    let store = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
    (env, store)
}

fn stamp_of(env: &WriterEnv) -> Option<Stamp> {
    stamp::read(&env.begin_ro_txn().unwrap()).unwrap()
}

fn stored(env: &WriterEnv) -> Result<Option<Root>, Error> {
    confirmed_root::read(&env.begin_ro_txn().unwrap())
}

/// After each update the row has the confirmed root, also after a restart. The stamp stays as it was.
#[test]
fn confirmed_root_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let mut chain = Chain::new();
    let (env, mut store) = open(dir.path(), &chain.anchor);
    let stamp = stamp_of(&env);
    assert_eq!(stored(&env).unwrap(), None);
    for _ in 0..2 {
        let confirmed = chain.confirm_next();
        store.record_confirmed_root(confirmed).unwrap();
        assert_eq!(stored(&env).unwrap(), Some(confirmed));
    }
    drop((store, env));
    let (env, _store) = open(dir.path(), &chain.anchor);
    assert_eq!(stored(&env).unwrap(), Some(chain.fcr.confirmed_root()));
    assert_eq!(stamp_of(&env), stamp);
}

/// A row that is not a root is an error for the reader, never another root. The next write replaces it.
#[test]
fn a_row_that_is_not_32_bytes_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let mut chain = Chain::new();
    let (env, mut store) = open(dir.path(), &chain.anchor);
    let txn = txn::begin(&env).unwrap();
    let meta = txn.open_table(Some(META)).unwrap();
    txn.put(&meta, CONFIRMED_ROOT_KEY, [1; 31], WriteFlags::UPSERT)
        .unwrap();
    txn::commit(txn, Update::Carry).unwrap();
    let row = stored(&env);
    assert!(
        matches!(row, Err(Error::Corrupt { table: META })),
        "{row:?}"
    );
    let confirmed = chain.confirm_next();
    store.record_confirmed_root(confirmed).unwrap();
    assert_eq!(stored(&env).unwrap(), Some(confirmed));
}
