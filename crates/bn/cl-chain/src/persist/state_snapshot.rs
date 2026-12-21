//! One post-state per epoch in the MDBX `states` table, written in the import transaction.
//!
//! The caller owns the [`BeaconState`]. There is no queue. [`write()`] borrows it to flush
//! milhouse, then owns one compressed `Vec` until the put. A lookup is one `states` get by
//! [`epoch_state_key`], or a cursor over the table (big-endian epoch, so epoch order).
//!
//! Peak memory on a new snapshot: the live state, one SSZ `Vec`, and the snappy output inside
//! `Encoder::compress_vec`. The SSZ `Vec` is dropped before the put. The value is written whole.
//! The state is not cloned. An import whose key is already stored does not compress again.
//!
//! The stamp of that transaction stays `Update::Carry`. Finality is whatever the caller passes
//! to [`prune`]. The import store runs [`prune`] in the same transaction when the fork-choice
//! finalized epoch moves, and also when this import stores a snapshot, so a stall still drops
//! snapshots past the newest 3 of each live leaf. The trusted checkpoint is a key [`prune`]
//! refuses to delete. The import passes the fork-choice anchor state, so a later finality does
//! not drop it. The durable anchor file is untouched.
//!
//! [`decode()`] reads a row back. The root of the decoded state must be the root in the key.

use std::collections::{HashMap, HashSet};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

use libmdbx::WriteFlags;
use ssz::{Decode, Encode};
use store_schema::keys::{decode_epoch_state_key, epoch_state_key};
use store_schema::tables::STATES;
use store_schema::txn::RwTxn;
use tree_hash::TreeHash;

use crate::persist::budget::{stored, Branch, Budget, Kind};
use consensus_types::gloas::BeaconState;
use consensus_types::EthSpec;

/// How many snapshots a prune keeps on each live leaf, besides the finalized epoch itself.
///
/// Fixed: the `[chain.disk_budget]` table has no key for it. Restore rebuilds the newest 3
/// epochs, so a stall prune keeps those 3 snapshots. A snapshot stays when it is one of the
/// newest [`KEPT_EPOCHS`] snapshots on a kept leaf's chain.
pub const KEPT_EPOCHS: u64 = 3;

/// How many fork-choice leaves a prune keeps snapshots for.
///
/// Each kept leaf holds at most [`KEPT_EPOCHS`] charged snapshots. The bound stops many small
/// forks from filling the 8 GiB states cap. Leaves with the newest tip stay first.
pub const KEPT_LEAVES: usize = 16;

/// Why a snapshot was not stored. A budget refusal is not an error: it is [`Outcome::Ignored`].
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `apply_updates` failed. The state was not stored.
    #[error("state: {0}")]
    State(String),
    /// Snappy could not compress the SSZ. The state was not stored.
    #[error("snappy: {0}")]
    Snappy(String),
    /// The env rejected a read or a write.
    #[error(transparent)]
    Store(#[from] store_schema::Error),
}

/// The most bytes one compressed byte can stand for, rounded up.
///
/// The densest snappy element is a 3-byte copy of 64 bytes.
const MAX_SNAPPY_RATIO: usize = 22;

/// The most bytes of SSZ that a stored state has \[est\]: four times a Hoodi state of 234,500,681
/// bytes. The cap of the type is 4 GiB, which one flipped byte of a large row can declare.
const MAX_STATE_BYTES: usize = 1 << 30;

/// Why a stored state was refused. The row, or the file, is corrupt.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    /// The value is not one raw snappy block.
    #[error("snappy: {0}")]
    Snappy(String),
    /// The declared length is over the limit. Nothing of that length was allocated.
    #[error("declared length {declared} is over the limit {limit}")]
    TooLong {
        /// The length in the snappy header.
        declared: usize,
        /// The lower of the cap of a stored state and what the compressed length can hold.
        limit: usize,
    },
    /// There is no memory for the declared length.
    #[error("no memory for {0} bytes")]
    Memory(usize),
    /// The bytes are not the SSZ of a state.
    #[error("ssz: {0}")]
    Ssz(String),
    /// The decoded state could not be hashed.
    #[error("state: {0}")]
    State(String),
    /// The state has another root than the one it was stored under.
    #[error("state root {}, stored as {}", hex::encode(.computed), hex::encode(.stored))]
    Root {
        /// The root of the decoded state.
        computed: [u8; 32],
        /// The root in the key, or in the block.
        stored: [u8; 32],
    },
}

/// What [`write()`] did with the snapshot. The block import goes on in either case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// The row is in this transaction.
    Stored {
        /// `tree_hash_root` after [`BeaconState::apply_updates`].
        state_root: [u8; 32],
        /// Compressed length, which is what the budget charges.
        bytes: u64,
        /// `false` for [`Branch::Finalized`] and for a key that was already there.
        charged: bool,
    },
    /// The budget refused it. This transaction gained no snapshot row and no charge.
    Ignored {
        /// The root that would have been stored.
        state_root: [u8; 32],
    },
}

/// Which rows [`prune`] keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retain<'a> {
    /// Epoch of the finalized checkpoint. Every row of this epoch stays.
    pub finalized_epoch: u64,
    /// Epoch of the block that checkpoint's root names.
    ///
    /// It is below [`Self::finalized_epoch`] when that epoch's boundary slot, or the whole
    /// epoch, is empty. [`prune`] keeps the newest stored epoch at or before this one, which is
    /// the snapshot at or before the finalized block.
    pub checkpoint_epoch: u64,
    /// How many snapshots strictly above [`Self::finalized_epoch`] stay on each kept leaf.
    pub keep_newest: u64,
    /// An older key that stays even when its epoch would be deleted. `(epoch, state_root)`.
    pub trusted: Option<(u64, [u8; 32])>,
    /// Snapshots on each fork-choice leaf, as `(epoch, state_root)`.
    ///
    /// The states key holds only the epoch and the state root. The caller matches each
    /// snapshot to a block by that pair: the block's `state_root` is the snapshot root.
    /// [`prune`] keeps the newest [`Self::keep_newest`] matching rows of each of the
    /// [`KEPT_LEAVES`] leaves with the newest tip.
    pub leaves: &'a [Vec<(u64, [u8; 32])>],
}

/// One block of the fork-choice tree: root, parent root, slot, and post-state root.
pub(crate) type ChainBlock = ([u8; 32], [u8; 32], u64, [u8; 32]);

/// Counts parent steps of [`leaf_chains`] in tests.
#[cfg(test)]
pub(crate) static LEAF_WALKS: AtomicUsize = AtomicUsize::new(0);

/// The snapshot chain of each kept leaf of `blocks`.
///
/// A leaf is a block that is not the parent of another block in `blocks`. Leaves rank by tip
/// epoch, then by root. Only the [`KEPT_LEAVES`] newest tips are walked. Each walk records
/// `(slot / slots_per_epoch, state_root)` and stops at `finalized_epoch` or after
/// `keep_newest` epoch-opening blocks. `slots_per_epoch` of 0 is treated as 1. A missing
/// parent ends the walk.
#[must_use]
pub(crate) fn leaf_chains(
    blocks: impl IntoIterator<Item = ChainBlock>,
    slots_per_epoch: u64,
    finalized_epoch: u64,
    keep_newest: u64,
) -> Vec<Vec<(u64, [u8; 32])>> {
    let spe = slots_per_epoch.max(1);
    let mut by_root = HashMap::new();
    let mut parents = HashSet::new();
    for (root, parent, slot, state_root) in blocks {
        parents.insert(parent);
        by_root.insert(root, (parent, slot, state_root));
    }
    let mut leaves: Vec<([u8; 32], u64)> = by_root
        .iter()
        .filter(|(root, _)| !parents.contains(*root))
        .map(|(root, (_, slot, _))| (*root, slot / spe))
        .collect();
    leaves.sort_unstable_by(|left, right| right.1.cmp(&left.1).then(right.0.cmp(&left.0)));
    leaves.truncate(KEPT_LEAVES);
    leaves
        .into_iter()
        .map(|(leaf, _)| {
            let mut chain = Vec::new();
            let mut at = leaf;
            let mut seen = HashSet::new();
            let mut openings = 0u64;
            while seen.insert(at) {
                let Some(&(parent, slot, state_root)) = by_root.get(&at) else {
                    break;
                };
                let epoch = slot / spe;
                if epoch <= finalized_epoch {
                    break;
                }
                #[cfg(test)]
                LEAF_WALKS.fetch_add(1, Ordering::Relaxed);
                chain.push((epoch, state_root));
                let opens = by_root
                    .get(&parent)
                    .is_none_or(|(_, parent_slot, _)| parent_slot / spe < epoch);
                if opens {
                    openings = openings.saturating_add(1);
                    if openings >= keep_newest {
                        break;
                    }
                }
                at = parent;
            }
            chain
        })
        .collect()
}

/// The epoch `block_slot` opens, or `None` when the parent is already in that epoch.
///
/// `parent_slot == None` opens the block's epoch. Skipped epochs get no row: only the epoch of
/// this block does. `slots_per_epoch` of 0 is treated as 1.
#[must_use]
pub fn opens_epoch(parent_slot: Option<u64>, block_slot: u64, slots_per_epoch: u64) -> Option<u64> {
    let spe = slots_per_epoch.max(1);
    let epoch = block_slot / spe;
    match parent_slot {
        Some(parent) if parent / spe >= epoch => None,
        _ => Some(epoch),
    }
}

/// Stores the post-state of `epoch` under `epoch ‖ state_root`, or refuses it at the budget.
///
/// `state` is borrowed mutably so [`BeaconState::apply_updates`] can run before
/// `tree_hash_root`. A clone would hold a second full state. `branch` is the caller's: the
/// budget does not choose the head. [`Branch::Side`] at the cap is [`Outcome::Ignored`] and
/// counts a refusal. [`Branch::Canonical`] may still be stored in the canonical headroom.
/// [`Branch::Finalized`] is stored and not charged.
///
/// # Errors
///
/// The state could not be hashed, snappy failed, or the env failed. A refusal is [`Ok`].
pub fn write<E: EthSpec>(
    txn: &RwTxn<'_>,
    epoch: u64,
    state: &mut BeaconState<E>,
    branch: Branch,
    budget: &Budget,
) -> Result<Outcome, Error> {
    let state_root = hashed(state)?;
    let key = epoch_state_key(epoch, &state_root);
    let table = txn.open_table(Some(STATES)).map_err(db)?;
    if let Some(existing) = txn.get::<Vec<u8>>(&table, &key).map_err(db)? {
        let bytes = len_u64(existing.len());
        drop(existing);
        return Ok(Outcome::Stored {
            state_root,
            bytes,
            charged: false,
        });
    }
    let compressed = compress(state)?;
    let bytes = len_u64(compressed.len());
    let decision = budget.admit(txn, Kind::States, branch, bytes, 1)?;
    if !decision.admitted() {
        tracing::warn!(
            epoch,
            branch = branch.name(),
            bytes,
            "state snapshot ignored: disk budget"
        );
        return Ok(Outcome::Ignored { state_root });
    }
    txn.put(&table, key, &compressed, WriteFlags::UPSERT)
        .map_err(db)?;
    Ok(Outcome::Stored {
        state_root,
        bytes,
        charged: branch != Branch::Finalized,
    })
}

/// The state of one `states` row: `value` is stored under `state_root`.
///
/// The declared length is checked before the output is allocated, against 1 GiB and against what
/// `value` can decompress to.
///
/// # Errors
///
/// `value` is corrupt: see [`DecodeError`].
pub fn decode<E: EthSpec>(
    state_root: &[u8; 32],
    value: &[u8],
) -> Result<BeaconState<E>, DecodeError> {
    let snappy = |err: snap::Error| DecodeError::Snappy(err.to_string());
    let declared = snap::raw::decompress_len(value).map_err(snappy)?;
    let limit = MAX_STATE_BYTES.min(value.len().saturating_mul(MAX_SNAPPY_RATIO));
    if declared > limit {
        return Err(DecodeError::TooLong { declared, limit });
    }
    let mut ssz = Vec::new();
    ssz.try_reserve_exact(declared)
        .map_err(|_| DecodeError::Memory(declared))?;
    ssz.resize(declared, 0);
    snap::raw::Decoder::new()
        .decompress(value, &mut ssz)
        .map_err(snappy)?;
    decode_ssz(state_root, &ssz)
}

/// The state in `ssz`, whose root must be `state_root`.
pub(crate) fn decode_ssz<E: EthSpec>(
    state_root: &[u8; 32],
    ssz: &[u8],
) -> Result<BeaconState<E>, DecodeError> {
    let mut state = BeaconState::<E>::from_ssz_bytes(ssz)
        .map_err(|err| DecodeError::Ssz(format!("{err:?}")))?;
    let computed = hashed(&mut state).map_err(|err| DecodeError::State(err.to_string()))?;
    if computed != *state_root {
        return Err(DecodeError::Root {
            computed,
            stored: *state_root,
        });
    }
    Ok(state)
}

/// Deletes `states` rows outside [`Retain`], then sets the states counter to the compressed
/// bytes and the count of the kept rows that are still charged.
///
/// A charged row is one above `finalized_epoch` that is not the trusted key. Finalized rows, the
/// snapshot at or before the checkpoint block, and the trusted key stay stored and leave the
/// counter. Each kept leaf also keeps its newest [`Retain::keep_newest`] snapshots above
/// finality. Rows are not deleted while the cursor is open. The value bytes are dropped as each
/// key is read.
///
/// # Errors
///
/// A key is not an [`epoch_state_key`], or the env failed.
pub fn prune(txn: &RwTxn<'_>, budget: &Budget, retain: &Retain<'_>) -> Result<(), Error> {
    let table = txn.open_table(Some(STATES)).map_err(db)?;
    let rows = {
        let mut found = Vec::new();
        for row in txn.cursor(&table).map_err(db)?.iter::<Vec<u8>, Vec<u8>>() {
            let (key, value) = row.map_err(db)?;
            let (epoch, root) = decode_epoch_state_key(&key).ok_or_else(corrupt)?;
            found.push(Row {
                epoch,
                root,
                len: len_u64(value.len()),
            });
        }
        found
    };
    let keep = kept_keys(&rows, retain);
    let floor = checkpoint_floor(&rows, retain);
    for row in &rows {
        if keep_row(row, retain, &keep, floor) {
            continue;
        }
        let key = epoch_state_key(row.epoch, &row.root);
        if !txn.del(&table, key, None).map_err(db)? {
            return Err(corrupt());
        }
    }
    let mut target_bytes = 0u64;
    let mut target_items = 0u64;
    for row in &rows {
        if keep_row(row, retain, &keep, floor) && charged_row(row, retain) {
            target_bytes = target_bytes.saturating_add(row.len);
            target_items = target_items.saturating_add(1);
        }
    }
    settle(budget, txn, target_bytes, target_items)
}

/// One `states` row, without its value.
struct Row {
    epoch: u64,
    root: [u8; 32],
    len: u64,
}

fn hashed<E: EthSpec>(state: &mut BeaconState<E>) -> Result<[u8; 32], Error> {
    state
        .apply_updates()
        .map_err(|err| Error::State(err.to_string()))?;
    Ok(state.tree_hash_root().0)
}

fn compress<E: EthSpec>(state: &BeaconState<E>) -> Result<Vec<u8>, Error> {
    let ssz = state.as_ssz_bytes();
    let compressed = snap::raw::Encoder::new()
        .compress_vec(&ssz)
        .map_err(|err| Error::Snappy(err.to_string()))?;
    drop(ssz);
    Ok(compressed)
}

fn kept_keys(rows: &[Row], retain: &Retain<'_>) -> HashSet<(u64, [u8; 32])> {
    let mut keep = HashSet::new();
    let keep_n = usize::try_from(retain.keep_newest).unwrap_or(usize::MAX);
    for index in ranked_leaf_indices(retain).into_iter().take(KEPT_LEAVES) {
        let leaf = &retain.leaves[index];
        let on_chain: HashSet<(u64, [u8; 32])> = leaf.iter().copied().collect();
        let mut matched: Vec<&Row> = rows
            .iter()
            .filter(|row| {
                row.epoch > retain.finalized_epoch && on_chain.contains(&(row.epoch, row.root))
            })
            .collect();
        matched.sort_unstable_by(|a, b| b.epoch.cmp(&a.epoch).then(b.root.cmp(&a.root)));
        for row in matched.into_iter().take(keep_n) {
            keep.insert((row.epoch, row.root));
        }
    }
    keep
}

fn ranked_leaf_indices(retain: &Retain<'_>) -> Vec<usize> {
    let mut order: Vec<usize> = (0..retain.leaves.len()).collect();
    order.sort_unstable_by(|&left, &right| {
        let tip = |index: usize| {
            retain.leaves[index]
                .iter()
                .map(|(epoch, _)| *epoch)
                .max()
                .unwrap_or(0)
        };
        tip(right).cmp(&tip(left)).then(left.cmp(&right))
    });
    order
}

/// Newest stored epoch at or before the checkpoint block, if any row is that old.
fn checkpoint_floor(rows: &[Row], retain: &Retain<'_>) -> Option<u64> {
    let at_or_before = retain.checkpoint_epoch.min(retain.finalized_epoch);
    rows.iter()
        .map(|row| row.epoch)
        .filter(|epoch| *epoch <= at_or_before)
        .max()
}

fn keep_row(
    row: &Row,
    retain: &Retain<'_>,
    keep: &HashSet<(u64, [u8; 32])>,
    floor: Option<u64>,
) -> bool {
    row.epoch == retain.finalized_epoch
        || floor.is_some_and(|epoch| row.epoch == epoch)
        || keep.contains(&(row.epoch, row.root))
        || is_trusted(row, retain)
}

fn charged_row(row: &Row, retain: &Retain<'_>) -> bool {
    row.epoch > retain.finalized_epoch && !is_trusted(row, retain)
}

fn is_trusted(row: &Row, retain: &Retain<'_>) -> bool {
    retain
        .trusted
        .is_some_and(|(epoch, root)| row.epoch == epoch && row.root == root)
}

fn settle(budget: &Budget, txn: &RwTxn<'_>, bytes: u64, items: u64) -> Result<(), Error> {
    let current = stored(txn, Kind::States)?.unwrap_or_default();
    move_count(budget, txn, current.bytes, bytes, true)?;
    let current = stored(txn, Kind::States)?.unwrap_or_default();
    move_count(budget, txn, current.items, items, false)
}

fn move_count(
    budget: &Budget,
    txn: &RwTxn<'_>,
    have: u64,
    want: u64,
    bytes: bool,
) -> Result<(), Error> {
    if have == want {
        return Ok(());
    }
    let delta = have.abs_diff(want);
    let (byte_delta, item_delta) = if bytes { (delta, 0) } else { (0, delta) };
    if have > want {
        budget.release(txn, Kind::States, byte_delta, item_delta)?;
    } else {
        budget.charge(txn, Kind::States, byte_delta, item_delta)?;
    }
    Ok(())
}

fn len_u64(len: usize) -> u64 {
    u64::try_from(len).expect("a stored length fits in u64")
}

fn db(err: libmdbx::Error) -> Error {
    Error::Store(err.into())
}

fn corrupt() -> Error {
    Error::Store(store_schema::Error::Corrupt { table: STATES })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use libmdbx::WriteFlags;
    use network_config::ChainConfig;
    use ssz::Encode;
    use state_transition::testing::{genesis_state, signed_block};
    use store_schema::budget::stored;
    use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
    use store_schema::keys::{decode_epoch_state_key, epoch_state_key};
    use store_schema::stamp::Stamp;
    use store_schema::tables::STATES;
    use store_schema::txn::{self, Update};
    use store_schema::{blocks, env::WriterEnv};
    use tree_hash::TreeHash;

    use super::*;
    use crate::core::ChainCore;
    use crate::import::store::{EpochSnap, ImportStore};
    use crate::persist::budget::{Branch, Budget, Caps, Kind, Usage};
    use crate::persist::durable::{BaseFiles, Checkpoint, FileSet};
    use crate::persist::verdict_frame::{
        apply_block, bind_anchor_bid, chained, child, clock_at, clock_of, drive_and,
        gloas_at_genesis, produce, restart, Drive, BALANCE, GENESIS_TIME, VALIDATORS,
    };
    use crate::testing::{self, Spec};
    use crate::verify::pubkey_feed::test_state::state_with_builders;
    use consensus_types::primitives::Root;
    use consensus_types::EthSpec;

    #[test]
    fn kept_epochs_match_the_disk_budget() {
        assert_eq!(KEPT_EPOCHS, 3);
    }

    #[test]
    fn first_block_of_an_epoch_is_the_one_that_crosses_it() {
        let spe = 8;
        assert_eq!(opens_epoch(Some(7), 8, spe), Some(1));
        assert_eq!(opens_epoch(Some(8), 9, spe), None);
        assert_eq!(opens_epoch(None, 8, spe), Some(1));
        assert_eq!(opens_epoch(Some(0), 24, spe), Some(3));
        assert_eq!(opens_epoch(Some(0), 0, spe), None);
    }

    #[test]
    fn atomic_with_import() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let schedule = testing::schedule();
        let (_, ssz, root) = testing::gloas_block(40, &[]);
        let mut state = state_at(5);

        let txn = txn::begin(&env).unwrap();
        blocks::put::<Spec>(&txn, &schedule, &ssz).unwrap();
        let _outcome = write(&txn, 5, &mut state, Branch::Canonical, &budget).unwrap();
        drop(txn);
        assert!(stored_block(&env, &root).is_none());
        assert!(state_rows(&env).is_empty());
        let seen = env.begin_ro_txn().unwrap();
        budget.load(&seen).unwrap();
        drop(seen);
        assert_eq!(budget.used(Kind::States), Usage::default());

        let mut state = state_at(5);
        let txn = txn::begin(&env).unwrap();
        let (slot, stored_root) = blocks::put::<Spec>(&txn, &schedule, &ssz).unwrap();
        assert_eq!(stored_root, root);
        let outcome = write(&txn, 5, &mut state, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            state_root,
            bytes,
            charged: true,
        } = outcome
        else {
            panic!("unlimited budget ignored the snapshot");
        };
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(slot, 40);
        assert_eq!(stored_block(&env, &root).as_deref(), Some(ssz.as_slice()));
        let rows = state_rows(&env);
        assert_eq!(rows, vec![(5, state_root, bytes)]);
        let raw = snap::raw::Decoder::new()
            .decompress_vec(&value_at(&env, 5))
            .unwrap();
        assert_eq!(raw, state.as_ssz_bytes());

        let files = FileSet::open(dir.path()).unwrap().0;
        let mut store = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
        let (opening, _, _) = testing::gloas_block(16, &[]);
        let mut post = state_at(2);
        store
            .write_block_with(
                &opening,
                opening.message.tree_hash_root(),
                &[],
                Some(snap_of(&mut post, Some(8), &budget, 0)),
            )
            .unwrap();
        assert!(stored_block(&env, &opening.message.tree_hash_root().0).is_some());
        assert_eq!(epochs_of(&state_rows(&env)), set_of(&[2, 5]));

        let (later, _, _) = testing::gloas_block(17, &[]);
        let mut post = state_at(3);
        store
            .write_block_with(
                &later,
                later.message.tree_hash_root(),
                &[],
                Some(snap_of(&mut post, Some(16), &budget, 0)),
            )
            .unwrap();
        assert!(stored_block(&env, &later.message.tree_hash_root().0).is_some());
        assert_eq!(epochs_of(&state_rows(&env)), set_of(&[2, 5]));

        #[cfg(feature = "test-hooks")]
        {
            let files = FileSet::open(dir.path()).unwrap().0;
            let seen = Arc::clone(&env);
            let account = Arc::clone(&budget);
            let (blocked, _, _) = testing::gloas_block(48, &[]);
            let blocked_root = blocked.message.tree_hash_root().0;
            // The hook runs after the snapshot charge and before the block commit. The mirror
            // is ahead of a new read while that charge is still uncommitted, so a snapshot
            // written in a later transaction never gets here.
            let mut store = ImportStore::new(Arc::clone(&env), files, testing::schedule())
                .unwrap()
                .with_before_commit(move || {
                    let mirror = account.used(Kind::States);
                    let disk = counter(&seen);
                    assert!(
                        mirror.items > disk.items,
                        "snapshot charge is not in the block transaction"
                    );
                    assert!(stored_block(&seen, &blocked_root).is_none());
                    true
                });
            let mut post = state_at(6);
            let error = store
                .write_block_with(
                    &blocked,
                    blocked.message.tree_hash_root(),
                    &[],
                    Some(snap_of(&mut post, Some(8), &budget, 0)),
                )
                .unwrap_err();
            assert!(matches!(error, crate::import::store::StoreError::Stopped));
            assert!(stored_block(&env, &blocked_root).is_none());
            assert!(state_rows(&env).iter().all(|row| row.0 != 6));
            assert_eq!(epochs_of(&state_rows(&env)), set_of(&[2, 5]));
            assert_eq!(budget.used(Kind::States), counter(&env));
        }
    }

    /// A live branch whose newest snapshot is older than the newest 2 stored epochs
    /// keeps that snapshot when finality advances.
    #[test]
    fn a_minority_branch_below_the_top_two_epochs_keeps_its_snapshot() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..=6, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let mut minority = state_at(40);
        let minority = write(&txn, 4, &mut minority, Branch::Side, &budget).unwrap();
        let Outcome::Stored {
            state_root: minority_root,
            charged: true,
            ..
        } = minority
        else {
            panic!("the minority snapshot was refused");
        };
        let canonical = chain_of(&written);
        let minority_chain = vec![(4, minority_root)];
        let leaves = [canonical, minority_chain];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 3,
                checkpoint_epoch: 3,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert!(
            rows.iter().any(|row| row.0 == 4 && row.1 == minority_root),
            "the minority snapshot of epoch 4 is gone: {rows:?}"
        );
        assert!(rows.iter().any(|row| row.0 == 3 && row.1 == written[3].1));
        assert!(rows.iter().any(|row| row.0 == 5 && row.1 == written[5].1));
        assert!(rows.iter().any(|row| row.0 == 6 && row.1 == written[6].1));
        assert!(rows.iter().any(|row| row.0 == 4 && row.1 == written[4].1));
        let charged: Vec<_> = rows.iter().filter(|row| row.0 > 3).copied().collect();
        let bytes = charged.iter().map(|row| row.2).sum();
        assert_eq!(
            counter(&env),
            Usage {
                bytes,
                items: charged.len() as u64
            }
        );
    }

    /// A branch that is not a fork-choice leaf loses its snapshots. The live leaf keeps its own.
    #[test]
    fn a_dead_branch_loses_its_snapshots() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..=5, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let mut dead = state_at(41);
        let dead = write(&txn, 4, &mut dead, Branch::Side, &budget).unwrap();
        let Outcome::Stored {
            state_root: dead_root,
            charged: true,
            ..
        } = dead
        else {
            panic!("the dead-branch snapshot was refused");
        };
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert!(
            rows.iter().all(|row| row.1 != dead_root),
            "the dead branch snapshot stays: {rows:?}"
        );
        assert!(rows.iter().any(|row| row.0 == 4 && row.1 == written[4].1));
        assert!(rows.iter().any(|row| row.0 == 5 && row.1 == written[5].1));
        let charged: Vec<_> = rows.iter().filter(|row| row.0 > 2).copied().collect();
        let bytes = charged.iter().map(|row| row.2).sum();
        assert_eq!(
            counter(&env),
            Usage {
                bytes,
                items: charged.len() as u64
            }
        );
    }

    /// More leaves than [`KEPT_LEAVES`] keep snapshots only for the leaves with the newest tip.
    #[test]
    fn many_leaves_keep_only_the_newest_tips() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let txn = txn::begin(&env).unwrap();
        let mut leaves = Vec::new();
        let mut roots = Vec::new();
        for tip in 1..=(KEPT_LEAVES as u64 + 1) {
            let mut state = state_at(tip + 50);
            let outcome = write(&txn, tip, &mut state, Branch::Side, &budget).unwrap();
            let Outcome::Stored {
                state_root,
                charged: true,
                ..
            } = outcome
            else {
                panic!("leaf {tip} was refused");
            };
            leaves.push(vec![(tip, state_root)]);
            roots.push((tip, state_root));
        }
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 0,
                checkpoint_epoch: 0,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        let oldest = roots[0];
        assert!(
            rows.iter().all(|row| row.1 != oldest.1),
            "the oldest leaf stays: {rows:?}"
        );
        assert_eq!(rows.len(), KEPT_LEAVES);
        for (tip, root) in roots.iter().skip(1) {
            assert!(
                rows.iter().any(|row| row.0 == *tip && row.1 == *root),
                "leaf {tip} is gone"
            );
        }
        let bytes = rows.iter().map(|row| row.2).sum();
        assert_eq!(
            counter(&env),
            Usage {
                bytes,
                items: KEPT_LEAVES as u64
            }
        );
    }

    /// Two leaves share a parent. Each chain has the shared ancestor and its own tip.
    #[test]
    fn leaf_chains_walk_each_tip() {
        let parent = [1u8; 32];
        let left = [2u8; 32];
        let right = [3u8; 32];
        let chains = leaf_chains(
            [
                (parent, [0u8; 32], 8, [11u8; 32]),
                (left, parent, 16, [12u8; 32]),
                (right, parent, 16, [13u8; 32]),
            ],
            8,
            0,
            KEPT_EPOCHS,
        );
        assert_eq!(chains.len(), 2);
        assert!(chains
            .iter()
            .any(|chain| chain == &vec![(2, [12u8; 32]), (1, [11u8; 32])]));
        assert!(chains
            .iter()
            .any(|chain| chain == &vec![(2, [13u8; 32]), (1, [11u8; 32])]));
    }

    /// More leaves than [`KEPT_LEAVES`] produce at most [`KEPT_LEAVES`] chains.
    #[test]
    fn leaf_chains_return_at_most_the_kept_leaves() {
        let mut blocks = Vec::new();
        for tip in 1..=(KEPT_LEAVES as u64 + 3) {
            let root = [u8::try_from(tip).unwrap(); 32];
            blocks.push((root, [0u8; 32], tip * 8, root));
        }
        let chains = leaf_chains(blocks, 8, 0, KEPT_EPOCHS);
        assert_eq!(chains.len(), KEPT_LEAVES);
    }

    /// A walk records only the newest kept snapshots of the leaf.
    #[test]
    fn a_leaf_walk_stops_after_the_kept_snapshots() {
        let mut blocks = Vec::new();
        let mut parent = [0u8; 32];
        for epoch in 1..=6u64 {
            let root = [u8::try_from(epoch).unwrap(); 32];
            blocks.push((root, parent, epoch * 8, root));
            parent = root;
        }
        LEAF_WALKS.store(0, Ordering::Relaxed);
        let chains = leaf_chains(blocks, 8, 0, KEPT_EPOCHS);
        assert_eq!(chains.len(), 1);
        assert!(
            chains[0].len() <= 3,
            "the walk recorded {} blocks",
            chains[0].len()
        );
        assert!(
            LEAF_WALKS.load(Ordering::Relaxed) <= 3,
            "the walk took {} parent steps",
            LEAF_WALKS.load(Ordering::Relaxed)
        );
    }

    /// A walk stops when it reaches `finalized_epoch`.
    #[test]
    fn a_leaf_walk_stops_at_the_finalized_epoch() {
        let mut blocks = Vec::new();
        let mut parent = [0u8; 32];
        for epoch in 1..=6u64 {
            let root = [u8::try_from(epoch).unwrap(); 32];
            blocks.push((root, parent, epoch * 8, root));
            parent = root;
        }
        let chains = leaf_chains(blocks, 8, 4, KEPT_EPOCHS);
        assert_eq!(chains.len(), 1);
        assert!(
            chains[0].iter().all(|(epoch, _)| *epoch > 4),
            "the walk recorded a finalized epoch: {:?}",
            chains[0]
        );
        assert_eq!(chains[0].len(), 2);
    }

    #[test]
    fn retention() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..5, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        // The rows above were committed. Prune them in the transaction that records finality.
        for (epoch, root) in written.iter().map(|(epoch, root, _)| (*epoch, *root)) {
            let mut state = state_at(epoch);
            match write(&txn, epoch, &mut state, Branch::Canonical, &budget).unwrap() {
                Outcome::Stored {
                    state_root,
                    charged: false,
                    ..
                } => assert_eq!(state_root, root),
                other => panic!("re-write charged or ignored: {other:?}"),
            }
        }
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let kept: Vec<_> = written
            .iter()
            .filter(|row| row.0 >= 2)
            .map(|row| (row.0, row.1, row.2))
            .collect();
        assert_eq!(state_rows(&env), kept);
        assert_eq!(epochs_of(&kept), set_of(&[2, 3, 4]));
        assert_eq!(kept.len(), 3);
        // The finalized epoch stays stored and leaves the counter.
        let bytes = kept.iter().filter(|row| row.0 > 2).map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 2 });

        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..5, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let mut side = state_at(11);
        let side = write(&txn, 1, &mut side, Branch::Side, &budget).unwrap();
        let Outcome::Stored {
            state_root: side_root,
            charged: true,
            ..
        } = side
        else {
            panic!("side snapshot was refused");
        };
        let mut extra = state_at(40);
        let extra = write(&txn, 4, &mut extra, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            state_root: extra_root,
            bytes: extra_bytes,
            charged: true,
        } = extra
        else {
            panic!("second head of epoch 4 was refused");
        };
        let mut trusted_state = state_at(99);
        let trusted = write(&txn, 0, &mut trusted_state, Branch::Finalized, &budget).unwrap();
        let Outcome::Stored {
            state_root: trusted_root,
            charged: false,
            ..
        } = trusted
        else {
            panic!("trusted snapshot was refused");
        };
        assert_ne!(trusted_root, written[0].1);
        let canonical = chain_of(&written);
        let extra_chain = {
            let mut chain = chain_of(&written);
            chain.pop();
            chain.push((4, extra_root));
            chain
        };
        let leaves = [canonical, extra_chain];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: Some((0, trusted_root)),
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[0, 2, 3, 4]));
        assert_eq!(
            rows.iter()
                .filter(|row| row.0 == 0)
                .collect::<Vec<_>>()
                .len(),
            1
        );
        assert!(rows.iter().any(|row| row.0 == 0 && row.1 == trusted_root));
        assert!(rows.iter().all(|row| row.1 != written[0].1));
        assert!(rows.iter().all(|row| row.1 != side_root));
        assert_eq!(rows.iter().filter(|row| row.0 == 4).count(), 2);
        assert!(rows.iter().any(|row| row.1 == extra_root));
        // Epoch 2 stays stored and is no longer charged. Epochs 3 and 4 (two heads) are.
        let bytes = written
            .iter()
            .filter(|row| row.0 > 2)
            .map(|row| row.2)
            .sum::<u64>()
            + extra_bytes;
        assert_eq!(counter(&env), Usage { bytes, items: 3 });
    }

    /// Epoch 2 is finalized, but its boundary slot was missed: the checkpoint block is in epoch 1,
    /// and the epoch-2 row is a later unfinalized block. Prune keeps epoch 1.
    #[test]
    fn missed_boundary_keeps_the_checkpoint_block() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, 0..=4, Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 1,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[1, 2, 3, 4]));
        assert!(rows.iter().any(|row| row.0 == 1 && row.1 == written[1].1));
        let bytes = rows.iter().filter(|row| row.0 > 2).map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 2 });
    }

    /// Epoch 2 is finalized and has no imported block, so it has no snapshot. The checkpoint
    /// block is the last block of epoch 1, and that snapshot stays.
    #[test]
    fn empty_finalized_epoch_keeps_the_checkpoint_block() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let written = write_epochs(&env, &budget, [0, 1, 3, 4].into_iter(), Branch::Canonical);
        let txn = txn::begin(&env).unwrap();
        let leaves = [chain_of(&written)];
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 1,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
                leaves: &leaves,
            },
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[1, 3, 4]));
        assert!(rows.iter().any(|row| row.0 == 1 && row.1 == written[1].1));
        let bytes = rows.iter().filter(|row| row.0 > 2).map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 2 });
    }

    /// Finality stays at epoch 0. Each stored snapshot still prunes the leaf to its newest 3.
    #[test]
    fn a_stall_prunes_to_the_newest_two_snapshots_of_the_leaf() {
        let (dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let files = FileSet::open(dir.path()).unwrap().0;
        let mut store = ImportStore::new(Arc::clone(&env), files, testing::schedule()).unwrap();
        let mut chain = Vec::new();
        for epoch in 1..=4u64 {
            let slot = epoch * Spec::slots_per_epoch();
            let (block, _, _) = testing::gloas_block(slot, &[]);
            let mut post = state_at(epoch);
            let state_root = hashed(&mut post).unwrap();
            chain.push((epoch, state_root));
            store
                .write_block_with(
                    &block,
                    block.message.tree_hash_root(),
                    &[],
                    Some(EpochSnap {
                        state: &mut post,
                        parent_slot: Some(slot - Spec::slots_per_epoch()),
                        slots_per_epoch: Spec::slots_per_epoch(),
                        branch: Branch::Canonical,
                        budget: &budget,
                        finalized_epoch: 0,
                        checkpoint_epoch: 0,
                        fc: None,
                        trusted: None,
                        envelopes: None,
                        leaves: vec![chain.clone()],
                    }),
                )
                .unwrap();
        }
        let rows = state_rows(&env);
        assert_eq!(epochs_of(&rows), set_of(&[2, 3, 4]));
        let bytes = rows.iter().map(|row| row.2).sum();
        assert_eq!(counter(&env), Usage { bytes, items: 3 });
    }

    #[test]
    fn budget_refuses_new_branch() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let mut canonical = state_at(1);
        let mut side = state_at(2);
        let mut later = state_at(3);
        super::hashed(&mut canonical).unwrap();
        super::hashed(&mut side).unwrap();
        super::hashed(&mut later).unwrap();
        let first_len = super::len_u64(super::compress(&canonical).unwrap().len());
        let later_len = super::len_u64(super::compress(&later).unwrap().len());
        assert!(first_len > 0 && later_len > 0);
        let mut caps = Caps::unlimited();
        caps.aggregate = first_len;
        caps.bytes[Kind::States as usize] = Some(first_len);
        let extra = later_len.saturating_mul(100).div_ceil(first_len);
        caps.headroom_percent = extra.max(100);
        assert!(first_len + later_len <= caps.canonical_limit());
        let budget = Budget::new(caps);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        budget.on_transition(Box::new(move |reached, kind, branch| {
            log.lock().unwrap().push((reached, kind, branch));
        }));

        let txn = txn::begin(&env).unwrap();
        let first = write(&txn, 1, &mut canonical, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            charged: true,
            bytes,
            ..
        } = first
        else {
            panic!("the first snapshot was refused");
        };
        assert_eq!(bytes, first_len);
        let again = write(&txn, 1, &mut canonical, Branch::Canonical, &budget).unwrap();
        assert!(matches!(again, Outcome::Stored { charged: false, .. }));
        assert_eq!(
            stored(&txn, Kind::States).unwrap(),
            Some(Usage {
                bytes: first_len,
                items: 1
            })
        );
        txn::commit(txn, Update::Carry).unwrap();
        assert!(!budget.reached());
        assert!(seen.lock().unwrap().is_empty());

        let schedule = testing::schedule();
        let (_, ssz, block_root) = testing::gloas_block(16, &[]);
        let txn = txn::begin(&env).unwrap();
        blocks::put::<Spec>(&txn, &schedule, &ssz).unwrap();
        let refused = write(&txn, 2, &mut side, Branch::Side, &budget).unwrap();
        assert!(matches!(refused, Outcome::Ignored { .. }));
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(
            stored_block(&env, &block_root).as_deref(),
            Some(ssz.as_slice())
        );
        assert!(!state_rows(&env).iter().any(|row| row.0 == 2));
        assert_eq!(budget.refusals(Kind::States, Branch::Side), 1);
        assert_eq!(budget.refusals(Kind::States, Branch::Canonical), 0);
        assert!(budget.reached());
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[(true, Kind::States, Branch::Side)]
        );
        assert_eq!(
            counter(&env),
            Usage {
                bytes: first_len,
                items: 1
            }
        );

        let txn = txn::begin(&env).unwrap();
        let admitted = write(&txn, 3, &mut later, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            charged: true,
            bytes: later_bytes,
            ..
        } = admitted
        else {
            panic!("canonical snapshot was refused inside headroom");
        };
        assert_eq!(later_bytes, later_len);
        txn::commit(txn, Update::Carry).unwrap();
        assert!(state_rows(&env).iter().any(|row| row.0 == 3));
        assert_eq!(
            counter(&env),
            Usage {
                bytes: first_len + later_len,
                items: 2
            }
        );
        assert!(counter(&env).bytes > caps.aggregate);
        assert_eq!(budget.refusals(Kind::States, Branch::Canonical), 0);
    }

    #[test]
    fn a_stored_state_decodes_to_its_key() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let written = write_epochs(
            &env,
            &Budget::new(Caps::unlimited()),
            1..4,
            Branch::Canonical,
        );
        for (epoch, root, _) in written {
            let state = decode::<Spec>(&root, &value_at(&env, epoch)).unwrap();
            assert_eq!(state.genesis_time, epoch);
            let again = BeaconState::<Spec>::from_ssz_bytes(&state.as_ssz_bytes()).unwrap();
            assert_eq!(again.tree_hash_root().0, root);
        }
    }

    #[test]
    fn a_corrupt_row_is_refused() {
        let mut state = state_at(1);
        let root = hashed(&mut state).unwrap();
        let value = compress(&state).unwrap();
        assert!(decode::<Spec>(&root, &value).is_ok());

        let other = [7u8; 32];
        assert_eq!(
            decode::<Spec>(&other, &value).err(),
            Some(DecodeError::Root {
                computed: root,
                stored: other
            })
        );
        let ssz = state.as_ssz_bytes();
        let short = snap::raw::Encoder::new()
            .compress_vec(&ssz[..ssz.len() - 1])
            .unwrap();
        assert!(matches!(
            decode::<Spec>(&root, &short),
            Err(DecodeError::Ssz(_))
        ));
        assert!(matches!(
            decode::<Spec>(&root, &value[..value.len() - 1]),
            Err(DecodeError::Snappy(_))
        ));
        assert!(matches!(
            decode::<Spec>(&root, &[]),
            Err(DecodeError::Snappy(_))
        ));
    }

    /// The densest snappy block passes the length check. One byte more than a value can hold does
    /// not, and neither does the 4 GiB that 5 bytes can declare.
    #[test]
    fn the_declared_length_is_bounded_by_the_compressed_length() {
        let zeros = snap::raw::Encoder::new()
            .compress_vec(&vec![0u8; 1 << 20])
            .unwrap();
        assert!((1 << 20) / zeros.len() >= 20, "{}", zeros.len());
        assert!(matches!(
            decode::<Spec>(&[0; 32], &zeros),
            Err(DecodeError::Ssz(_) | DecodeError::Root { .. })
        ));

        let huge = [0xff, 0xff, 0xff, 0xff, 0x0f];
        assert_eq!(
            decode::<Spec>(&[0; 32], &huge).unwrap_err(),
            DecodeError::TooLong {
                declared: u32::MAX as usize,
                limit: 5 * MAX_SNAPPY_RATIO
            }
        );
        // One varint byte: 23 from one byte, then 22.
        assert_eq!(
            decode::<Spec>(&[0; 32], &[23]).unwrap_err(),
            DecodeError::TooLong {
                declared: 23,
                limit: 22
            }
        );
        assert!(matches!(
            decode::<Spec>(&[0; 32], &[22]),
            Err(DecodeError::Snappy(_))
        ));
    }

    #[test]
    fn stored_hash_follows_apply_updates() {
        let (_dir, env) = open_stamped(MIN_MAX_SIZE);
        let budget = Budget::new(Caps::unlimited());
        let mut state = state_at(1);
        {
            let pending = state.clone();
            let panicked = catch_unwind(AssertUnwindSafe(|| {
                let _ = pending.tree_hash_root();
            }))
            .is_err();
            assert!(panicked, "the fixture has no pending milhouse update");
        }
        let mut twin = state.clone();
        twin.apply_updates().unwrap();
        let expected = twin.tree_hash_root().0;
        let txn = txn::begin(&env).unwrap();
        let outcome = write(&txn, 1, &mut state, Branch::Canonical, &budget).unwrap();
        let Outcome::Stored {
            state_root, bytes, ..
        } = outcome
        else {
            panic!("snapshot was refused");
        };
        assert_eq!(state_root, expected);
        assert_eq!(state.tree_hash_root().0, expected);
        txn::commit(txn, Update::Carry).unwrap();
        assert_eq!(state_rows(&env), vec![(1, expected, bytes)]);
    }

    /// A kill at a random slot, before or after the commit of the next import, over random empty
    /// slots. The restart has the head, and the head state, of the last committed import.
    #[test]
    fn replay_to_head() {
        let (mut cuts, mut early, mut empty_boundaries) = (0, 0, 0);
        for seed in 1..=24u64 {
            let mut rng = Lcg(seed);
            let last = 1 + rng.below(26);
            let mut slots: Vec<u64> = (1..=last)
                .filter(|slot| *slot == last || rng.below(4) != 0)
                .collect();
            // The checkpoint block of epoch 1, and the first block of epoch 2 finalizes it. Half of
            // the time slot 8 is empty, so that block is of epoch 0.
            if rng.below(2) == 0 && last != 8 {
                slots.retain(|slot| *slot != 8);
            }
            let finalize = slots
                .iter()
                .find(|slot| **slot >= 16)
                .zip(slots.iter().rfind(|slot| **slot <= 8))
                .map(|(after, at)| (*after, *at));
            empty_boundaries += u64::from(finalize.is_some_and(|(_, at)| at < 8));
            early += u64::from(last < 8);
            let cut_next = cfg!(feature = "test-hooks") && rng.below(2) == 0;
            cuts += u64::from(cut_next);
            let mut at_kill = None;
            let chain = drive_and(
                Drive {
                    slots: &slots,
                    skip_last: !cut_next,
                    optimistic: false,
                    chain: true,
                    finalize,
                },
                |core, millis, _| {
                    at_kill = Some(head_state(core));
                    if cut_next {
                        let config = clock_at(millis, last + 1);
                        let (block, post) = child(core, last + 1, last, &config);
                        core.fail_before_commit(|| true);
                        core.import_prepared_for_test(&block, &post, last, None)
                            .unwrap_err();
                    }
                },
            );
            let restored = restart(&chain);
            assert_eq!(
                Some(head_state(&restored)),
                at_kill,
                "seed {seed}, slots {slots:?}, cut_next {cut_next}"
            );
            let stats = restored.restore_stats();
            let newest = (last / Spec::slots_per_epoch()).checked_sub(1);
            assert_eq!(stats.snapshot_epoch, newest, "seed {seed}");
            let state = restored.fork_choice_store().anchor_root();
            assert!(restored.fork_choice_store().block_state(state).is_some());
            assert_eq!(stats.replayed_to_slot, Some(last), "seed {seed}");
            assert_eq!(stats.fallbacks, 0, "seed {seed}");
        }
        assert!(
            !cfg!(feature = "test-hooks") || (1..24).contains(&cuts),
            "{cuts} of 24 kills cut an import"
        );
        assert!(
            early > 0 && empty_boundaries > 0,
            "{early} early, {empty_boundaries} empty"
        );
    }

    /// The flipped byte leaves a row that decompresses and decodes, so only its root shows it.
    #[test]
    fn corrupt_falls_back() {
        let slots: Vec<u64> = (1..=20).collect();
        let mut live = None;
        let chain = drive_and(chained(&slots, true, None), |core, _, _| {
            live = Some(head_state(core));
        });
        let intact = restart(&chain).restore_stats();
        assert_eq!(intact.snapshot_epoch, Some(1));
        assert_eq!((intact.fallbacks, intact.corrupt_states), (0, 0));
        flip_a_quiet_byte(&chain.env, 2);

        let restored = restart(&chain);
        let stats = restored.restore_stats();
        assert_eq!(stats.snapshot_epoch, Some(0));
        assert_eq!((stats.fallbacks, stats.corrupt_states), (1, 1));
        assert_eq!(stats.replayed_from_slot, Some(9));
        assert_eq!(stats.replayed_to_slot, Some(20));
        assert_eq!(Some(head_state(&restored)), live);
    }

    /// A large row with a flipped header: the length is refused before any allocation.
    #[test]
    fn a_large_row_cannot_declare_gigabytes() {
        let mut row = vec![0; 200 << 20];
        row[..5].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]);
        assert_eq!(
            decode::<Spec>(&[0; 32], &row).unwrap_err(),
            DecodeError::TooLong {
                declared: u32::MAX as usize,
                limit: MAX_STATE_BYTES
            }
        );
    }

    /// One put of an incompressible buffer the size of a Hoodi state.
    ///
    /// A zero-filled buffer compresses to almost nothing and understates the write. Run once:
    /// `cargo nextest run --locked -p cl-chain --all-features --run-ignored ignored-only hoodi_size_value_put_time --no-capture`
    #[test]
    #[ignore = "allocates 234_500_681 bytes and writes the compressed value once"]
    fn hoodi_size_value_put_time() {
        const UNCOMPRESSED: usize = 234_500_681;
        let mut src = vec![0u8; UNCOMPRESSED];
        let mut x = 0x1234_5678_9abc_def0u64;
        for chunk in src.chunks_mut(8) {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            chunk.copy_from_slice(&x.to_le_bytes()[..chunk.len()]);
        }
        let compressed = snap::raw::Encoder::new().compress_vec(&src).unwrap();
        assert!(compressed.len() > UNCOMPRESSED / 2);
        let uncompressed = src.len();
        drop(src);
        let (_dir, env) = open_stamped(WriterOptions::default().max_size);
        let txn = txn::begin(&env).unwrap();
        let table = txn.open_table(Some(STATES)).unwrap();
        let key = epoch_state_key(1, &[0xab; 32]);
        let started = Instant::now();
        txn.put(&table, key, &compressed, WriteFlags::UPSERT)
            .unwrap();
        let put_us = started.elapsed().as_micros();
        let started = Instant::now();
        txn::commit(txn, Update::Carry).unwrap();
        let commit_us = started.elapsed().as_micros();
        println!(
            "hoodi_size_value_put_time uncompressed={uncompressed} compressed={} put_us={put_us} commit_us={commit_us}",
            compressed.len()
        );
    }

    /// Times 100 imports on the minimal preset with snapshot writes on.
    ///
    /// The [5.28] config uses this preset. A slot lasts 6 s. An epoch has 8 slots.
    /// The test builds each block before the timer starts.
    /// The timed window runs one state transition of that block and hashes the post-state.
    /// Then the import writes the block.
    /// The first block of an epoch also writes that epoch's post-state.
    /// Signature checks of cl-verify stay outside this path.
    /// Run once:
    /// `cargo nextest run --locked -p cl-chain --all-features --release --run-ignored ignored-only import_p99_with_snapshot_writes --no-capture`
    #[test]
    #[ignore = "times 100 imports with snapshot writes; records p99 for #1539"]
    fn import_p99_with_snapshot_writes() {
        const SLOTS: u64 = 100;
        let yaml = fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testing/replay/config.yaml"),
        )
        .expect("the replay config file");
        let config = ChainConfig::from_devnet_yaml(&yaml).expect("the minimal 6 s config");
        assert_eq!(
            config.preset_base(),
            "minimal",
            "the preset must be minimal"
        );
        assert_eq!(
            config.slot_duration_ms(),
            6_000,
            "a slot must last 6 s, as on the [5.28] config"
        );
        assert_eq!(
            Spec::slots_per_epoch(),
            8,
            "an epoch must have 8 slots, as on the [5.28] config"
        );
        let schedule = gloas_at_genesis(&config);
        let mut state = genesis_state::<Spec>(&[BALANCE; VALIDATORS]);
        state.genesis_time = GENESIS_TIME;
        let mut anchor = signed_block::<Spec>(0, 0);
        bind_anchor_bid(&mut anchor, &mut state, true);
        anchor.message.state_root = state_transition::state_root(&mut state).expect("anchor root");
        let anchor_state = state.clone();
        let anchor_root = anchor.message.tree_hash_root();

        let dir = tempfile::tempdir().unwrap();
        let env = Arc::new(
            open_writer(
                &dir.path().join("env"),
                WriterOptions {
                    max_size: MIN_MAX_SIZE,
                },
            )
            .unwrap(),
        );
        let txn = txn::begin(&env).unwrap();
        let (slot, root) =
            store_schema::blocks::put::<Spec>(&txn, &schedule, &anchor.as_ssz_bytes()).unwrap();
        txn::commit(
            txn,
            Update::New(Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            }),
        )
        .unwrap();
        let mut files = FileSet::open(dir.path()).unwrap().0;
        files
            .install_anchor(
                Checkpoint {
                    root: anchor_root.0,
                    epoch: 0,
                },
                &BaseFiles {
                    block: &anchor.as_ssz_bytes(),
                    state: &anchor_state.as_ssz_bytes(),
                    envelope: None,
                },
            )
            .unwrap();
        let imports = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
        let genesis_ms = GENESIS_TIME.saturating_mul(1000);
        let slot_ms = config.slot_duration_ms();
        let millis = Arc::new(AtomicU64::new(genesis_ms));
        let clock = clock_of(Arc::clone(&millis));
        let budget = Arc::new(Budget::new(Caps::unlimited()));
        let mut core = ChainCore::from_anchor(anchor_state.clone(), anchor.clone(), config.clone())
            .expect("anchor")
            .with_clock(clock)
            .with_import_store(imports)
            .with_disk_budget(Arc::clone(&budget));
        core.mark_anchor_payload_for_test();

        let mut parent_slot = 0u64;
        let mut previous = anchor
            .message
            .body
            .signed_execution_payload_bid
            .message
            .block_hash;
        let mut post = anchor_state;
        let mut all_us = Vec::with_capacity(SLOTS as usize);
        let mut epoch_us = Vec::new();
        for slot in 1..=SLOTS {
            millis.store(genesis_ms + slot * slot_ms, Ordering::Relaxed);
            let (block, _) = produce(&post, slot, &config, previous, false);
            let started = Instant::now();
            let next = apply_block(&post, &block, &config);
            assert_eq!(
                next.slot, slot,
                "the timed transition must advance the state to the block slot"
            );
            core.import_prepared_for_test(&block, &next, parent_slot, None)
                .unwrap_or_else(|err| panic!("slot {slot}: {err}"));
            let elapsed = started.elapsed().as_micros();
            all_us.push(elapsed);
            if opens_epoch(Some(parent_slot), slot, Spec::slots_per_epoch()).is_some() {
                epoch_us.push(elapsed);
            }
            core.note_payload_for_test(block.message.tree_hash_root(), false)
                .unwrap_or_else(|err| panic!("verdict {slot}: {err}"));
            previous = block
                .message
                .body
                .signed_execution_payload_bid
                .message
                .block_hash;
            parent_slot = slot;
            post = next;
        }

        let rows = state_rows(&env);
        assert!(
            !rows.is_empty(),
            "the import must store at least one states row"
        );
        let last_epoch = SLOTS / Spec::slots_per_epoch();
        assert!(
            rows.iter().any(|row| row.0 == last_epoch),
            "the last epoch snapshot must stay in the states table"
        );

        all_us.sort_unstable();
        epoch_us.sort_unstable();
        println!(
            "import_p99_with_snapshot_writes slots={SLOTS} samples={} p50_us={} p95_us={} p99_us={} max_us={} epoch_open_samples={} epoch_open_p99_us={} states_rows={}",
            all_us.len(),
            nearest_rank(&all_us, 50),
            nearest_rank(&all_us, 95),
            nearest_rank(&all_us, 99),
            all_us.last().copied().unwrap_or(0),
            epoch_us.len(),
            nearest_rank(&epoch_us, 99),
            rows.len()
        );
    }

    /// Nearest-rank percentile of a sorted sample. `p` is in 1..=100.
    fn nearest_rank(sorted: &[u128], p: u64) -> u128 {
        if sorted.is_empty() {
            return 0;
        }
        let rank = (p as usize * sorted.len()).div_ceil(100).max(1);
        sorted[rank.min(sorted.len()) - 1]
    }

    /// Knuth's 64-bit LCG: the runs of a seed are the same on each host.
    struct Lcg(u64);

    impl Lcg {
        fn below(&mut self, limit: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % limit
        }
    }

    /// The head block and the root of its state, hashed from its SSZ so no cached hash counts.
    fn head_state(core: &ChainCore<Spec>) -> (Root, Root) {
        let store = core.fork_choice_store();
        let head = fork_choice::get_head(store).unwrap().root;
        let state = store.block_state(head).expect("the head has a state");
        let state = BeaconState::<Spec>::from_ssz_bytes(&state.as_ssz_bytes()).unwrap();
        assert_eq!(
            state.tree_hash_root(),
            store.block(head).unwrap().state_root
        );
        (head, state.tree_hash_root())
    }

    /// Flips the first byte of the epoch's row that still decompresses to a state.
    fn flip_a_quiet_byte(env: &WriterEnv, epoch: u64) {
        let mut value = value_at(env, epoch);
        let quiet = (8..value.len())
            .find(|at| {
                value[*at] ^= 1;
                let decodes = snap::raw::Decoder::new()
                    .decompress_vec(&value)
                    .is_ok_and(|raw| BeaconState::<Spec>::from_ssz_bytes(&raw).is_ok());
                value[*at] ^= 1;
                decodes
            })
            .expect("a byte that only the root covers");
        value[quiet] ^= 1;
        put_value(env, epoch, &value);
    }

    /// Replaces the value of the one row of `epoch`.
    fn put_value(env: &WriterEnv, epoch: u64, value: &[u8]) {
        let root = state_rows(env)
            .into_iter()
            .find(|row| row.0 == epoch)
            .expect("a row")
            .1;
        let txn = txn::begin(env).unwrap();
        let table = txn.open_table(Some(STATES)).unwrap();
        txn.put(
            &table,
            epoch_state_key(epoch, &root),
            value,
            WriteFlags::UPSERT,
        )
        .unwrap();
        txn::commit(txn, Update::Carry).unwrap();
    }

    fn state_at(mark: u64) -> BeaconState<Spec> {
        let mut state = state_with_builders::<Spec>(&[1]);
        state.genesis_time = mark;
        state.slot = mark.saturating_mul(8);
        let byte = u8::try_from(mark).unwrap_or(1).max(1);
        *state.block_roots.get_mut(0).unwrap() = Root::repeat_byte(byte);
        state
    }

    fn snap_of<'a>(
        state: &'a mut BeaconState<Spec>,
        parent_slot: Option<u64>,
        budget: &'a Budget,
        finalized_epoch: u64,
    ) -> EpochSnap<'a, Spec> {
        EpochSnap {
            state,
            parent_slot,
            slots_per_epoch: Spec::slots_per_epoch(),
            branch: Branch::Canonical,
            budget,
            finalized_epoch,
            checkpoint_epoch: finalized_epoch,
            fc: None,
            trusted: None,
            envelopes: None,
            leaves: Vec::new(),
        }
    }

    fn open_stamped(max_size: usize) -> (tempfile::TempDir, Arc<WriterEnv>) {
        let dir = tempfile::tempdir().unwrap();
        let env =
            Arc::new(open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap());
        let (_, ssz, _) = testing::gloas_block(8, &[]);
        let txn = txn::begin(&env).unwrap();
        let (slot, root) = blocks::put::<Spec>(&txn, &testing::schedule(), &ssz).unwrap();
        txn::commit(
            txn,
            Update::New(Stamp {
                head_seq: 1,
                head_root: root,
                head_slot: slot,
                finalized_root: root,
                finalized_slot: slot,
            }),
        )
        .unwrap();
        (dir, env)
    }

    fn write_epochs(
        env: &WriterEnv,
        budget: &Budget,
        epochs: impl Iterator<Item = u64>,
        branch: Branch,
    ) -> Vec<(u64, [u8; 32], u64)> {
        let mut written = Vec::new();
        let txn = txn::begin(env).unwrap();
        for epoch in epochs {
            let mut state = state_at(epoch);
            let outcome = write(&txn, epoch, &mut state, branch, budget).unwrap();
            let Outcome::Stored {
                state_root,
                bytes,
                charged: true,
            } = outcome
            else {
                panic!("epoch {epoch} was not stored");
            };
            written.push((epoch, state_root, bytes));
        }
        txn::commit(txn, Update::Carry).unwrap();
        written
    }

    fn stored_block(env: &WriterEnv, root: &[u8; 32]) -> Option<Vec<u8>> {
        let txn = env.begin_ro_txn().unwrap();
        blocks::stored(&txn, root)
            .unwrap()
            .map(|block| block.ssz.to_vec())
    }

    fn state_rows(env: &WriterEnv) -> Vec<(u64, [u8; 32], u64)> {
        let txn = env.begin_ro_txn().unwrap();
        let table = txn.open_table(Some(STATES)).unwrap();
        let mut rows = Vec::new();
        for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
            let (key, value) = row.unwrap();
            let (epoch, root) = decode_epoch_state_key(&key).unwrap();
            rows.push((epoch, root, len_u64(value.len())));
        }
        rows.sort_unstable();
        rows
    }

    fn value_at(env: &WriterEnv, epoch: u64) -> Vec<u8> {
        let rows = {
            let txn = env.begin_ro_txn().unwrap();
            let table = txn.open_table(Some(STATES)).unwrap();
            let mut values = Vec::new();
            for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
                let (key, value) = row.unwrap();
                if decode_epoch_state_key(&key).unwrap().0 == epoch {
                    values.push(value);
                }
            }
            values
        };
        assert_eq!(rows.len(), 1);
        rows.into_iter().next().unwrap()
    }

    fn chain_of(written: &[(u64, [u8; 32], u64)]) -> Vec<(u64, [u8; 32])> {
        written.iter().map(|row| (row.0, row.1)).collect()
    }

    fn epochs_of(rows: &[(u64, [u8; 32], u64)]) -> BTreeSet<u64> {
        rows.iter().map(|row| row.0).collect()
    }

    fn set_of(epochs: &[u64]) -> BTreeSet<u64> {
        epochs.iter().copied().collect()
    }

    fn counter(env: &WriterEnv) -> Usage {
        let txn = env.begin_ro_txn().unwrap();
        stored(&txn, Kind::States).unwrap().unwrap_or_default()
    }
}
