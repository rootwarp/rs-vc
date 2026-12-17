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
//! to [`prune`]: the import store runs it in the same transaction when the fork-choice finalized
//! epoch moves. The trusted checkpoint is a key [`prune`] refuses to delete. The import
//! passes the fork-choice anchor state, so a later finality does not drop it. The durable
//! anchor file is untouched.

use std::collections::HashSet;

use libmdbx::WriteFlags;
use ssz::Encode;
use store_schema::keys::{decode_epoch_state_key, epoch_state_key};
use store_schema::tables::STATES;
use store_schema::txn::RwTxn;
use tree_hash::TreeHash;

use crate::persist::budget::{stored, Branch, Budget, Kind};
use consensus_types::gloas::BeaconState;
use consensus_types::EthSpec;

/// How many epochs above finality a prune keeps, besides the finalized epoch itself.
///
/// Equal to [`crate::persist::budget::DiskBudget::states_kept_per_epoch`]. Every row of a kept
/// epoch stays, so two branch heads in one of those epochs both stay.
pub const KEPT_EPOCHS: u64 = 2;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retain {
    /// Epoch of the finalized checkpoint. Every row of this epoch stays.
    pub finalized_epoch: u64,
    /// Epoch of the block that checkpoint's root names.
    ///
    /// It is below [`Self::finalized_epoch`] when that epoch's boundary slot, or the whole
    /// epoch, is empty. [`prune`] keeps the newest stored epoch at or before this one, which is
    /// the snapshot at or before the finalized block.
    pub checkpoint_epoch: u64,
    /// How many distinct epochs strictly above [`Self::finalized_epoch`] stay, newest first.
    pub keep_newest: u64,
    /// An older key that stays even when its epoch would be deleted. `(epoch, state_root)`.
    pub trusted: Option<(u64, [u8; 32])>,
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

/// Deletes `states` rows outside [`Retain`], then sets the states counter to the compressed
/// bytes and the count of the kept rows that are still charged.
///
/// A charged row is one above `finalized_epoch` that is not the trusted key. Finalized rows, the
/// snapshot at or before the checkpoint block, and the trusted key stay stored and leave the
/// counter. Rows are not deleted while the cursor is open. The value bytes are dropped as each
/// key is read.
///
/// # Errors
///
/// A key is not an [`epoch_state_key`], or the env failed.
pub fn prune(txn: &RwTxn<'_>, budget: &Budget, retain: &Retain) -> Result<(), Error> {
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
    let keep_above = newest_above(&rows, retain);
    let floor = checkpoint_floor(&rows, retain);
    for row in &rows {
        if keep_row(row, retain, &keep_above, floor) {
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
        if keep_row(row, retain, &keep_above, floor) && charged_row(row, retain) {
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

fn newest_above(rows: &[Row], retain: &Retain) -> HashSet<u64> {
    let mut epochs: Vec<u64> = rows
        .iter()
        .filter(|row| row.epoch > retain.finalized_epoch)
        .map(|row| row.epoch)
        .collect();
    epochs.sort_unstable();
    epochs.dedup();
    let keep = usize::try_from(retain.keep_newest).unwrap_or(usize::MAX);
    epochs.into_iter().rev().take(keep).collect()
}

/// Newest stored epoch at or before the checkpoint block, if any row is that old.
fn checkpoint_floor(rows: &[Row], retain: &Retain) -> Option<u64> {
    let at_or_before = retain.checkpoint_epoch.min(retain.finalized_epoch);
    rows.iter()
        .map(|row| row.epoch)
        .filter(|epoch| *epoch <= at_or_before)
        .max()
}

fn keep_row(row: &Row, retain: &Retain, above: &HashSet<u64>, floor: Option<u64>) -> bool {
    row.epoch == retain.finalized_epoch
        || floor.is_some_and(|epoch| row.epoch == epoch)
        || above.contains(&row.epoch)
        || is_trusted(row, retain)
}

fn charged_row(row: &Row, retain: &Retain) -> bool {
    row.epoch > retain.finalized_epoch && !is_trusted(row, retain)
}

fn is_trusted(row: &Row, retain: &Retain) -> bool {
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
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use libmdbx::WriteFlags;
    use ssz::Encode;
    use store_schema::budget::stored;
    use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
    use store_schema::keys::{decode_epoch_state_key, epoch_state_key};
    use store_schema::stamp::Stamp;
    use store_schema::tables::STATES;
    use store_schema::txn::{self, Update};
    use store_schema::{blocks, env::WriterEnv};
    use tree_hash::TreeHash;

    use super::*;
    use crate::import::store::{EpochSnap, ImportStore};
    use crate::persist::budget::{Branch, Budget, Caps, DiskBudget, Kind, Usage};
    use crate::persist::durable::FileSet;
    use crate::testing::{self, Spec};
    use crate::verify::pubkey_feed::test_state::state_with_builders;
    use consensus_types::primitives::Root;
    use consensus_types::EthSpec;

    #[test]
    fn kept_epochs_match_the_disk_budget() {
        assert_eq!(KEPT_EPOCHS, 2);
        assert_eq!(KEPT_EPOCHS, DiskBudget::default().states_kept_per_epoch);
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
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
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
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 2,
                keep_newest: KEPT_EPOCHS,
                trusted: Some((0, trusted_root)),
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
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 1,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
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
        prune(
            &txn,
            &budget,
            &Retain {
                finalized_epoch: 2,
                checkpoint_epoch: 1,
                keep_newest: KEPT_EPOCHS,
                trusted: None,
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
