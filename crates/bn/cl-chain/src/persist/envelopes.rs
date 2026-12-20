//! The execution payload envelopes of the imports, in the MDBX `envelopes` table.
//!
//! [`write()`] stores one after the EL's verdict, before the payload counts for the head and before
//! its frame in `import.log`. So a row with no frame is a payload that the core did not import: the
//! envelope comes again and the same row is written over itself.
//!
//! **The budget.** A row above finality is charged to [`Kind::Envelopes`]. The budget can refuse it.
//! The payload is then imported without its row, as a block is without its state snapshot: the node
//! must follow the chain. What serves the envelopes of a chain must stop there.
//!
//! **A full map.** The caller treats it as a refusal of the budget, and counts it in
//! [`EnvelopeMetrics`]: the node must not lose its payloads because an old row has no room.
//!
//! **The prune** ([`prune`]). Each import transaction deletes some of the rows that the finalized
//! chain does not use: the ones of blocks off that chain, and the ones whose next block builds on the
//! EMPTY node. It goes up from where the last one stopped ([`ENVELOPES_SETTLED_KEY`]). Finality of a
//! block does not settle its own payload, so the row of the finalized block waits for the next
//! finality. A finalized row stays while [`keep_envelope`] says so.

use std::collections::HashSet;
use std::ops::ControlFlow;

use consensus_types::forked::fork_at_slot;
use consensus_types::{EthSpec, ForkName, ForkSchedule};
use libmdbx::{ObjectLength, WriteFlags};
use network_config::ChainConfig;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::histogram::{exponential_buckets, Histogram};
use prometheus_client::registry::Registry;
use store_schema::keys::{decode_slot_root_key, slot_root_key, Root, ENVELOPES_SETTLED_KEY};
use store_schema::tables::{BLOCKS, ENVELOPES, META};
use store_schema::txn::RwTxn;
use store_schema::{blocks, envelopes, finalized, stamp, Error};

use crate::persist::budget::{keep_envelope, stored, Branch, Budget, EnvelopeWindow, Kind};

/// The most blocks whose payloads one prune settles \[est\]. It reads the bid of each, on the core
/// thread. A finality that comes back after two weeks has 100,800 blocks, which take 394 imports. A
/// chain makes at most 32 blocks in each epoch, so also one prune in each epoch keeps up.
pub const MAX_SETTLED_PER_PRUNE: usize = 256;

/// The most rows that one prune deletes because they are older than the serve window. Finality moves
/// by one epoch at a time, so 32 rows are normal. After a long stop there can be many more, and the
/// next prunes take the rest: the core thread does not stall on them.
pub const MAX_EXPIRED_PER_PRUNE: usize = 1024;

/// What [`write()`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The row is in the transaction.
    Stored,
    /// The table has no row of this block: the budget refused it, or the finalized chain does not use
    /// the payload.
    Ignored,
}

/// The metrics of the rows that the core writes.
#[derive(Clone, Debug)]
pub struct EnvelopeMetrics {
    /// `chain_envelope_write_seconds`: one write of a row, with its durable commit.
    pub(crate) write_seconds: Histogram,
    /// `chain_envelope_map_full_total`: payloads imported with no row, because the map of the store is
    /// full.
    pub(crate) map_full: Counter,
}

impl Default for EnvelopeMetrics {
    fn default() -> Self {
        Self {
            // 1 ms to 8 s.
            write_seconds: Histogram::new(exponential_buckets(0.001, 2.0, 14)),
            map_full: Counter::default(),
        }
    }
}

impl EnvelopeMetrics {
    /// Registers them in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self::default();
        registry.register(
            "chain_envelope_write_seconds",
            "Time to write one payload envelope to the store, on the core thread",
            metrics.write_seconds.clone(),
        );
        registry.register(
            "chain_envelope_map_full",
            "Payloads imported without their envelope: the map of the store is full",
            metrics.map_full.clone(),
        );
        metrics
    }
}

/// What [`prune`] keeps.
#[derive(Clone, Copy, Debug)]
pub struct Retain<'a> {
    /// The slot of the block of the finalized checkpoint.
    pub finalized_slot: u64,
    /// The epoch of the wall clock.
    pub current_epoch: u64,
    /// The serve window.
    pub window: &'a EnvelopeWindow,
}

/// The serve window of `config` for a chain whose anchor is at `anchor_slot`. A config without the
/// values of the window gets one that keeps each row: nothing then says that a row is too old. Node
/// mode does not start on such a config.
#[must_use]
pub fn window(config: &ChainConfig, slots_per_epoch: u64, anchor_slot: u64) -> EnvelopeWindow {
    EnvelopeWindow::new(config, slots_per_epoch, anchor_slot).unwrap_or_else(|error| {
        tracing::warn!(%error, "no serve window: each finalized payload envelope is kept");
        EnvelopeWindow {
            gloas_fork_epoch: 0,
            min_epochs: u64::MAX,
            slots_per_epoch,
            anchor_slot,
        }
    })
}

/// Stores the envelope `ssz` in `txn` on `branch`, and charges it to `budget`, if there is one.
///
/// # Errors
///
/// The env's, or [`Error::Envelope`] if `ssz` is no envelope of a stored block.
pub fn write(
    txn: &RwTxn<'_>,
    ssz: &[u8],
    branch: Branch,
    budget: Option<&Budget>,
) -> Result<Outcome, Error> {
    let (slot, root) =
        envelopes::slot_and_root(ssz).ok_or(Error::Envelope("not the SSZ of an envelope"))?;
    let old = envelopes::stored(txn, &root)?.map(|row| (row.ssz.len(), *row.ssz == *ssz));
    if let Some((_, true)) = old {
        return Ok(Outcome::Stored);
    }
    // A row below it would never be pruned as unused. The FULL blocks there had their payloads
    // verified before the next block came.
    if settled(txn)?.is_some_and(|settled| slot < settled) {
        tracing::debug!(
            slot,
            "payload envelope not stored: the finalized chain has no use for it"
        );
        return Ok(Outcome::Ignored);
    }
    if let Some(budget) = budget {
        if let Some((len, _)) = old {
            let table = txn.open_table(Some(ENVELOPES))?;
            txn.del(&table, slot_root_key(slot, &root), None)?;
            if branch != Branch::Finalized {
                budget.release(txn, Kind::Envelopes, len as u64, 1)?;
            }
        }
        let decision = budget.admit(txn, Kind::Envelopes, branch, ssz.len() as u64, 1)?;
        if !decision.admitted() {
            tracing::warn!(
                slot,
                branch = branch.name(),
                bytes = ssz.len(),
                "payload envelope not stored: disk budget"
            );
            return Ok(Outcome::Ignored);
        }
    }
    envelopes::put(txn, ssz)?;
    Ok(Outcome::Stored)
}

/// Deletes rows that the node does not keep (see the module docs): a limited number in each call, so
/// call it in each import. `finality_moved` says that the finalized slot of `retain` is a new one:
/// then the counter of the budget is set to the rows above it.
///
/// # Errors
///
/// The env's, or [`Error::Corrupt`] for a row that does not decode.
pub fn prune<E: EthSpec>(
    txn: &RwTxn<'_>,
    schedule: &ForkSchedule,
    budget: &Budget,
    retain: &Retain<'_>,
    finality_moved: bool,
) -> Result<(), Error> {
    if finality_moved {
        recount(txn, budget, retain.finalized_slot)?;
    }
    settle::<E>(txn, schedule)?;
    delete(txn, &expired(txn, retain)?)
}

/// Deletes the rows above the slot `finalized` whose payload is not `verified` any more, and releases
/// their charge: the EL found the payload INVALID after its import. By-root answers serve each row
/// above finality. Returns how many rows went.
///
/// # Errors
///
/// The env's.
pub fn drop_unverified(
    txn: &RwTxn<'_>,
    finalized: u64,
    budget: Option<&Budget>,
    verified: impl Fn(&Root) -> bool,
) -> Result<u64, Error> {
    let (mut rows, mut bytes) = (Vec::new(), 0u64);
    each(txn, finalized.saturating_add(1), |slot, root, len| {
        if !verified(&root) {
            rows.push((slot, root));
            bytes = bytes.saturating_add(len);
        }
        ControlFlow::Continue(())
    })?;
    let items = rows.len() as u64;
    delete(txn, &rows)?;
    if let Some(budget) = budget.filter(|_| items > 0) {
        budget.release(txn, Kind::Envelopes, bytes, items)?;
    }
    Ok(items)
}

/// The slot that [`settle`] goes on from.
fn settled(txn: &RwTxn<'_>) -> Result<Option<u64>, Error> {
    let meta = txn.open_table(Some(META))?;
    Ok(txn
        .get::<[u8; 8]>(&meta, ENVELOPES_SETTLED_KEY)?
        .map(u64::from_be_bytes))
}

/// Settles the payloads of the next [`MAX_SETTLED_PER_PRUNE`] blocks of the finalized slot index: the
/// row of a block that the index does not have is deleted, and so is the one of a block whose next
/// block builds on its EMPTY node.
///
/// The stamp moves that index, after the record of the import that moved finality. So no row is
/// settled on a finality that a restart does not have.
fn settle<E: EthSpec>(txn: &RwTxn<'_>, schedule: &ForkSchedule) -> Result<(), Error> {
    let (Some(stamp), Some(floor)) = (stamp::read(txn)?, finalized::indexed_from(txn)?) else {
        return Ok(());
    };
    let from = settled(txn)?.unwrap_or(0).max(floor);
    // The first call records its slot also if it is the finalized one, as for an anchor: [`write`] refuses
    // the envelopes below it.
    let recorded = settled(txn)?.is_some();
    if from > stamp.finalized_slot || (from == stamp.finalized_slot && recorded) {
        return Ok(());
    }
    let mut full = HashSet::new();
    // The block before, and the `block_hash` of its bid.
    let mut before: Option<(Root, Option<Root>)> = None;
    let (mut to, mut read) = (from, 0);
    let end = stamp.finalized_slot.saturating_add(1);
    finalized::range(txn, from, end, |slot, root, ssz| {
        // An older block has no envelope.
        let hashes = if fork_at_slot::<E>(schedule, slot).map_err(Error::Block)? == ForkName::Gloas
        {
            let hashes = blocks::bid_hashes(ssz).ok_or(Error::Corrupt { table: BLOCKS })?;
            Some(hashes)
        } else {
            None
        };
        if let (Some((block, Some(payload))), Some((_, builds_on))) = (before, hashes) {
            if payload == builds_on {
                full.insert(block);
            }
        }
        before = Some((root, hashes.map(|(payload, _)| payload)));
        to = slot;
        read += 1;
        Ok::<_, Error>(if read > MAX_SETTLED_PER_PRUNE {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        })
    })?;
    let mut unused = Vec::new();
    each(txn, from, |slot, root, _| {
        if slot >= to {
            return ControlFlow::Break(());
        }
        if !full.contains(&root) {
            unused.push((slot, root));
        }
        ControlFlow::Continue(())
    })?;
    delete(txn, &unused)?;
    let meta = txn.open_table(Some(META))?;
    txn.put(
        &meta,
        ENVELOPES_SETTLED_KEY,
        to.to_be_bytes(),
        WriteFlags::UPSERT,
    )?;
    Ok(())
}

/// The oldest rows that are out of the serve window, at most [`MAX_EXPIRED_PER_PRUNE`].
fn expired(txn: &RwTxn<'_>, retain: &Retain<'_>) -> Result<Vec<(u64, Root)>, Error> {
    let mut rows = Vec::new();
    each(txn, 0, |slot, root, _| {
        if !keep_envelope(
            slot,
            retain.finalized_slot,
            retain.current_epoch,
            retain.window,
        ) {
            rows.push((slot, root));
        } else if slot != retain.window.anchor_slot {
            // Each later one is in the window too.
            return ControlFlow::Break(());
        }
        if rows.len() == MAX_EXPIRED_PER_PRUNE {
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    })?;
    Ok(rows)
}

/// Sets the counter to the rows above `finalized_slot`. What it was does not matter: a finalized row
/// was charged when it was written, and is not now.
fn recount(txn: &RwTxn<'_>, budget: &Budget, finalized_slot: u64) -> Result<(), Error> {
    let (mut bytes, mut items) = (0u64, 0u64);
    each(txn, finalized_slot.saturating_add(1), |_, _, len| {
        bytes = bytes.saturating_add(len);
        items += 1;
        ControlFlow::Continue(())
    })?;
    let was = stored(txn, Kind::Envelopes)?.unwrap_or_default();
    if (was.bytes, was.items) != (bytes, items) {
        budget.release(txn, Kind::Envelopes, was.bytes, was.items)?;
        budget.charge(txn, Kind::Envelopes, bytes, items)?;
    }
    Ok(())
}

/// Shows `visit` the slot, the block and the length of each row from the slot `from` up, until it
/// breaks.
fn each(
    txn: &RwTxn<'_>,
    from: u64,
    mut visit: impl FnMut(u64, Root, u64) -> ControlFlow<()>,
) -> Result<(), Error> {
    let table = txn.open_table(Some(ENVELOPES))?;
    let mut cursor = txn.cursor(&table)?;
    let mut next = cursor.set_range::<Vec<u8>, ObjectLength>(&from.to_be_bytes())?;
    while let Some((key, len)) = next {
        let (slot, root) = decode_slot_root_key(&key).ok_or(Error::Corrupt { table: ENVELOPES })?;
        if visit(slot, root, *len as u64).is_break() {
            break;
        }
        next = cursor.next()?;
    }
    Ok(())
}

fn delete(txn: &RwTxn<'_>, rows: &[(u64, Root)]) -> Result<(), Error> {
    let table = txn.open_table(Some(ENVELOPES))?;
    for (slot, root) in rows {
        txn.del(&table, slot_root_key(*slot, root), None)?;
    }
    Ok(())
}

/// An envelope of `block`, whose root is `root`, with the payload of its bid and `transactions`
/// empty transactions. No check of the import passes on it.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) fn envelope_of<E: EthSpec>(
    block: &consensus_types::gloas::BeaconBlock<E>,
    root: consensus_types::primitives::Root,
    transactions: usize,
) -> consensus_types::gloas::SignedExecutionPayloadEnvelope<E> {
    use consensus_types::gloas::{ExecutionPayload, ExecutionPayloadEnvelope};
    use consensus_types::primitives::{Address, B256, U256};
    use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};

    let bid = &block.body.signed_execution_payload_bid.message;
    let transaction = ProgressiveVariableList::new(vec![]).unwrap();
    consensus_types::gloas::SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload: ExecutionPayload {
                parent_hash: bid.parent_block_hash,
                fee_recipient: Address::ZERO,
                state_root: B256::ZERO,
                receipts_root: B256::ZERO,
                logs_bloom: FixedVector::from_elem(0),
                prev_randao: bid.prev_randao,
                block_number: block.slot,
                gas_limit: bid.gas_limit,
                gas_used: 0,
                timestamp: 0,
                extra_data: VariableList::empty(),
                base_fee_per_gas: U256::ZERO,
                block_hash: bid.block_hash,
                transactions: ProgressiveVariableList::new(vec![transaction; transactions])
                    .unwrap(),
                withdrawals: ProgressiveVariableList::new(vec![]).unwrap(),
                blob_gas_used: 0,
                excess_blob_gas: 0,
                block_access_list: ProgressiveVariableList::new(vec![]).unwrap(),
                slot_number: block.slot,
            },
            execution_requests: block.body.parent_execution_requests.clone(),
            builder_index: bid.builder_index,
            beacon_block_root: root,
            parent_beacon_block_root: block.parent_root,
        },
        signature: [0x33; 96],
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::core::{ChainCore, Outcome as CoreOutcome};
    use crate::persist::budget::{Caps, Usage, KINDS};
    use crate::persist::verdict_frame::{
        chained, child, clock_at, drive_and, produce, restart, root_at, tip_root, Drive, Driven,
    };
    use crate::testing::{gloas_block_on, schedule, Spec};
    use consensus_types::forked::SignedBeaconBlock;
    use consensus_types::primitives::Hash32;
    use ssz::Encode;
    use std::sync::Arc;
    use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
    use store_schema::stamp::Stamp;
    use store_schema::txn;
    use tree_hash::TreeHash;

    /// A window that keeps each row.
    const OPEN: EnvelopeWindow = EnvelopeWindow {
        gloas_fork_epoch: 0,
        min_epochs: u64::MAX,
        slots_per_epoch: 8,
        anchor_slot: 8,
    };

    fn env() -> (tempfile::TempDir, WriterEnv) {
        let dir = tempfile::tempdir().unwrap();
        let options = WriterOptions {
            max_size: MIN_MAX_SIZE,
        };
        let env = open_writer(dir.path(), options).unwrap();
        (dir, env)
    }

    fn hash(slot: u64, salt: u8) -> Hash32 {
        let mut hash = [salt; 32];
        hash[..8].copy_from_slice(&slot.to_be_bytes());
        Hash32::from(hash)
    }

    /// Stores a block at `slot` on `parent`. Its bid has the payload `hash(slot, salt)` and builds on
    /// `builds_on`. Returns its root and the SSZ of its envelope.
    fn block(
        txn: &RwTxn<'_>,
        slot: u64,
        salt: u8,
        parent: Root,
        builds_on: Hash32,
    ) -> (Root, Vec<u8>) {
        let (mut block, _, _) = gloas_block_on(slot, &[], parent);
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.block_hash = hash(slot, salt);
        bid.parent_block_hash = builds_on;
        let ssz = block.as_ssz_bytes();
        let (_, root) = blocks::put::<Spec>(txn, &schedule(), &ssz).unwrap();
        (
            root,
            envelope_of(&block.message, root.into(), 0).as_ssz_bytes(),
        )
    }

    /// A chain with one block at each slot of `slots`, each on the FULL payload of the one before, and
    /// an envelope of each. Returns the roots.
    fn full(txn: &RwTxn<'_>, budget: &Budget, slots: std::ops::RangeInclusive<u64>) -> Vec<Root> {
        let (mut parent, mut builds_on) = ([7; 32], Hash32::ZERO);
        slots
            .map(|slot| {
                let (root, ssz) = block(txn, slot, 1, parent, builds_on);
                let wrote = write(txn, &ssz, Branch::Canonical, Some(budget)).unwrap();
                assert_eq!(wrote, Outcome::Stored);
                (parent, builds_on) = (root, hash(slot, 1));
                root
            })
            .collect()
    }

    fn rows(txn: &RwTxn<'_>) -> Vec<(u64, Root)> {
        let mut rows = Vec::new();
        each(txn, 0, |slot, root, _| {
            rows.push((slot, root));
            ControlFlow::Continue(())
        })
        .unwrap();
        rows
    }

    fn slots(txn: &RwTxn<'_>) -> Vec<u64> {
        rows(txn).into_iter().map(|(slot, _)| slot).collect()
    }

    /// Commits `txn` with a stamp whose head and finalized block are `at`. Returns the next
    /// transaction.
    fn stamped<'e>(env: &'e WriterEnv, txn: RwTxn<'_>, seq: u64, at: (u64, Root)) -> RwTxn<'e> {
        let stamp = Stamp {
            head_seq: seq,
            head_root: at.1,
            head_slot: at.0,
            finalized_root: at.1,
            finalized_slot: at.0,
        };
        txn::commit(txn, txn::Update::New(stamp)).unwrap();
        txn::begin(env).unwrap()
    }

    fn pruned(txn: &RwTxn<'_>, budget: &Budget, finalized_slot: u64) {
        let retain = Retain {
            finalized_slot,
            current_epoch: 10,
            window: &OPEN,
        };
        prune::<Spec>(txn, &schedule(), budget, &retain, true).unwrap();
    }

    fn unlimited() -> Budget {
        Budget::new(Caps::unlimited())
    }

    fn capped(envelopes: u64, aggregate: u64) -> Budget {
        let mut bytes = [None; KINDS];
        bytes[Kind::Envelopes as usize] = Some(envelopes);
        Budget::new(Caps {
            aggregate,
            bytes,
            ..Caps::unlimited()
        })
    }

    #[test]
    fn a_row_above_finality_is_charged_once() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let (root, ssz) = block(&txn, 9, 1, [7; 32], Hash32::ZERO);
        let one = Usage {
            bytes: ssz.len() as u64,
            items: 1,
        };
        for _ in 0..2 {
            let wrote = write(&txn, &ssz, Branch::Side, Some(&budget)).unwrap();
            assert_eq!(wrote, Outcome::Stored);
            assert_eq!(budget.used(Kind::Envelopes), one);
            assert_eq!(stored(&txn, Kind::Envelopes).unwrap(), Some(one));
        }
        let read = envelopes::stored(&txn, &root).unwrap().unwrap();
        assert_eq!((read.slot, &*read.ssz), (9, &ssz[..]));

        let (_, finalized) = block(&txn, 8, 1, [7; 32], Hash32::ZERO);
        write(&txn, &finalized, Branch::Finalized, Some(&budget)).unwrap();
        assert_eq!(budget.used(Kind::Envelopes), one, "finalized: not charged");
        assert_eq!(slots(&txn), [8, 9]);
    }

    /// Other bytes for the same block replace the row and its charge.
    #[test]
    fn another_envelope_of_the_block_replaces_the_row_and_its_charge() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let (root, first) = block(&txn, 9, 1, [7; 32], Hash32::ZERO);
        let read = blocks::stored(&txn, &root)
            .unwrap()
            .unwrap()
            .ssz
            .into_owned();
        let SignedBeaconBlock::Gloas(decoded) =
            SignedBeaconBlock::<Spec>::from_ssz_bytes_by_slot(&read, &schedule()).unwrap()
        else {
            panic!("a Gloas block");
        };
        let longer = envelope_of(&decoded.message, root.into(), 5).as_ssz_bytes();
        assert!(longer.len() > first.len());
        // Room for one of them, not for both.
        let budget = capped(longer.len() as u64, u64::MAX);
        for ssz in [&first, &longer] {
            let wrote = write(&txn, ssz, Branch::Side, Some(&budget)).unwrap();
            assert_eq!(wrote, Outcome::Stored);
            let want = Usage {
                bytes: ssz.len() as u64,
                items: 1,
            };
            assert_eq!(budget.used(Kind::Envelopes), want);
            assert_eq!(*envelopes::stored(&txn, &root).unwrap().unwrap().ssz, **ssz);
        }
    }

    /// Over the cap of its kind a side row is refused and a canonical one takes the headroom. Over
    /// the aggregate a canonical one is refused too. A refused row is not there.
    #[test]
    fn the_budget_refuses_a_side_row_before_a_canonical_one() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let (_, a) = block(&txn, 9, 1, [7; 32], Hash32::ZERO);
        let (b_root, b) = block(&txn, 10, 1, [7; 32], Hash32::ZERO);
        let (c_root, c) = block(&txn, 11, 1, [7; 32], Hash32::ZERO);
        let len = a.len() as u64;
        let budget = capped(len, 2 * len);
        let put = |ssz: &[u8], branch| write(&txn, ssz, branch, Some(&budget)).unwrap();
        assert_eq!(put(&a, Branch::Side), Outcome::Stored);
        assert_eq!(put(&b, Branch::Side), Outcome::Ignored);
        assert!(envelopes::stored(&txn, &b_root).unwrap().is_none());
        assert_eq!(put(&b, Branch::Canonical), Outcome::Stored);
        // The same bytes ask for no room, so no branch is refused and the row stays.
        assert_eq!(put(&b, Branch::Side), Outcome::Stored);
        assert!(envelopes::stored(&txn, &b_root).unwrap().is_some());
        assert_eq!(put(&c, Branch::Canonical), Outcome::Ignored);
        assert!(envelopes::stored(&txn, &c_root).unwrap().is_none());
        assert_eq!(budget.used(Kind::Envelopes).items, 2);
        assert_eq!(budget.refusals(Kind::Envelopes, Branch::Side), 1);
        assert_eq!(budget.refusals(Kind::Envelopes, Branch::Canonical), 1);
    }

    /// Finality keeps the FULL nodes of its chain. It deletes a row of a side block, and the one of a
    /// block whose next block builds on the EMPTY node. The row of the finalized block waits for the
    /// next prune, which knows the next block.
    #[test]
    fn finality_keeps_the_full_nodes_of_its_chain() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let store = |slot, salt, parent, builds_on| {
            let (root, ssz) = block(&txn, slot, salt, parent, builds_on);
            write(&txn, &ssz, Branch::Canonical, Some(&budget)).unwrap();
            (root, ssz.len() as u64)
        };
        let (full, _) = store(8, 1, [7; 32], Hash32::ZERO);
        let (empty, _) = store(9, 1, full, hash(8, 1));
        // The payload of slot 9 is not in the chain: this one builds on the payload of slot 8.
        let (on_empty, _) = store(10, 1, empty, hash(8, 1));
        let (side, _) = store(10, 2, empty, hash(9, 1));
        let (finalized, _) = store(11, 1, on_empty, hash(10, 1));
        let (beside, _) = store(11, 2, on_empty, hash(10, 1));
        let (above, len) = store(12, 1, finalized, hash(10, 1));

        let txn = stamped(&env, txn, 1, (11, finalized));
        pruned(&txn, &budget, 11);
        let kept = rows(&txn);
        for (what, root) in [("EMPTY", empty), ("side", side)] {
            assert!(!kept.iter().any(|(_, r)| *r == root), "{what}");
        }
        assert!(kept.contains(&(11, finalized)));
        assert_eq!(kept.len(), 5, "8, 10, both of 11, and 12");
        let unfinalized = Usage {
            bytes: len,
            items: 1,
        };
        assert_eq!(budget.used(Kind::Envelopes), unfinalized);

        // The block at slot 12 builds on the EMPTY node of slot 11.
        let txn = stamped(&env, txn, 2, (12, above));
        pruned(&txn, &budget, 12);
        assert_eq!(rows(&txn), [(8, full), (10, on_empty), (12, above)]);
        assert!(!rows(&txn).contains(&(11, beside)));
        assert_eq!(budget.used(Kind::Envelopes), Usage::default());

        // An envelope that comes late for the EMPTY block gets no row.
        let (_, late) = block(&txn, 9, 1, full, hash(8, 1));
        let wrote = write(&txn, &late, Branch::Finalized, Some(&budget)).unwrap();
        assert_eq!(wrote, Outcome::Ignored);
        assert_eq!(rows(&txn).len(), 3);
    }

    /// The side block is at a slot where the finalized chain has no block, below its lowest row.
    #[test]
    fn a_side_row_below_the_chain_rows_is_deleted() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let (bottom, _) = block(&txn, 8, 1, [7; 32], Hash32::ZERO);
        let (_, side) = block(&txn, 9, 2, bottom, hash(8, 1));
        write(&txn, &side, Branch::Side, Some(&budget)).unwrap();
        let (finalized, _) = block(&txn, 10, 1, bottom, hash(8, 1));
        let txn = stamped(&env, txn, 1, (10, finalized));
        pruned(&txn, &budget, 10);
        assert_eq!(slots(&txn), Vec::<u64>::new());
    }

    /// The finalized slot index does not go down to the row, so nothing says that it is off the chain.
    #[test]
    fn a_row_below_the_finalized_index_stays() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let (first, _) = block(&txn, 8, 1, [7; 32], Hash32::ZERO);
        let (old, row) = block(&txn, 11, 1, first, hash(8, 1));
        write(&txn, &row, Branch::Canonical, Some(&budget)).unwrap();
        // The finalized chain goes past the finalized block before it.
        let (other, _) = block(&txn, 12, 1, first, hash(8, 1));
        let txn = stamped(&env, txn, 1, (11, old));
        let txn = stamped(&env, txn, 2, (12, other));
        assert_eq!(finalized::indexed_from(&txn).unwrap(), Some(12));
        pruned(&txn, &budget, 12);
        assert_eq!(slots(&txn), [11]);
    }

    /// One prune settles a limited number of blocks, and the next ones go on with no new finality.
    /// The finality of fork choice alone settles nothing: a restart can be without it.
    #[test]
    fn the_prunes_settle_a_long_chain_in_steps() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let step = MAX_SETTLED_PER_PRUNE as u64;
        let last = 8 + 2 * step + 5;
        let roots = full(&txn, &budget, 8..=last);
        let sides = [9, 8 + step, 8 + 2 * step, last - 1];
        for slot in sides {
            let (_, side) = block(&txn, slot, 2, roots[0], Hash32::ZERO);
            write(&txn, &side, Branch::Side, Some(&budget)).unwrap();
        }
        let chain = roots.len();
        let txn = stamped(&env, txn, 1, (8, roots[0]));
        let retain = Retain {
            finalized_slot: last,
            current_epoch: last,
            window: &OPEN,
        };
        let go = |txn: &RwTxn<'_>| {
            prune::<Spec>(txn, &schedule(), &budget, &retain, false).unwrap();
            (settled(txn).unwrap(), rows(txn).len() - chain)
        };
        assert_eq!(go(&txn), (Some(8), 4), "the stamp is at the first block");
        let txn = stamped(&env, txn, 2, (last, *roots.last().unwrap()));
        assert_eq!(go(&txn), (Some(8 + step), 3));
        assert_eq!(go(&txn), (Some(8 + 2 * step), 2));
        assert_eq!(go(&txn), (Some(last), 0));
        assert_eq!(go(&txn), (Some(last), 0));
        assert_eq!(slots(&txn), (8..=last).collect::<Vec<_>>());
    }

    /// Finalized rows go once they are below the window, the oldest first and a limited number at a
    /// time. The one of the anchor stays, and so does each one above finality.
    #[test]
    fn rows_below_the_window_are_deleted_but_the_one_of_the_anchor() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let roots = full(&txn, &budget, 8..=40);
        let window = EnvelopeWindow {
            min_epochs: 2,
            ..OPEN
        };
        let txn = stamped(&env, txn, 1, (24, roots[24 - 8]));
        let at = |current_epoch, finalized_slot| {
            let retain = Retain {
                finalized_slot,
                current_epoch,
                window: &window,
            };
            prune::<Spec>(&txn, &schedule(), &budget, &retain, true).unwrap();
            slots(&txn)
        };
        let anchor_and = |from| std::iter::once(8).chain(from..=40).collect::<Vec<u64>>();
        // Epochs 2 to 4.
        assert_eq!(at(4, 24), anchor_and(16));
        assert_eq!(budget.used(Kind::Envelopes).items, 16);
        // The same finality, later: the wall clock moves the window.
        assert_eq!(at(5, 24), anchor_and(24));
        // No finalized epoch is in the window.
        assert_eq!(at(9, 24), anchor_and(25));
    }

    #[test]
    fn one_prune_deletes_a_limited_number_of_expired_rows() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let last = 9 + MAX_EXPIRED_PER_PRUNE as u64 + 2;
        full(&txn, &budget, 9..=last);
        let window = EnvelopeWindow {
            min_epochs: 0,
            ..OPEN
        };
        let retain = Retain {
            finalized_slot: last,
            current_epoch: last,
            window: &window,
        };
        for left in [3, 0] {
            prune::<Spec>(&txn, &schedule(), &budget, &retain, false).unwrap();
            assert_eq!(rows(&txn).len(), left);
        }
    }

    /// The size of the sync aggregate before the bid is another one in each preset.
    #[test]
    fn the_hashes_of_a_bid_come_from_the_bytes_in_each_preset() {
        fn check<P: EthSpec>() {
            let mut block = p2p_wire::testkit::gloas_block::<P>(9);
            let bid = &mut block.message.body.signed_execution_payload_bid.message;
            (bid.block_hash, bid.parent_block_hash) = (hash(9, 1), hash(8, 2));
            let ssz = block.as_ssz_bytes();
            let want = (hash(9, 1).0, hash(8, 2).0);
            assert_eq!(blocks::bid_hashes(&ssz), Some(want));
            assert_eq!(blocks::bid_hashes(&ssz[..400]), None);
            for commitments in [0, 1, 3] {
                let bid = &mut block.message.body.signed_execution_payload_bid.message;
                bid.blob_kzg_commitments = vec![[7; 48]; commitments].try_into().unwrap();
                let ssz = block.as_ssz_bytes();
                assert_eq!(blocks::bid_has_blobs(&ssz), Some(commitments > 0));
            }
            assert_eq!(blocks::bid_has_blobs(&ssz[..400]), None);
        }
        check::<consensus_types::Minimal>();
        check::<consensus_types::Mainnet>();
    }

    // --- the chain core ---------------------------------------------------------------------

    fn envelope_at(chain: &Driven, root: Root) -> Option<Vec<u8>> {
        let txn = chain.env.begin_ro_txn().unwrap();
        let row = envelopes::stored(&txn, &root).unwrap();
        row.map(|row| row.ssz.into_owned())
    }

    /// The envelope of a payload that the EL permits is on disk with its charge, and a new process
    /// reads both back and has the payload verified.
    #[test]
    fn an_imported_envelope_is_there_after_a_restart() {
        let mut want = Vec::new();
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            let outcome = core.apply_verdict_for_test(root);
            assert_eq!(outcome, CoreOutcome::PayloadVerified { block_root: root });
            let block = core.fork_choice_store().block(root).unwrap();
            want = envelope_of(block, root, 0).as_ssz_bytes();
        });
        let root = root_at(&chain.live, 9);
        let core = restart(&chain);
        assert!(fork_choice::is_payload_verified(core.fork_choice(), root));
        assert_eq!(envelope_at(&chain, root.0), Some(want));
        let used = core.disk_budget_for_test().used(Kind::Envelopes);
        assert_eq!(used.items, 2);
    }

    /// A commit that fails leaves no row, no charge, no verdict frame and no verified payload. The
    /// envelope can come again.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_failed_envelope_commit_does_not_import_the_payload() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            let before = core.disk_budget_for_test().used(Kind::Envelopes);
            let fail = Arc::new(AtomicBool::new(true));
            let failing = Arc::clone(&fail);
            core.fail_before_commit(move || failing.load(Ordering::Relaxed));
            let outcome = core.apply_verdict_for_test(root);
            assert!(matches!(outcome, CoreOutcome::Ignored(_)), "{outcome:?}");
            let store = core.fork_choice_store();
            assert!(!fork_choice::is_payload_verified(store, root));
            assert_eq!(
                core.disk_budget_for_test().used(Kind::Envelopes),
                before,
                "the charge of the row that is not there"
            );
            fail.store(false, Ordering::Relaxed);
        });
        let root = root_at(&chain.live, 9);
        assert_eq!(envelope_at(&chain, root.0), None);
        let core = restart(&chain);
        assert!(!fork_choice::is_payload_verified(core.fork_choice(), root));
    }

    /// The budget has no room: the payload is imported all the same, with no row.
    #[test]
    fn a_payload_is_imported_when_the_budget_refuses_its_envelope() {
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            core.set_disk_budget_for_test(Arc::new(capped(0, 0)));
            let outcome = core.apply_verdict_for_test(root);
            assert_eq!(outcome, CoreOutcome::PayloadVerified { block_root: root });
        });
        let root = root_at(&chain.live, 9);
        assert_eq!(envelope_at(&chain, root.0), None);
        let core = restart(&chain);
        assert!(fork_choice::is_payload_verified(core.fork_choice(), root));
    }

    /// The payload of the chain of the head is canonical: over the cap of its kind it gets the
    /// headroom. One beside that chain, or one that the chain does not use, is of a side branch.
    #[test]
    fn only_a_payload_of_the_chain_of_the_head_gets_the_headroom() {
        drive_and(chained(&[8, 9], true, None), |core, millis, _| {
            core.set_disk_budget_for_test(Arc::new(capped(0, 1 << 30)));
            let config = clock_at(millis, 10);
            let (beside, post) = child(core, 10, 8, &config);
            core.import_prepared_for_test(&beside, &post, 8, None)
                .unwrap();
            let leaves = [
                root_at(core.fork_choice_store(), 9),
                beside.message.tree_hash_root(),
            ];
            let head = core.head().block_root;
            assert!(leaves.contains(&head));
            for root in leaves {
                core.note_payload_for_test(root, false).unwrap();
                let txn = core.writer_env_for_test();
                let txn = txn.begin_ro_txn().unwrap();
                let row = envelopes::stored(&txn, &root.0).unwrap();
                assert_eq!(row.is_some(), root == head);
            }
        });
        drive_and(chained(&[8, 9], true, None), |core, millis, _| {
            core.set_disk_budget_for_test(Arc::new(capped(0, 1 << 30)));
            let unused = root_at(core.fork_choice_store(), 9);
            let config = clock_at(millis, 10);
            let (mut next, post) = child(core, 10, 9, &config);
            let bid = &mut next.message.body.signed_execution_payload_bid.message;
            bid.parent_block_hash = hash(10, 9);
            core.import_prepared_for_test(&next, &post, 9, None)
                .unwrap();
            assert_eq!(core.head().block_root, next.message.tree_hash_root());
            core.note_payload_for_test(unused, false).unwrap();
            let env = core.writer_env_for_test();
            let txn = env.begin_ro_txn().unwrap();
            assert!(envelopes::stored(&txn, &unused.0).unwrap().is_none());
        });
    }

    /// The row is on disk and its frame is not: the payload is not imported, now and after a restart.
    /// The envelope comes again, takes no second charge, and is imported.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_row_without_its_frame_is_written_again_with_no_second_charge() {
        let chain = drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let root = tip_root(core.fork_choice_store());
            core.fail_next_verdict_for_test();
            let outcome = core.apply_verdict_for_test(root);
            assert!(matches!(outcome, CoreOutcome::Ignored(_)), "{outcome:?}");
            let store = core.fork_choice_store();
            assert!(!fork_choice::is_payload_verified(store, root));
            assert_eq!(core.disk_budget_for_test().used(Kind::Envelopes).items, 2);
        });
        let root = root_at(&chain.live, 9);
        assert!(envelope_at(&chain, root.0).is_some());
        let mut core = restart(&chain);
        assert!(!fork_choice::is_payload_verified(core.fork_choice(), root));
        let outcome = core.apply_verdict_for_test(root);
        assert_eq!(outcome, CoreOutcome::PayloadVerified { block_root: root });
        assert_eq!(core.disk_budget_for_test().used(Kind::Envelopes).items, 2);
    }

    /// Writes rows until the map has no room for 1 MiB. Then an envelope of 2 MiB does not fit: the
    /// write is no error, as for a refusal of the budget, and the metrics count it.
    #[test]
    fn a_full_map_is_a_refusal_and_is_counted() {
        let mut want = None;
        drive_and(chained(&[8, 9], true, None), |core, _, _| {
            let env = core.writer_env_for_test();
            for size in [8 << 20, 1 << 20] {
                for n in 0u64.. {
                    let txn = txn::begin(&env).unwrap();
                    let key = [size, n].map(u64::to_be_bytes).concat();
                    let row = vec![0u8; usize::try_from(size).unwrap()];
                    let put = {
                        let table = txn.open_table(Some(BLOCKS)).unwrap();
                        txn.put(&table, key, row, WriteFlags::UPSERT)
                    };
                    if put.is_err() || txn::commit(txn, txn::Update::Carry).is_err() {
                        break;
                    }
                }
            }
            let mut registry = Registry::default();
            let metrics = EnvelopeMetrics::register(&mut registry);
            core.set_envelope_metrics_for_test(metrics);
            let root = tip_root(core.fork_choice_store());
            let block = core.fork_choice_store().block(root).unwrap();
            let large = envelope_of(block, root, 500_000);
            let before = core.disk_budget_for_test().used(Kind::Envelopes);
            assert_eq!(core.store_envelope_for_test(&large), Ok(()));
            let mut text = String::new();
            prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
            for line in [
                "chain_envelope_map_full_total 1",
                "chain_envelope_write_seconds_count 1",
            ] {
                assert!(text.lines().any(|l| l == line), "{line}: {text}");
            }
            assert_eq!(
                core.disk_budget_for_test().used(Kind::Envelopes),
                before,
                "no charge for a row that is not there"
            );
            let txn = env.begin_ro_txn().unwrap();
            want = envelopes::stored(&txn, &root.0)
                .unwrap()
                .map(|row| row.slot);
        });
        assert_eq!(want, None);
    }

    /// Commits a stamp whose head and finalized block are `root`, as the publisher of the core does.
    fn finalize_stamp(core: &mut ChainCore<Spec>, seq: u64, slot: u64, root: Root) {
        let env = core.writer_env_for_test();
        drop(stamped(&env, txn::begin(&env).unwrap(), seq, (slot, root)));
    }

    /// Imports a block at `slot` on the FULL or the EMPTY node of the one at `parent`. A block that
    /// `finalizes` gives the store the checkpoint of epoch 2, which is the block at slot 16.
    fn import(
        core: &mut ChainCore<Spec>,
        millis: &std::sync::atomic::AtomicU64,
        (slot, parent): (u64, u64),
        on_full: bool,
        finalizes: bool,
    ) -> Result<Root, String> {
        let config = clock_at(millis, slot);
        let store = core.fork_choice_store();
        let state = store.block_state(root_at(store, parent)).unwrap();
        let builds_on = if on_full {
            state.latest_execution_payload_bid.block_hash
        } else {
            state.latest_block_hash
        };
        let (next, post) = produce(state, slot, &config, builds_on, false);
        let finalized = finalizes.then(|| consensus_types::gloas::Checkpoint {
            epoch: 2,
            root: root_at(store, 16),
        });
        core.import_prepared_for_test(&next, &post, parent, finalized)?;
        Ok(next.message.tree_hash_root().0)
    }

    /// The imports prune the rows once the stamp has the finality. The payload of the side block is
    /// verified too, and only its row goes. The payload of the finalized block comes after that, with
    /// no charge.
    #[test]
    fn the_imports_prune_the_envelopes_behind_finality() {
        let mut side = Root::default();
        let chain = drive_and(chained(&[7, 8, 9], false, None), |core, millis, _| {
            core.set_envelope_window_for_test(OPEN);
            side = import(core, millis, (10, 8), true, false).unwrap();
            core.note_payload_for_test(side.into(), false).unwrap();
            let finalized = import(core, millis, (16, 9), true, false).unwrap();
            // On the EMPTY node of slot 16, whose payload is late.
            import(core, millis, (17, 16), false, true).unwrap();
            finalize_stamp(core, 2, 16, finalized);
            import(core, millis, (18, 17), false, true).unwrap();
            core.note_payload_for_test(finalized.into(), false).unwrap();
            let used = core.disk_budget_for_test().used(Kind::Envelopes);
            assert_eq!(used, Usage::default());
        });
        let txn = txn::begin(&chain.env).unwrap();
        assert_eq!(slots(&txn), [7, 8, 9, 16]);
        drop(txn);
        assert_eq!(envelope_at(&chain, side), None);
    }

    /// A payload that the EL finds INVALID after its import loses its row and its charge, and so does
    /// each one that builds on it. The others keep theirs.
    #[test]
    fn a_payload_that_turns_invalid_loses_its_envelope() {
        for by_head in [false, true] {
            let drive = Drive {
                optimistic: true,
                ..chained(&[7, 8, 9], false, None)
            };
            let chain = drive_and(drive, |core, millis, _| {
                // Later, the FULL node of the last block is the head.
                clock_at(millis, 11);
                core.refresh_for_test();
                let roots = [7, 8, 9].map(|slot| root_at(core.fork_choice_store(), slot));
                let before = core.disk_budget_for_test().used(Kind::Envelopes);
                assert_eq!(before.items, 3);
                let store = core.fork_choice_store();
                let valid = store
                    .block(roots[1])
                    .unwrap()
                    .body
                    .signed_execution_payload_bid
                    .message
                    .parent_block_hash;
                if by_head {
                    core.refute_for_test(roots[2], None);
                } else {
                    core.refute_for_test(roots[1], Some(valid));
                }
                let left = if by_head { 2 } else { 1 };
                let used = core.disk_budget_for_test().used(Kind::Envelopes);
                assert_eq!(used.items, left);
                assert_eq!(used.bytes, before.bytes / 3 * left);
            });
            let txn = txn::begin(&chain.env).unwrap();
            let want: &[u64] = if by_head { &[7, 8] } else { &[7] };
            assert_eq!(slots(&txn), want);
        }
    }

    /// Only the rows above the slot of finality can go.
    #[test]
    fn a_finalized_envelope_is_not_dropped() {
        let (_dir, env) = env();
        let txn = txn::begin(&env).unwrap();
        let budget = unlimited();
        let roots = full(&txn, &budget, 9..=12);
        let verified = |root: &Root| *root == roots[3];
        assert_eq!(
            drop_unverified(&txn, 10, Some(&budget), verified).unwrap(),
            1
        );
        assert_eq!(slots(&txn), [9, 10, 12]);
        assert_eq!(budget.used(Kind::Envelopes).items, 3);
        assert_eq!(
            drop_unverified(&txn, 10, Some(&budget), verified).unwrap(),
            0
        );
    }

    /// The process dies after the commit of the import that moves finality, and before its record. The
    /// restart has the old finality, and an envelope of a side block comes. Its row goes once the
    /// finality is there again: nothing was settled before the stamp had it.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn a_lost_finality_settles_no_envelope() {
        let mut side = Root::default();
        let chain = drive_and(chained(&[7, 8, 9], false, None), |core, millis, _| {
            side = import(core, millis, (10, 8), true, false).unwrap();
            import(core, millis, (16, 9), true, false).unwrap();
            core.fail_next_verdict_for_test();
            import(core, millis, (17, 16), false, true).unwrap_err();
        });
        let millis = Arc::new(std::sync::atomic::AtomicU64::new(0));
        clock_at(&millis, 17);
        let now = Arc::clone(&millis);
        let mut core = restart(&chain).with_clock(Arc::new(move || {
            u128::from(now.load(std::sync::atomic::Ordering::Relaxed))
        }));
        core.set_envelope_window_for_test(OPEN);
        assert_eq!(core.fork_choice_store().finalized_checkpoint().epoch, 0);
        core.note_payload_for_test(side.into(), false).unwrap();
        assert!(envelope_at(&chain, side).is_some());

        import(&mut core, &millis, (17, 16), false, true).unwrap();
        let finalized = root_at(core.fork_choice_store(), 16);
        finalize_stamp(&mut core, 2, 16, finalized.0);
        import(&mut core, &millis, (18, 17), false, true).unwrap();
        assert_eq!(envelope_at(&chain, side), None);
    }
}
