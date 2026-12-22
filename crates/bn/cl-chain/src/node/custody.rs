//! The custody record of node mode, and the attestation backbone that it holds.
//!
//! # The custody group count
//!
//! This record is the only source of the count. [`NodeCustody::raise`] is the only way to change it, and it
//! only goes up: a lower count changes nothing. The start of the core calls it with
//! `custody_groups` of `[chain]`. A start below 128 after a configured supernode is refused
//! unless the DB is wiped. A raise to 128 from the validators is not that start. The count
//! that the validators of the node need (`get_validators_custody_requirement`,
//! `fulu/validator.md`) comes in by the same call.
//! The larger of the two then counts.
//!
//! These follow a raise, with no restart:
//!
//! - the columns that the fetch samples ([`NodeCustody::sampling`]),
//! - the custody columns of the next forkchoiceUpdated ([`NodeCustody::forkchoice_bits`]),
//! - the body of `WatchSubscriptions` ([`StoreBackbone`]), which goes out at once. From it cl-p2p takes the
//!   column subnets, the MetaData and the `cgc` of the ENR,
//! - the claim of our Status and the columns that we serve, which read the store.
//!
//! # The store
//!
//! The column env takes no write before its first stamp ([`super::columns`]). Until then the node has the
//! record that is stored, or the least custody, and tells peers the attestation subnets and the MetaData
//! `seq_number` of that record. From [`NodeCustody::write`] on, each change goes to the disk before peers
//! are told. So a restart takes no `seq_number` back.
//!
//! A new data directory starts at 0. Peers that hold a higher `seq_number` for this node ID ignore the
//! new `attnets` until the number is above it.

use crate::da::custody::{Advertise, Custody, CustodyError, CustodyStore, NoEnr};
use crate::da::sampling::sampling_columns;
use crate::engine::fcu::CUSTODY_COLUMN_BYTES;
use crate::gossip::subscriptions::{Backbone, Told};
use cl_chain_columns::{ColumnWriter, CustodyRecord, Error as ColumnError};
use consensus_types::primitives::{ColumnIndex, Epoch, Slot, U256};
use consensus_types::EthSpec;
use std::collections::BTreeSet;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};
use tokio::sync::watch;

/// The column env as the store of the custody record.
pub(super) struct Record {
    writer: Arc<ColumnWriter>,
    /// The env can have no stamp yet: what is to be saved is dropped.
    read_only: bool,
}

impl CustodyStore for Record {
    fn load(&self) -> Result<Option<CustodyRecord>, ColumnError> {
        self.writer.load()
    }

    fn save(&self, record: &CustodyRecord) -> Result<(), ColumnError> {
        if self.read_only {
            return Ok(());
        }
        self.writer.save(record)
    }

    fn save_with_columns(
        &self,
        record: &CustodyRecord,
        indices: &[u64],
    ) -> Result<(), ColumnError> {
        if self.read_only {
            return Ok(());
        }
        self.writer.save_with_columns(record, indices)
    }
}

/// The custody of this process.
pub(in crate::node) struct NodeCustody {
    writer: Arc<ColumnWriter>,
    node_id: U256,
    read: Custody<Record, NoEnr>,
    /// Set by [`Self::write`].
    written: OnceLock<Custody<Record, NoEnr>>,
    sampling: watch::Sender<BTreeSet<ColumnIndex>>,
    forkchoice_bits: watch::Sender<[u8; CUSTODY_COLUMN_BYTES]>,
    /// Wakes the streams of `WatchSubscriptions`.
    changed: watch::Sender<()>,
}

impl NodeCustody {
    /// The stored custody of `node_id`, or the least one. Nothing is written.
    pub(in crate::node) fn open(
        writer: Arc<ColumnWriter>,
        node_id: U256,
    ) -> Result<Self, CustodyError> {
        let read = Self::of(&writer, node_id, true, 0, 0)?;
        Ok(Self {
            writer,
            node_id,
            sampling: watch::Sender::new(sampled(node_id, read.cgc())),
            forkchoice_bits: watch::Sender::new(read.forkchoice_custody_bits()),
            changed: watch::Sender::new(()),
            read,
            written: OnceLock::new(),
        })
    }

    fn of(
        writer: &Arc<ColumnWriter>,
        node_id: U256,
        read_only: bool,
        slot: Slot,
        groups: u64,
    ) -> Result<Custody<Record, NoEnr>, CustodyError> {
        let writer = Arc::clone(writer);
        let store = Record { writer, read_only };
        Custody::open_at_least(store, NoEnr, node_id, Advertise::Custody, slot, groups)
    }

    /// Writes the custody, with at least `groups` custody groups, in one step. A count that is new in the
    /// store is set at `head`, because the blocks up to there do not have the new columns. The store must
    /// have its stamp.
    pub(in crate::node) fn write(&self, groups: u64, head: Slot) -> Result<(), CustodyError> {
        let written = Self::of(&self.writer, self.node_id, false, head, groups)?;
        let (before, groups) = (self.read.cgc(), written.cgc());
        if groups > before {
            tracing::info!(before, groups, head, "the custody group count went up");
        }
        let _ = self.written.set(written);
        self.tell();
        Ok(())
    }

    /// Raises the custody group count to `groups`, set at `slot`: the head, or a later slot. Returns
    /// whether it changed. A count that is not above the current one changes nothing, and neither does a
    /// call before [`Self::write`]: the caller asks again. It blocks on a write
    /// transaction of the column store, and each body of `WatchSubscriptions` waits for the same lock. Call
    /// it from `spawn_blocking`, not on a Tokio worker or the thread of the core.
    pub(in crate::node) fn raise(&self, groups: u64, slot: Slot) -> Result<bool, CustodyError> {
        let Some(custody) = self.written.get() else {
            return Ok(false);
        };
        let before = custody.cgc();
        let raised = custody.raise(groups, slot)?;
        if raised {
            tracing::info!(before, groups, slot, "the custody group count went up");
            self.tell();
        }
        Ok(raised)
    }

    /// Gives the custody of now to those that follow it. The count is read under the lock of each channel,
    /// so the last one of two raises stays.
    fn tell(&self) {
        self.sampling.send_if_modified(|columns| {
            let now = sampled(self.node_id, self.now().cgc());
            let changed = *columns != now;
            *columns = now;
            changed
        });
        self.forkchoice_bits
            .send_modify(|bits| *bits = self.now().forkchoice_custody_bits());
        self.changed.send_replace(());
    }

    /// The columns that the node samples: its custody columns, and more if they are fewer than
    /// `SAMPLES_PER_SLOT`.
    pub(super) fn sampling(&self) -> watch::Receiver<BTreeSet<ColumnIndex>> {
        self.sampling.subscribe()
    }

    /// The `custodyColumns` of a forkchoiceUpdated.
    pub(super) fn forkchoice_bits(&self) -> watch::Receiver<[u8; CUSTODY_COLUMN_BYTES]> {
        self.forkchoice_bits.subscribe()
    }

    pub(in crate::node) fn now(&self) -> &Custody<Record, NoEnr> {
        self.written.get().unwrap_or(&self.read)
    }
}

/// The sampling columns of `node_id` with `cgc` custody groups.
fn sampled(node_id: U256, cgc: u64) -> BTreeSet<ColumnIndex> {
    sampling_columns(node_id, cgc)
        .expect("the custody group count is checked against NUMBER_OF_CUSTODY_GROUPS")
        .into_iter()
        .collect()
}

/// The [`Backbone`] of the node ID of a [`NodeCustody`]. Before the custody is written it does not rotate.
pub(super) struct StoreBackbone<E> {
    custody: Arc<NodeCustody>,
    preset: PhantomData<fn() -> E>,
}

impl<E> StoreBackbone<E> {
    pub(super) fn new(custody: Arc<NodeCustody>) -> Self {
        Self {
            custody,
            preset: PhantomData,
        }
    }
}

impl<E> std::fmt::Debug for StoreBackbone<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreBackbone").finish_non_exhaustive()
    }
}

impl<E: EthSpec> Backbone for StoreBackbone<E> {
    fn at(&self, epoch: Epoch) -> Option<Told> {
        let record = match self.custody.written.get() {
            Some(custody) => custody.rotate_attnets::<E>(epoch),
            None => self.custody.read.record(),
        };
        Some(Told::new(&record, self.custody.node_id))
    }

    fn changes(&self) -> watch::Receiver<()> {
        self.custody.changed.subscribe()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::engine::fcu::custody_column_bits;
    use crate::gossip::subscriptions::Subscriptions;
    use crate::network::testkit::{devnet, epoch_ms};
    use crate::network::ChainNetwork;
    use crate::store_dir::{stamp_from_anchor, Anchor};
    use consensus_types::das::{compute_subscribed_subnets, custody_columns};
    use consensus_types::Minimal;
    use ssz::Encode as _;
    use tree_hash::TreeHash as _;

    /// Stamps the new store of `custody` with a block at slot 8.
    fn stamp(net: &ChainNetwork, custody: &NodeCustody) {
        let block = p2p_wire::testkit::fulu_block::<Minimal>(8);
        let anchor = Anchor {
            root: block.message.tree_hash_root().0,
            ssz: block.as_ssz_bytes(),
        };
        let schedule = net.config().fork_schedule();
        stamp_from_anchor::<Minimal>(&custody.writer, schedule, &anchor).unwrap();
    }

    /// A raise reaches the sampling set, the bits for the EL and the subscriptions, with one new MetaData
    /// `seq_number`. A count that is not higher changes nothing. A restart keeps the count, and a start
    /// with more groups raises it at the head.
    #[test]
    fn a_raise_reaches_each_one_that_follows_the_custody() {
        let node_id = U256::from(7u64);
        let dir = tempfile::tempdir().unwrap();
        let net = devnet();
        let open = || {
            let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
            Arc::new(NodeCustody::open(writer, node_id).unwrap())
        };
        let columns = |groups| custody_columns(node_id, groups).unwrap();
        let body = |custody: &Arc<NodeCustody>| {
            let backbone = StoreBackbone::<Minimal>::new(Arc::clone(custody));
            let subscriptions = Subscriptions::new(&net, Vec::new());
            let subscriptions = subscriptions.with_backbone(Arc::new(backbone));
            subscriptions.body_at(epoch_ms(0)).unwrap()
        };

        let custody = open();
        let (mut sampling, bits) = (custody.sampling(), custody.forkchoice_bits());
        assert!(!custody.raise(16, 9).unwrap(), "not written yet");
        stamp(&net, &custody);
        let backbone = StoreBackbone::<Minimal>::new(Arc::clone(&custody));
        let mut wakes = backbone.changes();
        custody.write(4, 8).unwrap();
        assert!(wakes.has_changed().unwrap(), "the streams wake");
        wakes.mark_unchanged();
        assert!(!sampling.has_changed().unwrap());
        assert!(sampling.borrow().iter().eq(&columns(8)), "SAMPLES_PER_SLOT");
        assert_eq!(*bits.borrow(), custody_column_bits(&columns(4)));
        let before = body(&custody);
        assert_eq!(before.custody_columns, columns(4));
        assert_eq!(custody.now().cgc_set_slot(), 8);

        assert!(custody.raise(16, 30).unwrap());
        assert!(wakes.has_changed().unwrap(), "the streams wake");
        let raised = body(&custody);
        assert_eq!(raised.custody_columns, columns(16));
        assert_eq!(raised.metadata_seq, before.metadata_seq + 1);
        assert_eq!(raised.attnets, before.attnets);
        assert!(sampling.has_changed().unwrap());
        assert!(sampling.borrow_and_update().iter().eq(&columns(16)));
        assert_eq!(*bits.borrow(), custody_column_bits(&columns(16)));
        for groups in [4, 16] {
            assert!(!custody.raise(groups, 40).unwrap(), "{groups}");
        }
        assert!(custody.raise(129, 40).is_err());
        assert_eq!(body(&custody), raised);
        assert!(!sampling.has_changed().unwrap());
        assert_eq!(custody.now().cgc_set_slot(), 30);
        drop((custody, backbone, sampling, bits));

        let custody = open();
        assert!(custody.sampling().borrow().iter().eq(&columns(16)));
        custody.write(8, 50).unwrap();
        assert_eq!(
            (custody.now().cgc(), custody.now().cgc_set_slot()),
            (16, 30)
        );
        assert_eq!(body(&custody), raised);
        drop(custody);

        let custody = open();
        custody.write(128, 60).unwrap();
        assert_eq!(
            (custody.now().cgc(), custody.now().cgc_set_slot()),
            (128, 60)
        );
        assert_eq!(body(&custody).metadata_seq, raised.metadata_seq + 1);
    }

    /// A node that starts with 4, then raises to 128 from its validators, restarts with 4
    /// and keeps `cgc` 128. The raise is not a configured supernode start.
    #[test]
    fn a_validator_raise_to_128_restarts_with_the_least_count() {
        let node_id = U256::from(7u64);
        let dir = tempfile::tempdir().unwrap();
        let net = devnet();
        let open = || {
            let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
            Arc::new(NodeCustody::open(writer, node_id).unwrap())
        };

        let custody = open();
        stamp(&net, &custody);
        custody.write(4, 8).unwrap();
        assert_eq!(custody.now().cgc(), 4);
        assert!(custody.raise(128, 20).unwrap());
        assert_eq!(custody.now().cgc(), 128);
        assert!(!custody.now().record().configured_supernode);
        drop(custody);

        let custody = open();
        custody.write(4, 30).unwrap();
        assert_eq!(custody.now().cgc(), 128);
        assert!(!custody.now().record().configured_supernode);
    }

    /// A store without a custody record gets the count of the config in one write, with the first MetaData
    /// `seq_number`. It can have blocks already, so the count is set at the head.
    #[test]
    fn a_store_without_a_custody_gets_the_groups_of_the_config_at_the_head() {
        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
        let custody = NodeCustody::open(writer, U256::from(7u64)).unwrap();
        stamp(&devnet(), &custody);
        let before = custody.writer.rw_txns_committed();
        custody.write(128, 20).unwrap();
        assert_eq!(custody.writer.rw_txns_committed(), before + 1);
        let record = CustodyRecord {
            cgc: 128,
            cgc_set_slot: 20,
            metadata_seq: 0,
            advertised_cgc: 128,
            attnets: 0,
            configured_supernode: true,
        };
        assert_eq!(custody.writer.load().unwrap(), Some(record));
        assert_eq!(custody.now().record(), record);
        assert_eq!(custody.sampling().borrow().len(), 128);
    }

    /// The attestation subnets of our node ID come with the MetaData `seq_number`, which goes up by one
    /// for each change that peers can see: at a rotation (here at epoch 2, with the fork digest), after
    /// a restart in the same period not at all, and once for the periods that the node missed. Before the
    /// custody is written, peers are told the stored pair: nothing in a new store.
    #[test]
    fn the_attestation_subnets_rotate_once_per_period_also_across_restarts() {
        // Offset 254: the node rotates at epoch 2, 258, 514, ...
        let node_id = (U256::MAX << 8) | U256::from(254u64);
        let dir = tempfile::tempdir().unwrap();
        let net = devnet();
        let open = || {
            let writer = Arc::new(ColumnWriter::open(dir.path()).unwrap());
            Arc::new(NodeCustody::open(writer, node_id).unwrap())
        };
        let told = |custody: &Arc<NodeCustody>, epoch| {
            let backbone = StoreBackbone::<Minimal>::new(Arc::clone(custody));
            let subscriptions = Subscriptions::new(&net, Vec::new());
            let subscriptions = subscriptions.with_backbone(Arc::new(backbone));
            let body = subscriptions.body_at(epoch_ms(epoch)).unwrap();
            let current = net.digest_at(epoch).unwrap().to_vec();
            assert_eq!(body.fork_digests[0], current, "epoch {epoch}");
            (body.attnets, body.metadata_seq)
        };
        let at = |epoch| {
            let subnets = compute_subscribed_subnets::<Minimal>(node_id, epoch);
            let mut subnets = subnets.map(|subnet| u32::try_from(subnet).unwrap());
            subnets.sort_unstable();
            subnets.to_vec()
        };

        let custody = open();
        assert_eq!(told(&custody, 0), (vec![], 0));
        assert_eq!(custody.writer.rw_txns_committed(), 0, "no stamp, no write");
        stamp(&net, &custody);
        custody.write(4, 8).unwrap();
        assert_eq!(told(&custody, 0), (at(0), 1), "from no subnet to two");
        assert_eq!(told(&custody, 1), (at(0), 1));
        assert_ne!(net.digest_at(1), net.digest_at(2));
        assert_ne!(at(2), at(0));
        assert_eq!(told(&custody, 2), (at(2), 2));
        assert_eq!(told(&custody, 257), (at(2), 2));
        drop(custody);

        let custody = open();
        let later = 2 + 3 * 256;
        assert_eq!(told(&custody, later), (at(2), 2), "not written yet");
        custody.write(4, 900).unwrap();
        assert_eq!(custody.now().cgc_set_slot(), 8);
        assert_eq!(told(&custody, 100), (at(2), 2), "the same period");
        // Three rotations were missed: peers see one change.
        assert_ne!(at(later), at(2));
        assert_eq!(told(&custody, later), (at(later), 3));
    }
}
