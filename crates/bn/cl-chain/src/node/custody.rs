//! The custody record of node mode, and the attestation backbone that it holds.
//!
//! The column env takes no write before its first stamp ([`super::columns`]). Until then the node has the
//! record that is stored, or the least custody, and tells peers the attestation subnets and the MetaData
//! `seq_number` of that record. From [`NodeCustody::write`] on, each change goes to the disk before peers
//! are told. So a restart takes no `seq_number` back.
//!
//! A new data directory starts at 0. So does the first start on the data directory of probe mode: the
//! record of the probe is in another env, which node mode does not read. Peers that hold a higher
//! `seq_number` for this node ID ignore the new `attnets` until the number is above it.

use crate::da::custody::{Advertise, Custody, CustodyError, CustodyStore, NoEnr};
use crate::gossip::subscriptions::{Attnets, Backbone};
use cl_chain_columns::{ColumnWriter, CustodyRecord, Error as ColumnError};
use consensus_types::primitives::{Epoch, Slot, U256};
use consensus_types::EthSpec;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};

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

    fn remember_columns(&self, indices: &[u64]) -> Result<(), ColumnError> {
        if self.read_only {
            return Ok(());
        }
        self.writer.remember_columns(indices)
    }
}

/// The custody of this process. Its count does not change while the node runs.
pub(super) struct NodeCustody {
    writer: Arc<ColumnWriter>,
    node_id: U256,
    read: Custody<Record, NoEnr>,
    /// Set by [`Self::write`].
    written: OnceLock<Custody<Record, NoEnr>>,
}

impl NodeCustody {
    /// The stored custody of `node_id`, or the least one. Nothing is written.
    pub(super) fn open(writer: Arc<ColumnWriter>, node_id: U256) -> Result<Self, CustodyError> {
        let read = Self::of(&writer, node_id, true, 0)?;
        Ok(Self {
            writer,
            node_id,
            read,
            written: OnceLock::new(),
        })
    }

    fn of(
        writer: &Arc<ColumnWriter>,
        node_id: U256,
        read_only: bool,
        slot: Slot,
    ) -> Result<Custody<Record, NoEnr>, CustodyError> {
        let writer = Arc::clone(writer);
        let store = Record { writer, read_only };
        Custody::open(store, NoEnr, node_id, Advertise::Custody, slot)
    }

    /// Writes the custody, set at `slot` if the store has none. The store must have its stamp.
    pub(super) fn write(&self, slot: Slot) -> Result<(), CustodyError> {
        let written = Self::of(&self.writer, self.node_id, false, slot)?;
        let _ = self.written.set(written);
        Ok(())
    }

    pub(super) fn now(&self) -> &Custody<Record, NoEnr> {
        self.written.get().unwrap_or(&self.read)
    }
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
    fn at(&self, epoch: Epoch) -> Option<Attnets> {
        let record = match self.custody.written.get() {
            Some(custody) => custody.rotate_attnets::<E>(epoch),
            None => self.custody.read.record(),
        };
        Some(record.into())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::gossip::subscriptions::Subscriptions;
    use crate::network::testkit::{devnet, epoch_ms};
    use crate::store_dir::{stamp_from_anchor, Anchor};
    use consensus_types::das::compute_subscribed_subnets;
    use consensus_types::Minimal;
    use ssz::Encode as _;
    use tree_hash::TreeHash as _;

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
            let subscriptions = Subscriptions::new(&net, custody.now().custody_columns());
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
        let block = p2p_wire::testkit::fulu_block::<Minimal>(8);
        let anchor = Anchor {
            root: block.message.tree_hash_root().0,
            ssz: block.as_ssz_bytes(),
        };
        let schedule = net.config().fork_schedule();
        stamp_from_anchor::<Minimal>(&custody.writer, schedule, Some(&anchor)).unwrap();
        custody.write(8).unwrap();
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
        custody.write(900).unwrap();
        assert_eq!(custody.now().cgc_set_slot(), 8);
        assert_eq!(told(&custody, 100), (at(2), 2), "the same period");
        // Three rotations were missed: peers see one change.
        assert_ne!(at(later), at(2));
        assert_eq!(told(&custody, later), (at(later), 3));
    }
}
