//! The node's custody group count (`cgc`), which cl-chain owns.
//!
//! - **Never decreasing, persisted.** The count starts at `CUSTODY_REQUIREMENT` (4,
//!   `fulu/das-core.md`). [`Custody::set_cgc`] refuses a decrease ([`CustodyError::Decrease`])
//!   and leaves the stored value as it is: a node SHOULD NOT lower its `custody_group_count`,
//!   and the highest one SHOULD persist across restarts (`fulu/validator.md`). A start that
//!   turns a configured supernode off (`cgc` 128 from `custody_groups` 128, then a lower
//!   `custody_groups`) is refused ([`CustodyError::SupernodeOff`]) unless the DB is wiped.
//!   A node whose validators raised `cgc` to 128 restarts with a lower `custody_groups` and
//!   keeps 128. The record ([`CustodyRecord`]) is stored through a [`CustodyStore`]: for now the `cl-chain-columns`
//!   env, written in one durable MDBX transaction, which the column store also checks against a
//!   decrease.
//! - **`cgc_set_slot`.** The slot the count was last raised at, the value Status
//!   `earliest_available_slot` reflects (`fulu/validator.md`).
//! - **MetaData and ENR.** A change of the advertised count bumps the MetaData `seq_number`
//!   once ([`Custody::metadata`]) and sets the ENR `cgc` once through [`EnrCgc`]. In node mode
//!   cl-p2p does that: it reads the count from the subscriptions and gives it to cl-discv5
//!   (`UpdateEnr`), which signs the record again with one `seq` bump.
//! - **The attestation backbone.** The record also has the attestation subnets that peers are
//!   told (`attnets`). [`Custody::set_attnets`] stores new ones together with the next
//!   `seq_number`, so the pair survives a restart. [`Custody::rotate_attnets`] takes them from the
//!   node ID.
//! - **Subscriptions.** [`Custody::subscriptions`] is the `WatchSubscriptions` body that tells
//!   cl-p2p which column subnets to join: the columns of exactly the node's custody groups
//!   (`get_custody_groups`, `compute_columns_for_custody_group`).
//!
//! # Advertising: [`Advertise`]
//!
//! What peers are told (ENR `cgc`, MetaData `custody_group_count`) is a separate switch from
//! what the node custodies. cl-chain serves its custody columns by range and by root
//! ([`crate::reqresp`]), so the default is [`Advertise::Custody`]: peers are told the stored
//! count, 4 groups on a first start, and may ask for those columns. [`Advertise::Withheld`]
//! tells them 0 while the node still custodies and subscribes to its groups, for a node that
//! must not be asked for columns. Peers MAY reject a count below `CUSTODY_REQUIREMENT`
//! (`fulu/p2p-interface.md`), so the choice is made before the first public advertisement.

use crate::engine::fcu::{custody_column_bits, CUSTODY_COLUMN_BYTES};
use cl_chain_columns::{ColumnWriter, CustodyRecord};
use consensus_types::das::{self, CUSTODY_REQUIREMENT, NUMBER_OF_CUSTODY_GROUPS};
use consensus_types::primitives::{ColumnIndex, Epoch, Slot, U256};
use consensus_types::EthSpec;
use ethswarm_proto::chain as pb;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// `SYNC_COMMITTEE_SUBNET_COUNT` (4) in whole bytes: MetaData `syncnets`.
const SYNCNETS_BYTES: usize = 1;

/// Where the [`CustodyRecord`] lives across restarts.
pub trait CustodyStore {
    /// The stored record, `None` on a node's first start.
    fn load(&self) -> Result<Option<CustodyRecord>, cl_chain_columns::Error>;
    /// Stores `record` whole and durably. A `cgc` below the stored one is refused.
    fn save(&self, record: &CustodyRecord) -> Result<(), cl_chain_columns::Error>;
    /// [`Self::save`], and in the same step the custody column indices the node must hold. An error stores
    /// neither. The default is for a store that only keeps the [`CustodyRecord`].
    fn save_with_columns(
        &self,
        record: &CustodyRecord,
        _indices: &[u64],
    ) -> Result<(), cl_chain_columns::Error> {
        self.save(record)
    }
}

impl CustodyStore for ColumnWriter {
    fn load(&self) -> Result<Option<CustodyRecord>, cl_chain_columns::Error> {
        self.reader().custody()
    }

    fn save(&self, record: &CustodyRecord) -> Result<(), cl_chain_columns::Error> {
        self.set_custody(record)
    }

    fn save_with_columns(
        &self,
        record: &CustodyRecord,
        indices: &[u64],
    ) -> Result<(), cl_chain_columns::Error> {
        self.set_custody_with_columns(record, indices)
    }
}

impl<T: CustodyStore + ?Sized> CustodyStore for Arc<T> {
    fn load(&self) -> Result<Option<CustodyRecord>, cl_chain_columns::Error> {
        (**self).load()
    }

    fn save(&self, record: &CustodyRecord) -> Result<(), cl_chain_columns::Error> {
        (**self).save(record)
    }

    fn save_with_columns(
        &self,
        record: &CustodyRecord,
        indices: &[u64],
    ) -> Result<(), cl_chain_columns::Error> {
        (**self).save_with_columns(record, indices)
    }
}

/// The local ENR's `cgc`, which cl-discv5 holds and re-signs (`ethswarm.discv5.v1`
/// `UpdateEnr`).
pub trait EnrCgc {
    /// Sets the record's `cgc`; the record's `seq` moves by one when the value changes and not
    /// at all when it is already there.
    fn set_cgc(&mut self, cgc: u64) -> Result<(), EnrError>;
}

/// cl-chain publishes no ENR: cl-p2p gives the custody group count to cl-discv5.
pub struct NoEnr;

impl EnrCgc for NoEnr {
    fn set_cgc(&mut self, _: u64) -> Result<(), EnrError> {
        Ok(())
    }
}

/// cl-discv5 did not take the new `cgc`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("ENR cgc update failed: {0}")]
pub struct EnrError(pub String);

/// What peers are told the custody group count is; see the module docs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Advertise {
    /// The stored count: the default, since the custody columns are served.
    #[default]
    Custody,
    /// 0, whatever the node custodies.
    Withheld,
}

impl Advertise {
    /// The advertised count for a custody group count of `cgc`.
    #[must_use]
    pub fn of(self, cgc: u64) -> u64 {
        match self {
            Advertise::Custody => cgc,
            Advertise::Withheld => 0,
        }
    }
}

/// Why a custody change was refused or did not complete.
#[derive(Debug, thiserror::Error)]
pub enum CustodyError {
    /// The custody group count never decreases; nothing changed.
    #[error("cgc {requested} is below the custody group count {stored}")]
    Decrease { stored: u64, requested: u64 },
    /// Above `NUMBER_OF_CUSTODY_GROUPS`; nothing changed.
    #[error("cgc {0} exceeds NUMBER_OF_CUSTODY_GROUPS ({NUMBER_OF_CUSTODY_GROUPS})")]
    OutOfRange(u64),
    /// The stored count is a configured supernode, and this start asks for fewer groups.
    /// Wipe the DB to start below 128.
    #[error(
        "supernode is on (cgc {stored}): a start with custody_groups {requested} is refused unless the DB is wiped"
    )]
    SupernodeOff { stored: u64, requested: u64 },
    /// The store failed; nothing changed.
    #[error("custody store: {0}")]
    Store(#[from] cl_chain_columns::Error),
    /// The record is stored and in effect, but the ENR still holds the old `cgc`: retry with
    /// [`Custody::publish_enr`].
    #[error(transparent)]
    Enr(#[from] EnrError),
}

/// The node's custody: see the module docs.
#[derive(Debug)]
pub struct Custody<S, E> {
    store: S,
    enr: E,
    node_id: U256,
    advertise: Advertise,
    /// What is stored. The lock is held while the store writes, so each change is one step.
    record: Mutex<CustodyRecord>,
}

impl<S: CustodyStore, E: EnrCgc> Custody<S, E> {
    /// [`Self::open_at_least`] with the least count, `CUSTODY_REQUIREMENT`, and with its errors.
    pub fn open(
        store: S,
        enr: E,
        node_id: U256,
        advertise: Advertise,
        slot: Slot,
    ) -> Result<Self, CustodyError> {
        Self::open_at_least(store, enr, node_id, advertise, slot, 0)
    }

    /// Loads the stored record, or on a first start creates one with `groups` custody groups set
    /// at `slot`, and sets the ENR `cgc` to the advertised count.
    ///
    /// The least `groups` is `CUSTODY_REQUIREMENT`: a lower one is that count. A stored count below
    /// `groups` is raised to it (at `slot`). An advertised
    /// count that differs from the stored one (the [`Advertise`] switch moved across a
    /// restart) bumps the MetaData `seq_number` once. `node_id` is the discv5 node id as the
    /// spec's `uint256` (`U256::from_be_bytes(node_id.raw())`). The custody column indices of
    /// `node_id` at the count in effect are stored in the same write, unless the store has both.
    ///
    /// # Errors
    ///
    /// [`CustodyError::OutOfRange`] for `groups` or a stored count above `NUMBER_OF_CUSTODY_GROUPS`,
    /// [`CustodyError::SupernodeOff`] when the stored record is a configured supernode
    /// (`cgc` 128) and `groups` is 4 to 127, [`CustodyError::Store`] and [`CustodyError::Enr`].
    pub fn open_at_least(
        store: S,
        enr: E,
        node_id: U256,
        advertise: Advertise,
        slot: Slot,
        groups: u64,
    ) -> Result<Self, CustodyError> {
        let stored = store.load()?;
        let current = stored.unwrap_or_default();
        // `groups` 0 is a read of the stored count (`Custody::open`, `NodeCustody::open`).
        // A start that names a count below 128 after a configured supernode is refused.
        // A raise to 128 from the validators does not set that flag, so that node restarts.
        if current.configured_supernode
            && current.cgc == NUMBER_OF_CUSTODY_GROUPS
            && (CUSTODY_REQUIREMENT..NUMBER_OF_CUSTODY_GROUPS).contains(&groups)
        {
            return Err(CustodyError::SupernodeOff {
                stored: current.cgc,
                requested: groups,
            });
        }
        let configured_start = groups >= NUMBER_OF_CUSTODY_GROUPS;
        let groups = groups.max(CUSTODY_REQUIREMENT);
        let highest = current.cgc.max(groups);
        if highest > NUMBER_OF_CUSTODY_GROUPS {
            return Err(CustodyError::OutOfRange(highest));
        }
        let mut record = current;
        if record.cgc < groups {
            record.cgc = groups;
            record.cgc_set_slot = slot;
        }
        if configured_start {
            record.configured_supernode = true;
        }
        record.advertised_cgc = advertise.of(record.cgc);
        if stored.is_some() && record.advertised_cgc != current.advertised_cgc {
            record.metadata_seq += 1;
        }
        // Also when the record did not change: an older build stored the two in two steps, and a crash could
        // leave the columns of another count. The store writes nothing if it has both.
        let indices = das::custody_columns(node_id, record.cgc)
            .expect("cgc is at most NUMBER_OF_CUSTODY_GROUPS");
        store.save_with_columns(&record, &indices)?;
        let mut custody = Self {
            store,
            enr,
            node_id,
            advertise,
            record: Mutex::new(record),
        };
        custody.publish_enr()?;
        Ok(custody)
    }

    /// Raises the custody group count to `cgc`, set at `slot`. Returns whether it changed: the
    /// same count again is no change and bumps nothing.
    ///
    /// The new record is stored first; only then does it take effect. When the advertised
    /// count changes, the MetaData `seq_number` and the ENR `cgc` move once each.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Decrease`] for a count below the current one and
    /// [`CustodyError::OutOfRange`] above `NUMBER_OF_CUSTODY_GROUPS`, both with nothing
    /// changed; [`CustodyError::Store`] with nothing changed; [`CustodyError::Enr`]
    /// with the new count stored and in effect.
    pub fn set_cgc(&mut self, cgc: u64, slot: Slot) -> Result<bool, CustodyError> {
        let before = self.record();
        if cgc < before.cgc {
            return Err(CustodyError::Decrease {
                stored: before.cgc,
                requested: cgc,
            });
        }
        let raised = self.raise(cgc, slot)?;
        if self.advertised_cgc() != before.advertised_cgc {
            self.publish_enr()?;
        }
        Ok(raised)
    }

    /// Sets the ENR `cgc` to the advertised count again, after a [`CustodyError::Enr`].
    ///
    /// # Errors
    ///
    /// [`CustodyError::Enr`].
    pub fn publish_enr(&mut self) -> Result<(), CustodyError> {
        let advertised = self.advertised_cgc();
        Ok(self.enr.set_cgc(advertised)?)
    }
}

impl<S: CustodyStore, E> Custody<S, E> {
    /// [`Self::set_cgc`] for a count that is a minimum: one that is not above the current count
    /// changes nothing. It does not tell [`EnrCgc`].
    ///
    /// # Errors
    ///
    /// [`CustodyError::OutOfRange`] and [`CustodyError::Store`], as [`Self::set_cgc`].
    pub fn raise(&self, cgc: u64, slot: Slot) -> Result<bool, CustodyError> {
        if cgc > NUMBER_OF_CUSTODY_GROUPS {
            return Err(CustodyError::OutOfRange(cgc));
        }
        let mut record = self.lock();
        if cgc <= record.cgc {
            return Ok(false);
        }
        let advertised_cgc = self.advertise.of(cgc);
        let advertised_changed = advertised_cgc != record.advertised_cgc;
        let next = CustodyRecord {
            cgc,
            cgc_set_slot: slot,
            metadata_seq: record.metadata_seq + u64::from(advertised_changed),
            advertised_cgc,
            ..*record
        };
        let indices = das::custody_columns(self.node_id, cgc)
            .expect("cgc is at most NUMBER_OF_CUSTODY_GROUPS");
        self.store.save_with_columns(&next, &indices)?;
        *record = next;
        Ok(true)
    }

    /// Tells peers the attestation subnets `attnets` (bit `i` is subnet `i`) from now on. Returns
    /// the record that is in effect: new subnets come with the next MetaData `seq_number`, and
    /// the same ones again change nothing. The new record is stored before it takes effect.
    ///
    /// cl-p2p sets the ENR `attnets`, from the same body that gives it the MetaData.
    ///
    /// # Errors
    ///
    /// [`CustodyError::Store`] with nothing changed.
    pub fn set_attnets(&self, attnets: u64) -> Result<CustodyRecord, CustodyError> {
        let mut record = self.lock();
        if record.attnets != attnets {
            let next = CustodyRecord {
                attnets,
                metadata_seq: record.metadata_seq + 1,
                ..*record
            };
            self.store.save(&next)?;
            *record = next;
        }
        Ok(*record)
    }

    /// Tells peers the attestation subnets that the node ID has at `epoch` (`compute_subscribed_subnets`),
    /// as [`Self::set_attnets`] does. Returns the record that is in effect. If the store does not take the
    /// new subnets, the ones of before stay.
    pub fn rotate_attnets<P: EthSpec>(&self, epoch: Epoch) -> CustodyRecord {
        let before = self.record();
        let bits = das::compute_subscribed_subnets::<P>(self.node_id, epoch)
            .iter()
            .fold(0, |bits, subnet| bits | 1 << subnet);
        let record = self.set_attnets(bits).unwrap_or_else(|e| {
            tracing::warn!(error = %e, epoch, "the new attestation subnets are not stored: the old ones stay");
            before
        });
        if record != before {
            tracing::info!(
                epoch,
                attnets = ?subnets_of(record.attnets),
                before = ?subnets_of(before.attnets),
                metadata_seq = record.metadata_seq,
                "the attestation subnets changed"
            );
        }
        record
    }
}

impl<S, E> Custody<S, E> {
    fn lock(&self) -> MutexGuard<'_, CustodyRecord> {
        // A record is replaced whole, so a panic elsewhere leaves a good one.
        self.record.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The custody group count: what the node custodies and subscribes to.
    #[must_use]
    pub fn cgc(&self) -> u64 {
        self.record().cgc
    }

    /// The count peers are told (ENR `cgc`, MetaData `custody_group_count`).
    #[must_use]
    pub fn advertised_cgc(&self) -> u64 {
        self.record().advertised_cgc
    }

    /// The slot the count was last raised at.
    #[must_use]
    pub fn cgc_set_slot(&self) -> Slot {
        self.record().cgc_set_slot
    }

    /// The stored record.
    #[must_use]
    pub fn record(&self) -> CustodyRecord {
        *self.lock()
    }

    /// The local ENR handle.
    pub fn enr(&self) -> &E {
        &self.enr
    }

    /// `get_custody_groups(node_id, cgc)`.
    #[must_use]
    pub fn custody_groups(&self) -> Vec<u64> {
        das::get_custody_groups(self.node_id, self.cgc())
            .expect("the custody group count is checked against NUMBER_OF_CUSTODY_GROUPS")
    }

    /// The columns of every custody group, sorted.
    #[must_use]
    pub fn custody_columns(&self) -> Vec<ColumnIndex> {
        das::custody_columns(self.node_id, self.cgc())
            .expect("the custody group count is checked against NUMBER_OF_CUSTODY_GROUPS")
    }

    /// The `custodyColumns` of a forkchoiceUpdated: the columns of the advertised count
    /// (`gloas/fork-choice.md`, `notify_forkchoice_updated`). They differ from
    /// [`Self::custody_columns`] while the count is withheld. The EL then samples no column.
    #[must_use]
    pub fn forkchoice_custody_bits(&self) -> [u8; CUSTODY_COLUMN_BYTES] {
        let columns = das::custody_columns(self.node_id, self.advertised_cgc())
            .expect("the custody group count is checked against NUMBER_OF_CUSTODY_GROUPS");
        custody_column_bits(&columns)
    }

    /// Our MetaData v3 (`ReqRespService/GetMetadata`): the attestation subnets of the backbone,
    /// no sync subnets, and the advertised custody group count.
    #[must_use]
    pub fn metadata(&self) -> pb::GetMetadataResponse {
        let record = self.record();
        pb::GetMetadataResponse {
            seq_number: record.metadata_seq,
            // SSZ: bit `i` is bit `i % 8` of byte `i / 8`.
            attnets: record.attnets.to_le_bytes().to_vec(),
            syncnets: vec![0; SYNCNETS_BYTES],
            custody_group_count: record.advertised_cgc,
        }
    }

    /// The `WatchSubscriptions` body for cl-p2p: the attestation subnets and the custody columns
    /// under each of `fork_digests` (the current digest, and the next one ahead of a fork or BPO
    /// boundary).
    #[must_use]
    pub fn subscriptions(&self, fork_digests: &[[u8; 4]]) -> pb::WatchSubscriptionsResponseBody {
        let record = self.record();
        pb::WatchSubscriptionsResponseBody {
            attnets: subnets_of(record.attnets),
            metadata_seq: record.metadata_seq,
            syncnets: Vec::new(),
            custody_columns: self.custody_columns(),
            fork_digests: fork_digests.iter().map(|d| d.to_vec()).collect(),
        }
    }
}

/// The subnets whose bit is set in `attnets`, ascending.
#[must_use]
pub fn subnets_of(attnets: u64) -> Vec<u32> {
    (0..u64::BITS)
        .filter(|subnet| attnets >> subnet & 1 == 1)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cl_chain_columns::Column;
    use cl_discv5::enr::{build_local_enr, CombinedKey, Enr, EnrFields, LocalAddr};
    use p2p_wire::enr::{EnrForkId, ForkFields};
    use std::cell::{Cell, RefCell};
    use std::net::Ipv4Addr;

    /// The ENR as cl-discv5 holds it: the record and the key that signs it.
    struct LocalEnr {
        enr: Enr,
        key: CombinedKey,
    }

    impl LocalEnr {
        fn new() -> Self {
            let key = CombinedKey::generate_secp256k1();
            let fork = ForkFields {
                eth2: EnrForkId {
                    fork_digest: [1, 2, 3, 4],
                    next_fork_version: [0; 4],
                    next_fork_epoch: u64::MAX,
                },
                nfd: [0; 4],
            };
            let addr = LocalAddr::new(Ipv4Addr::LOCALHOST);
            let enr = build_local_enr(&key, &fork, 0, &addr).unwrap();
            Self { enr, key }
        }

        fn cgc(&self) -> Option<u64> {
            EnrFields::read(&self.enr).unwrap().cgc
        }
    }

    impl EnrCgc for LocalEnr {
        fn set_cgc(&mut self, cgc: u64) -> Result<(), EnrError> {
            cl_discv5::enr::set_cgc(&mut self.enr, &self.key, cgc)
                .map(drop)
                .map_err(|e| EnrError(e.to_string()))
        }
    }

    /// A node id with a known custody set.
    const NODE: U256 = U256::MAX;

    fn open(dir: &tempfile::TempDir, advertise: Advertise) -> Custody<ColumnWriter, LocalEnr> {
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        Custody::open(writer, LocalEnr::new(), NODE, advertise, 100).unwrap()
    }

    /// Exit 9c: by default the ENR advertises `cgc` = 4, the custody the node serves.
    #[test]
    fn by_default_the_enr_advertises_cgc_4() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, Advertise::default());
        assert_eq!(custody.enr().cgc(), Some(CUSTODY_REQUIREMENT));
        assert_eq!(custody.enr().cgc(), Some(4));
        assert_eq!(custody.advertised_cgc(), 4);
        assert_eq!(custody.metadata().custody_group_count, 4);
        // Across a restart too.
        drop(custody);
        assert_eq!(open(&dir, Advertise::default()).enr().cgc(), Some(4));
    }

    #[test]
    fn a_first_start_custodies_four_groups_and_the_enr_says_four() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, Advertise::Custody);
        assert_eq!(custody.cgc(), CUSTODY_REQUIREMENT);
        assert_eq!(custody.cgc_set_slot(), 100);
        assert_eq!(custody.enr().cgc(), Some(4));
        assert_eq!(custody.metadata().custody_group_count, 4);
        assert_eq!(custody.custody_groups(), vec![1, 47, 87, 102]);
        assert_eq!(custody.custody_columns(), vec![1, 47, 87, 102]);
    }

    #[test]
    fn refuse_decrease() {
        let dir = tempfile::tempdir().unwrap();
        let mut custody = open(&dir, Advertise::Custody);
        assert_eq!(custody.cgc(), 4);
        let err = custody.set_cgc(2, 200).unwrap_err();
        assert!(
            matches!(
                err,
                CustodyError::Decrease {
                    stored: 4,
                    requested: 2
                }
            ),
            "{err:?}"
        );
        assert_eq!(custody.cgc(), 4);
        assert_eq!(custody.cgc_set_slot(), 100);
        let stored = custody.store.load().unwrap().unwrap();
        assert_eq!((stored.cgc, stored.cgc_set_slot), (4, 100));
    }

    #[test]
    fn metadata_seq_bumps() {
        let dir = tempfile::tempdir().unwrap();
        let mut custody = open(&dir, Advertise::Custody);
        let (meta_seq, enr_seq) = (custody.metadata().seq_number, custody.enr().enr.seq());

        assert!(custody.set_cgc(8, 200).unwrap());
        assert_eq!(custody.metadata().seq_number, meta_seq + 1);
        assert_eq!(custody.enr().enr.seq(), enr_seq + 1);
        assert_eq!(custody.metadata().custody_group_count, 8);
        assert_eq!(custody.enr().cgc(), Some(8));
        assert_eq!(custody.cgc_set_slot(), 200);

        // The same count again, and a refused decrease, bump nothing.
        assert!(!custody.set_cgc(8, 300).unwrap());
        assert!(custody.set_cgc(4, 300).is_err());
        assert_eq!(custody.metadata().seq_number, meta_seq + 1);
        assert_eq!(custody.enr().enr.seq(), enr_seq + 1);
        assert_eq!(custody.cgc_set_slot(), 200);
        assert_eq!(
            custody.store.load().unwrap().unwrap().metadata_seq,
            meta_seq + 1
        );
    }

    /// Withheld: peers are told 0, the node still custodies its groups, and a raise moves
    /// neither the MetaData nor the ENR.
    #[test]
    fn a_withheld_count_advertises_zero() {
        let dir = tempfile::tempdir().unwrap();
        let mut custody = open(&dir, Advertise::Withheld);
        assert_eq!(custody.advertised_cgc(), 0);
        assert_eq!(custody.enr().cgc(), Some(0));
        assert_eq!(custody.custody_columns().len(), 4);
        let (meta_seq, enr_seq) = (custody.metadata().seq_number, custody.enr().enr.seq());
        assert!(custody.set_cgc(8, 200).unwrap());
        assert_eq!(custody.custody_columns().len(), 8);
        assert_eq!(custody.metadata().seq_number, meta_seq);
        assert_eq!(custody.metadata().custody_group_count, 0);
        assert_eq!(custody.enr().enr.seq(), enr_seq);
    }

    /// The custody bits of a forkchoiceUpdated are the columns of the count that peers are told
    /// (`gloas/fork-choice.md`, `notify_forkchoice_updated`): none while it is withheld, also
    /// after a raise, and the custody columns otherwise.
    #[test]
    fn the_forkchoice_custody_bits_follow_the_advertised_count() {
        for (advertise, want) in [(Advertise::Custody, [4, 8]), (Advertise::Withheld, [0, 0])] {
            let dir = tempfile::tempdir().unwrap();
            let mut custody = open(&dir, advertise);
            for (cgc, advertised) in [4, 8].into_iter().zip(want) {
                custody.set_cgc(cgc, 200).unwrap();
                let columns = das::custody_columns(NODE, advertised).unwrap();
                assert_eq!(columns.len() as u64, advertised);
                assert_eq!(
                    custody.forkchoice_custody_bits(),
                    custody_column_bits(&columns),
                    "{advertise:?} at {cgc}"
                );
            }
        }
    }

    /// Turning the switch on across a restart changes the MetaData: one seq bump.
    #[test]
    fn turning_advertising_on_bumps_the_seq_once() {
        let dir = tempfile::tempdir().unwrap();
        let seq = open(&dir, Advertise::Withheld).metadata().seq_number;
        let custody = open(&dir, Advertise::Custody);
        assert_eq!(custody.metadata().seq_number, seq + 1);
        assert_eq!(custody.enr().cgc(), Some(4));
        drop(custody);
        assert_eq!(
            open(&dir, Advertise::Custody).metadata().seq_number,
            seq + 1
        );
    }

    #[test]
    fn counts_past_the_group_count_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut custody = open(&dir, Advertise::Custody);
        let err = custody.set_cgc(129, 200).unwrap_err();
        assert!(matches!(err, CustodyError::OutOfRange(129)), "{err:?}");
        assert!(custody.set_cgc(128, 200).unwrap());
        assert_eq!(custody.custody_columns(), (0..128).collect::<Vec<_>>());
    }

    /// A supernode advertises `cgc` 128 in the ENR and in the MetaData. The subscriptions
    /// name each of the 128 columns.
    #[test]
    fn supernode_cgc_128() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let custody = Custody::open_at_least(
            writer,
            LocalEnr::new(),
            NODE,
            Advertise::Custody,
            100,
            NUMBER_OF_CUSTODY_GROUPS,
        )
        .unwrap();
        assert_eq!(custody.cgc(), NUMBER_OF_CUSTODY_GROUPS);
        assert_eq!(custody.enr().cgc(), Some(128));
        assert_eq!(custody.metadata().custody_group_count, 128);
        let body = custody.subscriptions(&[[1, 2, 3, 4]]);
        assert_eq!(body.custody_columns, (0..128).collect::<Vec<_>>());
        assert_eq!(custody.custody_groups(), (0..128).collect::<Vec<_>>());
    }

    /// A restart with supernode off after it was on is refused. A wiped DB starts again
    /// with the least count. The stored count stays 128 until that wipe.
    #[test]
    fn cgc_never_decreases() {
        let dir = tempfile::tempdir().unwrap();
        {
            let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
            let custody = Custody::open_at_least(
                writer,
                LocalEnr::new(),
                NODE,
                Advertise::Custody,
                100,
                NUMBER_OF_CUSTODY_GROUPS,
            )
            .unwrap();
            assert_eq!(custody.cgc(), 128);
            assert_eq!(custody.enr().cgc(), Some(128));
        }
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let err = match Custody::open_at_least(
            writer,
            LocalEnr::new(),
            NODE,
            Advertise::Custody,
            200,
            CUSTODY_REQUIREMENT,
        ) {
            Err(err) => err,
            Ok(_) => panic!("a restart with supernode off must refuse"),
        };
        assert!(
            matches!(
                err,
                CustodyError::SupernodeOff {
                    stored: 128,
                    requested: 4
                }
            ),
            "{err:?}"
        );
        let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
        let kept = Custody::open_at_least(
            writer,
            LocalEnr::new(),
            NODE,
            Advertise::Custody,
            300,
            NUMBER_OF_CUSTODY_GROUPS,
        )
        .unwrap();
        assert_eq!(kept.cgc(), 128, "a restart with supernode on still starts");
        drop(kept);

        let wiped = tempfile::tempdir().unwrap();
        let writer = ColumnWriter::open_seeded(wiped.path()).unwrap();
        let custody = Custody::open_at_least(
            writer,
            LocalEnr::new(),
            NODE,
            Advertise::Custody,
            400,
            CUSTODY_REQUIREMENT,
        )
        .unwrap();
        assert_eq!(custody.cgc(), CUSTODY_REQUIREMENT);
    }

    #[test]
    fn a_stored_count_below_the_requirement_is_raised() {
        let dir = tempfile::tempdir().unwrap();
        ColumnWriter::open_seeded(dir.path())
            .unwrap()
            .set_cgc(0)
            .unwrap();
        let custody = open(&dir, Advertise::Custody);
        assert_eq!((custody.cgc(), custody.cgc_set_slot()), (4, 100));
        assert_eq!(custody.store.load().unwrap().unwrap().cgc, 4);
    }

    #[test]
    fn the_subscriptions_are_the_custody_columns_per_digest() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, Advertise::Withheld);
        let body = custody.subscriptions(&[[1, 2, 3, 4], [5, 6, 7, 8]]);
        assert_eq!(body.custody_columns, vec![1, 47, 87, 102]);
        assert_eq!(body.fork_digests, vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]]);
        assert!(body.attnets.is_empty() && body.syncnets.is_empty());
        let meta = custody.metadata();
        assert_eq!((meta.attnets.len(), meta.syncnets.len()), (8, 1));
    }

    /// A store that fails on demand.
    #[derive(Debug, Default)]
    struct FlakyStore {
        record: RefCell<Option<CustodyRecord>>,
        fail_load: bool,
        fail_save: RefCell<bool>,
    }

    impl CustodyStore for FlakyStore {
        fn load(&self) -> Result<Option<CustodyRecord>, cl_chain_columns::Error> {
            if self.fail_load {
                return Err(cl_chain_columns::Error::MapFull);
            }
            Ok(*self.record.borrow())
        }

        fn save(&self, record: &CustodyRecord) -> Result<(), cl_chain_columns::Error> {
            if *self.fail_save.borrow() {
                return Err(cl_chain_columns::Error::MapFull);
            }
            *self.record.borrow_mut() = Some(*record);
            Ok(())
        }
    }

    /// An ENR that refuses on demand and counts the updates it took.
    #[derive(Debug, Default)]
    struct FlakyEnr {
        fail: bool,
        set: Vec<u64>,
    }

    impl EnrCgc for FlakyEnr {
        fn set_cgc(&mut self, cgc: u64) -> Result<(), EnrError> {
            if self.fail {
                return Err(EnrError("discv5 down".into()));
            }
            self.set.push(cgc);
            Ok(())
        }
    }

    #[test]
    fn a_failed_save_changes_nothing() {
        let mut custody = Custody::open(
            FlakyStore::default(),
            FlakyEnr::default(),
            NODE,
            Advertise::Custody,
            1,
        )
        .unwrap();
        *custody.store.fail_save.borrow_mut() = true;
        let err = custody.set_cgc(8, 2).unwrap_err();
        assert!(matches!(err, CustodyError::Store(_)), "{err:?}");
        assert_eq!((custody.cgc(), custody.metadata().seq_number), (4, 0));
        assert_eq!(custody.enr().set, vec![4]);

        let failing = FlakyStore {
            fail_load: true,
            ..FlakyStore::default()
        };
        let err =
            Custody::open(failing, FlakyEnr::default(), NODE, Advertise::Custody, 1).unwrap_err();
        assert!(matches!(err, CustodyError::Store(_)), "{err:?}");
    }

    /// The column store, where the write of the custody columns fails after the one of the record while
    /// `fail` is set.
    struct NoColumns {
        writer: Arc<ColumnWriter>,
        fail: Cell<bool>,
    }

    impl CustodyStore for NoColumns {
        fn load(&self) -> Result<Option<CustodyRecord>, cl_chain_columns::Error> {
            self.writer.load()
        }

        fn save(&self, record: &CustodyRecord) -> Result<(), cl_chain_columns::Error> {
            self.writer.save(record)
        }

        fn save_with_columns(
            &self,
            record: &CustodyRecord,
            indices: &[u64],
        ) -> Result<(), cl_chain_columns::Error> {
            let bad = [das::NUMBER_OF_COLUMNS];
            let indices = if self.fail.get() { &bad } else { indices };
            self.writer.save_with_columns(record, indices)
        }
    }

    /// The count, its columns and the incomplete slot go to the store together. If one of them fails, the
    /// store and the memory keep the old count, and the next change of the record is still taken.
    #[test]
    fn a_raise_that_fails_halfway_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let store = NoColumns {
            writer: Arc::clone(&writer),
            fail: Cell::new(false),
        };
        let mut custody =
            Custody::open(store, FlakyEnr::default(), NODE, Advertise::Custody, 1).unwrap();
        let columns: Vec<_> = custody.custody_columns();
        let ssz = [7];
        let held = columns.iter().map(|&index| Column { index, ssz: &ssz });
        let held: Vec<_> = held.collect();
        writer.write_columns(5, &[5; 32], &held).unwrap();
        let before = (custody.record(), writer.rw_txns_committed());

        custody.store.fail.set(true);
        let err = custody.set_cgc(8, 5).unwrap_err();
        assert!(matches!(err, CustodyError::Store(_)), "{err:?}");
        assert_eq!((custody.record(), writer.rw_txns_committed()), before);
        assert_eq!(custody.store.load().unwrap(), Some(before.0));
        assert_eq!(writer.reader().incomplete_slot().unwrap(), None);
        let after = custody.set_attnets(0b11).unwrap();
        assert_eq!((after.cgc, after.metadata_seq), (4, 1));

        custody.store.fail.set(false);
        let before = writer.rw_txns_committed();
        assert!(custody.set_cgc(8, 5).unwrap());
        assert_eq!(writer.rw_txns_committed(), before + 1);
        assert_eq!(writer.reader().incomplete_slot().unwrap(), Some(5));
    }

    /// New subnets take one `seq_number` each time and the same ones take none, across restarts
    /// too. The count and the subnets keep each other's values.
    #[test]
    fn attnets_bump_the_seq_once_per_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut custody = open(&dir, Advertise::Custody);
        let told = |custody: &Custody<ColumnWriter, LocalEnr>| {
            let metadata = custody.metadata();
            (metadata.attnets, metadata.seq_number)
        };
        assert_eq!(told(&custody), (vec![0; 8], 0));
        let (first, second) = (1 << 63 | 1, 0b11 << 8);
        for _ in 0..2 {
            let record = custody.set_attnets(first).unwrap();
            assert_eq!((record.attnets, record.metadata_seq), (first, 1));
        }
        assert_eq!(told(&custody), (vec![1, 0, 0, 0, 0, 0, 0, 0x80], 1));
        assert!(custody.set_cgc(8, 200).unwrap());
        assert_eq!(told(&custody), (vec![1, 0, 0, 0, 0, 0, 0, 0x80], 2));
        drop(custody);

        // The same period goes on after the restart, then the node rotates.
        let custody = open(&dir, Advertise::Custody);
        assert_eq!(custody.set_attnets(first).unwrap().metadata_seq, 2);
        assert_eq!(custody.set_attnets(second).unwrap().metadata_seq, 3);
        assert_eq!(custody.cgc(), 8);
        let body = custody.subscriptions(&[[1; 4]]);
        assert_eq!((body.attnets, body.metadata_seq), (vec![8, 9], 3));
        drop(custody);

        // A rotation while the node was down.
        let custody = open(&dir, Advertise::Custody);
        assert_eq!(custody.set_attnets(first).unwrap().metadata_seq, 4);
    }

    /// Subnets that the store did not take are not told.
    #[test]
    fn attnets_that_are_not_stored_are_not_told() {
        let store = FlakyStore::default();
        let custody =
            Custody::open(store, FlakyEnr::default(), NODE, Advertise::Custody, 1).unwrap();
        let before = custody.set_attnets(0b11).unwrap();
        *custody.store.fail_save.borrow_mut() = true;
        let err = custody.set_attnets(0b110).unwrap_err();
        assert!(matches!(err, CustodyError::Store(_)), "{err:?}");
        assert_eq!(custody.record(), before);
        *custody.store.fail_save.borrow_mut() = false;
        let after = custody.set_attnets(0b110).unwrap();
        assert_eq!(after.metadata_seq, before.metadata_seq + 1);
    }

    #[test]
    fn a_failed_enr_update_keeps_the_new_count_and_can_be_retried() {
        let mut custody = Custody::open(
            FlakyStore::default(),
            FlakyEnr::default(),
            NODE,
            Advertise::Custody,
            1,
        )
        .unwrap();
        custody.enr.fail = true;
        let err = custody.set_cgc(8, 2).unwrap_err();
        assert!(matches!(err, CustodyError::Enr(_)), "{err}");
        assert_eq!(custody.cgc(), 8);
        assert_eq!(custody.store.load().unwrap().unwrap().cgc, 8);
        custody.enr.fail = false;
        custody.publish_enr().unwrap();
        assert_eq!(custody.enr().set, vec![4, 8]);
    }

    #[test]
    fn a_corrupt_stored_count_is_refused() {
        let store = FlakyStore {
            record: RefCell::new(Some(CustodyRecord {
                cgc: 200,
                ..CustodyRecord::default()
            })),
            ..FlakyStore::default()
        };
        let err =
            Custody::open(store, FlakyEnr::default(), NODE, Advertise::Custody, 1).unwrap_err();
        assert!(matches!(err, CustodyError::OutOfRange(200)), "{err:?}");
    }

    #[test]
    fn the_writer_is_shared_through_an_arc() {
        let dir = tempfile::tempdir().unwrap();
        let writer = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let custody = Custody::open(
            writer.clone(),
            FlakyEnr::default(),
            NODE,
            Advertise::Custody,
            1,
        )
        .unwrap();
        assert_eq!(writer.reader().custody().unwrap(), Some(custody.record()));
    }
}
