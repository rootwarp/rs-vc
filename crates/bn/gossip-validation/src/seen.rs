//! The spec's `Seen` (`gloas/p2p-interface.md` L188-219), for the topics of this crate.
//!
//! A validation function only reads `Seen`. Its [`Verdict::Pending`] carries a [`SeenKey`], and
//! [`Seen::resolve`] adds that key only for a valid signature, the last check of a topic. Thus
//! `Seen` holds only fully valid messages: a copy with an invalid signature, or one that the
//! verifier gave no verdict on, leaves it unchanged, and a later valid copy can still pass.
//!
//! # Bounds
//!
//! The spec does not prune `Seen`, so its sets grow for as long as the node runs. The three sets
//! of [`crate::ops`] hold validator indices. An index goes in only with a valid signature of that
//! validator of the registry, so no set has more entries than the registry, whatever a peer sends.
//! Nothing prunes them: without its index, a late copy of a slashing that is already in the chain
//! is REJECT, and the peer that sends it can be honest.
//!
//! The aggregates ([`crate::aggregate_and_proof`]) are kept by target epoch. A valid one first
//! removes each epoch before the previous one at its time, and the floor
//! ([`Seen::min_aggregate_epoch`]) does not decrease. So `Seen` keeps at most three epochs: the
//! previous one, the current one, and the next one within the clock disparity. In an epoch each
//! ACCEPT is of another aggregator, a member of the one committee that it signs for, and adds at
//! most one list of at most `MAX_VALIDATORS_PER_COMMITTEE` bits (256 bytes). The selection proof is
//! a signature that a validator cannot choose, and it selects about 16 members of a committee
//! (each one, if the committee is below 32). That is about 32,768 for a mainnet epoch.
//!
//! The attestations ([`crate::attestation`]) are kept by target epoch too, with the same rule and a
//! floor of their own ([`Seen::min_attestation_epoch`]), so `Seen` keeps at most three epochs. In an
//! epoch each ACCEPT is of another validator, a member of the one committee that it signs for, so an
//! epoch has at most one index of 8 bytes for each active validator. A node gets only the
//! validators of the subnets that it subscribes to.
//!
//! The column keys ([`crate::data_column_sidecar`]) are one entry of 128 bits for each block root,
//! with the slot of the block. An entry needs a block with a post-state in the store and a column
//! with valid proofs, so a column of a made-up root adds nothing. A valid column first removes
//! the entries up to the finalized slot at its check, and the floor
//! ([`Seen::min_data_column_sidecar_slot`]) does not decrease. Without finality the bound is
//! [`MAX_DATA_COLUMN_SIDECAR_SEEN_BLOCKS`]: past it, the oldest slot goes, and the floor moves past
//! that slot.
//!
//! The bids ([`crate::execution_payload_bid`]) are kept by slot, parent and builder. A valid bid
//! first removes each slot before the oldest current one at its check, and the floor
//! ([`Seen::min_execution_payload_bid_slot`]) does not decrease. A bid is for the current or the
//! next slot, so `Seen` keeps at most three slots with a normal clock, and never more than
//! [`MAX_EXECUTION_PAYLOAD_BID_SEEN_SLOTS`]. A slot has at most
//! [`MAX_EXECUTION_PAYLOAD_BID_PARENTS`] parents, each of them on the head branch at its time, and a
//! parent at most [`MAX_EXECUTION_PAYLOAD_BID_BUILDERS`] builders of 8 bytes. An entry needs the
//! valid signature of an active builder and a value above each earlier one. At a limit a bid of a
//! new builder or parent is IGNORE, and each entry stays.
//!
//! The block keys have the bounds of [`crate::beacon_block`], and two parts of `Seen` have bounds by
//! slot:
//!
//! - the envelope keys (`seen.execution_payload_envelopes`), with the payloads of their
//!   envelopes (`seen.execution_payloads`), by `payload.slot_number`;
//! - the payload attestation keys (`seen.payload_attestation_validators`), by `data.slot`.
//!
//! The two parts have the same bounds, each with its own floor and limits. Only a valid key
//! changes them, so an invalid copy removes nothing and uses no capacity.
//!
//! - **Clock disparity.** A message of slot `s` passes the current slot check
//!   ([`is_current_slot`]) until `end(s) + MAXIMUM_GOSSIP_CLOCK_DISPARITY`, where `end(s)` is
//!   the start of slot `s + 1`. After that time no payload attestation message of `s` passes
//!   the check again, so its keys are not necessary. The spec has no such check for an
//!   envelope, and `Seen` uses the same time for it: [`crate::execution_payload`] records this
//!   deviation. A key carries the oldest slot that is current at the time of its check
//!   ([`oldest_current_slot`]), and [`Seen::resolve`] removes each slot before it. That slot is
//!   the floor ([`Seen::min_execution_payload_envelope_slot`],
//!   [`Seen::min_payload_attestation_slot`]). A caller can also prune with no valid message:
//!   [`Seen::prune_execution_payload_envelopes`] and [`Seen::prune_payload_attestations`].
//! - **Below the floor.** A key of a slot before the floor is never ACCEPT, and does not add
//!   the slot again. Two copies of a message can both be pending while the slot is kept, and
//!   the slot can go before the floor after the first copy accepts. Thus `Seen` keeps the keys
//!   of the last slot before the floor ([`Seen::has_pruned_execution_payload_envelope`],
//!   [`Seen::has_pruned_payload_attestation`]) until the floor moves again. A key of that
//!   record is IGNORE as a duplicate. Any other key before the floor is IGNORE as not current.
//!   The validation of a message before the floor is IGNORE for the same reasons. The record
//!   has no payload: the payloads of a slot go with the slot.
//! - **Monotonic clock.** The prune assumes that the time does not decrease from one call to
//!   the next. A prune with an earlier time does not lower the floor and changes nothing. If
//!   the time goes back, a slot before the floor can be current again, but the validation of a
//!   message of that slot is still IGNORE.
//! - **Slots.** `Seen` keeps at most [`MAX_EXECUTION_PAYLOAD_ENVELOPE_SEEN_SLOTS`] slots of
//!   envelope keys and [`MAX_PAYLOAD_ATTESTATION_SEEN_SLOTS`] slots of payload attestation
//!   keys. A new slot past a limit removes the oldest slot and moves the floor past it, as a
//!   prune does. Thus a message of the removed slot is never ACCEPT again. A clock that moves
//!   normally keeps at most two slots current at a time. The limits are for a clock that
//!   jumps, or a slot duration that is very short.
//! - **Keys of a slot.** A slot keeps at most [`MAX_EXECUTION_PAYLOAD_ENVELOPES_PER_SLOT`]
//!   envelope keys, and [`MAX_PAYLOAD_ATTESTATION_HEADS_PER_SLOT`] times `PTC_SIZE` payload
//!   attestation keys. At a limit, a new key of the slot is IGNORE
//!   ([`IgnoreReason::ExecutionPayloadEnvelopeSlotFull`],
//!   [`IgnoreReason::PayloadAttestationSlotFull`]), and the keys of the full slot (and, for
//!   envelopes, its payloads) do not change. [`Seen::resolve`] still removes the slots before
//!   the oldest current slot of the key first, as for each valid key. Each key that `Seen`
//!   keeps stays a duplicate until the floor passes its slot, so no copy of a message is
//!   ACCEPT twice. A valid first message of a new key in a full slot is IGNORE: it is not
//!   propagated, and its peer is not penalized. To remove the oldest key instead lets a copy of
//!   its message pass again, and a record of each removed key has no bound.
//!
//!   The bid of a block names one builder, so a slot has one envelope key for each block of
//!   the slot: more than one only if its proposer equivocates. The PTC check reads
//!   `get_ptc(head_state, data.slot)` of the head at the time of the check, and the head can
//!   change in a slot. Each head can have another PTC for the slot, so a slot can admit the
//!   union of the PTCs of its heads: more than `PTC_SIZE` validators.
//!
//! [`is_current_slot`]: crate::is_current_slot
//! [`oldest_current_slot`]: crate::oldest_current_slot

use crate::payload_attestation::oldest_current_slot;
use crate::verdict::{Failure, IgnoreReason, RejectReason, Verdict};
use crate::StoreView;
use consensus_types::das::NUMBER_OF_COLUMNS;
use consensus_types::primitives::{
    BuilderIndex, ColumnIndex, CommitteeIndex, Epoch, Gwei, Hash32, Root, Slot, ValidatorIndex,
};
use ssz::ProgressiveBitList;
use state_transition::{BackendError, Preset};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// The most slots of envelope keys that [`Seen`] keeps. A new slot past the limit removes the
/// oldest slot with its payloads, and the floor moves past that slot.
pub const MAX_EXECUTION_PAYLOAD_ENVELOPE_SEEN_SLOTS: usize = 8;

/// The most envelope keys that [`Seen`] keeps for a slot: one for each block of the slot. A new
/// key past the limit is IGNORE ([`IgnoreReason::ExecutionPayloadEnvelopeSlotFull`]), and the
/// slot keeps each key and payload that it has.
pub const MAX_EXECUTION_PAYLOAD_ENVELOPES_PER_SLOT: usize = 16;

/// The most slots of payload attestation keys that [`Seen`] keeps. A new slot past the limit
/// removes the oldest slot, and the floor moves past that slot.
pub const MAX_PAYLOAD_ATTESTATION_SEEN_SLOTS: usize = 8;

/// The most heads of a slot whose PTCs [`Seen`] keeps in full: a slot keeps at most this
/// number times `PTC_SIZE` validators (64 in the minimal preset, 2,048 in the mainnet preset).
/// A new validator past the limit is IGNORE ([`IgnoreReason::PayloadAttestationSlotFull`]), and
/// the slot keeps each validator that it has.
pub const MAX_PAYLOAD_ATTESTATION_HEADS_PER_SLOT: usize = 4;

/// The most block keys that [`Seen`] keeps \[est\]: more than two days of mainnet slots with
/// no finality. Past it, the oldest slot goes, and the floor moves past that slot.
pub const MAX_BEACON_BLOCK_SEEN_KEYS: usize = 16_384;

/// The most blocks whose column keys [`Seen`] keeps \[est\]: more than two days of mainnet slots
/// with no finality. Past it, the oldest slot goes, and the floor moves past that slot.
pub const MAX_DATA_COLUMN_SIDECAR_SEEN_BLOCKS: usize = 16_384;

/// The most slots of bids that [`Seen`] keeps. A new slot past the limit removes the oldest slot,
/// and the floor moves past that slot.
pub const MAX_EXECUTION_PAYLOAD_BID_SEEN_SLOTS: usize = 8;

/// The most parents (block hash and block root) of a slot whose bids [`Seen`] keeps \[est\]. One
/// head gives at most three: its own payload, and the payload and the block before it.
pub const MAX_EXECUTION_PAYLOAD_BID_PARENTS: usize = 16;

/// The most builders whose bids [`Seen`] keeps for one slot and parent \[est\]. To fill it, a party
/// needs this number of active builders, each with more than `MIN_DEPOSIT_AMOUNT` (1 ETH).
pub const MAX_EXECUTION_PAYLOAD_BID_BUILDERS: usize = 16_384;

/// The keys of the fully valid gossip messages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// `seen.execution_payload_envelopes` and `seen.execution_payloads`, by the slot of the
    /// payload.
    execution_payload_envelopes: BTreeMap<Slot, SlotEnvelopes>,
    /// The oldest slot of the envelope keys: the floor. It only increases, and the slots before
    /// it are removed.
    min_execution_payload_envelope_slot: Slot,
    /// The envelope keys of the last slot before the floor, as the prune that moved the floor
    /// found them. The next move of the floor replaces them.
    pruned_execution_payload_envelopes: Option<(Slot, HashSet<(Root, BuilderIndex)>)>,
    /// `seen.payload_attestation_validators`, by slot.
    payload_attestation_validators: BTreeMap<Slot, HashSet<ValidatorIndex>>,
    /// The oldest slot of the payload attestation keys: the floor. It only increases, and the
    /// slots before it are removed.
    min_payload_attestation_slot: Slot,
    /// The validators of the last slot before the floor, as the prune that moved the floor
    /// found them. The next move of the floor replaces them.
    pruned_payload_attestations: Option<(Slot, HashSet<ValidatorIndex>)>,
    /// `seen.proposer_slots`, the keys of the blocks.
    proposer_slots: BTreeSet<(Slot, ValidatorIndex)>,
    /// The oldest slot of the block keys: the floor. It only increases, and the keys of the
    /// slots before it are removed.
    min_beacon_block_slot: Slot,
    /// `seen.voluntary_exit_indices`.
    voluntary_exit_indices: HashSet<ValidatorIndex>,
    /// `seen.proposer_slashing_indices`.
    proposer_slashing_indices: HashSet<ValidatorIndex>,
    /// `seen.attester_slashing_indices`.
    attester_slashing_indices: HashSet<ValidatorIndex>,
    /// `seen.aggregator_epochs` and `seen.aggregate_data_roots`, by target epoch.
    aggregates: BTreeMap<Epoch, EpochAggregates>,
    /// The oldest target epoch of `aggregates`: the floor. It only increases, and the epochs
    /// before it are removed.
    min_aggregate_epoch: Epoch,
    /// `seen.attestation_validator_epochs`, by target epoch.
    attestations: BTreeMap<Epoch, HashSet<ValidatorIndex>>,
    /// The oldest target epoch of `attestations`: the floor. It only increases, and the epochs
    /// before it are removed.
    min_attestation_epoch: Epoch,
    /// `seen.data_column_sidecar_tuples`, by block root.
    data_column_sidecars: HashMap<Root, BlockColumns>,
    /// The oldest slot of `data_column_sidecars`: the floor. It only increases, and the blocks of
    /// the slots before it are removed.
    min_data_column_sidecar_slot: Slot,
    /// `seen.execution_payload_bids` and `seen.best_execution_payload_bid`, by slot and parent.
    execution_payload_bids: BTreeMap<Slot, HashMap<BidParent, ParentBids>>,
    /// The oldest slot of `execution_payload_bids`: the floor. It only increases, and the slots
    /// before it are removed.
    min_execution_payload_bid_slot: Slot,
}

/// `(bid.parent_block_hash, bid.parent_block_root)`.
pub(crate) type BidParent = (Hash32, Root);

/// The bids for one slot and parent.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ParentBids {
    /// The builders of `seen.execution_payload_bids`.
    builders: HashSet<BuilderIndex>,
    /// `seen.best_execution_payload_bid`. It only increases.
    best: Gwei,
}

/// The column keys of one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BlockColumns {
    slot: Slot,
    /// Bit `index` for each column index that is seen.
    columns: u128,
}

const _: () = assert!(NUMBER_OF_COLUMNS == u128::BITS as u64);

/// The bit of column `index`, or 0 for an index that is not below `NUMBER_OF_COLUMNS`.
fn column_bit(index: ColumnIndex) -> u128 {
    u32::try_from(index)
        .ok()
        .and_then(|index| 1_u128.checked_shl(index))
        .unwrap_or(0)
}

/// The keys of the aggregates of one target epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EpochAggregates {
    /// `seen.aggregator_epochs` of the epoch.
    aggregators: HashSet<ValidatorIndex>,
    /// `seen.aggregate_data_roots` of the data of the epoch, by data root and committee. No list
    /// of bits has each bit of another one of its key.
    bits: HashMap<(Root, CommitteeIndex), Vec<ProgressiveBitList>>,
}

/// `prior` is a non-strict superset of `bits` (`is_non_strict_superset`,
/// `phase0/p2p-interface.md` L437-453). Bits of another length are not of the same committee.
fn has_each_bit(prior: &ProgressiveBitList, bits: &ProgressiveBitList) -> bool {
    prior.len() == bits.len() && bits.is_subset(prior)
}

/// The envelope keys of one slot, and the payloads of their envelopes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SlotEnvelopes {
    /// The keys of `seen.execution_payload_envelopes` of the slot.
    envelopes: HashSet<(Root, BuilderIndex)>,
    /// `seen.execution_payloads` of the envelopes of the slot, with only what its readers need
    /// of each payload.
    payloads: HashMap<Hash32, SeenPayload>,
}

/// What `seen.execution_payloads[block_hash]` keeps of a payload. The spec keeps the whole
/// payload, and its reader (the `execution_payload_bid` topic) reads only `gas_limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeenPayload {
    /// `payload.gas_limit`.
    pub gas_limit: u64,
}

/// The key of a pending message, which [`Seen::resolve`] adds once the message is fully valid.
/// Only the validation functions of this crate make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenKey(Key);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Key {
    /// The key of an envelope, with the payload that `Seen` also keeps and the bounds that
    /// `Seen` applies when it adds the key.
    ExecutionPayloadEnvelope {
        /// `payload.slot_number`.
        slot: Slot,
        block_root: Root,
        builder_index: BuilderIndex,
        block_hash: Hash32,
        payload: SeenPayload,
        /// The oldest slot that is current at the time of the check: the slots before it are
        /// removed.
        prune_before: Slot,
        /// The most envelope keys that a slot keeps.
        max_per_slot: usize,
    },
    /// The key of a payload attestation message, with the bounds that `Seen` applies when it
    /// adds the key.
    PayloadAttestation {
        slot: Slot,
        validator_index: ValidatorIndex,
        /// The oldest slot that is current at the time of the check: the slots before it are
        /// removed.
        prune_before: Slot,
        /// The most validators that a slot keeps.
        max_per_slot: usize,
    },
    /// The key of a block, `proposer_slot_key`.
    BeaconBlock {
        slot: Slot,
        proposer_index: ValidatorIndex,
        /// The finalized slot at the time of the check: the keys up to it are removed.
        finalized_slot: Slot,
        /// The result of the checks that the spec has after the signature. An `Err` is the
        /// verdict of a block with a valid signature, and the key is not added.
        after_signature: Result<(), Failure>,
    },
    /// The validator of a voluntary exit.
    VoluntaryExit(ValidatorIndex),
    /// The proposer of a proposer slashing.
    ProposerSlashing(ValidatorIndex),
    /// The validators that are in both attestations of an attester slashing.
    AttesterSlashing(Vec<ValidatorIndex>),
    /// The two keys of an aggregate.
    Aggregate(Box<AggregateKey>),
    /// The key of an attestation, `attestation_epoch_key`.
    Attestation(AttestationKey),
    /// The key of a column sidecar, `sidecar_key`.
    DataColumnSidecar {
        /// The slot of the block.
        slot: Slot,
        block_root: Root,
        /// Below `NUMBER_OF_COLUMNS`.
        index: ColumnIndex,
        /// The slot after the finalized one at the time of the check: the blocks before it are
        /// removed.
        prune_before: Slot,
    },
    /// The key of a bid, `bid_key`, with its value.
    ExecutionPayloadBid {
        slot: Slot,
        parent: BidParent,
        builder_index: BuilderIndex,
        value: Gwei,
        /// The oldest slot that is current at the time of the check: the slots before it are
        /// removed.
        prune_before: Slot,
    },
}

/// The keys of an aggregate, `aggregator_epoch_key` and `aggregate_cache_key`, with its bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AggregateKey {
    /// The target epoch.
    pub(crate) epoch: Epoch,
    pub(crate) aggregator_index: ValidatorIndex,
    /// The data root and the committee.
    pub(crate) data: (Root, CommitteeIndex),
    pub(crate) bits: ProgressiveBitList,
    /// The oldest epoch that a message can have at the time of the check: the epochs before it are
    /// removed.
    pub(crate) prune_before: Epoch,
    /// The result of the checks that the spec has after the signatures, as for a block.
    pub(crate) after_signatures: Result<(), Failure>,
}

/// The key of an attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttestationKey {
    /// The target epoch.
    pub(crate) epoch: Epoch,
    pub(crate) validator_index: ValidatorIndex,
    /// As for an aggregate.
    pub(crate) prune_before: Epoch,
    /// The result of the checks that run after the signature, as for a block.
    pub(crate) after_signature: Result<(), Failure>,
}

impl SeenKey {
    /// The key of an envelope of `slot` for `block_root` from `builder_index`, whose payload
    /// has `block_hash` and `gas_limit`, checked when `prune_before` was the oldest current
    /// slot. A slot keeps at most `max_per_slot` envelope keys.
    pub(crate) fn execution_payload_envelope(
        slot: Slot,
        block_root: Root,
        builder_index: BuilderIndex,
        block_hash: Hash32,
        gas_limit: u64,
        prune_before: Slot,
        max_per_slot: usize,
    ) -> Self {
        Self(Key::ExecutionPayloadEnvelope {
            slot,
            block_root,
            builder_index,
            block_hash,
            payload: SeenPayload { gas_limit },
            prune_before,
            max_per_slot,
        })
    }

    /// The key of a payload attestation message of `slot` from `validator_index`, checked when
    /// `prune_before` was the oldest current slot. A slot keeps at most `max_per_slot`
    /// validators.
    pub(crate) fn payload_attestation(
        slot: Slot,
        validator_index: ValidatorIndex,
        prune_before: Slot,
        max_per_slot: usize,
    ) -> Self {
        Self(Key::PayloadAttestation {
            slot,
            validator_index,
            prune_before,
            max_per_slot,
        })
    }

    /// The key of a block. `finalized_slot` is the finalized slot of the check, and
    /// `after_signature` the result of the checks that the spec has after the signature.
    pub(crate) fn beacon_block(
        slot: Slot,
        proposer_index: ValidatorIndex,
        finalized_slot: Slot,
        after_signature: Result<(), Failure>,
    ) -> Self {
        Self(Key::BeaconBlock {
            slot,
            proposer_index,
            finalized_slot,
            after_signature,
        })
    }

    /// The key of a voluntary exit of `validator_index`, an index of the registry.
    pub(crate) fn voluntary_exit(validator_index: ValidatorIndex) -> Self {
        Self(Key::VoluntaryExit(validator_index))
    }

    /// The key of a slashing of `proposer_index`, an index of the registry.
    pub(crate) fn proposer_slashing(proposer_index: ValidatorIndex) -> Self {
        Self(Key::ProposerSlashing(proposer_index))
    }

    /// The key of an attester slashing whose attestations both have `slashable_indices`, each an
    /// index of the registry.
    pub(crate) fn attester_slashing(slashable_indices: Vec<ValidatorIndex>) -> Self {
        Self(Key::AttesterSlashing(slashable_indices))
    }

    pub(crate) fn aggregate(key: AggregateKey) -> Self {
        Self(Key::Aggregate(Box::new(key)))
    }

    pub(crate) fn attestation(key: AttestationKey) -> Self {
        Self(Key::Attestation(key))
    }

    /// The key of a column sidecar that passed the check of its index, for the block `block_root`
    /// of `slot`.
    pub(crate) fn data_column_sidecar(
        slot: Slot,
        block_root: Root,
        index: ColumnIndex,
        prune_before: Slot,
    ) -> Self {
        Self(Key::DataColumnSidecar {
            slot,
            block_root,
            index,
            prune_before,
        })
    }

    /// The key of a bid of `value` for `slot` on `parent` from `builder_index`, checked when
    /// `prune_before` was the oldest current slot.
    pub(crate) fn execution_payload_bid(
        slot: Slot,
        parent: BidParent,
        builder_index: BuilderIndex,
        value: Gwei,
        prune_before: Slot,
    ) -> Self {
        Self(Key::ExecutionPayloadBid {
            slot,
            parent,
            builder_index,
            value,
            prune_before,
        })
    }
}

impl Seen {
    /// `seen.best_execution_payload_bid[(slot, parent_block_hash, parent_block_root)]`.
    pub fn best_execution_payload_bid(
        &self,
        slot: Slot,
        parent_block_hash: Hash32,
        parent_block_root: Root,
    ) -> Option<Gwei> {
        let parents = self.execution_payload_bids.get(&slot)?;
        let kept = parents.get(&(parent_block_hash, parent_block_root))?;
        Some(kept.best)
    }

    /// The number of keys of `seen.execution_payload_bids`, in all slots.
    pub fn execution_payload_bid_count(&self) -> usize {
        let parents = self.execution_payload_bids.values();
        parents
            .flat_map(HashMap::values)
            .map(|kept| kept.builders.len())
            .sum()
    }

    /// The floor of the bids: the oldest slot that `Seen` can keep. A bid of an earlier slot is
    /// IGNORE. It does not decrease.
    pub fn min_execution_payload_bid_slot(&self) -> Slot {
        self.min_execution_payload_bid_slot
    }

    /// The two seen checks of a bid, in spec order (`gloas/p2p-interface.md` L968-977).
    pub(crate) fn check_execution_payload_bid(
        &self,
        slot: Slot,
        parent: BidParent,
        builder_index: BuilderIndex,
        value: Gwei,
    ) -> Result<(), IgnoreReason> {
        let parents = self.execution_payload_bids.get(&slot);
        let Some(kept) = parents.and_then(|parents| parents.get(&parent)) else {
            return Ok(());
        };
        if kept.builders.contains(&builder_index) {
            return Err(IgnoreReason::BidAlreadySeen {
                slot,
                builder_index,
            });
        }
        let best = kept.best;
        if value <= best {
            return Err(IgnoreReason::BidNotHighest { value, best });
        }
        Ok(())
    }

    /// Removes the bids of each slot before `min_slot`, and makes `min_slot` the floor. A `min_slot`
    /// at or before the floor changes nothing.
    fn prune_execution_payload_bids_before(&mut self, min_slot: Slot) {
        if min_slot > self.min_execution_payload_bid_slot {
            self.min_execution_payload_bid_slot = min_slot;
            self.execution_payload_bids = self.execution_payload_bids.split_off(&min_slot);
        }
    }

    /// `(epoch, aggregator_index) in seen.aggregator_epochs`.
    pub fn has_aggregator(&self, epoch: Epoch, aggregator_index: ValidatorIndex) -> bool {
        let kept = self.aggregates.get(&epoch);
        kept.is_some_and(|kept| kept.aggregators.contains(&aggregator_index))
    }

    /// The number of aggregator keys, and the number of bit lists of their aggregates, in all
    /// epochs.
    pub fn aggregate_counts(&self) -> (usize, usize) {
        self.aggregates
            .values()
            .fold((0, 0), |(aggregators, bits), kept| {
                let lists: usize = kept.bits.values().map(Vec::len).sum();
                (aggregators + kept.aggregators.len(), bits + lists)
            })
    }

    /// The floor of the aggregates: the oldest target epoch that `Seen` can keep. An aggregate of
    /// an earlier epoch is IGNORE. It does not decrease.
    pub fn min_aggregate_epoch(&self) -> Epoch {
        self.min_aggregate_epoch
    }

    /// The two seen checks of an aggregate, in spec order (`gloas/p2p-interface.md` L708-721):
    /// no kept aggregate of `data` has each of `bits`, and `aggregator_index` has none in `epoch`.
    pub(crate) fn check_aggregate(
        &self,
        epoch: Epoch,
        aggregator_index: ValidatorIndex,
        data: (Root, CommitteeIndex),
        bits: &ProgressiveBitList,
    ) -> Result<(), IgnoreReason> {
        let kept = self.aggregates.get(&epoch);
        let mut priors = kept
            .and_then(|kept| kept.bits.get(&data))
            .into_iter()
            .flatten();
        if priors.any(|prior| has_each_bit(prior, bits)) {
            return Err(IgnoreReason::AggregateAlreadySeen {
                data_root: data.0,
                committee_index: data.1,
            });
        }
        if self.has_aggregator(epoch, aggregator_index) {
            return Err(IgnoreReason::AggregatorAlreadySeen {
                epoch,
                aggregator_index,
            });
        }
        Ok(())
    }

    /// `(epoch, validator_index) in seen.attestation_validator_epochs`.
    pub fn has_attestation(&self, epoch: Epoch, validator_index: ValidatorIndex) -> bool {
        let kept = self.attestations.get(&epoch);
        kept.is_some_and(|validators| validators.contains(&validator_index))
    }

    /// The number of attestation keys, in all epochs.
    pub fn attestation_count(&self) -> usize {
        self.attestations.values().map(HashSet::len).sum()
    }

    /// The floor of the attestations: the oldest target epoch that `Seen` can keep. An attestation
    /// of an earlier epoch is IGNORE. It does not decrease.
    pub fn min_attestation_epoch(&self) -> Epoch {
        self.min_attestation_epoch
    }

    /// `validator_index in seen.voluntary_exit_indices`.
    pub fn has_voluntary_exit(&self, validator_index: ValidatorIndex) -> bool {
        self.voluntary_exit_indices.contains(&validator_index)
    }

    /// `proposer_index in seen.proposer_slashing_indices`.
    pub fn has_proposer_slashing(&self, proposer_index: ValidatorIndex) -> bool {
        self.proposer_slashing_indices.contains(&proposer_index)
    }

    /// `validator_index in seen.attester_slashing_indices`.
    pub fn has_attester_slashing(&self, validator_index: ValidatorIndex) -> bool {
        self.attester_slashing_indices.contains(&validator_index)
    }

    /// `true` if no index of `slashable_indices` is new to `seen.attester_slashing_indices`, also
    /// for no index at all.
    pub(crate) fn has_attester_slashing_of_all(
        &self,
        slashable_indices: &[ValidatorIndex],
    ) -> bool {
        slashable_indices
            .iter()
            .all(|&index| self.has_attester_slashing(index))
    }

    /// `(block_root, index) in seen.data_column_sidecar_tuples`, whatever the slot.
    pub fn has_data_column_sidecar(&self, block_root: Root, index: ColumnIndex) -> bool {
        self.data_column_sidecars
            .get(&block_root)
            .is_some_and(|kept| kept.columns & column_bit(index) != 0)
    }

    /// The number of blocks with a column key. A block has at most `NUMBER_OF_COLUMNS` keys.
    pub fn data_column_sidecar_block_count(&self) -> usize {
        self.data_column_sidecars.len()
    }

    /// The floor of the column keys: the oldest slot that `Seen` can keep. A column of an earlier
    /// slot is IGNORE. It does not decrease.
    pub fn min_data_column_sidecar_slot(&self) -> Slot {
        self.min_data_column_sidecar_slot
    }

    /// Removes the column keys of each slot before `min_slot`, and makes `min_slot` the floor. A
    /// `min_slot` at or before the floor changes nothing.
    fn prune_data_column_sidecars_before(&mut self, min_slot: Slot) {
        if min_slot > self.min_data_column_sidecar_slot {
            self.min_data_column_sidecar_slot = min_slot;
            self.data_column_sidecars
                .retain(|_, kept| kept.slot >= min_slot);
        }
    }

    /// `(slot, proposer_index) in seen.proposer_slots`.
    pub fn has_beacon_block(&self, slot: Slot, proposer_index: ValidatorIndex) -> bool {
        self.proposer_slots.contains(&(slot, proposer_index))
    }

    /// The number of block keys.
    pub fn beacon_block_count(&self) -> usize {
        self.proposer_slots.len()
    }

    /// The floor of the block keys: the oldest slot that `Seen` can keep. A block of an earlier
    /// slot is IGNORE. It does not decrease.
    pub fn min_beacon_block_slot(&self) -> Slot {
        self.min_beacon_block_slot
    }

    /// Removes the block keys of each slot before `min_slot`, and makes `min_slot` the floor. A
    /// `min_slot` at or before the floor changes nothing.
    fn prune_beacon_blocks_before(&mut self, min_slot: Slot) {
        if min_slot > self.min_beacon_block_slot {
            self.min_beacon_block_slot = min_slot;
            self.proposer_slots = self.proposer_slots.split_off(&(min_slot, 0));
        }
    }

    /// `(block_root, builder_index) in seen.execution_payload_envelopes`, in each kept slot.
    pub fn has_execution_payload_envelope(
        &self,
        block_root: Root,
        builder_index: BuilderIndex,
    ) -> bool {
        self.execution_payload_envelopes
            .values()
            .any(|kept| kept.envelopes.contains(&(block_root, builder_index)))
    }

    /// `seen.execution_payloads[block_hash]`, in each kept slot. If two slots have the block
    /// hash, the newer slot gives the payload.
    pub fn execution_payload(&self, block_hash: Hash32) -> Option<&SeenPayload> {
        self.execution_payload_envelopes
            .values()
            .rev()
            .find_map(|kept| kept.payloads.get(&block_hash))
    }

    /// The number of envelope keys, in all slots.
    pub fn execution_payload_envelope_count(&self) -> usize {
        self.execution_payload_envelopes
            .values()
            .map(|kept| kept.envelopes.len())
            .sum()
    }

    /// The number of payloads of the envelopes, in all slots.
    pub fn execution_payload_count(&self) -> usize {
        self.execution_payload_envelopes
            .values()
            .map(|kept| kept.payloads.len())
            .sum()
    }

    /// The number of slots with an envelope key.
    pub fn execution_payload_envelope_slot_count(&self) -> usize {
        self.execution_payload_envelopes.len()
    }

    /// The floor of the envelope keys: the oldest slot that `Seen` can keep. Each slot before
    /// it is removed with its payloads, and a key of such a slot is IGNORE. It does not
    /// decrease.
    pub fn min_execution_payload_envelope_slot(&self) -> Slot {
        self.min_execution_payload_envelope_slot
    }

    /// `(block_root, builder_index)` was an envelope key of `slot`, the last slot before the
    /// floor, when a prune removed that slot. [`Seen::has_execution_payload_envelope`] is false
    /// for it. The next move of the floor removes this record.
    pub fn has_pruned_execution_payload_envelope(
        &self,
        slot: Slot,
        block_root: Root,
        builder_index: BuilderIndex,
    ) -> bool {
        self.pruned_execution_payload_envelopes
            .as_ref()
            .is_some_and(|(pruned, envelopes)| {
                *pruned == slot && envelopes.contains(&(block_root, builder_index))
            })
    }

    /// Removes the envelope keys and payloads of each slot that is not current at
    /// `current_time_ms` and cannot be current again: each slot before
    /// [`oldest_current_slot`]. For a caller with no valid envelope to resolve, for example at
    /// the start of a slot.
    ///
    /// The caller must give a time that does not decrease from one call to the next. The floor
    /// does not decrease: a time whose oldest current slot is at or before the floor changes
    /// nothing, also the keys and the record of the last pruned slot.
    ///
    /// [`oldest_current_slot`]: crate::oldest_current_slot
    pub fn prune_execution_payload_envelopes<E, S>(&mut self, store: &S, current_time_ms: u64)
    where
        E: Preset,
        S: StoreView<E> + ?Sized,
    {
        self.prune_execution_payload_envelopes_before(oldest_current_slot(store, current_time_ms));
    }

    /// Removes the envelope keys and payloads of each slot before `min_slot`, and makes
    /// `min_slot` the floor. A later key of such a slot is IGNORE and does not add the slot
    /// again. The keys of slot `min_slot - 1` stay as a record of duplicates
    /// ([`Seen::has_pruned_execution_payload_envelope`]), and replace the record of the earlier
    /// floor.
    ///
    /// The floor does not decrease: a `min_slot` at or before the floor changes nothing, also
    /// the record. Only this module gives a slot: an external caller prunes by time.
    fn prune_execution_payload_envelopes_before(&mut self, min_slot: Slot) {
        if min_slot <= self.min_execution_payload_envelope_slot {
            return;
        }
        self.min_execution_payload_envelope_slot = min_slot;
        self.pruned_execution_payload_envelopes =
            split_before(&mut self.execution_payload_envelopes, min_slot)
                .map(|(slot, kept)| (slot, kept.envelopes));
    }

    /// `(slot, validator_index) in seen.payload_attestation_validators`.
    pub fn has_payload_attestation(&self, slot: Slot, validator_index: ValidatorIndex) -> bool {
        self.payload_attestation_validators
            .get(&slot)
            .is_some_and(|validators| validators.contains(&validator_index))
    }

    /// The number of payload attestation keys, in all slots.
    pub fn payload_attestation_count(&self) -> usize {
        self.payload_attestation_validators
            .values()
            .map(HashSet::len)
            .sum()
    }

    /// The number of slots with a payload attestation key.
    pub fn payload_attestation_slot_count(&self) -> usize {
        self.payload_attestation_validators.len()
    }

    /// The floor of the payload attestation keys: the oldest slot that `Seen` can keep. Each
    /// slot before it is removed, and a key of such a slot is IGNORE. It does not decrease.
    pub fn min_payload_attestation_slot(&self) -> Slot {
        self.min_payload_attestation_slot
    }

    /// `(slot, validator_index)` was a key of the last slot before the floor when a prune
    /// removed that slot. [`Seen::has_payload_attestation`] is false for it. The next move of
    /// the floor removes this record.
    pub fn has_pruned_payload_attestation(
        &self,
        slot: Slot,
        validator_index: ValidatorIndex,
    ) -> bool {
        self.pruned_payload_attestations
            .as_ref()
            .is_some_and(|(pruned, validators)| {
                *pruned == slot && validators.contains(&validator_index)
            })
    }

    /// Removes the payload attestation keys of each slot that is not current at
    /// `current_time_ms` and cannot be current again: each slot before
    /// [`oldest_current_slot`]. For a caller with no valid message to resolve, for example at
    /// the start of a slot.
    ///
    /// The caller must give a time that does not decrease from one call to the next. The floor
    /// does not decrease: a time whose oldest current slot is at or before the floor changes
    /// nothing, also the keys and the record of the last pruned slot.
    ///
    /// [`oldest_current_slot`]: crate::oldest_current_slot
    pub fn prune_payload_attestations<E, S>(&mut self, store: &S, current_time_ms: u64)
    where
        E: Preset,
        S: StoreView<E> + ?Sized,
    {
        self.prune_payload_attestations_before(oldest_current_slot(store, current_time_ms));
    }

    /// Removes the payload attestation keys of each slot before `min_slot`, and makes
    /// `min_slot` the floor. A later key of such a slot is IGNORE and does not add the slot
    /// again. The validators of slot `min_slot - 1` stay as a record of duplicates
    /// ([`Seen::has_pruned_payload_attestation`]), and replace the record of the earlier floor.
    ///
    /// The floor does not decrease: a `min_slot` at or before the floor changes nothing, also
    /// the record. Only this module gives a slot: an external caller prunes by time.
    fn prune_payload_attestations_before(&mut self, min_slot: Slot) {
        if min_slot <= self.min_payload_attestation_slot {
            return;
        }
        self.min_payload_attestation_slot = min_slot;
        self.pruned_payload_attestations =
            split_before(&mut self.payload_attestation_validators, min_slot);
    }

    /// The end of a [`Verdict::Pending`]: `signatures` is the BLS verdict of its sets, as
    /// `state_transition::SignatureBackend` gives it.
    ///
    /// - `Ok(true)`: the message is fully valid. `Seen` gets `seen_key`, and the verdict is
    ///   ACCEPT. If another copy got the key first, the verdict is IGNORE and `Seen` does not
    ///   change, so only one copy of a message is ACCEPT. A block that failed a check that the
    ///   spec has after the signature gets the verdict of that check here, and `Seen` does not
    ///   change.
    /// - `Ok(false)`: REJECT, and `Seen` does not change.
    /// - `Err`: no verdict. IGNORE, and `Seen` does not change.
    ///
    /// For the key of a [`crate::PendingColumn`], `signatures` is the KZG verdict of its set in the
    /// same form.
    ///
    /// The key also applies the bounds of `Seen` (see the module documentation), only for
    /// `Ok(true)`. A key of a slot before the floor is never ACCEPT: IGNORE as a duplicate if
    /// the record of the last pruned slot has it, else IGNORE as not current. A new key of a
    /// full slot is IGNORE, and the keys and payloads of that slot do not change. For
    /// `Ok(true)`, `Seen` first removes the slots before the oldest current slot of the key,
    /// so a valid key moves the floor also when its verdict is IGNORE.
    pub fn resolve(
        &mut self,
        seen_key: SeenKey,
        signatures: Result<bool, BackendError>,
    ) -> Verdict {
        let kzg = matches!(seen_key.0, Key::DataColumnSidecar { .. });
        match signatures {
            Ok(true) => self.commit(seen_key), // stamped-commits: not an env txn (Seen)
            Ok(false) if kzg => Verdict::Reject(RejectReason::InvalidKzgProofs),
            Ok(false) => Verdict::Reject(RejectReason::InvalidSignature),
            Err(_) if kzg => Verdict::Ignore(IgnoreReason::NoKzgVerdict),
            Err(_) => Verdict::Ignore(IgnoreReason::NoSignatureVerdict),
        }
    }

    /// Adds the key of a fully valid message ("Mark this envelope as seen and store its
    /// payload", L881-883; "Mark this attestation as seen", L1280-1281; "Mark this
    /// payload_attestation as seen", L952-953; "Mark this block as seen", L668-669; "Mark this data
    /// column sidecar as seen", L1348-1349; "Mark this bid as seen", L1081-1083; and the last step
    /// of each function of [`crate::ops`]). Only [`Seen::resolve`] calls it, after a valid
    /// signature or valid KZG proofs.
    fn commit(&mut self, SeenKey(key): SeenKey) -> Verdict {
        match key {
            Key::ExecutionPayloadEnvelope {
                slot,
                block_root,
                builder_index,
                block_hash,
                payload,
                prune_before,
                max_per_slot,
            } => {
                // First, for each valid key: the floor can move also when the verdict below is
                // IGNORE.
                self.prune_execution_payload_envelopes_before(prune_before);
                let already_seen = Verdict::Ignore(IgnoreReason::EnvelopeAlreadySeen {
                    block_root,
                    builder_index,
                });
                // The slot went before the floor after the check, and `Seen` does not keep it.
                // Another copy of the envelope can have accepted before the prune. Thus this
                // copy is IGNORE, and does not add the slot again.
                if slot < self.min_execution_payload_envelope_slot {
                    if self.has_pruned_execution_payload_envelope(slot, block_root, builder_index) {
                        return already_seen;
                    }
                    return Verdict::Ignore(IgnoreReason::NotCurrentSlot { slot });
                }
                if self.has_execution_payload_envelope(block_root, builder_index) {
                    return already_seen;
                }
                let slots = &mut self.execution_payload_envelopes;
                // A full slot keeps each key and payload that it has, so each key stays a
                // duplicate. Only the prune above changed `Seen`.
                if slots
                    .get(&slot)
                    .is_some_and(|kept| kept.envelopes.len() >= max_per_slot.max(1))
                {
                    return Verdict::Ignore(IgnoreReason::ExecutionPayloadEnvelopeSlotFull {
                        slot,
                    });
                }
                let kept = slots.entry(slot).or_default();
                kept.envelopes.insert((block_root, builder_index));
                kept.payloads.insert(block_hash, payload);
                // A slot past the limit goes before the floor, so that no key of it is ACCEPT
                // again. A new slot that is older than each kept slot goes at once, and the
                // record of the last pruned slot keeps its key.
                while let Some(oldest) = oldest_past_the_limit(
                    &self.execution_payload_envelopes,
                    MAX_EXECUTION_PAYLOAD_ENVELOPE_SEEN_SLOTS,
                ) {
                    self.prune_execution_payload_envelopes_before(oldest + 1);
                }
                Verdict::Accept
            }
            Key::PayloadAttestation {
                slot,
                validator_index,
                prune_before,
                max_per_slot,
            } => {
                // First, for each valid key: the floor can move also when the verdict below is
                // IGNORE.
                self.prune_payload_attestations_before(prune_before);
                // The slot stopped being current after the check, and `Seen` does not keep it.
                // Another copy of the message can have accepted before the prune. Thus this
                // copy is IGNORE, and does not add the slot again.
                if slot < self.min_payload_attestation_slot {
                    if self.has_pruned_payload_attestation(slot, validator_index) {
                        return Verdict::Ignore(IgnoreReason::PayloadAttestationAlreadySeen {
                            slot,
                            validator_index,
                        });
                    }
                    return Verdict::Ignore(IgnoreReason::NotCurrentSlot { slot });
                }
                let slots = &mut self.payload_attestation_validators;
                if let Some(validators) = slots.get(&slot) {
                    if validators.contains(&validator_index) {
                        return Verdict::Ignore(IgnoreReason::PayloadAttestationAlreadySeen {
                            slot,
                            validator_index,
                        });
                    }
                    // A full slot keeps each validator that it has, so each stays a duplicate.
                    // Only the prune above changed `Seen`.
                    if validators.len() >= max_per_slot.max(1) {
                        return Verdict::Ignore(IgnoreReason::PayloadAttestationSlotFull { slot });
                    }
                }
                slots.entry(slot).or_default().insert(validator_index);
                // A slot past the limit goes before the floor, so that no key of it is ACCEPT
                // again. A new slot that is older than each kept slot goes at once, and the
                // record of the last pruned slot keeps its key.
                while let Some(oldest) = oldest_past_the_limit(
                    &self.payload_attestation_validators,
                    MAX_PAYLOAD_ATTESTATION_SEEN_SLOTS,
                ) {
                    self.prune_payload_attestations_before(oldest + 1);
                }
                Verdict::Accept
            }
            Key::BeaconBlock {
                slot,
                proposer_index,
                finalized_slot,
                after_signature,
            } => {
                if let Err(failure) = after_signature {
                    return failure.into();
                }
                self.prune_beacon_blocks_before(finalized_slot.saturating_add(1));
                // The slot went before the floor after the check. Another copy of the block can
                // have accepted before that.
                let floor = self.min_beacon_block_slot;
                if slot < floor {
                    return Verdict::Ignore(IgnoreReason::BeforeSeenFloor { slot, floor });
                }
                if !self.proposer_slots.insert((slot, proposer_index)) {
                    return Verdict::Ignore(IgnoreReason::BeaconBlockAlreadySeen {
                        slot,
                        proposer_index,
                    });
                }
                // One key came in, so the removal of one slot is enough.
                if self.proposer_slots.len() > MAX_BEACON_BLOCK_SEEN_KEYS {
                    let oldest = self.proposer_slots.first().map_or(slot, |key| key.0);
                    self.prune_beacon_blocks_before(oldest.saturating_add(1));
                }
                Verdict::Accept
            }
            // Another copy can have accepted after the check.
            Key::VoluntaryExit(index) => {
                if self.voluntary_exit_indices.insert(index) {
                    Verdict::Accept
                } else {
                    Verdict::Ignore(IgnoreReason::VoluntaryExitAlreadySeen(index))
                }
            }
            Key::ProposerSlashing(index) => {
                if self.proposer_slashing_indices.insert(index) {
                    Verdict::Accept
                } else {
                    Verdict::Ignore(IgnoreReason::ProposerSlashingAlreadySeen(index))
                }
            }
            Key::AttesterSlashing(indices) => {
                if self.has_attester_slashing_of_all(&indices) {
                    return Verdict::Ignore(IgnoreReason::AttesterSlashingAlreadySeen);
                }
                self.attester_slashing_indices.extend(indices);
                Verdict::Accept
            }
            Key::Aggregate(key) => {
                let AggregateKey {
                    epoch,
                    aggregator_index,
                    data,
                    bits,
                    prune_before,
                    after_signatures,
                } = *key;
                if let Err(failure) = after_signatures {
                    return failure.into();
                }
                if prune_before > self.min_aggregate_epoch {
                    self.min_aggregate_epoch = prune_before;
                    self.aggregates = self.aggregates.split_off(&prune_before);
                }
                // The epoch went before the floor after the check. Another copy can have accepted
                // before that.
                if epoch < self.min_aggregate_epoch {
                    return Verdict::Ignore(IgnoreReason::NotCurrentOrPreviousEpoch(epoch));
                }
                if let Err(reason) = self.check_aggregate(epoch, aggregator_index, data, &bits) {
                    return Verdict::Ignore(reason);
                }
                let kept = self.aggregates.entry(epoch).or_default();
                kept.aggregators.insert(aggregator_index);
                let lists = kept.bits.entry(data).or_default();
                lists.retain(|prior| !has_each_bit(&bits, prior));
                lists.push(bits);
                Verdict::Accept
            }
            Key::Attestation(key) => {
                let AttestationKey {
                    epoch,
                    validator_index,
                    prune_before,
                    after_signature,
                } = key;
                if let Err(failure) = after_signature {
                    return failure.into();
                }
                if prune_before > self.min_attestation_epoch {
                    self.min_attestation_epoch = prune_before;
                    self.attestations = self.attestations.split_off(&prune_before);
                }
                // The epoch went before the floor after the check. Another copy can have accepted
                // before that.
                if epoch < self.min_attestation_epoch {
                    return Verdict::Ignore(IgnoreReason::NotCurrentOrPreviousEpoch(epoch));
                }
                let validators = self.attestations.entry(epoch).or_default();
                if !validators.insert(validator_index) {
                    return Verdict::Ignore(IgnoreReason::AttestationAlreadySeen {
                        epoch,
                        validator_index,
                    });
                }
                Verdict::Accept
            }
            Key::DataColumnSidecar {
                slot,
                block_root,
                index,
                prune_before,
            } => {
                self.prune_data_column_sidecars_before(prune_before);
                // The slot went before the floor after the check. Another copy can have accepted
                // before that.
                let floor = self.min_data_column_sidecar_slot;
                if slot < floor {
                    return Verdict::Ignore(IgnoreReason::BeforeSeenFloor { slot, floor });
                }
                if self.has_data_column_sidecar(block_root, index) {
                    return Verdict::Ignore(IgnoreReason::DataColumnSidecarAlreadySeen {
                        block_root,
                        index,
                    });
                }
                let blocks = &mut self.data_column_sidecars;
                let new = BlockColumns { slot, columns: 0 };
                blocks.entry(block_root).or_insert(new).columns |= column_bit(index);
                // At most one block came in, so the removal of one slot is enough.
                if blocks.len() > MAX_DATA_COLUMN_SIDECAR_SEEN_BLOCKS {
                    let oldest = blocks.values().map(|kept| kept.slot).min().unwrap_or(slot);
                    self.prune_data_column_sidecars_before(oldest.saturating_add(1));
                }
                Verdict::Accept
            }
            Key::ExecutionPayloadBid {
                slot,
                parent,
                builder_index,
                value,
                prune_before,
            } => {
                self.prune_execution_payload_bids_before(prune_before);
                // The slot went before the floor after the check.
                if slot < self.min_execution_payload_bid_slot {
                    return Verdict::Ignore(IgnoreReason::NotCurrentOrNextSlot(slot));
                }
                // Another bid can have accepted after the check.
                let seen = self.check_execution_payload_bid(slot, parent, builder_index, value);
                if let Err(reason) = seen {
                    return Verdict::Ignore(reason);
                }
                let parents = self.execution_payload_bids.entry(slot).or_default();
                let full = match parents.get(&parent) {
                    Some(kept) => kept.builders.len() >= MAX_EXECUTION_PAYLOAD_BID_BUILDERS,
                    None => parents.len() >= MAX_EXECUTION_PAYLOAD_BID_PARENTS,
                };
                if full {
                    return Verdict::Ignore(IgnoreReason::ExecutionPayloadBidSlotFull(slot));
                }
                let kept = parents.entry(parent).or_insert_with(|| ParentBids {
                    builders: HashSet::new(),
                    best: value,
                });
                kept.builders.insert(builder_index);
                kept.best = value;
                while let Some(oldest) = oldest_past_the_limit(
                    &self.execution_payload_bids,
                    MAX_EXECUTION_PAYLOAD_BID_SEEN_SLOTS,
                ) {
                    self.prune_execution_payload_bids_before(oldest + 1);
                }
                Verdict::Accept
            }
        }
    }
}

/// The oldest slot of `slots`, if `slots` has more than `limit` slots. That slot is before
/// another slot, so the slot after it does not overflow.
fn oldest_past_the_limit<V>(slots: &BTreeMap<Slot, V>, limit: usize) -> Option<Slot> {
    if slots.len() > limit {
        slots.keys().next().copied()
    } else {
        None
    }
}

/// Removes each slot of `slots` before `min_slot`. Gives the removed keys of slot
/// `min_slot - 1`, if `slots` had that slot: the record of the last pruned slot.
fn split_before<V>(slots: &mut BTreeMap<Slot, V>, min_slot: Slot) -> Option<(Slot, V)> {
    let kept = slots.split_off(&min_slot);
    let mut removed = std::mem::replace(slots, kept);
    removed
        .pop_last()
        .filter(|(slot, _)| slot.checked_add(1) == Some(min_slot))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The key count has a bound with no finality. The oldest slot goes, and a block of it is
    /// not ACCEPT again.
    #[test]
    fn the_block_keys_have_a_bound_without_finality() {
        let key = |slot| SeenKey::beacon_block(slot, 5, 0, Ok(()));
        let mut seen = Seen::default();
        let last = MAX_BEACON_BLOCK_SEEN_KEYS as u64;
        for slot in 1..=last {
            assert_eq!(seen.resolve(key(slot), Ok(true)), Verdict::Accept);
        }
        assert!(seen.has_beacon_block(1, 5));
        assert_eq!(seen.resolve(key(last + 1), Ok(true)), Verdict::Accept);
        assert_eq!(seen.beacon_block_count(), MAX_BEACON_BLOCK_SEEN_KEYS);
        assert!(!seen.has_beacon_block(1, 5) && seen.has_beacon_block(2, 5));
        assert_eq!(
            seen.resolve(key(1), Ok(true)),
            Verdict::Ignore(IgnoreReason::BeforeSeenFloor { slot: 1, floor: 2 })
        );
    }

    /// The same for the blocks of the column keys.
    #[test]
    fn the_column_keys_have_a_bound_without_finality() {
        let root = |slot: Slot| Root::from(consensus_types::primitives::U256::from(slot));
        let key = |slot| SeenKey::data_column_sidecar(slot, root(slot), 127, 1);
        let mut seen = Seen::default();
        let last = MAX_DATA_COLUMN_SIDECAR_SEEN_BLOCKS as u64;
        for slot in 1..=last {
            assert_eq!(seen.resolve(key(slot), Ok(true)), Verdict::Accept);
        }
        assert!(seen.has_data_column_sidecar(root(1), 127));
        assert_eq!(seen.resolve(key(last + 1), Ok(true)), Verdict::Accept);
        assert_eq!(
            seen.data_column_sidecar_block_count(),
            MAX_DATA_COLUMN_SIDECAR_SEEN_BLOCKS
        );
        assert!(!seen.has_data_column_sidecar(root(1), 127));
        assert!(seen.has_data_column_sidecar(root(2), 127));
        assert_eq!(
            seen.resolve(key(1), Ok(true)),
            Verdict::Ignore(IgnoreReason::BeforeSeenFloor { slot: 1, floor: 2 })
        );
    }

    /// A slot keeps a limited number of builders for a parent, and of parents. At a limit a new one
    /// is IGNORE, and each entry stays.
    #[test]
    fn the_bids_of_a_slot_have_a_bound() {
        let hash = |i: usize| Root::from(consensus_types::primitives::U256::from(i as u64));
        let key = |slot, parent, builder: usize| {
            let builder = builder as u64;
            SeenKey::execution_payload_bid(slot, (hash(parent), Root::ZERO), builder, builder, 5)
        };
        let full = Verdict::Ignore(IgnoreReason::ExecutionPayloadBidSlotFull(5));
        let mut seen = Seen::default();
        for builder in 0..MAX_EXECUTION_PAYLOAD_BID_BUILDERS {
            assert_eq!(seen.resolve(key(5, 0, builder), Ok(true)), Verdict::Accept);
        }
        for parent in 1..MAX_EXECUTION_PAYLOAD_BID_PARENTS {
            assert_eq!(seen.resolve(key(5, parent, 0), Ok(true)), Verdict::Accept);
        }
        let before = seen.clone();
        let late = MAX_EXECUTION_PAYLOAD_BID_BUILDERS;
        assert_eq!(seen.resolve(key(5, 0, late), Ok(true)), full);
        let late = MAX_EXECUTION_PAYLOAD_BID_PARENTS;
        assert_eq!(seen.resolve(key(5, late, 0), Ok(true)), full);
        assert_eq!(seen, before);
        // Another slot has its own limits.
        assert_eq!(seen.resolve(key(6, late, 0), Ok(true)), Verdict::Accept);
    }

    /// The slots have a bound without a prune. A bid of a removed slot is not ACCEPT again.
    #[test]
    fn the_bid_slots_have_a_bound() {
        let key = |slot| SeenKey::execution_payload_bid(slot, (Root::ZERO, Root::ZERO), 1, 1, 0);
        let mut seen = Seen::default();
        let last = MAX_EXECUTION_PAYLOAD_BID_SEEN_SLOTS as u64 + 1;
        for slot in 1..=last {
            assert_eq!(seen.resolve(key(slot), Ok(true)), Verdict::Accept);
        }
        assert_eq!(seen.execution_payload_bid_count() as u64, last - 1);
        assert_eq!(seen.min_execution_payload_bid_slot(), 2);
        assert_eq!(
            seen.resolve(key(1), Ok(true)),
            Verdict::Ignore(IgnoreReason::NotCurrentOrNextSlot(1))
        );
    }

    /// Each index of a block has its own bit, and an index past the last column has none.
    #[test]
    fn each_column_index_has_its_own_bit() {
        let all = (0..NUMBER_OF_COLUMNS).fold(0, |all, index| {
            assert_eq!(all & column_bit(index), 0);
            all | column_bit(index)
        });
        assert_eq!(all, u128::MAX);
        for index in [128, 129, 1 << 32, u64::MAX] {
            assert_eq!(column_bit(index), 0);
        }
    }
}
