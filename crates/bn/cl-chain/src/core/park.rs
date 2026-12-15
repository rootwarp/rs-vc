//! Envelopes whose data is not available yet.
//!
//! The core holds a verified envelope until the data of its block is available, then imports
//! it. An unverified envelope is not held. A full park drops the new envelope and counts the
//! drop. It does not evict one that is already held: a peer cannot push out another proposer's
//! envelope. One block root takes one place. An envelope at or before the finalized slot, or
//! older than [`MAX_PARKED_AGE_SLOTS`], is dropped. The core drops what is still held when it
//! stops; it does not stay up to wait for data.

use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::{Root, Slot, ValidatorIndex};
use prometheus_client::metrics::counter::Counter;
use ssz::Encode;
use state_transition::Preset;
use std::collections::VecDeque;

/// The most parked envelopes of one proposer. An honest proposer has one block in flight.
/// Two keep a duplicate, and a third proposer still has room.
pub const MAX_PARKED_PER_PROPOSER: usize = 2;

/// The most parked envelopes, whatever a set of proposers sends.
pub const MAX_PARKED_ENVELOPES: usize = 64;

/// The most SSZ bytes the park holds. One envelope larger than this is dropped, so a peer
/// cannot pin the memory with a single payload.
pub const MAX_PARKED_BYTES: usize = 4 * 1024 * 1024;

/// The most SSZ bytes one proposer can hold. One proposer cannot pin the whole park.
pub const MAX_PARKED_BYTES_PER_PROPOSER: usize = 1024 * 1024;

/// A parked envelope older than this many slots is dropped. Finality drops one at or before
/// the finalized slot sooner.
pub const MAX_PARKED_AGE_SLOTS: u64 = 32;

/// What [`EnvelopePark::insert`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admit {
    /// Held, or this block root was already held. The caller may commit `Seen`.
    Take,
    /// A cap refused it. The caller must not commit `Seen`, so a later copy can be accepted.
    Full,
}

struct Held<E: Preset> {
    envelope: Box<SignedExecutionPayloadEnvelope<E>>,
    proposer: ValidatorIndex,
    /// Gossip already has a VALID signature for this envelope.
    preverified: bool,
    /// `payload.slot_number`, for expiry.
    slot: Slot,
}

/// The parked envelopes of one core, and the count of those a cap dropped.
pub(super) struct EnvelopePark<E: Preset> {
    held: VecDeque<Held<E>>,
    bytes: usize,
    dropped: Counter,
}

impl<E: Preset> EnvelopePark<E> {
    pub(super) fn new() -> Self {
        Self {
            held: VecDeque::new(),
            bytes: 0,
            dropped: Counter::default(),
        }
    }

    /// `true` if a verified envelope of `root` is held.
    pub(super) fn contains_verified(&self, root: &Root) -> bool {
        self.held
            .iter()
            .any(|held| held.preverified && held.envelope.message.beacon_block_root == *root)
    }

    fn proposer_bytes(&self, proposer: ValidatorIndex) -> usize {
        self.held
            .iter()
            .filter(|held| held.proposer == proposer)
            .map(|held| held.envelope.ssz_bytes_len())
            .sum()
    }

    /// `true` if `bytes` of `proposer` fit. A root that is already held needs no room.
    pub(super) fn has_room(&self, bytes: usize, proposer: ValidatorIndex) -> bool {
        if bytes > MAX_PARKED_BYTES || bytes > MAX_PARKED_BYTES_PER_PROPOSER {
            return false;
        }
        let of_proposer = self
            .held
            .iter()
            .filter(|held| held.proposer == proposer)
            .count();
        of_proposer < MAX_PARKED_PER_PROPOSER
            && self.held.len() < MAX_PARKED_ENVELOPES
            && self.bytes.saturating_add(bytes) <= MAX_PARKED_BYTES
            && self.proposer_bytes(proposer).saturating_add(bytes) <= MAX_PARKED_BYTES_PER_PROPOSER
    }

    /// Holds a verified `envelope` for `proposer`, or drops it when a cap refuses it.
    /// An unverified envelope is not held: it must not take the place of a verified one.
    /// A verified envelope replaces an unverified one of the same block.
    pub(super) fn insert(
        &mut self,
        envelope: Box<SignedExecutionPayloadEnvelope<E>>,
        proposer: ValidatorIndex,
        preverified: bool,
    ) -> Admit {
        if !preverified {
            return Admit::Full;
        }
        let root = envelope.message.beacon_block_root;
        let bytes = envelope.ssz_bytes_len();
        if let Some(index) = self
            .held
            .iter()
            .position(|held| held.envelope.message.beacon_block_root == root)
        {
            if self.held[index].preverified {
                return Admit::Take;
            }
            let old = self.held[index].envelope.ssz_bytes_len();
            let old_proposer = self.held[index].proposer;
            self.bytes = self.bytes.saturating_sub(old);
            let already = self
                .proposer_bytes(proposer)
                .saturating_sub(if old_proposer == proposer { old } else { 0 });
            let fits = bytes <= MAX_PARKED_BYTES_PER_PROPOSER
                && self.bytes.saturating_add(bytes) <= MAX_PARKED_BYTES
                && already.saturating_add(bytes) <= MAX_PARKED_BYTES_PER_PROPOSER;
            if !fits {
                self.bytes = self.bytes.saturating_add(old);
                self.dropped.inc();
                return Admit::Full;
            }
            self.bytes = self.bytes.saturating_add(bytes);
            self.held[index] = Held {
                slot: envelope.message.payload.slot_number,
                envelope,
                proposer,
                preverified: true,
            };
            return Admit::Take;
        }
        if !self.has_room(bytes, proposer) {
            self.dropped.inc();
            tracing::debug!(
                proposer,
                bytes,
                held = self.held.len(),
                "an envelope is dropped: the park is full"
            );
            return Admit::Full;
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.held.push_back(Held {
            slot: envelope.message.payload.slot_number,
            envelope,
            proposer,
            preverified,
        });
        Admit::Take
    }

    /// Takes every held envelope, in arrival order. The park is empty afterwards.
    pub(super) fn take(&mut self) -> Vec<(Box<SignedExecutionPayloadEnvelope<E>>, bool)> {
        self.bytes = 0;
        self.held
            .drain(..)
            .map(|held| (held.envelope, held.preverified))
            .collect()
    }

    /// Drops every held envelope. Not a cap drop: the metric does not move.
    pub(super) fn clear(&mut self) {
        self.held.clear();
        self.bytes = 0;
    }

    /// Drops an envelope at or before `finalized_slot`, or more than [`MAX_PARKED_AGE_SLOTS`]
    /// before `current_slot`.
    pub(super) fn expire(&mut self, finalized_slot: Slot, current_slot: Slot) {
        let mut bytes = self.bytes;
        self.held.retain(|held| {
            let keep = held.slot > finalized_slot
                && current_slot.saturating_sub(held.slot) <= MAX_PARKED_AGE_SLOTS;
            if !keep {
                bytes = bytes.saturating_sub(held.envelope.ssz_bytes_len());
            }
            keep
        });
        self.bytes = bytes;
    }

    /// Holds `envelope` with no signature check. A test plants the copy a verified envelope must
    /// replace.
    #[cfg(feature = "test-hooks")]
    pub(super) fn plant_unverified(&mut self, envelope: Box<SignedExecutionPayloadEnvelope<E>>) {
        let bytes = envelope.ssz_bytes_len();
        self.bytes = self.bytes.saturating_add(bytes);
        self.held.push_back(Held {
            slot: envelope.message.payload.slot_number,
            proposer: 0,
            preverified: false,
            envelope,
        });
    }

    pub(super) fn dropped(&self) -> u64 {
        self.dropped.get()
    }

    /// Counts a refusal that did not call [`Self::insert`].
    pub(super) fn note_full(&self) {
        self.dropped.inc();
    }

    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(super) fn len(&self) -> usize {
        self.held.len()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use consensus_types::gloas::{
        ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests,
        SignedExecutionPayloadEnvelope, Transaction,
    };
    use consensus_types::primitives::{Address, Hash32, U256};
    use consensus_types::Minimal;
    use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};

    fn signed(root: u8, tx_len: usize) -> Box<SignedExecutionPayloadEnvelope<Minimal>> {
        signed_at(root, tx_len, 1)
    }

    fn signed_at(
        root: u8,
        tx_len: usize,
        slot: u64,
    ) -> Box<SignedExecutionPayloadEnvelope<Minimal>> {
        let transactions =
            ProgressiveVariableList::new(vec![Transaction::new(vec![0; tx_len]).unwrap()]).unwrap();
        Box::new(SignedExecutionPayloadEnvelope {
            message: ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    parent_hash: Hash32::ZERO,
                    fee_recipient: Address::ZERO,
                    state_root: Hash32::ZERO,
                    receipts_root: Hash32::ZERO,
                    logs_bloom: FixedVector::from_elem(0),
                    prev_randao: Hash32::ZERO,
                    block_number: 1,
                    gas_limit: 1,
                    gas_used: 0,
                    timestamp: 1,
                    extra_data: VariableList::empty(),
                    base_fee_per_gas: U256::from(0u64),
                    block_hash: Hash32::ZERO,
                    transactions,
                    withdrawals: ProgressiveVariableList::new(vec![]).unwrap(),
                    blob_gas_used: 0,
                    excess_blob_gas: 0,
                    block_access_list: ProgressiveVariableList::new(vec![]).unwrap(),
                    slot_number: slot,
                },
                execution_requests: ExecutionRequests {
                    deposits: ProgressiveVariableList::new(vec![]).unwrap(),
                    withdrawals: ProgressiveVariableList::new(vec![]).unwrap(),
                    consolidations: ProgressiveVariableList::new(vec![]).unwrap(),
                    builder_deposits: ProgressiveVariableList::new(vec![]).unwrap(),
                    builder_exits: ProgressiveVariableList::new(vec![]).unwrap(),
                },
                builder_index: 0,
                beacon_block_root: Root::repeat_byte(root),
                parent_beacon_block_root: Root::ZERO,
            },
            signature: [0; 96],
        })
    }

    #[test]
    fn a_third_envelope_of_one_proposer_is_dropped_and_another_proposer_fits() {
        let mut park = EnvelopePark::<Minimal>::new();
        assert_eq!(park.insert(signed(1, 1), 7, true), Admit::Take);
        assert_eq!(park.insert(signed(2, 1), 7, true), Admit::Take);
        assert_eq!(park.insert(signed(3, 1), 7, true), Admit::Full);
        assert_eq!(park.len(), 2);
        assert_eq!(park.dropped(), 1);
        assert_eq!(park.insert(signed(4, 1), 8, true), Admit::Take);
        assert_eq!(park.len(), 3);
        assert!(park.bytes() <= MAX_PARKED_BYTES);
    }

    #[test]
    fn an_envelope_past_the_byte_cap_is_dropped_and_a_small_one_still_fits() {
        let mut park = EnvelopePark::<Minimal>::new();
        let huge = signed(1, MAX_PARKED_BYTES + 1);
        assert!(huge.ssz_bytes_len() > MAX_PARKED_BYTES);
        assert_eq!(park.insert(huge, 1, true), Admit::Full);
        assert_eq!(park.bytes(), 0);
        assert_eq!(park.len(), 0);
        assert!(park.dropped() >= 1);
        assert_eq!(park.insert(signed(2, 1), 1, true), Admit::Take);
        assert!(park.bytes() > 0);
        assert!(park.bytes() <= MAX_PARKED_BYTES);
    }

    #[test]
    fn the_same_block_root_does_not_take_a_second_place() {
        let mut park = EnvelopePark::<Minimal>::new();
        assert_eq!(park.insert(signed(1, 1), 7, true), Admit::Take);
        assert_eq!(park.insert(signed(1, 1), 9, true), Admit::Take);
        assert_eq!(park.len(), 1);
        assert_eq!(park.dropped(), 0);
    }

    #[test]
    fn an_unverified_copy_is_not_held_and_a_verified_one_is() {
        let mut park = EnvelopePark::<Minimal>::new();
        assert_eq!(park.insert(signed(1, 1), 7, false), Admit::Full);
        assert_eq!(park.len(), 0);
        assert_eq!(park.insert(signed(1, 8), 7, true), Admit::Take);
        assert_eq!(park.len(), 1);
        let bytes = park.bytes();
        assert_eq!(park.insert(signed(1, 1), 9, false), Admit::Full);
        assert_eq!(park.bytes(), bytes, "the verified copy stays");
    }

    #[test]
    fn one_proposer_cannot_pin_the_park_with_bytes() {
        let mut park = EnvelopePark::<Minimal>::new();
        let half = MAX_PARKED_BYTES_PER_PROPOSER / 2;
        let first = signed(1, half);
        let second = signed(2, half);
        assert!(first.ssz_bytes_len() <= MAX_PARKED_BYTES_PER_PROPOSER);
        assert!(first.ssz_bytes_len() + second.ssz_bytes_len() > MAX_PARKED_BYTES_PER_PROPOSER);
        assert_eq!(park.insert(first, 1, true), Admit::Take);
        assert_eq!(park.insert(second, 1, true), Admit::Full);
        let big = signed(3, MAX_PARKED_BYTES_PER_PROPOSER);
        assert!(big.ssz_bytes_len() > MAX_PARKED_BYTES_PER_PROPOSER);
        assert!(big.ssz_bytes_len() <= MAX_PARKED_BYTES);
        assert_eq!(park.insert(big, 3, true), Admit::Full);
        assert_eq!(park.insert(signed(4, 1), 4, true), Admit::Take);
    }

    #[test]
    fn an_envelope_at_finality_or_past_its_age_leaves_the_park() {
        let mut park = EnvelopePark::<Minimal>::new();
        assert_eq!(park.insert(signed_at(1, 1, 10), 1, true), Admit::Take);
        assert_eq!(park.insert(signed_at(2, 1, 40), 2, true), Admit::Take);
        park.expire(0, 40);
        assert_eq!(park.len(), 2, "both are inside the age and after finality");
        park.expire(0, 10 + MAX_PARKED_AGE_SLOTS + 1);
        assert_eq!(park.len(), 1, "the old envelope leaves");
        park.expire(40, 10 + MAX_PARKED_AGE_SLOTS + 1);
        assert_eq!(park.len(), 0, "finality drops the rest");
        assert_eq!(park.bytes(), 0);
    }
}
