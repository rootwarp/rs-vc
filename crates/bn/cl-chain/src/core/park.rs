//! The envelopes that gossip accepted and that have no verdict yet.
//!
//! A later gossip copy of an accepted envelope is IGNORE, so the core keeps the one it has until
//! there is a verdict on it. An envelope waits here ([`Wait`]) for the data of its block, for the
//! end of a newPayload call of its block or of its payload, or for the next slot start after a try
//! without a verdict. An envelope whose call is out is not here: the core puts it back if the call
//! ends without a verdict.
//!
//! An unverified envelope is not held. One block root takes one place. The caps of one proposer drop
//! the new envelope: a peer cannot push out another proposer's envelope by filling its own share. At
//! the global count cap, or when the new envelope would pass the global byte cap, the oldest
//! envelope is dropped and the new one is held. An envelope at or before the finalized slot, or
//! older than [`MAX_PARKED_AGE_SLOTS`], is dropped. Each drop but the one at finality goes to
//! [`EnvelopePark::take_lost`]. The core drops what is still held when it stops; it does not stay
//! up to wait.
//!
//! # Memory
//!
//! The park holds the SSZ of an envelope, not the decoded form. So its caps count the bytes that it
//! holds: the decoded form can take [`ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE`] (21) times
//! its SSZ, because each transaction is a list of its own. The largest envelope that the network
//! carries has [`MAX_PAYLOAD_SIZE`] (10 MiB), and the park must take it: a builder can send its
//! envelope before its columns. So that is the share of one proposer
//! ([`MAX_PARKED_BYTES_PER_PROPOSER`]). [`MAX_PARKED_BYTES`] is four shares, 40 MiB: the largest
//! envelopes of four proposers, or [`MAX_PARKED_ENVELOPES`] of up to 640 KiB.
//!
//! cl-chain has `MemoryHigh` 2 GiB and `MemoryMax` 3 GiB. The column fetcher can take 768 MiB of
//! that ([`crate::da::fetch`]), and the states and fork choice take most of the rest. 40 MiB is
//! under 2 % of `MemoryHigh`. A release decodes an envelope for its newPayload call. If the calls of
//! a full park are out at one time, their decoded form takes 840 MiB at most. With the fetcher that
//! is 1.6 GiB of the 2 GiB, for the time of the calls.
//!
//! [`ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE`]:
//!     consensus_types::caps::ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE

use crate::da::fetch::CHAIN_MEMORY_HIGH;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::{Hash32, Root, Slot, ValidatorIndex};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use ssz::{Decode, Encode};
use state_transition::Preset;
use std::collections::VecDeque;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

type ParkedGauge = Gauge<u64, AtomicU64>;

/// The most tries of an accepted envelope without a verdict \[est\]: newPayload calls, and calls
/// that did not start. There is one try in a slot, unless the data of the block comes and goes. So
/// an EL has 16 slots to come back after a restart. Past it, the envelope is dropped.
pub const MAX_IMPORT_TRIES: u8 = 16;

/// The most parked envelopes of one proposer \[est\]. The proposer can be a builder that wins each
/// slot while the EL gives no verdict: one envelope for each try of the first one. Each has a block
/// of its own, and [`MAX_PARKED_BYTES_PER_PROPOSER`] bounds the memory.
pub const MAX_PARKED_PER_PROPOSER: usize = MAX_IMPORT_TRIES as usize;

/// The most parked envelopes, whatever a set of proposers sends.
pub const MAX_PARKED_ENVELOPES: usize = 64;

/// The most SSZ bytes the park holds: the share of four proposers (see the module docs).
pub const MAX_PARKED_BYTES: usize = 4 * MAX_PARKED_BYTES_PER_PROPOSER;

/// The most SSZ bytes one proposer can hold: one envelope of the largest size that the network
/// carries. One proposer cannot pin the whole park.
pub const MAX_PARKED_BYTES_PER_PROPOSER: usize = MAX_PAYLOAD_SIZE;

/// A parked envelope older than this many slots is dropped. Finality drops one at or before
/// the finalized slot sooner.
pub const MAX_PARKED_AGE_SLOTS: u64 = 32;

const _: () = assert!(MAX_PARKED_BYTES <= CHAIN_MEMORY_HIGH / 50);

/// What [`EnvelopePark::insert`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Admit {
    /// Held, or this block root was already held. The caller may commit `Seen`.
    Take,
    /// A cap refused it. The caller must not commit `Seen`, so a later copy can be accepted.
    Full,
}

/// What a parked envelope waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Wait {
    /// The data of its block.
    Data,
    /// The end of a newPayload call that is out for its block or for its payload hash.
    Call,
    /// The start of this slot, after a try without a verdict.
    Slot(Slot),
}

/// An envelope to import that no caller waits for.
pub(super) struct Kept<E: Preset> {
    /// Shared with the task of its newPayload call.
    pub(super) envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
    /// Gossip already has a VALID signature for this envelope.
    pub(super) preverified: bool,
    /// The tries so far, at most [`MAX_IMPORT_TRIES`].
    pub(super) tries: u8,
}

impl<E: Preset> Kept<E> {
    /// An envelope that gossip accepts, before its first try.
    pub(super) fn accepted(envelope: Arc<SignedExecutionPayloadEnvelope<E>>) -> Self {
        Self {
            envelope,
            preverified: true,
            tries: 0,
        }
    }
}

struct Held {
    /// The SSZ of the envelope.
    ssz: Box<[u8]>,
    /// `envelope.beacon_block_root`.
    root: Root,
    /// `payload.block_hash`.
    hash: Hash32,
    /// `payload.slot_number`, for expiry.
    slot: Slot,
    proposer: ValidatorIndex,
    preverified: bool,
    tries: u8,
    wait: Wait,
}

impl Held {
    fn new<E: Preset>(kept: &Kept<E>, proposer: ValidatorIndex, wait: Wait) -> Self {
        let message = &kept.envelope.message;
        Self {
            ssz: kept.envelope.as_ssz_bytes().into_boxed_slice(),
            root: message.beacon_block_root,
            hash: message.payload.block_hash,
            slot: message.payload.slot_number,
            proposer,
            preverified: kept.preverified,
            tries: kept.tries,
            wait,
        }
    }
}

/// The parked envelopes of one core, and the count of those a cap dropped.
pub(super) struct EnvelopePark {
    held: VecDeque<Held>,
    bytes: usize,
    /// The global count cap. The default is [`MAX_PARKED_ENVELOPES`]. A test lowers it.
    cap: usize,
    /// The block roots for [`Self::take_lost`]. The core takes them in each turn.
    lost: Vec<Root>,
    dropped: Counter,
    /// `da_envelopes_parked`: how many envelopes are held.
    parked: ParkedGauge,
}

impl EnvelopePark {
    pub(super) fn new() -> Self {
        Self {
            held: VecDeque::new(),
            bytes: 0,
            cap: MAX_PARKED_ENVELOPES,
            lost: Vec::new(),
            dropped: Counter::default(),
            parked: ParkedGauge::default(),
        }
    }

    /// Registers `da_envelopes_parked` in `registry`.
    pub(super) fn register(&self, registry: &mut Registry) {
        registry.register(
            "da_envelopes_parked",
            "Execution payload envelopes parked until the data of the block, the end of a \
             newPayload call or the next slot start",
            self.parked.clone(),
        );
    }

    /// The global count cap. At this many, the oldest envelope is dropped.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn set_cap(&mut self, cap: usize) {
        self.cap = cap;
        self.evict_until_fits(0);
        self.sync_parked();
    }

    fn sync_parked(&self) {
        self.parked
            .set(u64::try_from(self.held.len()).unwrap_or(u64::MAX));
    }

    /// `true` if a verified envelope of `root` is held.
    pub(super) fn contains_verified(&self, root: &Root) -> bool {
        self.held
            .iter()
            .any(|held| held.preverified && held.root == *root)
    }

    /// `true` if `bytes` of `proposer` fit. A root that is already held needs no room.
    ///
    /// The per-proposer caps refuse it. The global count and byte caps do not: those drop the
    /// oldest parked envelope, so gossip can accept an envelope [`Self::insert`] will hold.
    pub(super) fn has_room(&self, bytes: usize, proposer: ValidatorIndex) -> bool {
        let of_proposer = || self.held.iter().filter(|held| held.proposer == proposer);
        let held: usize = of_proposer().map(|held| held.ssz.len()).sum();
        self.cap > 0
            && of_proposer().count() < MAX_PARKED_PER_PROPOSER
            && held.saturating_add(bytes) <= MAX_PARKED_BYTES_PER_PROPOSER
    }

    /// Takes the envelope at `index` out.
    fn remove(&mut self, index: usize) -> Option<Held> {
        let held = self.held.remove(index)?;
        self.bytes = self.bytes.saturating_sub(held.ssz.len());
        Some(held)
    }

    /// Drops the oldest envelopes until one more of `extra` bytes fits under the global caps.
    fn evict_until_fits(&mut self, extra: usize) {
        while self.held.len() >= self.cap || self.bytes.saturating_add(extra) > MAX_PARKED_BYTES {
            let Some(old) = self.remove(0) else {
                return;
            };
            self.lost.push(old.root);
            self.dropped.inc();
        }
    }

    /// Holds the verified envelope `kept` of `proposer` until `wait`, or drops it when a cap of the
    /// proposer refuses it. An unverified envelope is not held: it must not take the place of a
    /// verified one. A verified envelope replaces an unverified one of the same block. At a global
    /// cap the oldest held envelope is dropped so this one fits.
    pub(super) fn insert<E: Preset>(
        &mut self,
        kept: &Kept<E>,
        proposer: ValidatorIndex,
        wait: Wait,
    ) -> Admit {
        let admit = self.admit(kept, proposer, wait);
        self.sync_parked();
        admit
    }

    fn admit<E: Preset>(&mut self, kept: &Kept<E>, proposer: ValidatorIndex, wait: Wait) -> Admit {
        if !kept.preverified {
            return Admit::Full;
        }
        let root = kept.envelope.message.beacon_block_root;
        if let Some(index) = self.held.iter().position(|held| held.root == root) {
            if self.held[index].preverified {
                return Admit::Take;
            }
            let _ = self.remove(index);
        }
        let bytes = kept.envelope.ssz_bytes_len();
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
        self.evict_until_fits(bytes);
        self.bytes = self.bytes.saturating_add(bytes);
        self.held.push_back(Held::new(kept, proposer, wait));
        Admit::Take
    }

    /// The block roots of the held envelopes whose wait `is_over`, in arrival order. It gets the
    /// wait, the block root and the payload hash.
    pub(super) fn due(&self, is_over: impl Fn(Wait, Root, Hash32) -> bool) -> Vec<Root> {
        self.held
            .iter()
            .filter(|held| is_over(held.wait, held.root, held.hash))
            .map(|held| held.root)
            .collect()
    }

    /// Takes the envelope of block `root` out, decoded.
    pub(super) fn take<E: Preset>(&mut self, root: &Root) -> Option<Kept<E>> {
        let index = self.held.iter().position(|held| held.root == *root)?;
        let held = self.remove(index)?;
        self.sync_parked();
        match SignedExecutionPayloadEnvelope::from_ssz_bytes(&held.ssz) {
            Ok(envelope) => Some(Kept {
                envelope: Arc::new(envelope),
                preverified: held.preverified,
                tries: held.tries,
            }),
            // The park encoded it, so this does not happen.
            Err(error) => {
                tracing::error!(%root, ?error, "a parked envelope does not decode");
                self.lost.push(*root);
                None
            }
        }
    }

    /// Notes that the accepted envelope of block `root` has no place.
    pub(super) fn lose(&mut self, root: Root) {
        self.lost.push(root);
    }

    /// The block roots of the envelopes that were lost since the last call: to a global cap, to
    /// their age, and those of [`Self::lose`].
    pub(super) fn take_lost(&mut self) -> Vec<Root> {
        std::mem::take(&mut self.lost)
    }

    /// Drops every held envelope. Not a cap drop: the metric does not move.
    pub(super) fn clear(&mut self) {
        self.held.clear();
        self.bytes = 0;
        self.sync_parked();
    }

    /// Drops an envelope at or before `finalized_slot`, or more than [`MAX_PARKED_AGE_SLOTS`]
    /// before `current_slot`.
    pub(super) fn expire(&mut self, finalized_slot: Slot, current_slot: Slot) {
        let (bytes, lost) = (&mut self.bytes, &mut self.lost);
        self.held.retain(|held| {
            let live = held.slot > finalized_slot;
            let keep = live && current_slot.saturating_sub(held.slot) <= MAX_PARKED_AGE_SLOTS;
            if !keep {
                *bytes = bytes.saturating_sub(held.ssz.len());
                if live {
                    lost.push(held.root);
                }
            }
            keep
        });
        self.sync_parked();
    }

    /// Holds `envelope` with no signature check. A test plants the copy a verified envelope must
    /// replace.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn plant_unverified<E: Preset>(
        &mut self,
        envelope: SignedExecutionPayloadEnvelope<E>,
    ) {
        let kept = Kept {
            envelope: Arc::new(envelope),
            preverified: false,
            tries: 0,
        };
        let held = Held::new(&kept, 0, Wait::Data);
        self.bytes = self.bytes.saturating_add(held.ssz.len());
        self.held.push_back(held);
        self.sync_parked();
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

    fn signed(root: u8, tx_len: usize) -> Arc<SignedExecutionPayloadEnvelope<Minimal>> {
        signed_at(root, tx_len, 1)
    }

    fn signed_at(
        root: u8,
        tx_len: usize,
        slot: u64,
    ) -> Arc<SignedExecutionPayloadEnvelope<Minimal>> {
        let transactions =
            ProgressiveVariableList::new(vec![Transaction::new(vec![0; tx_len]).unwrap()]).unwrap();
        Arc::new(SignedExecutionPayloadEnvelope {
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

    fn put(
        park: &mut EnvelopePark,
        envelope: Arc<SignedExecutionPayloadEnvelope<Minimal>>,
        proposer: ValidatorIndex,
    ) -> Admit {
        park.insert(&Kept::accepted(envelope), proposer, Wait::Data)
    }

    /// The transaction length for which [`signed`] has `bytes` of SSZ.
    fn tx_len_for(bytes: usize) -> usize {
        bytes - signed(0, 0).ssz_bytes_len()
    }

    #[test]
    fn one_proposer_past_its_count_is_dropped_and_another_proposer_fits() {
        let mut park = EnvelopePark::new();
        let cap = u8::try_from(MAX_PARKED_PER_PROPOSER).unwrap();
        for root in 1..=cap {
            assert_eq!(put(&mut park, signed(root, 1), 7), Admit::Take);
        }
        assert_eq!(put(&mut park, signed(cap + 1, 1), 7), Admit::Full);
        assert_eq!(park.len(), MAX_PARKED_PER_PROPOSER);
        assert_eq!(park.dropped(), 1);
        assert_eq!(put(&mut park, signed(cap + 1, 1), 8), Admit::Take);
    }

    /// The largest envelope of the network fits, also after the proposers before took the global
    /// cap: then the oldest goes. One byte more does not fit.
    #[test]
    fn one_envelope_of_max_payload_size_fits_for_each_proposer() {
        let mut park = EnvelopePark::new();
        let largest = tx_len_for(MAX_PAYLOAD_SIZE);
        assert_eq!(put(&mut park, signed(9, largest + 1), 9), Admit::Full);
        for n in 1..=4 {
            assert_eq!(put(&mut park, signed(n, largest), n.into()), Admit::Take);
        }
        assert_eq!(park.bytes(), MAX_PARKED_BYTES);
        assert_eq!(park.take_lost(), Vec::<Root>::new());
        assert_eq!(put(&mut park, signed(5, largest), 5), Admit::Take);
        assert_eq!(park.bytes(), MAX_PARKED_BYTES);
        assert_eq!(park.take_lost(), vec![Root::repeat_byte(1)]);
        assert_eq!(
            park.take_lost(),
            Vec::<Root>::new(),
            "each one is told once"
        );
    }

    /// The park counts the bytes that it holds, and gives back the same envelope with its tries.
    #[test]
    fn a_parked_envelope_comes_back_as_it_was() {
        let mut park = EnvelopePark::new();
        let mut kept = Kept::accepted(signed(1, 100));
        kept.tries = 3;
        let wait = Wait::Slot(8);
        assert_eq!(park.insert(&kept, 7, wait), Admit::Take);
        assert_eq!(park.bytes(), kept.envelope.ssz_bytes_len());
        let root = Root::repeat_byte(1);
        let seen = std::cell::RefCell::new(Vec::new());
        let due = park.due(|wait, root, hash| {
            seen.borrow_mut().push((wait, root, hash));
            true
        });
        assert_eq!(due, vec![root]);
        assert_eq!(seen.into_inner(), vec![(wait, root, Hash32::ZERO)]);
        assert_eq!(park.due(|_, _, _| false), Vec::<Root>::new());
        let back = park.take::<Minimal>(&root).unwrap();
        assert_eq!(back.envelope, kept.envelope);
        assert_eq!((back.preverified, back.tries), (true, 3));
        assert_eq!((park.len(), park.bytes()), (0, 0));
        assert!(park.take::<Minimal>(&root).is_none());
    }

    #[test]
    fn the_same_block_root_does_not_take_a_second_place() {
        let mut park = EnvelopePark::new();
        assert_eq!(put(&mut park, signed(1, 1), 7), Admit::Take);
        assert_eq!(put(&mut park, signed(1, 1), 9), Admit::Take);
        assert_eq!(park.len(), 1);
        assert_eq!(park.dropped(), 0);
    }

    #[test]
    fn an_unverified_copy_is_not_held_and_a_verified_one_replaces_it() {
        let mut park = EnvelopePark::new();
        let unverified = Kept {
            preverified: false,
            ..Kept::accepted(signed(1, 1))
        };
        assert_eq!(park.insert(&unverified, 7, Wait::Data), Admit::Full);
        assert_eq!(park.len(), 0);
        park.plant_unverified((*signed(1, 1)).clone());
        assert!(!park.contains_verified(&Root::repeat_byte(1)));
        let verified = signed(1, 8);
        assert_eq!(put(&mut park, Arc::clone(&verified), 7), Admit::Take);
        assert_eq!((park.len(), park.bytes()), (1, verified.ssz_bytes_len()));
        assert!(park.contains_verified(&Root::repeat_byte(1)));
    }

    #[test]
    fn one_proposer_cannot_pin_the_park_with_bytes() {
        let mut park = EnvelopePark::new();
        let half = MAX_PARKED_BYTES_PER_PROPOSER / 2;
        let first = signed(1, half);
        let second = signed(2, half);
        assert!(first.ssz_bytes_len() <= MAX_PARKED_BYTES_PER_PROPOSER);
        assert!(first.ssz_bytes_len() + second.ssz_bytes_len() > MAX_PARKED_BYTES_PER_PROPOSER);
        assert_eq!(put(&mut park, first, 1), Admit::Take);
        assert_eq!(put(&mut park, second, 1), Admit::Full);
        assert_eq!(put(&mut park, signed(4, 1), 4), Admit::Take);
    }

    #[test]
    fn the_global_cap_drops_the_oldest() {
        let mut park = EnvelopePark::new();
        park.set_cap(2);
        assert_eq!(put(&mut park, signed(1, 1), 1), Admit::Take);
        assert_eq!(put(&mut park, signed(2, 1), 2), Admit::Take);
        assert!(park.has_room(signed(3, 1).ssz_bytes_len(), 3));
        assert_eq!(put(&mut park, signed(3, 1), 3), Admit::Take);
        assert_eq!(park.len(), 2);
        assert_eq!(park.dropped(), 1);
        assert_eq!(park.parked.get(), 2);
        assert_eq!(park.take_lost(), vec![Root::repeat_byte(1)]);
        let roots = park.due(|_, _, _| true);
        assert_eq!(roots, vec![Root::repeat_byte(2), Root::repeat_byte(3)]);
        park.clear();
        assert_eq!((park.parked.get(), park.bytes()), (0, 0));
        assert_eq!(park.take_lost(), Vec::<Root>::new());
    }

    #[test]
    fn an_envelope_at_finality_or_past_its_age_leaves_the_park() {
        let mut park = EnvelopePark::new();
        assert_eq!(put(&mut park, signed_at(1, 1, 10), 1), Admit::Take);
        assert_eq!(put(&mut park, signed_at(2, 1, 40), 2), Admit::Take);
        park.expire(0, 40);
        assert_eq!(park.len(), 2, "both are inside the age and after finality");
        park.expire(0, 10 + MAX_PARKED_AGE_SLOTS + 1);
        assert_eq!(park.len(), 1, "the old envelope leaves");
        assert_eq!(park.take_lost(), vec![Root::repeat_byte(1)]);
        park.expire(40, 10 + MAX_PARKED_AGE_SLOTS + 1);
        assert_eq!(park.len(), 0, "finality drops the rest");
        assert_eq!(park.bytes(), 0);
        assert_eq!(
            park.take_lost(),
            Vec::<Root>::new(),
            "a final block needs no envelope"
        );
    }
}
