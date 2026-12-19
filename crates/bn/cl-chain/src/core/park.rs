//! The envelopes that gossip accepted and that have no verdict yet.
//!
//! A later gossip copy of an accepted envelope is IGNORE, so the core keeps the one it has until
//! there is a verdict on it. An envelope waits here ([`Wait`]) for the data of its block, for the
//! end of a newPayload call of its block or of its payload, or for the next slot start after a try
//! without a verdict. Then it waits for its turn: the core tries one envelope in a turn. It keeps
//! its place, and its share of the caps, while its try and its newPayload call are out. It leaves
//! with a verdict ([`EnvelopePark::finish`]).
//!
//! An unverified envelope is not held, but for the one that came with the anchor
//! ([`EnvelopePark::hold_unverified`]): the core checks its signature in its turn. One block root takes one place. The caps of one proposer drop
//! the new envelope: a peer cannot push out another proposer's envelope by filling its own share. At
//! a global cap an envelope that waits makes room: first the oldest one that is not on the chain of
//! the head, or whose payload that chain skipped. Only an envelope on that chain pushes out another
//! one that is on it. If there is no
//! room then, the new one is dropped. An envelope at or before the finalized slot, or
//! older than [`MAX_PARKED_AGE_SLOTS`], is dropped. Each drop but the one at finality goes to
//! [`EnvelopePark::take_lost`]. Finality and age do not drop the envelope of the anchor while the core
//! waits for it: finality starts at the anchor. The core drops what still waits when it stops; it does not stay
//! up to wait.
//!
//! # Memory
//!
//! The park holds the SSZ of an envelope, not the decoded form. The largest envelope that the
//! network carries has [`MAX_PAYLOAD_SIZE`] (10 MiB), and the park must take it: a builder can send
//! its envelope before its columns. So that is the share of one proposer
//! ([`MAX_PARKED_BYTES_PER_PROPOSER`]). [`MAX_PARKED_BYTES`] is two shares, 20 MiB: the largest
//! envelopes of two proposers, or [`MAX_PARKED_ENVELOPES`] of up to 320 KiB.
//!
//! A try decodes the envelope, and its newPayload call holds the decoded form and the request.
//! The calls that are out, and those of direct imports too, have at most [`MAX_PARKED_BYTES`] of
//! SSZ together. For these 20 MiB:
//!
//! - the decoded form of an accepted envelope takes at most [`MAX_ENVELOPE_DECODED_PER_BYTE`] (4)
//!   times the SSZ, because gossip refuses one of very small transactions: 80 MiB. A direct import
//!   can take 21 times the SSZ, and node mode decodes one of them at a time ([`crate::node`]);
//! - the JSON of a request takes at most 2 times the SSZ, once as the params and once in the gRPC
//!   frame: 80 MiB. The encoder reads the decoded form in place (`tests/new_payload_memory.rs`),
//!   but for the execution requests, of which it has a copy: less than 2 MiB, so 4 MiB.
//!
//! The core has the SSZ of one envelope more while it stores it: 10 MiB. With the park that is
//! 194 MiB at most. The module docs of [`crate::node`] have the sum with the other caps of node
//! mode.
//!
//! [`MAX_ENVELOPE_DECODED_PER_BYTE`]: crate::gossip::MAX_ENVELOPE_DECODED_PER_BYTE

use crate::da::fetch::CHAIN_MEMORY_HIGH;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::{Hash32, Root, Slot, ValidatorIndex};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::gauge::Gauge;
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

/// The most SSZ bytes the park holds: the share of two proposers (see the module docs).
pub const MAX_PARKED_BYTES: usize = 2 * MAX_PARKED_BYTES_PER_PROPOSER;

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
    /// Its turn: the core can try it now.
    Turn,
}

/// An envelope to import that no caller waits for.
pub(super) struct Kept<E: Preset> {
    /// Shared with the task of its newPayload call.
    pub(super) envelope: Arc<SignedExecutionPayloadEnvelope<E>>,
    /// Gossip already has a VALID signature for this envelope.
    pub(super) preverified: bool,
}

impl<E: Preset> Kept<E> {
    /// An envelope that gossip accepts, before its first try.
    pub(super) fn accepted(envelope: Arc<SignedExecutionPayloadEnvelope<E>>) -> Self {
        Self {
            envelope,
            preverified: true,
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
    /// The tries so far, at most [`MAX_IMPORT_TRIES`].
    tries: u8,
    wait: Wait,
    /// Its try, or its newPayload call, is out.
    out: bool,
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
            tries: 0,
            wait,
            out: false,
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
    /// `da_envelopes_parked`: how many envelopes wait.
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

    /// Counts the envelopes that wait in `parked`.
    pub(super) fn set_metric(&mut self, parked: ParkedGauge) {
        self.parked = parked;
        self.sync_parked();
    }

    /// The global count cap. At this many, the oldest envelope is dropped.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(super) fn set_cap(&mut self, cap: usize) {
        self.cap = cap;
        self.make_room(0, true, |_| false);
        self.sync_parked();
    }

    fn sync_parked(&self) {
        self.parked
            .set(u64::try_from(self.len()).unwrap_or(u64::MAX));
    }

    /// `true` if a verified envelope of `root` is held, also while its try or its call is out.
    pub(super) fn contains_verified(&self, root: &Root) -> bool {
        self.held
            .iter()
            .any(|held| held.preverified && held.root == *root)
    }

    /// `true` if an envelope of `root` is held, verified or not.
    pub(super) fn contains(&self, root: &Root) -> bool {
        self.held.iter().any(|held| held.root == *root)
    }

    /// `true` if an envelope of `root` waits for the data of its block.
    pub(super) fn waits_for_data(&self, root: &Root) -> bool {
        self.held
            .iter()
            .any(|held| held.root == *root && held.wait == Wait::Data && !held.out)
    }

    /// `true` if `bytes` of `proposer` fit. A root that is already held needs no room.
    ///
    /// These are the caps of the proposer. The global caps are in [`Self::insert`].
    pub(super) fn has_room(&self, bytes: usize, proposer: ValidatorIndex) -> bool {
        let of_proposer = || self.held.iter().filter(|held| held.proposer == proposer);
        let held: usize = of_proposer().map(|held| held.ssz.len()).sum();
        self.cap > 0
            && of_proposer().count() < MAX_PARKED_PER_PROPOSER
            && held.saturating_add(bytes) <= MAX_PARKED_BYTES_PER_PROPOSER
    }

    fn find(&mut self, root: &Root) -> Option<&mut Held> {
        self.held.iter_mut().find(|held| held.root == *root)
    }

    /// Drops the envelope of block `root`.
    fn remove(&mut self, root: &Root) {
        if let Some(index) = self.held.iter().position(|held| held.root == *root) {
            let held = self.held.remove(index);
            self.bytes -= held.map_or(0, |held| held.ssz.len());
        }
    }

    /// Makes room for one more envelope of `extra` bytes under the global caps, and says whether
    /// there is room. It drops envelopes that wait, the oldest first: those off the chain of the
    /// head, then, for a new one that is `on_chain`, the others. If that is not enough it drops none.
    fn make_room(
        &mut self,
        extra: usize,
        on_chain: bool,
        is_on_chain: impl Fn(Root) -> bool,
    ) -> bool {
        let (mut count, mut bytes) = (self.held.len(), self.bytes);
        let fits = |count, bytes: usize| {
            count < self.cap && bytes.saturating_add(extra) <= MAX_PARKED_BYTES
        };
        if fits(count, bytes) {
            return true;
        }
        let (kept, mut order): (Vec<&Held>, Vec<&Held>) = self
            .held
            .iter()
            .filter(|held| !held.out)
            .partition(|held| is_on_chain(held.root));
        if on_chain {
            order.extend(kept);
        }
        let mut dropped = Vec::new();
        for held in order {
            if fits(count, bytes) {
                break;
            }
            dropped.push(held.root);
            count -= 1;
            bytes -= held.ssz.len();
        }
        if !fits(count, bytes) {
            return false;
        }
        for root in dropped {
            self.remove(&root);
            self.lost.push(root);
            self.dropped.inc();
        }
        true
    }

    /// Holds the verified envelope `kept` of `proposer` until `wait`, or drops it when a cap of the
    /// proposer refuses it. An unverified envelope is not held: it must not take the place of a
    /// verified one. A verified envelope replaces an unverified one of the same block. At a global
    /// cap another envelope makes room, or this one is dropped (see the module docs): `is_on_chain`
    /// says whether a block is on the chain of the head.
    pub(super) fn insert<E: Preset>(
        &mut self,
        kept: &Kept<E>,
        proposer: ValidatorIndex,
        wait: Wait,
        is_on_chain: impl Fn(Root) -> bool,
    ) -> Admit {
        let admit = self.admit(kept, proposer, wait, is_on_chain);
        self.sync_parked();
        admit
    }

    fn admit<E: Preset>(
        &mut self,
        kept: &Kept<E>,
        proposer: ValidatorIndex,
        wait: Wait,
        is_on_chain: impl Fn(Root) -> bool,
    ) -> Admit {
        if !kept.preverified {
            return Admit::Full;
        }
        let root = kept.envelope.message.beacon_block_root;
        if self.contains_verified(&root) {
            return Admit::Take;
        }
        self.remove(&root);
        let bytes = kept.envelope.ssz_bytes_len();
        if !self.has_room(bytes, proposer)
            || !self.make_room(bytes, is_on_chain(root), &is_on_chain)
        {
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
        self.held.push_back(Held::new(kept, proposer, wait));
        Admit::Take
    }

    /// The block roots of the envelopes that wait and for which `pick` is `true`, in arrival order.
    /// It gets the wait, the block root and the payload hash.
    pub(super) fn waiting(&self, pick: impl Fn(Wait, Root, Hash32) -> bool) -> Vec<Root> {
        self.held
            .iter()
            .filter(|held| !held.out && pick(held.wait, held.root, held.hash))
            .map(|held| held.root)
            .collect()
    }

    /// Ends the wait of the envelopes of these blocks: each gets a turn.
    pub(super) fn give_turns(&mut self, roots: &[Root]) {
        for root in roots {
            if let Some(held) = self.find(root) {
                held.wait = Wait::Turn;
            }
        }
    }

    /// The envelopes that the core can try now, in arrival order.
    fn due(&self) -> impl Iterator<Item = &Held> {
        self.held
            .iter()
            .filter(|held| held.wait == Wait::Turn && !held.out)
    }

    /// `true` if an envelope waits for its turn.
    pub(super) fn has_turn(&self) -> bool {
        self.due().next().is_some()
    }

    /// The block root of the first envelope that the core can try now and that has at most `room`
    /// bytes.
    pub(super) fn next_turn(&self, room: usize) -> Option<Root> {
        let next = self.due().find(|held| held.ssz.len() <= room);
        next.map(|held| held.root)
    }

    /// The envelope of block `root`, decoded, for a try. It keeps its place until
    /// [`Self::finish`], [`Self::give_up`] or [`Self::put_back`].
    pub(super) fn take<E: Preset>(&mut self, root: &Root) -> Option<Kept<E>> {
        let held = self.find(root)?;
        let preverified = held.preverified;
        let decoded = SignedExecutionPayloadEnvelope::from_ssz_bytes(&held.ssz);
        held.out = true;
        self.sync_parked();
        match decoded {
            Ok(envelope) => Some(Kept {
                envelope: Arc::new(envelope),
                preverified,
            }),
            // The park encoded it, so this does not happen.
            Err(error) => {
                tracing::error!(%root, ?error, "a parked envelope does not decode");
                self.give_up(root);
                None
            }
        }
    }

    /// Counts a try of the envelope of block `root`.
    pub(super) fn count_try(&mut self, root: &Root) {
        if let Some(held) = self.find(root) {
            held.tries += 1;
        }
    }

    /// The try of the envelope of block `root` ended without a verdict: it waits for `wait`. Past
    /// [`MAX_IMPORT_TRIES`] it is lost.
    pub(super) fn put_back(&mut self, root: &Root, wait: Wait) {
        let Some(held) = self.find(root) else {
            return;
        };
        if held.tries >= MAX_IMPORT_TRIES {
            return self.give_up(root);
        }
        (held.wait, held.out) = (wait, false);
        self.sync_parked();
    }

    /// Drops the envelope of block `root`: there is a verdict on its payload, or it has no use any
    /// more.
    pub(super) fn finish(&mut self, root: &Root) {
        self.remove(root);
        self.sync_parked();
    }

    /// Drops the envelope of block `root`, which is lost.
    pub(super) fn give_up(&mut self, root: &Root) {
        self.finish(root);
        self.lose(*root);
    }

    /// Notes that the accepted envelope of block `root` has no place, or that a block needs the
    /// payload of `root` and the core does not have it.
    pub(super) fn lose(&mut self, root: Root) {
        self.lost.push(root);
    }

    /// The block roots of the envelopes that were lost since the last call: to a global cap, to
    /// their age or to their last try, and those of [`Self::lose`].
    pub(super) fn take_lost(&mut self) -> Vec<Root> {
        std::mem::take(&mut self.lost)
    }

    /// Drops every held envelope. Not a cap drop: the metric does not move.
    pub(super) fn clear(&mut self) {
        self.held.clear();
        self.bytes = 0;
        self.sync_parked();
    }

    /// Drops an envelope that waits at or before `finalized_slot`, or more than
    /// [`MAX_PARKED_AGE_SLOTS`] before `current_slot`, but not the one of block `anchor`.
    pub(super) fn expire(
        &mut self,
        finalized_slot: Slot,
        current_slot: Slot,
        anchor: Option<Root>,
    ) {
        let (bytes, lost) = (&mut self.bytes, &mut self.lost);
        self.held.retain(|held| {
            let live = held.slot > finalized_slot;
            let young = current_slot.saturating_sub(held.slot) <= MAX_PARKED_AGE_SLOTS;
            let keep = held.out || Some(held.root) == anchor || live && young;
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

    /// Holds `envelope` of `proposer`, whose signature nobody checked, until `wait`. No cap refuses it:
    /// it is the one of the anchor, and the park is empty when a core starts.
    pub(super) fn hold_unverified<E: Preset>(
        &mut self,
        envelope: SignedExecutionPayloadEnvelope<E>,
        proposer: ValidatorIndex,
        wait: Wait,
    ) {
        let kept = Kept {
            envelope: Arc::new(envelope),
            preverified: false,
        };
        let held = Held::new(&kept, proposer, wait);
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

    /// The SSZ bytes of every envelope here.
    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    /// The SSZ bytes of the envelopes whose try or whose call is out.
    pub(super) fn bytes_out(&self) -> usize {
        let out = self.held.iter().filter(|held| held.out);
        out.map(|held| held.ssz.len()).sum()
    }

    /// How many envelopes wait.
    pub(super) fn len(&self) -> usize {
        self.held.iter().filter(|held| !held.out).count()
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
        park.insert(&Kept::accepted(envelope), proposer, Wait::Data, |_| true)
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
        for n in 1..=2 {
            assert_eq!(put(&mut park, signed(n, largest), n.into()), Admit::Take);
        }
        assert_eq!(park.bytes(), MAX_PARKED_BYTES);
        assert_eq!(park.take_lost(), Vec::<Root>::new());
        assert_eq!(put(&mut park, signed(3, largest), 3), Admit::Take);
        assert_eq!(park.bytes(), MAX_PARKED_BYTES);
        assert_eq!(park.take_lost(), vec![Root::repeat_byte(1)]);
        assert_eq!(
            park.take_lost(),
            Vec::<Root>::new(),
            "each one is told once"
        );
    }

    /// The envelope comes back as it was. It keeps its place and its bytes while its try is out.
    #[test]
    fn a_parked_envelope_comes_back_as_it_was() {
        let mut park = EnvelopePark::new();
        let kept = Kept::accepted(signed(1, 100));
        let (root, wait) = (Root::repeat_byte(1), Wait::Slot(8));
        let bytes = kept.envelope.ssz_bytes_len();
        assert_eq!(park.insert(&kept, 7, wait, |_| true), Admit::Take);
        assert_eq!((park.bytes(), park.bytes_out()), (bytes, 0));
        assert!(!park.has_turn(), "its slot does not start yet");
        let seen = std::cell::RefCell::new(Vec::new());
        let over = park.waiting(|wait, root, hash| {
            seen.borrow_mut().push((wait, root, hash));
            true
        });
        assert_eq!(seen.into_inner(), vec![(wait, root, Hash32::ZERO)]);
        park.give_turns(&over);
        assert_eq!(park.next_turn(bytes - 1), None, "no room for it");
        assert_eq!(park.next_turn(bytes), Some(root));
        let back = park.take::<Minimal>(&root).unwrap();
        assert_eq!(back.envelope, kept.envelope);
        assert!(back.preverified);
        assert_eq!((park.len(), park.parked.get()), (0, 0));
        assert_eq!((park.bytes(), park.bytes_out()), (bytes, bytes));
        assert!(!park.has_turn() && park.contains_verified(&root));
        park.put_back(&root, Wait::Call);
        assert_eq!((park.len(), park.bytes_out()), (1, 0));
        park.finish(&root);
        assert_eq!((park.len(), park.bytes()), (0, 0));
        assert_eq!(park.take_lost(), Vec::<Root>::new());
    }

    /// An envelope whose try is out is not dropped for another one, and not for its age.
    #[test]
    fn an_envelope_that_is_out_keeps_its_place() {
        let mut park = EnvelopePark::new();
        park.set_cap(1);
        let root = Root::repeat_byte(1);
        assert_eq!(put(&mut park, signed(1, 1), 1), Admit::Take);
        assert!(park.take::<Minimal>(&root).is_some());
        assert_eq!(put(&mut park, signed(2, 1), 2), Admit::Full);
        park.expire(9, 100, None);
        assert!(park.contains_verified(&root));
        assert_eq!(park.take_lost(), Vec::<Root>::new());
        park.put_back(&root, Wait::Data);
        assert_eq!(put(&mut park, signed(2, 1), 2), Admit::Take);
        assert_eq!(park.take_lost(), vec![root]);
    }

    /// Envelopes off the chain of the head go first, and one off that chain pushes out none on it.
    #[test]
    fn an_envelope_on_the_chain_of_the_head_goes_last() {
        let mut park = EnvelopePark::new();
        park.set_cap(2);
        let mut put = |root: u8| {
            let kept = Kept::accepted(signed(root, 1));
            let on_chain = |root: Root| root[0] < 10;
            park.insert(&kept, root.into(), Wait::Data, on_chain)
        };
        assert_eq!([1, 11, 2, 12].map(&mut put), {
            use Admit::{Full, Take};
            [Take, Take, Take, Full]
        });
        assert_eq!(put(3), Admit::Take);
        let lost = [11, 1].map(Root::repeat_byte);
        assert_eq!(park.take_lost(), lost);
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
        let admit = park.insert(&unverified, 7, Wait::Data, |_| true);
        assert_eq!(admit, Admit::Full);
        assert_eq!(park.len(), 0);
        park.hold_unverified((*signed(1, 1)).clone(), 7, Wait::Data);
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
        let roots = park.waiting(|_, _, _| true);
        assert_eq!(roots, [2, 3].map(Root::repeat_byte));
        park.clear();
        assert_eq!((park.parked.get(), park.bytes()), (0, 0));
        assert_eq!(park.take_lost(), Vec::<Root>::new());
    }

    #[test]
    fn an_envelope_at_finality_or_past_its_age_leaves_the_park() {
        let mut park = EnvelopePark::new();
        assert_eq!(put(&mut park, signed_at(1, 1, 10), 1), Admit::Take);
        assert_eq!(put(&mut park, signed_at(2, 1, 40), 2), Admit::Take);
        park.expire(0, 40, None);
        assert_eq!(park.len(), 2, "both are inside the age and after finality");
        park.expire(0, 10 + MAX_PARKED_AGE_SLOTS + 1, None);
        assert_eq!(park.len(), 1, "the old envelope leaves");
        assert_eq!(park.take_lost(), vec![Root::repeat_byte(1)]);
        park.expire(40, 10 + MAX_PARKED_AGE_SLOTS + 1, None);
        assert_eq!(park.len(), 0, "finality drops the rest");
        assert_eq!(park.bytes(), 0);
        assert_eq!(
            park.take_lost(),
            Vec::<Root>::new(),
            "a final block needs no envelope"
        );
    }

    /// Finality starts at the anchor, and a checkpoint is older than the age of the park.
    #[test]
    fn the_envelope_of_the_anchor_outlives_finality_and_age() {
        let mut park = EnvelopePark::new();
        park.hold_unverified((*signed_at(1, 1, 10)).clone(), 1, Wait::Data);
        let anchor = Root::repeat_byte(1);
        park.expire(10, 10 + MAX_PARKED_AGE_SLOTS + 1, Some(anchor));
        assert!(park.contains(&anchor) && !park.contains_verified(&anchor));
        park.expire(10, 10, None);
        assert_eq!((park.len(), park.bytes()), (0, 0));
        assert_eq!(park.take_lost(), Vec::<Root>::new());
    }
}
