//! The seven attacks of issue #1510, each over a real fork-choice handler and the gossip
//! validator that stops it.
//!
//! G1 is `validate_beacon_block_gossip`, G2 `validate_execution_payload_envelope_gossip`,
//! G3 `validate_payload_attestation_message_gossip`, and G7
//! `validate_execution_payload_bid_gossip`. Gossip returns `Pending` until the caller gives a
//! BLS verdict; these tests give a valid one. The provider does not run the state transition:
//! the post-state is the parent state at the block's slot, with that block's header and bid.
//!
//! The tests call this crate's validators on a fork-choice `Store`. They live here, and not
//! in `crates/bn/fork-choice/tests`, because a fork-choice dev-dependency on this crate closes
//! a cycle that `scripts/check-dep-cycles.sh` rejects. This crate already depends on
//! fork-choice, and the two crates share one `Store`.

use consensus_types::gloas::{
    BeaconBlock, BeaconBlockHeader, BeaconState, ExecutionPayload, ExecutionPayloadEnvelope,
    PayloadAttestationData, PayloadAttestationMessage, ProposerPreferences, SignedBeaconBlock,
    SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{
    Address, BLSSignature, Bytes32, Epoch, Gwei, Root, Slot, ValidatorIndex, U256,
};
use consensus_types::Minimal;
use fork_choice::testing::set_latest_message;
use fork_choice::{
    get_forkchoice_store, get_head, get_proposer_head, is_payload_verified, on_block,
    on_execution_payload_envelope, on_payload_attestation_message, on_tick, DataAvailability,
    DataAvailabilityCheck, EnvelopeError, Error, ExecutionEngine, ForkChoiceNode, LatestMessage,
    NewPayloadRequestRef, PayloadAttestationError, PayloadImport, PayloadStatus, SignatureVerifier,
    StateProvider, Store,
};
use gossip_validation::{
    lookahead_proposer, validate_beacon_block_gossip, validate_execution_payload_bid_gossip,
    validate_execution_payload_envelope_gossip, validate_payload_attestation_message_gossip,
    IgnoreReason, RejectReason, Seen, Verdict,
};
use ssz_types::FixedVector;
use state_transition::caches::get_ptc;
use state_transition::testing::{empty_requests, genesis_state, refresh_lookahead, signed_block};
use state_transition::{state_root, BackendError, StfError};
use std::num::NonZeroU64;
use std::ops::Range;
use tree_hash::TreeHash;

type E = Minimal;

const SLOT_MS: u64 = 6_000;
const GENESIS_TIME: u64 = 1_700_000_000;
const VALIDATORS: usize = 64;
const BALANCE: Gwei = 32_000_000_000;
/// `get_attestation_due_ms`: 2500 basis points of the slot.
const ATTESTATION_DUE_MS: u64 = 1_500;
/// `get_payload_attestation_due_ms`: 7500 basis points of the slot. A block at this time is
/// not timely for the PTC deadline (`time_into_slot < due`).
const PTC_DUE_MS: u64 = 4_500;
const GAS_LIMIT: u64 = 30_000_000;
const PTC_SIZE: usize = 16;
/// Gloas from genesis.
const GLOAS: Epoch = 0;
/// The PTC of slot 1. Validator 0 is outside it.
const HEAD_PTC: [ValidatorIndex; PTC_SIZE] = [
    10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
];
const ENVELOPE_SIG: BLSSignature = [0x44; 96];
const PTC_SIG: BLSSignature = [0x33; 96];
/// `latest_block_hash` of every state. A child that uses it builds on the EMPTY parent.
const EXEC_HEAD_BYTE: u8 = 0xee;

struct Provider;

impl StateProvider<E> for Provider {
    fn state_transition(
        &self,
        state: &mut BeaconState<E>,
        signed_block: &SignedBeaconBlock<E>,
    ) -> Result<(), StfError> {
        *state = post_state(state, &signed_block.message);
        Ok(())
    }

    fn process_slots(&self, state: &mut BeaconState<E>, slot: Slot) -> Result<(), StfError> {
        state.slot = slot;
        Ok(())
    }
}

/// Signature, data availability and execution engine all permit the import.
struct Allow;

impl SignatureVerifier<E> for Allow {
    fn verify_signature_sets(
        &self,
        _: &BeaconState<E>,
        _: &[consensus_types::signing::SignatureSet],
    ) -> Result<bool, BackendError> {
        Ok(true)
    }
}

impl DataAvailabilityCheck for Allow {
    fn is_data_available(&self, _: Root) -> DataAvailability {
        DataAvailability::Available
    }
}

impl ExecutionEngine<E> for Allow {
    fn verify_and_notify_new_payload(&self, _: &NewPayloadRequestRef<'_, E>) -> PayloadImport {
        PayloadImport::Valid
    }
}

fn exec_head() -> Root {
    Root::repeat_byte(EXEC_HEAD_BYTE)
}

fn time_at(slot: Slot) -> u64 {
    GENESIS_TIME * 1000 + slot * SLOT_MS
}

fn tick(store: &mut Store<E>, slot: Slot, ms: u64) {
    on_tick(store, time_at(slot) + ms).expect("tick moves the store forward");
}

fn blob_limit(_epoch: Epoch) -> u64 {
    6
}

/// In epoch 0 the PTC of slot 1 is at `SLOTS_PER_EPOCH + 1`.
fn set_slot_1_ptc(state: &mut BeaconState<E>) {
    let mut committee = get_ptc(state, 1).expect("slot 1 is inside the PTC window");
    for (member, validator) in committee.iter_mut().zip(HEAD_PTC) {
        *member = validator;
    }
    *state.ptc_window.get_mut(9).expect("ptc window has slot 1") = committee;
}

fn post_state(parent: &BeaconState<E>, block: &BeaconBlock<E>) -> BeaconState<E> {
    let mut state = parent.clone();
    state.slot = block.slot;
    state.latest_block_header = BeaconBlockHeader {
        slot: block.slot,
        proposer_index: block.proposer_index,
        parent_root: block.parent_root,
        state_root: Root::ZERO,
        body_root: block.body.tree_hash_root(),
    };
    state.latest_execution_payload_bid = block.body.signed_execution_payload_bid.message.clone();
    state
}

fn new_store() -> (Store<E>, BeaconBlock<E>) {
    let mut state = genesis_state::<E>(&[BALANCE; VALIDATORS]);
    state.genesis_time = GENESIS_TIME;
    state.latest_block_hash = exec_head();
    refresh_lookahead(&mut state);
    state.apply_updates().expect("proposer lookahead applies");
    set_slot_1_ptc(&mut state);
    state.apply_updates().expect("PTC window applies");
    let mut anchor = signed_block::<E>(0, 0).message;
    anchor.state_root = state_root(&mut state).expect("anchor state root");
    let slot_duration = NonZeroU64::new(SLOT_MS).expect("slot duration is non-zero");
    let store = get_forkchoice_store(state, anchor.clone(), slot_duration).expect("anchor store");
    (store, anchor)
}

fn proposer_for(state: &BeaconState<E>, slot: Slot) -> ValidatorIndex {
    lookahead_proposer(state, slot).expect("proposer lookahead covers this epoch")
}

fn child(
    parent: &BeaconBlock<E>,
    parent_state: &BeaconState<E>,
    slot: Slot,
    proposer: ValidatorIndex,
    salt: u8,
) -> SignedBeaconBlock<E> {
    let mut block = signed_block::<E>(slot, proposer);
    block.message.parent_root = parent.tree_hash_root();
    block.message.body.graffiti = Bytes32::repeat_byte(salt);
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.parent_block_root = block.message.parent_root;
    bid.parent_block_hash = parent_state.latest_block_hash;
    bid.block_hash = Root::repeat_byte(salt);
    bid.prev_randao = Bytes32::repeat_byte(0x5a);
    bid.gas_limit = GAS_LIMIT;
    bid.execution_requests_root = empty_requests::<E>().tree_hash_root();
    let mut post = post_state(parent_state, &block.message);
    block.message.state_root = state_root(&mut post).expect("post-state root");
    block
}

fn child_of(store: &Store<E>, parent_root: Root, slot: Slot, salt: u8) -> SignedBeaconBlock<E> {
    let parent = store
        .block(parent_root)
        .expect("parent block is in the store");
    let state = store
        .block_state(parent_root)
        .expect("parent state is in the store");
    child(parent, state, slot, proposer_for(state, slot), salt)
}

/// Another block of the same slot, parent and proposer. Gossip has already seen that pair.
fn sibling(store: &Store<E>, block: &SignedBeaconBlock<E>, salt: u8) -> SignedBeaconBlock<E> {
    let state = store
        .block_state(block.message.parent_root)
        .expect("parent state is in the store");
    let mut other = block.clone();
    other.message.body.graffiti = Bytes32::repeat_byte(salt);
    other
        .message
        .body
        .signed_execution_payload_bid
        .message
        .block_hash = Root::repeat_byte(salt);
    let mut post = post_state(state, &other.message);
    other.message.state_root = state_root(&mut post).expect("sibling state root");
    other
}

fn root_of(block: &SignedBeaconBlock<E>) -> Root {
    block.message.tree_hash_root()
}

fn import(store: &mut Store<E>, block: &SignedBeaconBlock<E>) {
    on_block(store, &Provider, block).expect("on_block imports the block");
}

fn head_root(store: &Store<E>) -> Root {
    get_head(store).expect("store has a head").root
}

fn gossip_block(
    seen: &mut Seen,
    store: &Store<E>,
    block: &SignedBeaconBlock<E>,
    time_ms: u64,
) -> Verdict {
    let verdict = validate_beacon_block_gossip(seen, store, block, time_ms, &blob_limit);
    match verdict {
        Verdict::Pending { seen_key, .. } => seen.resolve(seen_key, Ok(true)),
        other => other,
    }
}

fn envelope_for(store: &Store<E>, root: Root) -> SignedExecutionPayloadEnvelope<E> {
    let state = store.block_state(root).expect("block state");
    let bid = &state.latest_execution_payload_bid;
    let payload = ExecutionPayload {
        parent_hash: state.latest_block_hash,
        fee_recipient: Address::repeat_byte(0xfe),
        state_root: Root::repeat_byte(0x02),
        receipts_root: Root::repeat_byte(0x03),
        logs_bloom: FixedVector::default(),
        prev_randao: bid.prev_randao,
        block_number: 1,
        gas_limit: bid.gas_limit,
        gas_used: 0,
        timestamp: GENESIS_TIME + state.slot * SLOT_MS / 1000,
        extra_data: Default::default(),
        base_fee_per_gas: U256::from(7_u64),
        block_hash: bid.block_hash,
        transactions: Default::default(),
        withdrawals: Default::default(),
        blob_gas_used: 0,
        excess_blob_gas: 0,
        block_access_list: Default::default(),
        slot_number: state.slot,
    };
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload,
            execution_requests: empty_requests(),
            builder_index: bid.builder_index,
            beacon_block_root: root,
            parent_beacon_block_root: state.latest_block_header.parent_root,
        },
        signature: ENVELOPE_SIG,
    }
}

fn gossip_envelope(
    seen: &mut Seen,
    store: &Store<E>,
    signed: &SignedExecutionPayloadEnvelope<E>,
) -> Verdict {
    let verdict = validate_execution_payload_envelope_gossip(seen, store, signed);
    match verdict {
        Verdict::Pending { seen_key, .. } => seen.resolve(seen_key, Ok(true)),
        other => other,
    }
}

fn ptc_message(validator: ValidatorIndex, root: Root, slot: Slot) -> PayloadAttestationMessage {
    PayloadAttestationMessage {
        validator_index: validator,
        data: PayloadAttestationData {
            beacon_block_root: root,
            slot,
            payload_present: true,
            blob_data_available: true,
        },
        signature: PTC_SIG,
    }
}

fn gossip_ptc(
    seen: &mut Seen,
    store: &Store<E>,
    message: &PayloadAttestationMessage,
    time_ms: u64,
) -> Verdict {
    let verdict = validate_payload_attestation_message_gossip(seen, store, message, time_ms, GLOAS);
    match verdict {
        Verdict::Pending { seen_key, .. } => seen.resolve(seen_key, Ok(true)),
        other => other,
    }
}

fn vote(store: &mut Store<E>, validators: Range<ValidatorIndex>, block: &SignedBeaconBlock<E>) {
    for validator in validators {
        set_latest_message(
            store,
            validator,
            LatestMessage {
                slot: block.message.slot,
                root: root_of(block),
                payload_present: false,
            },
        );
    }
}

fn empty_node(root: Root) -> ForkChoiceNode {
    ForkChoiceNode {
        root,
        payload_status: PayloadStatus::Empty,
    }
}

/// A withheld block revealed after its slot takes no proposer boost, so a timely honest
/// block of the next slot stays the head. G1 still accepts the late block: lateness is not
/// a gossip reject. The defence is `update_proposer_boost_root`, which requires the block
/// to be timely for the attestation deadline.
#[test]
fn withholding() {
    let (mut store, anchor) = new_store();
    let anchor_root = anchor.tree_hash_root();
    tick(&mut store, 2, 0);
    let mut seen = Seen::default();
    let withheld = child_of(&store, anchor_root, 1, 0x11);
    assert_eq!(
        gossip_block(&mut seen, &store, &withheld, time_at(2)),
        Verdict::Accept
    );
    import(&mut store, &withheld);
    assert_eq!(
        store.block_timeliness(root_of(&withheld)),
        Some([false, false])
    );
    assert_eq!(store.proposer_boost_root(), Root::ZERO);

    let honest = child_of(&store, anchor_root, 2, 0x22);
    assert_eq!(
        gossip_block(&mut seen, &store, &honest, time_at(2)),
        Verdict::Accept
    );
    import(&mut store, &honest);
    assert_eq!(store.proposer_boost_root(), root_of(&honest));
    assert_eq!(head_root(&store), root_of(&honest));
}

/// An envelope revealed in the next slot is still valid on G2 and verifies the payload.
/// The honest proposer has already taken the boost on an EMPTY child, and the late payload
/// is not timely, so `should_extend_payload` is false and the head stays that child.
#[test]
fn late_reveal() {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let mut seen = Seen::default();
    let block = child_of(&store, anchor.tree_hash_root(), 1, 0x31);
    assert_eq!(
        gossip_block(&mut seen, &store, &block, time_at(1)),
        Verdict::Accept
    );
    import(&mut store, &block);
    let block_root = root_of(&block);

    tick(&mut store, 2, 0);
    let signed = envelope_for(&store, block_root);
    assert_eq!(gossip_envelope(&mut seen, &store, &signed), Verdict::Accept);
    on_execution_payload_envelope(&mut store, &Allow, &signed).expect("late envelope verifies");
    assert!(is_payload_verified(&store, block_root));

    let honest = child_of(&store, block_root, 2, 0x32);
    assert_eq!(
        gossip_block(&mut seen, &store, &honest, time_at(2)),
        Verdict::Accept
    );
    import(&mut store, &honest);
    assert_eq!(head_root(&store), root_of(&honest));
}

/// A payload hash substituted into the envelope, and a bid whose block hash is its parent
/// hash, are rejected by G2 and G7. The handler rejects the envelope for the same hash, and
/// the payload stays unverified.
#[test]
fn bid_envelope_substitution() {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let mut seen = Seen::default();
    let block = child_of(&store, anchor.tree_hash_root(), 1, 0x41);
    assert_eq!(
        gossip_block(&mut seen, &store, &block, time_at(1)),
        Verdict::Accept
    );
    import(&mut store, &block);
    let root = root_of(&block);
    let valid = envelope_for(&store, root);
    assert!(matches!(
        validate_execution_payload_envelope_gossip(&seen, &store, &valid),
        Verdict::Pending { .. }
    ));

    let mut substituted = valid;
    let stolen = Root::repeat_byte(0x5b);
    substituted.message.payload.block_hash = stolen;
    let bid_hash = store
        .block_state(root)
        .expect("block state")
        .latest_execution_payload_bid
        .block_hash;
    assert_eq!(
        gossip_envelope(&mut seen, &store, &substituted),
        Verdict::Reject(RejectReason::BlockHashMismatch {
            payload: stolen,
            bid: bid_hash,
        })
    );
    assert_eq!(
        on_execution_payload_envelope(&mut store, &Allow, &substituted),
        Err(Error::InvalidEnvelope(EnvelopeError::BlockHash {
            payload: stolen,
            bid: bid_hash,
        }))
    );
    assert!(!is_payload_verified(&store, root));

    let mut bid: SignedExecutionPayloadBid<E> =
        block.message.body.signed_execution_payload_bid.clone();
    bid.message.block_hash = bid.message.parent_block_hash;
    let prefs = |_: Slot, _: Root| -> Option<ProposerPreferences> { None };
    assert_eq!(
        validate_execution_payload_bid_gossip(
            &Seen::default(),
            &store,
            &bid,
            time_at(1) + 100,
            &blob_limit,
            &prefs,
        ),
        Verdict::Reject(RejectReason::BidBlockHashIsParent(bid.message.block_hash))
    );
}

/// Two blocks of one slot and proposer: G1 accepts the first and ignores the second. The
/// handler imports both, and only the first takes the proposer boost, so it stays the head.
/// The defence is `update_proposer_boost_root` requiring the boost to be unset.
#[test]
fn equivocation() {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let mut seen = Seen::default();
    let first = child_of(&store, anchor.tree_hash_root(), 1, 0x51);
    let second = sibling(&store, &first, 0x52);
    assert_eq!(
        gossip_block(&mut seen, &store, &first, time_at(1)),
        Verdict::Accept
    );
    assert_eq!(
        gossip_block(&mut seen, &store, &second, time_at(1)),
        Verdict::Ignore(IgnoreReason::BeaconBlockAlreadySeen {
            slot: 1,
            proposer_index: first.message.proposer_index,
        })
    );
    import(&mut store, &first);
    import(&mut store, &second);
    assert_eq!(store.block_timeliness(root_of(&second)), Some([true, true]));
    assert_eq!(store.proposer_boost_root(), root_of(&first));
    assert_eq!(head_root(&store), root_of(&first));
}

/// A validator outside the PTC is rejected by G3 and by `on_payload_attestation_message`.
/// A member of a slot that is no longer current is ignored by G3 and refused by the handler,
/// and neither call writes a vote.
#[test]
fn ptc_timing_membership() {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let mut seen = Seen::default();
    let block = child_of(&store, anchor.tree_hash_root(), 1, 0x61);
    assert_eq!(
        gossip_block(&mut seen, &store, &block, time_at(1)),
        Verdict::Accept
    );
    import(&mut store, &block);
    let root = root_of(&block);
    let now = time_at(1) + 100;

    let outsider = ptc_message(0, root, 1);
    assert_eq!(
        gossip_ptc(&mut seen, &store, &outsider, now),
        Verdict::Reject(RejectReason::NotInPtc {
            validator_index: 0,
            slot: 1,
        })
    );
    assert_eq!(
        on_payload_attestation_message(&mut store, &Allow, &outsider, false),
        Err(Error::InvalidPayloadAttestation(
            PayloadAttestationError::NotInPtc {
                validator: 0,
                slot: 1,
            }
        ))
    );
    assert!(store
        .payload_timeliness_vote(root)
        .expect("the block has a PTC vote vector")
        .iter()
        .all(|vote| vote.is_none()));

    let member = ptc_message(HEAD_PTC[0], root, 1);
    assert_eq!(gossip_ptc(&mut seen, &store, &member, now), Verdict::Accept);
    on_payload_attestation_message(&mut store, &Allow, &member, false)
        .expect("a PTC member of the current slot is accepted");
    assert_eq!(
        store.payload_timeliness_vote(root).expect("votes")[0],
        Some(true)
    );
    assert_eq!(
        store.payload_data_availability_vote(root).expect("votes")[0],
        Some(true)
    );

    let late_at = time_at(2) + 1_000;
    tick(&mut store, 2, 1_000);
    let late = ptc_message(HEAD_PTC[1], root, 1);
    assert_eq!(
        gossip_ptc(&mut seen, &store, &late, late_at),
        Verdict::Ignore(IgnoreReason::NotCurrentSlot { slot: 1 })
    );
    assert_eq!(
        on_payload_attestation_message(&mut store, &Allow, &late, false),
        Err(Error::InvalidPayloadAttestation(
            PayloadAttestationError::NotCurrentSlot {
                slot: 1,
                current: 2
            }
        ))
    );
    assert_eq!(
        store.payload_timeliness_vote(root).expect("votes")[0],
        Some(true)
    );
    assert_eq!(store.payload_timeliness_vote(root).expect("votes")[1], None);
}

/// An equivocation published at the PTC deadline is not early, so it does not strip the
/// boost from the next honest block. G1 ignores that second block. The defence is
/// `block_timeliness`: the PTC bit is set only while `time_into_slot < PTC due`.
#[test]
fn proposer_boost_manipulation() {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let mut seen = Seen::default();
    let parent = child_of(&store, anchor.tree_hash_root(), 1, 0x71);
    let late = sibling(&store, &parent, 0x72);
    assert_eq!(
        gossip_block(&mut seen, &store, &parent, time_at(1)),
        Verdict::Accept
    );
    assert_eq!(
        gossip_block(&mut seen, &store, &late, time_at(1) + PTC_DUE_MS),
        Verdict::Ignore(IgnoreReason::BeaconBlockAlreadySeen {
            slot: 1,
            proposer_index: parent.message.proposer_index,
        })
    );
    import(&mut store, &parent);
    tick(&mut store, 1, PTC_DUE_MS);
    import(&mut store, &late);
    assert_eq!(store.block_timeliness(root_of(&late)), Some([false, false]));

    tick(&mut store, 2, 0);
    vote(&mut store, 0..1, &parent);
    vote(&mut store, 10..13, &late);
    let honest = child_of(&store, root_of(&parent), 2, 0x73);
    assert_eq!(
        gossip_block(&mut seen, &store, &honest, time_at(2)),
        Verdict::Accept
    );
    import(&mut store, &honest);
    assert_eq!(store.proposer_boost_root(), root_of(&honest));
    assert_eq!(head_root(&store), root_of(&honest));
}

/// A late head that already has two votes is not weak, so the next proposer builds on it.
/// One vote is below the 20% re-org threshold and two are above it. G1 accepts the late
/// head. The defence is `is_head_weak`.
#[test]
fn reorg() {
    let (mut store, anchor) = new_store();
    tick(&mut store, 1, 0);
    let mut seen = Seen::default();
    let parent = child_of(&store, anchor.tree_hash_root(), 1, 0x81);
    assert_eq!(
        gossip_block(&mut seen, &store, &parent, time_at(1)),
        Verdict::Accept
    );
    import(&mut store, &parent);

    tick(&mut store, 2, ATTESTATION_DUE_MS);
    let head = child_of(&store, root_of(&parent), 2, 0x82);
    let revealed_at = time_at(2) + ATTESTATION_DUE_MS;
    assert_eq!(
        gossip_block(&mut seen, &store, &head, revealed_at),
        Verdict::Accept
    );
    import(&mut store, &head);
    let head_root = root_of(&head);
    assert_eq!(store.block_timeliness(head_root), Some([false, true]));

    tick(&mut store, 3, 0);
    vote(&mut store, 0..13, &parent);
    vote(&mut store, 13..15, &head);
    let head_node = empty_node(head_root);
    assert_eq!(
        get_proposer_head(&store, &head_node, 3).expect("proposer head"),
        head_node
    );
}
