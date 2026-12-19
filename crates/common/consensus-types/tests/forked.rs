//! Fork dispatch by the object's slot.

mod common;

use common::{fulu_block, fulu_state, gloas_block, gloas_execution_payload, gloas_state, root};
use consensus_types::codec::DecodeError;
use consensus_types::common::{AttestationData, Checkpoint, SingleAttestation};
use consensus_types::forked::{BeaconState, SignedAggregateAndProof, SignedBeaconBlock};
use consensus_types::gloas::{PayloadAttestationMessage, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::Slot;
use consensus_types::{fulu, gloas, EthSpec, ForkName, Mainnet, Minimal};
use network_config::{ChainConfig, ForkSchedule, Network};
use ssz::Encode;
use tree_hash::TreeHash;

const SEPOLIA_GLOAS_EPOCH: u64 = 353_024;

fn sepolia() -> ForkSchedule {
    *ChainConfig::load(Network::Sepolia).unwrap().fork_schedule()
}

#[test]
fn decode_by_slot_fork() {
    let schedule = sepolia();
    assert_eq!(schedule.fork_epoch(ForkName::Gloas), Some(SEPOLIA_GLOAS_EPOCH));
    let first_gloas_slot = Mainnet::start_slot_at_epoch(SEPOLIA_GLOAS_EPOCH);
    let last_fulu_slot = first_gloas_slot - 1;

    let fulu = fulu_block::<Mainnet>(last_fulu_slot);
    let decoded =
        SignedBeaconBlock::<Mainnet>::from_ssz_bytes_by_slot(&fulu.as_ssz_bytes(), &schedule)
            .unwrap();
    assert_eq!(decoded.fork_name(), ForkName::Fulu);
    assert_eq!(decoded.slot(), last_fulu_slot);
    assert_eq!(decoded, SignedBeaconBlock::Fulu(fulu.clone()));

    let gloas = gloas_block::<Mainnet>(first_gloas_slot);
    let decoded =
        SignedBeaconBlock::<Mainnet>::from_ssz_bytes_by_slot(&gloas.as_ssz_bytes(), &schedule)
            .unwrap();
    assert_eq!(decoded.fork_name(), ForkName::Gloas);
    assert_eq!(decoded.slot(), first_gloas_slot);
    assert_eq!(decoded, SignedBeaconBlock::Gloas(gloas));

    // The slot picks the fork, not the shape: Fulu bytes at a Gloas slot are not read as Fulu.
    let misdated = fulu_block::<Mainnet>(first_gloas_slot).as_ssz_bytes();
    assert!(matches!(
        SignedBeaconBlock::<Mainnet>::from_ssz_bytes_by_slot(&misdated, &schedule),
        Err(DecodeError::Ssz(_))
    ));
}

#[test]
fn forked_block_encodes_and_hashes_like_its_variant() {
    let inner = gloas_block::<Minimal>(9);
    let forked = SignedBeaconBlock::Gloas(inner.clone());
    assert_eq!(forked.as_ssz_bytes(), inner.as_ssz_bytes());
    assert_eq!(forked.tree_hash_root(), inner.tree_hash_root());
    let fulu = SignedBeaconBlock::<Minimal>::Fulu(fulu_block(9));
    assert_eq!(fulu.fork_name(), ForkName::Fulu);
    assert_eq!(fulu.slot(), 9);
}

/// A block's root is `hash_tree_root(block.message)`, not the root of the signed container.
#[test]
fn message_root_is_the_root_of_the_message() {
    let fulu = fulu_block::<Minimal>(9);
    let forked = SignedBeaconBlock::Fulu(fulu.clone());
    assert_eq!(forked.message_root(), fulu.message.tree_hash_root());
    assert_ne!(forked.message_root(), forked.tree_hash_root());
    let gloas = gloas_block::<Minimal>(9);
    assert_eq!(
        SignedBeaconBlock::Gloas(gloas.clone()).message_root(),
        gloas.message.tree_hash_root()
    );
}

#[test]
fn pre_fulu_slots_are_refused() {
    let schedule = sepolia();
    let fulu_start = Mainnet::start_slot_at_epoch(schedule.fork_epoch(ForkName::Fulu).unwrap());
    let bytes = fulu_block::<Mainnet>(fulu_start - 1).as_ssz_bytes();
    assert_eq!(
        SignedBeaconBlock::<Mainnet>::from_ssz_bytes_by_slot(&bytes, &schedule),
        Err(DecodeError::PreFulu { slot: fulu_start - 1 })
    );
}

#[test]
fn truncated_input_has_no_slot() {
    let schedule = sepolia();
    let bytes = fulu_block::<Mainnet>(0).as_ssz_bytes();
    assert!(matches!(
        SignedBeaconBlock::<Mainnet>::from_ssz_bytes_by_slot(&bytes[..107], &schedule),
        Err(DecodeError::Ssz(ssz::DecodeError::InvalidByteLength { len: 107, expected: 108 }))
    ));
    assert!(matches!(
        BeaconState::<Mainnet>::from_ssz_bytes_by_slot(&[0; 47], &schedule),
        Err(DecodeError::Ssz(ssz::DecodeError::InvalidByteLength { len: 47, expected: 48 }))
    ));
}

#[test]
fn state_decodes_by_slot_fork() {
    let schedule = sepolia();
    let first_gloas_slot = Mainnet::start_slot_at_epoch(SEPOLIA_GLOAS_EPOCH);

    let fulu = fulu_state::<Mainnet>(first_gloas_slot - 1);
    let decoded =
        BeaconState::<Mainnet>::from_ssz_bytes_by_slot(&fulu.as_ssz_bytes(), &schedule).unwrap();
    assert_eq!(decoded.fork_name(), ForkName::Fulu);
    assert_eq!(decoded.slot(), first_gloas_slot - 1);
    assert_eq!(decoded.tree_hash_root(), fulu.tree_hash_root());

    let gloas = gloas_state::<Mainnet>(first_gloas_slot);
    let decoded =
        BeaconState::<Mainnet>::from_ssz_bytes_by_slot(&gloas.as_ssz_bytes(), &schedule).unwrap();
    assert_eq!(decoded.fork_name(), ForkName::Gloas);
    assert_eq!(decoded.slot(), first_gloas_slot);
    assert_eq!(decoded.as_ssz_bytes(), gloas.as_ssz_bytes());
    assert_eq!(decoded.tree_hash_root(), gloas.tree_hash_root());
}

#[test]
fn explicit_fork_decode_checks_the_cap() {
    let bytes = gloas_block::<Minimal>(1).as_ssz_bytes();
    let block =
        SignedBeaconBlock::<Minimal>::from_ssz_bytes_for_fork(&bytes, ForkName::Gloas).unwrap();
    assert_eq!(block.fork_name(), ForkName::Gloas);
    let max = consensus_types::caps::max_size::<Minimal>(
        consensus_types::caps::ObjectKind::SignedBeaconBlock,
        ForkName::Gloas,
    )
    .unwrap();
    let oversized = vec![0u8; max + 1];
    assert!(matches!(
        SignedBeaconBlock::<Minimal>::from_ssz_bytes_for_fork(&oversized, ForkName::Gloas),
        Err(DecodeError::TooLarge { .. })
    ));
}

/// `peek` reads `slot` from the first `end` bytes of `ssz`, and refuses one byte less.
#[track_caller]
fn peeks(peek: impl Fn(&[u8]) -> Result<Slot, DecodeError>, ssz: &[u8], slot: Slot, end: usize) {
    assert_eq!(peek(ssz), Ok(slot));
    assert_eq!(peek(&ssz[..end]), Ok(slot));
    let short = ssz::DecodeError::InvalidByteLength { len: end - 1, expected: end };
    assert_eq!(peek(&ssz[..end - 1]), Err(DecodeError::Ssz(short)));
}

/// The slot of each gossip object that has one, from its fixed place. No other integer of the
/// fixtures has the value of the slot.
#[test]
fn the_slot_of_a_gossip_object_is_read_without_a_decode() {
    const SLOT: Slot = 0x0102_0304_0506_0708;
    let data = AttestationData {
        slot: SLOT,
        index: 1,
        beacon_block_root: root(2),
        source: Checkpoint { epoch: 3, root: root(4) },
        target: Checkpoint { epoch: 5, root: root(6) },
    };
    let fulu = fulu::SignedAggregateAndProof::<Minimal> {
        message: fulu::AggregateAndProof {
            aggregator_index: 7,
            aggregate: fulu::Attestation {
                aggregation_bits: ssz::BitList::with_capacity(9).unwrap(),
                data: data.clone(),
                signature: [8; 96],
                committee_bits: Default::default(),
            },
            selection_proof: [9; 96],
        },
        signature: [10; 96],
    };
    let gloas = gloas::SignedAggregateAndProof::<Minimal> {
        message: gloas::AggregateAndProof {
            aggregator_index: 7,
            aggregate: gloas::Attestation {
                aggregation_bits: ssz::ProgressiveBitList::with_capacity(9),
                data: data.clone(),
                signature: [8; 96],
                committee_bits: Default::default(),
            },
            selection_proof: [9; 96],
        },
        signature: [10; 96],
    };
    let aggregate = SignedAggregateAndProof::<Minimal>::peek_slot;
    peeks(aggregate, &fulu.as_ssz_bytes(), SLOT, 220);
    peeks(aggregate, &gloas.as_ssz_bytes(), SLOT, 220);

    let single =
        SingleAttestation { committee_index: 1, attester_index: 2, data, signature: [3; 96] };
    peeks(SingleAttestation::peek_slot, &single.as_ssz_bytes(), SLOT, 24);

    let message = PayloadAttestationMessage {
        validator_index: 1,
        data: gloas::PayloadAttestationData {
            beacon_block_root: root(2),
            slot: SLOT,
            payload_present: true,
            blob_data_available: true,
        },
        signature: [3; 96],
    };
    peeks(PayloadAttestationMessage::peek_slot, &message.as_ssz_bytes(), SLOT, 48);

    let mut payload = gloas_execution_payload::<Minimal>();
    payload.slot_number = SLOT;
    let envelope = SignedExecutionPayloadEnvelope::<Minimal> {
        message: gloas::ExecutionPayloadEnvelope {
            payload,
            execution_requests: gloas::ExecutionRequests {
                deposits: Default::default(),
                withdrawals: Default::default(),
                consolidations: Default::default(),
                builder_deposits: Default::default(),
                builder_exits: Default::default(),
            },
            builder_index: 1,
            beacon_block_root: root(2),
            parent_beacon_block_root: root(3),
        },
        signature: [4; 96],
    };
    let peek = SignedExecutionPayloadEnvelope::<Minimal>::peek_slot;
    peeks(peek, &envelope.as_ssz_bytes(), SLOT, 720);
}
