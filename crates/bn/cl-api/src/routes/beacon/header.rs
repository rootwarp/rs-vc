//! Phase0 header fields from a stored signed block, decoded by preset and the slot's fork.

use consensus_types::caps::MAX_PAYLOAD_SIZE;
use consensus_types::codec::DecodeError;
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::preset::EthSpec;
use consensus_types::{Mainnet, Minimal};
use network_config::{ForkName, ForkSchedule};
use tree_hash::TreeHash;

/// `PRESET_BASE` for the two presets this client decodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    Mainnet,
    Minimal,
}

impl Preset {
    /// `mainnet` or `minimal`. Any other name is returned as the error.
    pub fn parse(name: &str) -> Result<Self, &str> {
        match name {
            "mainnet" => Ok(Self::Mainnet),
            "minimal" => Ok(Self::Minimal),
            other => Err(other),
        }
    }
}

/// Header fields a Beacon API response carries. `body_root` and `root` are the body and message
/// `hash_tree_root`. `fork` is the fork those roots were taken from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHeader {
    pub slot: u64,
    pub proposer_index: u64,
    pub parent_root: [u8; 32],
    pub state_root: [u8; 32],
    pub body_root: [u8; 32],
    pub signature: [u8; 96],
    pub root: [u8; 32],
    pub fork: ForkName,
}

/// Decodes `ssz` with `preset` and the fork of the block's slot.
///
/// # Errors
///
/// The bytes are over [`MAX_PAYLOAD_SIZE`], the slot is before Fulu, or the bytes are not a
/// signed block of that fork.
pub fn decode_signed_header(
    ssz: &[u8],
    preset: Preset,
    schedule: &ForkSchedule,
) -> Result<SignedHeader, DecodeError> {
    if ssz.len() > MAX_PAYLOAD_SIZE {
        return Err(DecodeError::TooLarge {
            kind: SignedBeaconBlock::<Mainnet>::KIND,
            fork: ForkName::Fulu,
            len: ssz.len(),
            max: MAX_PAYLOAD_SIZE,
        });
    }
    match preset {
        Preset::Mainnet => decode::<Mainnet>(ssz, schedule),
        Preset::Minimal => decode::<Minimal>(ssz, schedule),
    }
}

fn decode<E: EthSpec>(ssz: &[u8], schedule: &ForkSchedule) -> Result<SignedHeader, DecodeError> {
    let block = SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(ssz, schedule)?;
    Ok(match &block {
        SignedBeaconBlock::Fulu(block) => SignedHeader {
            slot: block.message.slot,
            proposer_index: block.message.proposer_index,
            parent_root: block.message.parent_root.0,
            state_root: block.message.state_root.0,
            body_root: block.message.body.tree_hash_root().0,
            signature: block.signature,
            root: block.message.tree_hash_root().0,
            fork: ForkName::Fulu,
        },
        SignedBeaconBlock::Gloas(block) => SignedHeader {
            slot: block.message.slot,
            proposer_index: block.message.proposer_index,
            parent_root: block.message.parent_root.0,
            state_root: block.message.state_root.0,
            body_root: block.message.body.tree_hash_root().0,
            signature: block.signature,
            root: block.message.tree_hash_root().0,
            fork: ForkName::Gloas,
        },
    })
}

/// A small Fulu block for the header tests. The state root is not the body root, so a swap of
/// those two fields fails the assertion.
#[cfg(test)]
pub(crate) fn fulu_block<E: EthSpec>(
    slot: u64,
    parent: [u8; 32],
    salt: u64,
) -> consensus_types::fulu::SignedBeaconBlock<E> {
    use consensus_types::fulu;
    use consensus_types::primitives::{Address, B256, U256};
    use ssz_types::{BitVector, FixedVector};

    let root = |byte: u8| B256::repeat_byte(byte);
    fulu::SignedBeaconBlock {
        message: fulu::BeaconBlock {
            slot,
            proposer_index: salt % 64,
            parent_root: B256::from(parent),
            state_root: root(2),
            body: fulu::BeaconBlockBody {
                randao_reveal: [0x11; 96],
                eth1_data: fulu::Eth1Data {
                    deposit_root: root(4),
                    deposit_count: 5,
                    block_hash: root(6),
                },
                graffiti: B256::from(U256::from(salt)),
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: Default::default(),
                sync_aggregate: fulu::SyncAggregate {
                    sync_committee_bits: BitVector::new(),
                    sync_committee_signature: [0xc0; 96],
                },
                execution_payload: fulu::ExecutionPayload {
                    parent_hash: root(7),
                    fee_recipient: Address::repeat_byte(8),
                    state_root: root(9),
                    receipts_root: root(10),
                    logs_bloom: FixedVector::default(),
                    prev_randao: root(11),
                    block_number: slot,
                    gas_limit: 13,
                    gas_used: 14,
                    timestamp: 15 + slot * 6,
                    extra_data: Default::default(),
                    base_fee_per_gas: U256::from(16),
                    block_hash: root(17),
                    transactions: Default::default(),
                    withdrawals: Default::default(),
                    blob_gas_used: 18,
                    excess_blob_gas: 19,
                },
                bls_to_execution_changes: Default::default(),
                blob_kzg_commitments: Default::default(),
                execution_requests: fulu::ExecutionRequests {
                    deposits: Default::default(),
                    withdrawals: Default::default(),
                    consolidations: Default::default(),
                },
            },
        },
        signature: [0x22; 96],
    }
}

/// A small Gloas block. Empty lists, so the historical-fork test stays compact.
#[cfg(test)]
pub(crate) fn gloas_block<E: EthSpec>(
    slot: u64,
    parent: [u8; 32],
    salt: u64,
) -> consensus_types::gloas::SignedBeaconBlock<E> {
    use consensus_types::gloas;
    use consensus_types::primitives::{Address, B256, U256};
    use ssz_types::BitVector;

    let root = |byte: u8| B256::repeat_byte(byte);
    gloas::SignedBeaconBlock {
        message: gloas::BeaconBlock {
            slot,
            proposer_index: salt % 64,
            parent_root: B256::from(parent),
            state_root: root(2),
            body: gloas::BeaconBlockBody {
                randao_reveal: [0x11; 96],
                eth1_data: gloas::Eth1Data {
                    deposit_root: root(4),
                    deposit_count: 5,
                    block_hash: root(6),
                },
                graffiti: B256::from(U256::from(salt)),
                proposer_slashings: Default::default(),
                attester_slashings: Default::default(),
                attestations: Default::default(),
                deposits: Default::default(),
                voluntary_exits: Default::default(),
                sync_aggregate: gloas::SyncAggregate {
                    sync_committee_bits: BitVector::new(),
                    sync_committee_signature: [0xc0; 96],
                },
                bls_to_execution_changes: Default::default(),
                signed_execution_payload_bid: gloas::SignedExecutionPayloadBid {
                    message: gloas::ExecutionPayloadBid {
                        parent_block_hash: root(7),
                        parent_block_root: root(8),
                        block_hash: root(9),
                        prev_randao: root(10),
                        fee_recipient: Address::repeat_byte(11),
                        gas_limit: 12,
                        builder_index: salt,
                        slot,
                        value: 13,
                        execution_payment: 14,
                        blob_kzg_commitments: Default::default(),
                        execution_requests_root: root(15),
                    },
                    signature: [0x44; 96],
                },
                payload_attestations: Default::default(),
                parent_execution_requests: gloas::ExecutionRequests {
                    deposits: Default::default(),
                    withdrawals: Default::default(),
                    consolidations: Default::default(),
                    builder_deposits: Default::default(),
                    builder_exits: Default::default(),
                },
            },
        },
        signature: [0x22; 96],
    }
}

#[cfg(test)]
mod tests {
    use consensus_types::Minimal;
    use network_config::{ScheduledFork, FAR_FUTURE_EPOCH};
    use ssz::Encode;
    use tree_hash::TreeHash;

    use super::*;

    fn fulu_at_genesis() -> ForkSchedule {
        ForkSchedule::new(
            ScheduledFork {
                version: [6, 0, 0, 1],
                epoch: 0,
            },
            ScheduledFork {
                version: [7, 0, 0, 1],
                epoch: FAR_FUTURE_EPOCH,
            },
        )
        .unwrap()
    }

    #[test]
    fn header_fields_match_the_encoded_block() {
        let schedule = fulu_at_genesis();
        let block = fulu_block::<Minimal>(12, [0x01; 32], 9);
        let header =
            decode_signed_header(&block.as_ssz_bytes(), Preset::Minimal, &schedule).unwrap();
        let message = &block.message;
        assert_eq!(header.slot, message.slot);
        assert_eq!(header.proposer_index, message.proposer_index);
        assert_eq!(header.parent_root, message.parent_root.0);
        assert_eq!(header.state_root, message.state_root.0);
        assert_eq!(header.body_root, message.body.tree_hash_root().0);
        assert_eq!(header.signature, block.signature);
        assert_eq!(header.root, message.tree_hash_root().0);
        assert_ne!(header.state_root, header.body_root);
        assert_eq!(header.fork, ForkName::Fulu);
    }

    #[test]
    fn bytes_before_fulu_do_not_decode() {
        let schedule = ForkSchedule::new(
            ScheduledFork {
                version: [6, 0, 0, 1],
                epoch: 10,
            },
            ScheduledFork {
                version: [7, 0, 0, 1],
                epoch: FAR_FUTURE_EPOCH,
            },
        )
        .unwrap();
        let block = fulu_block::<Minimal>(0, [0x01; 32], 1);
        let err =
            decode_signed_header(&block.as_ssz_bytes(), Preset::Minimal, &schedule).unwrap_err();
        assert!(matches!(err, DecodeError::PreFulu { .. }), "{err:?}");
    }

    #[test]
    fn preset_names() {
        assert_eq!(Preset::parse("mainnet"), Ok(Preset::Mainnet));
        assert_eq!(Preset::parse("minimal"), Ok(Preset::Minimal));
        assert_eq!(Preset::parse("gnosis"), Err("gnosis"));
    }
}
