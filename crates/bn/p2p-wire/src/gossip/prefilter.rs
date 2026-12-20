//! The checks of a gossip message that need no chain state, before cl-chain sees it
//! ([`Prefilter::prefilter`] on compressed data, [`Prefilter::prefilter_ssz`] on the SSZ).
//!
//! They run in this order, the cheap ones first:
//!
//! 1. The topic is one this node handles, under a digest of the schedule whose fork has the topic,
//!    else IGNORE with the data unread. `execution_payload_bid` has no decoder: v1 does not
//!    subscribe it.
//! 2. The compressed data is within `max_compressed_len(MAX_PAYLOAD_SIZE)`, and its snappy header
//!    declares at most the SSZ cap of the topic, else REJECT (`phase0/p2p-interface.md`,
//!    "Gossipsub size limits"). Data that is not a snappy block is REJECT.
//! 3. For a message with a slot, the digest of the topic is the digest of the epoch of that slot,
//!    else IGNORE. The slot is read at its fixed offset, so a message with another digest is never
//!    decoded.
//! 4. That slot is not a future slot, else IGNORE. Each other limit of the slot is of cl-chain: the
//!    finalized slot, the epochs of an attestation, and the end of the slot of a payload
//!    attestation.
//! 5. The SSZ decodes as the fork of the slot, else REJECT ("invalid payload").
//!
//! The slot is the one of the block, the sidecar or the payload, or of the data of the votes. The
//! spec has no future slot check for `execution_payload`. The block of such an envelope has that
//! slot too, and is itself IGNORE until then, so the envelope would be IGNORE for an unknown block.
//!
//! An exit and a slashing have no such slot. The epoch of an exit and the slots in a slashing are
//! content: an exit from an old epoch is valid today. Such a message decodes as the fork of the
//! digest that its topic names, the fork of the message itself, and checks 3 and 4 do not apply.
//! cl-chain checks the epoch of an exit. It also checks each subnet id.
//!
//! No result is ACCEPT: a message that passes is only [`Decoded`], and cl-chain must validate it.
//! REJECT comes only from bytes that no honest node can send on the topic. A message that this
//! node cannot judge (a digest or a topic it does not know) is IGNORE.

use super::topic::{GossipKind, GossipTopic};
use super::transform::{decompress_bounded, TopicCaps, TransformError};
use crate::rpc::messages::ForkDigest;
use consensus_types::caps::NetworkCaps;
use consensus_types::codec::{decode_for, DecodeError, Object};
use consensus_types::common::{ProposerSlashing, SignedVoluntaryExit, SingleAttestation};
use consensus_types::forked::{
    AttesterSlashing, DataColumnSidecar, SignedAggregateAndProof, SignedBeaconBlock,
};
use consensus_types::gloas::{PayloadAttestationMessage, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::Slot;
use consensus_types::{EthSpec, ForkName};
use network_config::digest::{digest_schedule, DigestInputs};
use network_config::{ChainConfig, Genesis};
use std::marker::PhantomData;

/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (`phase0/p2p-interface.md`, 500 ms in every config).
pub const MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS: u64 = 500;

/// A message that passed the prefilter. It is not a verdict: cl-chain must validate it.
#[derive(Clone, Debug, PartialEq)]
pub enum Decoded<E: EthSpec> {
    /// A `beacon_block` message.
    BeaconBlock(Box<SignedBeaconBlock<E>>),
    /// A `beacon_aggregate_and_proof` message, in the shape of the fork of its slot.
    BeaconAggregateAndProof(Box<SignedAggregateAndProof<E>>),
    /// A `beacon_attestation_{subnet_id}` message.
    BeaconAttestation(SingleAttestation),
    /// A `data_column_sidecar_{subnet_id}` message, in the shape of the fork of its slot.
    DataColumnSidecar(Box<DataColumnSidecar<E>>),
    /// An `execution_payload` message.
    ExecutionPayload(Box<SignedExecutionPayloadEnvelope<E>>),
    /// A `payload_attestation_message` message.
    PayloadAttestationMessage(PayloadAttestationMessage),
    /// A `voluntary_exit` message.
    VoluntaryExit(SignedVoluntaryExit),
    /// A `proposer_slashing` message.
    ProposerSlashing(ProposerSlashing),
    /// An `attester_slashing` message, in the shape of the fork of the topic digest.
    AttesterSlashing(AttesterSlashing<E>),
}

/// The verdict of a message that did not pass. There is no ACCEPT.
#[derive(Clone, Debug, PartialEq)]
pub enum PreVerdict {
    /// IGNORE: drop the message, and do not penalize the peer.
    Ignore(PreIgnore),
    /// REJECT: the message breaks the spec. Drop it, and penalize the peer.
    Reject(PreReject),
}

/// Why a message is IGNORE.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum PreIgnore {
    /// The topic is not one of this node, or its digest is not in the schedule.
    #[error("{0}")]
    Topic(TransformError),
    /// The topic has no decoder here.
    #[error("no decoder for {0:?} messages")]
    NoDecoder(GossipKind),
    /// The digest of the topic is not the digest of the epoch of `slot`.
    #[error("the topic digest is not the digest at slot {slot}")]
    OtherDigest {
        /// The slot of the message.
        slot: Slot,
    },
    /// The message is from a future slot, with [`MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS`].
    #[error("slot {slot} is a future slot")]
    FutureSlot {
        /// The slot of the message.
        slot: Slot,
    },
    /// This node has no shape for the object, which says nothing about the bytes.
    #[error("{0}")]
    NoShape(DecodeError),
}

/// Why a message is REJECT.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum PreReject {
    /// The data is over a size limit, or is not a snappy block.
    #[error("{0}")]
    Data(TransformError),
    /// The SSZ is not the object of the topic.
    #[error("invalid payload: {0}")]
    Payload(DecodeError),
}

/// The prefilter of one network with preset `E`.
#[derive(Clone, Debug)]
pub struct Prefilter<E: EthSpec> {
    caps: TopicCaps,
    network: NetworkCaps,
    /// Each digest with its first epoch, ascending.
    schedule: Vec<DigestInputs>,
    genesis_time_ms: u128,
    slot_duration_ms: u128,
    preset: PhantomData<fn() -> E>,
}

impl<E: EthSpec> Prefilter<E> {
    /// The prefilter of the network of `config` and `genesis`.
    pub fn new(config: &ChainConfig, genesis: &Genesis) -> Self {
        let root = &genesis.genesis_validators_root;
        Self {
            caps: TopicCaps::from_config::<E>(config, root),
            network: NetworkCaps::from_config(config),
            schedule: digest_schedule(config, root),
            genesis_time_ms: u128::from(genesis.genesis_time) * 1000,
            slot_duration_ms: u128::from(config.slot_duration_ms()),
            preset: PhantomData,
        }
    }

    /// Checks the `raw` data of a message received on `topic` at `now_ms` (Unix milliseconds),
    /// in the order of the module docs.
    ///
    /// # Errors
    ///
    /// The IGNORE or REJECT of the first check that fails.
    pub fn prefilter(
        &self,
        topic: &str,
        raw: &[u8],
        now_ms: u64,
    ) -> Result<Decoded<E>, PreVerdict> {
        let parsed = GossipTopic::parse(topic).map_err(TransformError::Topic)?;
        let cap = self
            .caps
            .cap_at(parsed.fork_digest, parsed.kind)
            .ok_or(TransformError::NoCap(parsed))?;
        if parsed.kind == GossipKind::ExecutionPayloadBid {
            return Err(PreVerdict::Ignore(PreIgnore::NoDecoder(parsed.kind)));
        }
        // The size checks come first, so the decode below is of at most `cap` bytes.
        let ssz = decompress_bounded(raw, cap)?;
        self.check_ssz(parsed, &ssz, now_ms)
    }

    /// Checks the decompressed `ssz` of a message on `topic` at `now_ms`. The transform of
    /// cl-p2p has already done the size and snappy checks.
    ///
    /// # Errors
    ///
    /// The IGNORE or REJECT of the first check that fails.
    pub fn prefilter_ssz(
        &self,
        topic: &str,
        ssz: &[u8],
        now_ms: u64,
    ) -> Result<Decoded<E>, PreVerdict> {
        let parsed = GossipTopic::parse(topic).map_err(TransformError::Topic)?;
        let cap = self
            .caps
            .cap_at(parsed.fork_digest, parsed.kind)
            .ok_or(TransformError::NoCap(parsed))?;
        if parsed.kind == GossipKind::ExecutionPayloadBid {
            return Err(PreVerdict::Ignore(PreIgnore::NoDecoder(parsed.kind)));
        }
        if ssz.len() > cap {
            let fork = self
                .schedule
                .iter()
                .find(|i| i.fork_digest == parsed.fork_digest)
                .ok_or(TransformError::NoCap(parsed))?
                .fork;
            return Err(PreVerdict::Reject(PreReject::Payload(DecodeError::TooLarge {
                kind: parsed.kind.object_kind(),
                fork,
                len: ssz.len(),
                max: cap,
            })));
        }
        self.check_ssz(parsed, ssz, now_ms)
    }

    /// Checks 3 to 5 of the module docs on the decompressed `ssz` of `topic`.
    fn check_ssz(
        &self,
        topic: GossipTopic,
        ssz: &[u8],
        now_ms: u64,
    ) -> Result<Decoded<E>, PreVerdict> {
        let GossipTopic { fork_digest, kind } = topic;
        let no_cap = TransformError::NoCap(topic);
        let fork = match peek_slot::<E>(kind, ssz)? {
            Some(slot) => self.fork_at(slot, fork_digest, now_ms)?,
            None => {
                let inputs = self.schedule.iter().find(|i| i.fork_digest == fork_digest);
                inputs.ok_or(no_cap)?.fork
            }
        };
        Ok(match decode_for::<E>(kind.object_kind(), fork, &self.network, ssz)? {
            Object::SignedBeaconBlock(o) => Decoded::BeaconBlock(Box::new(o)),
            Object::SignedAggregateAndProof(o) => Decoded::BeaconAggregateAndProof(Box::new(o)),
            Object::SingleAttestation(o) => Decoded::BeaconAttestation(o),
            Object::DataColumnSidecar(o) => Decoded::DataColumnSidecar(Box::new(o)),
            Object::SignedExecutionPayloadEnvelope(o) => Decoded::ExecutionPayload(Box::new(o)),
            Object::PayloadAttestationMessage(o) => Decoded::PayloadAttestationMessage(o),
            Object::SignedVoluntaryExit(o) => Decoded::VoluntaryExit(o),
            Object::ProposerSlashing(o) => Decoded::ProposerSlashing(o),
            Object::AttesterSlashing(o) => Decoded::AttesterSlashing(o),
            _ => return Err(PreVerdict::Ignore(PreIgnore::NoDecoder(kind))),
        })
    }

    /// Checks 3 and 4 of the module docs on a message of `slot`: the fork to decode it as.
    fn fork_at(
        &self,
        slot: Slot,
        fork_digest: ForkDigest,
        now_ms: u64,
    ) -> Result<ForkName, PreVerdict> {
        let fork = self
            .digest_at(slot)
            .filter(|inputs| inputs.fork_digest == fork_digest)
            .ok_or(PreVerdict::Ignore(PreIgnore::OtherDigest { slot }))?
            .fork;
        if self.is_future_slot(slot, now_ms) {
            return Err(PreVerdict::Ignore(PreIgnore::FutureSlot { slot }));
        }
        Ok(fork)
    }

    /// The digest at the epoch of `slot`. `None` before Fulu.
    fn digest_at(&self, slot: Slot) -> Option<&DigestInputs> {
        let epoch = E::epoch_at_slot(slot);
        self.schedule.iter().rev().find(|inputs| inputs.epoch <= epoch)
    }

    /// `is_future_slot` (`phase0/p2p-interface.md`), in 128 bits, so no slot overflows.
    fn is_future_slot(&self, slot: Slot, now_ms: u64) -> bool {
        let start = self.genesis_time_ms + u128::from(slot) * self.slot_duration_ms;
        u128::from(now_ms) + u128::from(MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS) < start
    }
}

/// The slot of the `ssz` of a `kind`, read without a decode. `None` for a kind that has none, or
/// that has no decoder here.
fn peek_slot<E: EthSpec>(kind: GossipKind, ssz: &[u8]) -> Result<Option<Slot>, DecodeError> {
    let slot = match kind {
        GossipKind::BeaconBlock => SignedBeaconBlock::<E>::peek_slot(ssz),
        GossipKind::BeaconAggregateAndProof => SignedAggregateAndProof::<E>::peek_slot(ssz),
        GossipKind::BeaconAttestation { .. } => SingleAttestation::peek_slot(ssz),
        GossipKind::DataColumnSidecar { .. } => DataColumnSidecar::<E>::peek_slot(ssz),
        GossipKind::ExecutionPayload => SignedExecutionPayloadEnvelope::<E>::peek_slot(ssz),
        GossipKind::PayloadAttestationMessage => PayloadAttestationMessage::peek_slot(ssz),
        GossipKind::ExecutionPayloadBid
        | GossipKind::VoluntaryExit
        | GossipKind::ProposerSlashing
        | GossipKind::AttesterSlashing => return Ok(None),
    };
    slot.map(Some)
}

impl From<TransformError> for PreVerdict {
    fn from(e: TransformError) -> Self {
        match e {
            TransformError::Topic(_) | TransformError::NoCap(_) => {
                Self::Ignore(PreIgnore::Topic(e))
            }
            TransformError::FrameTooLarge { .. }
            | TransformError::DeclaredTooLarge { .. }
            | TransformError::Snappy(_) => Self::Reject(PreReject::Data(e)),
        }
    }
}

impl From<DecodeError> for PreVerdict {
    fn from(e: DecodeError) -> Self {
        match e {
            DecodeError::TooLarge { .. } | DecodeError::Ssz(_) => {
                Self::Reject(PreReject::Payload(e))
            }
            DecodeError::NotInFork { .. }
            | DecodeError::NeedsNetworkCaps { .. }
            | DecodeError::PreFulu { .. } => Self::Ignore(PreIgnore::NoShape(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use consensus_types::Mainnet;
    use network_config::Network;
    use ssz::Encode;

    /// `MAX_ATTESTER_SLASHING_SIZE` (`gloas/p2p-interface.md` L77).
    const MAX_ATTESTER_SLASHING_SIZE: usize = 2_097_616;
    /// `MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT` (mainnet preset).
    const MAX_INDICES: usize = 131_072;

    /// The verdict of `ssz` on the Gloas `attester_slashing` topic of Sepolia.
    fn attester_slashing(ssz: &[u8]) -> Result<Decoded<Mainnet>, PreVerdict> {
        let config = ChainConfig::load(Network::Sepolia).unwrap();
        let prefilter = Prefilter::<Mainnet>::new(&config, &Network::Sepolia.genesis().unwrap());
        let gloas = prefilter.schedule.iter().find(|i| i.fork == ForkName::Gloas).unwrap();
        let topic = GossipTopic::new(gloas.fork_digest, GossipKind::AttesterSlashing).to_string();
        let data = snap::raw::Encoder::new().compress_vec(ssz).unwrap();
        prefilter.prefilter(&topic, &data, 0)
    }

    /// The SSZ of two attestations with `first` and `second` indices, each an offset to 228 fixed
    /// bytes (the offset of the indices, the data and the signature) and the indices.
    fn slashing(first: usize, second: usize) -> Vec<u8> {
        let attestation = |indices: usize| {
            let mut out = 228u32.to_le_bytes().to_vec();
            out.resize(228 + 8 * indices, 0);
            out
        };
        let (first, second) = (attestation(first), attestation(second));
        let offsets = [8, 8 + first.len() as u32].map(u32::to_le_bytes).concat();
        [offsets, first, second].concat()
    }

    /// The largest slashing decodes. One byte more is REJECT for its declared length, before the
    /// decode, which gives another reason for the same bytes.
    #[test]
    fn attester_slashing_size_bound() {
        let full = slashing(MAX_INDICES, MAX_INDICES);
        assert_eq!(full.len(), MAX_ATTESTER_SLASHING_SIZE);
        let got = attester_slashing(&full).unwrap();
        let Decoded::AttesterSlashing(AttesterSlashing::Gloas(got)) = got else {
            panic!("not a Gloas attester slashing: {got:?}")
        };
        assert!(got.as_ssz_bytes() == full);

        let over = [&full[..], &[0]].concat();
        assert_eq!(
            attester_slashing(&over),
            Err(PreVerdict::Reject(PreReject::Data(TransformError::DeclaredTooLarge {
                declared: 2_097_617,
                cap: MAX_ATTESTER_SLASHING_SIZE,
            })))
        );

        // Within the size bound, an attestation over the index limit does not decode: no set of
        // signers is over the limit of cl-verify.
        let got = attester_slashing(&slashing(MAX_INDICES + 1, MAX_INDICES - 1));
        assert!(matches!(got, Err(PreVerdict::Reject(PreReject::Payload(_)))), "{got:?}");
    }
}
