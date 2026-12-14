//! The checks of a gossip message that need no chain state, before cl-chain sees it
//! ([`Prefilter::prefilter`]).
//!
//! They run in this order, the cheap ones first:
//!
//! 1. The topic is `beacon_block`, `voluntary_exit`, `proposer_slashing` or `attester_slashing`
//!    under a digest of the schedule, else IGNORE with the data unread. The other topics have no
//!    decoder here yet.
//! 2. The compressed data is within `max_compressed_len(MAX_PAYLOAD_SIZE)`, and its snappy header
//!    declares at most the SSZ cap of the topic, else REJECT (`phase0/p2p-interface.md`,
//!    "Gossipsub size limits"). Data that is not a snappy block is REJECT.
//! 3. For a block, the digest of the topic is the digest of the epoch of the block slot, else
//!    IGNORE. The slot is read at its fixed offset, so a message with another digest is never
//!    decoded.
//! 4. The block is not from a future slot, else IGNORE. The finalized slot is the lower bound of
//!    the slot. It needs the store, so cl-chain checks it.
//! 5. The SSZ decodes as the fork of the block slot, else REJECT ("invalid payload").
//!
//! An exit and a slashing have no block slot. The epoch of an exit and the slots in a slashing are
//! content: an exit from an old epoch is valid today. Such a message decodes as the fork of the
//! digest that its topic names, the fork of the message itself, and checks 3 and 4 do not apply.
//! cl-chain checks the epoch of an exit.
//!
//! No result is ACCEPT: a message that passes is only [`Decoded`], and cl-chain must validate it.
//! REJECT comes only from bytes that no honest node can send on the topic. A message that this
//! node cannot judge (a digest or a topic it does not know) is IGNORE.

use super::topic::{GossipKind, GossipTopic};
use super::transform::{decompress_bounded, TopicCaps, TransformError};
use crate::rpc::messages::ForkDigest;
use consensus_types::codec::DecodeError;
use consensus_types::common::{ProposerSlashing, SignedVoluntaryExit};
use consensus_types::forked::{AttesterSlashing, SignedBeaconBlock};
use consensus_types::primitives::Slot;
use consensus_types::EthSpec;
use network_config::digest::{digest_schedule, DigestInputs};
use network_config::{ChainConfig, Genesis};
use ssz::Decode;
use std::marker::PhantomData;

/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (`phase0/p2p-interface.md`, 500 ms in every config).
pub const MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS: u64 = 500;

/// A message that passed the prefilter. It is not a verdict: cl-chain must validate it.
#[derive(Clone, Debug, PartialEq)]
pub enum Decoded<E: EthSpec> {
    /// A `beacon_block` message.
    BeaconBlock(Box<SignedBeaconBlock<E>>),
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
        /// The slot of the block.
        slot: Slot,
    },
    /// The block is from a future slot, with [`MAXIMUM_GOSSIP_CLOCK_DISPARITY_MS`].
    #[error("slot {slot} is a future slot")]
    FutureSlot {
        /// The slot of the block.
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
        let topic = GossipTopic::parse(topic).map_err(TransformError::Topic)?;
        let GossipTopic { fork_digest, kind } = topic;
        let no_cap = TransformError::NoCap(topic);
        let cap = self.caps.cap_at(fork_digest, kind).ok_or(no_cap.clone())?;
        // The size checks come first, so each decode below is of at most `cap` bytes.
        let ssz = || decompress_bounded(raw, cap);
        match kind {
            GossipKind::BeaconBlock => self.beacon_block(&ssz()?, fork_digest, now_ms),
            GossipKind::VoluntaryExit => {
                let exit = SignedVoluntaryExit::from_ssz_bytes(&ssz()?);
                Ok(Decoded::VoluntaryExit(exit.map_err(DecodeError::Ssz)?))
            }
            GossipKind::ProposerSlashing => {
                let slashing = ProposerSlashing::from_ssz_bytes(&ssz()?);
                Ok(Decoded::ProposerSlashing(slashing.map_err(DecodeError::Ssz)?))
            }
            GossipKind::AttesterSlashing => {
                let inputs = self.schedule.iter().find(|i| i.fork_digest == fork_digest);
                let fork = inputs.ok_or(no_cap)?.fork;
                let slashing = AttesterSlashing::from_ssz_bytes_for_fork(&ssz()?, fork)?;
                Ok(Decoded::AttesterSlashing(slashing))
            }
            GossipKind::BeaconAggregateAndProof
            | GossipKind::BeaconAttestation { .. }
            | GossipKind::DataColumnSidecar { .. }
            | GossipKind::ExecutionPayloadBid
            | GossipKind::ExecutionPayload
            | GossipKind::PayloadAttestationMessage => {
                Err(PreVerdict::Ignore(PreIgnore::NoDecoder(kind)))
            }
        }
    }

    /// Checks 3 to 5 of the module docs on the `ssz` of a `beacon_block` message.
    fn beacon_block(
        &self,
        ssz: &[u8],
        fork_digest: ForkDigest,
        now_ms: u64,
    ) -> Result<Decoded<E>, PreVerdict> {
        let slot = SignedBeaconBlock::<E>::peek_slot(ssz)?;
        let fork = self
            .digest_at(slot)
            .filter(|inputs| inputs.fork_digest == fork_digest)
            .ok_or(PreVerdict::Ignore(PreIgnore::OtherDigest { slot }))?
            .fork;
        if self.is_future_slot(slot, now_ms) {
            return Err(PreVerdict::Ignore(PreIgnore::FutureSlot { slot }));
        }
        let block = SignedBeaconBlock::from_ssz_bytes_for_fork(ssz, fork)?;
        Ok(Decoded::BeaconBlock(Box::new(block)))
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
    use consensus_types::{ForkName, Mainnet};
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
