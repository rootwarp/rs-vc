//! Per-side proposer-domain check of an opened export (issue 1531, ARCH §10 AC2).
//!
//! Each block after genesis is verified with `DOMAIN_BEACON_PROPOSER` of the fork
//! of that block's epoch. The genesis validators root comes from the export.
//! Slot 0 is the genesis block and is not a proposer signature.

use super::open::{fork_schedule, Export};
use super::ExportError;
use consensus_types::forked::{BeaconState, SignedBeaconBlock};
use consensus_types::primitives::{BLSPubkey, ForkName, Slot};
use consensus_types::signing::{compute_signing_root, proposer_domain_at};
use consensus_types::EthSpec;
use crypto_bls::{verify, PublicKey, Signature};

/// Counts of blocks whose proposer signature verified on each side of the fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainCheck {
    /// Post-genesis blocks whose epoch is before Gloas.
    pub fulu_blocks: u64,
    /// Blocks whose epoch is at or after Gloas.
    pub gloas_blocks: u64,
}

/// Verifies every post-genesis block of `export` with the proposer domain of
/// that block's own fork. Slot 0 is skipped.
pub fn check_proposer_domains<E: EthSpec>(export: &Export) -> Result<DomainCheck, ExportError> {
    let keys = validator_keys::<E>(export)?;
    let schedule = fork_schedule(export.manifest())?;
    let gvr = export.manifest().genesis_validators_root;
    let gloas_epoch = export
        .manifest()
        .fork_schedule
        .iter()
        .find(|f| f.fork == ForkName::Gloas)
        .map(|f| f.epoch);
    let mut report = DomainCheck {
        fulu_blocks: 0,
        gloas_blocks: 0,
    };
    for entry in &export.manifest().blocks {
        if entry.slot == 0 {
            continue;
        }
        let ssz = export.block_ssz(entry)?;
        verify_block::<E>(&ssz, entry.slot, &keys, &schedule, gvr)?;
        let epoch = E::epoch_at_slot(entry.slot);
        if gloas_epoch.is_some_and(|g| epoch >= g) {
            report.gloas_blocks += 1;
        } else {
            report.fulu_blocks += 1;
        }
    }
    Ok(report)
}

/// Verifies `ssz` as the block of `slot` with that slot's own fork domain.
///
/// A block re-signed with the other fork's domain fails this check.
pub fn verify_proposer_domain<E: EthSpec>(
    export: &Export,
    slot: Slot,
    ssz: &[u8],
) -> Result<(), ExportError> {
    let keys = validator_keys::<E>(export)?;
    let schedule = fork_schedule(export.manifest())?;
    verify_block::<E>(
        ssz,
        slot,
        &keys,
        &schedule,
        export.manifest().genesis_validators_root,
    )
}

fn validator_keys<E: EthSpec>(export: &Export) -> Result<Vec<BLSPubkey>, ExportError> {
    let schedule = fork_schedule(export.manifest())?;
    let ssz = export.genesis_state_ssz()?;
    let state = BeaconState::<E>::from_ssz_bytes_by_slot(&ssz, &schedule).map_err(|source| {
        ExportError::Decode {
            what: "genesis state",
            slot: None,
            source,
        }
    })?;
    let keys = match &state {
        BeaconState::Fulu(s) => s.validators.iter().map(|v| v.pubkey).collect(),
        BeaconState::Gloas(s) => s.validators.iter().map(|v| v.pubkey).collect(),
    };
    Ok(keys)
}

fn verify_block<E: EthSpec>(
    ssz: &[u8],
    slot: Slot,
    keys: &[BLSPubkey],
    schedule: &consensus_types::ForkSchedule,
    gvr: consensus_types::primitives::Root,
) -> Result<(), ExportError> {
    let block =
        SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(ssz, schedule).map_err(|source| {
            ExportError::Decode {
                what: "block",
                slot: Some(slot),
                source,
            }
        })?;
    if block.slot() != slot {
        return Err(ExportError::Mismatch(format!(
            "slot {slot}: the bytes hold a block of slot {}",
            block.slot()
        )));
    }
    let (proposer, signature, signing_root) = proposer_signing::<E>(&block, schedule, gvr, slot)?;
    let pubkey = keys.get(proposer as usize).ok_or_else(|| {
        ExportError::Mismatch(format!(
            "slot {slot}: proposer_index {proposer} is not in the genesis registry"
        ))
    })?;
    let key = PublicKey::from_validated_bytes(pubkey).map_err(|_| {
        ExportError::Mismatch(format!(
            "slot {slot}: the proposer public key does not decode"
        ))
    })?;
    let sig = Signature::from_validated_bytes(&signature).map_err(|_| {
        ExportError::Mismatch(format!(
            "slot {slot}: the proposer signature does not decode"
        ))
    })?;
    if !verify(&key, signing_root.as_slice(), &sig) {
        return Err(ExportError::Mismatch(format!(
            "slot {slot}: the proposer signature does not verify with the fork domain"
        )));
    }
    Ok(())
}

fn proposer_signing<E: EthSpec>(
    block: &SignedBeaconBlock<E>,
    schedule: &consensus_types::ForkSchedule,
    gvr: consensus_types::primitives::Root,
    slot: Slot,
) -> Result<(u64, [u8; 96], consensus_types::primitives::Root), ExportError> {
    let epoch = E::epoch_at_slot(slot);
    let domain = proposer_domain_at(epoch, schedule, gvr).ok_or_else(|| {
        ExportError::Mismatch(format!("slot {slot}: the fork schedule has no domain"))
    })?;
    Ok(match block {
        SignedBeaconBlock::Fulu(b) => (
            b.message.proposer_index,
            b.signature,
            compute_signing_root(&b.message, domain),
        ),
        SignedBeaconBlock::Gloas(b) => (
            b.message.proposer_index,
            b.signature,
            compute_signing_root(&b.message, domain),
        ),
    })
}
