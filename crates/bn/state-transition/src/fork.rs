//! The Fulu-to-Gloas fork (`specs/gloas/fork.md` at consensus-specs v1.7.0-beta.4).
//!
//! [`upgrade_to_gloas`] takes a Fulu [`consensus_types::fulu::BeaconState`] and returns the
//! Gloas state. [`upgrade_deposit_signature_sets`] lists the deposit verdicts that the
//! upgrade can ask for: `onboard_builders_from_pending_deposits` reads the full queue, so
//! this list is not [`crate::per_epoch::pending_deposit_signature_sets`].

use crate::accessors::is_builder_withdrawal_credential;
use crate::caches::initialize_ptc_window;
use crate::per_block::builder::add_builder_to_registry;
use crate::per_epoch::pending::is_pending_validator;
use crate::preset::{BUILDER_INDEX_SELF_BUILD, PAYLOAD_BUILDER_VERSION};
use crate::signatures::{deposit_signature_set, is_valid_deposit_signature};
use crate::{Preset, SignatureBackend, SignatureSet, StfError};
use consensus_types::common::{Fork, PendingDeposit};
use consensus_types::fulu::BeaconState as FuluBeaconState;
use consensus_types::gloas::{BeaconState, ExecutionPayloadBid, ExecutionRequests};
use consensus_types::primitives::{BLSPubkey, BuilderIndex, ExecutionAddress, Version};
use milhouse::{List, ProgressiveList, UpdateMap, Value, Vector};
use ssz::BitVector;
use ssz_types::typenum::Unsigned;
use std::collections::HashSet;
use tree_hash::TreeHash;

/// `upgrade_to_gloas` (`gloas/fork.md` L128-232).
///
/// `gloas_fork_version` is `GLOAS_FORK_VERSION` of the network. `genesis_fork_version` is
/// `GENESIS_FORK_VERSION` of the deposit domain. `backend` must hold a verdict for each set
/// that [`upgrade_deposit_signature_sets`] lists.
pub fn upgrade_to_gloas<E: Preset>(
    pre: FuluBeaconState<E>,
    gloas_fork_version: Version,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
) -> Result<BeaconState<E>, StfError> {
    let header = &pre.latest_execution_payload_header;
    let mut availability = BitVector::<E::SlotsPerHistoricalRoot>::new();
    for i in 0..availability.len() {
        availability
            .set(i, true)
            .map_err(|e| StfError::Tree(format!("{e:?}")))?;
    }
    let mut post = BeaconState {
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: gloas_fork_version,
            epoch: E::epoch_at_slot(pre.slot),
        },
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots,
        state_roots: pre.state_roots,
        historical_roots: pre.historical_roots,
        eth1_data: pre.eth1_data,
        eth1_data_votes: pre.eth1_data_votes,
        eth1_deposit_index: pre.eth1_deposit_index,
        validators: progressive(&pre.validators)?,
        balances: progressive(&pre.balances)?,
        randao_mixes: pre.randao_mixes,
        slashings: pre.slashings,
        previous_epoch_participation: progressive(&pre.previous_epoch_participation)?,
        current_epoch_participation: progressive(&pre.current_epoch_participation)?,
        justification_bits: pre.justification_bits,
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        inactivity_scores: progressive(&pre.inactivity_scores)?,
        current_sync_committee: pre.current_sync_committee,
        next_sync_committee: pre.next_sync_committee,
        latest_block_hash: header.block_hash,
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries,
        deposit_requests_start_index: pre.deposit_requests_start_index,
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits: progressive(&pre.pending_deposits)?,
        pending_partial_withdrawals: progressive(&pre.pending_partial_withdrawals)?,
        pending_consolidations: progressive(&pre.pending_consolidations)?,
        proposer_lookahead: pre.proposer_lookahead,
        builders: ProgressiveList::default(),
        next_withdrawal_builder_index: 0,
        execution_payload_availability: availability,
        builder_pending_payments: Vector::default(),
        builder_pending_withdrawals: ProgressiveList::default(),
        latest_execution_payload_bid: ExecutionPayloadBid {
            parent_block_hash: header.parent_hash,
            parent_block_root: pre.latest_block_header.parent_root,
            block_hash: header.block_hash,
            prev_randao: header.prev_randao,
            fee_recipient: ExecutionAddress::ZERO,
            gas_limit: header.gas_limit,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            slot: pre.latest_block_header.slot,
            value: 0,
            execution_payment: 0,
            blob_kzg_commitments: Default::default(),
            execution_requests_root: empty_requests::<E>().tree_hash_root(),
        },
        payload_expected_withdrawals: ProgressiveList::default(),
        ptc_window: Vector::default(),
    };
    post.ptc_window = Vector::new(initialize_ptc_window(&post)?)?;
    onboard_builders_from_pending_deposits(&mut post, genesis_fork_version, backend)?;
    Ok(post)
}

/// The deposit signature sets that [`upgrade_to_gloas`] can ask `backend` for.
///
/// `onboard_builders_from_pending_deposits` reads the full queue. A deposit of a key that
/// is already in the validator registry stays in the queue and needs no verdict. Each other
/// deposit can need a verdict: a builder deposit of a new key, a top-up of a builder that
/// an earlier deposit onboarded, or `is_pending_validator` on a kept deposit of the same
/// key. The list holds each such set one time, in queue order.
pub fn upgrade_deposit_signature_sets<E: Preset>(
    pre: &FuluBeaconState<E>,
    genesis_fork_version: Version,
) -> Vec<SignatureSet> {
    let validators: HashSet<BLSPubkey> = pre.validators.iter().map(|v| v.pubkey).collect();
    let mut listed = HashSet::new();
    pre.pending_deposits
        .iter()
        .filter(|deposit| !validators.contains(&deposit.pubkey))
        .filter(|deposit| {
            listed.insert((
                deposit.pubkey,
                deposit.withdrawal_credentials,
                deposit.amount,
                deposit.signature,
            ))
        })
        .map(|deposit| {
            deposit_signature_set(
                deposit.pubkey,
                deposit.withdrawal_credentials,
                deposit.amount,
                deposit.signature,
                genesis_fork_version,
            )
        })
        .collect()
}

/// `onboard_builders_from_pending_deposits` (`gloas/fork.md` L70-119).
fn onboard_builders_from_pending_deposits<E: Preset>(
    state: &mut BeaconState<E>,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
) -> Result<(), StfError> {
    let validator_pubkeys: HashSet<BLSPubkey> = state.validators.iter().map(|v| v.pubkey).collect();
    let deposits: Vec<PendingDeposit> = state.pending_deposits.iter().cloned().collect();
    let mut kept = Vec::new();
    for deposit in deposits {
        if validator_pubkeys.contains(&deposit.pubkey) {
            kept.push(deposit);
            continue;
        }
        if let Some(index) = builder_index_of(state, &deposit.pubkey) {
            let builder = state
                .builders
                .get_mut(index as usize)
                .ok_or(StfError::UnknownBuilder(index))?;
            builder.balance = builder
                .balance
                .checked_add(deposit.amount)
                .ok_or(StfError::ArithmeticOverflow)?;
            continue;
        }
        if !is_builder_withdrawal_credential(&deposit.withdrawal_credentials) {
            kept.push(deposit);
            continue;
        }
        if is_pending_validator(kept.iter(), deposit.pubkey, genesis_fork_version, backend)? {
            kept.push(deposit);
            continue;
        }
        if !is_valid_deposit_signature(
            deposit.pubkey,
            deposit.withdrawal_credentials,
            deposit.amount,
            deposit.signature,
            genesis_fork_version,
            backend,
        )? {
            continue;
        }
        add_builder_to_registry(
            state,
            deposit.pubkey,
            PAYLOAD_BUILDER_VERSION,
            ExecutionAddress::from_slice(&deposit.withdrawal_credentials[12..]),
            deposit.amount,
            deposit.slot,
        )?;
    }
    state.pending_deposits = ProgressiveList::try_from_iter(kept)?;
    Ok(())
}

fn builder_index_of<E: Preset>(state: &BeaconState<E>, pubkey: &BLSPubkey) -> Option<BuilderIndex> {
    state
        .builders
        .iter()
        .position(|builder| builder.pubkey == *pubkey)
        .map(|index| index as BuilderIndex)
}

fn progressive<T, U, N>(list: &List<T, N>) -> Result<ProgressiveList<T, U>, StfError>
where
    T: Value,
    U: UpdateMap<T>,
    N: Unsigned,
{
    Ok(ProgressiveList::try_from_iter(list.iter().cloned())?)
}

/// `ExecutionRequests.empty()`.
fn empty_requests<E: Preset>() -> ExecutionRequests<E> {
    ExecutionRequests {
        deposits: Default::default(),
        withdrawals: Default::default(),
        consolidations: Default::default(),
        builder_deposits: Default::default(),
        builder_exits: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preset::BUILDER_INDEX_SELF_BUILD;
    use crate::testing::{no_bls, registry_state, GENESIS_FORK_VERSION};
    use consensus_types::common::{Eth1Data, Fork, PendingDeposit};
    use consensus_types::fulu::{BeaconState as FuluBeaconState, ExecutionPayloadHeader};
    use consensus_types::gloas::BeaconState as GloasBeaconState;
    use consensus_types::primitives::{Bytes32, Root, Version};
    use consensus_types::{EthSpec, Minimal};
    use milhouse::{List, ProgressiveList, Vector};
    use tree_hash::TreeHash;

    /// Minimal-preset Gloas fork version, passed as an argument of the upgrade.
    const MINIMAL_GLOAS_VERSION: Version = [0x07, 0x00, 0x00, 0x01];
    const ETH: u64 = 1_000_000_000;

    /// A Fulu state of 64 validators of 32 ETH, with a payload header that the upgrade
    /// copies into the bid.
    fn fulu_pre() -> FuluBeaconState<Minimal> {
        let gloas = registry_state::<Minimal>(&[32 * ETH; 64], Bytes32::repeat_byte(0x5a));
        fulu_from_registry(&gloas)
    }

    fn list_from_progressive<
        T: milhouse::Value,
        U: milhouse::UpdateMap<T>,
        N: ssz_types::typenum::Unsigned,
    >(
        list: &ProgressiveList<T, U>,
    ) -> List<T, N> {
        List::try_from_iter(list.iter().cloned()).expect("the Fulu list holds the same items")
    }

    fn fulu_from_registry(gloas: &GloasBeaconState<Minimal>) -> FuluBeaconState<Minimal> {
        let header = ExecutionPayloadHeader::<Minimal> {
            parent_hash: Root::repeat_byte(0x11),
            block_hash: Root::repeat_byte(0x22),
            prev_randao: Bytes32::repeat_byte(0x33),
            gas_limit: 30_000_000,
            ..Default::default()
        };
        FuluBeaconState {
            genesis_time: gloas.genesis_time,
            genesis_validators_root: gloas.genesis_validators_root,
            slot: 16,
            fork: Fork {
                previous_version: [0x05, 0x00, 0x00, 0x01],
                current_version: [0x06, 0x00, 0x00, 0x01],
                epoch: 1,
            },
            latest_block_header: {
                let mut header = gloas.latest_block_header.clone();
                header.slot = 15;
                header.parent_root = Root::repeat_byte(0x44);
                header
            },
            block_roots: gloas.block_roots.clone(),
            state_roots: gloas.state_roots.clone(),
            historical_roots: gloas.historical_roots.clone(),
            eth1_data: Eth1Data {
                deposit_root: Root::ZERO,
                deposit_count: 0,
                block_hash: Bytes32::repeat_byte(0x5a),
            },
            eth1_data_votes: gloas.eth1_data_votes.clone(),
            eth1_deposit_index: gloas.eth1_deposit_index,
            validators: list_from_progressive(&gloas.validators),
            balances: list_from_progressive(&gloas.balances),
            randao_mixes: gloas.randao_mixes.clone(),
            slashings: gloas.slashings.clone(),
            previous_epoch_participation: list_from_progressive(
                &gloas.previous_epoch_participation,
            ),
            current_epoch_participation: list_from_progressive(&gloas.current_epoch_participation),
            justification_bits: gloas.justification_bits.clone(),
            previous_justified_checkpoint: gloas.previous_justified_checkpoint.clone(),
            current_justified_checkpoint: gloas.current_justified_checkpoint.clone(),
            finalized_checkpoint: gloas.finalized_checkpoint.clone(),
            inactivity_scores: list_from_progressive(&gloas.inactivity_scores),
            current_sync_committee: gloas.current_sync_committee.clone(),
            next_sync_committee: gloas.next_sync_committee.clone(),
            latest_execution_payload_header: header,
            next_withdrawal_index: gloas.next_withdrawal_index,
            next_withdrawal_validator_index: gloas.next_withdrawal_validator_index,
            historical_summaries: gloas.historical_summaries.clone(),
            deposit_requests_start_index: gloas.deposit_requests_start_index,
            deposit_balance_to_consume: gloas.deposit_balance_to_consume,
            exit_balance_to_consume: gloas.exit_balance_to_consume,
            earliest_exit_epoch: gloas.earliest_exit_epoch,
            consolidation_balance_to_consume: gloas.consolidation_balance_to_consume,
            earliest_consolidation_epoch: gloas.earliest_consolidation_epoch,
            pending_deposits: List::default(),
            pending_partial_withdrawals: List::default(),
            pending_consolidations: List::default(),
            proposer_lookahead: Vector::from_elem(0).expect("a lookahead of the preset length"),
        }
    }

    fn upgrade(pre: FuluBeaconState<Minimal>) -> GloasBeaconState<Minimal> {
        upgrade_to_gloas(
            pre,
            MINIMAL_GLOAS_VERSION,
            GENESIS_FORK_VERSION,
            no_bls().backend,
        )
        .expect("the upgrade of a valid Fulu state")
    }

    fn deposit(pubkey: [u8; 48], prefix: u8, amount: u64, slot: u64) -> PendingDeposit {
        let mut withdrawal_credentials = Bytes32::ZERO;
        withdrawal_credentials.0[0] = prefix;
        withdrawal_credentials.0[12..].copy_from_slice(&[pubkey[0]; 20]);
        PendingDeposit {
            pubkey,
            withdrawal_credentials,
            amount,
            signature: [0; 96],
            slot,
        }
    }

    fn with_deposits(deposits: &[PendingDeposit]) -> FuluBeaconState<Minimal> {
        let mut pre = fulu_pre();
        pre.pending_deposits =
            List::try_from_iter(deposits.iter().cloned()).expect("the Fulu deposit queue");
        pre
    }

    fn upgrade_with(
        pre: FuluBeaconState<Minimal>,
        backend: &dyn crate::SignatureBackend,
    ) -> GloasBeaconState<Minimal> {
        upgrade_to_gloas(pre, MINIMAL_GLOAS_VERSION, GENESIS_FORK_VERSION, backend)
            .expect("the upgrade of a valid Fulu state")
    }

    #[test]
    fn upgrade_sets_the_gloas_fork_and_the_payload_bid() {
        let pre = fulu_pre();
        let post = upgrade(pre.clone());
        // The slot and the stable fields stay.
        assert_eq!(post.slot, pre.slot, "the upgrade keeps the slot");
        assert_eq!(
            post.genesis_validators_root, pre.genesis_validators_root,
            "the upgrade keeps the genesis validators root"
        );
        assert_eq!(
            post.latest_block_header, pre.latest_block_header,
            "the upgrade keeps the latest block header"
        );
        assert_eq!(
            post.proposer_lookahead, pre.proposer_lookahead,
            "the upgrade keeps the proposer lookahead"
        );
        // The fork fields change.
        assert_eq!(
            post.fork.previous_version, pre.fork.current_version,
            "the previous version is the Fulu current version"
        );
        assert_eq!(
            post.fork.current_version, MINIMAL_GLOAS_VERSION,
            "the current version is GLOAS_FORK_VERSION"
        );
        assert_eq!(
            post.fork.epoch, 2,
            "the fork epoch is the current epoch of slot 16"
        );
        // The payload header becomes the latest block hash and the bid.
        assert_eq!(
            post.latest_block_hash, pre.latest_execution_payload_header.block_hash,
            "latest_block_hash is the Fulu payload block hash"
        );
        let bid = &post.latest_execution_payload_bid;
        assert_eq!(
            bid.parent_block_hash, pre.latest_execution_payload_header.parent_hash,
            "the bid parent hash is the Fulu payload parent hash"
        );
        assert_eq!(
            bid.parent_block_root, pre.latest_block_header.parent_root,
            "the bid parent root is the latest block header parent root"
        );
        assert_eq!(
            bid.block_hash, pre.latest_execution_payload_header.block_hash,
            "the bid block hash is the Fulu payload block hash"
        );
        assert_eq!(
            bid.prev_randao, pre.latest_execution_payload_header.prev_randao,
            "the bid prev_randao is the Fulu payload prev_randao"
        );
        assert_eq!(
            bid.gas_limit, pre.latest_execution_payload_header.gas_limit,
            "the bid gas limit is the Fulu payload gas limit"
        );
        assert_eq!(
            bid.builder_index, BUILDER_INDEX_SELF_BUILD,
            "the bid builder is BUILDER_INDEX_SELF_BUILD"
        );
        assert_eq!(
            bid.slot, pre.latest_block_header.slot,
            "the bid slot is the latest block header slot"
        );
        assert_eq!(bid.value, 0, "the bid value is 0");
        assert_eq!(
            bid.execution_requests_root,
            crate::testing::empty_requests::<Minimal>().tree_hash_root(),
            "the bid commits to the empty execution requests"
        );
        assert_eq!(post.validators.len(), pre.validators.len());
        assert!(
            post.builders.is_empty(),
            "a state with no pending deposits onboards no builder"
        );
        // Every availability bit is set.
        for i in 0..post.execution_payload_availability.len() {
            assert!(
                post.execution_payload_availability
                    .get(i)
                    .expect("the availability bit is in range"),
                "availability bit {i} is set"
            );
        }
        assert_eq!(
            post.ptc_window.len() as u64,
            3 * Minimal::slots_per_epoch(),
            "the PTC window holds the previous, current and next epoch"
        );
    }

    #[test]
    fn upgrade_onboards_builders_from_the_pending_deposit_queue() {
        use crate::preset::{BUILDER_WITHDRAWAL_PREFIX, PAYLOAD_BUILDER_VERSION};
        use crate::testing::ContractBackend;

        let validator = fulu_pre().validators.get(0).expect("validator 0").pubkey;
        let builder_key = [0xa1; 48];
        let other_builder = [0xb1; 48];
        let pending_key = [0xc1; 48];
        let deposits = [
            deposit(validator, BUILDER_WITHDRAWAL_PREFIX, ETH, 1),
            deposit(builder_key, BUILDER_WITHDRAWAL_PREFIX, 16 * ETH, 3),
            deposit(other_builder, BUILDER_WITHDRAWAL_PREFIX, 8 * ETH, 4),
            deposit(other_builder, BUILDER_WITHDRAWAL_PREFIX, 2 * ETH, 5),
            deposit(pending_key, 0x01, 32 * ETH, 6),
            deposit(pending_key, BUILDER_WITHDRAWAL_PREFIX, 4 * ETH, 7),
            deposit([0xd1; 48], 0x01, 32 * ETH, 8),
        ];
        let backend = ContractBackend::new([]);
        let post = upgrade_with(with_deposits(&deposits), &backend);

        assert_eq!(
            post.builders.len(),
            2,
            "the upgrade onboards each new builder key one time"
        );
        let first = post.builders.get(0).expect("the first builder");
        assert_eq!(
            first.pubkey, builder_key,
            "the first builder has the first new builder key"
        );
        assert_eq!(
            first.balance,
            16 * ETH,
            "the first builder takes the builder deposit amount"
        );
        assert_eq!(
            first.version, PAYLOAD_BUILDER_VERSION,
            "a new builder has PAYLOAD_BUILDER_VERSION"
        );
        assert_eq!(
            first.deposit_epoch, 0,
            "the deposit epoch comes from the deposit slot"
        );
        let second = post.builders.get(1).expect("the second builder");
        assert_eq!(
            second.pubkey, other_builder,
            "the second builder has the next new builder key"
        );
        assert_eq!(
            second.balance,
            10 * ETH,
            "a later deposit of an onboarded builder tops up the balance"
        );

        let kept: Vec<_> = post.pending_deposits.iter().cloned().collect();
        assert_eq!(
            kept,
            vec![
                deposits[0].clone(),
                deposits[4].clone(),
                deposits[5].clone(),
                deposits[6].clone(),
            ],
            "the queue keeps validator deposits, non-builder deposits and a builder deposit of a pending validator"
        );
    }

    #[test]
    fn upgrade_drops_a_builder_deposit_with_an_invalid_signature() {
        use crate::preset::BUILDER_WITHDRAWAL_PREFIX;
        use crate::testing::ContractBackend;

        let key = [0xa1; 48];
        let deposits = [deposit(key, BUILDER_WITHDRAWAL_PREFIX, 16 * ETH, 3)];
        let backend = ContractBackend::new([key]);
        let post = upgrade_with(with_deposits(&deposits), &backend);
        assert!(
            post.builders.is_empty(),
            "an invalid builder signature onboards no builder"
        );
        assert!(
            post.pending_deposits.is_empty(),
            "an invalid builder deposit leaves the queue"
        );
    }

    #[test]
    fn upgrade_needs_a_verdict_for_each_new_key_deposit() {
        use crate::preset::BUILDER_WITHDRAWAL_PREFIX;
        use crate::signatures::deposit_signature_set;
        use crate::testing::PrefetchedBackend;

        let validator = fulu_pre().validators.get(0).expect("validator 0").pubkey;
        let builder_key = [0xa1; 48];
        let deposits = [
            deposit(validator, BUILDER_WITHDRAWAL_PREFIX, ETH, 1),
            deposit(builder_key, BUILDER_WITHDRAWAL_PREFIX, 16 * ETH, 3),
        ];
        let pre = with_deposits(&deposits);
        let sets = upgrade_deposit_signature_sets(&pre, GENESIS_FORK_VERSION);
        assert_eq!(
            sets,
            vec![deposit_signature_set(
                deposits[1].pubkey,
                deposits[1].withdrawal_credentials,
                deposits[1].amount,
                deposits[1].signature,
                GENESIS_FORK_VERSION,
            )],
            "the prefetch list holds the new-key deposit and not the validator deposit"
        );

        let missing = PrefetchedBackend::new([]);
        let err = upgrade_to_gloas(
            pre.clone(),
            MINIMAL_GLOAS_VERSION,
            GENESIS_FORK_VERSION,
            &missing,
        )
        .expect_err("a missing verdict fails the upgrade");
        assert!(
            matches!(err, StfError::MissingVerdict(_)),
            "a missing verdict is MissingVerdict, got {err:?}"
        );

        let held = PrefetchedBackend::new(sets.into_iter().map(|set| (set, true)));
        let post = upgrade_with(pre, &held);
        assert_eq!(
            post.builders.len(),
            1,
            "a prefetched valid verdict onboards the builder"
        );
    }
}
