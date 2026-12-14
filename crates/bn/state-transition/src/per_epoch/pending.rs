//! The pending deposits (G L1659-1713) and the pending consolidations (E L1208-1229), with
//! the deposit helpers they read: `apply_pending_deposit` (E L1108-1123), the registry of a
//! new validator (E L1707-1746) and `is_pending_validator` (G L1119-1133).
//!
//! The proof of possession of a new key goes through a [`SignatureBackend`]. The caller
//! fetches its verdict before the transition (ADR-011): a missing verdict is
//! [`StfError::MissingVerdict`], and an invalid signature skips the deposit.
//!
//! # Verdicts to prefetch
//!
//! Use [`pending_deposit_signature_sets`] to get the sets to prefetch before a slot loop.
//! Do not filter the queue by the finality of the pre-state:
//! `process_justification_and_finalization` runs first in the same `process_epoch` and can
//! move the finalized checkpoint forward. Also, one slot loop can cross more than one epoch
//! boundary, and each boundary can apply up to `MAX_PENDING_DEPOSITS_PER_EPOCH` deposits.
//!
//! An earlier deposit can add a key, and then a later deposit for it is a top-up that needs
//! no verdict. A deposit for a key whose earlier deposit was invalid needs its own verdict.

use super::registry::get_max_effective_balance;
use super::state_validator;
use crate::accessors::{get_activation_churn_limit, get_current_epoch, TotalActiveBalanceCache};
use crate::mutators::{decrease_balance, increase_balance_from_state, state_sum};
use crate::preset::{EFFECTIVE_BALANCE_INCREMENT, MAX_PENDING_DEPOSITS_PER_EPOCH};
use crate::pubkeys::PubkeyIndices;
use crate::signatures::{deposit_signature_set, is_valid_deposit_signature};
use crate::{Preset, SignatureBackend, SignatureSet, StfError};
use consensus_types::common::{PendingDeposit, Validator};
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{
    BLSPubkey, Bytes32, Gwei, Slot, ValidatorIndex, Version, FAR_FUTURE_EPOCH,
};
use milhouse::{ProgressiveList, UpdateMap, Value};
use std::collections::HashSet;

/// `validator_pubkeys.index(pubkey)`: the index of the first validator with `pubkey`. It
/// reads the registry until the first match.
fn validator_index_of<E: Preset>(
    state: &BeaconState<E>,
    pubkey: &BLSPubkey,
) -> Option<ValidatorIndex> {
    state
        .validators
        .iter()
        .position(|validator| validator.pubkey == *pubkey)
        .map(|index| index as ValidatorIndex)
}

/// The indices of the keys of the deposits that one boundary can apply, the first
/// `MAX_PENDING_DEPOSITS_PER_EPOCH` of the queue, before any validator is seen.
pub(super) fn deposit_indices<E: Preset>(state: &BeaconState<E>) -> PubkeyIndices {
    PubkeyIndices::wanted(next_deposits(state).map(|deposit| &deposit.pubkey))
}

/// The first `MAX_PENDING_DEPOSITS_PER_EPOCH` deposits of the queue.
fn next_deposits<E: Preset>(state: &BeaconState<E>) -> impl Iterator<Item = &PendingDeposit> {
    let deposits = state.pending_deposits.iter();
    deposits.take(MAX_PENDING_DEPOSITS_PER_EPOCH as usize)
}

/// The deposit signature sets that `process_slots(state, slot, bls)` can give to
/// `bls.backend`: the verdicts to prefetch before the slot loop. A caller that holds a
/// verdict for each of these sets gets no [`StfError::MissingVerdict`] from the slot loop.
///
/// The list can hold more sets than the loop asks for. For each epoch boundary that the
/// loop crosses, it holds each deposit with a key that is not in the registry of `state`,
/// in the first `MAX_PENDING_DEPOSITS_PER_EPOCH` entries of the queue at that boundary.
/// It has no finality filter, and it lists each set one time, in the queue order.
///
/// The queue of each boundary comes from the queue of `state` only:
///
/// - Only blocks append deposits to the queue (deposit requests and the excess balance of
///   a switch to compounding credentials), and a slot loop applies no block.
/// - `process_pending_deposits` removes at most `MAX_PENDING_DEPOSITS_PER_EPOCH` deposits
///   from the front, and it appends again only the postponed deposits of validators that
///   exit. The key of such a deposit is in the registry, so it needs no verdict.
/// - The registry only grows, so a key of `state` never needs a verdict.
///
/// Thus the `k`-th boundary reads only the first `k * MAX_PENDING_DEPOSITS_PER_EPOCH`
/// deposits of `state`. Call this function again on the state after each block, because
/// the block can add deposits. It reads the registry one time.
///
/// The guarantee holds only for a Gloas pre-state. `upgrade_to_gloas` calls
/// `onboard_builders_from_pending_deposits` (`gloas/fork.md` L70-119), which reads the full queue
/// and can ask for a verdict at any position. When the slot loop gets the fork upgrade,
/// the upgrade needs its own helper that lists the sets of the full queue.
///
/// # Warning
///
/// Bound `slot` against the wall clock before you call this function with a slot from the
/// network. The list has no upper bound: each epoch boundary adds up to
/// `MAX_PENDING_DEPOSITS_PER_EPOCH` deposits. With a far-future slot, the list holds each
/// deposit of a new key in the queue, and the caller does one BLS check for each set.
pub fn pending_deposit_signature_sets<E: Preset>(
    state: &BeaconState<E>,
    slot: Slot,
    genesis_fork_version: Version,
) -> Vec<SignatureSet> {
    // `process_slots` fails before the loop when `state.slot >= slot`.
    if state.slot >= slot {
        return Vec::new();
    }
    let slots_per_epoch = E::slots_per_epoch();
    let boundaries = slot / slots_per_epoch - state.slot / slots_per_epoch;
    let reach = boundaries.saturating_mul(MAX_PENDING_DEPOSITS_PER_EPOCH);
    let window: Vec<&PendingDeposit> = state
        .pending_deposits
        .iter()
        .take(usize::try_from(reach).unwrap_or(usize::MAX))
        .collect();
    let indices = PubkeyIndices::of(state, window.iter().map(|deposit| &deposit.pubkey));
    let mut listed = HashSet::new();
    window
        .into_iter()
        .filter(|deposit| indices.get(&deposit.pubkey).is_none())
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

/// `get_validator_from_deposit` (E L1707-1727, Modified in Electra): a validator that is not
/// in the activation queue yet, with the effective balance of `amount`, rounded down and
/// capped at its maximum.
pub fn get_validator_from_deposit(
    pubkey: BLSPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Validator {
    let mut validator = Validator {
        pubkey,
        withdrawal_credentials,
        effective_balance: 0,
        slashed: false,
        activation_eligibility_epoch: FAR_FUTURE_EPOCH,
        activation_epoch: FAR_FUTURE_EPOCH,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    };
    let max_effective_balance = get_max_effective_balance(&validator);
    validator.effective_balance =
        (amount - amount % EFFECTIVE_BALANCE_INCREMENT).min(max_effective_balance);
    validator
}

/// `set_or_append_list` (A L308-316): appends at `index == len(list)`, else sets. The spec
/// raises on an index past the end. The registry index is the length of the validators, so
/// that error means that a state list is shorter than the registry: our own state error
/// (`ListIndexOutOfRange`), not a proof.
fn set_or_append_list<T: Value, U: UpdateMap<T>>(
    list: &mut ProgressiveList<T, U>,
    name: &'static str,
    index: ValidatorIndex,
    value: T,
) -> Result<(), StfError> {
    if index == list.len() as u64 {
        list.push(value)?;
    } else {
        *list
            .get_mut(index as usize)
            .ok_or(StfError::ListIndexOutOfRange { list: name, index })? = value;
    }
    Ok(())
}

/// `add_validator_to_registry` (E L1736-1746, Modified in Electra), with
/// `get_index_for_new_validator` (A L301-302): the end of the registry.
pub fn add_validator_to_registry<E: Preset>(
    state: &mut BeaconState<E>,
    pubkey: BLSPubkey,
    withdrawal_credentials: Bytes32,
    amount: Gwei,
) -> Result<(), StfError> {
    let index = state.validators.len() as ValidatorIndex;
    let validator = get_validator_from_deposit(pubkey, withdrawal_credentials, amount);
    set_or_append_list(&mut state.validators, "validators", index, validator)?;
    set_or_append_list(&mut state.balances, "balances", index, amount)?;
    set_or_append_list(
        &mut state.previous_epoch_participation,
        "previous_epoch_participation",
        index,
        0b0000_0000,
    )?;
    set_or_append_list(
        &mut state.current_epoch_participation,
        "current_epoch_participation",
        index,
        0b0000_0000,
    )?;
    set_or_append_list(&mut state.inactivity_scores, "inactivity_scores", index, 0)
}

/// `apply_pending_deposit` (E L1108-1123, New in Electra; Gloas keeps it): a new key becomes
/// a validator only with a valid proof of possession, and a known key gets a top-up.
///
/// `genesis_fork_version` is the `GENESIS_FORK_VERSION` of the network (see
/// [`crate::BlsContext::genesis_fork_version`]). A missing verdict gives
/// [`StfError::MissingVerdict`].
pub fn apply_pending_deposit<E: Preset>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
) -> Result<(), StfError> {
    let index = validator_index_of(state, &deposit.pubkey);
    apply_pending_deposit_at(state, deposit, index, genesis_fork_version, backend)
}

/// [`apply_pending_deposit`] with the registry index of the key, which the caller read from
/// the same state.
fn apply_pending_deposit_at<E: Preset>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    index: Option<ValidatorIndex>,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
) -> Result<(), StfError> {
    match index {
        None => {
            // Verify the deposit signature (proof of possession) which is not checked by the
            // deposit contract
            if is_valid_deposit_signature(
                deposit.pubkey,
                deposit.withdrawal_credentials,
                deposit.amount,
                deposit.signature,
                genesis_fork_version,
                backend,
            )? {
                add_validator_to_registry(
                    state,
                    deposit.pubkey,
                    deposit.withdrawal_credentials,
                    deposit.amount,
                )?;
            }
            Ok(())
        }
        // The deposit comes from our own queue, so a failed sum is not a proof.
        Some(index) => increase_balance_from_state(state, index, deposit.amount, "deposit balance"),
    }
}

/// `is_pending_validator` (G L1119-1133, New in Gloas): whether `pending_deposits` holds a
/// deposit for `pubkey` with a valid signature. It asks `backend` for each deposit for the
/// key, in sequence, up to the first valid one.
pub fn is_pending_validator<'a>(
    pending_deposits: impl IntoIterator<Item = &'a PendingDeposit>,
    pubkey: BLSPubkey,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
) -> Result<bool, StfError> {
    for pending_deposit in pending_deposits {
        if pending_deposit.pubkey != pubkey {
            continue;
        }
        if is_valid_deposit_signature(
            pending_deposit.pubkey,
            pending_deposit.withdrawal_credentials,
            pending_deposit.amount,
            pending_deposit.signature,
            genesis_fork_version,
            backend,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `process_pending_deposits` (G L1659-1713, Modified in Gloas): the finalized deposits, up
/// to `MAX_PENDING_DEPOSITS_PER_EPOCH`, within the activation churn. Gloas removed the
/// Electra wait for the eth1 bridge deposits.
///
/// See the module documentation for the verdicts that `backend` must hold.
pub fn process_pending_deposits<E: Preset>(
    state: &mut BeaconState<E>,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
) -> Result<(), StfError> {
    let mut indices = PubkeyIndices::of(state, next_deposits(state).map(|d| &d.pubkey));
    process_pending_deposits_with(
        state,
        genesis_fork_version,
        backend,
        &mut indices,
        &mut TotalActiveBalanceCache::default(),
    )
}

/// [`process_pending_deposits`] with the activation churn from `totals`, and with the indices of the
/// keys of [`next_deposits`]. It adds the keys that it adds to the registry.
pub(crate) fn process_pending_deposits_with<E: Preset>(
    state: &mut BeaconState<E>,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
    indices: &mut PubkeyIndices,
    totals: &mut TotalActiveBalanceCache,
) -> Result<(), StfError> {
    // Kept a proof: unreachable, an epoch is at most `u64::MAX / SLOTS_PER_EPOCH`.
    let next_epoch = get_current_epoch(state)
        .checked_add(1)
        .ok_or(StfError::ArithmeticOverflow)?;
    // The sums and the product below read only our own state (the carried churn, the churn
    // limit, the finalized epoch and the queued amounts), so a failed one is
    // `StateArithmetic`, not a proof.
    // Deposits still consume the activation-only churn budget in Gloas.
    let available_for_processing = state_sum(
        state.deposit_balance_to_consume,
        get_activation_churn_limit(state, totals)?,
        "deposit churn budget",
    )?;
    let mut processed_amount: Gwei = 0;
    let mut next_deposit_index: u64 = 0;
    let mut deposits_to_postpone = Vec::new();
    let mut is_churn_limit_reached = false;
    let finalized_slot = state
        .finalized_checkpoint
        .epoch
        .checked_mul(E::slots_per_epoch())
        .ok_or(StfError::StateArithmetic {
            what: "finalized slot",
        })?;

    // The loop applies at most `MAX_PENDING_DEPOSITS_PER_EPOCH` deposits and does not change
    // the queue, so a copy of them lets it change the state. A deposit past them only stops
    // the loop.
    let deposits: Vec<PendingDeposit> = next_deposits(state).cloned().collect();
    for deposit in &deposits {
        // Check if deposit has been finalized, otherwise, stop processing.
        if deposit.slot > finalized_slot {
            break;
        }
        // Check if number of processed deposits has not reached the limit, otherwise, stop
        // processing.
        if next_deposit_index >= MAX_PENDING_DEPOSITS_PER_EPOCH {
            break;
        }
        // Read validator state
        let mut is_validator_exited = false;
        let mut is_validator_withdrawn = false;
        let index = indices.get(&deposit.pubkey);
        if let Some(index) = index {
            let validator = state_validator(state, index)?;
            is_validator_exited = validator.exit_epoch < FAR_FUTURE_EPOCH;
            is_validator_withdrawn = validator.withdrawable_epoch < next_epoch;
        }
        let mut apply = |state: &mut BeaconState<E>| {
            apply_indexed_deposit(
                state,
                deposit,
                index,
                indices,
                genesis_fork_version,
                backend,
            )
        };
        if is_validator_withdrawn {
            // Deposited balance will never become active. Increase balance but do not
            // consume churn
            apply(state)?;
        } else if is_validator_exited {
            // Validator is exiting, postpone the deposit until after withdrawable epoch
            deposits_to_postpone.push(deposit.clone());
        } else {
            // Check if deposit fits in the churn, otherwise, do no more deposit processing in
            // this epoch.
            let amount = state_sum(processed_amount, deposit.amount, "processed deposit amount")?;
            is_churn_limit_reached = amount > available_for_processing;
            if is_churn_limit_reached {
                break;
            }
            // Consume churn and apply deposit.
            processed_amount = amount;
            apply(state)?;
        }
        // Regardless of how the deposit was handled, we move on in the queue.
        next_deposit_index += 1;
    }

    state
        .pending_deposits
        .pop_front(next_deposit_index as usize)?;
    for deposit in deposits_to_postpone {
        // The queue is not longer than before, so the append cannot pass its limit.
        state.pending_deposits.push(deposit)?;
    }

    // Accumulate churn only if the churn limit has been hit.
    state.deposit_balance_to_consume = if is_churn_limit_reached {
        // The loop stops before `processed_amount` passes `available_for_processing`.
        available_for_processing - processed_amount
    } else {
        0
    };
    Ok(())
}

/// [`apply_pending_deposit_at`], and then the index of a key that the deposit added to the
/// registry goes into `indices`. Thus a later deposit for the key in the same step is a
/// top-up, with no other pass over the registry.
fn apply_indexed_deposit<E: Preset>(
    state: &mut BeaconState<E>,
    deposit: &PendingDeposit,
    index: Option<ValidatorIndex>,
    indices: &mut PubkeyIndices,
    genesis_fork_version: Version,
    backend: &dyn SignatureBackend,
) -> Result<(), StfError> {
    let new_index = state.validators.len() as ValidatorIndex;
    apply_pending_deposit_at(state, deposit, index, genesis_fork_version, backend)?;
    if index.is_none() && state.validators.len() as ValidatorIndex > new_index {
        // `add_validator_to_registry` appends the key at the end of the registry.
        indices.see(new_index, &deposit.pubkey);
    }
    Ok(())
}

/// `process_pending_consolidations` (E L1208-1229, New in Electra; Gloas keeps it).
///
/// The source and the target indices come from our own queue, and the consolidation request
/// checked both against the registry. Thus an index past the registry is a fault of our own
/// state (`ListIndexOutOfRange`), not a proof.
pub fn process_pending_consolidations<E: Preset>(
    state: &mut BeaconState<E>,
) -> Result<(), StfError> {
    // Kept a proof: unreachable, an epoch is at most `u64::MAX / SLOTS_PER_EPOCH`.
    let next_epoch = get_current_epoch(state)
        .checked_add(1)
        .ok_or(StfError::ArithmeticOverflow)?;
    let mut next_pending_consolidation = 0usize;
    // The loop changes only the balances, so it can read the queue in place: a copy of each
    // entry ends the borrow before the balances change.
    while let Some(pending_consolidation) = state
        .pending_consolidations
        .get(next_pending_consolidation)
        .cloned()
    {
        let source_index = pending_consolidation.source_index;
        let source_validator = state_validator(state, source_index)?;
        if source_validator.slashed {
            next_pending_consolidation += 1;
            continue;
        }
        if source_validator.withdrawable_epoch > next_epoch {
            break;
        }
        // Calculate the consolidated balance
        let balance =
            *state
                .balances
                .get(source_index as usize)
                .ok_or(StfError::ListIndexOutOfRange {
                    list: "balances",
                    index: source_index,
                })?;
        let source_effective_balance = balance.min(source_validator.effective_balance);
        // Move active balance to target. Excess balance is withdrawable.
        decrease_balance(state, source_index, source_effective_balance)?;
        let target_index = pending_consolidation.target_index;
        // Both balances come from our own state, so a failed sum is not a proof.
        increase_balance_from_state(
            state,
            target_index,
            source_effective_balance,
            "consolidated balance",
        )
        .map_err(|e| match e {
            StfError::UnknownValidator(index) => StfError::ListIndexOutOfRange {
                list: "validators",
                index,
            },
            e => e,
        })?;
        next_pending_consolidation += 1;
    }
    state
        .pending_consolidations
        .pop_front(next_pending_consolidation)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signatures::deposit_signature_set;
    use crate::testing::{registry_state, ScriptedBackend, GENESIS_FORK_VERSION};
    use crate::{BackendError, StfError};
    use consensus_types::common::{PendingConsolidation, PendingDeposit};
    use consensus_types::gloas::BeaconState;
    use consensus_types::primitives::{BLSPubkey, Bytes32, Gwei, FAR_FUTURE_EPOCH};
    use consensus_types::{EthSpec, Minimal};

    const ETH: Gwei = 1_000_000_000;

    /// A minimal state of 8 validators of 32 ETH at the last slot of epoch 4, finalized at
    /// epoch 2. The total is 256 ETH, so the activation churn is 64 ETH.
    fn state() -> BeaconState<Minimal> {
        let mut state = registry_state::<Minimal>(&[32 * ETH; 8], Bytes32::ZERO);
        state.slot = Minimal::start_slot_at_epoch(5) - 1;
        state.finalized_checkpoint.epoch = 2;
        state
    }

    /// The key of validator `i` of [`registry_state`].
    fn key_of(i: u64) -> BLSPubkey {
        let mut pubkey = [0u8; 48];
        pubkey[..8].copy_from_slice(&i.to_le_bytes());
        pubkey
    }

    /// A deposit of `amount` for `pubkey` at `slot`, with 0x01 credentials.
    fn deposit(pubkey: BLSPubkey, amount: Gwei, slot: u64) -> PendingDeposit {
        let mut withdrawal_credentials = Bytes32::ZERO;
        withdrawal_credentials[0] = 0x01;
        PendingDeposit {
            pubkey,
            withdrawal_credentials,
            amount,
            signature: [0x44; 96],
            slot,
        }
    }

    fn set_of(deposit: &PendingDeposit) -> crate::SignatureSet {
        deposit_signature_set(
            deposit.pubkey,
            deposit.withdrawal_credentials,
            deposit.amount,
            deposit.signature,
            GENESIS_FORK_VERSION,
        )
    }

    fn queue(state: &mut BeaconState<Minimal>, deposits: &[PendingDeposit]) {
        for d in deposits {
            state.pending_deposits.push(d.clone()).unwrap();
        }
    }

    fn run(state: &mut BeaconState<Minimal>, backend: &ScriptedBackend) -> Result<(), StfError> {
        process_pending_deposits(state, GENESIS_FORK_VERSION, backend)
    }

    #[test]
    fn deposits_of_new_keys_need_a_verdict() {
        let mut state = state();
        let invalid = deposit([0xa1; 48], 16 * ETH, 0);
        let valid = deposit([0xb1; 48], 32 * ETH + 7, 0);
        // A second deposit for the new key is a top-up: no other verdict.
        let again = deposit([0xb1; 48], ETH, 0);
        // The invalid key is still new, so its second deposit needs a verdict again.
        let retry = deposit([0xa1; 48], ETH, 0);
        let top_up = deposit(key_of(3), ETH, 0);
        queue(
            &mut state,
            &[invalid.clone(), valid.clone(), again, retry.clone(), top_up],
        );
        let backend = ScriptedBackend::new([Ok(false), Ok(true), Ok(false)]);
        run(&mut state, &backend).unwrap();
        assert_eq!(
            backend.seen(),
            vec![set_of(&invalid), set_of(&valid), set_of(&retry)]
        );
        assert_eq!(state.validators.len(), 9);
        let added = state.validators.get(8).unwrap();
        assert_eq!(added.pubkey, [0xb1; 48]);
        assert_eq!(added.withdrawal_credentials, valid.withdrawal_credentials);
        assert_eq!(added.effective_balance, 32 * ETH);
        assert_eq!(added.activation_eligibility_epoch, FAR_FUTURE_EPOCH);
        assert_eq!(state.balances.get(8), Some(&(33 * ETH + 7)));
        assert_eq!(state.balances.get(3), Some(&(33 * ETH)));
        for list in [
            state.previous_epoch_participation.len(),
            state.current_epoch_participation.len(),
            state.inactivity_scores.len(),
        ] {
            assert_eq!(list, 9);
        }
        // Every deposit consumed churn (the invalid ones too), and 51 ETH fit in 64 ETH.
        assert!(state.pending_deposits.is_empty());
        assert_eq!(state.deposit_balance_to_consume, 0);

        // A missing verdict stops the step. It is not a proof of an invalid input.
        let mut state = self::state();
        queue(&mut state, &[deposit([0xa1; 48], ETH, 0)]);
        let missing = ScriptedBackend::new([Err(BackendError("not prefetched".into()))]);
        let err = run(&mut state, &missing).unwrap_err();
        assert_eq!(
            err,
            StfError::MissingVerdict(BackendError("not prefetched".into()))
        );
        assert!(!err.proves_invalid());
    }

    #[test]
    fn prefetch_lists_each_new_key_that_the_crossed_boundaries_can_reach() {
        // The state is at slot 39, the last slot of epoch 4, and finalized at slot 16.
        let mut state = state();
        let first = deposit([0xa1; 48], 32 * ETH, 0);
        // Past the finalized slot: the justification of the same epoch can finalize it, so
        // the list has no finality filter.
        let unfinalized = deposit([0xa2; 48], ETH, 30);
        let top_up = deposit(key_of(1), ETH, 0);
        // Positions 0 to 15 are in the reach of the first boundary. A second copy of a set
        // is listed one time, and a key of the registry needs no verdict.
        let mut deposits = vec![first.clone(), unfinalized.clone(), first.clone()];
        deposits.extend(std::iter::repeat_n(top_up, 13));
        // Positions 16 and 17 are in the reach of the second boundary only. The second
        // deposit for `[0xa1; 48]` is a top-up if the first one was valid, but it needs its
        // own verdict if the first one was invalid.
        let second = deposit([0xb1; 48], 32 * ETH, 0);
        let again = deposit([0xa1; 48], ETH, 0);
        deposits.extend([second.clone(), again.clone()]);
        queue(&mut state, &deposits);
        let sets = |slot| pending_deposit_signature_sets(&state, slot, GENESIS_FORK_VERSION);

        // `process_slots` fails before the loop, so it asks for no verdict.
        assert!(sets(39).is_empty() && sets(0).is_empty());
        let one = vec![set_of(&first), set_of(&unfinalized)];
        assert_eq!(sets(40), one);
        assert_eq!(sets(47), one);
        let two = vec![
            set_of(&first),
            set_of(&unfinalized),
            set_of(&second),
            set_of(&again),
        ];
        assert_eq!(sets(48), two);
        // Each boundary moves the front of the queue by at most 16 deposits, and only the
        // queue of the pre-state can reach a boundary of the slot loop.
        assert_eq!(sets(u64::MAX), two);
        // A slot loop inside one epoch crosses no boundary.
        let mut inside = state.clone();
        inside.slot = 33;
        assert!(pending_deposit_signature_sets(&inside, 39, GENESIS_FORK_VERSION).is_empty());
        assert_eq!(
            pending_deposit_signature_sets(&inside, 40, GENESIS_FORK_VERSION),
            one
        );
        // The domain comes from the genesis fork version.
        let other = pending_deposit_signature_sets(&state, 40, [0x09; 4]);
        assert_eq!(other.len(), 2);
        assert_ne!(other, one);
    }

    #[test]
    fn churn_finality_and_the_per_epoch_limit() {
        let none = || ScriptedBackend::new([]);
        // The second top-up does not fit in the churn of 64 ETH: the loop stops, and the
        // rest of the churn carries over.
        let mut state = state();
        let second = deposit(key_of(1), 30 * ETH, 0);
        queue(
            &mut state,
            &[deposit(key_of(0), 40 * ETH, 0), second.clone()],
        );
        run(&mut state, &none()).unwrap();
        assert_eq!(state.pending_deposits.to_vec(), vec![second.clone()]);
        assert_eq!(state.deposit_balance_to_consume, 24 * ETH);
        assert_eq!(state.balances.get(0), Some(&(72 * ETH)));
        // The carried churn adds to the next epoch: 24 + 64 ETH.
        run(&mut state, &none()).unwrap();
        assert!(state.pending_deposits.is_empty());
        assert_eq!(state.deposit_balance_to_consume, 0);

        // A deposit after the finalized slot (16) waits.
        let mut state = self::state();
        let late = deposit(key_of(0), ETH, 17);
        queue(&mut state, &[deposit(key_of(0), ETH, 16), late.clone()]);
        run(&mut state, &none()).unwrap();
        assert_eq!(state.pending_deposits.to_vec(), vec![late]);

        // At most MAX_PENDING_DEPOSITS_PER_EPOCH (16) deposits in one epoch.
        let mut state = self::state();
        let top_ups: Vec<_> = (0..17).map(|_| deposit(key_of(2), ETH, 0)).collect();
        queue(&mut state, &top_ups);
        run(&mut state, &none()).unwrap();
        assert_eq!(state.pending_deposits.len(), 1);
        assert_eq!(state.balances.get(2), Some(&(48 * ETH)));
        assert_eq!(state.deposit_balance_to_consume, 0);

        // Each operand of these sums comes from our own state, so no overflow is a proof.
        let state_arithmetic = |what| StfError::StateArithmetic { what };
        // The sum of the carried churn and the churn limit overflows.
        let mut state = self::state();
        state.deposit_balance_to_consume = u64::MAX;
        let err = run(&mut state, &none()).unwrap_err();
        assert_eq!(err, state_arithmetic("deposit churn budget"));
        assert!(!err.proves_invalid());
        // So does the start slot of a finalized epoch past 2**64 / SLOTS_PER_EPOCH.
        let mut state = self::state();
        state.finalized_checkpoint.epoch = u64::MAX / 4;
        let err = run(&mut state, &none()).unwrap_err();
        assert_eq!(err, state_arithmetic("finalized slot"));
        assert!(!err.proves_invalid());
        // So does the processed amount: a queued amount past the rest of `u64`.
        let mut state = self::state();
        queue(
            &mut state,
            &[deposit(key_of(2), ETH, 0), deposit(key_of(3), u64::MAX, 0)],
        );
        let err = run(&mut state, &none()).unwrap_err();
        assert_eq!(err, state_arithmetic("processed deposit amount"));
        assert!(!err.proves_invalid());
    }

    #[test]
    fn exiting_validators_wait_and_withdrawn_ones_take_no_churn() {
        let mut state = state();
        // 0 exits but is not withdrawable: its deposit goes to the end of the queue.
        let v = state.validators.get_mut(0).unwrap();
        v.exit_epoch = 10;
        v.withdrawable_epoch = 300;
        // 1 is withdrawable before the next epoch (5): its deposit takes no churn.
        let v = state.validators.get_mut(1).unwrap();
        v.exit_epoch = 3;
        v.withdrawable_epoch = 4;
        let exiting = deposit(key_of(0), ETH, 0);
        queue(
            &mut state,
            &[
                exiting.clone(),
                deposit(key_of(1), 100 * ETH, 0),
                deposit(key_of(2), 64 * ETH, 0),
            ],
        );
        run(&mut state, &ScriptedBackend::new([])).unwrap();
        assert_eq!(state.pending_deposits.to_vec(), vec![exiting]);
        assert_eq!(state.balances.get(0), Some(&(32 * ETH)));
        assert_eq!(state.balances.get(1), Some(&(132 * ETH)));
        assert_eq!(state.balances.get(2), Some(&(96 * ETH)));
        assert_eq!(state.deposit_balance_to_consume, 0);
    }

    #[test]
    fn new_validators_get_their_capped_effective_balance() {
        let mut compounding = Bytes32::ZERO;
        compounding[0] = 0x02;
        let v = get_validator_from_deposit([0xc1; 48], compounding, 3_000 * ETH);
        assert_eq!(v.effective_balance, 2_048 * ETH);
        let v = get_validator_from_deposit([0xc1; 48], compounding, 40 * ETH + 1);
        assert_eq!(v.effective_balance, 40 * ETH);
        let v = get_validator_from_deposit([0xc1; 48], Bytes32::ZERO, 40 * ETH);
        assert_eq!(v.effective_balance, 32 * ETH);
        assert_eq!(
            (
                v.activation_epoch,
                v.exit_epoch,
                v.withdrawable_epoch,
                v.slashed
            ),
            (FAR_FUTURE_EPOCH, FAR_FUTURE_EPOCH, FAR_FUTURE_EPOCH, false)
        );

        // `set_or_append_list` sets an entry at an index inside the list.
        let mut state = state();
        state.inactivity_scores = milhouse::ProgressiveList::try_from_iter([5; 9]).unwrap();
        add_validator_to_registry(&mut state, [0xc1; 48], compounding, 7).unwrap();
        assert_eq!(
            state.inactivity_scores.to_vec(),
            [5, 5, 5, 5, 5, 5, 5, 5, 0]
        );
        // An index past the end of a list is our own state error.
        state.balances = milhouse::ProgressiveList::try_from_iter([ETH; 3]).unwrap();
        assert_eq!(
            add_validator_to_registry(&mut state, [0xc2; 48], compounding, 7),
            Err(StfError::ListIndexOutOfRange {
                list: "balances",
                index: 9
            })
        );
    }

    #[test]
    fn pending_validator_needs_a_valid_deposit_for_its_key() {
        let deposits = [
            deposit([0xa1; 48], ETH, 0),
            deposit([0xb1; 48], ETH, 0),
            deposit([0xa1; 48], 2 * ETH, 0),
        ];
        let check = |backend: &ScriptedBackend, key: BLSPubkey| {
            is_pending_validator(&deposits, key, GENESIS_FORK_VERSION, backend)
        };
        // The first deposit for the key is invalid, the second is valid.
        let backend = ScriptedBackend::new([Ok(false), Ok(true)]);
        assert_eq!(check(&backend, [0xa1; 48]), Ok(true));
        assert_eq!(
            backend.seen(),
            vec![set_of(&deposits[0]), set_of(&deposits[2])]
        );
        // The first valid deposit stops the search.
        let backend = ScriptedBackend::new([Ok(true)]);
        assert_eq!(check(&backend, [0xb1; 48]), Ok(true));
        assert_eq!(check(&ScriptedBackend::new([]), [0xc1; 48]), Ok(false));
        let backend = ScriptedBackend::new([Ok(false), Ok(false)]);
        assert_eq!(check(&backend, [0xa1; 48]), Ok(false));
        let backend = ScriptedBackend::new([Err(BackendError("x".into()))]);
        assert_eq!(
            check(&backend, [0xa1; 48]),
            Err(StfError::MissingVerdict(BackendError("x".into())))
        );
    }

    #[test]
    fn consolidations_move_the_active_balance() {
        let mut state = state();
        let consolidation = |source_index, target_index| PendingConsolidation {
            source_index,
            target_index,
        };
        // 0 is slashed: skipped. 1 is withdrawable at the next epoch: it moves
        // min(balance, effective balance). 3 is not withdrawable yet: the loop stops there.
        state.validators.get_mut(0).unwrap().slashed = true;
        state.validators.get_mut(1).unwrap().withdrawable_epoch = 5;
        *state.balances.get_mut(1).unwrap() = 33 * ETH;
        state.validators.get_mut(3).unwrap().withdrawable_epoch = 6;
        let waiting = consolidation(3, 4);
        for c in [consolidation(0, 2), consolidation(1, 2), waiting.clone()] {
            state.pending_consolidations.push(c).unwrap();
        }
        process_pending_consolidations(&mut state).unwrap();
        assert_eq!(state.pending_consolidations.to_vec(), vec![waiting]);
        assert_eq!(state.balances.get(1), Some(&ETH));
        assert_eq!(state.balances.get(2), Some(&(64 * ETH)));
        assert_eq!(state.balances.get(0), Some(&(32 * ETH)));

        // The indices come from our own queue: a source or a target past the registry is
        // a fault of our own state, not a proof.
        for (source, target) in [(8, 0), (1, 8)] {
            let mut state = self::state();
            state.validators.get_mut(1).unwrap().withdrawable_epoch = 5;
            state
                .pending_consolidations
                .push(consolidation(source, target))
                .unwrap();
            let err = process_pending_consolidations(&mut state).unwrap_err();
            assert_eq!(
                err,
                StfError::ListIndexOutOfRange {
                    list: "validators",
                    index: 8
                }
            );
            assert!(!err.proves_invalid());
        }

        // The moved balance and the balance of the target come from our own state.
        let mut state = self::state();
        state.validators.get_mut(1).unwrap().withdrawable_epoch = 5;
        *state.balances.get_mut(2).unwrap() = u64::MAX;
        state
            .pending_consolidations
            .push(consolidation(1, 2))
            .unwrap();
        let err = process_pending_consolidations(&mut state).unwrap_err();
        assert_eq!(
            err,
            StfError::StateArithmetic {
                what: "consolidated balance"
            }
        );
        assert!(!err.proves_invalid());
    }

    #[test]
    fn top_up_past_u64_is_not_a_proof() {
        // The queued amount and the balance come from our own state.
        let mut state = state();
        *state.balances.get_mut(2).unwrap() = u64::MAX;
        queue(&mut state, &[deposit(key_of(2), ETH, 0)]);
        let err = run(&mut state, &ScriptedBackend::new([])).unwrap_err();
        assert_eq!(
            err,
            StfError::StateArithmetic {
                what: "deposit balance"
            }
        );
        assert!(!err.proves_invalid());
    }
}
