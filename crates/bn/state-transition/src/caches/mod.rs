//! Shuffling and the selections built on it: beacon committees ([`committee`]), proposers
//! ([`proposer`]) and the payload timeliness committee ([`ptc`]).
//!
//! [`committee::CommitteeCache`] shuffles the whole active set once per `(epoch, seed)`; the
//! per-index [`committee::compute_shuffled_index`] stays the reference oracle.

pub mod committee;
mod kept;
#[cfg(test)]
pub(crate) mod literal;
pub mod proposer;
pub mod ptc;

#[cfg(test)]
pub use committee::get_beacon_committee;
pub use committee::{
    compute_committee, compute_shuffled_index, compute_shuffled_permutation, same_active_set,
    slot_committee_members, CommitteeCache,
};
pub use kept::{TransitionCaches, MAX_KEPT_COMMITTEES};
pub(crate) use proposer::beacon_proposers_of;
pub use proposer::{
    compute_proposer_indices, get_beacon_proposer_index, get_beacon_proposer_indices,
    initialize_proposer_lookahead,
};
#[cfg(test)]
pub use ptc::compute_ptc;
pub use ptc::{compute_ptc_with, get_ptc, initialize_ptc_window};
pub(crate) use ptc::{compute_ptcs, effective_balance_of};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accessors::{
        get_active_validator_indices, get_committee_count_per_slot, get_current_epoch, get_seed,
        hash, is_active_validator, TotalActiveBalanceCache,
    };
    use crate::mutators::{initiate_validator_exit, slash_validator};
    use crate::per_slot::process_slots_with;
    use crate::preset::COMPOUNDING_WITHDRAWAL_PREFIX;
    use crate::testing::{
        bls_context, genesis_state, genesis_state_with_mix, refresh_lookahead, ContractBackend,
    };
    use consensus_types::common::PendingDeposit;
    use consensus_types::gloas::BeaconState;
    use consensus_types::primitives::{Bytes32, Epoch, Gwei};
    use consensus_types::signing::DOMAIN_BEACON_PROPOSER;
    use consensus_types::{EthSpec, Minimal};
    use proptest::prelude::*;
    use ssz_types::typenum::Unsigned;
    use std::collections::BTreeSet;

    const ETH: Gwei = 1_000_000_000;

    /// A minimal genesis registry: balances of 1 to 2048 ETH, some validators slashed (never
    /// all), a random RANDAO mix and a start epoch.
    fn registry() -> impl Strategy<Value = (Vec<(Gwei, bool)>, [u8; 32], u64)> {
        (
            prop::collection::vec((1..=2048u64, prop::bool::weighted(0.2)), 16..=160),
            any::<[u8; 32]>(),
            0..4u64,
        )
            .prop_map(|(mut validators, mix, epoch)| {
                validators[0].1 = false;
                let validators = validators.into_iter().map(|(b, s)| (b * ETH, s)).collect();
                (validators, mix, epoch)
            })
    }

    fn state_at(validators: &[(Gwei, bool)], mix: [u8; 32], epoch: u64) -> BeaconState<Minimal> {
        let balances: Vec<Gwei> = validators.iter().map(|(b, _)| *b).collect();
        let mut state = genesis_state_with_mix::<Minimal>(&balances, Bytes32::from(mix));
        for (i, (_, slashed)) in validators.iter().enumerate() {
            state.validators.get_mut(i).unwrap().slashed = *slashed;
        }
        state.slot = Minimal::start_slot_at_epoch(epoch);
        refresh_lookahead(&mut state);
        state
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        #[test]
        fn ptc_and_proposers((validators, mix, start_epoch) in registry()) {
            let spe = Minimal::slots_per_epoch();
            let mut state = state_at(&validators, mix, start_epoch);

            // The PTC of every slot in the window: PTC_SIZE members, each in a beacon
            // committee of that slot, equal to a fresh `compute_ptc`.
            for epoch in start_epoch..=start_epoch + 1 {
                let committees = get_committee_count_per_slot(&state, epoch);
                for slot in Minimal::start_slot_at_epoch(epoch)..Minimal::start_slot_at_epoch(epoch + 1) {
                    let ptc = get_ptc(&state, slot).unwrap();
                    prop_assert_eq!(ptc.len(), <Minimal as EthSpec>::PtcSize::to_usize());
                    let members: BTreeSet<u64> = (0..committees)
                        .flat_map(|c| get_beacon_committee(&state, slot, c).unwrap())
                        .collect();
                    for member in ptc.iter() {
                        prop_assert!(members.contains(member), "slot {} member {}", slot, member);
                    }
                    prop_assert_eq!(ptc.to_vec(), compute_ptc(&state, slot).unwrap());
                }
            }

            // Over 3 epochs, the lookahead read gives what `compute_proposer_indices` draws for
            // the slot, and the next-epoch half of one lookahead is the next epoch's first half.
            let mut previous: Option<Vec<u64>> = None;
            for epoch in start_epoch..start_epoch + 3 {
                state.slot = Minimal::start_slot_at_epoch(epoch);
                refresh_lookahead(&mut state);
                let lookahead = state.proposer_lookahead.to_vec();
                if let Some(previous) = previous {
                    prop_assert_eq!(&previous[spe as usize..], &lookahead[..spe as usize]);
                }
                let candidates: Vec<u64> = get_active_validator_indices(&state, epoch)
                    .into_iter()
                    .filter(|&i| !validators[i as usize].1)
                    .collect();
                let seed = get_seed(&state, epoch, DOMAIN_BEACON_PROPOSER).unwrap();
                let drawn = compute_proposer_indices(&state, epoch, &seed, &candidates).unwrap();
                prop_assert_eq!(drawn.len() as u64, spe);
                for (i, want) in drawn.iter().enumerate() {
                    state.slot = Minimal::start_slot_at_epoch(epoch) + i as u64;
                    prop_assert_eq!(get_beacon_proposer_index(&state).unwrap(), *want);
                    prop_assert!(!validators[*want as usize].1, "slashed proposer {}", want);
                }
                previous = Some(lookahead);
            }
        }
    }

    /// The slots of `epoch`.
    fn slots(epoch: Epoch) -> std::ops::Range<u64> {
        Minimal::start_slot_at_epoch(epoch)..Minimal::start_slot_at_epoch(epoch + 1)
    }

    /// A number below `end`, fixed by `epoch` and `salt`.
    fn pick(epoch: Epoch, salt: u8, end: usize) -> usize {
        let hash = hash(&[&epoch.to_le_bytes(), &[salt]]);
        usize::from(u16::from_le_bytes([hash[0], hash[1]])) % end
    }

    /// What the blocks of an epoch do to the registry and the RANDAO mix: an attester slashing, an
    /// exit, a deposit of a new key, and a balance that changes the effective balance, also to one
    /// of an ejection. Each validator votes, so that finality goes on and new validators activate.
    fn blocks_of(state: &mut BeaconState<Minimal>, epoch: Epoch) {
        let len = state.validators.len();
        let mix = Bytes32::from(hash(&[&epoch.to_le_bytes()]));
        *state.randao_mixes.get_mut(epoch as usize % 64).unwrap() = mix;
        for index in 0..len {
            *state.previous_epoch_participation.get_mut(index).unwrap() = 0b111;
            *state.current_epoch_participation.get_mut(index).unwrap() = 0b111;
        }
        let mut totals = TotalActiveBalanceCache::default();
        let (slashed, exits) = (pick(epoch, 0, len), pick(epoch, 1, len));
        let validator = state.validators.get(slashed).unwrap();
        if epoch % 3 == 1 && is_active_validator(validator, epoch) && !validator.slashed {
            slash_validator(state, slashed as u64, None, &mut totals).unwrap();
        }
        if epoch % 4 == 1 {
            initiate_validator_exit(state, exits as u64, &mut totals).unwrap();
        }
        *state.balances.get_mut(pick(epoch, 2, len)).unwrap() = (pick(epoch, 3, 90) as u64) * ETH;
        let mut withdrawal_credentials = Bytes32::ZERO;
        withdrawal_credentials[0] = COMPOUNDING_WITHDRAWAL_PREFIX;
        let deposit = PendingDeposit {
            pubkey: [0x80 + epoch as u8; 48],
            withdrawal_credentials,
            amount: (32 + pick(epoch, 4, 600) as u64) * ETH,
            signature: [0x44; 96],
            slot: state.slot,
        };
        state.pending_deposits.push(deposit).unwrap();
    }

    /// 64 epochs from genesis through `process_slots`, each with a changed registry but for each
    /// seventh, which has no block. At each epoch, the proposer lookahead and the PTC window of the
    /// state, and the committees of the previous, the current and the next epoch, are those of the
    /// spec text ([`literal`]). The state and the committees come from one set of kept caches, which
    /// shuffles each epoch one time, also if deposits add validators.
    #[test]
    fn differential() {
        let backend = ContractBackend::new([]);
        let bls = bls_context(&backend);
        let balances: Vec<Gwei> = (0..128).map(|i| (17 + i % 40) * ETH).collect();
        let mut state = genesis_state::<Minimal>(&balances);
        let ptcs = |state: &_, epoch| -> Vec<Vec<u64>> {
            slots(epoch).map(|slot| literal::ptc(state, slot)).collect()
        };
        let spe = Minimal::slots_per_epoch() as usize;
        let mut proposers = [0, 1].map(|e| literal::proposers(&state, e)).concat();
        let size = <Minimal as EthSpec>::PtcSize::to_usize();
        let no_ptcs = vec![vec![0; size]; spe];
        let mut window = [no_ptcs, ptcs(&state, 0), ptcs(&state, 1)].concat();
        let mut registries = BTreeSet::new();
        let mut kept = TransitionCaches::default();
        let mut above_32_eth = 0;
        for epoch in 0..=64 {
            assert_eq!(get_current_epoch(&state), epoch);
            assert_eq!(state.proposer_lookahead.to_vec(), proposers, "{epoch}");
            let got: Vec<_> = state.ptc_window.iter().map(|ptc| ptc.to_vec()).collect();
            assert_eq!(got, window, "epoch {epoch}");
            for epoch in epoch.saturating_sub(1)..=epoch + 1 {
                let cache = kept.committees(&state, epoch).unwrap();
                for slot in slots(epoch) {
                    for index in 0..get_committee_count_per_slot(&state, epoch) {
                        let want = literal::committee(&state, slot, index);
                        assert_eq!(
                            cache.committee(slot, index),
                            Ok(&want[..]),
                            "{slot} {index}"
                        );
                    }
                }
            }
            let active = get_active_validator_indices(&state, epoch);
            let balance = |i: &u64| state.validators.get(*i as usize).unwrap().effective_balance;
            above_32_eth += active.iter().filter(|i| balance(i) > 32 * ETH).count();
            registries.insert(active.iter().map(|i| (*i, balance(i))).collect::<Vec<_>>());

            let block = slots(epoch).start + pick(epoch, 5, spe) as u64;
            if epoch % 7 != 6 {
                if block > state.slot {
                    process_slots_with(&mut state, block, &bls, &mut kept).unwrap();
                }
                blocks_of(&mut state, epoch);
            }
            process_slots_with(&mut state, slots(epoch + 1).start, &bls, &mut kept).unwrap();
            proposers.drain(..spe);
            proposers.extend(literal::proposers(&state, epoch + 2));
            window.drain(..spe);
            window.extend(ptcs(&state, epoch + 2));
        }
        // Epochs 0 to 66: the start of epoch 65 was the last one.
        assert_eq!(kept.shuffles(), 67);
        let count = |f: fn(&consensus_types::common::Validator) -> bool| {
            state.validators.iter().filter(|v| f(v)).count()
        };
        let counts = [
            registries.len(),
            above_32_eth,
            state.validators.len(),
            count(|v| v.slashed),
            count(|v| v.exit_epoch < 64 && !v.slashed),
            count(|v| (1..=64).contains(&v.activation_epoch)),
        ];
        let least = [50, 1_000, 150, 10, 20, 20];
        assert!(
            counts.iter().zip(least).all(|(n, least)| *n >= least),
            "{counts:?}"
        );
    }
}
