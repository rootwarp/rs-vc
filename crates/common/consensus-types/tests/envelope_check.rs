//! `SignedExecutionPayloadEnvelope::check_ssz` gives the same answer as the decoder.

mod common;

use consensus_types::common::{
    ConsolidationRequest, DepositRequest, Withdrawal, WithdrawalRequest,
};
use consensus_types::gloas::{
    BuilderDepositRequest, BuilderExitRequest, ExecutionPayloadEnvelope, ExecutionRequests,
    SignedExecutionPayloadEnvelope,
};
use consensus_types::{EthSpec, Mainnet, Minimal};
use ssz::{Decode, Encode};
use ssz_types::typenum::Unsigned;

/// `n` items of `T` from its SSZ: any bytes of the right length are such an item.
fn items<T: Decode>(n: usize) -> Vec<T> {
    let bytes = vec![3; <T as Decode>::ssz_fixed_len()];
    (0..n).map(|_| T::from_ssz_bytes(&bytes).unwrap()).collect()
}

/// An envelope with `n` items in each list. The transactions have 0, 3, 6... bytes, so an
/// offset that is 4 too large can be past the next one and still inside the list.
fn envelope<E: EthSpec>(n: usize) -> SignedExecutionPayloadEnvelope<E> {
    let mut payload = common::gloas_execution_payload::<E>();
    let transactions: Vec<_> = (0..n).map(|i| vec![9; 3 * i].try_into().unwrap()).collect();
    payload.transactions = transactions.try_into().unwrap();
    payload.withdrawals = items::<Withdrawal>(n).try_into().unwrap();
    payload.block_access_list = vec![5; n].try_into().unwrap();
    payload.extra_data = vec![6; n].try_into().unwrap();
    payload.slot_number = 77;
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload,
            execution_requests: ExecutionRequests {
                deposits: items::<DepositRequest>(n).try_into().unwrap(),
                withdrawals: items::<WithdrawalRequest>(n.min(2)).try_into().unwrap(),
                consolidations: items::<ConsolidationRequest>(n.min(1)).try_into().unwrap(),
                builder_deposits: items::<BuilderDepositRequest>(n).try_into().unwrap(),
                builder_exits: items::<BuilderExitRequest>(n.min(2)).try_into().unwrap(),
            },
            builder_index: 4,
            beacon_block_root: common::root(2),
            parent_beacon_block_root: common::root(3),
        },
        signature: common::SIG,
    }
}

/// Asserts that the check and the decoder agree on `bytes`. Returns whether they accept them.
#[track_caller]
fn agree<E: EthSpec>(bytes: &[u8], what: &str) -> bool {
    let decoded = SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(bytes);
    let checked = SignedExecutionPayloadEnvelope::<E>::check_ssz(bytes);
    match (&decoded, &checked) {
        (Ok(envelope), Ok(key)) => {
            assert_eq!(key.beacon_block_root, envelope.message.beacon_block_root, "{what}");
            assert_eq!(key.slot, envelope.message.payload.slot_number, "{what}");
        }
        (Err(_), Err(_)) => {}
        _ => panic!("{what}: decoded {:?}, checked {checked:?}", decoded.is_ok()),
    }
    checked.is_ok()
}

#[test]
fn the_check_accepts_what_decodes() {
    for n in 0..5 {
        assert!(agree::<Minimal>(&envelope::<Minimal>(n.min(4)).as_ssz_bytes(), "minimal"));
        assert!(agree::<Mainnet>(&envelope::<Mainnet>(n).as_ssz_bytes(), "mainnet"));
    }
}

/// Each length, and each little-endian word set to near and far values. So each offset points
/// before, after and inside its neighbours, and each list gets a broken length.
#[test]
fn the_check_and_the_decoder_refuse_the_same_bytes() {
    let mut counts = [0; 2];
    for n in [0, 1, 3] {
        let good = envelope::<Minimal>(n).as_ssz_bytes();
        for len in 0..good.len() {
            counts[usize::from(agree::<Minimal>(&good[..len], &format!("{n}: {len} bytes")))] += 1;
        }
        for extra in [1, 4, 44, 1000] {
            let long = [good.clone(), vec![0; extra]].concat();
            counts[usize::from(agree::<Minimal>(&long, &format!("{n}: {extra} more")))] += 1;
        }
        for at in 0..good.len() - 3 {
            let word = u32::from_le_bytes(good[at..at + 4].try_into().unwrap());
            let near = [-44, -4, -1, 1, 4, 44].map(|by| word.wrapping_add_signed(by));
            for value in near.into_iter().chain([0, good.len() as u32, u32::MAX]) {
                let mut bad = good.clone();
                bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
                counts[usize::from(agree::<Minimal>(&bad, &format!("{n}: {value} at {at}")))] += 1;
            }
        }
    }
    let [refused, accepted] = counts;
    assert!(accepted > 1000 && refused > 1000, "{accepted} accepted, {refused} refused");
}

/// `fixed`, then `lists` with their offsets put in at the places `at` of `fixed`.
fn container(mut fixed: Vec<u8>, at: &[usize], lists: &[Vec<u8>]) -> Vec<u8> {
    let mut end = fixed.len();
    for (at, list) in at.iter().zip(lists) {
        fixed[*at..at + 4].copy_from_slice(&(end as u32).to_le_bytes());
        end += list.len();
    }
    fixed.extend(lists.concat());
    fixed
}

/// The SSZ of an envelope of zeros whose lists have these numbers of items. The typed lists do not
/// take too many items, so this puts the bytes together.
fn with_lists(extra_data: usize, withdrawals: usize, requests: [usize; 4]) -> Vec<u8> {
    fn zeros<T: Decode>(n: usize) -> Vec<u8> {
        vec![0; n * <T as Decode>::ssz_fixed_len()]
    }
    let lists = [vec![0; extra_data], Vec::new(), zeros::<Withdrawal>(withdrawals), Vec::new()];
    // The offsets of extra_data, transactions, withdrawals and block_access_list.
    let payload = container(vec![0; 540], &[436, 504, 508, 528], &lists);
    let lists = [
        Vec::new(),
        zeros::<WithdrawalRequest>(requests[0]),
        zeros::<ConsolidationRequest>(requests[1]),
        zeros::<BuilderDepositRequest>(requests[2]),
        zeros::<BuilderExitRequest>(requests[3]),
    ];
    let requests = container(vec![0; 20], &[0, 4, 8, 12, 16], &lists);
    let message = container(vec![0; 80], &[0, 4], &[payload, requests]);
    container(vec![0; 100], &[0], &[message])
}

/// Each list at its limit and one item past it.
#[test]
fn the_check_has_the_limits_of_the_decoder() {
    type P = Minimal;
    let extra = <P as EthSpec>::MaxExtraDataBytes::to_usize();
    let withdrawals = <P as EthSpec>::MaxWithdrawalsPerPayload::to_usize();
    let requests = [
        <P as EthSpec>::MaxWithdrawalRequestsPerPayload::to_usize(),
        <P as EthSpec>::MaxConsolidationRequestsPerPayload::to_usize(),
        <P as EthSpec>::MaxBuilderDepositRequestsPerPayload::to_usize(),
        <P as EthSpec>::MaxBuilderExitRequestsPerPayload::to_usize(),
    ];
    assert!(agree::<P>(&with_lists(extra, withdrawals, requests), "each list at its limit"));
    assert!(!agree::<P>(&with_lists(extra + 1, withdrawals, requests), "extra data"));
    assert!(!agree::<P>(&with_lists(extra, withdrawals + 1, requests), "withdrawals"));
    for list in 0..4 {
        let mut past = requests;
        past[list] += 1;
        assert!(!agree::<P>(&with_lists(extra, withdrawals, past), &format!("requests {list}")));
    }
}
