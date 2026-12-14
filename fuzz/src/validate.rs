//! The gossip-validation step of `data_column_sidecar`: each Gloas sidecar that decodes, from a
//! gossip message or from a response chunk, goes through `validate_data_column_sidecar_gossip`
//! and `validate_data_column_sidecar_response` (`gloas/p2p-interface.md` L1297-1349).
//!
//! The root of a sidecar comes from the input, so a fixed store would not know it. Here the store
//! is made for the sidecar: [`SCENARIOS`] has a store in which each check outside the sidecar
//! passes, and stores and clocks in which one of them fails. The faults of the sidecar itself
//! (index, counts, subnet) come from the input. The invariants:
//!
//! - the verdict is the one of [`expected`], the checks of the spec written out here on their own,
//!   in spec order;
//! - a set that the functions give has the commitments of the block, and the cells, the proofs and
//!   the index of the sidecar, and at least one cell;
//! - an invalid proof and no KZG verdict leave `Seen` empty, and a valid one is ACCEPT once: a
//!   second pending copy and a later copy are IGNORE;
//! - the response function gives the verdict of the content, whatever the gossip checks say.

use crate::E;
use consensus_types::gloas::{
    BeaconBlock, BeaconBlockHeader, BeaconState, BuilderPendingPayment, Checkpoint,
    DataColumnSidecar, Eth1Data, Fork, SyncCommittee,
};
use consensus_types::primitives::Root;
use consensus_types::EthSpec;
use gossip_validation::{
    validate_data_column_sidecar_gossip, validate_data_column_sidecar_response, Failure,
    IgnoreReason, KzgProofSet, RejectReason, Seen, StoreView, Verdict,
};
use p2p_wire::testkit;
use ssz::{BitVector, Decode};
use ssz_types::typenum::Unsigned;
use ssz_types::FixedVector;
use state_transition::BackendError;
use std::num::NonZeroU64;
use std::sync::OnceLock;

/// The genesis time of the stores. Not 0, so that slot 0 can be in the future too.
const GENESIS_MS: u64 = 1_000;
const SLOT_MS: u64 = 12_000;
/// `MAXIMUM_GOSSIP_CLOCK_DISPARITY`.
const DISPARITY_MS: u64 = 500;

/// What the store has of the block of the sidecar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    No,
    Failed,
    Valid,
}

/// A store and a clock for a sidecar.
#[derive(Debug, Clone, Copy)]
struct Scenario {
    known: Known,
    /// The block is of the slot after the one of the sidecar.
    other_slot: bool,
    /// The number of commitments for a number of cells.
    commitments: fn(usize) -> usize,
    /// The block is of the finalized slot or an earlier one.
    finalized: bool,
    /// The time is 1 ms before the sidecar can pass, not the first time at which it can.
    early: bool,
}

const GOOD: Scenario = Scenario {
    known: Known::Valid,
    other_slot: false,
    commitments: |cells| cells,
    finalized: false,
    early: false,
};

/// [`GOOD`], then each store or clock with one fault, then one with each fault.
const SCENARIOS: [Scenario; 9] = [
    GOOD,
    Scenario { known: Known::No, ..GOOD },
    Scenario { known: Known::Failed, ..GOOD },
    Scenario { other_slot: true, ..GOOD },
    Scenario { commitments: |cells| cells + 1, ..GOOD },
    Scenario { commitments: |_| 0, ..GOOD },
    Scenario { finalized: true, ..GOOD },
    Scenario { early: true, ..GOOD },
    Scenario {
        known: Known::Failed,
        other_slot: true,
        commitments: |_| 0,
        finalized: true,
        early: true,
    },
];

/// The store of a [`Scenario`].
struct View {
    root: Root,
    known: Known,
    block: BeaconBlock<E>,
    finalized: Checkpoint,
}

impl View {
    fn new(scenario: &Scenario, sidecar: &DataColumnSidecar<E>) -> Self {
        let mut block = empty_block().clone();
        block.slot = sidecar.slot.wrapping_add(u64::from(scenario.other_slot));
        let commitments: Vec<_> =
            (0..(scenario.commitments)(sidecar.column.len())).map(|row| [row as u8; 48]).collect();
        block.body.signed_execution_payload_bid.message.blob_kzg_commitments =
            commitments.try_into().expect("as many as a few cells");
        let epoch = match scenario.finalized {
            true => (sidecar.slot / E::slots_per_epoch()).saturating_add(1),
            false => 0,
        };
        Self {
            root: sidecar.beacon_block_root,
            known: scenario.known,
            block,
            finalized: Checkpoint { epoch, root: Root::ZERO },
        }
    }
}

impl StoreView<E> for View {
    fn block(&self, root: Root) -> Option<&BeaconBlock<E>> {
        (root == self.root && self.known != Known::No).then_some(&self.block)
    }

    fn block_state(&self, root: Root) -> Option<&BeaconState<E>> {
        (root == self.root && self.known == Known::Valid).then(empty_state)
    }

    fn finalized_checkpoint(&self) -> &Checkpoint {
        &self.finalized
    }

    fn genesis_time_ms(&self) -> u64 {
        GENESIS_MS
    }

    fn slot_duration_ms(&self) -> NonZeroU64 {
        NonZeroU64::new(SLOT_MS).expect("not 0")
    }

    fn head_state(&self) -> Option<&BeaconState<E>> {
        panic!("no check of a column reads the head state")
    }

    fn time_ms(&self) -> u64 {
        panic!("the time is a parameter")
    }

    fn is_payload_verified(&self, _: Root) -> bool {
        panic!("no check of a column reads the payload")
    }
}

fn empty_block() -> &'static BeaconBlock<E> {
    static BLOCK: OnceLock<BeaconBlock<E>> = OnceLock::new();
    BLOCK.get_or_init(|| testkit::gloas_block::<E>(0).message)
}

/// Checks `sidecar`, which came on the subnet `arrived` (`None`: in a response), in each
/// scenario.
pub(crate) fn check(sidecar: &DataColumnSidecar<E>, arrived: Option<u64>) {
    let own = sidecar.index % 128;
    for scenario in &SCENARIOS {
        check_in(scenario, sidecar, own);
    }
    if let Some(subnet) = arrived.filter(|&subnet| subnet != own) {
        check_in(&GOOD, sidecar, subnet);
    }
}

/// The first time in ms at which `sidecar` is not from the future, or 1 ms before it.
fn time(scenario: &Scenario, sidecar: &DataColumnSidecar<E>) -> u64 {
    let start = u128::from(GENESIS_MS) + u128::from(sidecar.slot) * u128::from(SLOT_MS);
    let first = start - u128::from(DISPARITY_MS);
    u64::try_from(first - u128::from(scenario.early)).unwrap_or(u64::MAX)
}

fn check_in(scenario: &Scenario, sidecar: &DataColumnSidecar<E>, subnet: u64) {
    let view = View::new(scenario, sidecar);
    let now = time(scenario, sidecar);
    let mut seen = Seen::default();
    let checked = validate_data_column_sidecar_gossip(&seen, &view, sidecar, now, subnet);
    let want = expected(&view, sidecar, now, subnet);
    assert_eq!(checked.as_ref().map(|_| ()).map_err(Clone::clone), want, "{scenario:?}");

    let response = validate_data_column_sidecar_response(&view, sidecar);
    let content = expected_content(&view, sidecar);
    assert_eq!(
        response.as_ref().map(|_| ()).map_err(Clone::clone),
        content,
        "the response of {scenario:?}"
    );
    if let Ok(set) = &response {
        check_set(set, &view, sidecar);
    }
    let Ok(pending) = checked else {
        return;
    };
    assert_eq!(response.as_ref(), Ok(&pending.kzg_set));

    let key = pending.seen_key;
    let invalid = seen.resolve(key.clone(), Ok(false));
    assert_eq!(invalid, Verdict::Reject(RejectReason::InvalidKzgProofs));
    let none = seen.resolve(key.clone(), Err(BackendError(String::new())));
    assert_eq!(none, Verdict::Ignore(IgnoreReason::NoKzgVerdict));
    assert_eq!(seen, Seen::default(), "only a valid proof marks a column");
    assert_eq!(seen.resolve(key.clone(), Ok(true)), Verdict::Accept);
    let duplicate = Failure::Ignore(IgnoreReason::DataColumnSidecarAlreadySeen {
        block_root: sidecar.beacon_block_root,
        index: sidecar.index,
    });
    assert_eq!(seen.resolve(key, Ok(true)), duplicate.clone().into());
    let again = validate_data_column_sidecar_gossip(&seen, &view, sidecar, now, subnet);
    assert_eq!(again.map(|_| ()), Err(duplicate));
    assert_eq!(seen.data_column_sidecar_block_count(), 1);
}

fn check_set(set: &KzgProofSet<'_, E>, view: &View, sidecar: &DataColumnSidecar<E>) {
    let bid = &view.block.body.signed_execution_payload_bid.message;
    let rows: Vec<_> = set.rows().collect();
    assert!(!rows.is_empty(), "an empty batch is valid without a check");
    assert_eq!(rows.len(), sidecar.column.len());
    assert_eq!(rows.len(), sidecar.kzg_proofs.len());
    assert_eq!(rows.len(), bid.blob_kzg_commitments.len());
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.commitment, &bid.blob_kzg_commitments[i]);
        assert_eq!(row.cell_index, sidecar.index);
        assert!(row.cell == &sidecar.column[i][..]);
        assert_eq!(row.proof, &sidecar.kzg_proofs[i]);
    }
}

/// The verdict of the gossip function for an empty `Seen`, `Ok` for a pending one.
fn expected(
    view: &View,
    sidecar: &DataColumnSidecar<E>,
    now: u64,
    subnet_id: u64,
) -> Result<(), Failure> {
    let slot = sidecar.slot;
    let own = sidecar.index % 128;
    if subnet_id != own {
        return Err(Failure::Reject(RejectReason::WrongSubnet { subnet_id, expected: own }));
    }
    let start = u128::from(GENESIS_MS) + u128::from(slot) * u128::from(SLOT_MS);
    if u128::from(now) + u128::from(DISPARITY_MS) < start {
        return Err(Failure::Ignore(IgnoreReason::FutureSlot(slot)));
    }
    expected_content(view, sidecar)?;
    let finalized = view.finalized.epoch.saturating_mul(E::slots_per_epoch());
    if slot <= finalized {
        return Err(Failure::Ignore(IgnoreReason::BeforeSeenFloor {
            slot,
            floor: finalized.saturating_add(1),
        }));
    }
    Ok(())
}

/// The verdict of the response function.
fn expected_content(view: &View, sidecar: &DataColumnSidecar<E>) -> Result<(), Failure> {
    let root = sidecar.beacon_block_root;
    let bid = &view.block.body.signed_execution_payload_bid.message;
    let commitments = bid.blob_kzg_commitments.len();
    let (cells, proofs) = (sidecar.column.len(), sidecar.kzg_proofs.len());
    let reason = match view.known {
        Known::No => return Err(Failure::Ignore(IgnoreReason::UnknownBlock(root))),
        Known::Failed => RejectReason::BlockNotValid(root),
        Known::Valid if view.block.slot != sidecar.slot => {
            RejectReason::ColumnSlotMismatch { block: view.block.slot, sidecar: sidecar.slot }
        }
        Known::Valid if sidecar.index > 127 => RejectReason::ColumnIndexOutOfRange(sidecar.index),
        Known::Valid if cells == 0 => RejectReason::EmptyColumn,
        Known::Valid if cells != commitments => {
            RejectReason::ColumnLengthMismatch { cells, commitments }
        }
        Known::Valid if cells != proofs => RejectReason::KzgProofsLengthMismatch { cells, proofs },
        Known::Valid => return Ok(()),
    };
    Err(Failure::Reject(reason))
}

/// A state of zeros: the checks read only that the store has one. Built here, because
/// `state_transition::testing` is for dev-dependencies and its feature would change the build of
/// each target.
fn empty_state() -> &'static BeaconState<E> {
    static STATE: OnceLock<BeaconState<E>> = OnceLock::new();
    STATE.get_or_init(|| {
        let checkpoint = || Checkpoint { epoch: 0, root: Root::ZERO };
        let sync_committee = || SyncCommittee {
            pubkeys: FixedVector::from_elem([0; 48]),
            aggregate_pubkey: [0; 48],
        };
        let payments = vec![
            0;
            <BuilderPendingPayment as Decode>::ssz_fixed_len()
                * <E as EthSpec>::BuilderPendingPaymentsLength::to_usize()
        ];
        BeaconState {
            genesis_time: 0,
            genesis_validators_root: Root::ZERO,
            slot: 0,
            fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
            latest_block_header: BeaconBlockHeader {
                slot: 0,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body_root: Root::ZERO,
            },
            block_roots: Default::default(),
            state_roots: Default::default(),
            historical_roots: Default::default(),
            eth1_data: Eth1Data {
                deposit_root: Root::ZERO,
                deposit_count: 0,
                block_hash: Root::ZERO,
            },
            eth1_data_votes: Default::default(),
            eth1_deposit_index: 0,
            validators: Default::default(),
            balances: Default::default(),
            randao_mixes: Default::default(),
            slashings: Default::default(),
            previous_epoch_participation: Default::default(),
            current_epoch_participation: Default::default(),
            justification_bits: BitVector::new(),
            previous_justified_checkpoint: checkpoint(),
            current_justified_checkpoint: checkpoint(),
            finalized_checkpoint: checkpoint(),
            inactivity_scores: Default::default(),
            current_sync_committee: sync_committee(),
            next_sync_committee: sync_committee(),
            latest_block_hash: Root::ZERO,
            next_withdrawal_index: 0,
            next_withdrawal_validator_index: 0,
            historical_summaries: Default::default(),
            deposit_requests_start_index: 0,
            deposit_balance_to_consume: 0,
            exit_balance_to_consume: 0,
            earliest_exit_epoch: 0,
            consolidation_balance_to_consume: 0,
            earliest_consolidation_epoch: 0,
            pending_deposits: Default::default(),
            pending_partial_withdrawals: Default::default(),
            pending_consolidations: Default::default(),
            proposer_lookahead: Default::default(),
            builders: Default::default(),
            next_withdrawal_builder_index: 0,
            execution_payload_availability: BitVector::new(),
            builder_pending_payments: Decode::from_ssz_bytes(&payments).expect("payments of 0"),
            builder_pending_withdrawals: Default::default(),
            latest_execution_payload_bid: empty_block()
                .body
                .signed_execution_payload_bid
                .message
                .clone(),
            payload_expected_withdrawals: Default::default(),
            ptc_window: Default::default(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A well-formed sidecar passes in [`GOOD`], and each other scenario gives its own fault.
    #[test]
    fn the_scenarios_reach_each_fault_outside_the_sidecar() {
        let sidecar = testkit::gloas_sidecar::<E>(100, 5);
        check(&sidecar, Some(6));
        let outcomes = SCENARIOS.map(|scenario| {
            let view = View::new(&scenario, &sidecar);
            expected(&view, &sidecar, time(&scenario, &sidecar), 5)
        });
        let root = sidecar.beacon_block_root;
        let ignore = |reason| Err(Failure::Ignore(reason));
        let reject = |reason| Err(Failure::Reject(reason));
        let length = |commitments| RejectReason::ColumnLengthMismatch { cells: 1, commitments };
        let want = [
            Ok(()),
            ignore(IgnoreReason::UnknownBlock(root)),
            reject(RejectReason::BlockNotValid(root)),
            reject(RejectReason::ColumnSlotMismatch { block: 101, sidecar: 100 }),
            reject(length(2)),
            reject(length(0)),
            ignore(IgnoreReason::BeforeSeenFloor { slot: 100, floor: 129 }),
            ignore(IgnoreReason::FutureSlot(100)),
            ignore(IgnoreReason::FutureSlot(100)),
        ];
        assert_eq!(outcomes, want);
    }
}
