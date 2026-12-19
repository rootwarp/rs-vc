//! The hooks of `on_execution_payload_envelope` in an envelope import of the chain core
//! ([`EnvelopeHooks`]): the core's data availability check, and the envelope signature to
//! cl-verify. The newPayload call does not run in the handler. The engine hook notes whether a
//! call that starts now can still reach the EL before the next slot start, and refuses the
//! import, so the store does not change. The core starts the call off its thread, and when the
//! verdict comes back, [`record`] puts it into the core's [`ExecutionStatuses`] and says what it
//! permits.

use crate::engine::verdict::{ElVerdict, ExecutionStatuses};
use crate::import::block::verify_sets;
use crate::verify::client::BlsOutcome;
use consensus_types::gloas::BeaconState;
use consensus_types::primitives::{Hash32, Root};
use ethswarm_proto::verify::BlsSet;
use fork_choice::{
    DataAvailability, DataAvailabilityCheck, ExecutionEngine, NewPayloadRequestRef, PayloadImport,
    SignatureVerifier,
};
use state_transition::{BackendError, Preset, SignatureSet};
use std::cell::Cell;

/// The hooks of one envelope import.
pub(super) struct EnvelopeHooks<'a> {
    /// One VerifyBls call, with the deadline of the import.
    pub(super) verdict: &'a dyn Fn(Vec<BlsSet>) -> BlsOutcome,
    /// Gossip has a VALID signature for this envelope, so there is no VerifyBls call.
    pub(super) preverified: bool,
    pub(super) data: &'a dyn DataAvailabilityCheck,
    /// `true` if a newPayload call that starts now can reach the EL before the next slot start.
    pub(super) in_time: &'a dyn Fn() -> bool,
    /// Set once the handler asks the engine, after each check before it passed: `Some(true)` if
    /// the call can be sent in time.
    pub(super) send: Cell<Option<bool>>,
}

impl DataAvailabilityCheck for EnvelopeHooks<'_> {
    fn is_data_available(&self, beacon_block_root: Root) -> DataAvailability {
        self.data.is_data_available(beacon_block_root)
    }
}

impl<E: Preset> SignatureVerifier<E> for EnvelopeHooks<'_> {
    fn verify_signature_sets(
        &self,
        state: &BeaconState<E>,
        sets: &[SignatureSet],
    ) -> Result<bool, BackendError> {
        verify_sets(state, sets, self.verdict)
    }

    fn is_envelope_signature_verified(&self) -> bool {
        self.preverified
    }
}

impl<E: Preset> ExecutionEngine<E> for EnvelopeHooks<'_> {
    /// Makes no call: notes whether one can be sent in time, and refuses the import. The core
    /// makes the call off its thread, and inserts the payload once [`record`] permits it.
    fn verify_and_notify_new_payload(&self, _: &NewPayloadRequestRef<'_, E>) -> PayloadImport {
        self.send.set(Some((self.in_time)()));
        PayloadImport::Refused
    }
}

/// Records the EL's `verdict` on the payload `hash` on `parent` in `statuses`, the core's table,
/// and says what it permits: nothing if the EL has now contradicted itself or the table does not
/// permit the import ([`ExecutionStatuses::permits_payload_import`]), else a VALID or an
/// optimistic import. A timeout or another answer with no verdict records nothing.
/// `INVALID` with a `null` `latestValidHash` refuses this envelope and records nothing for
/// `hash` ([`ExecutionStatuses::record`]): this payload does not hash to it, and the honest one
/// can.
///
/// It fails closed on its own: once the EL contradicted itself it writes nothing and refuses.
/// Finality can move while the call is out, so an INVALID can come for a payload at or below it:
/// that sets the contradiction and records nothing
/// ([`ExecutionStatuses::contradicts_finality`]).
pub(super) fn record(
    statuses: &mut ExecutionStatuses,
    hash: Hash32,
    parent: Hash32,
    verdict: &ElVerdict,
) -> PayloadImport {
    if statuses.el_contradiction() || statuses.contradicts_finality(&hash, verdict) {
        return PayloadImport::Refused;
    }
    statuses.record(hash, parent, verdict);
    if statuses.el_contradiction() || !statuses.permits_payload_import(&hash, &parent, verdict) {
        PayloadImport::Refused
    } else if *verdict == ElVerdict::Valid {
        PayloadImport::Valid
    } else {
        PayloadImport::Optimistic
    }
}

#[cfg(test)]
mod tests {
    //! [`record`] alone, without the core: it refuses the answer that sets the latch, and each
    //! answer after it.
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::engine::verdict::ExecutionStatus;
    use consensus_types::gloas::{ExecutionPayload, ExecutionRequests};
    use consensus_types::primitives::{Address, B256, U256};
    use consensus_types::Minimal;
    use ssz_types::typenum::Unsigned;
    use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};

    type E = Minimal;

    fn hash(n: u8) -> Hash32 {
        Hash32::repeat_byte(n)
    }

    fn empty<T, N: Unsigned>() -> ProgressiveVariableList<T, N> {
        ProgressiveVariableList::new(vec![]).unwrap()
    }

    /// The payload `hash(1)` on `hash(0)`.
    fn payload() -> ExecutionPayload<E> {
        ExecutionPayload::<E> {
            parent_hash: hash(0),
            fee_recipient: Address::ZERO,
            state_root: B256::ZERO,
            receipts_root: B256::ZERO,
            logs_bloom: FixedVector::from_elem(0),
            prev_randao: B256::ZERO,
            block_number: 1,
            gas_limit: 30_000_000,
            gas_used: 0,
            timestamp: 1,
            extra_data: VariableList::new(vec![]).unwrap(),
            base_fee_per_gas: U256::from(7u64),
            block_hash: hash(1),
            transactions: empty(),
            withdrawals: empty(),
            blob_gas_used: 0,
            excess_blob_gas: 0,
            block_access_list: empty(),
            slot_number: 1,
        }
    }

    /// The engine hook makes no call and refuses the import, so the store does not change. It
    /// notes whether the call can be sent in time, for the core to start it or not.
    #[test]
    fn the_engine_hook_refuses_the_import_and_notes_the_send_by() {
        let payload = payload();
        let requests = ExecutionRequests {
            deposits: empty(),
            withdrawals: empty(),
            consolidations: empty(),
            builder_deposits: empty(),
            builder_exits: empty(),
        };
        let request = NewPayloadRequestRef {
            execution_payload: &payload,
            versioned_hashes: &[],
            parent_beacon_block_root: B256::ZERO,
            execution_requests: &requests,
        };
        let no_signature = |_: Vec<BlsSet>| BlsOutcome::NoVerdict("not asked".into());
        let all = |_: Root| DataAvailability::Available;
        for in_time in [true, false] {
            let send = move || in_time;
            let hooks = EnvelopeHooks {
                verdict: &no_signature,
                preverified: false,
                data: &Data(&all),
                in_time: &send,
                send: Cell::new(None),
            };
            assert_eq!(
                ExecutionEngine::<E>::verify_and_notify_new_payload(&hooks, &request),
                PayloadImport::Refused
            );
            assert_eq!(hooks.send.get(), Some(in_time));
        }
    }

    /// A data availability check from a function.
    struct Data<'a>(&'a dyn Fn(Root) -> DataAvailability);

    impl DataAvailabilityCheck for Data<'_> {
        fn is_data_available(&self, root: Root) -> DataAvailability {
            (self.0)(root)
        }
    }

    /// What [`record`] permits for the payload `hash(n)` on `hash(parent)` when the EL answers
    /// `verdict`, with `statuses` as the core's table.
    fn recorded(
        statuses: &mut ExecutionStatuses,
        n: u8,
        parent: u8,
        verdict: ElVerdict,
    ) -> PayloadImport {
        record(statuses, hash(n), hash(parent), &verdict)
    }

    /// A table whose EL has contradicted itself: it called the INVALID payload `hash(1)` VALID.
    /// The other direction, VALID then INVALID, makes the payload Invalid and does not latch.
    fn contradicted() -> ExecutionStatuses {
        let mut statuses = ExecutionStatuses::new();
        statuses.record(hash(1), hash(0), &ElVerdict::Optimistic);
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(hash(0)),
        };
        statuses.record(hash(1), hash(0), &invalid);
        assert!(!statuses.el_contradiction());
        statuses.record(hash(1), hash(0), &ElVerdict::Valid);
        assert!(statuses.el_contradiction());
        statuses
    }

    /// The latch is set while the newPayload call is out (here, before the record, which the
    /// core's own check would stop). A VALID or SYNCING answer that comes after it is refused,
    /// although the table's gate alone would permit it: the payload and its parent are not
    /// `Invalid`.
    #[test]
    fn a_late_valid_or_syncing_answer_after_the_latch_is_refused() {
        for verdict in [ElVerdict::Valid, ElVerdict::Optimistic] {
            let mut statuses = contradicted();
            assert!(statuses.permits_payload_import(&hash(5), &hash(4), &verdict));
            assert_eq!(
                recorded(&mut statuses, 5, 4, verdict),
                PayloadImport::Refused,
                "{verdict:?}"
            );
            assert!(statuses.el_contradiction());
        }
    }

    /// A late INVALID after the latch is refused too, and the latch stays.
    #[test]
    fn a_late_invalid_answer_after_the_latch_is_refused() {
        let mut statuses = contradicted();
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(hash(4)),
        };
        assert_eq!(
            recorded(&mut statuses, 5, 4, invalid),
            PayloadImport::Refused
        );
        assert!(statuses.el_contradiction());
    }

    /// The EL first answered INVALID for `hash(3)` with the `latestValidHash` `hash(1)`. The walk
    /// up from `hash(3)` stopped at `hash(2)`, which the table did not have, and waits for it. Now
    /// the EL answers VALID for `hash(2)` on `hash(1)`. Recording it applies the waiting walk,
    /// which makes `hash(2)` Invalid: INVALID wins over the VALID just recorded. The import is
    /// refused because the payload is Invalid. This is not an EL contradiction.
    #[test]
    fn a_valid_answer_that_an_invalid_boundary_overrides_is_refused() {
        let mut statuses = ExecutionStatuses::new();
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(hash(1)),
        };
        statuses.record(hash(3), hash(2), &invalid);
        assert!(!statuses.el_contradiction());
        assert_eq!(
            recorded(&mut statuses, 2, 1, ElVerdict::Valid),
            PayloadImport::Refused
        );
        assert!(!statuses.el_contradiction());
        assert_eq!(statuses.status(&hash(2)), Some(ExecutionStatus::Invalid));
        assert!(statuses.invalid_won_alerts() >= 1);
        assert!(!statuses.permits_payload_import(&hash(2), &hash(1), &ElVerdict::Valid));
    }

    /// After the latch, [`record`] alone refuses each answer and writes nothing to the table:
    /// VALID, SYNCING and INVALID alike.
    #[test]
    fn after_the_latch_record_writes_nothing() {
        let invalid = ElVerdict::Invalid {
            latest_valid_hash: Some(hash(4)),
        };
        for verdict in [ElVerdict::Valid, ElVerdict::Optimistic, invalid] {
            let mut statuses = contradicted();
            assert_eq!(
                recorded(&mut statuses, 5, 4, verdict),
                PayloadImport::Refused,
                "{verdict:?}"
            );
            assert_eq!(
                statuses.status(&hash(5)),
                None,
                "{verdict:?}: nothing written"
            );
            assert_eq!(statuses.len(), 1, "{verdict:?}");
            assert!(statuses.el_contradiction());
        }
    }

    /// Finality moves while a newPayload call is out. The table has `2`, `3` on `2` and `4` on
    /// `3`, optimistic, and finality at `4` prunes them: `1` to `4` are at or below finality.
    /// Then the late INVALID of the call comes, with `2` as `latestValidHash`. For the payload
    /// `5` of a fork block on `3`, it says that `3` is invalid; for `3` itself, the payload of a
    /// sibling root, it says so too. Each is an EL contradiction, refused, and no payload at or
    /// below finality becomes `Invalid`. An INVALID for `6` on the finalized payload `4`, with
    /// `4` as `latestValidHash`, is no contradiction.
    #[test]
    fn a_late_invalid_that_reaches_finality_sets_the_latch() {
        let finalized_at_4 = || {
            let mut statuses = ExecutionStatuses::new();
            for (n, parent) in [(2, 1), (3, 2), (4, 3)] {
                statuses.record(hash(n), hash(parent), &ElVerdict::Optimistic);
            }
            assert_eq!(statuses.prune_finalized(&hash(4)), 3);
            statuses
        };
        let invalid = |n| ElVerdict::Invalid {
            latest_valid_hash: Some(hash(n)),
        };
        for (n, parent) in [(5, 3), (3, 2)] {
            let mut statuses = finalized_at_4();
            assert_eq!(
                recorded(&mut statuses, n, parent, invalid(2)),
                PayloadImport::Refused,
                "{n} on {parent}"
            );
            assert!(statuses.el_contradiction(), "{n} on {parent}");
            for below in 1..=4 {
                assert_eq!(statuses.status(&hash(below)), None, "{n}: {below}");
            }
        }
        let mut statuses = finalized_at_4();
        assert_eq!(
            recorded(&mut statuses, 6, 4, invalid(4)),
            PayloadImport::Refused
        );
        assert!(!statuses.el_contradiction());
        assert_eq!(statuses.status(&hash(6)), Some(ExecutionStatus::Invalid));
    }
}
