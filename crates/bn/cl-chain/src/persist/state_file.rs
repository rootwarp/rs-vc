//! The SSZ of a state, written in pieces. A state of mainnet has hundreds of megabytes, and the chain
//! core has no room for a second one.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use consensus_types::gloas::BeaconState;
use consensus_types::EthSpec;
use ssz::{Encode, BYTES_PER_LENGTH_OFFSET};

/// Writes `state` to `out` as `as_ssz_bytes` encodes it: one list item or one small field at a time.
/// Once `stop` is set, it fails.
pub(crate) fn write_state<E: EthSpec>(
    state: &BeaconState<E>,
    stop: &AtomicBool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let out = &mut Stoppable { out, stop };
    let fields = fields(state);
    let in_place = |field: &Field<'_>| {
        if field.fixed {
            field.len
        } else {
            BYTES_PER_LENGTH_OFFSET
        }
    };
    let mut offset: usize = fields.iter().map(in_place).sum();
    for field in &fields {
        if field.fixed {
            (field.write)(out)?;
        } else {
            let at = u32::try_from(offset).map_err(io::Error::other)?;
            out.write_all(&at.to_le_bytes())?;
            offset += field.len;
        }
    }
    for field in fields.iter().filter(|field| !field.fixed) {
        (field.write)(out)?;
    }
    Ok(())
}

struct Stoppable<'a> {
    out: &'a mut dyn Write,
    stop: &'a AtomicBool,
}

impl Write for Stoppable<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.stop.load(Ordering::Relaxed) {
            // Not `Interrupted`: `write_all` tries that one again.
            return Err(io::Error::other("cl-chain stops"));
        }
        self.out.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

type WriteTo<'a> = Box<dyn Fn(&mut dyn Write) -> io::Result<()> + 'a>;

/// One field of the container.
struct Field<'a> {
    /// Its bytes are in the fixed part. Else an offset is there, and its bytes come after that part.
    fixed: bool,
    len: usize,
    write: WriteTo<'a>,
}

fn whole<T: Encode>(value: &T) -> Field<'_> {
    Field {
        fixed: T::is_ssz_fixed_len(),
        len: value.ssz_bytes_len(),
        write: Box::new(move |out| out.write_all(&value.as_ssz_bytes())),
    }
}

/// A list or a vector, item by item. Items of no fixed length have offsets: then it is [`whole`].
fn each<'a, L, T>(list: &'a L) -> Field<'a>
where
    L: Encode,
    &'a L: IntoIterator<Item = &'a T>,
    T: Encode + 'a,
{
    if !T::is_ssz_fixed_len() {
        return whole(list);
    }
    Field {
        write: Box::new(move |out| {
            let mut bytes = Vec::with_capacity(T::ssz_fixed_len());
            for item in list {
                bytes.clear();
                item.ssz_append(&mut bytes);
                out.write_all(&bytes)?;
            }
            Ok(())
        }),
        ..whole(list)
    }
}

/// The fields in the order of the container. The destructuring names each one, so a new field does not
/// compile until it is here.
fn fields<E: EthSpec>(state: &BeaconState<E>) -> Vec<Field<'_>> {
    let BeaconState {
        genesis_time,
        genesis_validators_root,
        slot,
        fork,
        latest_block_header,
        block_roots,
        state_roots,
        historical_roots,
        eth1_data,
        eth1_data_votes,
        eth1_deposit_index,
        validators,
        balances,
        randao_mixes,
        slashings,
        previous_epoch_participation,
        current_epoch_participation,
        justification_bits,
        previous_justified_checkpoint,
        current_justified_checkpoint,
        finalized_checkpoint,
        inactivity_scores,
        current_sync_committee,
        next_sync_committee,
        latest_block_hash,
        next_withdrawal_index,
        next_withdrawal_validator_index,
        historical_summaries,
        deposit_requests_start_index,
        deposit_balance_to_consume,
        exit_balance_to_consume,
        earliest_exit_epoch,
        consolidation_balance_to_consume,
        earliest_consolidation_epoch,
        pending_deposits,
        pending_partial_withdrawals,
        pending_consolidations,
        proposer_lookahead,
        builders,
        next_withdrawal_builder_index,
        execution_payload_availability,
        builder_pending_payments,
        builder_pending_withdrawals,
        latest_execution_payload_bid,
        payload_expected_withdrawals,
        ptc_window,
    } = state;
    vec![
        whole(genesis_time),
        whole(genesis_validators_root),
        whole(slot),
        whole(fork),
        whole(latest_block_header),
        each(block_roots),
        each(state_roots),
        each(historical_roots),
        whole(eth1_data),
        each(eth1_data_votes),
        whole(eth1_deposit_index),
        each(validators),
        each(balances),
        each(randao_mixes),
        each(slashings),
        each(previous_epoch_participation),
        each(current_epoch_participation),
        whole(justification_bits),
        whole(previous_justified_checkpoint),
        whole(current_justified_checkpoint),
        whole(finalized_checkpoint),
        each(inactivity_scores),
        whole(current_sync_committee),
        whole(next_sync_committee),
        whole(latest_block_hash),
        whole(next_withdrawal_index),
        whole(next_withdrawal_validator_index),
        each(historical_summaries),
        whole(deposit_requests_start_index),
        whole(deposit_balance_to_consume),
        whole(exit_balance_to_consume),
        whole(earliest_exit_epoch),
        whole(consolidation_balance_to_consume),
        whole(earliest_consolidation_epoch),
        each(pending_deposits),
        each(pending_partial_withdrawals),
        each(pending_consolidations),
        each(proposer_lookahead),
        each(builders),
        whole(next_withdrawal_builder_index),
        whole(execution_payload_availability),
        each(builder_pending_payments),
        each(builder_pending_withdrawals),
        whole(latest_execution_payload_bid),
        each(payload_expected_withdrawals),
        each(ptc_window),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use consensus_types::common::SyncCommittee;
    use consensus_types::primitives::Root;
    use consensus_types::{Mainnet, Minimal};
    use milhouse::{List, ProgressiveList, Vector};
    use ssz::Decode;
    use state_transition::preset::Preset;
    use state_transition::testing::{genesis_state, registry_state};

    /// The largest write that it gets.
    #[derive(Default)]
    struct Pieces {
        bytes: Vec<u8>,
        largest: usize,
    }

    impl Write for Pieces {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.largest = self.largest.max(bytes.len());
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A value of a fixed length whose bytes are all `byte`.
    fn item<T: Decode>(byte: u8) -> T {
        T::from_ssz_bytes(&vec![byte; T::ssz_fixed_len()]).unwrap()
    }

    /// No two fields have the same value, and each list has two different items.
    fn filled<E: Preset>() -> BeaconState<E> {
        macro_rules! fill {
            ($state:ident, $n:ident, $value:expr, $($field:ident)*) => {
                $($n += 1; $state.$field = $value;)*
            };
        }
        let mut state = registry_state::<E>(&[31, 32], Root::ZERO);
        let mut n = 0;
        fill!(state, n, item(n),
            genesis_time genesis_validators_root slot fork latest_block_header eth1_data
            eth1_deposit_index previous_justified_checkpoint current_justified_checkpoint
            finalized_checkpoint current_sync_committee next_sync_committee latest_block_hash
            next_withdrawal_index next_withdrawal_validator_index deposit_requests_start_index
            deposit_balance_to_consume exit_balance_to_consume earliest_exit_epoch
            consolidation_balance_to_consume earliest_consolidation_epoch
            next_withdrawal_builder_index);
        fill!(state, n, Vector::from_elem(item(n)).unwrap(),
            block_roots state_roots randao_mixes slashings proposer_lookahead
            builder_pending_payments ptc_window);
        fill!(state, n, List::try_from_iter([item(n), item(n + 100)]).unwrap(),
            historical_roots eth1_data_votes historical_summaries);
        fill!(state, n, ProgressiveList::try_from_iter([item(n), item(n + 100)]).unwrap(),
            balances previous_epoch_participation current_epoch_participation inactivity_scores
            pending_deposits pending_partial_withdrawals pending_consolidations builders
            builder_pending_withdrawals payload_expected_withdrawals);
        let commitments = &mut state.latest_execution_payload_bid.blob_kzg_commitments;
        commitments.push([98; 48]).unwrap();
        commitments.push([99; 48]).unwrap();
        state.justification_bits.set(1, true).unwrap();
        state.execution_payload_availability.set(5, true).unwrap();
        // A change that the tree does not have yet.
        *state.balances.get_mut(1).unwrap() = 1;
        state
    }

    fn the_pieces_are_the_ssz<E: Preset>() {
        let state = filled::<E>();
        let mut out = Pieces::default();
        write_state(&state, &AtomicBool::new(false), &mut out).unwrap();
        assert!(out.bytes == state.as_ssz_bytes());
        // The sync committees are the largest fields that are written at once.
        assert_eq!(out.largest, <SyncCommittee<E> as Encode>::ssz_fixed_len());
    }

    #[test]
    fn the_pieces_are_the_ssz_of_the_state() {
        the_pieces_are_the_ssz::<Minimal>();
        the_pieces_are_the_ssz::<Mainnet>();
    }

    #[test]
    fn a_stop_ends_the_write() {
        let state = genesis_state::<Minimal>(&[32_000_000_000; 64]);
        let mut out = Pieces::default();
        assert!(write_state(&state, &AtomicBool::new(true), &mut out).is_err());
        assert!(out.bytes.is_empty());
    }
}
