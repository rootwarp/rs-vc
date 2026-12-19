//! What the decoded form of a gossip message takes in memory, from its SSZ, before it is decoded.
//!
//! The heap model is that of [`consensus_types::caps`]. Only the transactions of a payload envelope
//! can take many times their SSZ: each one has a list header, and an allocation of its own.

use consensus_types::caps::{
    ObjectKind, BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE as PER_BYTE, MIN_ALLOCATION_BYTES,
};

/// The most that a decoded envelope of gossip can take, for each byte of its SSZ \[est\]. An
/// envelope of transactions with 48 bytes or more on average is below it, and no signed transaction
/// is so small. One past it is IGNORE and is not decoded. If its block becomes a parent, the
/// envelope comes by root.
pub const MAX_ENVELOPE_DECODED_PER_BYTE: usize = 4;

/// An operation of at most this many bytes needs no room of its own \[est\]: the places of the
/// queues and the size of a batch bound them. Only an attester slashing can be larger.
pub const SMALL_OPERATION: usize = 64 * 1024;

/// The most heap of one transaction in the model, without its bytes: the list header in a buffer
/// that grows, and the smallest allocation.
const PER_TRANSACTION: usize = 72 + MIN_ALLOCATION_BYTES;

/// Where `ExecutionPayload` has the offset of its transactions. The offset of the withdrawals is
/// next.
const TRANSACTIONS_AT: usize = 504;

/// The heap that the decoded form of `ssz` takes at most, `None` if it needs no room.
///
/// # Errors
///
/// The envelope takes more than [`MAX_ENVELOPE_DECODED_PER_BYTE`] times its SSZ.
pub(super) fn decoded_bytes(kind: ObjectKind, ssz: &[u8]) -> Result<Option<usize>, &'static str> {
    match kind {
        ObjectKind::SignedExecutionPayloadEnvelope => {
            let bytes = PER_BYTE * ssz.len() + PER_TRANSACTION * transactions(ssz).unwrap_or(0);
            if bytes > MAX_ENVELOPE_DECODED_PER_BYTE * ssz.len() {
                return Err("the transactions of the envelope are too small to decode");
            }
            Ok(Some(bytes))
        }
        ObjectKind::SignedBeaconBlock => Ok(Some(PER_BYTE * ssz.len())),
        _ => Ok((ssz.len() > SMALL_OPERATION).then_some(PER_BYTE * ssz.len())),
    }
}

/// How many transactions the decoder reads from the SSZ of a `SignedExecutionPayloadEnvelope`. It
/// follows the offsets as the decoder does. `None` for an offset outside the bytes, which does not
/// decode.
fn transactions(ssz: &[u8]) -> Option<usize> {
    let message = ssz.get(offset(ssz, 0)?..)?;
    let payload = message.get(offset(message, 0)?..)?;
    let (start, end) = (
        offset(payload, TRANSACTIONS_AT)?,
        offset(payload, TRANSACTIONS_AT + 4)?,
    );
    let list = payload.get(start..end)?;
    Some(offset(list, 0).unwrap_or(0) / 4)
}

/// The SSZ offset at `at`.
fn offset(bytes: &[u8], at: usize) -> Option<usize> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::envelopes::envelope_of;
    use crate::testing::gloas_block;
    use consensus_types::primitives::Root;
    use ssz::Encode;
    use ssz_types::ProgressiveVariableList;

    /// The SSZ of an envelope with `count` transactions of `len` bytes.
    fn envelope(count: usize, len: usize) -> Vec<u8> {
        let block = gloas_block(9, &[]).0;
        let mut signed = envelope_of(&block.message, Root::repeat_byte(1), 0);
        let transaction = || ProgressiveVariableList::new(vec![7; len]).expect("a list");
        let transactions = (0..count).map(|_| transaction()).collect();
        signed.message.payload.transactions =
            ProgressiveVariableList::new(transactions).expect("a list");
        signed.as_ssz_bytes()
    }

    #[test]
    fn the_transactions_are_counted_before_the_decode() {
        for count in [0, 1, 7, 3000] {
            assert_eq!(transactions(&envelope(count, 3)), Some(count));
        }
        let ssz = envelope(5, 3);
        for cut in [0, 3, 50, 104, 400] {
            assert_eq!(transactions(&ssz[..cut]), None, "{cut} bytes");
        }
    }

    /// An envelope of real transactions has room. One of the same size with very small ones does
    /// not, as its decoded form would take many times more.
    #[test]
    fn an_envelope_of_very_small_transactions_is_not_decoded() {
        let kind = ObjectKind::SignedExecutionPayloadEnvelope;
        for (count, len) in [(0, 0), (1, 1), (3000, 48), (3000, 110), (3, 100_000)] {
            let ssz = envelope(count, len);
            let bytes = decoded_bytes(kind, &ssz).expect("room").expect("a size");
            assert!(bytes >= 2 * ssz.len() + 104 * count && bytes <= 4 * ssz.len());
        }
        assert!(decoded_bytes(kind, &envelope(100_000, 1)).is_err());
        assert!(decoded_bytes(kind, &envelope(100_000, 0)).is_err());
    }

    #[test]
    fn only_a_large_operation_needs_room() {
        let slashing = ObjectKind::AttesterSlashing;
        let of = |len| decoded_bytes(slashing, &vec![0; len]).expect("no limit");
        assert_eq!(of(SMALL_OPERATION), None);
        assert_eq!(of(SMALL_OPERATION + 1), Some(2 * (SMALL_OPERATION + 1)));
    }
}
