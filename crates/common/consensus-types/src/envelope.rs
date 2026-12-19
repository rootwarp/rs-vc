//! The SSZ of an execution payload envelope, checked in place.
//!
//! A decoded envelope can take [`ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE`] times its SSZ,
//! because each transaction is a list of its own. A service that only passes the bytes on needs the
//! same answer as the decoder, valid or not, but not the decoded form.
//!
//! [`ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE`]:
//!     crate::caps::ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE

use crate::codec::DecodeError;
use crate::common::{ConsolidationRequest, DepositRequest, Withdrawal, WithdrawalRequest};
use crate::gloas::{BuilderDepositRequest, BuilderExitRequest, SignedExecutionPayloadEnvelope};
use crate::preset::EthSpec;
use crate::primitives::{BLSSignature, Bytes32, ExecutionAddress, Hash32, Root, Slot, U256};
use ssz::{read_offset, Decode, SszDecoderBuilder, BYTES_PER_LENGTH_OFFSET};
use ssz_types::typenum::Unsigned;
use ssz_types::FixedVector;

/// What [`SignedExecutionPayloadEnvelope::check_ssz`] reads of an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeKey {
    /// `message.beacon_block_root`.
    pub beacon_block_root: Root,
    /// `message.payload.slot_number`.
    pub slot: Slot,
    /// `message.payload.parent_hash`.
    pub parent_hash: Hash32,
    /// `message.payload.block_hash`.
    pub block_hash: Hash32,
}

impl<E: EthSpec> SignedExecutionPayloadEnvelope<E> {
    /// Checks that `bytes` are the SSZ of an envelope, with no heap allocation for its lists. It
    /// accepts exactly the bytes that [`Decode::from_ssz_bytes`] decodes.
    ///
    /// # Errors
    ///
    /// The bytes do not decode.
    pub fn check_ssz(bytes: &[u8]) -> Result<EnvelopeKey, DecodeError> {
        check::<E>(bytes).map_err(DecodeError::from)
    }
}

fn check<E: EthSpec>(bytes: &[u8]) -> Result<EnvelopeKey, ssz::DecodeError> {
    let mut signed = SszDecoderBuilder::new(bytes);
    signed.register_anonymous_variable_length_item()?;
    signed.register_type::<BLSSignature>()?;
    let message = signed.build()?.decode_next_with(Ok)?;

    let mut envelope = SszDecoderBuilder::new(message);
    envelope.register_anonymous_variable_length_item()?;
    envelope.register_anonymous_variable_length_item()?;
    envelope.register_type::<u64>()?;
    envelope.register_type::<Root>()?;
    envelope.register_type::<Root>()?;
    let mut envelope = envelope.build()?;
    let payload = envelope.decode_next_with(Ok)?;
    let requests = envelope.decode_next_with(Ok)?;
    envelope.decode_next::<u64>()?;
    let beacon_block_root = envelope.decode_next()?;
    let (slot, parent_hash, block_hash) = check_payload::<E>(payload)?;
    check_requests::<E>(requests)?;
    Ok(EnvelopeKey { beacon_block_root, slot, parent_hash, block_hash })
}

/// The fields of `ExecutionPayload` in their order. Returns `slot_number`, `parent_hash` and
/// `block_hash`.
fn check_payload<E: EthSpec>(bytes: &[u8]) -> Result<(Slot, Hash32, Hash32), ssz::DecodeError> {
    let mut fields = SszDecoderBuilder::new(bytes);
    fields.register_type::<Hash32>()?;
    fields.register_type::<ExecutionAddress>()?;
    fields.register_type::<Bytes32>()?;
    fields.register_type::<Bytes32>()?;
    fields.register_type::<FixedVector<u8, E::BytesPerLogsBloom>>()?;
    fields.register_type::<Bytes32>()?;
    for _ in 0..4 {
        fields.register_type::<u64>()?;
    }
    fields.register_anonymous_variable_length_item()?;
    fields.register_type::<U256>()?;
    fields.register_type::<Hash32>()?;
    fields.register_anonymous_variable_length_item()?;
    fields.register_anonymous_variable_length_item()?;
    fields.register_type::<u64>()?;
    fields.register_type::<u64>()?;
    fields.register_anonymous_variable_length_item()?;
    fields.register_type::<u64>()?;
    let mut fields = fields.build()?;
    let parent_hash = fields.decode_next()?;
    let mut skip = |n: usize| (0..n).try_for_each(|_| fields.decode_next_with(|_| Ok(())));
    skip(9)?;
    let extra_data = fields.decode_next_with(Ok)?;
    if extra_data.len() > E::MaxExtraDataBytes::to_usize() {
        return Err(too_long(extra_data.len(), E::MaxExtraDataBytes::to_usize()));
    }
    fields.decode_next_with(|_| Ok(()))?;
    let block_hash = fields.decode_next()?;
    fields.decode_next_with(check_byte_lists)?;
    fields.decode_next_with(check_items::<Withdrawal, E::MaxWithdrawalsPerPayload>)?;
    let mut skip = |n: usize| (0..n).try_for_each(|_| fields.decode_next_with(|_| Ok(())));
    skip(3)?;
    Ok((fields.decode_next()?, parent_hash, block_hash))
}

/// The fields of `ExecutionRequests` in their order.
fn check_requests<E: EthSpec>(bytes: &[u8]) -> Result<(), ssz::DecodeError> {
    let mut fields = SszDecoderBuilder::new(bytes);
    for _ in 0..5 {
        fields.register_anonymous_variable_length_item()?;
    }
    let mut fields = fields.build()?;
    fields.decode_next_with(check_items::<DepositRequest, ssz_types::typenum::U0>)?;
    fields
        .decode_next_with(check_items::<WithdrawalRequest, E::MaxWithdrawalRequestsPerPayload>)?;
    fields.decode_next_with(
        check_items::<ConsolidationRequest, E::MaxConsolidationRequestsPerPayload>,
    )?;
    fields.decode_next_with(
        check_items::<BuilderDepositRequest, E::MaxBuilderDepositRequestsPerPayload>,
    )?;
    fields.decode_next_with(check_items::<BuilderExitRequest, E::MaxBuilderExitRequestsPerPayload>)
}

/// A progressive list of at most `N` items of a fixed size. `N` of 0 is no limit, as in
/// `ProgressiveVariableList`. Any bytes of the right length are such an item.
fn check_items<T: Decode, N: Unsigned>(bytes: &[u8]) -> Result<(), ssz::DecodeError> {
    let size = T::ssz_fixed_len();
    if !T::is_ssz_fixed_len() || size == 0 {
        return Err(ssz::DecodeError::ZeroLengthItem);
    }
    if !bytes.len().is_multiple_of(size) {
        return Err(ssz::DecodeError::BytesInvalid(format!(
            "{} bytes are not a list of {size}-byte items",
            bytes.len()
        )));
    }
    match N::to_usize() {
        max if max != 0 && bytes.len() / size > max => Err(too_long(bytes.len() / size, max)),
        _ => Ok(()),
    }
}

/// A list of byte lists with no limit: only its offsets can be wrong.
fn check_byte_lists(bytes: &[u8]) -> Result<(), ssz::DecodeError> {
    if bytes.is_empty() {
        return Ok(());
    }
    let first = read_offset(bytes)?;
    if first < BYTES_PER_LENGTH_OFFSET || !first.is_multiple_of(BYTES_PER_LENGTH_OFFSET) {
        return Err(ssz::DecodeError::InvalidListFixedBytesLen(first));
    }
    let offsets = bytes.get(..first).ok_or(ssz::DecodeError::OffsetOutOfBounds(first))?;
    let mut last = first;
    for offset in offsets.as_chunks::<BYTES_PER_LENGTH_OFFSET>().0 {
        let offset = read_offset(offset)?;
        if offset < last {
            return Err(ssz::DecodeError::OffsetsAreDecreasing(offset));
        }
        if offset > bytes.len() {
            return Err(ssz::DecodeError::OffsetOutOfBounds(offset));
        }
        last = offset;
    }
    Ok(())
}

fn too_long(len: usize, max: usize) -> ssz::DecodeError {
    ssz::DecodeError::BytesInvalid(format!("a list of {len} items exceeds its maximum of {max}"))
}
