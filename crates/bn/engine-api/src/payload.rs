//! `ExecutionPayloadV4` (`amsterdam.md`), `WithdrawalV1` (`shanghai.md`) and `PayloadStatusV1`
//! (`paris.md`), with their JSON field names.

use crate::encoding::{BoundedData, Data, DataRef, FixedData, Quantity, Quantity256};
use consensus_types::gloas::{ExecutionPayload, Transaction, Withdrawal};
use consensus_types::EthSpec;
use serde::{Deserialize, Serialize, Serializer};
use typenum::Unsigned;

/// `BYTES_PER_LOGS_BLOOM`: `logsBloom` is `DATA`, 256 bytes.
pub const BYTES_PER_LOGS_BLOOM: usize = 256;
/// `MAX_EXTRA_DATA_BYTES`: `extraData` is `DATA`, 0 to 32 bytes.
pub const MAX_EXTRA_DATA_BYTES: usize = 32;

/// `WithdrawalV1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WithdrawalV1 {
    pub index: Quantity,
    pub validator_index: Quantity,
    pub address: FixedData<20>,
    /// In Gwei.
    pub amount: Quantity,
}

/// `ExecutionPayloadV4`: `ExecutionPayloadV3` with `blockAccessList` and `slotNumber`. `D` is its
/// `DATA` of any length and `T` its transactions: owned, or borrowed ([`payload_v4_ref`]).
/// `extraData` is always owned: it is 32 bytes at most.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecutionPayloadV4<D = Data, T = Vec<D>> {
    pub parent_hash: FixedData<32>,
    pub fee_recipient: FixedData<20>,
    pub state_root: FixedData<32>,
    pub receipts_root: FixedData<32>,
    pub logs_bloom: FixedData<BYTES_PER_LOGS_BLOOM>,
    pub prev_randao: FixedData<32>,
    pub block_number: Quantity,
    pub gas_limit: Quantity,
    pub gas_used: Quantity,
    pub timestamp: Quantity,
    pub extra_data: BoundedData<MAX_EXTRA_DATA_BYTES>,
    pub base_fee_per_gas: Quantity256,
    pub block_hash: FixedData<32>,
    pub transactions: T,
    pub withdrawals: Vec<WithdrawalV1>,
    pub blob_gas_used: Quantity,
    pub excess_blob_gas: Quantity,
    /// The RLP-encoded block access list (EIP-7928), as the payload carries it.
    pub block_access_list: D,
    pub slot_number: Quantity,
}

impl From<&Withdrawal> for WithdrawalV1 {
    fn from(w: &Withdrawal) -> Self {
        Self {
            index: Quantity(w.index),
            validator_index: Quantity(w.validator_index),
            address: w.address.into(),
            amount: Quantity(w.amount),
        }
    }
}

/// The transactions of an SSZ payload, borrowed. Serializes as an array of `DATA`.
#[derive(Clone, Copy, Debug)]
pub struct TransactionsRef<'a>(&'a [Transaction]);

impl Serialize for TransactionsRef<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|transaction| DataRef(transaction)))
    }
}

impl<E: EthSpec> From<&ExecutionPayload<E>> for ExecutionPayloadV4 {
    fn from(p: &ExecutionPayload<E>) -> Self {
        let transactions = p.transactions.iter().map(|t| Data(t.to_vec())).collect();
        Self::with(p, Data(p.block_access_list.to_vec()), transactions)
    }
}

/// The payload `p`, with its transactions and block access list borrowed.
pub fn payload_v4_ref<E: EthSpec>(
    p: &ExecutionPayload<E>,
) -> ExecutionPayloadV4<DataRef<'_>, TransactionsRef<'_>> {
    ExecutionPayloadV4::with(p, DataRef(&p.block_access_list), TransactionsRef(&p.transactions))
}

impl<D, T> ExecutionPayloadV4<D, T> {
    fn with<E: EthSpec>(p: &ExecutionPayload<E>, block_access_list: D, transactions: T) -> Self {
        // Both are the same in every preset; checked when `E` is instantiated.
        const { assert!(E::BytesPerLogsBloom::USIZE == BYTES_PER_LOGS_BLOOM) };
        const { assert!(E::MaxExtraDataBytes::USIZE == MAX_EXTRA_DATA_BYTES) };
        let mut logs_bloom = [0; BYTES_PER_LOGS_BLOOM];
        logs_bloom.copy_from_slice(&p.logs_bloom);
        Self {
            parent_hash: p.parent_hash.into(),
            fee_recipient: p.fee_recipient.into(),
            state_root: p.state_root.into(),
            receipts_root: p.receipts_root.into(),
            logs_bloom: FixedData(logs_bloom),
            prev_randao: p.prev_randao.into(),
            block_number: Quantity(p.block_number),
            gas_limit: Quantity(p.gas_limit),
            gas_used: Quantity(p.gas_used),
            timestamp: Quantity(p.timestamp),
            extra_data: BoundedData::new(p.extra_data.to_vec())
                .expect("the SSZ list holds at most MAX_EXTRA_DATA_BYTES"),
            base_fee_per_gas: Quantity256(p.base_fee_per_gas),
            block_hash: p.block_hash.into(),
            transactions,
            withdrawals: p.withdrawals.iter().map(WithdrawalV1::from).collect(),
            blob_gas_used: Quantity(p.blob_gas_used),
            excess_blob_gas: Quantity(p.excess_blob_gas),
            block_access_list,
            slot_number: Quantity(p.slot_number),
        }
    }
}

/// `PayloadStatusV1.status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ValidationStatus {
    Valid,
    Invalid,
    Syncing,
    Accepted,
    /// Supplanted by `INVALID` from `engine_newPayloadV2` on (`shanghai.md`); still means INVALID.
    InvalidBlockHash,
}

/// `PayloadStatusV1`. `latestValidHash` and `validationError` are `null` when the EL has none;
/// a missing one reads as `null`. Fields this version does not define are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadStatusV1 {
    pub status: ValidationStatus,
    pub latest_valid_hash: Option<FixedData<32>>,
    pub validation_error: Option<String>,
}
