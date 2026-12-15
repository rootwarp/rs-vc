//! Beacon-API JSON for one signed block.
//!
//! Integers are decimal strings. Bytes are `0x` hex. A bitfield is the hex of its SSZ bytes.

use consensus_types::forked::SignedBeaconBlock;
use consensus_types::preset::EthSpec;
use consensus_types::primitives::U256;
use consensus_types::{common, fulu, gloas, Mainnet, Minimal};
use serde_json::{Map, Value};
use ssz::Encode;

use super::header::Preset;
use super::source::{BlockError, ChainCtx, STORE_BAD};

/// `{message, signature}` for the signed block in `ssz`.
///
/// # Errors
///
/// The bytes are not a signed block of the slot's fork.
pub(super) fn signed_json(ssz: &[u8], ctx: &ChainCtx) -> Result<Value, BlockError> {
    match ctx.preset {
        Preset::Mainnet => signed::<Mainnet>(ssz, ctx),
        Preset::Minimal => signed::<Minimal>(ssz, ctx),
    }
}

fn signed<E: EthSpec>(ssz: &[u8], ctx: &ChainCtx) -> Result<Value, BlockError> {
    let block = SignedBeaconBlock::<E>::from_ssz_bytes_by_slot(ssz, &ctx.schedule)
        .map_err(|_| BlockError::Server(STORE_BAD))?;
    Ok(match block {
        SignedBeaconBlock::Fulu(block) => obj([
            ("message", fulu_block(&block.message)),
            ("signature", hx(block.signature)),
        ]),
        SignedBeaconBlock::Gloas(block) => obj([
            ("message", gloas_block(&block.message)),
            ("signature", hx(block.signature)),
        ]),
    })
}

fn fulu_block<E: EthSpec>(block: &fulu::BeaconBlock<E>) -> Value {
    obj([
        ("slot", num(block.slot)),
        ("proposer_index", num(block.proposer_index)),
        ("parent_root", hx(block.parent_root)),
        ("state_root", hx(block.state_root)),
        ("body", fulu_body(&block.body)),
    ])
}

fn gloas_block<E: EthSpec>(block: &gloas::BeaconBlock<E>) -> Value {
    obj([
        ("slot", num(block.slot)),
        ("proposer_index", num(block.proposer_index)),
        ("parent_root", hx(block.parent_root)),
        ("state_root", hx(block.state_root)),
        ("body", gloas_body(&block.body)),
    ])
}

fn fulu_body<E: EthSpec>(body: &fulu::BeaconBlockBody<E>) -> Value {
    obj([
        ("randao_reveal", hx(body.randao_reveal)),
        ("eth1_data", eth1(&body.eth1_data)),
        ("graffiti", hx(body.graffiti)),
        (
            "proposer_slashings",
            arr(&body.proposer_slashings, proposer_slashing),
        ),
        (
            "attester_slashings",
            arr(&body.attester_slashings, fulu_attester_slashing),
        ),
        ("attestations", arr(&body.attestations, fulu_attestation)),
        ("deposits", arr(&body.deposits, deposit)),
        ("voluntary_exits", arr(&body.voluntary_exits, signed_exit)),
        ("sync_aggregate", sync_aggregate(&body.sync_aggregate)),
        ("execution_payload", fulu_payload(&body.execution_payload)),
        (
            "bls_to_execution_changes",
            arr(&body.bls_to_execution_changes, signed_bls_change),
        ),
        ("blob_kzg_commitments", commits(&body.blob_kzg_commitments)),
        (
            "execution_requests",
            fulu_requests(&body.execution_requests),
        ),
    ])
}

fn gloas_body<E: EthSpec>(body: &gloas::BeaconBlockBody<E>) -> Value {
    obj([
        ("randao_reveal", hx(body.randao_reveal)),
        ("eth1_data", eth1(&body.eth1_data)),
        ("graffiti", hx(body.graffiti)),
        (
            "proposer_slashings",
            arr(&body.proposer_slashings, proposer_slashing),
        ),
        (
            "attester_slashings",
            arr(&body.attester_slashings, gloas_attester_slashing),
        ),
        ("attestations", arr(&body.attestations, gloas_attestation)),
        ("deposits", arr(&body.deposits, deposit)),
        ("voluntary_exits", arr(&body.voluntary_exits, signed_exit)),
        ("sync_aggregate", sync_aggregate(&body.sync_aggregate)),
        (
            "bls_to_execution_changes",
            arr(&body.bls_to_execution_changes, signed_bls_change),
        ),
        (
            "signed_execution_payload_bid",
            signed_bid(&body.signed_execution_payload_bid),
        ),
        (
            "payload_attestations",
            arr(&body.payload_attestations, payload_attestation),
        ),
        (
            "parent_execution_requests",
            gloas_requests(&body.parent_execution_requests),
        ),
    ])
}

fn fulu_payload<E: EthSpec>(payload: &fulu::ExecutionPayload<E>) -> Value {
    obj([
        ("parent_hash", hx(payload.parent_hash)),
        ("fee_recipient", hx(payload.fee_recipient)),
        ("state_root", hx(payload.state_root)),
        ("receipts_root", hx(payload.receipts_root)),
        ("logs_bloom", packed(&payload.logs_bloom)),
        ("prev_randao", hx(payload.prev_randao)),
        ("block_number", num(payload.block_number)),
        ("gas_limit", num(payload.gas_limit)),
        ("gas_used", num(payload.gas_used)),
        ("timestamp", num(payload.timestamp)),
        ("extra_data", packed(&payload.extra_data)),
        ("base_fee_per_gas", wide(&payload.base_fee_per_gas)),
        ("block_hash", hx(payload.block_hash)),
        ("transactions", byte_rows(&payload.transactions)),
        ("withdrawals", arr(&payload.withdrawals, withdrawal)),
        ("blob_gas_used", num(payload.blob_gas_used)),
        ("excess_blob_gas", num(payload.excess_blob_gas)),
    ])
}

fn fulu_requests<E: EthSpec>(requests: &fulu::ExecutionRequests<E>) -> Value {
    obj([
        ("deposits", arr(&requests.deposits, deposit_request)),
        (
            "withdrawals",
            arr(&requests.withdrawals, withdrawal_request),
        ),
        (
            "consolidations",
            arr(&requests.consolidations, consolidation_request),
        ),
    ])
}

fn gloas_requests<E: EthSpec>(requests: &gloas::ExecutionRequests<E>) -> Value {
    obj([
        ("deposits", arr(&requests.deposits, deposit_request)),
        (
            "withdrawals",
            arr(&requests.withdrawals, withdrawal_request),
        ),
        (
            "consolidations",
            arr(&requests.consolidations, consolidation_request),
        ),
        (
            "builder_deposits",
            arr(&requests.builder_deposits, builder_deposit),
        ),
        ("builder_exits", arr(&requests.builder_exits, builder_exit)),
    ])
}

fn signed_bid<E: EthSpec>(signed: &gloas::SignedExecutionPayloadBid<E>) -> Value {
    obj([
        ("message", bid(&signed.message)),
        ("signature", hx(signed.signature)),
    ])
}

fn bid<E: EthSpec>(bid: &gloas::ExecutionPayloadBid<E>) -> Value {
    obj([
        ("parent_block_hash", hx(bid.parent_block_hash)),
        ("parent_block_root", hx(bid.parent_block_root)),
        ("block_hash", hx(bid.block_hash)),
        ("prev_randao", hx(bid.prev_randao)),
        ("fee_recipient", hx(bid.fee_recipient)),
        ("gas_limit", num(bid.gas_limit)),
        ("builder_index", num(bid.builder_index)),
        ("slot", num(bid.slot)),
        ("value", num(bid.value)),
        ("execution_payment", num(bid.execution_payment)),
        ("blob_kzg_commitments", commits(&bid.blob_kzg_commitments)),
        ("execution_requests_root", hx(bid.execution_requests_root)),
    ])
}

fn payload_attestation<E: EthSpec>(attestation: &gloas::PayloadAttestation<E>) -> Value {
    obj([
        ("aggregation_bits", packed(&attestation.aggregation_bits)),
        ("data", payload_data(&attestation.data)),
        ("signature", hx(attestation.signature)),
    ])
}

fn payload_data(data: &gloas::PayloadAttestationData) -> Value {
    obj([
        ("beacon_block_root", hx(data.beacon_block_root)),
        ("slot", num(data.slot)),
        ("payload_present", Value::Bool(data.payload_present)),
        ("blob_data_available", Value::Bool(data.blob_data_available)),
    ])
}

fn fulu_attestation<E: EthSpec>(attestation: &fulu::Attestation<E>) -> Value {
    obj([
        ("aggregation_bits", packed(&attestation.aggregation_bits)),
        ("data", attestation_data(&attestation.data)),
        ("signature", hx(attestation.signature)),
        ("committee_bits", packed(&attestation.committee_bits)),
    ])
}

fn gloas_attestation<E: EthSpec>(attestation: &gloas::Attestation<E>) -> Value {
    obj([
        ("aggregation_bits", packed(&attestation.aggregation_bits)),
        ("data", attestation_data(&attestation.data)),
        ("signature", hx(attestation.signature)),
        ("committee_bits", packed(&attestation.committee_bits)),
    ])
}

fn fulu_attester_slashing<E: EthSpec>(slashing: &fulu::AttesterSlashing<E>) -> Value {
    obj([
        ("attestation_1", fulu_indexed(&slashing.attestation_1)),
        ("attestation_2", fulu_indexed(&slashing.attestation_2)),
    ])
}

fn gloas_attester_slashing<E: EthSpec>(slashing: &gloas::AttesterSlashing<E>) -> Value {
    obj([
        ("attestation_1", gloas_indexed(&slashing.attestation_1)),
        ("attestation_2", gloas_indexed(&slashing.attestation_2)),
    ])
}

fn fulu_indexed<E: EthSpec>(attestation: &fulu::IndexedAttestation<E>) -> Value {
    obj([
        ("attesting_indices", u64s(&attestation.attesting_indices)),
        ("data", attestation_data(&attestation.data)),
        ("signature", hx(attestation.signature)),
    ])
}

fn gloas_indexed<E: EthSpec>(attestation: &gloas::IndexedAttestation<E>) -> Value {
    obj([
        ("attesting_indices", u64s(&attestation.attesting_indices)),
        ("data", attestation_data(&attestation.data)),
        ("signature", hx(attestation.signature)),
    ])
}

fn proposer_slashing(slashing: &common::ProposerSlashing) -> Value {
    obj([
        ("signed_header_1", signed_header(&slashing.signed_header_1)),
        ("signed_header_2", signed_header(&slashing.signed_header_2)),
    ])
}

fn signed_header(header: &common::SignedBeaconBlockHeader) -> Value {
    obj([
        ("message", block_header(&header.message)),
        ("signature", hx(header.signature)),
    ])
}

fn block_header(header: &common::BeaconBlockHeader) -> Value {
    obj([
        ("slot", num(header.slot)),
        ("proposer_index", num(header.proposer_index)),
        ("parent_root", hx(header.parent_root)),
        ("state_root", hx(header.state_root)),
        ("body_root", hx(header.body_root)),
    ])
}

fn attestation_data(data: &common::AttestationData) -> Value {
    obj([
        ("slot", num(data.slot)),
        ("index", num(data.index)),
        ("beacon_block_root", hx(data.beacon_block_root)),
        ("source", checkpoint(&data.source)),
        ("target", checkpoint(&data.target)),
    ])
}

fn checkpoint(checkpoint: &common::Checkpoint) -> Value {
    obj([
        ("epoch", num(checkpoint.epoch)),
        ("root", hx(checkpoint.root)),
    ])
}

fn eth1(data: &common::Eth1Data) -> Value {
    obj([
        ("deposit_root", hx(data.deposit_root)),
        ("deposit_count", num(data.deposit_count)),
        ("block_hash", hx(data.block_hash)),
    ])
}

fn deposit(deposit: &common::Deposit) -> Value {
    obj([
        ("proof", roots(&deposit.proof)),
        ("data", deposit_data(&deposit.data)),
    ])
}

fn deposit_data(data: &common::DepositData) -> Value {
    obj([
        ("pubkey", hx(data.pubkey)),
        ("withdrawal_credentials", hx(data.withdrawal_credentials)),
        ("amount", num(data.amount)),
        ("signature", hx(data.signature)),
    ])
}

fn signed_exit(exit: &common::SignedVoluntaryExit) -> Value {
    obj([
        (
            "message",
            obj([
                ("epoch", num(exit.message.epoch)),
                ("validator_index", num(exit.message.validator_index)),
            ]),
        ),
        ("signature", hx(exit.signature)),
    ])
}

fn sync_aggregate<E: EthSpec>(aggregate: &common::SyncAggregate<E>) -> Value {
    obj([
        (
            "sync_committee_bits",
            packed(&aggregate.sync_committee_bits),
        ),
        (
            "sync_committee_signature",
            hx(aggregate.sync_committee_signature),
        ),
    ])
}

fn signed_bls_change(change: &common::SignedBLSToExecutionChange) -> Value {
    obj([
        (
            "message",
            obj([
                ("validator_index", num(change.message.validator_index)),
                ("from_bls_pubkey", hx(change.message.from_bls_pubkey)),
                (
                    "to_execution_address",
                    hx(change.message.to_execution_address),
                ),
            ]),
        ),
        ("signature", hx(change.signature)),
    ])
}

fn withdrawal(withdrawal: &common::Withdrawal) -> Value {
    obj([
        ("index", num(withdrawal.index)),
        ("validator_index", num(withdrawal.validator_index)),
        ("address", hx(withdrawal.address)),
        ("amount", num(withdrawal.amount)),
    ])
}

fn deposit_request(request: &common::DepositRequest) -> Value {
    obj([
        ("pubkey", hx(request.pubkey)),
        ("withdrawal_credentials", hx(request.withdrawal_credentials)),
        ("amount", num(request.amount)),
        ("signature", hx(request.signature)),
        ("index", num(request.index)),
    ])
}

fn withdrawal_request(request: &common::WithdrawalRequest) -> Value {
    obj([
        ("source_address", hx(request.source_address)),
        ("validator_pubkey", hx(request.validator_pubkey)),
        ("amount", num(request.amount)),
    ])
}

fn consolidation_request(request: &common::ConsolidationRequest) -> Value {
    obj([
        ("source_address", hx(request.source_address)),
        ("source_pubkey", hx(request.source_pubkey)),
        ("target_pubkey", hx(request.target_pubkey)),
    ])
}

fn builder_deposit(request: &gloas::BuilderDepositRequest) -> Value {
    obj([
        ("pubkey", hx(request.pubkey)),
        ("withdrawal_credentials", hx(request.withdrawal_credentials)),
        ("amount", num(request.amount)),
        ("signature", hx(request.signature)),
    ])
}

fn builder_exit(request: &gloas::BuilderExitRequest) -> Value {
    obj([
        ("source_address", hx(request.source_address)),
        ("pubkey", hx(request.pubkey)),
    ])
}

fn obj<const N: usize>(fields: [(&str, Value); N]) -> Value {
    let mut map = Map::new();
    for (name, value) in fields {
        map.insert(name.to_owned(), value);
    }
    Value::Object(map)
}

fn arr<'a, T: 'a>(items: impl IntoIterator<Item = &'a T>, f: impl Fn(&'a T) -> Value) -> Value {
    Value::Array(items.into_iter().map(f).collect())
}

fn u64s<'a>(items: impl IntoIterator<Item = &'a u64>) -> Value {
    Value::Array(items.into_iter().map(|n| num(*n)).collect())
}

fn commits<'a>(items: impl IntoIterator<Item = &'a [u8; 48]>) -> Value {
    Value::Array(items.into_iter().map(hx).collect())
}

fn roots<'a, T: AsRef<[u8]> + 'a>(items: impl IntoIterator<Item = &'a T>) -> Value {
    Value::Array(items.into_iter().map(hx).collect())
}

fn byte_rows<'a, T: Encode + 'a>(items: impl IntoIterator<Item = &'a T>) -> Value {
    Value::Array(items.into_iter().map(packed).collect())
}

fn packed<T: Encode + ?Sized>(value: &T) -> Value {
    hx(value.as_ssz_bytes())
}

fn num(n: u64) -> Value {
    Value::String(n.to_string())
}

fn wide(n: &U256) -> Value {
    Value::String(n.to_string())
}

fn hx<T: AsRef<[u8]>>(bytes: T) -> Value {
    Value::String(super::hex(bytes.as_ref()))
}
