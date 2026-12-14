//! Makes the fixture from the answers of the providers. The README of the fixture says which.
//! The types of this repository write the SSZ, and the root of each block must be the
//! `parent_root` of the next one.

use super::{Block, Payload, ANCHOR_SLOT, LAST_SLOT};
use consensus_types::gloas as g;
use consensus_types::Mainnet;
use flate2::{write::GzEncoder, Compression};
use serde_json::Value;
use ssz::{Decode, Encode};
use ssz_types::typenum::Unsigned;
use ssz_types::{ProgressiveVariableList, VariableList};
use std::io::Write;
use std::path::{Path, PathBuf};
use tree_hash::TreeHash;

fn int(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

/// The bytes of a `0x` text as a fixed-size or bit-list type, whose SSZ they are.
fn raw<T: Decode>(v: &Value) -> T {
    T::from_ssz_bytes(&bytes(v)).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().strip_prefix("0x").unwrap()).unwrap()
}

fn fixed<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

fn list<T, N: Unsigned>(v: &Value, item: impl Fn(&Value) -> T) -> ProgressiveVariableList<T, N> {
    let items = v.as_array().unwrap().iter().map(item).collect();
    ProgressiveVariableList::new(items).unwrap()
}

/// A list of a kind that the segment does not have.
fn none<T, N: Unsigned>(v: &Value) -> ProgressiveVariableList<T, N> {
    list(v, |item| panic!("no conversion for {item}"))
}

fn checkpoint(v: &Value) -> g::Checkpoint {
    g::Checkpoint {
        epoch: int(&v["epoch"]),
        root: raw(&v["root"]),
    }
}

fn requests(v: &Value) -> g::ExecutionRequests<Mainnet> {
    g::ExecutionRequests {
        deposits: none(&v["deposits"]),
        withdrawals: none(&v["withdrawals"]),
        consolidations: none(&v["consolidations"]),
        builder_deposits: none(&v["builder_deposits"]),
        builder_exits: none(&v["builder_exits"]),
    }
}

fn attestation(v: &Value) -> g::Attestation<Mainnet> {
    let data = &v["data"];
    g::Attestation {
        aggregation_bits: raw(&v["aggregation_bits"]),
        data: g::AttestationData {
            slot: int(&data["slot"]),
            index: int(&data["index"]),
            beacon_block_root: raw(&data["beacon_block_root"]),
            source: checkpoint(&data["source"]),
            target: checkpoint(&data["target"]),
        },
        signature: fixed(&v["signature"]),
        committee_bits: raw(&v["committee_bits"]),
    }
}

fn payload_attestation(v: &Value) -> g::PayloadAttestation<Mainnet> {
    let data = &v["data"];
    g::PayloadAttestation {
        aggregation_bits: raw(&v["aggregation_bits"]),
        data: g::PayloadAttestationData {
            beacon_block_root: raw(&data["beacon_block_root"]),
            slot: int(&data["slot"]),
            payload_present: data["payload_present"].as_bool().unwrap(),
            blob_data_available: data["blob_data_available"].as_bool().unwrap(),
        },
        signature: fixed(&v["signature"]),
    }
}

fn bid(v: &Value) -> g::ExecutionPayloadBid<Mainnet> {
    g::ExecutionPayloadBid {
        parent_block_hash: raw(&v["parent_block_hash"]),
        parent_block_root: raw(&v["parent_block_root"]),
        block_hash: raw(&v["block_hash"]),
        prev_randao: raw(&v["prev_randao"]),
        fee_recipient: raw(&v["fee_recipient"]),
        gas_limit: int(&v["gas_limit"]),
        builder_index: int(&v["builder_index"]),
        slot: int(&v["slot"]),
        value: int(&v["value"]),
        execution_payment: int(&v["execution_payment"]),
        blob_kzg_commitments: list(&v["blob_kzg_commitments"], fixed),
        execution_requests_root: raw(&v["execution_requests_root"]),
    }
}

fn block(v: &Value) -> Block {
    let (m, b) = (&v["message"], &v["message"]["body"]);
    let signed_bid = &b["signed_execution_payload_bid"];
    let sync = &b["sync_aggregate"];
    let body = g::BeaconBlockBody {
        randao_reveal: fixed(&b["randao_reveal"]),
        eth1_data: g::Eth1Data {
            deposit_root: raw(&b["eth1_data"]["deposit_root"]),
            deposit_count: int(&b["eth1_data"]["deposit_count"]),
            block_hash: raw(&b["eth1_data"]["block_hash"]),
        },
        graffiti: raw(&b["graffiti"]),
        proposer_slashings: none(&b["proposer_slashings"]),
        attester_slashings: none(&b["attester_slashings"]),
        attestations: list(&b["attestations"], attestation),
        deposits: none(&b["deposits"]),
        voluntary_exits: none(&b["voluntary_exits"]),
        sync_aggregate: g::SyncAggregate {
            sync_committee_bits: raw(&sync["sync_committee_bits"]),
            sync_committee_signature: fixed(&sync["sync_committee_signature"]),
        },
        bls_to_execution_changes: none(&b["bls_to_execution_changes"]),
        signed_execution_payload_bid: g::SignedExecutionPayloadBid {
            message: bid(&signed_bid["message"]),
            signature: fixed(&signed_bid["signature"]),
        },
        payload_attestations: list(&b["payload_attestations"], payload_attestation),
        parent_execution_requests: requests(&b["parent_execution_requests"]),
    };
    g::SignedBeaconBlock {
        message: g::BeaconBlock {
            slot: int(&m["slot"]),
            proposer_index: int(&m["proposer_index"]),
            parent_root: raw(&m["parent_root"]),
            state_root: raw(&m["state_root"]),
            body,
        },
        signature: fixed(&v["signature"]),
    }
}

fn payload(p: &Value) -> g::ExecutionPayload<Mainnet> {
    g::ExecutionPayload {
        parent_hash: raw(&p["parent_hash"]),
        fee_recipient: raw(&p["fee_recipient"]),
        state_root: raw(&p["state_root"]),
        receipts_root: raw(&p["receipts_root"]),
        logs_bloom: raw(&p["logs_bloom"]),
        prev_randao: raw(&p["prev_randao"]),
        block_number: int(&p["block_number"]),
        gas_limit: int(&p["gas_limit"]),
        gas_used: int(&p["gas_used"]),
        timestamp: int(&p["timestamp"]),
        extra_data: VariableList::new(bytes(&p["extra_data"])).unwrap(),
        base_fee_per_gas: p["base_fee_per_gas"].as_str().unwrap().parse().unwrap(),
        block_hash: raw(&p["block_hash"]),
        transactions: list(&p["transactions"], |t| {
            ProgressiveVariableList::new(bytes(t)).unwrap()
        }),
        withdrawals: list(&p["withdrawals"], |w| g::Withdrawal {
            index: int(&w["index"]),
            validator_index: int(&w["validator_index"]),
            address: raw(&w["address"]),
            amount: int(&w["amount"]),
        }),
        blob_gas_used: int(&p["blob_gas_used"]),
        excess_blob_gas: int(&p["excess_blob_gas"]),
        block_access_list: ProgressiveVariableList::new(bytes(&p["block_access_list"])).unwrap(),
        slot_number: int(&p["slot_number"]),
    }
}

fn envelope(v: &Value) -> Payload {
    let m = &v["message"];
    g::SignedExecutionPayloadEnvelope {
        message: g::ExecutionPayloadEnvelope {
            payload: payload(&m["payload"]),
            execution_requests: requests(&m["execution_requests"]),
            builder_index: int(&m["builder_index"]),
            beacon_block_root: raw(&m["beacon_block_root"]),
            parent_beacon_block_root: raw(&m["parent_beacon_block_root"]),
        },
        signature: fixed(&v["signature"]),
    }
}

/// The value of the JSON answer `name`, or `None` for an empty slot.
fn data(dir: &Path, name: &str) -> Option<Value> {
    let path = dir.join(name);
    let answer = path.exists().then(|| std::fs::read(path).unwrap())?;
    let mut answer: Value = serde_json::from_slice(&answer).unwrap();
    assert_eq!(answer["version"], "gloas", "{name}");
    Some(answer["data"].take())
}

fn gzip(path: &Path, bytes: &[u8]) {
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    gz.write_all(bytes).unwrap();
    std::fs::write(path, gz.finish().unwrap()).unwrap();
}

/// Reads the anchor as `state.ssz` and `block.ssz`, and each `<slot>.block.json` and
/// `<slot>.envelope.json`, from `$SEPOLIA_EPOCH_DIR`. Writes the two files of the fixture there,
/// and prints the root of each block, also of those after the segment.
#[test]
#[ignore = "makes the fixture from the downloaded files"]
fn make_the_fixture() {
    let dir = PathBuf::from(std::env::var_os("SEPOLIA_EPOCH_DIR").unwrap());
    let anchor = std::fs::read(dir.join("block.ssz")).unwrap();
    let mut parent = Block::from_ssz_bytes(&anchor).unwrap().message.parent_root;
    let mut segment = Vec::new();
    for slot in ANCHOR_SLOT..=LAST_SLOT + 32 {
        let Some(block) = data(&dir, &format!("{slot}.block.json")).map(|v| block(&v)) else {
            println!("{slot} empty");
            continue;
        };
        let root = block.message.tree_hash_root();
        assert_eq!(
            (block.message.slot, block.message.parent_root),
            (slot, parent)
        );
        assert!(slot != ANCHOR_SLOT || block.as_ssz_bytes() == anchor);
        println!("{slot} {root:#x}");
        parent = root;
        if slot <= LAST_SLOT {
            let payload = envelope(&data(&dir, &format!("{slot}.envelope.json")).unwrap());
            assert_eq!(payload.message.beacon_block_root, root, "slot {slot}");
            for ssz in [block.as_ssz_bytes(), payload.as_ssz_bytes()] {
                segment.extend(u32::try_from(ssz.len()).unwrap().to_le_bytes());
                segment.extend(ssz);
            }
        }
    }
    let state = std::fs::read(dir.join("state.ssz")).unwrap();
    println!(
        "state {} bytes, segment {} bytes",
        state.len(),
        segment.len()
    );
    gzip(&dir.join("state.ssz.gz"), &state);
    gzip(&dir.join("segment.bin.gz"), &segment);
}
