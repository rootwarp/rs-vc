//! The `api_params` seeds: each route of cl-api with parameters that it takes, and one for each way
//! that it refuses them.

use super::Seed;
use crate::api_selector;

/// `(name, route, Accept, fields, status)`: the index into [`crate::ACCEPTS`], the input after the
/// first byte (see [`crate::api_params`]) and the status of the answer.
#[rustfmt::skip]
pub const API_CASES: &[(&str, &str, u8, &str, u16)] = &[
    ("health", "/eth/v1/node/health", 0, "", 200),
    ("health-override", "/eth/v1/node/health", 0, "syncing_status=299", 200),
    ("health-bad-code", "/eth/v1/node/health", 0, "syncing_status=99", 400),
    ("syncing", "/eth/v1/node/syncing", 0, "", 200),
    ("version", "/eth/v1/node/version", 1, "", 200),
    ("version-html", "/eth/v1/node/version", 3, "", 406),
    ("identity", "/eth/v1/node/identity", 0, "", 503),
    ("peers", "/eth/v1/node/peers", 0, "state=connected,connecting&direction=inbound", 503),
    ("peers-bad-state", "/eth/v1/node/peers", 0, "state=idle", 400),
    ("peer", "/eth/v1/node/peers/{peer_id}", 0, "QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N", 503),
    ("peer-bad-id", "/eth/v1/node/peers/{peer_id}", 0, "0OIl", 400),
    ("peer-count", "/eth/v1/node/peer_count", 0, "", 503),
    ("spec", "/eth/v1/config/spec", 0, "", 200),
    ("fork-schedule", "/eth/v1/config/fork_schedule", 0, "", 200),
    ("deposit-contract", "/eth/v1/config/deposit_contract", 0, "", 200),
    ("genesis", "/eth/v1/beacon/genesis", 0, "", 200),
    ("headers", "/eth/v1/beacon/headers", 0, "", 200),
    ("headers-slot", "/eth/v1/beacon/headers", 0, "slot=11296768", 200),
    ("headers-parent", "/eth/v1/beacon/headers", 0, "parent_root=0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1", 200),
    ("headers-slot-twice", "/eth/v1/beacon/headers", 0, "slot=1&slot=2", 400),
    ("headers-bad-parent", "/eth/v1/beacon/headers", 0, "parent_root=0x12", 400),
    ("header-head", "/eth/v1/beacon/headers/{block_id}", 0, "head", 200),
    ("header-slot", "/eth/v1/beacon/headers/{block_id}", 0, "8724480", 200),
    ("header-root", "/eth/v1/beacon/headers/{block_id}", 0, "0x6161616161616161616161616161616161616161616161616161616161616161", 200),
    ("header-unknown-slot", "/eth/v1/beacon/headers/{block_id}", 0, "18446744073709551615", 404),
    ("header-slot-overflow", "/eth/v1/beacon/headers/{block_id}", 0, "18446744073709551616", 400),
    ("header-bad-escape", "/eth/v1/beacon/headers/{block_id}", 0, "%ff", 400),
    ("block-json", "/eth/v2/beacon/blocks/{block_id}", 1, "head", 200),
    ("block-ssz", "/eth/v2/beacon/blocks/{block_id}", 2, "head", 200),
    ("block-not-stored", "/eth/v2/beacon/blocks/{block_id}", 0, "finalized", 404),
    ("block-fulu-ssz", "/eth/v2/beacon/blocks/{block_id}", 2, "0xf1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1", 200),
    ("block-html", "/eth/v2/beacon/blocks/{block_id}", 3, "head", 406),
    ("block-root", "/eth/v1/beacon/blocks/{block_id}/root", 0, "justified", 200),
    ("block-root-genesis", "/eth/v1/beacon/blocks/{block_id}/root", 0, "genesis", 404),
    ("state-root", "/eth/v1/beacon/states/{state_id}/root", 0, "head", 200),
    ("state-root-by-root", "/eth/v1/beacon/states/{state_id}/root", 0, "0x0060ac000000000040000000000000005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a", 200),
    ("state-root-bad-id", "/eth/v1/beacon/states/{state_id}/root", 0, "current", 400),
    ("state-finality", "/eth/v1/beacon/states/{state_id}/finality_checkpoints", 0, "finalized", 200),
    ("state-fork", "/eth/v1/beacon/states/{state_id}/fork", 0, "11296768", 200),
    ("validators", "/eth/v1/beacon/states/{state_id}/validators", 0, "head", 200),
    ("validators-filtered", "/eth/v1/beacon/states/{state_id}/validators", 0, "head\nid=0,0x010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000&status=active", 200),
    ("validators-bad-status", "/eth/v1/beacon/states/{state_id}/validators", 0, "head\nstatus=asleep", 400),
    ("validators-65-ids", "/eth/v1/beacon/states/{state_id}/validators", 0, "head\nid=0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0", 414),
    ("validator", "/eth/v1/beacon/states/{state_id}/validators/{validator_id}", 0, "head\n1", 200),
    ("validator-pubkey", "/eth/v1/beacon/states/{state_id}/validators/{validator_id}", 0, "head\n0x010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", 200),
    ("validator-unknown", "/eth/v1/beacon/states/{state_id}/validators/{validator_id}", 0, "head\n999", 404),
    ("validator-bad-id", "/eth/v1/beacon/states/{state_id}/validators/{validator_id}", 0, "head\n-1", 400),
    ("events", "/eth/v1/events", 0, "topics=head,block&topics=finalized_checkpoint", 503),
    ("events-json", "/eth/v1/events", 1, "topics=head", 406),
    ("events-bad-topic", "/eth/v1/events", 0, "topics=heads", 400),
    ("events-no-topic", "/eth/v1/events", 0, "", 400),
];

pub fn all(seeds: &mut Vec<Seed>) {
    for (name, path, accept, fields, _) in API_CASES {
        let mut bytes = vec![api_selector(path, *accept)];
        bytes.extend_from_slice(fields.as_bytes());
        seeds.push(Seed {
            target: "api_params",
            slow: false,
            name: (*name).to_owned(),
            bytes,
        });
    }
}
