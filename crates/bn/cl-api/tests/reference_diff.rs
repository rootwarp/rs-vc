//! JSON and SSZ of a fixed id list, diffed against a reference Beacon API.
//!
//! PR CI runs the in-process fixture against itself. The nightly job sets
//! `REFERENCE_BEACON_API` and `LOCAL_BEACON_API` when Tess's Sepolia stack is
//! reachable. An empty or whitespace-only value counts as unset. Both unset
//! selects fixture mode. One set fails. Both set selects live mode.
//!
//! Soft edges [6.3b] and [6.4] still hold exit 3 until a live reference node
//! run completes. Fixture mode does not close exit 3.
//!
//! Any difference must be in `allowlist.toml` with a reason.

use std::env;

use http::header::ACCEPT;
use http_body_util::{BodyExt, Empty};
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;

#[path = "support/beacon_openapi.rs"]
mod beacon_openapi;
#[path = "support/harness.rs"]
mod harness;

use beacon_openapi::allowlist;
use harness::{hex32, Fixture, GLOAS_SLOT};

/// Block ids and state ids of the exit-3 reference diff.
struct IdSet {
    block_ids: Vec<String>,
    state_ids: Vec<String>,
}

/// Fixture ids: genesis, finalized, justified, 4 slots, and 2 state roots.
fn fixture_ids(fixture: &Fixture) -> IdSet {
    let mut block_ids = vec![
        "genesis".to_owned(),
        "finalized".to_owned(),
        "justified".to_owned(),
    ];
    for n in 0..4 {
        block_ids.push((GLOAS_SLOT + n).to_string());
    }
    let mut state_ids = block_ids.clone();
    state_ids.push(hex32(&fixture.second_state_root));
    state_ids.push(hex32(&fixture.state_root));
    IdSet {
        block_ids,
        state_ids,
    }
}

fn block_uris(id: &str) -> Vec<(String, &'static str)> {
    vec![
        (format!("/eth/v2/beacon/blocks/{id}"), "application/json"),
        (
            format!("/eth/v2/beacon/blocks/{id}"),
            "application/octet-stream",
        ),
        (
            format!("/eth/v1/beacon/blocks/{id}/root"),
            "application/json",
        ),
        (format!("/eth/v1/beacon/headers/{id}"), "application/json"),
    ]
}

fn state_uris(id: &str) -> Vec<(String, &'static str)> {
    vec![
        (
            format!("/eth/v1/beacon/states/{id}/root"),
            "application/json",
        ),
        (
            format!("/eth/v1/beacon/states/{id}/fork"),
            "application/json",
        ),
        (
            format!("/eth/v1/beacon/states/{id}/finality_checkpoints"),
            "application/json",
        ),
    ]
}

fn allowed(id: &str) -> bool {
    allowlist()
        .into_iter()
        .any(|(entry, reason)| entry == id && !reason.is_empty())
}

async fn fixture_fetch(fixture: &Fixture, uri: &str, accept: &str) -> (u16, Vec<u8>) {
    let (status, _, body) = fixture.get_accept(uri, accept).await;
    (status.as_u16(), body)
}

async fn http_fetch(base: &str, uri: &str, accept: &str) -> (u16, Vec<u8>) {
    let client: Client<_, Empty<hyper::body::Bytes>> =
        Client::builder(TokioExecutor::new()).build_http();
    let url = format!("{}{uri}", base.trim_end_matches('/'));
    let request = Request::get(&url)
        .header(ACCEPT, accept)
        .body(Empty::new())
        .expect("request");
    let response = client.request(request).await.expect("the node answers");
    let status = response.status().as_u16();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("the body collects")
        .to_bytes()
        .to_vec();
    (status, body)
}

fn record_diff(diffs: &mut Vec<String>, id: &str, left: (u16, Vec<u8>), right: (u16, Vec<u8>)) {
    if left.0 != 200 || right.0 != 200 {
        diffs.push(format!(
            "{id}: required HTTP 200, got {} vs {}",
            left.0, right.0
        ));
        return;
    }
    if left != right && !allowed(id) {
        diffs.push(format!(
            "{id}: status {} vs {}, {} bytes vs {} bytes",
            left.0,
            right.0,
            left.1.len(),
            right.1.len()
        ));
    }
}

/// Empty and whitespace-only values count as unset.
fn env_text(value: Option<&str>) -> Option<String> {
    value.and_then(|text| {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DiffMode {
    Fixture,
    Live { local: String, reference: String },
}

/// Both unset selects fixture mode. One set is an error. Both set selects live mode.
fn mode_from_values(local: Option<&str>, reference: Option<&str>) -> Result<DiffMode, String> {
    match (env_text(local), env_text(reference)) {
        (None, None) => Ok(DiffMode::Fixture),
        (Some(local), Some(reference)) => Ok(DiffMode::Live { local, reference }),
        (Some(_), None) => {
            Err("LOCAL_BEACON_API is set and REFERENCE_BEACON_API is unset".to_owned())
        }
        (None, Some(_)) => {
            Err("REFERENCE_BEACON_API is set and LOCAL_BEACON_API is unset".to_owned())
        }
    }
}

fn json_body(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|e| panic!("JSON body: {e}"))
}

fn header_slot(body: &[u8]) -> u64 {
    json_body(body)["data"]["header"]["message"]["slot"]
        .as_str()
        .expect("the header slot is a string")
        .parse()
        .expect("the header slot is a u64")
}

fn state_root_hex(body: &[u8]) -> String {
    json_body(body)["data"]["root"]
        .as_str()
        .expect("the state root is a string")
        .to_owned()
}

/// Discover genesis, finalized, justified, 4 finalized slots, and 2 state roots
/// from the reference node.
async fn live_ids(reference: &str) -> IdSet {
    let (status, body) = http_fetch(
        reference,
        "/eth/v1/beacon/headers/finalized",
        "application/json",
    )
    .await;
    assert_eq!(
        status, 200,
        "the reference node returns the finalized header"
    );
    let finalized_slot = header_slot(&body);

    let mut slots = Vec::new();
    let mut cursor = finalized_slot;
    let mut walked = 0u64;
    while slots.len() < 4 && walked < 64 {
        let uri = format!("/eth/v1/beacon/headers/{cursor}");
        let (slot_status, _) = http_fetch(reference, &uri, "application/json").await;
        if slot_status == 200 {
            slots.push(cursor.to_string());
        }
        if cursor == 0 {
            break;
        }
        cursor -= 1;
        walked += 1;
    }
    assert_eq!(
        slots.len(),
        4,
        "the reference node has 4 finalized slots at or below {finalized_slot}"
    );

    let (genesis_status, genesis_body) = http_fetch(
        reference,
        "/eth/v1/beacon/states/genesis/root",
        "application/json",
    )
    .await;
    assert_eq!(
        genesis_status, 200,
        "the reference node returns the genesis state root"
    );
    let (finalized_status, finalized_body) = http_fetch(
        reference,
        "/eth/v1/beacon/states/finalized/root",
        "application/json",
    )
    .await;
    assert_eq!(
        finalized_status, 200,
        "the reference node returns the finalized state root"
    );
    let genesis_root = state_root_hex(&genesis_body);
    let finalized_root = state_root_hex(&finalized_body);
    assert_ne!(
        genesis_root, finalized_root,
        "the reference node has 2 distinct state roots"
    );

    let mut block_ids = vec![
        "genesis".to_owned(),
        "finalized".to_owned(),
        "justified".to_owned(),
    ];
    block_ids.extend(slots);
    let mut state_ids = block_ids.clone();
    state_ids.push(genesis_root);
    state_ids.push(finalized_root);
    IdSet {
        block_ids,
        state_ids,
    }
}

async fn diff_ids<F, Fut>(ids: &IdSet, mut fetch: F, diffs: &mut Vec<String>)
where
    F: FnMut(String, &'static str) -> Fut,
    Fut: std::future::Future<Output = ((u16, Vec<u8>), (u16, Vec<u8>))>,
{
    for id in &ids.block_ids {
        for (uri, accept) in block_uris(id) {
            let (left, right) = fetch(uri.clone(), accept).await;
            record_diff(diffs, &format!("{uri} {accept}"), left, right);
        }
    }
    for id in &ids.state_ids {
        for (uri, accept) in state_uris(id) {
            let (left, right) = fetch(uri.clone(), accept).await;
            record_diff(diffs, &format!("{uri} {accept}"), left, right);
        }
    }
}

#[test]
fn both_unset_selects_fixture_mode() {
    assert_eq!(mode_from_values(None, None), Ok(DiffMode::Fixture));
}

#[test]
fn both_empty_selects_fixture_mode() {
    assert_eq!(mode_from_values(Some(""), Some("")), Ok(DiffMode::Fixture));
    assert_eq!(
        mode_from_values(Some("  "), Some("\t")),
        Ok(DiffMode::Fixture)
    );
}

#[test]
fn only_one_set_is_an_error() {
    let local_only = mode_from_values(Some("http://127.0.0.1:5052"), None);
    assert!(
        local_only.is_err(),
        "only LOCAL_BEACON_API set is an error: {local_only:?}"
    );
    let reference_only = mode_from_values(None, Some("http://127.0.0.1:5052"));
    assert!(
        reference_only.is_err(),
        "only REFERENCE_BEACON_API set is an error: {reference_only:?}"
    );
}

#[test]
fn both_set_selects_live_mode() {
    assert_eq!(
        mode_from_values(Some("http://127.0.0.1:5052"), Some("http://127.0.0.1:5053")),
        Ok(DiffMode::Live {
            local: "http://127.0.0.1:5052".to_owned(),
            reference: "http://127.0.0.1:5053".to_owned(),
        })
    );
}

/// Each required fixture id returns HTTP 200 on its routes.
#[tokio::test]
async fn fixture_required_ids_return_http_200() {
    let fixture = Fixture::start().await;
    let ids = fixture_ids(&fixture);
    assert_ne!(
        fixture.second_state_root, fixture.state_root,
        "the fixture has 2 distinct state roots"
    );
    for id in &ids.block_ids {
        for (uri, accept) in block_uris(id) {
            let (status, body) = fixture_fetch(&fixture, &uri, accept).await;
            assert_eq!(
                status,
                200,
                "{uri} {accept} returns HTTP 200, got {status} ({} bytes)",
                body.len()
            );
        }
    }
    for id in &ids.state_ids {
        for (uri, accept) in state_uris(id) {
            let (status, body) = fixture_fetch(&fixture, &uri, accept).await;
            assert_eq!(
                status,
                200,
                "{uri} {accept} returns HTTP 200, got {status} ({} bytes)",
                body.len()
            );
        }
    }
}

/// Diff the fixed id list. Unexplained differences fail the test.
#[tokio::test]
async fn reference_diff() {
    let local = env::var("LOCAL_BEACON_API").ok();
    let reference = env::var("REFERENCE_BEACON_API").ok();
    let mode = mode_from_values(local.as_deref(), reference.as_deref())
        .unwrap_or_else(|err| panic!("{err}"));
    match &mode {
        DiffMode::Fixture => println!("reference_diff mode: fixture"),
        DiffMode::Live { .. } => println!("reference_diff mode: live"),
    }

    let fixture = Fixture::start().await;
    let ids = fixture_ids(&fixture);
    assert!(
        ids.block_ids.iter().any(|id| id == "genesis")
            && ids.block_ids.iter().any(|id| id == "finalized")
            && ids.block_ids.iter().any(|id| id == "justified"),
        "the id list has genesis, finalized, and justified"
    );
    assert_eq!(
        ids.block_ids
            .iter()
            .filter(|id| id.chars().all(|c| c.is_ascii_digit()))
            .count(),
        4,
        "the id list has 4 finalized slots"
    );
    assert_eq!(
        ids.state_ids
            .iter()
            .filter(|id| id.starts_with("0x"))
            .count(),
        2,
        "the id list has 2 state roots"
    );

    let mut diffs = Vec::new();
    match mode {
        DiffMode::Live { local, reference } => {
            let ids = live_ids(&reference).await;
            diff_ids(
                &ids,
                |uri, accept| {
                    let local = local.clone();
                    let reference = reference.clone();
                    async move {
                        let left = http_fetch(&local, &uri, accept).await;
                        let right = http_fetch(&reference, &uri, accept).await;
                        (left, right)
                    }
                },
                &mut diffs,
            )
            .await;
        }
        DiffMode::Fixture => {
            let other = Fixture::start().await;
            diff_ids(
                &ids,
                |uri, accept| {
                    let fixture = &fixture;
                    let other = &other;
                    async move {
                        let left = fixture_fetch(fixture, &uri, accept).await;
                        let right = fixture_fetch(other, &uri, accept).await;
                        (left, right)
                    }
                },
                &mut diffs,
            )
            .await;
        }
    }

    assert!(
        diffs.is_empty(),
        "unexplained JSON/SSZ differences: {diffs:#?}"
    );
}
