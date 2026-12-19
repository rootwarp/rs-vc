//! `api_params`: the path and the query string of one Beacon API `GET` request, through cl-api's
//! public router over in-memory blocks and states.
//!
//! The first byte selects the route (its low five bits, an index into [`ROUTES`] modulo its length)
//! and the `Accept` header (its top two bits, [`ACCEPTS`]). The rest is fields that line feeds
//! separate: one for each path parameter, then the query string. A byte that a URI cannot hold is
//! percent-encoded, and `%` stays, so an input can hold its own escapes.
//!
//! - No answer is 500: the blocks and states are valid, so only a parameter could cause it.
//! - Each status is declared: in the pinned beacon-APIs document, or in [`ROUTES`] for the rules
//!   that cl-api adds.
//! - A malformed block or state ID gets 400, and a valid one does not.
//!
//! No cl-p2p and no event subscription is behind the router, so `identity`, the peer routes and
//! `events` answer 503 once their parameters are read.

use crate::{timed, E};
use axum::body::{to_bytes, Body};
use axum::http::header::ACCEPT;
use axum::http::Request;
use axum::Router;
use beacon_api_types::Spec;
use cl_api::network::NodeNetwork;
use cl_api::node_state::{ChainHead, NodeState, SlotClock};
use cl_api::routes::beacon::{
    BeaconBlocks, BeaconStates, Catalog, GeneratedState, GenesisInfo, Preset, SignedHeader,
    StateCatalog,
};
use cl_api::routes::config::ConfigData;
use cl_api::server::{router, ApiState};
use cl_api::sse::EventHub;
use consensus_types::ForkName;
use network_config::{ChainConfig, Network};
use p2p_wire::testkit;
use ssz::Encode;
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tower::ServiceExt;

/// Each route, with the statuses that cl-api adds to the beacon-APIs document's: 406 for an
/// `Accept` without the type of the route, 503 without a backend, 413 for a list over the byte budget, and the 400 of
/// the peer filters. The document has no `events` here, so all of its statuses are listed.
pub const ROUTES: [(&str, &[u16]); 21] = [
    ("/eth/v1/node/health", &[]),
    ("/eth/v1/node/syncing", &[406]),
    ("/eth/v1/node/version", &[406]),
    ("/eth/v1/node/identity", &[406, 503]),
    ("/eth/v1/node/peers", &[400, 406, 503]),
    ("/eth/v1/node/peers/{peer_id}", &[406, 503]),
    ("/eth/v1/node/peer_count", &[406, 503]),
    ("/eth/v1/config/spec", &[406]),
    ("/eth/v1/config/fork_schedule", &[406]),
    ("/eth/v1/config/deposit_contract", &[406]),
    ("/eth/v1/beacon/genesis", &[406]),
    ("/eth/v1/beacon/headers", &[406]),
    ("/eth/v1/beacon/headers/{block_id}", &[406]),
    ("/eth/v2/beacon/blocks/{block_id}", &[]),
    ("/eth/v1/beacon/blocks/{block_id}/root", &[406]),
    ("/eth/v1/beacon/states/{state_id}/root", &[406]),
    (
        "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
        &[406],
    ),
    ("/eth/v1/beacon/states/{state_id}/fork", &[406]),
    ("/eth/v1/beacon/states/{state_id}/validators", &[406, 413]),
    (
        "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
        &[406],
    ),
    ("/eth/v1/events", &[200, 400, 406, 503]),
];

/// The `Accept` headers that the first byte selects. The first two take JSON.
pub const ACCEPTS: [Option<&str>; 4] = [
    None,
    Some("application/json"),
    Some("application/octet-stream"),
    Some("text/html"),
];

/// The bits of the first byte that select the route.
const ROUTE_MASK: u8 = 0x1f;
const _: () = assert!(ROUTES.len() <= ROUTE_MASK as usize + 1);

/// The Fulu block of the catalog, at Sepolia's first Fulu slot.
const FULU: (u64, [u8; 32]) = (272_640 * 32, [0xf1; 32]);
/// The head block of the catalog and the slot of its one state, at Sepolia's first Gloas slot.
const GLOAS: (u64, [u8; 32]) = (353_024 * 32, [0x61; 32]);
/// The validators of the state.
const VALIDATORS: u64 = 64;
/// More than any body here: the validator list takes under 64 KiB.
const MAX_BODY: usize = 1 << 20;

/// The first byte for the route `path` and the header `ACCEPTS[accept]`.
pub fn api_selector(path: &str, accept: u8) -> u8 {
    let index = ROUTES.iter().position(|(route, _)| *route == path);
    let index = index.expect("a path of ROUTES");
    u8::try_from(index).expect("under the mask") | (accept << 6)
}

/// `api_params`: see the module docs. Returns the status; `None` for an input that is no request (a
/// path parameter is missing or empty, or the URI is too long).
pub fn api_params(data: &[u8]) -> Option<u16> {
    let (&selector, rest) = data.split_first()?;
    let (path, own) = ROUTES[usize::from(selector & ROUTE_MASK) % ROUTES.len()];
    let accept = usize::from(selector >> 6);
    let mut fields = rest.split(|byte| *byte == b'\n');
    let mut uri = String::new();
    let mut ids = Vec::new();
    for part in path.split('/').skip(1) {
        uri.push('/');
        if part.starts_with('{') {
            let id = fields.next().filter(|id| !id.is_empty())?;
            escape(&mut uri, id);
            ids.push(id);
        } else {
            uri.push_str(part);
        }
    }
    if let Some(query) = fields.next().filter(|query| !query.is_empty()) {
        uri.push('?');
        escape(&mut uri, query);
    }
    let mut request = Request::get(uri.as_str());
    if let Some(value) = ACCEPTS[accept] {
        request = request.header(ACCEPT, value);
    }
    let status = status_of(request.body(Body::empty()).ok()?);

    assert_ne!(status, 500, "{uri}");
    assert!(
        status == 200 || own.contains(&status) || spec().response(path, status).is_some(),
        "{uri}: status {status} is not declared"
    );
    let takes_json = accept < 2;
    let names_object = path.contains("{block_id}") || path.contains("{state_id}");
    // An ID with its own escapes is another ID once decoded.
    if takes_json && names_object && !ids[0].contains(&b'%') {
        if !is_object_id(ids[0]) {
            assert_eq!(status, 400, "{uri}: a malformed ID");
        } else if ids.len() == 1 && !path.ends_with("/validators") {
            assert_ne!(status, 400, "{uri}: a valid ID");
        }
    }
    Some(status)
}

/// Appends `field` to `uri`, each byte that is not a path or query character percent-encoded. `/`,
/// `?` and `#` are too, so a field never ends early.
fn escape(uri: &mut String, field: &[u8]) {
    for &byte in field {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@%".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("a String takes every write");
        }
    }
}

/// Whether `id` is a block or state ID of the beacon-APIs: a name, a slot or a root.
fn is_object_id(id: &[u8]) -> bool {
    if let Some(digits) = id.strip_prefix(b"0x") {
        return digits.len() == 64 && digits.iter().all(u8::is_ascii_hexdigit);
    }
    let text = std::str::from_utf8(id).unwrap_or_default();
    matches!(text, "head" | "genesis" | "finalized" | "justified")
        || (text.bytes().all(|byte| byte.is_ascii_digit()) && text.parse::<u64>().is_ok())
}

/// The status of the answer to `request`, whose whole body is read.
fn status_of(request: Request<Body>) -> u16 {
    thread_local! {
        static ROUTER: Router = router(state(), Duration::from_secs(5));
    }
    let app = ROUTER.with(Router::clone);
    timed::runtime().block_on(async {
        let response = app
            .oneshot(request)
            .await
            .unwrap_or_else(|never| match never {});
        let status = response.status().as_u16();
        to_bytes(response.into_body(), MAX_BODY)
            .await
            .expect("the whole body is read");
        status
    })
}

/// The pinned beacon-APIs document.
fn spec() -> &'static Spec {
    static SPEC: OnceLock<Spec> = OnceLock::new();
    SPEC.get_or_init(Spec::load)
}

/// cl-api at the head of the two blocks and the state, on Sepolia's config.
fn state() -> ApiState {
    let chain = ChainConfig::load(Network::Sepolia).expect("the pinned Sepolia config");
    let genesis = Network::Sepolia.genesis().expect("Sepolia's genesis");
    let slot_ms = chain.slot_duration_ms();
    let now = Duration::from_millis(genesis.genesis_time * 1000 + GLOAS.0 * slot_ms);
    let node = NodeState::new(SlotClock::with_now(
        genesis.genesis_time,
        slot_ms,
        move || now,
    ));
    node.record_head(ChainHead {
        head_slot: GLOAS.0,
        optimistic: false,
        el_offline: false,
    });

    let blocks = Catalog::new();
    let fulu = testkit::fulu_block::<E>(FULU.0).as_ssz_bytes();
    blocks.insert(header(FULU, [1; 32], ForkName::Fulu), true, false, true);
    blocks.set_ssz(FULU.1, fulu);
    let gloas = testkit::gloas_block::<E>(GLOAS.0).as_ssz_bytes();
    blocks.insert(header(GLOAS, FULU.1, ForkName::Gloas), false, false, true);
    blocks.set_ssz(GLOAS.1, gloas);
    blocks.set_head(GLOAS.1);
    blocks.set_justified(FULU.1);

    let states = StateCatalog::new();
    let root = states.insert_generated(GeneratedState {
        slot: GLOAS.0,
        count: VALIDATORS,
        epoch: GLOAS.0 / 32,
        finalized: true,
        store_optimistic: false,
        stamp_slot: GLOAS.0,
        probe: None,
    });
    states.mark_finalized(root);
    states.mark_justified(root);

    ApiState {
        node,
        network: NodeNetwork::absent(),
        config: Arc::new(ConfigData::new(&chain).expect("the Sepolia config is whole")),
        events: EventHub::new(),
        blocks: BeaconBlocks::Catalog(blocks),
        states: BeaconStates::Catalog(states),
        chain: None,
        genesis: Some(GenesisInfo {
            genesis_time: genesis.genesis_time,
            genesis_validators_root: genesis.genesis_validators_root,
            genesis_fork_version: chain.genesis_fork_version(),
        }),
        preset: Preset::Mainnet,
        schedule: *chain.fork_schedule(),
    }
}

/// A header with a fixed root: the catalog finds a block by the root that it is given.
fn header((slot, root): (u64, [u8; 32]), parent_root: [u8; 32], fork: ForkName) -> SignedHeader {
    SignedHeader {
        slot,
        proposer_index: 3,
        parent_root,
        state_root: [2; 32],
        body_root: [3; 32],
        signature: [0xaa; 96],
        root,
        fork,
    }
}
