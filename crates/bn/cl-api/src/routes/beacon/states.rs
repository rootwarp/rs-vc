//! `/eth/v1/beacon/states/{state_id}`: root, fork, finality checkpoints and validators.
//!
//! The fork of the head state comes from cl-chain (`QueryService/GetStateSummary`), so it needs no
//! stored state. For the rest, cl-store `GetState` is the read. A snapshot the table does not hold is 404, and these
//! routes do not invent a body. A validator id list over 64 is 414. Unknown ids are omitted.
//! The catalog answers 413 when a list is past its byte budget, and sends no array.
//! A stored unfiltered list is streamed. Overload or a timeout before the first byte is 503
//! and sends no array. A failure after that byte does not close the JSON.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, RawQuery, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use ethswarm_proto::chain as chain_pb;
use ethswarm_proto::chain::query_service_client::QueryServiceClient;
use ethswarm_proto::common::ReadStamp;
use ethswarm_proto::store::store_service_client::StoreServiceClient;
use ethswarm_proto::store::{self as store_pb, block_id};
use futures_util::stream;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, StatusCode};
use ipc::frame::Inbound;
use ipc::uds::PeerCheckedConnector;
use ipc::Link;
use network_config::FAR_FUTURE_EPOCH;
use serde_json::{json, Value};
use tonic::transport::{Channel, Endpoint};

use super::id::{parse_state_id, BlockId};
use super::source::{Stamp, STORE_ABSENT, STORE_DOWN};
use crate::node_state::NodeState;
use crate::server::{json_bytes, json_response, ApiError, ApiState, JsonOnly};

const CHUNK: usize = 32;
const ROW_JSON_CEILING: usize = 640;
const LIST_BYTE_BUDGET: usize = 1 << 30;
const MAX_VALIDATOR_IDS: usize = 64;
const STATE_JSON_LIMIT: usize = 16_777_216;
/// JSON max plus the protobuf around it. tonic's default would still accept a huge frame.
const STATE_DECODE_LIMIT: usize = STATE_JSON_LIMIT + 64 * 1024;
const PARAMS_LIMIT: usize = 65_536;

const CHAIN_DEADLINE: Duration = Duration::from_secs(5);

const CHAIN_DOWN: &str = "Beacon chain is unavailable";
const STATE_NOT_FOUND: &str = "State not found";
const VALIDATOR_NOT_FOUND: &str = "Validator not found";
const TOO_MANY_IDS: &str = "Too many validator IDs in request";
const STATE_BAD: &str = "Stored state could not be decoded";
const STATE_REJECTED: &str = "Beacon store rejected the request";
const OVER_BUDGET: &str = "The validator list exceeds the request budget";

const PATH_ROOT: &str = "root";
const PATH_FORK: &str = "fork";
const PATH_FINALITY: &str = "finality_checkpoints";
const PATH_VALIDATORS: &str = "validators";

const GENERATED_BALANCE: u64 = 32_000_000_000;

const STATUSES: [&str; 9] = [
    "pending_initialized",
    "pending_queued",
    "active_ongoing",
    "active_exiting",
    "active_slashed",
    "exited_unslashed",
    "exited_slashed",
    "withdrawal_possible",
    "withdrawal_done",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StateError {
    NotFound,
    ValidatorNotFound,
    Unavailable(&'static str),
    Server(&'static str),
    Budget,
}

#[derive(Clone, Copy)]
struct Checkpoint {
    epoch: u64,
    root: [u8; 32],
}

#[derive(Clone, Copy)]
struct Fork {
    previous_version: [u8; 4],
    current_version: [u8; 4],
    epoch: u64,
}

#[derive(Clone, Copy)]
struct Finality {
    previous_justified: Checkpoint,
    current_justified: Checkpoint,
    finalized: Checkpoint,
}

struct Life {
    balance: u64,
    slashed: bool,
    activation_eligibility_epoch: u64,
    activation_epoch: u64,
    exit_epoch: u64,
    withdrawable_epoch: u64,
}

#[derive(Clone)]
struct ValidatorRow {
    index: u64,
    balance: u64,
    status: &'static str,
    pubkey: [u8; 48],
    withdrawal_credentials: [u8; 32],
    effective_balance: u64,
    slashed: bool,
    activation_eligibility_epoch: u64,
    activation_epoch: u64,
    exit_epoch: u64,
    withdrawable_epoch: u64,
}

struct StateMeta {
    slot: u64,
    stamp_slot: u64,
    finalized: bool,
    store_optimistic: bool,
}

enum RowSource {
    Rows(Arc<Vec<ValidatorRow>>),
    Generated {
        count: u64,
        epoch: u64,
        probe: Option<LiveProbe>,
    },
}

impl RowSource {
    fn len(&self) -> u64 {
        match self {
            Self::Rows(rows) => u64::try_from(rows.len()).expect("row count fits"),
            Self::Generated { count, .. } => *count,
        }
    }
}

#[derive(Clone)]
enum ValidatorKey {
    Index(u64),
    Pubkey([u8; 48]),
}

impl ValidatorKey {
    fn json(&self) -> String {
        match self {
            Self::Index(index) => index.to_string(),
            Self::Pubkey(pubkey) => super::hex(pubkey),
        }
    }

    fn matches(&self, row: &ValidatorRow) -> bool {
        match self {
            Self::Index(index) => row.index == *index,
            Self::Pubkey(pubkey) => row.pubkey == *pubkey,
        }
    }
}

struct ValidatorQuery {
    ids: Vec<ValidatorKey>,
    statuses: Vec<String>,
}

/// Counts generated rows held at once. `Relaxed`: one task polls the body.
#[derive(Clone, Debug)]
pub struct LiveProbe {
    live: Arc<AtomicUsize>,
    max: Arc<AtomicUsize>,
}

impl LiveProbe {
    #[must_use]
    pub fn new() -> Self {
        Self {
            live: Arc::new(AtomicUsize::new(0)),
            max: Arc::new(AtomicUsize::new(0)),
        }
    }

    #[must_use]
    pub fn max(&self) -> usize {
        self.max.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn live(&self) -> usize {
        self.live.load(Ordering::Relaxed)
    }

    fn enter(&self) -> Guard {
        let now = self.live.fetch_add(1, Ordering::Relaxed) + 1;
        self.max.fetch_max(now, Ordering::Relaxed);
        Guard {
            probe: self.clone(),
        }
    }
}

impl Default for LiveProbe {
    fn default() -> Self {
        Self::new()
    }
}

struct Guard {
    probe: LiveProbe,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.probe.live.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Held {
    row: ValidatorRow,
    /// Dropped with the row. Unread on purpose: `Drop` releases the live-row probe.
    #[allow(dead_code)]
    guard: Option<Guard>,
}

/// One lifecycle for every validator. A stamp slot of 0 is rejected; use at least 1.
pub struct GeneratedState {
    pub slot: u64,
    pub count: u64,
    pub epoch: u64,
    pub finalized: bool,
    pub store_optimistic: bool,
    pub stamp_slot: u64,
    pub probe: Option<LiveProbe>,
}

struct Snap {
    slot: u64,
    epoch: u64,
    root: [u8; 32],
    fork: Fork,
    finality: Finality,
    finalized: bool,
    store_optimistic: bool,
    stamp_slot: u64,
    count: u64,
    probe: Option<LiveProbe>,
}

#[derive(Default)]
struct States {
    by_slot: HashMap<u64, Arc<Snap>>,
    by_root: HashMap<[u8; 32], Arc<Snap>>,
    head: Option<Arc<Snap>>,
    finalized: Option<Arc<Snap>>,
    justified: Option<Arc<Snap>>,
}

/// In-memory states for tests. A process with `store_socket` uses [`BeaconStates::Store`].
#[derive(Clone)]
pub struct StateCatalog {
    inner: Arc<Mutex<States>>,
}

impl StateCatalog {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(States::default())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, States> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn insert_generated(&self, state: GeneratedState) -> [u8; 32] {
        let mut root = [0x5a; 32];
        root[..8].copy_from_slice(&state.slot.to_le_bytes());
        root[8..16].copy_from_slice(&state.count.to_le_bytes());
        let snap = Arc::new(Snap {
            slot: state.slot,
            epoch: state.epoch,
            root,
            fork: Fork {
                previous_version: [0, 0, 0, 1],
                current_version: [0, 0, 0, 2],
                epoch: state.epoch,
            },
            finality: Finality {
                previous_justified: Checkpoint {
                    epoch: 1,
                    root: [0x11; 32],
                },
                current_justified: Checkpoint {
                    epoch: 2,
                    root: [0x22; 32],
                },
                finalized: Checkpoint {
                    epoch: 3,
                    root: [0x33; 32],
                },
            },
            finalized: state.finalized,
            store_optimistic: state.store_optimistic,
            stamp_slot: state.stamp_slot,
            count: state.count,
            probe: state.probe,
        });
        let mut states = self.lock();
        states.by_slot.insert(state.slot, Arc::clone(&snap));
        states.by_root.insert(root, Arc::clone(&snap));
        states.head = Some(snap);
        root
    }

    pub fn mark_finalized(&self, root: [u8; 32]) {
        let mut states = self.lock();
        states.finalized = states.by_root.get(&root).cloned();
    }

    pub fn mark_justified(&self, root: [u8; 32]) {
        let mut states = self.lock();
        states.justified = states.by_root.get(&root).cloned();
    }

    fn find(&self, id: BlockId) -> Result<Arc<Snap>, StateError> {
        let states = self.lock();
        let snap = match id {
            BlockId::Head => states.head.clone(),
            BlockId::Finalized => states.finalized.clone(),
            BlockId::Justified => states.justified.clone(),
            BlockId::Genesis => states.by_slot.get(&0).cloned(),
            BlockId::Slot(slot) => states.by_slot.get(&slot).cloned(),
            BlockId::Root(root) => states.by_root.get(&root).cloned(),
        };
        snap.ok_or(StateError::NotFound)
    }
}

impl Default for StateCatalog {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
pub struct StateClient {
    client: StoreServiceClient<Channel>,
    link: Link,
}

impl StateClient {
    async fn fetch(
        &self,
        id: BlockId,
        path: &str,
        params: &[u8],
    ) -> Result<(Vec<u8>, StateMeta), StateError> {
        if params.len() > PARAMS_LIMIT {
            return Err(StateError::Server(STATE_REJECTED));
        }
        let mut client = self.client.clone();
        let response = client
            .get_state(state_request(id, path, params.to_vec()))
            .await
            .map_err(status_error)?;
        let body = response.into_inner();
        let Some(read) = body.meta.as_ref() else {
            return Err(StateError::Server(STATE_BAD));
        };
        // A json field over the proto's 16 MiB is not buffered, even after the frame cap.
        if body.json.len() > STATE_JSON_LIMIT {
            return Err(StateError::Server(STATE_BAD));
        }
        // Empty json is a missing state. An unknown validator is `{"data":[]}`, not empty bytes.
        if body.json.is_empty() {
            return Err(StateError::NotFound);
        }
        Ok((body.json, state_meta(read)?))
    }

    /// Unfiltered validator rows, one store chunk at a time. The first body decides the status:
    /// no body, an error, or a dropped envelope is 503 and sends no array. A later failure
    /// aborts the HTTP body. The flags come from the same `ReadMeta` as [`Self::fetch`].
    async fn stream_unfiltered(
        &self,
        id: BlockId,
        node: &NodeState,
    ) -> Result<Response, StateError> {
        let request = store_pb::GetValidatorsRequest {
            id: Some(wire_state_id(id)),
            by_block_root: false,
            params_json: Vec::new(),
            hello: Some(self.link.local()),
        };
        let mut client = self.client.clone();
        let response = client.get_validators(request).await.map_err(status_error)?;
        let mut guarded = self
            .link
            .open(Inbound::from_server(response.into_inner()))
            .await
            .map_err(|_| StateError::Unavailable(STORE_DOWN))?;
        let Some(first) = guarded
            .body()
            .await
            .map_err(|_| StateError::Unavailable(STORE_DOWN))?
        else {
            // Hello and then nothing is not an empty list. An empty list is one chunk.
            return Err(StateError::Unavailable(STORE_DOWN));
        };
        if first.body.error.is_some() || !first.dropped.is_empty() {
            return Err(StateError::Unavailable(STORE_DOWN));
        }
        let Some(read) = first.body.meta.as_ref() else {
            return Err(StateError::Server(STATE_BAD));
        };
        let meta = state_meta(read)?;
        let Some(chunk) = first.body.chunk else {
            return Err(StateError::Server(STATE_BAD));
        };
        let (optimistic, finalized) = flags(node, &meta);
        Ok(open_validator_body(
            optimistic, finalized, chunk.ssz, guarded,
        ))
    }

    async fn stream_ssz(&self, id: BlockId) -> Result<SszStream, StateError> {
        let request = store_pb::GetStateSszRequest {
            id: Some(wire_state_id(id)),
            by_block_root: false,
            hello: Some(self.link.local()),
        };
        let mut client = self.client.clone();
        let response = client.get_state_ssz(request).await.map_err(status_error)?;
        let mut guarded = self
            .link
            .open(Inbound::from_server(response.into_inner()))
            .await
            .map_err(|_| StateError::Unavailable(STORE_DOWN))?;
        let Some(first) = guarded
            .body()
            .await
            .map_err(|_| StateError::Unavailable(STORE_DOWN))?
        else {
            return Err(StateError::Unavailable(STORE_DOWN));
        };
        if first.body.error.is_some() || !first.dropped.is_empty() {
            return Err(StateError::Unavailable(STORE_DOWN));
        }
        if first.body.ssz_len == 0 || first.body.ssz_len > MAX_STATE_SSZ {
            return Err(StateError::Server(STATE_BAD));
        }
        let Some(chunk) = first.body.chunk else {
            return Err(StateError::Server(STATE_BAD));
        };
        Ok(SszStream {
            len: first.body.ssz_len,
            slot: chunk.slot,
            first: chunk.ssz,
            rest: guarded,
        })
    }
}

/// One stored state, opened on its first SSZ chunk.
pub(crate) struct SszStream {
    len: u64,
    slot: u64,
    first: Vec<u8>,
    rest: ipc::link::Guarded<tonic::Streaming<store_pb::GetStateSszResponse>>,
}

impl SszStream {
    /// The SSZ response. `Content-Length` is the stored size. A later chunk failure aborts the body.
    pub(crate) fn into_response(self) -> Response {
        let len = self.len;
        let body = Body::from_stream(stream::unfold(
            SszFeed::First {
                bytes: self.first,
                rest: self.rest,
                seen: 0,
                len,
            },
            next_ssz_piece,
        ));
        (
            StatusCode::OK,
            [
                (
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (http::header::CONTENT_LENGTH, HeaderValue::from(len)),
            ],
            body,
        )
            .into_response()
    }

    pub(crate) fn slot(&self) -> u64 {
        self.slot
    }
}

enum SszFeed {
    First {
        bytes: Vec<u8>,
        rest: ipc::link::Guarded<tonic::Streaming<store_pb::GetStateSszResponse>>,
        seen: u64,
        len: u64,
    },
    Rest {
        rest: ipc::link::Guarded<tonic::Streaming<store_pb::GetStateSszResponse>>,
        seen: u64,
        len: u64,
    },
    Done,
}

async fn next_ssz_piece(feed: SszFeed) -> Option<(Result<Bytes, std::io::Error>, SszFeed)> {
    match feed {
        SszFeed::Done => None,
        SszFeed::First {
            bytes,
            rest,
            seen,
            len,
        } => {
            let seen = seen.saturating_add(bytes.len() as u64);
            Some((Ok(Bytes::from(bytes)), SszFeed::Rest { rest, seen, len }))
        }
        SszFeed::Rest {
            mut rest,
            seen,
            len,
        } => match rest.body().await {
            Ok(None) if seen == len => None,
            Ok(None) => Some((Err(ssz_abort()), SszFeed::Done)),
            Ok(Some(accepted)) => match ssz_piece_of(accepted) {
                Ok(bytes) => {
                    let seen = seen.saturating_add(bytes.len() as u64);
                    if seen > len {
                        Some((Err(ssz_abort()), SszFeed::Done))
                    } else {
                        Some((Ok(bytes), SszFeed::Rest { rest, seen, len }))
                    }
                }
                Err(err) => Some((Err(err), SszFeed::Done)),
            },
            Err(err) => {
                tracing::warn!(error = %err, "state SSZ stopped");
                Some((Err(ssz_abort()), SszFeed::Done))
            }
        },
    }
}

fn ssz_piece_of(
    accepted: ipc::link::Accepted<store_pb::GetStateSszResponseBody>,
) -> Result<Bytes, std::io::Error> {
    if !accepted.dropped.is_empty() || accepted.body.error.is_some() {
        return Err(ssz_abort());
    }
    match accepted.body.chunk {
        Some(chunk) => Ok(Bytes::from(chunk.ssz)),
        None => Err(ssz_abort()),
    }
}

fn ssz_abort() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "state SSZ stopped")
}

/// `GET /eth/v2/debug/beacon/states/{state_id}`: SSZ of a stored snapshot.
pub(crate) async fn debug_state_ssz(
    headers: &http::HeaderMap,
    state: &ApiState,
    raw: &str,
) -> Response {
    let id = match parse_state_id(raw) {
        Ok(id) => id,
        Err(err) => return err.into_response(),
    };
    match crate::server::negotiate(headers, true) {
        Ok(crate::server::Encoding::Ssz) => {}
        Ok(crate::server::Encoding::Json) => {
            return ApiError::not_acceptable().into_response();
        }
        Err(err) => return err.into_response(),
    }
    let stream = match state.states.stream_ssz(id).await {
        Ok(stream) => stream,
        Err(err) => return fail(err).into_response(),
    };
    let fork = match state_fork(state, stream.slot()) {
        Some(fork) => fork,
        None => {
            return ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, STATE_BAD).into_response();
        }
    };
    crate::server::with_consensus_version(stream.into_response(), fork)
}

fn state_fork(state: &ApiState, slot: u64) -> Option<network_config::ForkName> {
    match state.preset {
        super::Preset::Mainnet => {
            consensus_types::forked::fork_at_slot::<consensus_types::Mainnet>(&state.schedule, slot)
                .ok()
        }
        super::Preset::Minimal => {
            consensus_types::forked::fork_at_slot::<consensus_types::Minimal>(&state.schedule, slot)
                .ok()
        }
    }
}

/// 1 GiB, the proto bound of a stored `BeaconState`.
const MAX_STATE_SSZ: u64 = 1 << 30;

/// Absent answers 503. Store calls `GetState` and does not invent a state.
#[derive(Clone)]
pub enum BeaconStates {
    Catalog(StateCatalog),
    Store(StateClient),
    Absent,
}

impl BeaconStates {
    /// Decode limit is 16 MiB of JSON plus 64 KiB. A larger frame becomes 503.
    /// `link` is the hello the validator stream negotiates with cl-store.
    #[must_use]
    pub fn connect(socket: &Path, uid: u32, link: Link) -> Self {
        let connector = PeerCheckedConnector::new(socket, uid);
        let channel =
            Endpoint::from_static("http://localhost").connect_with_connector_lazy(connector);
        Self::Store(StateClient {
            client: StoreServiceClient::new(channel).max_decoding_message_size(STATE_DECODE_LIMIT),
            link,
        })
    }

    /// The stored SSZ of `id`, streamed from cl-store. The catalog holds no SSZ.
    pub(crate) async fn stream_ssz(&self, id: BlockId) -> Result<SszStream, StateError> {
        match self {
            Self::Catalog(_) | Self::Absent => Err(StateError::Unavailable(STORE_ABSENT)),
            Self::Store(store) => store.stream_ssz(id).await,
        }
    }

    /// `Some` is the HTTP body of an unfiltered store list. `None` is the catalog, which streams
    /// its own rows. A failure here is before any body byte.
    async fn stream_validators(
        &self,
        id: BlockId,
        node: &NodeState,
    ) -> Result<Option<Response>, StateError> {
        match self {
            Self::Catalog(_) => Ok(None),
            Self::Absent => Err(StateError::Unavailable(STORE_ABSENT)),
            Self::Store(store) => store.stream_unfiltered(id, node).await.map(Some),
        }
    }

    async fn read<T>(
        &self,
        id: BlockId,
        path: &str,
        from_snap: impl Fn(&Snap) -> T,
        decode: impl Fn(&[u8]) -> Result<T, StateError>,
    ) -> Result<(T, StateMeta), StateError> {
        match self {
            Self::Absent => Err(StateError::Unavailable(STORE_ABSENT)),
            Self::Catalog(catalog) => {
                let snap = catalog.find(id)?;
                Ok((from_snap(&snap), meta_of(&snap)))
            }
            Self::Store(store) => {
                let (json, meta) = store.fetch(id, path, &[]).await?;
                Ok((decode(&json)?, meta))
            }
        }
    }

    async fn root(&self, id: BlockId) -> Result<([u8; 32], StateMeta), StateError> {
        self.read(id, PATH_ROOT, |snap| snap.root, decode_root)
            .await
    }

    async fn fork(&self, id: BlockId) -> Result<(Fork, StateMeta), StateError> {
        self.read(id, PATH_FORK, |snap| snap.fork, decode_fork)
            .await
    }

    async fn finality(&self, id: BlockId) -> Result<(Finality, StateMeta), StateError> {
        self.read(id, PATH_FINALITY, |snap| snap.finality, decode_finality)
            .await
    }

    async fn validators(
        &self,
        id: BlockId,
        query: &ValidatorQuery,
    ) -> Result<(StateMeta, RowSource), StateError> {
        match self {
            Self::Absent => Err(StateError::Unavailable(STORE_ABSENT)),
            Self::Catalog(catalog) => {
                let snap = catalog.find(id)?;
                Ok((meta_of(&snap), catalog_source(&snap, query)?))
            }
            Self::Store(store) => {
                let params = params_of(query)?;
                let (json, meta) = store.fetch(id, PATH_VALIDATORS, &params).await?;
                let rows = decode_rows(&json)?;
                let rows = if query.ids.is_empty() && query.statuses.is_empty() {
                    rows
                } else {
                    pick_rows(&rows, query)
                };
                Ok((meta, RowSource::Rows(Arc::new(rows))))
            }
        }
    }

    async fn validator(
        &self,
        id: BlockId,
        key: &ValidatorKey,
    ) -> Result<(StateMeta, ValidatorRow), StateError> {
        let query = ValidatorQuery {
            ids: vec![key.clone()],
            statuses: Vec::new(),
        };
        let (meta, source) = self.validators(id, &query).await?;
        let row = match source {
            RowSource::Rows(rows) => rows.first().cloned(),
            RowSource::Generated { .. } => None,
        };
        row.map(|row| (meta, row))
            .ok_or(StateError::ValidatorNotFound)
    }
}

fn meta_of(snap: &Snap) -> StateMeta {
    StateMeta {
        slot: snap.slot,
        stamp_slot: snap.stamp_slot,
        finalized: snap.finalized,
        store_optimistic: snap.store_optimistic,
    }
}

fn catalog_source(snap: &Snap, query: &ValidatorQuery) -> Result<RowSource, StateError> {
    if query.ids.is_empty() {
        let status = generated_status(snap.epoch);
        if !query.statuses.is_empty() && !status_selected(status, &query.statuses) {
            return Ok(RowSource::Rows(Arc::new(Vec::new())));
        }
        // The count is known before any row exists, so over budget returns before the body.
        if exceeds_budget(snap.count) {
            return Err(StateError::Budget);
        }
        return Ok(RowSource::Generated {
            count: snap.count,
            epoch: snap.epoch,
            probe: snap.probe.clone(),
        });
    }
    Ok(RowSource::Rows(Arc::new(pick_generated(
        snap.count, snap.epoch, query,
    ))))
}

fn exceeds_budget(count: u64) -> bool {
    count.saturating_mul(ROW_JSON_CEILING as u64) > LIST_BYTE_BUDGET as u64
}

/// Beacon-APIs status, in the order lighthouse uses. `withdrawal_*` reads `balance`.
fn status_of(life: &Life, epoch: u64) -> &'static str {
    if life.activation_epoch > epoch {
        if life.activation_eligibility_epoch == FAR_FUTURE_EPOCH {
            "pending_initialized"
        } else {
            "pending_queued"
        }
    } else if life.exit_epoch > epoch {
        if life.slashed {
            "active_slashed"
        } else if life.exit_epoch == FAR_FUTURE_EPOCH {
            "active_ongoing"
        } else {
            "active_exiting"
        }
    } else if life.withdrawable_epoch > epoch {
        if life.slashed {
            "exited_slashed"
        } else {
            "exited_unslashed"
        }
    } else if life.balance > 0 {
        "withdrawal_possible"
    } else {
        "withdrawal_done"
    }
}

fn generated_life() -> Life {
    Life {
        balance: GENERATED_BALANCE,
        slashed: false,
        activation_eligibility_epoch: 0,
        activation_epoch: 0,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    }
}

fn generated_status(epoch: u64) -> &'static str {
    status_of(&generated_life(), epoch)
}

fn generated_row(index: u64, epoch: u64) -> ValidatorRow {
    let mut pubkey = [0u8; 48];
    pubkey[..8].copy_from_slice(&index.to_le_bytes());
    let life = generated_life();
    ValidatorRow {
        index,
        balance: life.balance,
        status: status_of(&life, epoch),
        pubkey,
        withdrawal_credentials: [0u8; 32],
        effective_balance: GENERATED_BALANCE,
        slashed: life.slashed,
        activation_eligibility_epoch: life.activation_eligibility_epoch,
        activation_epoch: life.activation_epoch,
        exit_epoch: life.exit_epoch,
        withdrawable_epoch: life.withdrawable_epoch,
    }
}

fn generated_index(pubkey: &[u8; 48], count: u64) -> Option<u64> {
    if pubkey[8..].iter().any(|byte| *byte != 0) {
        return None;
    }
    let index = u64::from_le_bytes(pubkey[..8].try_into().expect("eight bytes"));
    (index < count).then_some(index)
}

fn pick_generated(count: u64, epoch: u64, query: &ValidatorQuery) -> Vec<ValidatorRow> {
    if !query.statuses.is_empty() && !status_selected(generated_status(epoch), &query.statuses) {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for key in &query.ids {
        let index = match key {
            ValidatorKey::Index(index) if *index < count => *index,
            ValidatorKey::Pubkey(pubkey) => match generated_index(pubkey, count) {
                Some(index) => index,
                None => continue,
            },
            ValidatorKey::Index(_) => continue,
        };
        if seen.insert(index) {
            out.push(generated_row(index, epoch));
        }
    }
    out
}

fn pick_rows(rows: &[ValidatorRow], query: &ValidatorQuery) -> Vec<ValidatorRow> {
    if query.ids.is_empty() {
        return rows
            .iter()
            .filter(|row| status_selected(row.status, &query.statuses))
            .cloned()
            .collect();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for key in &query.ids {
        if let Some(row) = rows.iter().find(|row| key.matches(row)) {
            if seen.insert(row.index) && status_selected(row.status, &query.statuses) {
                out.push(row.clone());
            }
        }
    }
    out
}

fn concrete_status(raw: &str) -> Option<&'static str> {
    STATUSES.iter().copied().find(|status| *status == raw)
}

fn known_filter(raw: &str) -> bool {
    concrete_status(raw).is_some() || matches!(raw, "pending" | "active" | "exited" | "withdrawal")
}

fn status_selected(status: &str, filters: &[String]) -> bool {
    filters.is_empty() || filters.iter().any(|filter| status_in(status, filter))
}

fn status_in(status: &str, filter: &str) -> bool {
    status == filter
        || match filter {
            "pending" => status.starts_with("pending_"),
            "active" => status.starts_with("active_"),
            "exited" => status.starts_with("exited_"),
            "withdrawal" => status.starts_with("withdrawal_"),
            _ => false,
        }
}

fn state_request(id: BlockId, path: &str, params: Vec<u8>) -> store_pb::GetStateRequest {
    store_pb::GetStateRequest {
        id: Some(wire_state_id(id)),
        by_block_root: false,
        path: path.to_owned(),
        params_json: params,
    }
}

fn wire_state_id(id: BlockId) -> store_pb::BlockId {
    let inner = match id {
        BlockId::Head => block_id::Id::Named("head".to_owned()),
        BlockId::Finalized => block_id::Id::Named("finalized".to_owned()),
        BlockId::Justified => block_id::Id::Named("justified".to_owned()),
        BlockId::Genesis => block_id::Id::Named("genesis".to_owned()),
        BlockId::Slot(slot) => block_id::Id::Slot(slot),
        BlockId::Root(root) => block_id::Id::Root(root.to_vec()),
    };
    store_pb::BlockId { id: Some(inner) }
}

/// The same `StateMeta` [`StateClient::fetch`] builds. `ReadMeta` has no state slot, so
/// `covers(as_of, as_of)` is the only slot this stamp serves.
fn state_meta(read: &store_pb::ReadMeta) -> Result<StateMeta, StateError> {
    let stamp = stamp_of(read)?;
    Ok(StateMeta {
        slot: stamp.slot,
        stamp_slot: stamp.slot,
        finalized: read.finalized,
        store_optimistic: read.execution_optimistic,
    })
}

fn stamp_of(meta: &store_pb::ReadMeta) -> Result<Stamp, StateError> {
    if meta.as_of_seq == 0 || meta.as_of_root.len() != 32 || meta.as_of_slot == 0 {
        return Err(StateError::Server(STATE_BAD));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&meta.as_of_root);
    Ok(Stamp {
        seq: meta.as_of_seq,
        root,
        slot: meta.as_of_slot,
    })
}

fn status_error(status: tonic::Status) -> StateError {
    match status.code() {
        tonic::Code::NotFound => StateError::NotFound,
        tonic::Code::InvalidArgument => StateError::Server(STATE_REJECTED),
        // Unimplemented, unavailable, and a frame over the decode cap. The cap keeps a huge state out.
        _ => {
            tracing::debug!(code = %status.code(), "cl-store GetState failed");
            StateError::Unavailable(STORE_DOWN)
        }
    }
}

fn params_of(query: &ValidatorQuery) -> Result<Vec<u8>, StateError> {
    if query.ids.is_empty() && query.statuses.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> = query.ids.iter().map(ValidatorKey::json).collect();
    let bytes = serde_json::to_vec(&json!({ "ids": ids, "statuses": query.statuses }))
        .expect("validator query is json");
    if bytes.len() > PARAMS_LIMIT {
        return Err(StateError::Server(STATE_REJECTED));
    }
    Ok(bytes)
}

fn json_data(bytes: &[u8]) -> Result<Value, StateError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| StateError::Server(STATE_BAD))?;
    match value {
        Value::Object(mut map) => Ok(map.remove("data").unwrap_or(Value::Object(map))),
        Value::Array(items) => Ok(Value::Array(items)),
        _ => Err(StateError::Server(STATE_BAD)),
    }
}

fn decode_root(bytes: &[u8]) -> Result<[u8; 32], StateError> {
    parse_hex_n(&json_data(bytes)?["root"]).ok_or(StateError::Server(STATE_BAD))
}

fn decode_fork(bytes: &[u8]) -> Result<Fork, StateError> {
    let data = json_data(bytes)?;
    let bad = StateError::Server(STATE_BAD);
    Ok(Fork {
        previous_version: parse_hex_n(&data["previous_version"]).ok_or(bad)?,
        current_version: parse_hex_n(&data["current_version"]).ok_or(bad)?,
        epoch: parse_u64(&data["epoch"]).ok_or(bad)?,
    })
}

fn decode_finality(bytes: &[u8]) -> Result<Finality, StateError> {
    let data = json_data(bytes)?;
    let bad = StateError::Server(STATE_BAD);
    Ok(Finality {
        previous_justified: decode_checkpoint(&data["previous_justified"]).ok_or(bad)?,
        current_justified: decode_checkpoint(&data["current_justified"]).ok_or(bad)?,
        finalized: decode_checkpoint(&data["finalized"]).ok_or(bad)?,
    })
}

fn decode_checkpoint(value: &Value) -> Option<Checkpoint> {
    Some(Checkpoint {
        epoch: parse_u64(&value["epoch"])?,
        root: parse_hex_n(&value["root"])?,
    })
}

fn decode_rows(bytes: &[u8]) -> Result<Vec<ValidatorRow>, StateError> {
    let data = json_data(bytes)?;
    let items = data.as_array().ok_or(StateError::Server(STATE_BAD))?;
    let count = u64::try_from(items.len()).expect("json array len fits");
    if exceeds_budget(count) {
        return Err(StateError::Budget);
    }
    items.iter().map(decode_row).collect()
}

fn decode_row(value: &Value) -> Result<ValidatorRow, StateError> {
    let bad = StateError::Server(STATE_BAD);
    let validator = &value["validator"];
    let status = value["status"]
        .as_str()
        .and_then(concrete_status)
        .ok_or(bad)?;
    Ok(ValidatorRow {
        index: parse_u64(&value["index"]).ok_or(bad)?,
        balance: parse_u64(&value["balance"]).ok_or(bad)?,
        status,
        pubkey: parse_hex_n(&validator["pubkey"]).ok_or(bad)?,
        withdrawal_credentials: parse_hex_n(&validator["withdrawal_credentials"]).ok_or(bad)?,
        effective_balance: parse_u64(&validator["effective_balance"]).ok_or(bad)?,
        slashed: validator["slashed"].as_bool().ok_or(bad)?,
        activation_eligibility_epoch: parse_u64(&validator["activation_eligibility_epoch"])
            .ok_or(bad)?,
        activation_epoch: parse_u64(&validator["activation_epoch"]).ok_or(bad)?,
        exit_epoch: parse_u64(&validator["exit_epoch"]).ok_or(bad)?,
        withdrawable_epoch: parse_u64(&validator["withdrawable_epoch"]).ok_or(bad)?,
    })
}

fn parse_u64(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn decode_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.strip_prefix("0x")?;
    if digits.len() != N * 2 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn parse_hex_n<const N: usize>(value: &Value) -> Option<[u8; N]> {
    decode_hex(value.as_str()?)
}

fn write_row(out: &mut Vec<u8>, row: &ValidatorRow) {
    let pubkey = super::hex(&row.pubkey);
    let creds = super::hex(&row.withdrawal_credentials);
    out.extend_from_slice(
        format!(
            r#"{{"index":"{index}","balance":"{balance}","status":"{status}","validator":{{"pubkey":"{pubkey}","withdrawal_credentials":"{creds}","effective_balance":"{effective}","slashed":{slashed},"activation_eligibility_epoch":"{elig}","activation_epoch":"{act}","exit_epoch":"{exit}","withdrawable_epoch":"{with}"}}}}"#,
            index = row.index,
            balance = row.balance,
            status = row.status,
            effective = row.effective_balance,
            slashed = row.slashed,
            elig = row.activation_eligibility_epoch,
            act = row.activation_epoch,
            exit = row.exit_epoch,
            with = row.withdrawable_epoch,
        )
        .as_bytes(),
    );
}

fn prefix(optimistic: bool, finalized: bool) -> Vec<u8> {
    format!(r#"{{"execution_optimistic":{optimistic},"finalized":{finalized},"data":["#)
        .into_bytes()
}

type ValidatorGuard = ipc::link::Guarded<tonic::Streaming<store_pb::GetValidatorsResponse>>;

enum ValidatorFeed {
    First {
        bytes: Vec<u8>,
        rest: ValidatorGuard,
    },
    Rest(ValidatorGuard),
    Done,
}

fn open_validator_body(
    optimistic: bool,
    finalized: bool,
    first: Vec<u8>,
    rest: ValidatorGuard,
) -> Response {
    let body = Body::from_stream(stream::unfold(
        ValidatorFeed::First { bytes: first, rest },
        move |feed| async move { validator_piece(feed, optimistic, finalized).await },
    ));
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}

async fn validator_piece(
    feed: ValidatorFeed,
    optimistic: bool,
    finalized: bool,
) -> Option<(Result<Bytes, std::io::Error>, ValidatorFeed)> {
    match feed {
        ValidatorFeed::Done => None,
        ValidatorFeed::First { bytes, rest } => {
            let mut out = prefix(optimistic, finalized);
            out.extend_from_slice(&bytes);
            Some((Ok(Bytes::from(out)), ValidatorFeed::Rest(rest)))
        }
        ValidatorFeed::Rest(rest) => Some(next_validator_piece(rest).await),
    }
}

async fn next_validator_piece(
    mut rest: ValidatorGuard,
) -> (Result<Bytes, std::io::Error>, ValidatorFeed) {
    let (bytes, stop) = match rest.body().await {
        Ok(None) => (Ok(Bytes::from_static(b"]}")), true),
        Ok(Some(accepted)) => match validator_piece_of(accepted) {
            Ok(bytes) => (Ok(bytes), false),
            Err(err) => (Err(err), true),
        },
        Err(err) => {
            tracing::warn!(error = %err, "validator list stopped");
            (Err(body_abort()), true)
        }
    };
    let feed = if stop {
        ValidatorFeed::Done
    } else {
        ValidatorFeed::Rest(rest)
    };
    (bytes, feed)
}

fn validator_piece_of(
    accepted: ipc::link::Accepted<store_pb::GetValidatorsResponseBody>,
) -> Result<Bytes, std::io::Error> {
    if !accepted.dropped.is_empty() {
        tracing::warn!(
            dropped = accepted.dropped.len(),
            "validator list dropped a frame"
        );
        return Err(body_abort());
    }
    let store_pb::GetValidatorsResponseBody { chunk, error, .. } = accepted.body;
    if let Some(error) = error {
        tracing::warn!(detail = %error.detail, "validator list stopped");
        return Err(body_abort());
    }
    match chunk {
        Some(chunk) => Ok(Bytes::from(chunk.ssz)),
        None => {
            tracing::warn!("validator list body has no chunk");
            Err(body_abort())
        }
    }
}

/// The HTTP body stops here. The detail stays in the log, not in the response.
fn body_abort() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "validator list stopped")
}

fn one_body(optimistic: bool, finalized: bool, row: &ValidatorRow) -> Vec<u8> {
    let mut out =
        format!(r#"{{"execution_optimistic":{optimistic},"finalized":{finalized},"data":"#)
            .into_bytes();
    write_row(&mut out, row);
    out.push(b'}');
    out
}

struct ListIter {
    source: RowSource,
    index: u64,
    phase: u8,
    optimistic: bool,
    finalized: bool,
}

impl ListIter {
    fn take_row(&self, index: u64) -> Held {
        match &self.source {
            RowSource::Rows(rows) => Held {
                row: rows[usize::try_from(index).expect("emitted index fits")].clone(),
                guard: None,
            },
            RowSource::Generated { epoch, probe, .. } => Held {
                row: generated_row(index, *epoch),
                guard: probe.as_ref().map(LiveProbe::enter),
            },
        }
    }

    fn chunk(&mut self) -> Vec<u8> {
        let start = self.index;
        let end = (start + CHUNK as u64).min(self.source.len());
        let held: Vec<Held> = (start..end).map(|index| self.take_row(index)).collect();
        let mut out = Vec::with_capacity(held.len() * ROW_JSON_CEILING);
        for (offset, item) in held.iter().enumerate() {
            if start + offset as u64 > 0 {
                out.push(b',');
            }
            write_row(&mut out, &item.row);
        }
        self.index = end;
        out
    }
}

impl Iterator for ListIter {
    type Item = Result<Bytes, std::convert::Infallible>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = match self.phase {
            0 => {
                self.phase = if self.source.len() == 0 { 2 } else { 1 };
                prefix(self.optimistic, self.finalized)
            }
            1 => {
                let bytes = self.chunk();
                if self.index >= self.source.len() {
                    self.phase = 2;
                }
                bytes
            }
            2 => {
                self.phase = 3;
                b"]}".to_vec()
            }
            _ => return None,
        };
        Some(Ok(Bytes::from(bytes)))
    }
}

fn list_response(optimistic: bool, finalized: bool, source: RowSource) -> Response {
    let body = Body::from_stream(stream::iter(ListIter {
        source,
        index: 0,
        phase: 0,
        optimistic,
        finalized,
    }));
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}

fn flags(node: &NodeState, meta: &StateMeta) -> (bool, bool) {
    let covered = node.covers(meta.slot, meta.stamp_slot);
    (
        super::execution_optimistic(meta.finalized, meta.store_optimistic, covered),
        meta.finalized,
    )
}

fn fail(err: StateError) -> ApiError {
    match err {
        StateError::NotFound => ApiError::new(StatusCode::NOT_FOUND, STATE_NOT_FOUND),
        StateError::ValidatorNotFound => ApiError::new(StatusCode::NOT_FOUND, VALIDATOR_NOT_FOUND),
        StateError::Unavailable(message) => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, message),
        StateError::Server(message) => ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, message),
        StateError::Budget => ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, OVER_BUDGET),
    }
}

fn ok_envelope(node: &NodeState, meta: &StateMeta, data: Value) -> Response {
    let (optimistic, finalized) = flags(node, meta);
    flagged(optimistic, finalized, &data)
}

fn flagged(optimistic: bool, finalized: bool, data: &Value) -> Response {
    json_response(
        StatusCode::OK,
        &json!({
            "execution_optimistic": optimistic,
            "finalized": finalized,
            "data": data,
        }),
    )
}

fn checkpoint_json(checkpoint: &Checkpoint) -> Value {
    json!({
        "epoch": checkpoint.epoch.to_string(),
        "root": super::hex(&checkpoint.root),
    })
}

pub(crate) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/eth/v1/beacon/states/{state_id}/root", get(state_root))
        .route(
            "/eth/v1/beacon/states/{state_id}/finality_checkpoints",
            get(finality),
        )
        .route("/eth/v1/beacon/states/{state_id}/fork", get(fork))
        .route(
            "/eth/v1/beacon/states/{state_id}/validators/{validator_id}",
            get(one_validator),
        )
        .route(
            "/eth/v1/beacon/states/{state_id}/validators",
            get(validators),
        )
}

async fn state_root(
    _: JsonOnly,
    State(state): State<ApiState>,
    AxumPath(raw): AxumPath<String>,
) -> Result<Response, ApiError> {
    let id = parse_state_id(&raw)?;
    match state.states.root(id).await {
        Ok((root, meta)) => Ok(ok_envelope(
            &state.node,
            &meta,
            json!({ "root": super::hex(&root) }),
        )),
        Err(err) => Err(fail(err)),
    }
}

async fn fork(
    _: JsonOnly,
    State(state): State<ApiState>,
    AxumPath(raw): AxumPath<String>,
) -> Result<Response, ApiError> {
    let id = parse_state_id(&raw)?;
    if let (BlockId::Head, Some(chain)) = (id, &state.chain) {
        let (fork, stamp) = head_fork(chain.clone()).await.map_err(fail)?;
        let (optimistic, finalized) = (stamp.execution_optimistic, stamp.finalized);
        return Ok(flagged(optimistic, finalized, &fork_json(&fork)));
    }
    match state.states.fork(id).await {
        Ok((fork, meta)) => Ok(ok_envelope(&state.node, &meta, fork_json(&fork))),
        Err(err) => Err(fail(err)),
    }
}

/// `fork` of cl-chain's head state, and the stamp of the answer. No answer, and one with no fork or
/// no stamp, is 503: `cl-store` can hold an older head.
async fn head_fork(
    mut chain: QueryServiceClient<Channel>,
) -> Result<(Fork, ReadStamp), StateError> {
    let request = chain_pb::GetStateSummaryRequest {
        state: Some(chain_pb::HotStateId {
            id: Some(chain_pb::hot_state_id::Id::Named("head".into())),
        }),
    };
    let down = |why: &dyn std::fmt::Display| {
        tracing::warn!(%why, "cl-chain did not give the fork of its head");
        StateError::Unavailable(CHAIN_DOWN)
    };
    let answer = tokio::time::timeout(CHAIN_DEADLINE, chain.get_state_summary(request))
        .await
        .map_err(|late| down(&late))?
        .map_err(|status| down(&status))?
        .into_inner();
    let fork = answer.fork.and_then(|fork| {
        Some(Fork {
            previous_version: fork.previous_version.try_into().ok()?,
            current_version: fork.current_version.try_into().ok()?,
            epoch: fork.epoch,
        })
    });
    fork.zip(answer.stamp)
        .ok_or_else(|| down(&"the answer has no fork"))
}

fn fork_json(fork: &Fork) -> Value {
    json!({
        "previous_version": super::hex(&fork.previous_version),
        "current_version": super::hex(&fork.current_version),
        "epoch": fork.epoch.to_string(),
    })
}

async fn finality(
    _: JsonOnly,
    State(state): State<ApiState>,
    AxumPath(raw): AxumPath<String>,
) -> Result<Response, ApiError> {
    let id = parse_state_id(&raw)?;
    match state.states.finality(id).await {
        Ok((found, meta)) => Ok(ok_envelope(
            &state.node,
            &meta,
            json!({
                "previous_justified": checkpoint_json(&found.previous_justified),
                "current_justified": checkpoint_json(&found.current_justified),
                "finalized": checkpoint_json(&found.finalized),
            }),
        )),
        Err(err) => Err(fail(err)),
    }
}

async fn validators(
    _: JsonOnly,
    State(state): State<ApiState>,
    AxumPath(raw): AxumPath<String>,
    RawQuery(query): RawQuery,
) -> Result<Response, ApiError> {
    // State id, then the query, then the lookup. A bad id is 400. Sixty-five ids are 414
    // even when the state is missing or the store is absent.
    let id = parse_state_id(&raw)?;
    let query = parse_validator_query(query.as_deref())?;
    if query.ids.is_empty() && query.statuses.is_empty() {
        match state.states.stream_validators(id, &state.node).await {
            Ok(Some(response)) => return Ok(response),
            Ok(None) => {}
            Err(err) => return Err(fail(err)),
        }
    }
    match state.states.validators(id, &query).await {
        Ok((meta, source)) => {
            let (optimistic, finalized) = flags(&state.node, &meta);
            Ok(list_response(optimistic, finalized, source))
        }
        Err(err) => Err(fail(err)),
    }
}

async fn one_validator(
    _: JsonOnly,
    State(state): State<ApiState>,
    AxumPath((raw, validator_id)): AxumPath<(String, String)>,
) -> Result<Response, ApiError> {
    let id = parse_state_id(&raw)?;
    let key = parse_validator_id(&validator_id)?;
    match state.states.validator(id, &key).await {
        Ok((meta, row)) => {
            let (optimistic, finalized) = flags(&state.node, &meta);
            Ok(json_bytes(
                StatusCode::OK,
                Bytes::from(one_body(optimistic, finalized, &row)),
            ))
        }
        Err(err) => Err(fail(err)),
    }
}

fn parse_validator_query(query: Option<&str>) -> Result<ValidatorQuery, ApiError> {
    let mut ids = Vec::new();
    let mut statuses = Vec::new();
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "id" => {
                for part in value.split(',') {
                    if ids.len() == MAX_VALIDATOR_IDS {
                        return Err(ApiError::new(StatusCode::URI_TOO_LONG, TOO_MANY_IDS));
                    }
                    ids.push(parse_validator_id(part)?);
                }
            }
            "status" => {
                for part in value.split(',') {
                    if !known_filter(part) {
                        return Err(ApiError::bad_request(format!(
                            "Invalid validator status: {part}"
                        )));
                    }
                    if !statuses.iter().any(|status| status == part) {
                        statuses.push(part.to_owned());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(ValidatorQuery { ids, statuses })
}

fn parse_validator_id(raw: &str) -> Result<ValidatorKey, ApiError> {
    if raw.starts_with("0x") {
        return decode_hex(raw)
            .map(ValidatorKey::Pubkey)
            .ok_or_else(|| invalid_validator(raw));
    }
    if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return raw
            .parse::<u64>()
            .map(ValidatorKey::Index)
            .map_err(|_| invalid_validator(raw));
    }
    Err(invalid_validator(raw))
}

fn invalid_validator(raw: &str) -> ApiError {
    ApiError::bad_request(format!("Invalid validator ID: {raw}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::body::Body;
    use beacon_api_types::Spec;
    use http::{Request, StatusCode};

    const OK: StatusCode = StatusCode::OK;
    const BAD_REQUEST: StatusCode = StatusCode::BAD_REQUEST;
    const NOT_FOUND: StatusCode = StatusCode::NOT_FOUND;
    const URI_TOO_LONG: StatusCode = StatusCode::URI_TOO_LONG;
    const METHOD_NOT_ALLOWED: StatusCode = StatusCode::METHOD_NOT_ALLOWED;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::node_state::{ChainHead, NodeState};
    use crate::openapi::check_response;
    use crate::server::ApiState;
    use crate::testing::{self, get, json as parse_json, request, router};

    const ROOT_PATH: &str = "/eth/v1/beacon/states/{state_id}/root";
    const FORK_PATH: &str = "/eth/v1/beacon/states/{state_id}/fork";
    const FINALITY_PATH: &str = "/eth/v1/beacon/states/{state_id}/finality_checkpoints";
    const LIST_PATH: &str = "/eth/v1/beacon/states/{state_id}/validators";
    const ONE_PATH: &str = "/eth/v1/beacon/states/{state_id}/validators/{validator_id}";
    const HOODI_VALIDATORS: u64 = 1_664_885;

    fn put(
        slot: u64,
        count: u64,
        finalized: bool,
        store_optimistic: bool,
        stamp_slot: u64,
        probe: Option<LiveProbe>,
    ) -> (StateCatalog, [u8; 32]) {
        let catalog = StateCatalog::new();
        let root = catalog.insert_generated(GeneratedState {
            slot,
            count,
            epoch: 0,
            finalized,
            store_optimistic,
            stamp_slot,
            probe,
        });
        (catalog, root)
    }

    fn serve(node: NodeState, catalog: StateCatalog) -> axum::Router {
        router(ApiState {
            states: BeaconStates::Catalog(catalog),
            ..testing::api_state(node)
        })
    }

    fn app(count: u64) -> axum::Router {
        let (catalog, _) = put(1, count, true, false, 1, None);
        serve(NodeState::new(testing::clock()), catalog)
    }

    fn ids(from: u64, to: u64) -> String {
        (from..to)
            .map(|index| index.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }

    fn life(
        balance: u64,
        slashed: bool,
        eligibility: u64,
        activation: u64,
        exit: u64,
        withdrawable: u64,
    ) -> Life {
        Life {
            balance,
            slashed,
            activation_eligibility_epoch: eligibility,
            activation_epoch: activation,
            exit_epoch: exit,
            withdrawable_epoch: withdrawable,
        }
    }

    fn max_row() -> ValidatorRow {
        ValidatorRow {
            index: u64::MAX,
            balance: u64::MAX,
            status: "pending_initialized",
            pubkey: [0xff; 48],
            withdrawal_credentials: [0xff; 32],
            effective_balance: u64::MAX,
            slashed: false,
            activation_eligibility_epoch: u64::MAX,
            activation_epoch: u64::MAX,
            exit_epoch: u64::MAX,
            withdrawable_epoch: u64::MAX,
        }
    }

    struct Req<'a> {
        spec: &'a Spec,
        app: &'a axum::Router,
        seen: &'a mut BTreeSet<String>,
    }

    impl Req<'_> {
        async fn get(&mut self, path: &str, state: &str, tail: &str, want: StatusCode) {
            let uri = format!("/eth/v1/beacon/states/{state}/{tail}");
            let status = check_response(
                self.spec,
                self.app,
                path,
                Request::get(&uri).body(Body::empty()).unwrap(),
                self.seen,
            )
            .await;
            assert_eq!(status, want, "{uri}");
        }
    }

    #[tokio::test]
    async fn id_limit() {
        let app = app(80);
        let sixty_four = format!("/eth/v1/beacon/states/head/validators?id={}", ids(0, 64));
        let (status, _, body) = get(&app, &sixty_four).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body)["data"].as_array().unwrap().len(), 64);
        let (status, _, body) = get(&app, "/eth/v1/beacon/states/head/validators?id=0&id=1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body)["data"].as_array().unwrap().len(), 2);

        let sixty_five = format!("/eth/v1/beacon/states/head/validators?id={}", ids(0, 65));
        let (status, _, body) = get(&app, &sixty_five).await;
        assert_eq!(status, StatusCode::URI_TOO_LONG);
        assert_eq!(parse_json(&body)["message"], TOO_MANY_IDS);
        let duplicated = format!(
            "/eth/v1/beacon/states/head/validators?id={}",
            ["0"; 65].join(",")
        );
        assert_eq!(get(&app, &duplicated).await.0, StatusCode::URI_TOO_LONG);

        // A bad state id is 400 before the cap. A missing state and an absent store are 414.
        let bad = format!("/eth/v1/beacon/states/current/validators?id={}", ids(0, 65));
        let (status, _, body) = get(&app, &bad).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(parse_json(&body)["message"], "Invalid state ID: current");
        let missing = format!("/eth/v1/beacon/states/9/validators?id={}", ids(0, 65));
        assert_eq!(get(&app, &missing).await.0, StatusCode::URI_TOO_LONG);
        let absent = router(ApiState {
            states: BeaconStates::Absent,
            ..testing::api_state(NodeState::new(testing::clock()))
        });
        assert_eq!(get(&absent, &sixty_five).await.0, StatusCode::URI_TOO_LONG);
        let (status, _, body) = get(&absent, "/eth/v1/beacon/states/head/root").await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(parse_json(&body)["message"], STORE_ABSENT);
    }

    #[tokio::test]
    async fn unknown_ids_omitted() {
        let app = app(4);
        let unknown = format!("0x{}", "ff".repeat(48));
        let uri = format!("/eth/v1/beacon/states/head/validators?id=3&id=999&id={unknown}");
        let (status, _, body) = get(&app, &uri).await;
        assert_eq!(status, StatusCode::OK);
        let parsed = parse_json(&body);
        let data = parsed["data"].as_array().unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(data[0]["index"], "3");
        let only = format!("/eth/v1/beacon/states/head/validators?id={unknown}");
        let (status, _, body) = get(&app, &only).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            br#"{"execution_optimistic":false,"finalized":true,"data":[]}"#
        );
        let (status, _, body) = get(&app, "/eth/v1/beacon/states/head/validators?id=1&id=1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body)["data"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn hoodi_scale_list() {
        // `ru_maxrss` is the process high-water mark (bytes on macOS, KiB on Linux),
        // sampled before oneshot. It does not fall when a buffer is freed, so a row
        // Vec (~266 MB) or one body (~774 MB) still shows. Growth past 128 MiB fails.
        let app = app(HOODI_VALIDATORS);
        let before = high_water_bytes();
        let response = app
            .oneshot(
                Request::get("/eth/v1/beacon/states/head/validators")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        let mut body = response.into_body();
        let mut peak = before;
        let mut bytes = 0u64;
        let mut indexes = 0u64;
        let mut frames = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.expect("body frame");
            let Ok(data) = frame.into_data() else {
                continue;
            };
            bytes += u64::try_from(data.len()).expect("frame len");
            indexes += count_marker(&data);
            frames += 1;
            if frames.is_multiple_of(512) {
                peak = peak.max(high_water_bytes());
            }
        }
        peak = peak.max(high_water_bytes());
        assert_eq!(indexes, HOODI_VALIDATORS);
        assert!(bytes > 100_000_000, "body {bytes} frames {frames}");
        assert!(peak < 1024 * 1024 * 1024, "peak {peak}");
        assert!(
            peak - before < 128 * 1024 * 1024,
            "growth {} before {before} peak {peak}",
            peak - before
        );
    }

    #[tokio::test]
    async fn over_budget_is_an_error() {
        let over = (LIST_BYTE_BUDGET as u64 / ROW_JSON_CEILING as u64) + 1;
        let probe = LiveProbe::new();
        let (catalog, _) = put(1, over, true, false, 1, Some(probe.clone()));
        let app = serve(NodeState::new(testing::clock()), catalog);
        let (status, _, body) = get(&app, "/eth/v1/beacon/states/head/validators").await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let parsed = parse_json(&body);
        assert_eq!(parsed["message"], OVER_BUDGET);
        assert!(parsed.get("data").is_none());
        assert_eq!(probe.max(), 0, "the list was not started");
        let (status, _, body) = get(&app, "/eth/v1/beacon/states/head/validators?id=0").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(parse_json(&body)["data"].as_array().unwrap().len(), 1);
        assert_eq!(
            get(&app, "/eth/v1/beacon/states/head/validators/0").await.0,
            StatusCode::OK
        );
        assert_eq!(probe.max(), 0);
    }

    #[test]
    fn a_formatted_row_fits_the_ceiling() {
        let mut out = Vec::new();
        write_row(&mut out, &max_row());
        assert!(out.len() <= ROW_JSON_CEILING, "row is {} bytes", out.len());
        assert!(HOODI_VALIDATORS * (ROW_JSON_CEILING as u64) <= LIST_BYTE_BUDGET as u64);
        let over = (LIST_BYTE_BUDGET as u64 / ROW_JSON_CEILING as u64) + 1;
        assert!(exceeds_budget(over));
        assert!(!exceeds_budget(HOODI_VALIDATORS));
    }

    #[tokio::test]
    async fn rows_are_not_held() {
        let probe = LiveProbe::new();
        let (catalog, _) = put(1, 200, true, false, 1, Some(probe.clone()));
        let app = serve(NodeState::new(testing::clock()), catalog);
        let (status, _, _) = get(&app, "/eth/v1/beacon/states/head/validators").await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            probe.max() >= 1 && probe.max() <= CHUNK,
            "max {}",
            probe.max()
        );
        assert_eq!(probe.live(), 0);
    }

    #[tokio::test]
    async fn the_list_is_many_frames() {
        let app = app(40);
        let response = app
            .oneshot(
                Request::get("/eth/v1/beacon/states/head/validators")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        let mut body = response.into_body();
        let mut frames = 0u32;
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await.transpose().expect("frame") {
            frames += 1;
            if let Ok(data) = frame.into_data() {
                bytes.extend_from_slice(&data);
            }
        }
        assert!(frames >= 3, "frames {frames}");
        let parsed = parse_json(&bytes);
        let data = parsed["data"].as_array().unwrap();
        assert_eq!(data.len(), 40);
        for (index, row) in data.iter().enumerate() {
            assert_eq!(row["index"], index.to_string());
            assert_eq!(row["status"], "active_ongoing");
        }
    }

    #[tokio::test]
    async fn state_routes_match_schema() {
        let spec = Spec::load();
        let (catalog, root) = put(0, 1, true, false, 1, None);
        catalog.mark_finalized(root);
        catalog.mark_justified(root);
        let app = serve(NodeState::new(testing::clock()), catalog);
        let mut seen = BTreeSet::new();
        let mut req = Req {
            spec: &spec,
            app: &app,
            seen: &mut seen,
        };
        req.get(ROOT_PATH, "head", "root", OK).await;
        req.get(FORK_PATH, "finalized", "fork", OK).await;
        req.get(FINALITY_PATH, "justified", "finality_checkpoints", OK)
            .await;
        req.get(LIST_PATH, "genesis", "validators?id=0", OK).await;
        req.get(ONE_PATH, "0", "validators/0", OK).await;
        let hex_root = super::super::hex(&root);
        req.get(ROOT_PATH, &hex_root, "root", OK).await;
        req.get(ROOT_PATH, "current", "root", BAD_REQUEST).await;
        req.get(FORK_PATH, "current", "fork", BAD_REQUEST).await;
        req.get(
            FINALITY_PATH,
            "current",
            "finality_checkpoints",
            BAD_REQUEST,
        )
        .await;
        req.get(LIST_PATH, "head", "validators?id=nope", BAD_REQUEST)
            .await;
        req.get(ONE_PATH, "head", "validators/nope", BAD_REQUEST)
            .await;
        req.get(ROOT_PATH, "2", "root", NOT_FOUND).await;
        req.get(FORK_PATH, "2", "fork", NOT_FOUND).await;
        req.get(FINALITY_PATH, "2", "finality_checkpoints", NOT_FOUND)
            .await;
        req.get(LIST_PATH, "2", "validators", NOT_FOUND).await;
        req.get(ONE_PATH, "2", "validators/0", NOT_FOUND).await;
        let too_many = format!("validators?id={}", ids(0, 65));
        req.get(LIST_PATH, "head", &too_many, URI_TOO_LONG).await;
        let (status, _, body) = get(&app, "/eth/v1/beacon/states/head/validators/5").await;
        assert_eq!(status, NOT_FOUND);
        assert_eq!(parse_json(&body)["message"], VALIDATOR_NOT_FOUND);
        let (status, _, body) = get(&app, "/eth/v1/beacon/states/2/root").await;
        assert_eq!(status, NOT_FOUND);
        assert_eq!(parse_json(&body)["message"], STATE_NOT_FOUND);
        let post = Request::builder()
            .method("POST")
            .uri("/eth/v1/beacon/states/head/validators")
            .body(Body::empty())
            .unwrap();
        assert_eq!(request(&app, post).await.0, METHOD_NOT_ALLOWED);
    }

    #[test]
    fn validator_status_follows_the_epoch() {
        let far = FAR_FUTURE_EPOCH;
        let cases = [
            (life(1, false, far, 11, far, far), "pending_initialized"),
            (life(1, false, 3, 11, far, far), "pending_queued"),
            (life(1, true, 0, 1, 12, 20), "active_slashed"),
            (life(1, false, 0, 1, far, far), "active_ongoing"),
            (life(1, false, 0, 1, 12, 20), "active_exiting"),
            (life(1, true, 0, 1, 9, 20), "exited_slashed"),
            (life(1, false, 0, 1, 9, 20), "exited_unslashed"),
            (life(1, false, 0, 1, 4, 8), "withdrawal_possible"),
            (life(0, false, 0, 1, 4, 8), "withdrawal_done"),
        ];
        for (row, want) in cases {
            assert_eq!(status_of(&row, 10), want);
        }
    }

    #[tokio::test]
    async fn status_filter_selects() {
        let app = app(3);
        let pending = get(&app, "/eth/v1/beacon/states/head/validators?status=pending").await;
        assert_eq!(pending.0, StatusCode::OK);
        assert!(parse_json(&pending.2)["data"]
            .as_array()
            .unwrap()
            .is_empty());
        let active = get(&app, "/eth/v1/beacon/states/head/validators?status=active").await;
        assert_eq!(active.0, StatusCode::OK);
        assert_eq!(parse_json(&active.2)["data"].as_array().unwrap().len(), 3);
        let (status, _, body) =
            get(&app, "/eth/v1/beacon/states/head/validators?status=nope").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            parse_json(&body)["message"],
            "Invalid validator status: nope"
        );
    }

    #[tokio::test]
    async fn unfinalized_state_fails_closed() {
        let node = NodeState::new(testing::clock());
        let optimistic = |finalized, store_flag, stamp| {
            let node = node.clone();
            async move {
                let (catalog, _) = put(10, 1, finalized, store_flag, stamp, None);
                let (_, _, body) =
                    get(&serve(node, catalog), "/eth/v1/beacon/states/head/root").await;
                parse_json(&body)["execution_optimistic"].as_bool().unwrap()
            }
        };
        assert!(optimistic(false, false, 10).await);
        node.record_head(ChainHead {
            head_slot: 10,
            optimistic: false,
            el_offline: false,
        });
        assert!(!optimistic(false, false, 10).await);
        assert!(optimistic(false, true, 10).await);
        assert!(optimistic(false, false, 11).await);
        assert!(!optimistic(true, true, 10).await);
    }

    #[test]
    fn justified_is_sent_on_the_state_request() {
        let justified = state_request(BlockId::Justified, PATH_ROOT, Vec::new());
        assert!(matches!(
            justified.id.unwrap().id.unwrap(),
            block_id::Id::Named(name) if name == "justified"
        ));
        assert!(!justified.by_block_root);
        assert_eq!(justified.path, PATH_ROOT);
        let genesis = state_request(BlockId::Genesis, PATH_FORK, Vec::new());
        assert!(matches!(
            genesis.id.unwrap().id.unwrap(),
            block_id::Id::Named(name) if name == "genesis"
        ));
        let root = [0xab; 32];
        let by_root = state_request(BlockId::Root(root), PATH_VALIDATORS, Vec::new());
        assert!(matches!(
            by_root.id.unwrap().id.unwrap(),
            block_id::Id::Root(bytes) if bytes == root
        ));
        assert!(!by_root.by_block_root);
    }

    #[test]
    fn a_bad_stamp_is_rejected() {
        let good = store_pb::ReadMeta {
            as_of_seq: 1,
            as_of_root: vec![1; 32],
            as_of_slot: 1,
            execution_optimistic: false,
            finalized: true,
        };
        assert_eq!(stamp_of(&good).unwrap().slot, 1);
        let mut seq = good.clone();
        seq.as_of_seq = 0;
        let mut short = good.clone();
        short.as_of_root = vec![1; 31];
        let mut slot = good;
        slot.as_of_slot = 0;
        for meta in [seq, short, slot] {
            assert_eq!(stamp_of(&meta), Err(StateError::Server(STATE_BAD)));
        }
    }

    #[test]
    fn store_errors_follow_the_status() {
        assert_eq!(
            status_error(tonic::Status::not_found("missing")),
            StateError::NotFound
        );
        assert_eq!(
            status_error(tonic::Status::invalid_argument("no")),
            StateError::Server(STATE_REJECTED)
        );
        assert_eq!(
            status_error(tonic::Status::unimplemented("get_state")),
            StateError::Unavailable(STORE_DOWN)
        );
        assert_eq!(
            status_error(tonic::Status::resource_exhausted(
                "validator json exceeds 16 MiB"
            )),
            StateError::Unavailable(STORE_DOWN)
        );
    }

    #[test]
    fn stored_validator_json_decodes() {
        let pubkey = format!("0x{}", "ab".repeat(48));
        let withdrawal = format!("0x{}", "cd".repeat(32));
        let body = format!(
            r#"{{"data":[{{"index":"3","balance":"1","status":"active_ongoing","validator":{{"pubkey":"{pubkey}","withdrawal_credentials":"{withdrawal}","effective_balance":"1","slashed":false,"activation_eligibility_epoch":"0","activation_epoch":"0","exit_epoch":"1","withdrawable_epoch":"2"}}}}]}}"#
        );
        let rows = decode_rows(body.as_bytes()).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].index, 3);
        assert_eq!(rows[0].status, "active_ongoing");
        assert!(decode_rows(br#"{"data":[]}"#).unwrap().is_empty());
        assert!(decode_rows(br#"{"data":[{"index":"1"}]}"#).is_err());
        let root_hex = format!("0x{}", "aa".repeat(32));
        let root =
            decode_root(format!(r#"{{"data":{{"root":"{root_hex}"}}}}"#).as_bytes()).unwrap();
        assert_eq!(root, [0xaa; 32]);
    }

    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/maxrss.rs"
    ));

    fn count_marker(buf: &[u8]) -> u64 {
        const MARK: &[u8] = b"\"index\":";
        u64::try_from(
            buf.windows(MARK.len())
                .filter(|window| *window == MARK)
                .count(),
        )
        .expect("count fits")
    }
}
