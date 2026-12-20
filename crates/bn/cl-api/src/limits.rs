//! Request concurrency and cost budgets for the Beacon API (ARCH §2b, V-11).
//!
//! - **Concurrency.** At most [`RequestLimits::global`] non-streaming requests
//!   run at once, and at most [`RequestLimits::per_client`] from one
//!   [`ClientId`]. A request above either cap answers 429 with the beacon-APIs
//!   error body and no `data`.
//! - **Cost budget.** A validator `id` list over [`RequestLimits::validator_count`]
//!   answers 413 and sends no array. A state read whose body is over
//!   [`RequestLimits::state_size`] answers 413 and sends no partial body.
//! - **Identity.** [`ClientId`] is the peer IP. [`crate::server::serve`] inserts
//!   it. A request without one shares the anonymous client.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::server::{ApiError, ApiState};

/// In-flight requests of every client together, unless the config says otherwise.
pub const DEFAULT_GLOBAL_CONCURRENCY: usize = 32;

/// In-flight requests of one client, unless the config says otherwise.
pub const DEFAULT_PER_CLIENT_CONCURRENCY: usize = 8;

/// Validator `id` values one list request may name.
pub const DEFAULT_VALIDATOR_COUNT_BUDGET: u64 = 64;

/// Bytes one state read may return.
pub const DEFAULT_STATE_SIZE_BUDGET: usize = 16_777_216;

/// How long a full SSE queue may stay full before the reader is closed.
pub const DEFAULT_SLOW_READER_DEADLINE_MS: u64 = 5_000;

/// [`DEFAULT_SLOW_READER_DEADLINE_MS`] as a duration.
#[must_use]
pub const fn slow_reader_deadline() -> Duration {
    Duration::from_millis(DEFAULT_SLOW_READER_DEADLINE_MS)
}

/// The identity of one client: its IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientId(pub IpAddr);

impl ClientId {
    /// The client used when the request has no peer address.
    pub const ANONYMOUS: Self = Self(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
}

/// Concurrency caps and per-route cost budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestLimits {
    /// In-flight requests of every client together. Not zero.
    pub global: usize,
    /// In-flight requests of one [`ClientId`]. Not zero.
    pub per_client: usize,
    /// Validator `id` values one request may name. Not zero.
    pub validator_count: u64,
    /// Bytes one state read may return. Not zero.
    pub state_size: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            global: DEFAULT_GLOBAL_CONCURRENCY,
            per_client: DEFAULT_PER_CLIENT_CONCURRENCY,
            validator_count: DEFAULT_VALIDATOR_COUNT_BUDGET,
            state_size: DEFAULT_STATE_SIZE_BUDGET,
        }
    }
}

/// Shared counters for [`apply`].
#[derive(Clone)]
struct Gate {
    limits: RequestLimits,
    global: Arc<Semaphore>,
    clients: Arc<Mutex<HashMap<ClientId, usize>>>,
}

impl Gate {
    fn new(limits: RequestLimits) -> Self {
        Self {
            global: Arc::new(Semaphore::new(limits.global.max(1))),
            clients: Arc::new(Mutex::new(HashMap::new())),
            limits,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<ClientId, usize>> {
        self.clients.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes one global slot and one slot of `id`, or `None` if either cap is full.
    fn try_enter(&self, id: ClientId) -> Option<Ticket> {
        let permit = Arc::clone(&self.global).try_acquire_owned().ok()?;
        let mut counts = self.lock();
        let n = counts.entry(id).or_insert(0);
        if *n >= self.limits.per_client {
            return None;
        }
        *n += 1;
        Some(Ticket {
            gate: self.clone(),
            id,
            _permit: permit,
        })
    }

    fn leave(&self, id: ClientId) {
        let mut counts = self.lock();
        if let Some(n) = counts.get_mut(&id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                counts.remove(&id);
            }
        }
    }
}

/// Holds the concurrency slots until the handler returns.
struct Ticket {
    gate: Gate,
    id: ClientId,
    _permit: OwnedSemaphorePermit,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.gate.leave(self.id);
    }
}

/// Puts the concurrency and cost-budget layers on `router`.
pub fn apply(router: Router<ApiState>, limits: RequestLimits) -> Router<ApiState> {
    let gate = Gate::new(limits);
    router
        .layer(middleware::from_fn(move |request, next| {
            budget(limits, request, next)
        }))
        .layer(middleware::from_fn(move |request, next| {
            concurrency(gate.clone(), request, next)
        }))
}

async fn concurrency(gate: Gate, request: Request, next: Next) -> Response {
    let id = request
        .extensions()
        .get::<ClientId>()
        .copied()
        .unwrap_or(ClientId::ANONYMOUS);
    let Some(_ticket) = gate.try_enter(id) else {
        return too_many();
    };
    next.run(request).await
}

fn too_many() -> Response {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many requests are in flight",
    )
    .into_response()
}

async fn budget(limits: RequestLimits, request: Request, next: Next) -> Response {
    if let Some(refused) = validator_ids_over_budget(request.uri(), limits.validator_count) {
        return refused;
    }
    let path = request.uri().path().to_owned();
    let response = next.run(request).await;
    if !path.starts_with("/eth/v1/beacon/states/") || path.contains("/validators") {
        return response;
    }
    cap_state_body(response, limits.state_size).await
}

fn validator_ids_over_budget(uri: &Uri, budget: u64) -> Option<Response> {
    let path = uri.path();
    if !path.contains("/validators") {
        return None;
    }
    let query = uri.query()?;
    let mut count = 0_u64;
    for (key, _) in form_urlencoded::parse(query.as_bytes()) {
        if key == "id" {
            count = count.saturating_add(1);
        }
    }
    // More than 64 ids is 414 in the handler. The budget answers 413 only
    // inside that URI cap, so a list is never truncated and 414 stays.
    const URI_ID_CAP: u64 = 64;
    (count > budget && count <= URI_ID_CAP).then(|| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "The validator list exceeds the request budget",
        )
        .into_response()
    })
}

async fn cap_state_body(response: Response, budget: usize) -> Response {
    if response.status() != StatusCode::OK {
        return response;
    }
    let (parts, body) = response.into_parts();
    match axum::body::to_bytes(body, budget.saturating_add(1)).await {
        Ok(bytes) if bytes.len() <= budget => Response::from_parts(parts, Body::from(bytes)),
        _ => ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "The state read exceeds the request budget",
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::routing::get;
    use axum::Router;
    use http::header::CONTENT_TYPE;
    use http::{HeaderMap, Request, StatusCode};
    use tokio::sync::{watch, Notify};

    use super::*;
    use crate::node_state::NodeState;
    use crate::server::{self, ApiState};
    use crate::testing::{self, json};

    fn client(n: u8) -> ClientId {
        ClientId(IpAddr::V4(Ipv4Addr::new(127, 0, 0, n)))
    }

    fn state() -> ApiState {
        testing::api_state(NodeState::new(testing::clock()))
    }

    /// A handler that stays in flight until `release` is true.
    async fn hold(
        axum::Extension(started): axum::Extension<Arc<Notify>>,
        axum::Extension(mut release): axum::Extension<watch::Receiver<bool>>,
    ) -> &'static str {
        started.notify_one();
        let _ = release.wait_for(|done| *done).await;
        "held"
    }

    fn held_app(
        limits: RequestLimits,
        started: Arc<Notify>,
        release: watch::Receiver<bool>,
    ) -> Router {
        let held = Router::<ApiState>::new()
            .route("/hold", get(hold))
            .layer(axum::Extension(started))
            .layer(axum::Extension(release));
        apply(held, limits).with_state(state())
    }

    async fn get_as(app: &Router, uri: &str, id: ClientId) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut request = Request::get(uri).body(Body::empty()).unwrap();
        request.extensions_mut().insert(id);
        testing::request(app, request).await
    }

    fn assert_429(status: StatusCode, headers: &HeaderMap, body: &[u8]) {
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "a request above the concurrency limit must answer 429, got {status}"
        );
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let parsed = json(body);
        assert_eq!(parsed.as_object().unwrap().len(), 2, "{parsed}");
        assert_eq!(parsed["code"], 429);
        assert!(
            parsed.get("data").is_none(),
            "a 429 body must not carry partial data: {parsed}"
        );
        assert!(!parsed["message"].as_str().unwrap().is_empty());
    }

    async fn within_429(app: &Router, uri: &str, id: ClientId) -> (StatusCode, HeaderMap, Vec<u8>) {
        tokio::time::timeout(Duration::from_secs(2), get_as(app, uri, id))
            .await
            .expect("a request above the limit must answer, not wait")
    }

    /// Above the per-client or the global concurrency limit the answer is 429
    /// and the body has no partial data.
    #[tokio::test]
    async fn concurrency_429() {
        let started = Arc::new(Notify::new());
        let (release, released) = watch::channel(false);
        let limits = RequestLimits {
            global: 2,
            per_client: 1,
            ..RequestLimits::default()
        };
        let app = held_app(limits, started.clone(), released);

        let first = {
            let app = app.clone();
            tokio::spawn(async move { get_as(&app, "/hold", client(1)).await })
        };
        started.notified().await;

        let (status, headers, body) = within_429(&app, "/hold", client(1)).await;
        assert_429(status, &headers, &body);

        let second = {
            let app = app.clone();
            tokio::spawn(async move { get_as(&app, "/hold", client(2)).await })
        };
        started.notified().await;

        let (status, headers, body) = within_429(&app, "/hold", client(3)).await;
        assert_429(status, &headers, &body);

        release.send_replace(true);
        let (status, _, body) = first.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let (status, _, body) = second.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    }

    /// A validator list whose `id` count is over the budget answers 413 and
    /// sends no `data` array.
    #[tokio::test]
    async fn validator_count_budget() {
        let limits = RequestLimits {
            validator_count: 2,
            ..RequestLimits::default()
        };
        let app = apply(crate::routes::beacon::routes(), limits).with_state(state());
        let (status, headers, body) = get_as(
            &app,
            "/eth/v1/beacon/states/head/validators?id=0&id=1&id=2",
            client(1),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "a validator id list over the count budget must answer 413, got {status}"
        );
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let parsed = json(&body);
        assert!(
            parsed.get("data").is_none(),
            "an over-budget validator list must not send a data array: {parsed}"
        );
    }

    /// A state read whose body is over the size budget answers 413 and sends
    /// no partial body.
    #[tokio::test]
    async fn state_size_budget() {
        async fn big() -> String {
            "x".repeat(64)
        }
        let limits = RequestLimits {
            state_size: 16,
            ..RequestLimits::default()
        };
        let app = apply(
            Router::<ApiState>::new().route("/eth/v1/beacon/states/head/root", get(big)),
            limits,
        )
        .with_state(state());
        let (status, headers, body) =
            get_as(&app, "/eth/v1/beacon/states/head/root", client(1)).await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "a state body over the size budget must answer 413, got {status}"
        );
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let parsed = json(&body);
        assert!(
            parsed.get("data").is_none(),
            "an over-budget state read must not send partial data: {parsed}"
        );
        assert!(
            !body.windows(64).any(|w| w == [b'x'; 64]),
            "the 413 body must replace the oversized payload, got {} bytes",
            body.len()
        );
    }

    /// The loopback bind of ARCH §2b still refuses a non-loopback address.
    #[test]
    fn bind_stays_loopback() {
        let bind = server::HttpBind::default();
        assert!(bind.addr.ip().is_loopback());
        assert!(bind.check().is_ok());
        let public = server::HttpBind {
            addr: "0.0.0.0:5052".parse().unwrap(),
            allow_non_loopback: false,
        };
        assert!(public.check().is_err());
    }
}
