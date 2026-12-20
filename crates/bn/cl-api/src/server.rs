//! The Beacon API's HTTP core, at beacon-APIs `01e99a6`.
//!
//! - **Bind.** [`HttpBind`]: `127.0.0.1:5052` by default (ARCH §2b). A non-loopback address is
//!   refused before anything listens, unless the operator flag `http_allow_non_loopback` is set.
//! - **Errors.** [`ApiError`]: the beacon-APIs body `{"code", "message"}` (`types/http.yaml`
//!   `ErrorMessage`; `stacktraces` is never sent). An unknown route answers 404 and a known route
//!   with another method 405 (with `Allow`). A bad parameter answers 400.
//! - **Content negotiation** ([`negotiate`]). Without `Accept`, the answer is JSON. A route that
//!   can produce none of the accepted types answers 406. The v1 beacon routes take [`JsonOnly`].
//!   `/eth/v2/beacon/blocks/{block_id}` also produces `application/octet-stream`.
//!   `/eth/v2/debug/beacon/states/{state_id}` produces `application/octet-stream` only.
//!   `/eth/v1/events` produces `text/event-stream` only ([`accepts`]).
//! - **`Eth-Consensus-Version`** ([`with_consensus_version`]): set on fork-versioned responses.
//!   Genesis, headers and the block root are not fork-versioned. The v2 block route is.
//! - **Host** ([`serve`]). DNS rebinding is the threat: a page on `evil.example` that re-resolves
//!   to 127.0.0.1 reaches the port, but its requests still say `Host: evil.example`. So a request
//!   for a host outside [`HttpLimits::allowed_hosts`] (any port) answers **421 Misdirected
//!   Request** (RFC 9110 §15.5.20). The host is the one in an absolute-form target, and `Host` is
//!   then ignored (RFC 9112 §3.2.2). For each other target it is the one in `Host`. The request
//!   itself is well formed, so it is not a 400. It is not an access decision either, so it is not
//!   a 403. 421 says this server does not serve that origin. A request with no `Host`, more than
//!   one, or one that is not `host[:port]`, is malformed, and RFC 9112 §3.2 requires **400** for
//!   it, also with an absolute-form target. A target with userinfo or a bad port answers 400 too.
//!   Only HTTP/1.1 requires `Host`: an HTTP/1.0 request without it is served. No browser sends
//!   one, so it is not a way around this check. The errors use the error body above, and the
//!   check runs before routing, so a 404 is never seen first.
//! - **Limits** ([`HttpLimits`], [`serve`]). A connection over the cap is closed at accept.
//!   The warnings about these connections, and about a failed accept, come at most once in 10 s,
//!   with a count. The header-read timeout closes a client that is slow to send its request
//!   headers, and a keep-alive connection left idle that long. The request timeout answers 503
//!   for a non-streaming handler that is too slow. The write timeout closes a connection whose
//!   writes have made no progress for that long: a client that stopped reading would otherwise
//!   hold its slot forever, and shutdown would wait on it, since neither of the other timers runs
//!   while a response write is blocked. On Linux, TCP closes a connection whose client has not
//!   acknowledged data for 30 s, or for the write timeout if that is longer. This finds a client
//!   that vanished while the writes to it still fit the socket buffer.
//! - **Streaming (SSE).** Neither the header-read nor the request timeout can end a stream that
//!   is still being sent. hyper only runs the header-read timer while it waits for a request
//!   head: from accept, and again once a response is fully written and the connection is idle.
//!   It never runs while a response body is being written. The request timeout is a route layer,
//!   put only on the non-streaming routes ([`router`]). Streaming routes (`/eth/v1/events`) are
//!   merged after it. Even on a timed route it would only bound the wait for the response head,
//!   not the body. The write timeout ends a stream only once its client has stopped reading: its
//!   clock runs only while a write is blocked, and starts over at every write that completes.
//!   Streams have a cap of their own below the connection cap ([`crate::sse`]), so they cannot
//!   take every slot.

use std::borrow::Cow;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{FromRequestParts, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::Router;
use ethswarm_proto::chain::query_service_client::QueryServiceClient;
use http::header::{ACCEPT, CONTENT_TYPE, HOST};
use http::uri::Authority;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use network_config::{ForkName, ForkSchedule};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tokio::time::{Instant, Sleep};
use tonic::transport::Channel;
use tower::Service;

use crate::network::NodeNetwork;
use crate::node_state::NodeState;
use crate::routes::beacon::{BeaconBlocks, BeaconStates, GenesisInfo, Preset};
use crate::routes::config::ConfigData;
use crate::sse::EventHub;

/// `127.0.0.1:5052`: the Beacon API's default address.
pub const DEFAULT_HTTP_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5052));

/// `Eth-Consensus-Version`: the fork of the data in a fork-versioned response.
pub const CONSENSUS_VERSION: HeaderName = HeaderName::from_static("eth-consensus-version");

const JSON: &str = "application/json";
const SSZ: &str = "application/octet-stream";

/// Where the Beacon API listens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpBind {
    pub addr: SocketAddr,
    /// The operator flag. Without it, only a loopback address is accepted.
    pub allow_non_loopback: bool,
}

impl Default for HttpBind {
    fn default() -> Self {
        Self {
            addr: DEFAULT_HTTP_ADDR,
            allow_non_loopback: false,
        }
    }
}

/// Why the Beacon API does not listen.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    #[error("{0} is not a loopback address; set http_allow_non_loopback to listen on it")]
    NotLoopback(SocketAddr),
    #[error("cannot listen on {addr}: {source}")]
    Io {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
}

impl HttpBind {
    /// The address to listen on, if the policy allows it. An IPv4-mapped IPv6 address
    /// (`::ffff:127.0.0.1`) is not loopback here.
    ///
    /// # Errors
    ///
    /// [`BindError::NotLoopback`] for a non-loopback address without the operator flag.
    pub fn check(&self) -> Result<SocketAddr, BindError> {
        if self.addr.ip().is_loopback() || self.allow_non_loopback {
            Ok(self.addr)
        } else {
            Err(BindError::NotLoopback(self.addr))
        }
    }

    /// Listens on [`Self::check`]'s address. A refused address opens no socket.
    ///
    /// # Errors
    ///
    /// The address is refused, or the bind fails.
    pub async fn bind(&self) -> Result<TcpListener, BindError> {
        let addr = self.check()?;
        TcpListener::bind(addr)
            .await
            .map_err(|source| BindError::Io { addr, source })
    }
}

/// A beacon-APIs error response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: Cow<'static, str>,
}

impl ApiError {
    #[must_use]
    pub fn new(status: StatusCode, message: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    /// 400: a bad parameter.
    #[must_use]
    pub fn bad_request(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    /// 406: the route can produce none of the accepted types.
    #[must_use]
    pub fn not_acceptable() -> Self {
        Self::new(
            StatusCode::NOT_ACCEPTABLE,
            "Accepted media type not supported",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "code": self.status.as_u16(), "message": self.message });
        json_response(self.status, &body)
    }
}

/// A JSON response with `body`.
#[must_use]
pub fn json_response(status: StatusCode, body: &serde_json::Value) -> Response {
    json_bytes(status, Bytes::from(body.to_string()))
}

/// A JSON response with a body that is already encoded.
#[must_use]
pub fn json_bytes(status: StatusCode, body: Bytes) -> Response {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static(JSON))],
        body,
    )
        .into_response()
}

/// An SSZ response. The body is the stored signed-block bytes.
#[must_use]
pub fn ssz_response(status: StatusCode, body: Bytes) -> Response {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static(SSZ))],
        body,
    )
        .into_response()
}

/// A response encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// `application/json`.
    Json,
    /// `application/octet-stream`.
    Ssz,
}

/// The encoding to answer with, for the request's `Accept` headers and whether the route can
/// produce SSZ. Each type gets the q of the most specific range that matches it (RFC 9110
/// §12.5.1). The higher q wins, then the type the client named over a wildcard, then JSON. A
/// range that does not parse is ignored, and no usable range at all means JSON.
///
/// # Errors
///
/// 406 when the route can produce none of the accepted types.
pub fn negotiate(headers: &HeaderMap, ssz: bool) -> Result<Encoding, ApiError> {
    let ranges = accepted(headers);
    if ranges.is_empty() {
        return Ok(Encoding::Json);
    }
    let json = preference(&ranges, JSON);
    let ssz = if ssz {
        preference(&ranges, SSZ)
    } else {
        (0, 0)
    };
    match (json, ssz) {
        (json, ssz) if ssz.0 > 0 && ssz > json => Ok(Encoding::Ssz),
        ((q, _), _) if q > 0 => Ok(Encoding::Json),
        _ => Err(ApiError::not_acceptable()),
    }
}

/// Whether the request's `Accept` headers take `media`, by the rules of [`negotiate`]: no usable
/// range at all takes it.
#[must_use]
pub fn accepts(headers: &HeaderMap, media: &str) -> bool {
    let ranges = accepted(headers);
    ranges.is_empty() || preference(&ranges, media).0 > 0
}

/// The ranges of the `Accept` headers that parse.
fn accepted(headers: &HeaderMap) -> Vec<(String, u16)> {
    headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(media_range)
        .collect()
}

/// One `type/subtype; q=...` range: the lowercase type and q in thousandths.
fn media_range(range: &str) -> Option<(String, u16)> {
    let mut parts = range.split(';');
    let media = parts.next()?.trim().to_ascii_lowercase();
    if !media.contains('/') {
        return None;
    }
    let mut q = 1000;
    for param in parts {
        if let Some((name, value)) = param.split_once('=') {
            if name.trim().eq_ignore_ascii_case("q") {
                let value: f32 = value.trim().parse().ok()?;
                if !(0.0..=1.0).contains(&value) {
                    return None;
                }
                q = (value * 1000.0).round() as u16;
            }
        }
    }
    Some((media, q))
}

/// `(q, specificity)` of `media` under `ranges`: specificity 2 for the exact type, 1 for
/// `type/*`, 0 for `*/*`; `(0, 0)` when nothing matches.
fn preference(ranges: &[(String, u16)], media: &str) -> (u16, u8) {
    let wildcard = format!("{}/*", media.split('/').next().unwrap_or_default());
    let specificity = |range: &str| match range {
        r if r == media => Some(2),
        r if r == wildcard => Some(1),
        "*/*" => Some(0),
        _ => None,
    };
    ranges
        .iter()
        .filter_map(|(range, q)| specificity(range).map(|s| (s, *q)))
        .max()
        .map_or((0, 0), |(s, q)| (q, s))
}

/// The extractor of a JSON-only route: it rejects a request that does not accept JSON with 406.
#[derive(Clone, Copy, Debug)]
pub struct JsonOnly;

impl<S: Send + Sync> FromRequestParts<S> for JsonOnly {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        negotiate(&parts.headers, false).map(|_| Self)
    }
}

/// `response` with `Eth-Consensus-Version: <fork>`, replacing any earlier value.
#[must_use]
pub fn with_consensus_version(mut response: Response, fork: ForkName) -> Response {
    response
        .headers_mut()
        .insert(CONSENSUS_VERSION, HeaderValue::from_static(fork.as_str()));
    response
}

/// What the handlers read.
#[derive(Clone)]
pub struct ApiState {
    pub node: NodeState,
    /// cl-p2p's identity and peers. [`NodeNetwork::absent`] answers 503 on those routes.
    pub network: NodeNetwork,
    pub config: Arc<ConfigData>,
    /// `/eth/v1/events`' fan-out of cl-chain's events.
    pub events: EventHub,
    /// Beacon block headers and roots. [`BeaconBlocks::Absent`] answers 503 on those routes.
    pub blocks: BeaconBlocks,
    /// Beacon state routes. [`BeaconStates::Absent`] answers 503 on those routes.
    pub states: BeaconStates,
    /// cl-chain, which answers `states/head/fork`. `None` (the tests) leaves it to [`Self::states`].
    pub chain: Option<QueryServiceClient<Channel>>,
    /// `None` makes `/eth/v1/beacon/genesis` answer 404. The process sets it from the network.
    pub genesis: Option<GenesisInfo>,
    /// `PRESET_BASE`. Block SSZ is decoded with it.
    pub preset: Preset,
    /// Fulu and Gloas, used to pick the block's fork from its slot.
    pub schedule: ForkSchedule,
}

/// Default [`HttpLimits::header_read_timeout`], in milliseconds.
pub const DEFAULT_HEADER_READ_TIMEOUT_MS: u64 = 5_000;
/// Default [`HttpLimits::request_timeout`], in milliseconds.
pub const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 30_000;
/// Default [`HttpLimits::write_timeout`], in milliseconds.
pub const DEFAULT_WRITE_TIMEOUT_MS: u64 = 30_000;
/// Default [`HttpLimits::max_connections`].
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
/// The highest [`HttpLimits::max_connections`] that the config accepts. Each connection holds a
/// file descriptor, so a cap near this needs a file limit of the process above it.
pub const MAX_CONNECTIONS: usize = 4096;
const _: () = assert!(MAX_CONNECTIONS <= Semaphore::MAX_PERMITS);
/// Default [`HttpLimits::allowed_hosts`]: the loopback names a local client uses.
pub const DEFAULT_ALLOWED_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// The Beacon API's connection and request limits (the `[api]` `http_*` keys).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpLimits {
    /// How long a client may take to send a request head. The same timer closes a keep-alive
    /// connection that has been idle this long. Not zero.
    pub header_read_timeout: Duration,
    /// How long a non-streaming handler may take to return its response (then 503). Not zero.
    pub request_timeout: Duration,
    /// How long a write to a client may stay blocked without progress before the connection is
    /// closed: a client that stopped reading. The clock starts over at every write that makes
    /// progress, so a long response that keeps moving is never cut. Not zero.
    pub write_timeout: Duration,
    /// Connections served at once, in `1..=`[`MAX_CONNECTIONS`]. One more is closed at accept.
    pub max_connections: usize,
    /// The hosts a request may name, compared without case and with any port. An IPv6 address is
    /// compared by value. Each is a bare host ([`is_bare_host`]).
    pub allowed_hosts: Vec<String>,
}

impl Default for HttpLimits {
    fn default() -> Self {
        Self {
            header_read_timeout: Duration::from_millis(DEFAULT_HEADER_READ_TIMEOUT_MS),
            request_timeout: Duration::from_millis(DEFAULT_REQUEST_TIMEOUT_MS),
            write_timeout: Duration::from_millis(DEFAULT_WRITE_TIMEOUT_MS),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            allowed_hosts: DEFAULT_ALLOWED_HOSTS.map(String::from).to_vec(),
        }
    }
}

/// Whether `entry` is a host with no port and no userinfo: `localhost`, `10.0.0.1`, `[::1]`.
/// Brackets must hold an IPv6 address.
#[must_use]
pub fn is_bare_host(entry: &str) -> bool {
    host_and_port(entry).is_some_and(|a| !a.host().is_empty() && a.as_str() == a.host())
}

/// Every route, each non-streaming one under `request_timeout`, with the 404 and 405 fallbacks.
/// `/eth/v1/events` streams, so it is mounted without the timeout.
pub fn router(state: ApiState, request_timeout: Duration) -> Router {
    let timed = crate::limits::apply(
        Router::new()
            .merge(crate::routes::node::routes())
            .merge(crate::routes::config::routes())
            .merge(crate::routes::beacon::routes())
            .merge(crate::routes::debug::routes())
            .merge(crate::routes::validator::routes()),
        crate::limits::RequestLimits::default(),
    );
    app(timed, crate::sse::routes(), request_timeout).with_state(state)
}

/// `timed`, each route under `request_timeout`, then `streaming` without it, then the 404 and
/// 405 fallbacks. `timed` must have a route (axum panics on a route layer without one).
fn app(
    timed: Router<ApiState>,
    streaming: Router<ApiState>,
    request_timeout: Duration,
) -> Router<ApiState> {
    timed
        .route_layer(middleware::from_fn_with_state(request_timeout, time_limit))
        .merge(streaming)
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "Route not found") })
        // After every route: it applies to the routes added before it.
        .method_not_allowed_fallback(|| async {
            ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")
        })
}

/// A timed route's limit: 503 if the handler has not returned its response by then. 408 would
/// blame the client for being slow to send the request. Here the server is the slow one, and
/// beacon-APIs already uses 503 for a node that cannot answer now.
async fn time_limit(State(limit): State<Duration>, request: Request, next: Next) -> Response {
    tokio::time::timeout(limit, next.run(request))
        .await
        .unwrap_or_else(|_| {
            ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Request timed out").into_response()
        })
}

/// The Host check (see the module docs): 400 for a malformed `Host` or target, and 421 if the
/// request names a host that is not allowed.
async fn check_host(
    State(allowed): State<Arc<[String]>>,
    request: Request,
    next: Next,
) -> Response {
    let named = match named_host(&request) {
        Ok(named) => named,
        Err(e) => return e.into_response(),
    };
    if named.is_some_and(|n| !allowed.iter().any(|h| same_host(h, n.host()))) {
        let message = "This server does not serve the requested host";
        return ApiError::new(StatusCode::MISDIRECTED_REQUEST, message).into_response();
    }
    next.run(request).await
}

/// The host `request` is for: its target's if the target has one (RFC 9112 §3.2.2), else its
/// `Host`. `None` for an HTTP/1.0 request that names none.
fn named_host(request: &Request) -> Result<Option<Authority>, ApiError> {
    let mut hosts = request.headers().get_all(HOST).iter();
    let host = match (hosts.next(), hosts.next()) {
        (Some(host), None) => Some(
            host.to_str()
                .ok()
                .and_then(host_and_port)
                .ok_or_else(|| ApiError::bad_request("Invalid Host header"))?,
        ),
        (None, _) if request.version() < Version::HTTP_11 => None,
        _ => return Err(ApiError::bad_request("Exactly one Host header is required")),
    };
    match request.uri().authority() {
        Some(target) => host_and_port(target.as_str())
            .map(Some)
            .ok_or_else(|| ApiError::bad_request("Invalid host in the request target")),
        None => Ok(host),
    }
}

/// `value` as `uri-host [":" port]` (RFC 9110 §7.2): no userinfo, a port of digits only, and an
/// IPv6 address in brackets (`Authority` alone accepts `localhost:port` and `[garbage]`).
fn host_and_port(value: &str) -> Option<Authority> {
    let authority: Authority = value.parse().ok()?;
    let host = authority.host();
    let port = authority.as_str().strip_prefix(host)?;
    let digits = port.is_empty() || port.strip_prefix(':')?.bytes().all(|b| b.is_ascii_digit());
    let valid_host = ipv6(host).is_some() || !host.contains(['[', ']']);
    (digits && valid_host).then_some(authority)
}

/// The address of a bracketed `host`.
fn ipv6(host: &str) -> Option<Ipv6Addr> {
    host.strip_prefix('[')?.strip_suffix(']')?.parse().ok()
}

/// Whether two hosts are the same: IPv6 addresses by value, each other host without case.
fn same_host(a: &str, b: &str) -> bool {
    match (ipv6(a), ipv6(b)) {
        (Some(a), Some(b)) => a == b,
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// The shortest time between two warnings of one [`WarnLimit`].
pub(crate) const WARN_INTERVAL: Duration = Duration::from_secs(10);

/// Limits one repeated warning: a client that reconnects in a loop must not fill the log. The
/// first event is logged at once. The next ones are counted, and the count is logged when the
/// interval ends ([`Self::due`]) or at shutdown.
#[derive(Debug)]
pub(crate) struct WarnLimit<T> {
    last: Option<Instant>,
    /// The events that are not logged yet, and the latest of them.
    pending: Option<(u64, T)>,
}

impl<T> WarnLimit<T> {
    pub(crate) const fn new() -> Self {
        Self {
            last: None,
            pending: None,
        }
    }

    /// Counts an event at `now`. What to log, if a warning is due.
    pub(crate) fn record(&mut self, now: Instant, latest: T) -> Option<(u64, T)> {
        let count = self.pending.take().map_or(0, |(count, _)| count) + 1;
        self.pending = Some((count, latest));
        if self.due().is_some_and(|due| now < due) {
            return None;
        }
        self.take(now)
    }

    /// When the events that are not logged yet must be logged. `None` without one.
    pub(crate) fn due(&self) -> Option<Instant> {
        self.pending.as_ref()?;
        self.last.map(|last| last + WARN_INTERVAL)
    }

    /// Takes the events that are not logged yet, to log them at `now`.
    pub(crate) fn take(&mut self, now: Instant) -> Option<(u64, T)> {
        let pending = self.pending.take()?;
        self.last = Some(now);
        Some(pending)
    }
}

/// Resolves at `due`, or never without one.
async fn until(due: Option<Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due).await,
        None => std::future::pending().await,
    }
}

/// A connection's stream whose writes fail with `TimedOut` once one has been blocked, with no
/// progress, for `timeout`. The clock starts when a write, flush or shutdown is pending and stops
/// when one completes (a write of at least one byte, a flush, or an error), so a response that
/// keeps moving is never cut, however long. hyper retries a blocked write each time the task
/// wakes, and the timer wakes it, so the error ends the connection and frees its slot. Reads pass
/// through: the header-read timeout covers them.
struct WriteTimeout<S> {
    inner: S,
    timeout: Duration,
    /// The deadline of the blocked write, while `blocked`.
    deadline: Pin<Box<Sleep>>,
    blocked: bool,
}

impl<S> WriteTimeout<S> {
    fn new(inner: S, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            deadline: Box::pin(tokio::time::sleep(timeout)),
            blocked: false,
        }
    }

    /// `poll`, the inner stream's answer, unless the write has been blocked for `timeout`.
    fn check<T>(&mut self, cx: &mut Context<'_>, poll: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if poll.is_ready() {
            self.blocked = false;
            return poll;
        }
        if !self.blocked {
            self.blocked = true;
            let deadline = Instant::now() + self.timeout;
            self.deadline.as_mut().reset(deadline);
        }
        ready!(self.deadline.as_mut().poll(cx));
        let message = "no write progress within the write timeout";
        Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, message)))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WriteTimeout<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteTimeout<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        this.check(cx, poll)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        this.check(cx, poll)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_flush(cx);
        this.check(cx, poll)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.check(cx, poll)
    }
}

/// The least time that TCP waits for a client to acknowledge data \[est\].
const MIN_UNACKED_TIMEOUT: Duration = Duration::from_secs(30);

/// The next connection of `listener`. On Linux, TCP closes it once data has waited `unacked` for
/// the client's acknowledgement (`TCP_USER_TIMEOUT`).
async fn accept_connection(
    listener: &TcpListener,
    unacked: Duration,
) -> io::Result<(TcpStream, SocketAddr)> {
    let (stream, peer) = listener.accept().await?;
    limit_unacked(&stream, unacked);
    Ok((stream, peer))
}

#[cfg(target_os = "linux")]
fn limit_unacked(stream: &TcpStream, unacked: Duration) {
    if let Err(e) = socket2::SockRef::from(stream).set_tcp_user_timeout(Some(unacked)) {
        tracing::debug!(error = %e, "cannot set TCP_USER_TIMEOUT on a Beacon API connection");
    }
}

#[cfg(not(target_os = "linux"))]
fn limit_unacked(_: &TcpStream, _: Duration) {}

/// Inserts the peer [`crate::limits::ClientId`] on each request of one connection.
#[derive(Clone)]
struct InsertClient {
    inner: Router,
    id: crate::limits::ClientId,
}

impl<B> Service<http::Request<B>> for InsertClient
where
    B: Send + 'static,
    Router: Service<http::Request<B>, Response = Response, Error = Infallible>,
{
    type Response = Response;
    type Error = Infallible;
    type Future = <Router as Service<http::Request<B>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Service::<http::Request<B>>::poll_ready(&mut self.inner, cx)
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        request.extensions_mut().insert(self.id);
        self.inner.call(request)
    }
}

/// Serves `router` on `listener` under `limits` until `shutdown`. Then it stops accepting, lets
/// the open requests finish, and returns once every connection is closed.
///
/// Connections use hyper-util's `auto::Builder` with `TokioTimer` and the header-read timeout,
/// like svc-runtime's `/metrics` server, and are HTTP/1.1 only. HTTP/2 is compiled in through
/// tonic, and if it were enabled here the builder would first wait for an HTTP/2 preface with no
/// timeout. An HTTP/2 request also carries `:authority`, not the `Host` that is checked. Each
/// connection's stream is under the write timeout (`WriteTimeout`).
pub async fn serve(
    listener: TcpListener,
    router: Router,
    limits: HttpLimits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) {
    let hosts: Arc<[String]> = limits.allowed_hosts.into();
    let app = router.layer(middleware::from_fn_with_state(hosts, check_host));
    let mut builder = auto::Builder::new(TokioExecutor::new()).http1_only();
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout);
    let write_timeout = limits.write_timeout;
    let unacked = write_timeout.max(MIN_UNACKED_TIMEOUT);
    let slots = Arc::new(Semaphore::new(limits.max_connections));
    // Each connection holds a receiver. A send starts their graceful shutdown, and `closed`
    // resolves once the last one has dropped its receiver.
    let (drain, _) = watch::channel(());
    let max_connections = limits.max_connections;
    let warn_refused = |(refused, peer): (u64, SocketAddr)| {
        tracing::warn!(
            %peer,
            max_connections,
            refused,
            "Beacon API at its connection cap: closed"
        );
    };
    let warn_failed = |(failed, error): (u64, io::Error)| {
        tracing::warn!(%error, failed, "Beacon API accept failed");
    };
    let mut refused = WarnLimit::new();
    let mut failed = WarnLimit::new();
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            () = &mut shutdown => break,
            () = until(refused.due()) => {
                if let Some(events) = refused.take(Instant::now()) {
                    warn_refused(events);
                }
                continue;
            }
            () = until(failed.due()) => {
                if let Some(events) = failed.take(Instant::now()) {
                    warn_failed(events);
                }
                continue;
            }
            accepted = accept_connection(&listener, unacked) => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    if let Some(events) = failed.record(Instant::now(), e) {
                        warn_failed(events);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            if let Some(events) = refused.record(Instant::now(), peer) {
                warn_refused(events);
            }
            continue; // `stream` drops here.
        };
        let (builder, app) = (builder.clone(), app.clone());
        let mut draining = drain.subscribe();
        tokio::spawn(async move {
            let _slot = slot;
            let io = TokioIo::new(WriteTimeout::new(stream, write_timeout));
            let service = TowerToHyperService::new(InsertClient {
                inner: app,
                id: crate::limits::ClientId(peer.ip()),
            });
            let connection = builder.serve_connection(io, service);
            tokio::pin!(connection);
            let ended = tokio::select! {
                ended = connection.as_mut() => ended,
                _ = draining.changed() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            };
            if let Err(e) = ended {
                tracing::debug!(error = %e, "Beacon API connection ended");
            }
        });
    }
    drop(listener);
    if let Some(events) = refused.take(Instant::now()) {
        warn_refused(events);
    }
    if let Some(events) = failed.take(Instant::now()) {
        warn_failed(events);
    }
    drain.send_replace(());
    drain.closed().await;
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::node_state::NodeState;
    use crate::testing::{self, get, json, request};
    use http::header::{ACCEPT, ALLOW, CONTENT_TYPE};
    use http::{HeaderValue, Method, Request};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn bind(addr: &str, allow_non_loopback: bool) -> HttpBind {
        HttpBind {
            addr: addr.parse().unwrap(),
            allow_non_loopback,
        }
    }

    fn app() -> Router {
        testing::router(testing::api_state(NodeState::new(testing::clock())))
    }

    /// The error body: JSON `{"code": <status>, "message": <text>}` and nothing else.
    fn assert_error(status: StatusCode, headers: &HeaderMap, body: &[u8], code: u16) {
        assert_eq!(status.as_u16(), code);
        assert_eq!(headers[CONTENT_TYPE], "application/json");
        let body = json(body);
        let object = body.as_object().unwrap();
        assert_eq!(object.len(), 2, "{body}");
        assert_eq!(object["code"], code);
        assert!(!object["message"].as_str().unwrap().is_empty(), "{body}");
    }

    #[tokio::test]
    async fn loopback_only() {
        // The default bind is 127.0.0.1:5052, without the flag.
        let default = HttpBind::default();
        assert_eq!(default.addr, "127.0.0.1:5052".parse().unwrap());
        assert_eq!(default.addr, DEFAULT_HTTP_ADDR);
        assert!(!default.allow_non_loopback);
        assert_eq!(default.check().unwrap(), DEFAULT_HTTP_ADDR);
        // Loopback, IPv4 or IPv6, needs no flag.
        for addr in ["127.0.0.1:5052", "127.8.9.10:9000", "[::1]:5052"] {
            assert_eq!(bind(addr, false).check().unwrap(), addr.parse().unwrap());
        }
        // Anything else needs the operator flag. An IPv4-mapped loopback is not loopback.
        for addr in [
            "0.0.0.0:5052",
            "[::]:5052",
            "192.168.1.10:5052",
            "10.0.0.1:5052",
            "[::ffff:127.0.0.1]:5052",
        ] {
            let parsed: SocketAddr = addr.parse().unwrap();
            let err = bind(addr, false).check().unwrap_err();
            assert!(
                matches!(err, BindError::NotLoopback(a) if a == parsed),
                "{err}"
            );
            assert_eq!(bind(addr, true).check().unwrap(), parsed);
        }
        // A refused address opens no socket; a loopback one listens.
        let err = bind("0.0.0.0:0", false).bind().await.unwrap_err();
        assert!(matches!(err, BindError::NotLoopback(_)), "{err}");
        let listener = bind("127.0.0.1:0", false).bind().await.unwrap();
        assert!(listener.local_addr().unwrap().ip().is_loopback());
    }

    #[tokio::test]
    async fn error_shape() {
        let app = app();
        // An unknown route: 404.
        for uri in ["/eth/v1/node/nope", "/", "/eth/v2/node/syncing"] {
            let (status, headers, body) = get(&app, uri).await;
            assert_error(status, &headers, &body, 404);
        }
        // A known route with another method: 405, naming the allowed ones.
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let req = Request::builder()
                .method(method)
                .uri("/eth/v1/node/syncing")
                .body(axum::body::Body::empty())
                .unwrap();
            let (status, headers, body) = request(&app, req).await;
            assert_error(status, &headers, &body, 405);
            assert!(headers[ALLOW].to_str().unwrap().contains("GET"));
        }
        // A bad parameter: 400.
        let (status, headers, body) = get(&app, "/eth/v1/node/health?syncing_status=x").await;
        assert_error(status, &headers, &body, 400);
        // The type itself.
        let response = ApiError::bad_request("bad slot").into_response();
        let (status, headers) = (response.status(), response.headers().clone());
        let body = axum::body::to_bytes(response.into_body(), 1 << 16)
            .await
            .unwrap();
        assert_error(status, &headers, &body, 400);
        assert_eq!(json(&body)["message"], "bad slot");
    }

    fn accept(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[tokio::test]
    async fn content_negotiation() {
        let app = app();
        let version = |accept: Option<&'static str>| {
            let mut req = Request::builder().uri("/eth/v1/node/version");
            if let Some(value) = accept {
                req = req.header(ACCEPT, value);
            }
            request(&app, req.body(axum::body::Body::empty()).unwrap())
        };
        // JSON by default, and whenever JSON is acceptable.
        for value in [
            None,
            Some("application/json"),
            Some("application/json; charset=utf-8"),
            Some("*/*"),
            Some("application/*"),
            Some("application/octet-stream;q=1.0,application/json;q=0.9"),
            Some("text/html, application/json;q=0.5"),
        ] {
            let (status, headers, body) = version(value).await;
            assert_eq!(status, StatusCode::OK, "{value:?}");
            assert_eq!(headers[CONTENT_TYPE], "application/json", "{value:?}");
            assert!(json(&body)["data"]["version"].is_string());
            // No part 1 route is fork-versioned.
            assert!(headers.get(CONSENSUS_VERSION).is_none());
        }
        // SSZ only, on a route without SSZ, or nothing this server produces: 406.
        for value in [
            "application/octet-stream",
            "application/octet-stream, application/json;q=0",
            "text/plain",
            "application/json;q=0",
        ] {
            let (status, headers, body) = version(Some(value)).await;
            assert_error(status, &headers, &body, 406);
        }
        // A route that can produce SSZ follows the client's preference: the higher q, then the
        // type the client named over a wildcard; JSON wins a full tie.
        let ssz = |value: &str| negotiate(&accept(value), true);
        assert_eq!(negotiate(&HeaderMap::new(), true), Ok(Encoding::Json));
        assert_eq!(ssz("application/octet-stream"), Ok(Encoding::Ssz));
        assert_eq!(
            ssz("application/octet-stream;q=1.0,application/json;q=0.9"),
            Ok(Encoding::Ssz)
        );
        assert_eq!(
            ssz("application/json,application/octet-stream;q=0.5"),
            Ok(Encoding::Json)
        );
        assert_eq!(ssz("*/*"), Ok(Encoding::Json));
        assert_eq!(ssz("application/octet-stream, */*"), Ok(Encoding::Ssz));
        assert_eq!(
            ssz("application/json, application/octet-stream"),
            Ok(Encoding::Json)
        );
        assert_eq!(
            ssz("text/plain").unwrap_err().status,
            StatusCode::NOT_ACCEPTABLE
        );
        assert_eq!(
            negotiate(&accept("application/octet-stream"), false)
                .unwrap_err()
                .status,
            StatusCode::NOT_ACCEPTABLE
        );
        // The Eth-Consensus-Version helper.
        for fork in ForkName::ALL {
            let response = with_consensus_version(StatusCode::OK.into_response(), fork);
            assert_eq!(response.headers()[CONSENSUS_VERSION], fork.as_str());
            assert_eq!(
                response.headers().get_all(CONSENSUS_VERSION).iter().count(),
                1
            );
        }
        let twice = with_consensus_version(
            with_consensus_version(StatusCode::OK.into_response(), ForkName::Fulu),
            ForkName::Gloas,
        );
        assert_eq!(twice.headers()[CONSENSUS_VERSION], "gloas");
        assert_eq!(twice.headers().get_all(CONSENSUS_VERSION).iter().count(), 1);
    }

    /// The TCP tests' limits: `header_read_ms` and `request_ms` in milliseconds, a 5 s write
    /// timeout, the default hosts.
    fn limits(header_read_ms: u64, request_ms: u64, max_connections: usize) -> HttpLimits {
        HttpLimits {
            header_read_timeout: Duration::from_millis(header_read_ms),
            request_timeout: Duration::from_millis(request_ms),
            write_timeout: Duration::from_secs(5),
            max_connections,
            allowed_hosts: ["localhost", "127.0.0.1", "[::1]"]
                .map(String::from)
                .to_vec(),
        }
    }

    /// How long a TCP test waits for anything before it fails.
    const WITHIN: Duration = Duration::from_secs(5);

    /// `app` served under `limits` on a free loopback port, until the sender is dropped.
    async fn spawn(
        app: Router,
        limits: HttpLimits,
    ) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, stop, _) = spawn_on(listener, app, limits);
        (addr, stop)
    }

    /// `app` served on `listener` under `limits` until the sender is dropped; the server task.
    fn spawn_on(
        listener: TcpListener,
        app: Router,
        limits: HttpLimits,
    ) -> (
        SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, app, limits, async {
            let _ = stopped.await;
        }));
        (addr, stop, server)
    }

    /// The response at the start of `raw`, once it is whole: its status, headers and body. The
    /// body is framed by `Content-Length`, or else is chunked and kept with its chunk framing.
    fn whole(raw: &[u8]) -> Option<(StatusCode, HeaderMap, Vec<u8>)> {
        let text = std::str::from_utf8(raw).ok()?;
        let (head, body) = text.split_once("\r\n\r\n")?;
        let mut lines = head.split("\r\n");
        let status = lines.next()?.split(' ').nth(1)?.parse::<u16>().ok()?;
        let mut headers = HeaderMap::new();
        for line in lines {
            let (name, value) = line.split_once(':')?;
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).ok()?,
                HeaderValue::from_str(value.trim()).ok()?,
            );
        }
        let body = match headers.get(http::header::CONTENT_LENGTH) {
            Some(len) => body.as_bytes().get(..len.to_str().ok()?.parse().ok()?)?,
            None => body.ends_with("\r\n0\r\n\r\n").then_some(body.as_bytes())?,
        };
        Some((StatusCode::from_u16(status).ok()?, headers, body.to_vec()))
    }

    /// One response on a connection that stays open.
    async fn read_response(stream: &mut TcpStream) -> (StatusCode, HeaderMap, Vec<u8>) {
        let deadline = tokio::time::Instant::now() + WITHIN;
        let (mut raw, mut buf) = (Vec::new(), [0; 4096]);
        loop {
            if let Some(response) = whole(&raw) {
                return response;
            }
            let read = tokio::time::timeout_at(deadline, stream.read(&mut buf));
            let n = read.await.expect("a whole response in time").unwrap();
            assert!(
                n > 0,
                "closed mid-response: {}",
                String::from_utf8_lossy(&raw)
            );
            raw.extend_from_slice(&buf[..n]);
        }
    }

    /// Everything the server sends until it closes the connection (a reset counts as a close).
    async fn read_until_closed(stream: &mut TcpStream) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + WITHIN;
        let (mut raw, mut buf) = (Vec::new(), [0; 4096]);
        loop {
            let read = tokio::time::timeout_at(deadline, stream.read(&mut buf));
            match read
                .await
                .expect("the server closes the connection in time")
            {
                Ok(0) | Err(_) => return raw,
                Ok(n) => raw.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// `GET target` on a new connection with `headers` (each line ends in CRLF) and
    /// `Connection: close`; the response.
    async fn once(
        addr: SocketAddr,
        target: &str,
        headers: &str,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let request = format!("GET {target} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n");
        exchange(addr, &request).await
    }

    /// `request` on a new connection, which the server closes after its response; the response.
    async fn exchange(addr: SocketAddr, request: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let raw = read_until_closed(&mut stream).await;
        whole(&raw)
            .unwrap_or_else(|| panic!("no whole response: {}", String::from_utf8_lossy(&raw)))
    }

    const VERSION: &str = "/eth/v1/node/version";
    const KEEP_ALIVE: &[u8] = b"GET /eth/v1/node/version HTTP/1.1\r\nHost: localhost\r\n\r\n";

    /// DNS rebinding: a page on evil.example that resolves to 127.0.0.1 reaches the port, but
    /// its requests still name evil.example in Host.
    #[tokio::test]
    async fn host_allow_list() {
        let (addr, _stop) = spawn(app(), limits(5_000, 5_000, 8)).await;
        let own_port = format!("127.0.0.1:{}", addr.port());
        // An allowed host, with any port or none, in any case: 200.
        for host in [
            "localhost:5052",
            "127.0.0.1",
            &own_port,
            "[::1]:5052",
            "[0:0:0:0:0:0:0:1]:5052",
            "LocalHost",
        ] {
            let (status, _, body) = once(addr, VERSION, &format!("Host: {host}\r\n")).await;
            assert_eq!(status, StatusCode::OK, "{host}");
            assert!(json(&body)["data"]["version"].is_string(), "{host}");
        }
        // An absolute-form target names the host, so another one in Host does not matter: 200.
        for authority in ["localhost:5052", "127.0.0.1", "[::1]"] {
            let target = format!("http://{authority}{VERSION}");
            let (status, _, _) = once(addr, &target, "Host: evil.example\r\n").await;
            assert_eq!(status, StatusCode::OK, "{target}");
        }
        // Another host, in Host or in an absolute-form target, on any route: 421.
        for (target, host) in [
            (VERSION, "evil.example"),
            (VERSION, "evil.example:5052"),
            (VERSION, "localhost.evil.example"),
            ("/eth/v1/node/nope", "evil.example"),
            ("http://evil.example/eth/v1/node/version", "localhost"),
        ] {
            let (status, headers, body) = once(addr, target, &format!("Host: {host}\r\n")).await;
            assert_eq!(status, StatusCode::MISDIRECTED_REQUEST, "{target} {host}");
            assert_error(status, &headers, &body, 421);
        }
        // No Host, two, or one that is not a host and port, with each form of the target: 400.
        for target in [VERSION, "http://localhost/eth/v1/node/version"] {
            for headers in [
                "",
                "Host: localhost\r\nHost: localhost\r\n",
                "Host: localhost\r\nHost: evil.example\r\n",
                "Host: user@localhost\r\n",
                "Host: localhost:port\r\n",
                "Host: [garbage]\r\n",
                "Host: []\r\n",
                "Host: a[b]\r\n",
            ] {
                let (status, response_headers, body) = once(addr, target, headers).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{target} {headers:?}");
                assert_error(status, &response_headers, &body, 400);
            }
        }
        // An absolute-form target whose authority is not a host and port: 400.
        for authority in ["user@localhost", "localhost:port", "[garbage]"] {
            let target = format!("http://{authority}{VERSION}");
            let (status, headers, body) = once(addr, &target, "Host: localhost\r\n").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{target}");
            assert_error(status, &headers, &body, 400);
        }
    }

    /// Only HTTP/1.1 requires Host. An HTTP/1.0 request that names a host is checked the same.
    #[tokio::test]
    async fn http_10_host() {
        let (addr, _stop) = spawn(app(), limits(5_000, 5_000, 8)).await;
        for (target, headers, code) in [
            (VERSION, "", 200),
            (VERSION, "Host: localhost\r\n", 200),
            ("http://localhost/eth/v1/node/version", "", 200),
            (VERSION, "Host: evil.example\r\n", 421),
            ("http://evil.example/eth/v1/node/version", "", 421),
            (VERSION, "Host: localhost\r\nHost: localhost\r\n", 400),
            (VERSION, "Host: [garbage]\r\n", 400),
        ] {
            let request = format!("GET {target} HTTP/1.0\r\n{headers}\r\n");
            let (status, headers, body) = exchange(addr, &request).await;
            assert_eq!(status.as_u16(), code, "{request:?}");
            if code != 200 {
                assert_error(status, &headers, &body, code);
            }
        }
    }

    /// The server speaks HTTP/1 only: an HTTP/2 preface ends the connection at once, with no
    /// HTTP/2 frame in return.
    #[tokio::test]
    async fn http2_preface_closed() {
        let (addr, _stop) = spawn(app(), limits(30_000, 5_000, 8)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0; 64];
        let read = tokio::time::timeout(WITHIN, stream.read(&mut buf))
            .await
            .expect("the server closes the connection in time");
        assert!(matches!(read, Ok(0) | Err(_)), "{read:?}: {buf:?}");
    }

    /// Slowloris: a client that sends nothing, or stops partway through its headers, holds the
    /// connection only until the header-read timeout.
    #[tokio::test]
    async fn slow_headers_closed() {
        let timeout = Duration::from_millis(300);
        let (addr, _stop) = spawn(app(), limits(300, 5_000, 8)).await;
        for sent in ["", "GET /eth/v1/node/version HTTP/1.1\r\nHost: local"] {
            let start = Instant::now();
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(sent.as_bytes()).await.unwrap();
            let raw = read_until_closed(&mut stream).await;
            let took = start.elapsed();
            assert!(raw.is_empty(), "{}", String::from_utf8_lossy(&raw));
            assert!(took >= timeout, "{sent:?}: closed after {took:?}");
            assert!(
                took < timeout + Duration::from_secs(2),
                "{sent:?}: closed after {took:?}"
            );
        }
    }

    /// A keep-alive connection serves several requests, then is closed once it has been idle
    /// for the header-read timeout.
    #[tokio::test]
    async fn idle_keepalive_closed() {
        let timeout = Duration::from_millis(300);
        let (addr, _stop) = spawn(app(), limits(300, 5_000, 8)).await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        // The server's idle timer starts after its last response, so after the last request.
        let mut last_request = Instant::now();
        for _ in 0..2 {
            last_request = Instant::now();
            stream.write_all(KEEP_ALIVE).await.unwrap();
            assert_eq!(read_response(&mut stream).await.0, StatusCode::OK);
        }
        let raw = read_until_closed(&mut stream).await;
        let took = last_request.elapsed();
        assert!(raw.is_empty(), "{}", String::from_utf8_lossy(&raw));
        assert!(took >= timeout, "closed after {took:?}");
        assert!(
            took < timeout + Duration::from_secs(2),
            "closed after {took:?}"
        );
    }

    /// With the cap's connections open, one more is closed unanswered; once one of them
    /// closes, a new connection is served again.
    #[tokio::test]
    async fn connection_cap() {
        let (addr, _stop) = spawn(app(), limits(10_000, 5_000, 2)).await;
        let mut open = Vec::new();
        for _ in 0..2 {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(KEEP_ALIVE).await.unwrap();
            assert_eq!(read_response(&mut stream).await.0, StatusCode::OK);
            open.push(stream);
        }
        let mut over = TcpStream::connect(addr).await.unwrap();
        let _ = over.write_all(KEEP_ALIVE).await;
        let raw = read_until_closed(&mut over).await;
        assert!(raw.is_empty(), "{}", String::from_utf8_lossy(&raw));
        // The open ones are still served.
        for stream in &mut open {
            stream.write_all(KEEP_ALIVE).await.unwrap();
            assert_eq!(read_response(stream).await.0, StatusCode::OK);
        }
        // One closes: its slot frees as soon as the server sees the close.
        drop(open.remove(0));
        let start = Instant::now();
        let request =
            "GET /eth/v1/node/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        loop {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let _ = stream.write_all(request.as_bytes()).await;
            if let Some((status, _, _)) = whole(&read_until_closed(&mut stream).await) {
                assert_eq!(status, StatusCode::OK);
                break;
            }
            assert!(start.elapsed() < WITHIN, "no slot freed");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Each accepted connection has the limit on unacknowledged data.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn accepted_connections_limit_unacknowledged_data() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted, client) = tokio::join!(
            accept_connection(&listener, MIN_UNACKED_TIMEOUT),
            TcpStream::connect(addr)
        );
        let (_client, (stream, _)) = (client.unwrap(), accepted.unwrap());
        let timeout = socket2::SockRef::from(&stream).tcp_user_timeout().unwrap();
        assert_eq!(timeout, Some(Duration::from_secs(30)));
    }

    /// The first event is logged at once. The next ones are counted until the interval ends, and
    /// the count is logged with the latest of them.
    #[test]
    fn warn_limit_interval() {
        let mut limit = WarnLimit::new();
        let start = tokio::time::Instant::now();
        let end = start + WARN_INTERVAL;
        let just_before = end - Duration::from_millis(1);
        assert_eq!(limit.due(), None);
        assert_eq!(limit.record(start, 'a'), Some((1, 'a')));
        // Nothing is left to log.
        assert_eq!(limit.due(), None);
        assert_eq!(limit.take(start), None);
        assert_eq!(limit.record(start, 'b'), None);
        assert_eq!(limit.record(just_before, 'c'), None);
        assert_eq!(limit.due(), Some(end));
        assert_eq!(limit.take(end), Some((2, 'c')));
        // The next interval starts at that warning.
        assert_eq!(limit.due(), None);
        assert_eq!(limit.record(end, 'd'), None);
        assert_eq!(limit.due(), Some(end + WARN_INTERVAL));
        assert_eq!(limit.record(end + WARN_INTERVAL, 'e'), Some((2, 'e')));
        assert_eq!(limit.due(), None);
    }

    /// The server closes each connection over the cap, but does not log each one: the first at
    /// once, then the count when the interval ends, and the rest at shutdown.
    #[tokio::test]
    async fn refused_connections_are_counted_in_the_log() {
        async fn refuse(addr: SocketAddr) {
            let mut over = TcpStream::connect(addr).await.unwrap();
            let raw = read_until_closed(&mut over).await;
            assert!(raw.is_empty(), "{}", String::from_utf8_lossy(&raw));
        }
        let (log, _guard) = testing::Log::start();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, stop, server) = spawn_on(listener, app(), limits(60_000, 5_000, 1));
        let mut open = TcpStream::connect(addr).await.unwrap();
        open.write_all(KEEP_ALIVE).await.unwrap();
        assert_eq!(read_response(&mut open).await.0, StatusCode::OK);
        let counts = |expected: &[&str]| {
            let lines = log.lines("at its connection cap");
            assert_eq!(lines.len(), expected.len(), "{lines:?}");
            for (line, count) in lines.iter().zip(expected) {
                assert!(line.contains(count), "{lines:?}");
            }
        };
        for _ in 0..3 {
            refuse(addr).await;
        }
        counts(&["refused=1"]);
        // No socket is in use now, so paused time goes from timer to timer.
        tokio::time::pause();
        tokio::time::sleep(WARN_INTERVAL + Duration::from_secs(1)).await;
        tokio::time::resume();
        counts(&["refused=1", "refused=2"]);
        refuse(addr).await;
        counts(&["refused=1", "refused=2"]);
        drop(open);
        drop(stop);
        tokio::time::timeout(WITHIN, server)
            .await
            .expect("serve returns")
            .unwrap();
        counts(&["refused=1", "refused=2", "refused=1"]);
    }

    /// A handler slower than the request timeout answers 503. A streaming route, which leaves
    /// the timeout out, may take longer than that to return its response, and the stream keeps
    /// going past both the request and the header-read timeout on a keep-alive connection.
    #[tokio::test]
    async fn request_timeout_non_streaming() {
        use axum::routing::get;
        let slow = || async {
            tokio::time::sleep(Duration::from_secs(3)).await;
            "late"
        };
        let ticks = || async {
            // Twice the request timeout, before the response head.
            tokio::time::sleep(Duration::from_millis(600)).await;
            let ticks = futures_util::stream::unfold(0, |i| async move {
                (i < 8).then_some(())?;
                tokio::time::sleep(Duration::from_millis(100)).await;
                Some((
                    Ok::<_, std::convert::Infallible>(format!("tick {i}\n")),
                    i + 1,
                ))
            });
            axum::body::Body::from_stream(ticks)
        };
        let timed = Router::new()
            .route("/slow", get(slow))
            .merge(crate::routes::node::routes());
        let streaming = Router::new().route("/stream", get(ticks));
        let state = testing::api_state(NodeState::new(testing::clock()));
        let routes = super::app(timed, streaming, Duration::from_millis(300)).with_state(state);
        let (addr, _stop) = spawn(routes, limits(200, 300, 8)).await;

        let start = Instant::now();
        let (status, headers, body) = once(addr, "/slow", "Host: localhost\r\n").await;
        let took = start.elapsed();
        assert_error(status, &headers, &body, 503);
        assert!(
            took >= Duration::from_millis(300),
            "answered after {took:?}"
        );
        assert!(took < Duration::from_secs(2), "answered after {took:?}");
        // A fast route under the same timeout.
        let (status, _, _) = once(addr, VERSION, "Host: localhost\r\n").await;
        assert_eq!(status, StatusCode::OK);

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let start = Instant::now();
        stream
            .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let (status, _, body) = read_response(&mut stream).await;
        let took = start.elapsed();
        assert_eq!(status, StatusCode::OK);
        assert!(took >= Duration::from_millis(1400), "ended after {took:?}");
        let body = String::from_utf8(body).unwrap();
        for i in 0..8 {
            assert!(body.contains(&format!("tick {i}\n")), "{body}");
        }
    }

    /// The write timeout of the stalled-client tests.
    const WRITE_TIMEOUT: Duration = Duration::from_millis(300);

    /// A loopback listener whose connections inherit a small send buffer that the kernel does
    /// not grow, so the server's writes block soon after a client stops reading.
    fn tight_listener() -> TcpListener {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_send_buffer_size(16 << 10).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        socket.listen(64).unwrap()
    }

    /// A client on a small receive buffer that has sent `requests`.
    async fn tight_client(addr: SocketAddr, requests: &str) -> TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4 << 10).unwrap();
        let mut stream = socket.connect(addr).await.unwrap();
        let send = stream.write_all(requests.as_bytes());
        tokio::time::timeout(WITHIN, send)
            .await
            .expect("the requests are sent")
            .unwrap();
        stream
    }

    /// A [`tight_client`] that pipelines requests for 1 MiB of `/eth/v1/config/spec` responses
    /// and never reads them.
    async fn stalled_client(addr: SocketAddr) -> TcpStream {
        const SPEC: &str = "/eth/v1/config/spec";
        let (_, _, spec) = get(&app(), SPEC).await;
        let request = format!("GET {SPEC} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        tight_client(addr, &request.repeat((1 << 20) / spec.len() + 1)).await
    }

    /// A client that pipelines requests and never reads holds its connection, and its slot,
    /// only until its writes have made no progress for the write timeout. Neither the
    /// header-read nor the request timeout runs while a response write is blocked.
    #[tokio::test]
    async fn stalled_writes_closed() {
        let limits = HttpLimits {
            write_timeout: WRITE_TIMEOUT,
            ..limits(300, 300, 1)
        };
        let (addr, _stop, _) = spawn_on(tight_listener(), app(), limits);
        let start = Instant::now();
        let mut stalled = stalled_client(addr).await;
        // While the stalled connection holds the only slot, a new one is closed unanswered.
        let request =
            "GET /eth/v1/node/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        let mut refused = 0;
        let status = loop {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let _ = stream.write_all(request.as_bytes()).await;
            if let Some((status, _, _)) = whole(&read_until_closed(&mut stream).await) {
                break status;
            }
            refused += 1;
            assert!(
                start.elapsed() < WITHIN,
                "the stalled connection kept its slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let took = start.elapsed();
        assert_eq!(status, StatusCode::OK);
        assert!(refused > 0, "the stalled connection never held the slot");
        assert!(took >= WRITE_TIMEOUT, "served after {took:?}");
        // The stalled connection is closed: reading, it gets what its buffer held, then the end
        // (or a reset).
        read_until_closed(&mut stalled).await;
    }

    /// Waits until a handler has sent on `entered`.
    async fn wait_for(entered: &mut tokio::sync::mpsc::Receiver<()>) {
        tokio::time::timeout(WITHIN, entered.recv())
            .await
            .expect("the handler runs")
            .expect("the route holds a sender");
    }

    /// Shutdown waits for a request in flight: the server stops accepting, the client still gets
    /// its whole response, and then `serve` returns.
    #[tokio::test]
    async fn shutdown_finishes_request_in_flight() {
        let (entered, mut has_entered) = tokio::sync::mpsc::channel(1);
        let release = Arc::new(tokio::sync::Notify::new());
        let released = Arc::clone(&release);
        let held = move || async move {
            entered.send(()).await.unwrap();
            released.notified().await;
            "done"
        };
        let routes = Router::new().route("/held", axum::routing::get(held));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (addr, stop, server) = spawn_on(listener, routes, limits(30_000, 30_000, 8));
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /held HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        wait_for(&mut has_entered).await;

        drop(stop);
        // The listener closes when `serve` starts its drain.
        let stops_accepting = async {
            while TcpStream::connect(addr).await.is_ok() {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(WITHIN, stops_accepting)
            .await
            .expect("the server stops accepting");
        assert!(!server.is_finished(), "serve left a request in flight");

        release.notify_one();
        let raw = read_until_closed(&mut stream).await;
        let (status, _, body) = whole(&raw).expect("the whole response");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"done");
        tokio::time::timeout(WITHIN, server)
            .await
            .expect("serve returns after the last response")
            .unwrap();
    }

    /// Shutdown does not wait on a client that stopped reading for longer than the write
    /// timeout (`serve` returns, so cl-api does not sit out its drain timeout).
    #[tokio::test]
    async fn shutdown_with_stalled_writes() {
        // Much more than the socket buffers hold, so the response cannot end while the client
        // does not read, whenever the shutdown comes.
        const BODY: usize = 8 << 20;
        let (entered, mut has_entered) = tokio::sync::mpsc::channel(1);
        let big = move || async move {
            entered.send(()).await.unwrap();
            vec![b'x'; BODY]
        };
        let routes = Router::new().route("/big", axum::routing::get(big));
        let limits = HttpLimits {
            write_timeout: WRITE_TIMEOUT,
            ..limits(300, 300, 8)
        };
        let (addr, stop, server) = spawn_on(tight_listener(), routes, limits);
        let request = "GET /big HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut stalled = tight_client(addr, request).await;
        wait_for(&mut has_entered).await;
        let start = Instant::now();
        drop(stop);
        tokio::time::timeout(WITHIN, server)
            .await
            .expect("serve returns despite the stalled client")
            .unwrap();
        let took = start.elapsed();
        assert!(
            took < WRITE_TIMEOUT + Duration::from_secs(1),
            "returned after {took:?}"
        );
        let raw = read_until_closed(&mut stalled).await;
        assert!(raw.len() < BODY, "no write was blocked");
    }

    /// A long streaming response to a client that reads slowly: the server's writes block again
    /// and again, for longer than the write timeout in all, but each makes progress within it,
    /// so the response is not cut.
    #[tokio::test]
    async fn slow_reader_not_cut() {
        use axum::routing::get;
        const CHUNK: usize = 64 << 10;
        const CHUNKS: usize = 32;
        let big = || async {
            let chunks = (0..CHUNKS)
                .map(|_| Ok::<_, std::convert::Infallible>(Bytes::from(vec![b'x'; CHUNK])));
            axum::body::Body::from_stream(futures_util::stream::iter(chunks))
        };
        let streaming = Router::new().route("/stream", get(big));
        let state = testing::api_state(NodeState::new(testing::clock()));
        let routes = super::app(
            crate::routes::node::routes(),
            streaming,
            Duration::from_millis(300),
        )
        .with_state(state);
        let limits = HttpLimits {
            write_timeout: WRITE_TIMEOUT,
            ..limits(300, 300, 8)
        };
        let (addr, _stop, _) = spawn_on(tight_listener(), routes, limits);
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(CHUNK as u32).unwrap();
        let mut stream = socket.connect(addr).await.unwrap();
        let start = Instant::now();
        stream
            .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        // At most one chunk per read and a pause after each: at least CHUNKS - 1 pauses.
        let deadline = tokio::time::Instant::now() + 2 * WITHIN;
        let (mut raw, mut buf) = (Vec::new(), vec![0; CHUNK]);
        while !raw.ends_with(b"\r\n0\r\n\r\n") {
            let read = tokio::time::timeout_at(deadline, stream.read(&mut buf));
            let n = read.await.expect("the whole response in time").unwrap();
            assert!(n > 0, "cut after {} bytes", raw.len());
            raw.extend_from_slice(&buf[..n]);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let took = start.elapsed();
        let (status, _, body) = whole(&raw).unwrap();
        assert_eq!(status, StatusCode::OK);
        let payload = body.iter().filter(|&&b| b == b'x').count();
        assert_eq!(payload, CHUNK * CHUNKS);
        assert!(took > 2 * WRITE_TIMEOUT, "took {took:?}");
    }
}
