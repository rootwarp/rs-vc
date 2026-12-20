//! HTTP/1.1 Engine API client (hyper) to one execution layer.
//!
//! Every call carries a fresh HS256 JWT. The URL must be loopback unless
//! [`EngineEndpoint::parse`] is given the operator opt-out. Response bodies are capped and every
//! call has a timeout. A reconnect bumps the connection generation; a body that arrives for an
//! earlier generation is dropped and never returned. JSON-RPC `-38005` is
//! [`CallError::UnsupportedFork`] and is never retried with another method version. A reply
//! whose `jsonrpc` is not `"2.0"` is [`CallError::BadResponse`].
//! [`Session::el_offline`] reports an EL that refuses connections or has not answered for
//! [`Config::el_offline_after`]. Each reach update carries the generation it came from, and an
//! update of a replaced generation is dropped.

use crate::capabilities::{self, MissingCaps, ADVERTISED};
use crate::jwt::{self, JwtSecret};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{HeaderValue, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::net::TcpStream;
use tokio::time::Instant;
use zeroize::Zeroize;

/// Default authenticated Engine API port (`authentication.md`).
pub const DEFAULT_PORT: u16 = 8551;
/// Largest EL response body we will buffer.
///
/// `engine.proto` caps ordinary JSON at 32 MiB and `GetBlobs` at 48 MiB. One cap covers both.
pub const MAX_RESPONSE_BYTES: usize = 48 * 1024 * 1024;
/// `engine_newPayloadV4` (`prague.md`; 8 s since `paris.md`).
pub const NEW_PAYLOAD_TIMEOUT: Duration = Duration::from_secs(8);
/// `engine_newPayloadV5` (`amsterdam.md`, execution-apis #849): 6 s.
pub const NEW_PAYLOAD_V5_TIMEOUT: Duration = Duration::from_secs(6);
/// `engine_forkchoiceUpdated` (`paris.md`, inherited).
pub const FORKCHOICE_UPDATED_TIMEOUT: Duration = Duration::from_secs(8);
/// `engine_getPayload`. execution-apis #958 dropped its 1 s timeout: the EL must answer at
/// once, and the CL may abort at its own discretion. 1 s is that discretion.
pub const GET_PAYLOAD_TIMEOUT: Duration = Duration::from_secs(1);
/// `engine_getBlobs` (1s where the spec states it; methods that state none use the same bound).
pub const GET_BLOBS_TIMEOUT: Duration = Duration::from_secs(1);
/// `engine_exchangeCapabilities` (`common.md`).
pub const EXCHANGE_CAPABILITIES: &str = "engine_exchangeCapabilities";
/// `engine_exchangeCapabilities` (`common.md`).
pub const EXCHANGE_CAPABILITIES_TIMEOUT: Duration = Duration::from_secs(1);
/// TCP connect plus the HTTP/1.1 handshake of one dial. The spec sets no number; without a
/// bound, a dial to an address that drops packets would hold the queue.
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(1);
/// How long without a successful Engine call before the EL counts as offline. The spec sets no
/// number; 30 s is several slots of silence.
pub const EL_OFFLINE_AFTER: Duration = Duration::from_secs(30);
/// JSON-RPC "Unsupported fork" (`common.md`, errors).
const UNSUPPORTED_FORK: i64 = -38005;
/// The `jsonrpc` member of every request and of every response this client accepts (JSON-RPC 2.0).
const JSONRPC_VERSION: &str = "2.0";

/// Where `now` comes from. A test clock makes two requests carry different `iat` values
/// without sleeping.
pub trait Clock: Send + Sync {
    /// The time stamped into `iat`.
    fn now(&self) -> SystemTime;
}

/// [`SystemTime::now`].
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Capped exponential backoff between reconnect attempts. The spec does not set these
/// numbers; 200 ms growing to 5 s is the operational default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    /// Delay before the second attempt. The first attempt is immediate.
    pub initial: Duration,
    /// The delay never grows past this.
    pub cap: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(200),
            cap: Duration::from_secs(5),
        }
    }
}

impl Backoff {
    /// The delay before attempt `attempt` (0 is the first retry, after an immediate failure).
    #[must_use]
    pub fn delay(self, attempt: u32) -> Duration {
        let shift = attempt.min(16);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        self.initial.saturating_mul(factor).min(self.cap)
    }
}

/// Calls `dial` until it succeeds or fails with a final error, with `backoff` between two calls.
async fn until_final<F>(backoff: Backoff, mut dial: impl FnMut() -> F) -> Result<(), StartError>
where
    F: Future<Output = Result<(), StartError>>,
{
    let mut failed = 0u32;
    loop {
        match dial().await {
            Err(err) if !err.is_final() => {
                let delay = backoff.delay(failed);
                failed = failed.saturating_add(1);
                tracing::warn!(error = %err, failed, retry_in = ?delay, "execution client not ready");
                tokio::time::sleep(delay).await;
            }
            done => return done,
        }
    }
}

/// Why an engine URL was refused. The URL itself is not included: it may carry userinfo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    /// Not `http`.
    #[error("engine URL is not http")]
    NotHttp,
    /// Missing host, a path other than `/`, or a URL `http::Uri` refused.
    #[error("engine URL is malformed")]
    BadUrl,
    /// `user:password@` in the URL.
    #[error("credentials in the engine URL are refused")]
    Userinfo,
    /// Not a loopback address, and the opt-out was not set.
    #[error("engine URL is not a loopback address")]
    NotLoopback,
}

/// A parsed engine URL. Non-loopback targets exist only when the opt-out was set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineEndpoint {
    target: Target,
    authority: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    Addr(SocketAddr),
    /// A hostname, allowed only with the operator opt-out. Resolved when dialing.
    Host {
        host: String,
        port: u16,
    },
}

impl EngineEndpoint {
    /// Parses `url` (`http://127.0.0.1:8551`).
    ///
    /// Loopback is `127.0.0.0/8`, `::1`, or an IPv4-mapped loopback address. Any other host,
    /// including a name, is rejected unless `allow_non_loopback` is set.
    pub fn parse(url: &str, allow_non_loopback: bool) -> Result<Self, EndpointError> {
        if url.chars().any(char::is_control) {
            return Err(EndpointError::BadUrl);
        }
        let uri: http::Uri = url.parse().map_err(|_| EndpointError::BadUrl)?;
        if uri.scheme_str() != Some("http") {
            return Err(EndpointError::NotHttp);
        }
        if uri
            .authority()
            .is_some_and(|authority| authority.as_str().contains('@'))
        {
            return Err(EndpointError::Userinfo);
        }
        if uri.query().is_some() {
            return Err(EndpointError::BadUrl);
        }
        let path = uri.path();
        if !path.is_empty() && path != "/" {
            return Err(EndpointError::BadUrl);
        }
        let host = uri
            .host()
            .filter(|host| !host.is_empty())
            .ok_or(EndpointError::BadUrl)?;
        // `http::Uri::host` keeps the brackets on an IPv6 address (`[::1]`).
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        let port = uri.port_u16().unwrap_or(DEFAULT_PORT);
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                if !allow_non_loopback && !is_loopback(ip) {
                    return Err(EndpointError::NotLoopback);
                }
                let authority = match ip {
                    IpAddr::V4(v4) => format!("{v4}:{port}"),
                    IpAddr::V6(v6) => format!("[{v6}]:{port}"),
                };
                Ok(Self {
                    target: Target::Addr(SocketAddr::new(ip, port)),
                    authority,
                })
            }
            Err(_) => {
                if !allow_non_loopback {
                    return Err(EndpointError::NotLoopback);
                }
                Ok(Self {
                    target: Target::Host {
                        host: host.to_owned(),
                        port,
                    },
                    authority: format!("{host}:{port}"),
                })
            }
        }
    }

    /// The `Host` header value.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }

    async fn resolve(&self) -> Result<SocketAddr, CallError> {
        match &self.target {
            Target::Addr(addr) => Ok(*addr),
            Target::Host { host, port } => {
                let mut found = tokio::net::lookup_host((host.as_str(), *port))
                    .await
                    .map_err(|_| CallError::Transport)?;
                found.next().ok_or(CallError::Transport)
            }
        }
    }
}

fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// What a caller passes to [`Session::connect`].
pub struct Config {
    /// Where the EL listens.
    pub endpoint: EngineEndpoint,
    /// The JWT secret. `Debug` of the session does not print it.
    pub secret: JwtSecret,
    /// Clock for `iat`. Defaults to [`SystemClock`].
    pub clock: Arc<dyn Clock>,
    /// Response body cap. Defaults to [`MAX_RESPONSE_BYTES`].
    pub max_body_bytes: usize,
    /// Reconnect backoff. Defaults to [`Backoff::default`].
    pub backoff: Backoff,
    /// How many dials one [`Session::reconnect`] attempts. Defaults to 5.
    pub max_reconnect_attempts: u32,
    /// No successful call for this long makes [`Session::el_offline`] true. Defaults to
    /// [`EL_OFFLINE_AFTER`].
    pub el_offline_after: Duration,
}

impl Config {
    /// `endpoint` and `secret`, with the operational defaults.
    #[must_use]
    pub fn new(endpoint: EngineEndpoint, secret: JwtSecret) -> Self {
        Self {
            endpoint,
            secret,
            clock: Arc::new(SystemClock),
            max_body_bytes: MAX_RESPONSE_BYTES,
            backoff: Backoff::default(),
            max_reconnect_attempts: 5,
            el_offline_after: EL_OFFLINE_AFTER,
        }
    }

    /// Replaces the clock.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the body cap.
    #[must_use]
    pub fn max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Replaces the backoff.
    #[must_use]
    pub fn backoff(mut self, backoff: Backoff) -> Self {
        self.backoff = backoff;
        self
    }

    /// Replaces how many times one reconnect dials.
    #[must_use]
    pub fn max_reconnect_attempts(mut self, max_reconnect_attempts: u32) -> Self {
        self.max_reconnect_attempts = max_reconnect_attempts.max(1);
        self
    }
}

/// Why connecting, or reconnecting, failed.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The URL was refused.
    #[error(transparent)]
    Endpoint(EndpointError),
    /// The TCP or HTTP connection failed.
    #[error("engine connection failed")]
    Transport,
    /// The EL rejected the JWT.
    #[error("engine rejected the JWT")]
    Unauthorized,
    /// The EL did not list the required methods.
    #[error("engine capabilities: {0}")]
    MissingCaps(MissingCaps),
    /// The capabilities response was not a JSON-RPC result.
    #[error("engine capabilities response was not JSON-RPC")]
    BadResponse,
    /// Every reconnect attempt failed.
    #[error("engine stayed unreachable")]
    Unavailable,
}

impl StartError {
    /// Whether another dial cannot help: the EL answered and refused us, or the URL is wrong.
    fn is_final(&self) -> bool {
        matches!(
            self,
            Self::MissingCaps(_) | Self::Unauthorized | Self::Endpoint(_)
        )
    }
}

/// Why one engine call failed. No variant carries the secret, the token, or the response body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// The deadline passed.
    #[error("engine call timed out")]
    Timeout,
    /// The response was larger than the cap.
    #[error("engine response exceeds {limit} bytes")]
    BodyTooLarge {
        /// The cap, in bytes.
        limit: usize,
    },
    /// HTTP status other than 200 or 401.
    #[error("engine HTTP {status}")]
    HttpStatus {
        /// The status code.
        status: u16,
    },
    /// HTTP 401.
    #[error("engine rejected the JWT")]
    Unauthorized,
    /// The connection failed.
    #[error("engine connection failed")]
    Transport,
    /// There is no connection.
    #[error("engine is not connected")]
    NotConnected,
    /// Not a JSON-RPC 2.0 response to this call: the body is not JSON, `jsonrpc` is not the
    /// string `"2.0"`, `id` is not this call's, or there is neither a `result` nor an `error`.
    #[error("engine response is not a JSON-RPC result for this call")]
    BadResponse,
    /// The EL answered JSON-RPC `-38005`: the method version is not the one for the fork.
    ///
    /// The caller picks the version for its payload's fork, so no other version is tried. The
    /// connection stays usable: [`CallError::reconnects`] is false.
    #[error("engine method is unsupported for this fork")]
    UnsupportedFork,
    /// The EL returned a JSON-RPC error. The message is omitted.
    #[error("engine JSON-RPC error {code}")]
    Rpc {
        /// The JSON-RPC error code.
        code: i64,
    },
    /// The body belonged to a connection generation that has been replaced.
    #[error("engine result from an earlier connection was dropped")]
    StaleConnection,
    /// The capability check failed.
    #[error("engine capabilities: {0}")]
    MissingCaps(String),
    /// The worker is gone.
    #[error("engine queue stopped")]
    Stopped,
    /// `seq` was already executed or duplicated.
    #[error("engine seq was not accepted")]
    Sequence,
    /// The caller's session is not the open one ([`crate::queue::Queue::open_session`]). The
    /// call was not sent.
    #[error("engine session is not the open one")]
    StaleSession,
    /// Too many calls are already waiting for an earlier `seq`.
    #[error("engine queue is full")]
    Overloaded,
}

impl CallError {
    /// A failure that leaves no usable connection: the next call reconnects before it is sent.
    /// The call that failed is not sent again.
    #[must_use]
    pub fn reconnects(&self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::Transport | Self::NotConnected | Self::StaleConnection
        )
    }
}

impl From<StartError> for CallError {
    fn from(err: StartError) -> Self {
        match err {
            StartError::Unauthorized => Self::Unauthorized,
            StartError::MissingCaps(missing) => Self::MissingCaps(missing.to_string()),
            StartError::BadResponse => Self::BadResponse,
            StartError::Endpoint(_) | StartError::Transport | StartError::Unavailable => {
                Self::Transport
            }
        }
    }
}

struct Slot {
    generation: u64,
    sender: SendRequest<Full<Bytes>>,
    /// The methods the EL listed in the last capability exchange on this connection.
    listed: Arc<[String]>,
}

impl Slot {
    /// Whether the EL takes `method` on this connection. The EL never lists the exchange itself
    /// (`common.md`), so it is not gated.
    fn takes(&self, method: &str) -> bool {
        method == EXCHANGE_CAPABILITIES || self.listed.iter().any(|listed| listed == method)
    }
}

struct Inner {
    endpoint: EngineEndpoint,
    secret: JwtSecret,
    clock: Arc<dyn Clock>,
    max_body: usize,
    backoff: Backoff,
    max_attempts: u32,
    generation: AtomicU64,
    rpc_id: AtomicU64,
    late_dropped: AtomicU64,
    el_offline_after: Duration,
    /// What [`Session::el_offline`] reads. Taken alone, never while another lock is held, and
    /// never across an `.await`. Written only by an update of the current generation
    /// ([`Session::reach`]).
    reach: Mutex<Reach>,
    slot: Mutex<Option<Slot>>,
    #[cfg(test)]
    install_gate: Mutex<Option<tests::InstallGate>>,
    #[cfg(test)]
    take_gate: Mutex<Option<tests::ReadyGate>>,
    #[cfg(test)]
    ready_gate: Mutex<Option<tests::ReadyGate>>,
    #[cfg(test)]
    refuse_gate: Mutex<Option<tests::ReadyGate>>,
    #[cfg(test)]
    answer_gate: Mutex<Option<tests::ReadyGate>>,
}

/// Whether the EL answered lately.
#[derive(Clone, Copy)]
enum Reach {
    /// A call, or the capability exchange that installed its connection, succeeded at this
    /// instant, on the generation that was current then.
    Answered(Instant),
    /// A dial for the generation that was current then was refused, and nothing has succeeded
    /// since.
    Refused,
}

impl Reach {
    fn offline(self, now: Instant, after: Duration) -> bool {
        match self {
            Self::Answered(at) => now.saturating_duration_since(at) >= after,
            Self::Refused => true,
        }
    }
}

/// One EL connection. Cloning shares it.
#[derive(Clone)]
pub struct Session {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("authority", &self.inner.endpoint.authority())
            .field("generation", &self.generation())
            .field("max_body_bytes", &self.inner.max_body)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Dials `config.endpoint`, checks capabilities, and returns a session on success.
    ///
    /// A missing required method, or a JWT the EL rejects, refuses the start: no later call is
    /// attempted.
    pub async fn connect(config: Config) -> Result<Self, StartError> {
        let session = Self::unconnected(config);
        session.first_connection().await?;
        Ok(session)
    }

    /// [`Session::connect`] for an EL that may not be up yet: it dials until the EL answers the
    /// capability exchange, with [`Config::backoff`] between two dials and no limit on their
    /// number ([`Config::max_reconnect_attempts`] is for [`Session::reconnect`]). Drop the future
    /// to stop.
    ///
    /// # Errors
    ///
    /// What waiting does not fix: a JWT the EL rejects ([`StartError::Unauthorized`]) and a
    /// missing required method ([`StartError::MissingCaps`]).
    pub async fn connect_waiting(config: Config) -> Result<Self, StartError> {
        let session = Self::unconnected(config);
        until_final(session.inner.backoff, || session.first_connection()).await?;
        Ok(session)
    }

    /// A session whose EL is away, and which opens no socket: it has no connection, and each
    /// [`Session::reconnect`] fails at once with [`StartError::Unavailable`]. Only with the
    /// `test-support` feature.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn offline() -> Self {
        let endpoint = EngineEndpoint::parse("http://127.0.0.1", false).expect("a loopback URL");
        let mut config = Config::new(endpoint, JwtSecret::unused());
        config.max_reconnect_attempts = 0;
        Self::unconnected(config)
    }

    /// Dials for generation 1, checks the capabilities, and installs the connection.
    async fn first_connection(&self) -> Result<(), StartError> {
        let (sender, listed) = self.dial_and_check(1).await?;
        self.install(1, sender, listed);
        self.answered(1);
        Ok(())
    }

    fn unconnected(config: Config) -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint: config.endpoint,
                secret: config.secret,
                clock: config.clock,
                max_body: config.max_body_bytes,
                backoff: config.backoff,
                max_attempts: config.max_reconnect_attempts,
                generation: AtomicU64::new(1),
                rpc_id: AtomicU64::new(1),
                late_dropped: AtomicU64::new(0),
                el_offline_after: config.el_offline_after,
                // Not observable before the exchange below has answered.
                reach: Mutex::new(Reach::Answered(Instant::now())),
                slot: Mutex::new(None),
                #[cfg(test)]
                install_gate: Mutex::new(None),
                #[cfg(test)]
                take_gate: Mutex::new(None),
                #[cfg(test)]
                ready_gate: Mutex::new(None),
                #[cfg(test)]
                refuse_gate: Mutex::new(None),
                #[cfg(test)]
                answer_gate: Mutex::new(None),
            }),
        }
    }

    /// JSON-RPC `method` with `params`. Waiting for the connection to take the request is
    /// bounded by `timeout`, and so is the response, counted from the send.
    ///
    /// A fresh JWT is minted from the clock for this call. When the connection generation
    /// changes before the body is returned, the body is discarded.
    pub async fn call(
        &self,
        method: &str,
        params: &Value,
        timeout: Duration,
    ) -> Result<Value, CallError> {
        let send_by = tokio::time::Instant::now() + timeout;
        self.call_claimed(method, params, send_by, timeout, || {
            std::future::ready(true)
        })
        .await
    }

    /// [`Session::call`] for the queue: the request goes on the wire only if `claim` resolves
    /// to true. It is asked once the connection is ready to take the request. So nothing is
    /// sent after `send_by`, or for a caller that has gone, however long the wait for the
    /// connection was. That wait is bounded by `send_by`, and the response by `timeout` from the
    /// send. A gated job's claim waits for its caller's word, for a bounded time.
    pub(crate) async fn call_claimed<F: std::future::Future<Output = bool>>(
        &self,
        method: &str,
        params: &Value,
        send_by: tokio::time::Instant,
        timeout: Duration,
        claim: impl FnOnce() -> F,
    ) -> Result<Value, CallError> {
        #[cfg(test)]
        tests::pass(&self.inner.take_gate).await;
        // `SendRequest` is not `Clone`. Take it for this call so a reconnect can install a
        // new one without sharing the old connection. The old sender stays alive until the
        // body has been read, which is what lets a late reply be discarded instead of applied.
        let mut slot = self.take_slot(method)?;
        let generation = slot.generation;
        let ready = tokio::time::timeout_at(send_by, async {
            #[cfg(test)]
            self.ready_gate().await;
            slot.sender.ready().await
        })
        .await;
        if !matches!(ready, Ok(Ok(()))) {
            // Nothing was sent. A connection that cannot take a request in time is not reused.
            drop(slot);
            self.drop_if(generation);
            return Err(match ready {
                Err(_) => CallError::Timeout,
                Ok(_) => CallError::Transport,
            });
        }
        if !claim().await {
            self.restore(slot);
            return Err(CallError::Timeout);
        }
        // The EL's wait starts here, so it also covers building the JWT and the JSON body.
        let result =
            tokio::time::timeout(timeout, self.round_trip(&mut slot.sender, method, params)).await;
        if self.generation() != generation {
            self.inner.late_dropped.fetch_add(1, Ordering::Relaxed);
            return Err(CallError::StaleConnection);
        }
        match result {
            Err(_) => {
                drop(slot);
                self.drop_if(generation);
                Err(CallError::Timeout)
            }
            Ok(Err(CallError::Transport)) => {
                drop(slot);
                self.drop_if(generation);
                Err(CallError::Transport)
            }
            Ok(other) => {
                if method == EXCHANGE_CAPABILITIES {
                    // A malformed answer lists nothing: the methods stay as they were.
                    if let Some(listed) = other.as_ref().ok().and_then(method_list) {
                        slot.listed = listed;
                    }
                }
                self.restore(slot);
                if other.is_ok() {
                    #[cfg(test)]
                    tests::pass(&self.inner.answer_gate).await;
                    self.answered(generation);
                }
                other
            }
        }
    }

    /// Bumps the connection generation, drops the old connection, and dials again.
    ///
    /// The capability check runs on the new connection before this returns. A missing
    /// capability does not install the connection. Safe to call concurrently with calls and
    /// with other reconnects: the generation only changes under the slot lock, and a reconnect
    /// that a newer one has overtaken drops its connection instead of installing it (it still
    /// returns `Ok`; the newer reconnect owns the slot).
    pub async fn reconnect(&self) -> Result<(), StartError> {
        let new_gen = {
            let mut slot = lock(&self.inner.slot);
            *slot = None;
            self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1
        };
        tracing::info!(generation = new_gen, "engine reconnecting");
        let mut attempt = 0u32;
        loop {
            if attempt > 0 {
                let delay = self.inner.backoff.delay(attempt - 1);
                tokio::time::sleep(delay).await;
            }
            if self.generation() != new_gen {
                return Ok(());
            }
            if attempt == self.inner.max_attempts {
                return Err(StartError::Unavailable);
            }
            attempt += 1;
            match self.dial_and_check(new_gen).await {
                Ok((sender, listed)) => {
                    #[cfg(test)]
                    self.install_gate(new_gen).await;
                    if self.install(new_gen, sender, listed) {
                        self.answered(new_gen);
                        tracing::info!(generation = new_gen, "engine reconnected");
                    }
                    return Ok(());
                }
                Err(err) if err.is_final() => return Err(err),
                Err(_) => continue,
            }
        }
    }

    /// The current connection generation. Starts at 1 and increases on each reconnect.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// Bodies discarded because they arrived for an older generation.
    #[must_use]
    pub fn late_dropped(&self) -> u64 {
        self.inner.late_dropped.load(Ordering::Relaxed)
    }

    /// Whether the EL counts as offline: a dial for the current generation was refused, or no
    /// call (or the capability exchange that installed a connection) has succeeded for
    /// [`Config::el_offline_after`], measured on the Tokio clock. Only a success on the current
    /// generation clears it. A JSON-RPC error, an HTTP error status and HTTP 401 are not a
    /// success: they neither clear the flag nor restart the window. An update from a generation
    /// that a reconnect has replaced is dropped, so a late success cannot clear the flag and a
    /// refused dial that a newer reconnect overtook cannot set it.
    ///
    /// Nothing outside this crate reads the flag yet, and no engine.v1 field carries it. cl-chain sets
    /// `SyncStatus.el_offline` from the results of its own calls, so that it also covers a cl-engine that
    /// is away. With that field set, cl-api answers `node/health` with 206; [`health_status`] gives the
    /// same code from this flag alone.
    #[must_use]
    pub fn el_offline(&self) -> bool {
        let reach = *lock(&self.inner.reach);
        reach.offline(Instant::now(), self.inner.el_offline_after)
    }

    /// A call on `generation`, or the capability exchange that installed it, succeeded.
    fn answered(&self, generation: u64) {
        let now = Instant::now();
        let Some(was) = self.reach(generation, Reach::Answered(now)) else {
            return;
        };
        if was.offline(now, self.inner.el_offline_after) {
            tracing::info!(el_offline = false, generation, "engine answered");
        }
    }

    /// A dial for `generation` was refused.
    fn refused(&self, generation: u64) {
        let Some(was) = self.reach(generation, Reach::Refused) else {
            return;
        };
        if !matches!(was, Reach::Refused) {
            tracing::warn!(el_offline = true, generation, "engine connection refused");
        }
    }

    /// Sets the reach state to `update` and returns the state before, if `generation` is the
    /// current generation; else drops the update and returns `None`. The check and the write
    /// happen under the reach lock and the generation never decreases, so an update of a
    /// replaced generation never lands after an update of a newer one.
    fn reach(&self, generation: u64, update: Reach) -> Option<Reach> {
        let mut reach = lock(&self.inner.reach);
        let current = self.generation();
        if current != generation {
            tracing::debug!(
                generation,
                current,
                "engine reach update of a replaced generation dropped"
            );
            return None;
        }
        Some(std::mem::replace(&mut *reach, update))
    }

    /// Whether a connection of the current generation is installed. When this is `false`, the
    /// queue reconnects before its next call.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        lock(&self.inner.slot)
            .as_ref()
            .is_some_and(|slot| slot.generation == self.generation())
    }

    /// Installs a checked connection and the methods its EL listed, unless a newer reconnect
    /// has started. Compare and install under one lock: a newer reconnect cannot slip in
    /// between, and the connection of a reconnect it overtook is dropped.
    fn install(
        &self,
        generation: u64,
        sender: SendRequest<Full<Bytes>>,
        listed: Arc<[String]>,
    ) -> bool {
        let mut slot = lock(&self.inner.slot);
        if self.generation() != generation {
            return false;
        }
        *slot = Some(Slot {
            generation,
            sender,
            listed,
        });
        true
    }

    /// Takes the connection for a call of `method`. The list is the one of the connection that is
    /// taken: a reconnect cannot come between the check and the call. A refusal leaves the
    /// connection in place.
    fn take_slot(&self, method: &str) -> Result<Slot, CallError> {
        let mut guard = lock(&self.inner.slot);
        let Some(slot) = guard.take() else {
            return Err(CallError::NotConnected);
        };
        if slot.generation != self.generation() {
            // Never put a stale connection back: leaving the slot empty makes the next call
            // reconnect.
            return Err(CallError::StaleConnection);
        }
        if !slot.takes(method) {
            *guard = Some(slot);
            return Err(CallError::MissingCaps(format!("missing {method}")));
        }
        Ok(slot)
    }

    fn restore(&self, slot: Slot) {
        let mut guard = lock(&self.inner.slot);
        if guard.is_none() && self.generation() == slot.generation {
            *guard = Some(slot);
        }
    }

    fn drop_if(&self, generation: u64) {
        let mut guard = lock(&self.inner.slot);
        if guard
            .as_ref()
            .is_some_and(|slot| slot.generation == generation)
        {
            *guard = None;
        }
    }

    /// Dials for `generation` and runs the capability exchange. A refused dial updates the reach
    /// state for `generation`.
    async fn dial_and_check(
        &self,
        generation: u64,
    ) -> Result<(SendRequest<Full<Bytes>>, Arc<[String]>), StartError> {
        let addr = self
            .inner
            .endpoint
            .resolve()
            .await
            .map_err(|_| StartError::Transport)?;
        let dial = async {
            let stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            hyper::client::conn::http1::handshake(TokioIo::new(stream))
                .await
                .map_err(std::io::Error::other)
        };
        let dialed = tokio::time::timeout(DIAL_TIMEOUT, dial)
            .await
            .map_err(|_| StartError::Transport)?;
        let (mut sender, connection) = match dialed {
            Ok(dialed) => dialed,
            Err(err) => {
                if err.kind() == std::io::ErrorKind::ConnectionRefused {
                    #[cfg(test)]
                    tests::pass(&self.inner.refuse_gate).await;
                    self.refused(generation);
                }
                return Err(StartError::Transport);
            }
        };
        tokio::spawn(async move {
            if let Err(err) = connection.await {
                tracing::debug!(error = %err, "engine http connection closed");
            }
        });
        let params = serde_json::json!([ADVERTISED]);
        let result = tokio::time::timeout(
            EXCHANGE_CAPABILITIES_TIMEOUT,
            self.round_trip(&mut sender, EXCHANGE_CAPABILITIES, &params),
        )
        .await
        .map_err(|_| StartError::Transport)?
        .map_err(|err| match err {
            CallError::Unauthorized => StartError::Unauthorized,
            CallError::BadResponse | CallError::Rpc { .. } | CallError::UnsupportedFork => {
                StartError::BadResponse
            }
            CallError::BodyTooLarge { .. } | CallError::Timeout => StartError::BadResponse,
            _ => StartError::Transport,
        })?;
        let methods = method_list(&result).ok_or(StartError::BadResponse)?;
        capabilities::check(methods.iter().map(String::as_str)).map_err(StartError::MissingCaps)?;
        Ok((sender, methods))
    }

    async fn round_trip(
        &self,
        sender: &mut SendRequest<Full<Bytes>>,
        method: &str,
        params: &Value,
    ) -> Result<Value, CallError> {
        let id = self.inner.rpc_id.fetch_add(1, Ordering::Relaxed);
        let mut token = jwt::token(self.inner.secret.expose_secret(), self.inner.clock.now());
        if token.is_empty() {
            return Err(CallError::Transport);
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "jsonrpc": JSONRPC_VERSION,
            "id": id,
            "method": method,
            "params": params,
        }))
        .map_err(|_| CallError::BadResponse)?;
        let mut bearer = format!("Bearer {token}");
        token.zeroize();
        let authorization = HeaderValue::from_str(&bearer).map_err(|_| {
            bearer.zeroize();
            CallError::Transport
        })?;
        bearer.zeroize();
        let request = Request::post("/")
            .header(HOST, self.inner.endpoint.authority())
            .header(CONTENT_TYPE, "application/json")
            .header(AUTHORIZATION, authorization)
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| CallError::Transport)?;
        sender.ready().await.map_err(|_| CallError::Transport)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| CallError::Transport)?;
        let status = response.status();
        // An HTTP error stays one, however large its body is.
        let too_large = || {
            http_error(status).unwrap_or(CallError::BodyTooLarge {
                limit: self.inner.max_body,
            })
        };
        let declared = content_length(response.headers());
        if declared.is_some_and(|len| len > self.inner.max_body) {
            return Err(too_large());
        }
        let collected = Limited::new(response.into_body(), self.inner.max_body)
            .collect()
            .await
            .map_err(|err| {
                if err
                    .downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some()
                {
                    too_large()
                } else {
                    CallError::Transport
                }
            })?;
        if let Some(error) = http_error(status) {
            return Err(error);
        }
        decode_rpc(id, &collected.to_bytes())
    }
}

/// The error of an HTTP `status` other than 200.
fn http_error(status: StatusCode) -> Option<CallError> {
    match status {
        StatusCode::OK => None,
        StatusCode::UNAUTHORIZED => Some(CallError::Unauthorized),
        _ => Some(CallError::HttpStatus {
            status: status.as_u16(),
        }),
    }
}

/// The beacon `node/health` code the engine's state implies on its own: 206 while the EL is
/// offline ([`Session::el_offline`]), else 200. No production code calls it yet (see
/// [`Session::el_offline`]). cl-api computes its own answer from the `SyncStatus` it polls:
/// 206 while syncing, optimistic or `el_offline`.
#[must_use]
pub fn health_status(el_offline: bool) -> StatusCode {
    if el_offline {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    }
}

/// The method names of an `engine_exchangeCapabilities` result. `None` unless it is an array of
/// strings.
fn method_list(result: &Value) -> Option<Arc<[String]>> {
    result
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn content_length(headers: &http::HeaderMap) -> Option<usize> {
    let value = headers.get(CONTENT_LENGTH)?.to_str().ok()?;
    let parsed: u64 = value.trim().parse().ok()?;
    usize::try_from(parsed).ok()
}

/// The `result` of the JSON-RPC 2.0 response to request `id`. `jsonrpc` must be the string
/// `"2.0"` and `id` must be `id`, also when the body carries an `error`; anything else is
/// [`CallError::BadResponse`].
fn decode_rpc(id: u64, bytes: &[u8]) -> Result<Value, CallError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| CallError::BadResponse)?;
    if value.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Err(CallError::BadResponse);
    }
    let got = value.get("id").and_then(Value::as_u64);
    if got != Some(id) {
        return Err(CallError::BadResponse);
    }
    if let Some(err) = value.get("error").filter(|err| !err.is_null()) {
        return Err(match err.get("code").and_then(Value::as_i64).unwrap_or(0) {
            UNSUPPORTED_FORK => CallError::UnsupportedFork,
            code => CallError::Rpc { code },
        });
    }
    value.get("result").cloned().ok_or(CallError::BadResponse)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
impl Session {
    /// Test seam: a reconnect for the gated generation stops here, with its connection dialed
    /// and checked, until the test lets it go.
    /// Test seam: the reconnect for `generation` stops before it installs its connection, until
    /// the test notifies the second `Notify`. The first is notified when it gets there.
    pub(crate) fn hold_before_install(
        &self,
        generation: u64,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let gate = tests::InstallGate {
            generation,
            reached: Arc::default(),
            go: Arc::default(),
        };
        let held = (Arc::clone(&gate.reached), Arc::clone(&gate.go));
        *lock(&self.inner.install_gate) = Some(gate);
        held
    }

    async fn install_gate(&self, generation: u64) {
        let gate = lock(&self.inner.install_gate).take_if(|gate| gate.generation == generation);
        if let Some(gate) = gate {
            gate.reached.notify_one();
            gate.go.notified().await;
        }
    }

    /// Test seam: the next call stops where it waits for the connection to be ready to send, as
    /// a `ready()` that stalls would, until the test notifies the second `Notify`. The first is
    /// notified when the call gets there.
    pub(crate) fn hold_before_ready(&self) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        tests::hold(&self.inner.ready_gate)
    }

    async fn ready_gate(&self) {
        tests::pass(&self.inner.ready_gate).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_mock::{required_methods, test_secret, MockEl};
    use tokio::sync::Notify;

    #[derive(Default)]
    pub(super) struct ReadyGate {
        pub(super) reached: Arc<Notify>,
        pub(super) go: Arc<Notify>,
    }

    /// Arms `gate`. The next task that passes it stops there: the first `Notify` is notified
    /// when it gets there, and it goes on when the test notifies the second.
    pub(super) fn hold(gate: &Mutex<Option<ReadyGate>>) -> (Arc<Notify>, Arc<Notify>) {
        let armed = ReadyGate::default();
        let pair = (Arc::clone(&armed.reached), Arc::clone(&armed.go));
        *lock(gate) = Some(armed);
        pair
    }

    /// Stops at `gate` if it is armed, and disarms it.
    pub(super) async fn pass(gate: &Mutex<Option<ReadyGate>>) {
        let armed = lock(gate).take();
        if let Some(armed) = armed {
            armed.reached.notify_one();
            armed.go.notified().await;
        }
    }

    /// One dial per reconnect and no backoff: a refused dial ends its reconnect.
    fn one_dial(mock: &MockEl, secret: JwtSecret) -> Config {
        Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret)
            .max_reconnect_attempts(1)
            .backoff(Backoff {
                initial: Duration::ZERO,
                cap: Duration::ZERO,
            })
    }

    /// The runtime has no I/O, so a dial would panic.
    #[test]
    fn an_offline_session_fails_without_a_dial() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build();
        runtime.unwrap().block_on(async {
            let session = Session::offline();
            for _ in 0..2 {
                assert!(!session.is_connected());
                assert!(matches!(
                    session.reconnect().await,
                    Err(StartError::Unavailable)
                ));
            }
        });
    }

    /// A reconnect for generation 2 dials an EL that is down. Its refused dial stops before it
    /// sets the reach state. The EL comes back on the same port, and a reconnect for generation 3
    /// answers. Then the refused dial of generation 2 goes on: it must not set `el_offline`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_overtaken_refused_dial_does_not_set_el_offline() {
        let key = [0x55; 32];
        let mock = MockEl::start(&key, required_methods()).await;
        let addr = mock.addr();
        let session = Session::connect(one_dial(&mock, test_secret(key)))
            .await
            .unwrap();
        mock.stop().await;
        let (reached, go) = hold(&session.inner.refuse_gate);
        let older = {
            let session = session.clone();
            tokio::spawn(async move { session.reconnect().await })
        };
        reached.notified().await;
        assert_eq!(session.generation(), 2);

        let _mock = MockEl::start_at(addr, &key, required_methods()).await;
        session.reconnect().await.unwrap();
        assert_eq!(session.generation(), 3);
        assert!(!session.el_offline(), "generation 3 answered");

        go.notify_one();
        older.await.unwrap().unwrap();
        assert_eq!(session.generation(), 3);
        assert!(
            !session.el_offline(),
            "the refused dial of generation 2 must not set el_offline after generation 3 answered"
        );
        let value = session
            .call(
                "engine_newPayloadV5",
                &serde_json::json!([1]),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(value["status"], "VALID");
        assert!(!session.el_offline());
    }

    /// A call on generation 1 succeeds and stops before it sets the reach state. The EL goes
    /// away, and the reconnect for generation 2 is refused: `el_offline` is set. Then the
    /// success of generation 1 goes on: it must not clear `el_offline`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stale_success_does_not_clear_el_offline() {
        let key = [0x66; 32];
        let mock = MockEl::start(&key, required_methods()).await;
        let session = Session::connect(one_dial(&mock, test_secret(key)))
            .await
            .unwrap();
        let (reached, go) = hold(&session.inner.answer_gate);
        let call = {
            let session = session.clone();
            tokio::spawn(async move {
                session
                    .call(
                        "engine_newPayloadV5",
                        &serde_json::json!([1]),
                        Duration::from_secs(2),
                    )
                    .await
            })
        };
        reached.notified().await;

        mock.stop().await;
        let refused = session.reconnect().await;
        assert!(
            matches!(refused, Err(StartError::Unavailable)),
            "{refused:?}"
        );
        assert_eq!(session.generation(), 2);
        assert!(session.el_offline(), "the dial of generation 2 was refused");

        go.notify_one();
        let value = call.await.unwrap().unwrap();
        assert_eq!(value["status"], "VALID");
        assert!(
            session.el_offline(),
            "the success of generation 1 must not clear el_offline after generation 2 was refused"
        );
    }

    /// A body is a JSON-RPC 2.0 response only if `jsonrpc` is the string `"2.0"`. A missing
    /// member, another value or another type is `BadResponse`, also when the body carries an
    /// `error`.
    #[test]
    fn a_response_without_jsonrpc_2_0_is_a_bad_response() {
        let refused = [
            r#"{"id":7,"result":true}"#,
            r#"{"jsonrpc":"1.0","id":7,"result":true}"#,
            r#"{"jsonrpc":"2","id":7,"result":true}"#,
            r#"{"jsonrpc":"2.0 ","id":7,"result":true}"#,
            r#"{"jsonrpc":2.0,"id":7,"result":true}"#,
            r#"{"jsonrpc":null,"id":7,"result":true}"#,
            r#"{"id":7,"error":{"code":-38005,"message":"Unsupported fork"}}"#,
            r#"{"jsonrpc":"1.0","id":7,"error":{"code":-32601,"message":"Method not found"}}"#,
        ];
        for body in refused {
            assert_eq!(
                decode_rpc(7, body.as_bytes()),
                Err(CallError::BadResponse),
                "{body}"
            );
        }
        assert_eq!(
            decode_rpc(7, br#"{"jsonrpc":"2.0","id":7,"result":true}"#),
            Ok(serde_json::json!(true))
        );
        assert_eq!(
            decode_rpc(
                7,
                br#"{"jsonrpc":"2.0","id":7,"error":{"code":-38005,"message":"Unsupported fork"}}"#
            ),
            Err(CallError::UnsupportedFork)
        );
        assert_eq!(
            decode_rpc(
                7,
                br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"Method not found"}}"#
            ),
            Err(CallError::Rpc { code: -32601 })
        );
    }

    pub(super) struct InstallGate {
        pub(super) generation: u64,
        pub(super) reached: Arc<Notify>,
        pub(super) go: Arc<Notify>,
    }

    /// Two reconnects overlap: the older one (generation 2) finishes dialing only after the
    /// newer one (generation 3) has installed its connection. The older connection must not
    /// replace it, and `is_connected` must agree with what a call gets.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn losing_reconnect_does_not_install_its_connection() {
        let secret = test_secret([0x33; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let config = Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret);
        let session = Session::connect(config).await.unwrap();
        let reached = Arc::new(Notify::new());
        let go = Arc::new(Notify::new());
        *lock(&session.inner.install_gate) = Some(InstallGate {
            generation: 2,
            reached: Arc::clone(&reached),
            go: Arc::clone(&go),
        });
        let older = {
            let session = session.clone();
            tokio::spawn(async move { session.reconnect().await })
        };
        reached.notified().await;
        session.reconnect().await.unwrap();
        assert_eq!(session.generation(), 3);
        go.notify_one();
        older.await.unwrap().unwrap();
        assert_eq!(session.generation(), 3);
        for seq in 1..=3_u64 {
            assert!(session.is_connected());
            let value = session
                .call(
                    "engine_newPayloadV5",
                    &serde_json::json!([seq]),
                    Duration::from_secs(2),
                )
                .await
                .unwrap();
            assert_eq!(value["status"], "VALID");
        }
    }

    /// A reconnect replaces the connection right before a call takes it, and the EL no longer
    /// lists the method. The list comes with the connection, so the call is refused unsent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_call_is_checked_against_the_list_of_the_connection_it_takes() {
        const METHOD: &str = "engine_getPayloadV6";
        let secret = test_secret([0x46; 32]);
        let mut listed = required_methods();
        listed.push(METHOD.into());
        let mock = MockEl::start(secret.expose_secret(), listed).await;
        let config = Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret);
        let session = Session::connect(config).await.unwrap();
        let (reached, go) = hold(&session.inner.take_gate);
        let call = {
            let session = session.clone();
            tokio::spawn(async move {
                let params = serde_json::json!(["0x0102030405060708"]);
                session.call(METHOD, &params, Duration::from_secs(2)).await
            })
        };
        reached.notified().await;
        mock.set_methods(&capabilities::REQUIRED);
        session.reconnect().await.unwrap();
        go.notify_one();
        let answer = call.await.unwrap();
        assert!(
            matches!(answer, Err(CallError::MissingCaps(_))),
            "{answer:?}"
        );
        assert!(mock.seen().iter().all(|seen| seen.method != METHOD));
        assert!(session.is_connected(), "the refusal keeps the connection");
    }

    /// Two reconnects race, 1,000 times: the installed connection is always the highest
    /// generation, and `is_connected` agrees with whether a call can take the connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn racing_reconnects_install_the_highest_generation() {
        let secret = test_secret([0x44; 32]);
        let mock = MockEl::start(secret.expose_secret(), required_methods()).await;
        let config = Config::new(EngineEndpoint::parse(&mock.url(), false).unwrap(), secret);
        let session = Session::connect(config).await.unwrap();
        for round in 0..1_000 {
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let tasks: Vec<_> = (0..2)
                .map(|_| {
                    let session = session.clone();
                    let barrier = Arc::clone(&barrier);
                    tokio::spawn(async move {
                        barrier.wait().await;
                        session.reconnect().await
                    })
                })
                .collect();
            for task in tasks {
                task.await.unwrap().unwrap();
            }
            let highest = session.generation();
            let installed = lock(&session.inner.slot)
                .as_ref()
                .map(|slot| slot.generation);
            assert_eq!(installed, Some(highest), "round {round}");
            let connected = session.is_connected();
            let taken = session.take_slot(capabilities::NEW_PAYLOAD_V5);
            assert_eq!(connected, taken.is_ok(), "round {round}");
            let taken = taken.unwrap();
            assert_eq!(taken.generation, highest, "round {round}");
            session.restore(taken);
        }
    }

    /// Only an array of strings is a method list. Anything else leaves the methods of a
    /// connection as they were.
    #[test]
    fn a_method_list_is_an_array_of_strings() {
        let list = method_list(&serde_json::json!(["a", "b"])).unwrap();
        assert_eq!(*list, ["a", "b"]);
        for malformed in [
            serde_json::json!(null),
            serde_json::json!("a"),
            serde_json::json!(["a", 1]),
        ] {
            assert!(method_list(&malformed).is_none(), "{malformed}");
        }
    }

    #[test]
    fn loopback_is_accepted_and_anything_else_needs_the_opt_out() {
        let ok = [
            "http://127.0.0.1:8551",
            "http://127.0.0.1",
            "http://127.1.2.3:8551/",
            "http://[::1]:8551",
            "http://[::ffff:127.0.0.1]:8551",
        ];
        for url in ok {
            assert!(EngineEndpoint::parse(url, false).is_ok(), "{url}");
        }
        let refused = [
            "http://10.1.2.3:8551",
            "http://8.8.8.8:8551",
            "http://0.0.0.0:8551",
            "http://[::]:8551",
            "http://localhost:8551",
            "http://example.com:8551",
            "https://127.0.0.1:8551",
            "http://user:secret@127.0.0.1:8551",
        ];
        for url in refused {
            let err = EngineEndpoint::parse(url, false).unwrap_err();
            let shown = err.to_string();
            assert!(!shown.contains("secret"), "{url}: {shown}");
            if url.contains("@") {
                assert_eq!(err, EndpointError::Userinfo);
            }
        }
        assert!(EngineEndpoint::parse("http://10.1.2.3:8551", true).is_ok());
        assert!(EngineEndpoint::parse("http://example.com:8551", true).is_ok());
        assert_eq!(
            EngineEndpoint::parse("http://10.1.2.3:8551", false).unwrap_err(),
            EndpointError::NotLoopback
        );
    }

    #[test]
    fn backoff_doubles_until_the_cap() {
        let backoff = Backoff {
            initial: Duration::from_millis(10),
            cap: Duration::from_millis(50),
        };
        assert_eq!(backoff.delay(0), Duration::from_millis(10));
        assert_eq!(backoff.delay(1), Duration::from_millis(20));
        assert_eq!(backoff.delay(2), Duration::from_millis(40));
        assert_eq!(backoff.delay(3), Duration::from_millis(50));
        assert_eq!(backoff.delay(20), Duration::from_millis(50));
    }

    /// The waits between dials are exactly the backoff's: they double, then stay at the cap. No
    /// I/O here, so the paused clock moves only by those waits.
    #[tokio::test(start_paused = true)]
    async fn the_waits_between_dials_double_and_stop_at_the_cap() {
        let backoff = Backoff {
            initial: Duration::from_millis(40),
            cap: Duration::from_millis(80),
        };
        let mut dials = Vec::new();
        until_final(backoff, || {
            dials.push(Instant::now());
            let up = dials.len() == 6;
            async move { up.then_some(()).ok_or(StartError::Transport) }
        })
        .await
        .unwrap();
        let waits: Vec<u128> = dials
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).as_millis())
            .collect();
        assert_eq!(waits, [40, 80, 80, 80, 80]);
    }
}
