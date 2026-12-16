//! The probe swarm: TCP (Noise XX and [`muxers`]) and QUIC v1 (TLS 1.3), listening and dialing,
//! with the peer and dial-failure metrics. A connection whose graceful close has not finished
//! [`CLOSE_DEADLINE`] after it began is dropped ([`CloseDeadline`]).
//!
//! Every supported transport MUST be enabled for both dialing and listening
//! (`phase0/p2p-interface.md`). [`build_swarm`] starts a listener on every
//! [`SwarmConfig::listen_addrs`] address (TCP 9000 and QUIC on UDP 9001 by default) and dials
//! over the same two transports. QUIC is the one to try first ([`DialSteps`]): a failed QUIC
//! handshake is followed by a separate TCP dial. QUIC brings its own encryption and stream mux, so the TCP
//! muxer budget does not apply to it. The connection caps count both transports together,
//! because both are connections of this one swarm.
//!
//! The swarm's owner runs its event loop and hands every event to [`PeerMetrics::observe`],
//! which keeps `p2p_peers{direction,transport}` and `p2p_dial_failures_total{reason}` and logs
//! each connection. [`LogNegotiated`] logs the muxer each TCP connection negotiated, and tells
//! it to the [`MuxerObserver`] of [`SwarmConfig::muxer_observer`] if there is one.

use super::{
    muxers, with_negotiating_inbound_streams, Budgeted, CloseDeadline, MuxerBudget,
    MPLEX_MAX_STREAMS,
};
use crate::behaviour::{ConnectionCaps, SpecBehaviour};
use crate::gossip::IgnoreAll;
use crate::rpc::inbound::{Control, CLOSE_DEADLINE};
use consensus_types::EthSpec;
use libp2p::core::transport::TransportError;
use libp2p::core::upgrade::{
    InboundConnectionUpgrade, NegotiationError, OutboundConnectionUpgrade, UpgradeInfo,
};
use libp2p::core::ConnectedPoint;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::DialOpts;
use libp2p::swarm::{DialError, SwarmEvent};
use libp2p::{noise, tcp, Multiaddr, PeerId, Swarm, SwarmBuilder};
use prometheus_client::encoding::{EncodeLabelSet, EncodeLabelValue, LabelValueEncoder};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use std::collections::HashMap;
use std::error::Error;
use std::fmt::Write as _;
use std::io;
use std::sync::Arc;
use std::time::Duration;

/// The TCP port a consensus-layer client listens and is dialed on.
pub const DEFAULT_TCP_PORT: u16 = 9000;

/// The QUIC (UDP) port a consensus-layer client listens and is dialed on.
///
/// The architecture's system context: TCP 9000, QUIC on UDP 9001. The ENR `quic` key carries
/// this port. A deployment overrides it by listing another listen address.
pub const DEFAULT_QUIC_PORT: u16 = 9001;

/// Inbound streams one connection may have negotiating at once.
///
/// [`super::BudgetedMuxer`] counts and drains only the streams the swarm has taken from mplex;
/// the swarm takes inbound streams only while fewer than this many are negotiating. At
/// [`MPLEX_MAX_STREAMS`] or more it always takes them, since mplex never holds more. 128 is the
/// libp2p default, set here so a change of default cannot lower it.
pub const MAX_NEGOTIATING_INBOUND_STREAMS: usize = 128;

const _: () = assert!(
    MAX_NEGOTIATING_INBOUND_STREAMS >= MPLEX_MAX_STREAMS,
    "mplex would hold frames for streams the budget does not see"
);

/// How long a connection with no open stream stays up: 30 s, twice
/// [`PING_INTERVAL`](crate::rpc::inbound::PING_INTERVAL) (15 s). Our Ping to every peer opens a
/// stream an interval after the last one ended, outside the shared outbound lane, so a
/// connection is never quiet for longer than the interval and a live peer's never idles out. A
/// gossipsub mesh peer is kept up by its handler too; identify alone keeps nothing.
pub const DEFAULT_IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

const _: () = assert!(
    DEFAULT_IDLE_CONNECTION_TIMEOUT.as_secs() >= 2 * crate::rpc::inbound::PING_INTERVAL.as_secs(),
    "a quiet connection would idle out between two Pings"
);

/// How long one dial may take: TCP through Noise and the muxer, or the QUIC handshake.
pub const DEFAULT_CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// What [`build_swarm`] builds.
#[derive(Clone, Debug)]
pub struct SwarmConfig {
    /// Where the swarm listens. TCP 9000 and QUIC on UDP 9001, both on `0.0.0.0`, by default.
    pub listen_addrs: Vec<Multiaddr>,
    pub idle_connection_timeout: Duration,
    pub connection_timeout: Duration,
    /// What identify announces as our agent.
    pub agent_version: String,
    /// The per-connection budget of the mplex muxer.
    pub budget: MuxerBudget,
    /// The connection caps; see [`ConnectionCaps`] for the defaults.
    pub caps: ConnectionCaps,
    /// Peers exempt from the connection caps: the reference node. None by default.
    pub bypass: Vec<PeerId>,
    /// Told the muxer each connection negotiated; none by default. The log line is written
    /// either way.
    pub muxer_observer: Option<MuxerObserver>,
}

/// Hears the muxer protocol each connection negotiated (`/yamux/1.0.0` or `/mplex/6.7.0`) and
/// our side of the connection ([`Direction::Outbound`] when we dialed).
#[derive(Clone)]
pub struct MuxerObserver(Arc<Hear>);

/// What a [`MuxerObserver`] calls: the muxer protocol and our side of the connection.
type Hear = dyn Fn(&str, Direction) + Send + Sync;

impl MuxerObserver {
    /// An observer calling `hear` for every negotiated muxer.
    pub fn new(hear: impl Fn(&str, Direction) + Send + Sync + 'static) -> Self {
        Self(Arc::new(hear))
    }

    fn hear(&self, muxer: &str, side: Direction) {
        (self.0)(muxer, side);
    }
}

impl std::fmt::Debug for MuxerObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MuxerObserver")
    }
}

impl SwarmConfig {
    /// The defaults, with mplex under `budget`.
    #[must_use]
    pub fn new(budget: MuxerBudget) -> Self {
        Self {
            listen_addrs: default_listen_addrs(),
            idle_connection_timeout: DEFAULT_IDLE_CONNECTION_TIMEOUT,
            connection_timeout: DEFAULT_CONNECTION_TIMEOUT,
            agent_version: concat!("ethswarm/", env!("CARGO_PKG_VERSION")).to_owned(),
            budget,
            caps: ConnectionCaps::default(),
            bypass: Vec::new(),
            muxer_observer: None,
        }
    }
}

/// Why [`build_swarm`] failed.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// The Noise config could not be built from the node key.
    #[error("noise: {0}")]
    Noise(#[from] noise::Error),
    /// A listen address was refused. The text carries the whole chain of causes
    /// (`listen_cause`): libp2p's `TransportError::Other` prints nothing of its own.
    #[error("cannot listen on {addr}: {}", listen_cause(source))]
    Listen {
        addr: Multiaddr,
        source: TransportError<io::Error>,
    },
}

/// The causes of a listen error, outermost first, joined by `": "`; its Debug form if none of
/// them has a text (an error with an empty message must still say something in the journal).
fn listen_cause(err: &TransportError<io::Error>) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut next: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = next {
        let text = e.to_string();
        if !text.is_empty() && !parts.contains(&text) {
            parts.push(text);
        }
        next = e.source();
    }
    if parts.is_empty() {
        format!("{err:?}")
    } else {
        parts.join(": ")
    }
}

/// The probe swarm for the node key `keypair`: TCP (no Nagle), Noise XX, then yamux or mplex
/// ([`muxers`], yamux first, mplex under `cfg.budget`), and QUIC v1 with TLS 1.3.
/// [`SpecBehaviour`] has `req_resp` (of any preset) in its req/resp slot and its gossipsub slot
/// empty. It listens on every `cfg.listen_addrs` address.
///
/// Must be called within a tokio runtime, which the listeners register with.
///
/// # Errors
///
/// [`BuildError::Noise`] if Noise refuses the key, [`BuildError::Listen`] if an address cannot
/// be listened on.
pub fn build_swarm<E: EthSpec>(
    keypair: Keypair,
    cfg: &SwarmConfig,
    req_resp: Control<E>,
) -> Result<Swarm<SpecBehaviour<E>>, BuildError> {
    build(keypair, cfg, req_resp, None)
}

/// [`build_swarm`] with `gossip`, the ignore-all gossipsub, in the gossipsub slot.
///
/// # Errors
///
/// As [`build_swarm`].
pub fn build_swarm_with_gossip<E: EthSpec>(
    keypair: Keypair,
    cfg: &SwarmConfig,
    req_resp: Control<E>,
    gossip: IgnoreAll,
) -> Result<Swarm<SpecBehaviour<E>>, BuildError> {
    build(keypair, cfg, req_resp, Some(gossip))
}

fn build<E: EthSpec>(
    keypair: Keypair,
    cfg: &SwarmConfig,
    req_resp: Control<E>,
    gossip: Option<IgnoreAll>,
) -> Result<Swarm<SpecBehaviour<E>>, BuildError> {
    let Ok(builder) = SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            muxer_upgrades(cfg),
        )?
        .with_quic_config(quic_config(cfg))
        .with_behaviour(|key| {
            let behaviour = SpecBehaviour::with_caps(
                key.public(),
                cfg.agent_version.clone(),
                cfg.caps,
                req_resp,
            );
            match gossip {
                Some(gossip) => behaviour.with_gossip(gossip),
                None => behaviour,
            }
        });
    let mut swarm = builder
        .with_swarm_config(|c| {
            with_negotiating_inbound_streams(
                c.with_idle_connection_timeout(cfg.idle_connection_timeout),
                MAX_NEGOTIATING_INBOUND_STREAMS,
            )
        })
        .with_connection_timeout(cfg.connection_timeout)
        .build();
    for peer in &cfg.bypass {
        swarm.behaviour_mut().bypass(*peer);
    }
    for addr in &cfg.listen_addrs {
        swarm
            .listen_on(addr.clone())
            .map_err(|source| BuildError::Listen {
                addr: addr.clone(),
                source,
            })?;
    }
    Ok(swarm)
}

/// TCP 9000 and QUIC on UDP 9001, both on every IPv4 address.
fn default_listen_addrs() -> Vec<Multiaddr> {
    let tcp = Multiaddr::empty()
        .with(Protocol::Ip4(std::net::Ipv4Addr::UNSPECIFIED))
        .with(Protocol::Tcp(DEFAULT_TCP_PORT));
    let quic = Multiaddr::empty()
        .with(Protocol::Ip4(std::net::Ipv4Addr::UNSPECIFIED))
        .with(Protocol::Udp(DEFAULT_QUIC_PORT))
        .with(Protocol::QuicV1);
    vec![tcp, quic]
}

/// QUIC's handshake and idle bounds follow the swarm's, so one timeout config covers both
/// transports. The keep-alive stays under the idle timeout: Quinn drops a connection whose
/// keep-alive is not shorter than it.
fn quic_config(
    cfg: &SwarmConfig,
) -> impl FnOnce(libp2p::quic::Config) -> libp2p::quic::Config + '_ {
    |mut config| {
        config.handshake_timeout = cfg.connection_timeout;
        let idle_ms = u32::try_from(cfg.idle_connection_timeout.as_millis()).unwrap_or(u32::MAX);
        config.max_idle_timeout = idle_ms.max(1);
        let keep_alive = cfg.idle_connection_timeout / 3;
        config.keep_alive_interval = if keep_alive.is_zero() {
            Duration::from_millis(1)
        } else {
            keep_alive
        };
        config
    }
}

/// Whether `addr` is a QUIC listen or dial address (`/quic-v1`, or the older `/quic`).
#[must_use]
pub fn is_quic(addr: &Multiaddr) -> bool {
    addr.iter()
        .any(|protocol| matches!(protocol, Protocol::QuicV1 | Protocol::Quic))
}

/// `addrs` with every QUIC address before every other one, order otherwise kept.
///
/// QUIC is the primary transport (`phase0/p2p-interface.md`): a peer reachable both ways is
/// dialed on QUIC first.
#[must_use]
pub fn order_dials(addrs: Vec<Multiaddr>) -> Vec<Multiaddr> {
    let (mut quic, mut other) = split_transports(addrs);
    quic.append(&mut other);
    quic
}

/// QUIC addresses, then the others. An empty group is left out, so a TCP-only peer is one
/// batch and a QUIC peer is a QUIC batch plus a TCP batch.
///
/// libp2p builds a dial future, and starts its connection timeout, for every address before it
/// polls any of them. A second address inside one dial therefore shares the first address's
/// clock and can already be expired when it is first polled. Each batch is its own dial
/// ([`DialSteps`]), so the TCP attempt starts only after the QUIC handshake has failed.
#[must_use]
pub fn dial_batches(addrs: Vec<Multiaddr>) -> Vec<Vec<Multiaddr>> {
    let (quic, other) = split_transports(addrs);
    let mut batches = Vec::new();
    if !quic.is_empty() {
        batches.push(quic);
    }
    if !other.is_empty() {
        batches.push(other);
    }
    batches
}

fn split_transports(addrs: Vec<Multiaddr>) -> (Vec<Multiaddr>, Vec<Multiaddr>) {
    let mut quic = Vec::with_capacity(addrs.len());
    let mut other = Vec::new();
    for addr in addrs {
        if is_quic(&addr) {
            quic.push(addr);
        } else {
            other.push(addr);
        }
    }
    (quic, other)
}

/// The dial of `peer` at `addrs`.
///
/// [`order_dials`] puts QUIC first. This is one libp2p dial: a later address does not get its
/// own handshake window. [`DialSteps`] is the dial that falls back from QUIC to TCP.
#[must_use]
pub fn dial_opts(peer: PeerId, addrs: Vec<Multiaddr>) -> DialOpts {
    DialOpts::peer_id(peer)
        .addresses(order_dials(addrs))
        .build()
}

/// One dial per transport, QUIC first.
///
/// [`Fallback`] holds a [`DialSteps`] until its dial fails, then takes the next transport.
#[derive(Debug)]
pub struct DialSteps {
    peer: PeerId,
    batches: std::iter::Peekable<std::vec::IntoIter<Vec<Multiaddr>>>,
}

impl DialSteps {
    /// `addrs` split into one batch per transport ([`dial_batches`]).
    #[must_use]
    pub fn new(peer: PeerId, addrs: Vec<Multiaddr>) -> Self {
        Self {
            peer,
            batches: dial_batches(addrs).into_iter().peekable(),
        }
    }

    /// The peer these steps dial.
    #[must_use]
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// The next transport's dial. `None` when every batch has been taken.
    #[must_use]
    pub fn next_dial(&mut self) -> Option<DialOpts> {
        let addrs = self.batches.next()?;
        Some(dial_opts(self.peer, addrs))
    }

    /// Whether [`Self::next_dial`] would return another dial.
    #[must_use]
    pub fn has_more(&mut self) -> bool {
        self.batches.peek().is_some()
    }
}

/// The TCP addresses still to dial after a peer's QUIC dial fails.
///
/// A successful dial drops them ([`Self::established`]). A failed dial takes the next one
/// ([`Self::failed`]). The owner calls [`Self::failed`] again when that dial fails too, and
/// that returns `None`: the peer's attempts are over.
#[derive(Debug, Default)]
pub struct Fallback {
    waiting: HashMap<PeerId, DialSteps>,
}

impl Fallback {
    /// No peer is waiting on a second transport.
    #[must_use]
    pub fn new() -> Self {
        Self {
            waiting: HashMap::new(),
        }
    }

    /// The first dial of `steps`. Remembers `steps` when another transport remains after it.
    #[must_use]
    pub fn begin(&mut self, mut steps: DialSteps) -> Option<DialOpts> {
        let opts = steps.next_dial()?;
        let peer = steps.peer();
        if steps.has_more() {
            self.waiting.insert(peer, steps);
        } else {
            self.waiting.remove(&peer);
        }
        Some(opts)
    }

    /// The next transport after `peer`'s current dial failed, if one was waiting.
    #[must_use]
    pub fn failed(&mut self, peer: PeerId) -> Option<DialOpts> {
        let (opts, more) = {
            let steps = self.waiting.get_mut(&peer)?;
            let opts = steps.next_dial()?;
            (opts, steps.has_more())
        };
        if !more {
            self.waiting.remove(&peer);
        }
        Some(opts)
    }

    /// `peer` still has a transport to try.
    #[must_use]
    pub fn pending(&self, peer: PeerId) -> bool {
        self.waiting.contains_key(&peer)
    }

    /// `peer`'s dial connected, so the remaining transports are not tried.
    pub fn established(&mut self, peer: PeerId) {
        self.waiting.remove(&peer);
    }
}

/// The probe swarm's yamux upgrade ([`muxer_upgrades`]).
pub type YamuxUpgrade = CloseDeadline<LogNegotiated<super::Capped<libp2p::yamux::Config>>>;

/// The probe swarm's mplex upgrade ([`muxer_upgrades`]).
pub type MplexUpgrade = CloseDeadline<LogNegotiated<Budgeted<libp2p_mplex::Config>>>;

/// The probe swarm's muxer upgrades for `SwarmBuilder::with_tcp`: [`muxers`] under
/// `cfg.budget`, yamux first, each one logging what it negotiated ([`LogNegotiated`]), and
/// each connection dropped if its graceful close outlasts [`CLOSE_DEADLINE`]
/// ([`CloseDeadline`]).
pub fn muxer_upgrades(
    cfg: &SwarmConfig,
) -> (impl FnOnce() -> YamuxUpgrade, impl FnOnce() -> MplexUpgrade) {
    let (yamux, mplex) = muxers(cfg.budget.clone());
    let (yamux_observer, mplex_observer) = (cfg.muxer_observer.clone(), cfg.muxer_observer.clone());
    (
        move || CloseDeadline::new(LogNegotiated(yamux(), yamux_observer), CLOSE_DEADLINE),
        move || CloseDeadline::new(LogNegotiated(mplex(), mplex_observer), CLOSE_DEADLINE),
    )
}

/// A muxer upgrade that logs the muxer protocol multistream-select settled on, tells the
/// observer if there is one, then applies it.
#[derive(Clone, Debug)]
pub struct LogNegotiated<U>(pub U, pub Option<MuxerObserver>);

impl<U: UpgradeInfo> UpgradeInfo for LogNegotiated<U> {
    type Info = U::Info;
    type InfoIter = U::InfoIter;

    fn protocol_info(&self) -> Self::InfoIter {
        self.0.protocol_info()
    }
}

impl<C, U> InboundConnectionUpgrade<C> for LogNegotiated<U>
where
    U: InboundConnectionUpgrade<C>,
{
    type Output = U::Output;
    type Error = U::Error;
    type Future = U::Future;

    fn upgrade_inbound(self, socket: C, info: Self::Info) -> Self::Future {
        tracing::info!(
            muxer = info.as_ref(),
            role = "listener",
            "negotiated a stream muxer"
        );
        if let Some(observer) = &self.1 {
            observer.hear(info.as_ref(), Direction::Inbound);
        }
        self.0.upgrade_inbound(socket, info)
    }
}

impl<C, U> OutboundConnectionUpgrade<C> for LogNegotiated<U>
where
    U: OutboundConnectionUpgrade<C>,
{
    type Output = U::Output;
    type Error = U::Error;
    type Future = U::Future;

    fn upgrade_outbound(self, socket: C, info: Self::Info) -> Self::Future {
        tracing::info!(
            muxer = info.as_ref(),
            role = "dialer",
            "negotiated a stream muxer"
        );
        if let Some(observer) = &self.1 {
            observer.hear(info.as_ref(), Direction::Outbound);
        }
        self.0.upgrade_outbound(socket, info)
    }
}

/// Which side opened a connection.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Direction {
    /// The peer dialed us.
    Inbound,
    /// We dialed the peer.
    Outbound,
}

impl Direction {
    pub const ALL: [Self; 2] = [Self::Inbound, Self::Outbound];

    /// The direction of a connection on which we are the dialer or not.
    #[must_use]
    pub fn of(is_dialer: bool) -> Self {
        if is_dialer {
            Self::Outbound
        } else {
            Self::Inbound
        }
    }

    /// The `direction` label value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
        }
    }
}

impl EncodeLabelValue for Direction {
    fn encode(&self, encoder: &mut LabelValueEncoder) -> std::fmt::Result {
        encoder.write_str(self.as_str())
    }
}

/// Which transport a connection uses. The `transport` label of `p2p_peers`.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Transport {
    /// TCP, then Noise and a stream muxer.
    Tcp,
    /// QUIC v1, which carries TLS 1.3 and its own streams.
    Quic,
}

impl Transport {
    pub const ALL: [Self; 2] = [Self::Tcp, Self::Quic];

    /// The transport of `addr`: QUIC when it names `/quic-v1` or `/quic`, TCP otherwise.
    #[must_use]
    pub fn of_addr(addr: &Multiaddr) -> Self {
        if is_quic(addr) {
            Self::Quic
        } else {
            Self::Tcp
        }
    }

    /// The transport of an established connection.
    ///
    /// The remote address carries the protocol. A listener's remote address sometimes does not,
    /// and the address we listened on does.
    #[must_use]
    pub fn of_endpoint(endpoint: &ConnectedPoint) -> Self {
        if is_quic(endpoint.get_remote_address()) {
            return Self::Quic;
        }
        match endpoint {
            ConnectedPoint::Listener { local_addr, .. } if is_quic(local_addr) => Self::Quic,
            ConnectedPoint::Dialer { .. } | ConnectedPoint::Listener { .. } => Self::Tcp,
        }
    }

    /// The `transport` label value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Quic => "quic",
        }
    }
}

impl EncodeLabelValue for Transport {
    fn encode(&self, encoder: &mut LabelValueEncoder) -> std::fmt::Result {
        encoder.write_str(self.as_str())
    }
}

/// Why a dial failed: the `reason` label of `p2p_dial_failures_total`.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum DialFailure {
    /// The peer supports none of our security or muxer protocols, or the Noise handshake
    /// failed.
    Negotiation,
    /// Noise proved a peer ID other than the one dialed.
    WrongPeerId,
    /// A behaviour refused the connection (e.g. the per-peer limit).
    Denied,
    /// The TCP connect was refused.
    Refused,
    /// The connection was not up within the connection timeout.
    Timeout,
    /// Any other transport failure.
    Transport,
    /// No address, aborted, the dial condition, or our own peer ID.
    Other,
}

/// What [`libp2p::core::transport::timeout::TransportTimeoutError::Timeout`] displays. The type
/// is generic over the whole transport's error, so it cannot be downcast to.
const TRANSPORT_TIMEOUT: &str = "Timeout has been reached";

impl DialFailure {
    pub const ALL: [Self; 7] = [
        Self::Negotiation,
        Self::WrongPeerId,
        Self::Denied,
        Self::Refused,
        Self::Timeout,
        Self::Transport,
        Self::Other,
    ];

    /// The reason for `error`. A dial to several addresses takes the reason of the first.
    #[must_use]
    pub fn of(error: &DialError) -> Self {
        match error {
            DialError::WrongPeerId { .. } => Self::WrongPeerId,
            DialError::Denied { .. } => Self::Denied,
            DialError::Transport(errors) => match errors.first() {
                Some((_, TransportError::Other(e))) => Self::of_io(e),
                Some((_, TransportError::MultiaddrNotSupported(_))) | None => Self::Transport,
            },
            DialError::LocalPeerId { .. }
            | DialError::NoAddresses
            | DialError::DialPeerConditionFalse(_)
            | DialError::Aborted => Self::Other,
        }
    }

    /// The reason for a transport error: the first cause in its chain that names one.
    ///
    /// `io::Error::source` skips the error an `io::Error` wraps, so it is unwrapped by hand. Any
    /// Noise error is a failed handshake (`negotiation`) unless it timed out. The swarm builder joins its transports with
    /// `Either`, whose `source` skips the side it holds, so a cause with no source of its own
    /// may still hide an `io::Error`: [`Self::of_leaf`] reads that one's kind from its `Debug`.
    fn of_io(error: &io::Error) -> Self {
        let mut next: Option<&(dyn Error + 'static)> = Some(error);
        while let Some(e) = next {
            if e.is::<NegotiationError>() {
                return Self::Negotiation;
            }
            if let Some(noise) = e.downcast_ref::<noise::Error>() {
                // Noise reports a message that fails to decrypt or decode as an `InvalidData`
                // io error with no source: the handshake failed, whatever its kind says,
                // unless it timed out. One that wraps a failed negotiation names it too.
                return match noise {
                    noise::Error::Io(io) if io.kind() == io::ErrorKind::TimedOut => Self::Timeout,
                    _ => Self::Negotiation,
                };
            }
            if let Some(io) = e.downcast_ref::<io::Error>() {
                match io.kind() {
                    io::ErrorKind::ConnectionRefused => return Self::Refused,
                    io::ErrorKind::TimedOut => return Self::Timeout,
                    _ => {}
                }
                next = io.get_ref().map(|inner| inner as &(dyn Error + 'static));
                continue;
            }
            next = e.source();
            if next.is_none() {
                return Self::of_leaf(e);
            }
        }
        Self::Transport
    }

    /// The reason for the last cause of a chain, which no downcast reached: the transport
    /// timeout by its message, else the kind of an `io::Error` it wraps by its `Debug`
    /// (`kind: ConnectionRefused` for an OS error, `Kind(ConnectionRefused)` for a bare kind).
    fn of_leaf(error: &(dyn Error + 'static)) -> Self {
        if error.to_string() == TRANSPORT_TIMEOUT {
            return Self::Timeout;
        }
        let debug = format!("{error:?}");
        let has_kind = |kind: &str| {
            debug.contains(&format!("kind: {kind}")) || debug.contains(&format!("Kind({kind})"))
        };
        if has_kind("ConnectionRefused") {
            Self::Refused
        } else if has_kind("TimedOut") {
            Self::Timeout
        } else {
            Self::Transport
        }
    }

    /// The `reason` label value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Negotiation => "negotiation",
            Self::WrongPeerId => "wrong_peer_id",
            Self::Denied => "denied",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Transport => "transport",
            Self::Other => "other",
        }
    }
}

impl EncodeLabelValue for DialFailure {
    fn encode(&self, encoder: &mut LabelValueEncoder) -> std::fmt::Result {
        encoder.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct PeerLabel {
    direction: Direction,
    transport: Transport,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ReasonLabel {
    reason: DialFailure,
}

/// `p2p_peers{direction,transport}` and `p2p_dial_failures_total{reason}`, on the service's
/// prometheus-client [`Registry`].
///
/// `p2p_peers` counts established connections by who dialed and by which transport. The
/// behaviour allows one per peer, so a direction's two transports together are the peer count.
/// TCP and QUIC share that one cap: both increments land on this gauge.
#[derive(Clone, Debug)]
pub struct PeerMetrics {
    peers: Family<PeerLabel, Gauge>,
    dial_failures: Family<ReasonLabel, Counter>,
}

impl PeerMetrics {
    /// Creates both metrics, every label value at 0, and registers them in `registry`.
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self {
            peers: Family::default(),
            dial_failures: Family::default(),
        };
        for direction in Direction::ALL {
            for transport in Transport::ALL {
                drop(metrics.peers.get_or_create(&PeerLabel {
                    direction,
                    transport,
                }));
            }
        }
        for reason in DialFailure::ALL {
            drop(metrics.dial_failures.get_or_create(&ReasonLabel { reason }));
        }
        registry.register(
            "p2p_peers",
            "Connected peers, by who dialed and by transport",
            metrics.peers.clone(),
        );
        registry.register(
            "p2p_dial_failures",
            "Dials that failed, by reason",
            metrics.dial_failures.clone(),
        );
        metrics
    }

    /// Updates the metrics for one swarm event, and logs connections and failed dials.
    pub fn observe<E>(&self, event: &SwarmEvent<E>) {
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => {
                let direction = Direction::of(endpoint.is_dialer());
                let transport = Transport::of_endpoint(endpoint);
                self.peers
                    .get_or_create(&PeerLabel {
                        direction,
                        transport,
                    })
                    .inc();
                tracing::info!(
                    peer = %peer_id,
                    direction = direction.as_str(),
                    transport = transport.as_str(),
                    addr = %endpoint.get_remote_address(),
                    "connection established"
                );
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                endpoint,
                cause,
                ..
            } => {
                let direction = Direction::of(endpoint.is_dialer());
                let transport = Transport::of_endpoint(endpoint);
                self.peers
                    .get_or_create(&PeerLabel {
                        direction,
                        transport,
                    })
                    .dec();
                tracing::info!(
                    peer = %peer_id,
                    direction = direction.as_str(),
                    transport = transport.as_str(),
                    cause = ?cause,
                    "connection closed"
                );
            }
            SwarmEvent::OutgoingConnectionError { error, .. } => self.observe_dial_error(error),
            _ => {}
        }
    }

    /// Counts a failed dial, whether `Swarm::dial` refused it or the attempt failed later.
    pub fn observe_dial_error(&self, error: &DialError) {
        let reason = DialFailure::of(error);
        self.dial_failures
            .get_or_create(&ReasonLabel { reason })
            .inc();
        tracing::debug!(reason = reason.as_str(), %error, "dial failed");
    }

    /// The current `p2p_peers{direction,transport}`.
    #[must_use]
    pub fn peers(&self, direction: Direction, transport: Transport) -> i64 {
        self.peers
            .get_or_create(&PeerLabel {
                direction,
                transport,
            })
            .get()
    }

    /// The current `p2p_dial_failures_total{reason}`.
    #[must_use]
    pub fn dial_failures(&self, reason: DialFailure) -> u64 {
        self.dial_failures
            .get_or_create(&ReasonLabel { reason })
            .get()
    }
}
