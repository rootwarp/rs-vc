//! The peers cl-p2p dials: the candidates cl-discv5 finds (`ethswarm.discv5.v1.WatchPeers`,
//! [`watch_peers`]) and the static peers of the config, through the [`Dialer`].
//!
//! - **Candidates** ([`Candidate::from_wire`]): a `PeerCandidate` with a peer ID and at least
//!   one `/ip4|ip6/<addr>/udp/<port>/quic-v1` or `/ip4|ip6/<addr>/tcp/<port>` address that
//!   passes the IP rule of the `mode` (`p2p_wire::ip::ip_rule`, the rule of cl-discv5's routing
//!   table). QUIC addresses are kept first. A candidate without them cannot be dialled and is
//!   dropped. cl-discv5 sends only records on our fork digest that pass its IP rules, but
//!   cl-p2p does not trust that: the rule is applied again before each dial. Noise proves the
//!   peer ID at the dial.
//! - **The stream** ([`watch_peers`]): connected to cl-discv5's socket with the peer check (its
//!   server must run as cl-discv5's UID), our hello in the request, read through the contract
//!   layer. When it ends or fails, it is opened again after a backoff (1 s, doubled to 30 s,
//!   and 1 s again after a stream that gave candidates), until the stop. A server of another
//!   user on the socket is logged at ERROR at each try, and nothing is read from it.
//! - **cl-discv5's record** ([`check_record_cgc`]): before each stream, `GetLocalEnr`. Its
//!   `cgc` must be the custody group count of our MetaData (cl-chain's custody), as peers read
//!   both. Another count, or none, stops the process with a refused config (exit 2): the two
//!   configs disagree, and a restart does not fix that.
//! - **The dialer** ([`Dialer`]): it keeps up to `target_peers` of our own dials connected or
//!   dialling. Inbound peers do not count: they have their own slots in the connection caps,
//!   and a peer that connects to us must not stop the dials of the peers we chose. A peer
//!   connected either way is not dialled. The static peers come first and are dialled again
//!   after each disconnect; the candidates follow, newest first. A record that comes again
//!   keeps its place. A peer is dialled again at most once per [`REDIAL_AFTER`]. It remembers at
//!   most [`MAX_CANDIDATES`] candidates, the oldest dropped first.
//! - **Subnets**: anyone can make records, with any address in them. So that those of one host
//!   cannot take our dials, or send them to somebody else's port, the candidates of one IPv4 /24
//!   or IPv6 /48 ([`AnswerPrefixes`], the blocks of the column answers) hold at most
//!   [`MAX_DIALS_PER_SUBNET`] dial slots and [`MAX_CANDIDATES_PER_SUBNET`] places. A slot is held
//!   while the dial or its connection lasts, and for [`REDIAL_AFTER`] from the dial even when it
//!   failed at once. A candidate counts in the subnet of each of its addresses, because libp2p
//!   dials them at the same time.
//!   The limit holds on a public network only. The `mode` of the config decides that, not the
//!   address: the peers of a devnet can share one host, public address included, and on a public
//!   network the IP rule lets no private address through. The static peers are the operator's
//!   choice: they are neither limited nor counted.
//! - **AS**: with an `asn_table`, a candidate of an AS that holds its share of the dials
//!   ([`crate::peers::ip_asn`]) is passed over ([`Dialer::due_where`]). It takes no slot, so the
//!   peers of other AS get the dials. The candidates of one AS hold at most
//!   [`MAX_CANDIDATES_PER_ASN`] places, so they push out only each other.

use crate::enr_text::{self, custody_group_count, EnrError};
use crate::m2a_session::PinnedPeer;
use crate::peers::ip_asn::AsnBucket;
use crate::rpc::answer_bucket::{AnswerBucket, AnswerPrefixes};
use crate::service::backoff::Backoff;
use crate::service::ServeError;
use ethswarm_proto::discv5 as pb;
use ipc::frame::Inbound;
use ipc::Link;
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use p2p_wire::ip::{ip_rule, NetworkMode};
use pb::discovery_service_client::DiscoveryServiceClient;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

/// The candidates the dialer remembers at most \[est\]: a few lookups' worth.
pub const MAX_CANDIDATES: usize = 1024;

/// The candidates of one subnet the dialer remembers at most on a public network \[est\]: it
/// takes 128 subnets to fill [`MAX_CANDIDATES`]. The newest ones stay.
pub const MAX_CANDIDATES_PER_SUBNET: usize = 8;

/// The candidates of one AS the dialer remembers at most \[est\], if there is a table of the AS
/// numbers: a quarter of [`MAX_CANDIDATES`], as the share of the dials. The newest ones stay.
pub const MAX_CANDIDATES_PER_ASN: usize = MAX_CANDIDATES / 4;

/// The dial slots that candidates of one subnet hold at most on a public network \[est\]: it
/// takes 16 subnets to fill the 32 slots. The column answers have the same limit.
pub const MAX_DIALS_PER_SUBNET: usize = 2;

/// How long the dialer waits before it dials a peer again \[est\].
pub const REDIAL_AFTER: Duration = Duration::from_secs(60);

/// How many addresses of one candidate are kept.
pub const MAX_ADDRS: usize = 4;

/// A peer to dial: its ID and its QUIC and TCP addresses, without `/p2p`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The peer ID that Noise must prove.
    pub peer: PeerId,
    /// Where to dial it.
    pub addrs: Vec<Multiaddr>,
    /// Its node record as text, for the Beacon API. Not read for the dial.
    pub enr: Option<Arc<str>>,
}

impl Candidate {
    /// The candidate of a `PeerCandidate`, with its QUIC and TCP addresses that pass the IP
    /// rule of `mode`, QUIC first, at most [`MAX_ADDRS`]; `None` without a peer ID or such an
    /// address.
    #[must_use]
    pub fn from_wire(wire: &pb::PeerCandidate, mode: NetworkMode) -> Option<Self> {
        let peer: PeerId = wire.peer_id.parse().ok()?;
        let allowed = ip_rule(mode);
        let addrs: Vec<Multiaddr> = crate::transport::order_dials(
            wire.multiaddrs
                .iter()
                .filter_map(|a| a.parse::<Multiaddr>().ok())
                .filter(|a| dial_ip(a).is_some_and(allowed))
                .collect(),
        )
        .into_iter()
        .take(MAX_ADDRS)
        .collect();
        let enr = wire.enr.as_ref().map(|enr| enr.text.as_str());
        let enr = enr.filter(|text| enr_text::field(text, b"id").is_ok());
        let enr = enr.map(Arc::from);
        (!addrs.is_empty()).then_some(Self { peer, addrs, enr })
    }
}

/// The IP of a dialable `/ip4|ip6/<addr>/tcp/<port>` or `/udp/<port>/quic-v1` address.
fn dial_ip(addr: &Multiaddr) -> Option<IpAddr> {
    let parts: Vec<Protocol<'_>> = addr.iter().collect();
    match parts.as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)] if dialable_v4(ip, *port) => Some(IpAddr::V4(*ip)),
        [Protocol::Ip6(ip), Protocol::Tcp(port)] if dialable_v6(ip, *port) => Some(IpAddr::V6(*ip)),
        [Protocol::Ip4(ip), Protocol::Udp(port), Protocol::QuicV1] if dialable_v4(ip, *port) => {
            Some(IpAddr::V4(*ip))
        }
        [Protocol::Ip6(ip), Protocol::Udp(port), Protocol::QuicV1] if dialable_v6(ip, *port) => {
            Some(IpAddr::V6(*ip))
        }
        _ => None,
    }
}

fn dialable_v4(ip: &std::net::Ipv4Addr, port: u16) -> bool {
    port != 0 && !ip.is_unspecified() && !ip.is_broadcast() && !ip.is_multicast()
}

fn dialable_v6(ip: &std::net::Ipv6Addr, port: u16) -> bool {
    port != 0 && !ip.is_unspecified() && !ip.is_multicast()
}

/// A remembered candidate.
#[derive(Debug)]
struct Known {
    addrs: Vec<Multiaddr>,
    enr: Option<Arc<str>>,
    /// The subnets it counts in.
    subnets: Vec<AnswerBucket>,
    /// The AS it counts in.
    asns: Vec<AsnBucket>,
}

/// The last dial of a peer.
#[derive(Debug)]
struct Slot {
    dialled: Instant,
    /// The subnets whose slot it holds.
    subnets: Vec<AnswerBucket>,
}

/// Which peers to dial (see the module docs).
#[derive(Debug)]
pub struct Dialer {
    target: usize,
    statics: Vec<PinnedPeer>,
    /// Whether subnets are counted: on a public network.
    per_subnet: bool,
    candidates: HashMap<PeerId, Known>,
    /// Candidates, oldest first.
    order: VecDeque<PeerId>,
    /// Peers connected either way.
    connected: HashSet<PeerId>,
    /// Peers connected through a dial of ours: what counts toward the target.
    outbound: HashSet<PeerId>,
    /// The peers our dials did not reach yet, with the first address of each dial.
    dialling: HashMap<PeerId, Multiaddr>,
    /// The peers dialled within [`REDIAL_AFTER`], and those that our dials hold.
    slots: HashMap<PeerId, Slot>,
}

impl Dialer {
    /// A dialer that keeps `target` peers of its dials connected or dialling, `statics` always.
    /// Subnets are limited if `mode` is public.
    #[must_use]
    pub fn new(target: usize, statics: Vec<PinnedPeer>, mode: NetworkMode) -> Self {
        Self {
            target,
            statics,
            per_subnet: mode == NetworkMode::Public,
            candidates: HashMap::new(),
            order: VecDeque::new(),
            connected: HashSet::new(),
            outbound: HashSet::new(),
            dialling: HashMap::new(),
            slots: HashMap::new(),
        }
    }

    /// The subnets that a peer at `addrs` counts in, each once.
    fn subnets(&self, addrs: &[Multiaddr]) -> Vec<AnswerBucket> {
        let mut subnets = Vec::new();
        if self.per_subnet {
            for subnet in addrs.iter().filter_map(|a| AnswerPrefixes::default().of(a)) {
                if !subnets.contains(&subnet) {
                    subnets.push(subnet);
                }
            }
        }
        subnets
    }

    /// Remembers `candidate`, newest, or at its old place with its new addresses if it is known.
    /// The oldest candidate of a subnet past [`MAX_CANDIDATES_PER_SUBNET`] goes, and the oldest of
    /// all past [`MAX_CANDIDATES`].
    pub fn add(&mut self, candidate: Candidate) {
        self.add_in(candidate, Vec::new());
    }

    /// [`Self::add`] for a candidate that counts in `asns`. The oldest candidate of one of them past
    /// [`MAX_CANDIDATES_PER_ASN`] goes.
    pub fn add_in(&mut self, candidate: Candidate, asns: Vec<AsnBucket>) {
        let Candidate { peer, addrs, enr } = candidate;
        if self.statics.iter().any(|s| s.peer_id == peer) {
            return;
        }
        let subnets = self.subnets(&addrs);
        for subnet in &subnets {
            let shares = |known: &Known| known.subnets.contains(subnet);
            self.make_room(&peer, MAX_CANDIDATES_PER_SUBNET, shares);
        }
        for asn in &asns {
            let shares = |known: &Known| known.asns.contains(asn);
            self.make_room(&peer, MAX_CANDIDATES_PER_ASN, shares);
        }
        let known = Known {
            addrs,
            enr,
            subnets,
            asns,
        };
        if self.candidates.insert(peer, known).is_none() {
            self.order.push_back(peer);
        }
        while self.order.len() > MAX_CANDIDATES {
            if let Some(old) = self.order.pop_front() {
                self.candidates.remove(&old);
            }
        }
    }

    /// Drops the oldest candidates of which `shares` is true, until there are at most `most` with
    /// `new`.
    fn make_room(&mut self, new: &PeerId, most: usize, shares: impl Fn(&Known) -> bool) {
        let others: Vec<PeerId> = self
            .order
            .iter()
            .filter(|p| *p != new && shares(&self.candidates[*p]))
            .copied()
            .collect();
        let over = (others.len() + 1).saturating_sub(most);
        for old in &others[..over] {
            self.forget(old);
        }
    }

    /// Drops the candidate `peer`: it is not dialled again unless cl-discv5 finds it again.
    pub fn forget(&mut self, peer: &PeerId) {
        self.candidates.remove(peer);
        self.order.retain(|p| p != peer);
    }

    /// `peer` connected, through a dial of ours if `outbound`. An inbound connection does not
    /// end a dial of ours: that ends when it connects or fails.
    pub fn connected(&mut self, peer: PeerId, outbound: bool) {
        self.connected.insert(peer);
        if outbound {
            self.dialling.remove(&peer);
            self.outbound.insert(peer);
        }
    }

    /// `peer`'s last connection closed.
    pub fn disconnected(&mut self, peer: &PeerId) {
        self.connected.remove(peer);
        self.outbound.remove(peer);
    }

    /// A dial of `peer` failed.
    pub fn failed(&mut self, peer: &PeerId) {
        self.dialling.remove(peer);
    }

    /// The peers our dials did not reach yet, with the first address of each dial.
    pub fn dialling(&self) -> impl Iterator<Item = (&PeerId, &Multiaddr)> {
        self.dialling.iter()
    }

    /// The node record of `peer` as text, while it is a candidate.
    #[must_use]
    pub fn enr(&self, peer: &PeerId) -> Option<&Arc<str>> {
        self.candidates.get(peer)?.enr.as_ref()
    }

    /// Peers connected now, either way.
    #[must_use]
    pub fn connected_count(&self) -> usize {
        self.connected.len()
    }

    /// Peers connected now through a dial of ours.
    #[must_use]
    pub fn outbound_count(&self) -> usize {
        self.outbound.len()
    }

    /// The peers to dial at `now`: the static peers not connected, then candidates, newest
    /// first, until `target` of our dials are connected or dialling; none dialled within
    /// [`REDIAL_AFTER`], and none of a subnet whose slots are all held. Each one returned counts
    /// as dialling until it connects or fails.
    pub fn due(&mut self, now: Instant) -> Vec<(PeerId, Vec<Multiaddr>)> {
        self.due_where(now, |_| true)
    }

    /// [`Self::due`] without the candidates whose addresses `allows` refuses. It is asked last, once
    /// for each candidate that would be returned, and never for a static peer.
    pub fn due_where(
        &mut self,
        now: Instant,
        mut allows: impl FnMut(&[Multiaddr]) -> bool,
    ) -> Vec<(PeerId, Vec<Multiaddr>)> {
        let (outbound, dialling) = (&self.outbound, &self.dialling);
        self.slots.retain(|peer, slot| {
            outbound.contains(peer)
                || dialling.contains_key(peer)
                || now < slot.dialled + REDIAL_AFTER
        });
        let mut held: HashMap<AnswerBucket, usize> = HashMap::new();
        for subnet in self.slots.values().flat_map(|s| &s.subnets) {
            *held.entry(*subnet).or_default() += 1;
        }
        let mut out = Vec::new();
        let statics = self
            .statics
            .iter()
            .map(|s| (s.peer_id, vec![s.addr.clone()], Vec::new()));
        let candidates = self.order.iter().rev().map(|peer| {
            let known = &self.candidates[peer];
            (*peer, known.addrs.clone(), known.subnets.clone())
        });
        for (n, (peer, addrs, subnets)) in statics.chain(candidates).enumerate() {
            let is_static = n < self.statics.len();
            if !is_static && self.outbound.len() + self.dialling.len() >= self.target {
                break;
            }
            // A slot that is left is a dial within REDIAL_AFTER, or one that still lasts.
            if self.connected.contains(&peer)
                || self.slots.contains_key(&peer)
                || subnets
                    .iter()
                    .any(|s| held.get(s).is_some_and(|n| *n >= MAX_DIALS_PER_SUBNET))
                || (!is_static && !allows(&addrs))
            {
                continue;
            }
            for subnet in &subnets {
                *held.entry(*subnet).or_default() += 1;
            }
            if let Some(first) = addrs.first() {
                self.dialling.insert(peer, first.clone());
            }
            let dialled = now;
            self.slots.insert(peer, Slot { dialled, subnets });
            out.push((peer, addrs));
        }
        out
    }
}

/// Where cl-discv5 is, who it must be, what its record must say, and which addresses of its
/// candidates may be dialled.
#[derive(Debug, Clone)]
pub struct Discv5Peer {
    /// Its socket.
    pub socket: PathBuf,
    /// The UID its server must run as.
    pub uid: u32,
    /// The IP rule of the candidates' addresses.
    pub mode: NetworkMode,
    /// The custody group count of our MetaData: its record's `cgc` must be the same.
    pub groups: u64,
}

/// Why cl-discv5's record does not fit our custody.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordCgc {
    /// The record advertises another custody group count than our MetaData.
    #[error(
        "cl-discv5's record advertises cgc {record}, but cl-chain custodies {ours} groups: set \
         cgc = {ours} in cl-discv5's [discv5] table"
    )]
    Differs {
        /// The record's count.
        record: u64,
        /// Ours.
        ours: u64,
    },
    /// The record advertises none.
    #[error(
        "cl-discv5's record has no cgc, but cl-chain custodies {ours} groups: set cgc = {ours} \
         in cl-discv5's [discv5] table"
    )]
    Missing {
        /// Ours.
        ours: u64,
    },
    /// The record does not decode.
    #[error("cl-discv5's record: {0}")]
    Unreadable(EnrError),
}

/// Fails unless the textual record `text` advertises `ours` custody groups.
///
/// # Errors
///
/// [`RecordCgc`].
pub fn check_record_cgc(text: &str, ours: u64) -> Result<(), RecordCgc> {
    match custody_group_count(text) {
        Ok(record) if record == ours => Ok(()),
        Ok(record) => Err(RecordCgc::Differs { record, ours }),
        Err(EnrError::NoCgc) => Err(RecordCgc::Missing { ours }),
        Err(e) => Err(RecordCgc::Unreadable(e)),
    }
}

/// Reads cl-discv5's `WatchPeers` stream into `candidates` until `stop` turns true or its
/// sender goes, opening it again after each end or failure (see the module docs). A candidate
/// that the dialer does not take in time is dropped: the next lookup finds it again.
///
/// # Errors
///
/// cl-discv5's record does not advertise our custody group count ([`check_record_cgc`]):
/// nothing more is read, and the process must stop. At the first record that is
/// [`ServeError::Config`] (exit 2, a refused start); after a record passed it is
/// [`ServeError::Software`] (exit 70, logged at ERROR), so that systemd starts the unit again and
/// a bad peer service cannot stop cl-p2p for good.
pub async fn watch_peers(
    discv5: Discv5Peer,
    link: Link,
    candidates: mpsc::Sender<Candidate>,
    mut stop: watch::Receiver<bool>,
) -> Result<(), ServeError> {
    let mut backoff = Backoff::default();
    let mut passed = false;
    loop {
        if *stop.borrow_and_update() {
            return Ok(());
        }
        let started = passed;
        let read = read_stream(&discv5, &link, &candidates, &mut passed);
        let ended = tokio::select! {
            ended = read => ended,
            _ = stop.changed() => return Ok(()),
        };
        if let Err(Unread::Cgc(e)) = ended {
            if !started {
                return Err(ServeError::Config(e.to_string()));
            }
            tracing::error!(error = %e, "cl-discv5's record changed its custody group count");
            return Err(ServeError::Software(format!(
                "cl-discv5's record changed after the start: {e}"
            )));
        }
        let refused = matches!(&ended, Err(Unread::Refused(_)));
        let delivered = match ended {
            Ok(got) => {
                tracing::info!(candidates = got, "cl-discv5's WatchPeers stream ended");
                got > 0
            }
            Err(e) => {
                tracing::warn!(error = %e, "cl-discv5's WatchPeers stream failed");
                false
            }
        };
        if refused {
            tracing::error!(
                socket = %discv5.socket.display(),
                "the server on cl-discv5's socket is not cl-discv5's user: no peers from it"
            );
        }
        tokio::select! {
            () = tokio::time::sleep(backoff.after(delivered)) => {}
            _ = stop.changed() => return Ok(()),
        }
    }
}

/// Why a `WatchPeers` stream gave nothing more.
#[derive(Debug, thiserror::Error)]
enum Unread {
    /// The server on the socket is not cl-discv5's user.
    #[error("{0}")]
    Refused(String),
    /// cl-discv5's record does not advertise our custody group count.
    #[error("{0}")]
    Cgc(RecordCgc),
    /// Anything else: not there yet, gone, or a contract error.
    #[error("{0}")]
    Other(String),
}

impl From<String> for Unread {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

/// One `WatchPeers` stream: how many candidates it gave before it ended. `passed` turns true
/// once cl-discv5's record passed the custody check.
async fn read_stream(
    discv5: &Discv5Peer,
    link: &Link,
    candidates: &mpsc::Sender<Candidate>,
    passed: &mut bool,
) -> Result<usize, Unread> {
    let channel = ipc::uds::connect_path(&discv5.socket, discv5.uid)
        .await
        .map_err(|e| {
            let shown = format!("cl-discv5 at {}: {e}", discv5.socket.display());
            if ipc::uds::peer_refusal(&e).is_some() {
                Unread::Refused(shown)
            } else {
                Unread::Other(shown)
            }
        })?;
    let mut client = DiscoveryServiceClient::new(channel);
    let record = client
        .get_local_enr(pb::GetLocalEnrRequest {})
        .await
        .map_err(|e| format!("GetLocalEnr: {}", e.message()))?
        .into_inner()
        .enr
        .map(|enr| enr.text)
        .unwrap_or_default();
    match check_record_cgc(&record, discv5.groups) {
        Ok(()) => *passed = true,
        Err(e @ RecordCgc::Unreadable(_)) => return Err(Unread::Other(e.to_string())),
        Err(e) => return Err(Unread::Cgc(e)),
    }
    let stream = client
        .watch_peers(pb::WatchPeersRequest {
            hello: Some(link.local()),
        })
        .await
        .map_err(|e| format!("WatchPeers: {}", e.message()))?
        .into_inner();
    let mut guarded = link
        .open(Inbound::from_server(stream))
        .await
        .map_err(|e| format!("WatchPeers: {e}"))?;
    tracing::info!(socket = %discv5.socket.display(), "watching cl-discv5's peers");
    let mut got = 0;
    while let Some(accepted) = guarded
        .body()
        .await
        .map_err(|e| format!("WatchPeers: {e}"))?
    {
        let Some(candidate) = accepted
            .body
            .candidate
            .as_ref()
            .and_then(|c| Candidate::from_wire(c, discv5.mode))
        else {
            tracing::debug!("a peer candidate without a peer ID or an allowed address: dropped");
            continue;
        };
        got += 1;
        if candidates.try_send(candidate).is_err() {
            tracing::debug!("the dialer is busy: a peer candidate dropped");
        }
    }
    Ok(got)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> PeerId {
        libp2p::identity::Keypair::generate_secp256k1()
            .public()
            .to_peer_id()
    }

    fn wire(peer: &str, addrs: &[&str]) -> pb::PeerCandidate {
        pb::PeerCandidate {
            peer_id: peer.to_owned(),
            multiaddrs: addrs.iter().map(|a| (*a).to_owned()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_candidate_needs_a_peer_id_and_a_tcp_address() {
        let p = peer();
        let got = Candidate::from_wire(
            &wire(
                &p.to_string(),
                &[
                    "/ip4/10.0.0.2/tcp/9000",
                    "/ip4/10.0.0.2/udp/9000",
                    "/ip4/0.0.0.0/tcp/9000",
                    "/ip4/10.0.0.2/tcp/0",
                    "/ip6/fd00::2/tcp/9001",
                    "/ip4/10.0.0.2/tcp/9000/p2p/x",
                    "not an address",
                ],
            ),
            NetworkMode::Devnet,
        )
        .unwrap();
        assert_eq!(got.peer, p);
        let addrs: Vec<String> = got.addrs.iter().map(ToString::to_string).collect();
        assert_eq!(addrs, ["/ip4/10.0.0.2/tcp/9000", "/ip6/fd00::2/tcp/9001"]);
        let devnet = |w: &pb::PeerCandidate| Candidate::from_wire(w, NetworkMode::Devnet);
        assert!(devnet(&wire("x", &["/ip4/10.0.0.2/tcp/9000"])).is_none());
        assert!(devnet(&wire(&p.to_string(), &["/ip4/10.0.0.2/udp/9"])).is_none());
        // QUIC before TCP, including when the record lists TCP first. A bare UDP port is not a dial.
        let quic = devnet(&wire(
            &p.to_string(),
            &[
                "/ip4/10.0.0.2/tcp/9000",
                "/ip4/10.0.0.2/udp/9001/quic-v1",
                "/ip6/fd00::2/udp/9001/quic-v1",
                "/ip4/10.0.0.3/udp/9001/quic",
            ],
        ))
        .unwrap();
        let quic_addrs: Vec<String> = quic.addrs.iter().map(ToString::to_string).collect();
        assert_eq!(
            quic_addrs,
            [
                "/ip4/10.0.0.2/udp/9001/quic-v1",
                "/ip6/fd00::2/udp/9001/quic-v1",
                "/ip4/10.0.0.2/tcp/9000",
            ]
        );
        let only = devnet(&wire(&p.to_string(), &["/ip4/10.0.0.2/udp/9001/quic-v1"])).unwrap();
        assert_eq!(
            only.addrs
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["/ip4/10.0.0.2/udp/9001/quic-v1"]
        );
    }

    /// The text of a candidate's record is kept for the Beacon API while the peer is a candidate. A
    /// text that is no record, or is too long, is none, and the peer is dialled all the same.
    #[test]
    fn a_candidate_keeps_a_readable_record() {
        use crate::testkit::{record_text, ENR_GLOAS};
        let mut wire = wire(&peer().to_string(), &["/ip4/10.0.0.2/tcp/9000"]);
        let mut read = |text: &str| {
            wire.enr = Some(pb::Enr { text: text.into() });
            Candidate::from_wire(&wire, NetworkMode::Devnet)
                .unwrap()
                .enr
        };
        assert_eq!(read(ENR_GLOAS).as_deref(), Some(ENR_GLOAS));
        let long = record_text(&[(b"x", &[0; 400])]);
        assert!(long.len() > enr_text::MAX_TEXT_LEN);
        for bad in ["", "enr:", "<script>", &long] {
            assert_eq!(read(bad), None, "{bad}");
        }
        let mut d = Dialer::new(1, Vec::new(), NetworkMode::Devnet);
        let known = Candidate {
            enr: Some(ENR_GLOAS.into()),
            ..candidate(1)
        };
        d.add(known.clone());
        assert_eq!(d.enr(&known.peer), known.enr.as_ref());
        d.forget(&known.peer);
        assert_eq!(d.enr(&known.peer), None);
    }

    /// The addresses of a candidate pass the IP rule of the network mode, as cl-discv5's
    /// routing table does: a public network dials no private or loopback address, and a local
    /// one no public address, whatever the record says.
    #[test]
    fn a_candidate_keeps_only_the_addresses_of_the_mode() {
        let p = peer().to_string();
        let mixed = wire(
            &p,
            &[
                "/ip4/127.0.0.1/tcp/9000",
                "/ip4/10.0.0.2/tcp/9000",
                "/ip4/192.168.1.2/tcp/9000",
                "/ip4/8.8.8.8/tcp/9000",
                "/ip6/fd00::2/tcp/9000",
                "/ip6/2001:4860::8888/tcp/9000",
            ],
        );
        let kept = |mode| -> Vec<String> {
            Candidate::from_wire(&mixed, mode)
                .map(|c| c.addrs.iter().map(ToString::to_string).collect())
                .unwrap_or_default()
        };
        assert_eq!(
            kept(NetworkMode::Public),
            ["/ip4/8.8.8.8/tcp/9000", "/ip6/2001:4860::8888/tcp/9000"]
        );
        assert_eq!(
            kept(NetworkMode::Local),
            [
                "/ip4/127.0.0.1/tcp/9000",
                "/ip4/10.0.0.2/tcp/9000",
                "/ip4/192.168.1.2/tcp/9000",
                "/ip6/fd00::2/tcp/9000",
            ]
        );
        assert_eq!(kept(NetworkMode::Devnet).len(), MAX_ADDRS);
        // Only private addresses, on a public network: nothing to dial.
        let private = wire(&p, &["/ip4/10.0.0.2/tcp/9000", "/ip4/127.0.0.1/tcp/9000"]);
        assert!(Candidate::from_wire(&private, NetworkMode::Public).is_none());
    }

    /// cl-discv5's record must advertise the custody group count of our MetaData: another
    /// count, or none, is a config to fix ([`RecordCgc::Differs`], [`RecordCgc::Missing`]); a
    /// record that does not decode is a fault of the stream, tried again.
    #[test]
    fn the_record_must_carry_our_custody_group_count() {
        use crate::testkit::record_text;
        let eth2 = [0u8; 16];
        let with = |cgc: &[u8]| record_text(&[(b"cgc", cgc), (b"eth2", &eth2)]);
        assert_eq!(check_record_cgc(&with(&[4]), 4), Ok(()));
        assert_eq!(check_record_cgc(&with(&[128]), 128), Ok(()));
        assert_eq!(
            check_record_cgc(&with(&[8]), 4),
            Err(RecordCgc::Differs { record: 8, ours: 4 })
        );
        let err = check_record_cgc(&record_text(&[(b"eth2", &eth2)]), 4).unwrap_err();
        assert_eq!(err, RecordCgc::Missing { ours: 4 });
        assert!(err.to_string().contains("cgc = 4"), "{err}");
        assert!(matches!(
            check_record_cgc(&with(&[0, 4]), 4),
            Err(RecordCgc::Unreadable(_))
        ));
        assert!(matches!(
            check_record_cgc("", 4),
            Err(RecordCgc::Unreadable(_))
        ));
    }

    fn candidate(n: u8) -> Candidate {
        Candidate {
            peer: peer(),
            addrs: vec![format!("/ip4/10.0.0.{n}/tcp/9000").parse().unwrap()],
            enr: None,
        }
    }

    #[test]
    fn the_dialer_keeps_the_target_newest_first() {
        let mut d = Dialer::new(2, Vec::new(), NetworkMode::Devnet);
        let (a, b, c) = (candidate(1), candidate(2), candidate(3));
        for x in [&a, &b, &c] {
            d.add(x.clone());
        }
        let now = Instant::now();
        let first: Vec<PeerId> = d.due(now).into_iter().map(|(p, _)| p).collect();
        assert_eq!(first, [c.peer, b.peer]);
        // Dialling counts: nothing more until one ends.
        assert!(d.due(now).is_empty());
        d.connected(c.peer, true);
        d.failed(&b.peer);
        // `b` rests; `a` is next.
        let next: Vec<PeerId> = d.due(now).into_iter().map(|(p, _)| p).collect();
        assert_eq!(next, [a.peer]);
        d.failed(&a.peer);
        assert!(d.due(now + Duration::from_secs(1)).is_empty());
        // After the rest, both are dialled again, newest first.
        let later: Vec<PeerId> = d
            .due(now + REDIAL_AFTER)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(later, [b.peer]);
        assert_eq!(d.connected_count(), 1);
    }

    /// Only our own dials count toward the target: inbound peers fill the inbound slots and
    /// must not stop the dials, or an attacker that connects inbound starves us of peers we
    /// chose. A peer connected inbound is not dialled again.
    #[test]
    fn inbound_peers_do_not_stop_the_dials() {
        let mut d = Dialer::new(2, Vec::new(), NetworkMode::Devnet);
        let (a, b) = (candidate(1), candidate(2));
        d.add(a.clone());
        d.add(b.clone());
        for _ in 0..8 {
            d.connected(peer(), false);
        }
        d.connected(a.peer, false);
        let now = Instant::now();
        let due: Vec<PeerId> = d.due(now).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            due,
            [b.peer],
            "inbound peers took no dial slot; a is connected already"
        );
        assert_eq!(d.connected_count(), 9);
        assert_eq!(d.outbound_count(), 0);
        // An inbound connection of a peer we dial does not end our dial: still counted.
        d.connected(b.peer, false);
        assert!(
            d.due(now).is_empty(),
            "b's dial and a's inbound: nothing to dial"
        );
        d.connected(b.peer, true);
        assert_eq!(d.outbound_count(), 1);
        d.disconnected(&b.peer);
        assert_eq!((d.connected_count(), d.outbound_count()), (9, 0));
    }

    #[test]
    fn static_peers_come_first_and_always() {
        let s = PinnedPeer {
            peer_id: peer(),
            addr: "/ip4/10.0.0.9/tcp/9000".parse().unwrap(),
        };
        let mut d = Dialer::new(1, vec![s.clone()], NetworkMode::Devnet);
        d.add(candidate(1));
        let x = candidate(2);
        d.connected(x.peer, true);
        // The target is reached, but a static peer is dialled anyway.
        let now = Instant::now();
        let due = d.due(now);
        assert_eq!(due, [(s.peer_id, vec![s.addr.clone()])]);
        d.connected(s.peer_id, true);
        d.disconnected(&s.peer_id);
        assert!(d.due(now).is_empty(), "rests after its dial");
        assert_eq!(d.due(now + REDIAL_AFTER).len(), 1);
        // A static peer is never a candidate too.
        d.add(Candidate {
            peer: s.peer_id,
            addrs: vec![s.addr.clone()],
            enr: None,
        });
        assert_eq!(d.candidates.len(), 1);
    }

    #[test]
    fn the_dialer_remembers_a_bounded_set() {
        let mut d = Dialer::new(1, Vec::new(), NetworkMode::Devnet);
        let first = candidate(1);
        d.add(first.clone());
        for _ in 0..MAX_CANDIDATES {
            d.add(candidate(2));
        }
        assert_eq!(d.candidates.len(), MAX_CANDIDATES);
        assert!(!d.candidates.contains_key(&first.peer));
    }

    fn at(addrs: &[&str]) -> Candidate {
        Candidate {
            peer: peer(),
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            enr: None,
        }
    }

    fn due(d: &mut Dialer, now: Instant) -> Vec<PeerId> {
        d.due(now).into_iter().map(|(peer, _)| peer).collect()
    }

    /// A record that comes again does not move to the newest place, so a peer cannot keep itself
    /// first; its new addresses are the ones dialled.
    #[test]
    fn a_record_that_comes_again_keeps_its_place() {
        for mode in [NetworkMode::Public, NetworkMode::Devnet] {
            let mut d = Dialer::new(2, Vec::new(), mode);
            let old = at(&["/ip4/8.8.1.1/tcp/9000"]);
            let new = at(&["/ip4/8.8.2.1/tcp/9000"]);
            d.add(old.clone());
            d.add(new.clone());
            let moved: Multiaddr = "/ip4/8.8.3.1/tcp/9000".parse().unwrap();
            d.add(Candidate {
                addrs: vec![moved.clone()],
                ..old.clone()
            });
            assert_eq!(
                d.due(Instant::now()),
                [(new.peer, new.addrs), (old.peer, vec![moved])],
                "{mode:?}"
            );
        }
    }

    /// Newer records of one /24 or /48, each with a peer ID of its own, get two dials in
    /// [`REDIAL_AFTER`], also when they fail at once, and the peers elsewhere get the other dial
    /// slots. A connection holds its slot for as long as it lasts.
    #[test]
    fn a_subnet_takes_two_dial_slots() {
        for (subnet, elsewhere) in [
            ("/ip4/8.8.8", "/ip4/8.8.9.1/tcp/9000"),
            ("/ip6/::ffff:8.8.8", "/ip4/8.8.9.1/tcp/9000"),
            ("/ip6/2001:4860:1", "/ip6/2001:4860:2::1/tcp/9000"),
        ] {
            let sybil = |n: usize| match subnet {
                "/ip6/2001:4860:1" => at(&[&format!("{subnet}:{n}::1/tcp/9000")]),
                _ => at(&[&format!("{subnet}.{n}/tcp/9000")]),
            };
            let mut d = Dialer::new(8, Vec::new(), NetworkMode::Public);
            let honest = at(&[elsewhere]);
            d.add(honest.clone());
            for n in 1..=20 {
                d.add(sybil(n));
            }
            let now = Instant::now();
            let first = due(&mut d, now);
            assert_eq!(first.len(), MAX_DIALS_PER_SUBNET + 1, "{subnet}");
            assert_eq!(first.last(), Some(&honest.peer), "{subnet}");
            let failed = &first[..MAX_DIALS_PER_SUBNET];
            for (n, peer) in failed.iter().enumerate() {
                d.failed(peer);
                d.add(sybil(21 + n));
            }
            let almost = now + REDIAL_AFTER - Duration::from_millis(1);
            assert!(
                due(&mut d, almost).is_empty(),
                "{subnet}: failed dials count"
            );
            let later = now + REDIAL_AFTER;
            let second = due(&mut d, later);
            assert_eq!(second.len(), MAX_DIALS_PER_SUBNET, "{subnet}");
            d.connected(second[0], true);
            d.connected(second[1], true);
            let much_later = later + REDIAL_AFTER * 10;
            assert!(due(&mut d, much_later).is_empty(), "{subnet}: connected");
            d.disconnected(&second[0]);
            assert_eq!(due(&mut d, much_later).len(), 1, "{subnet}");
        }
    }

    /// Every address of a record counts, because a dial tries them all: records with one address
    /// of their own and one of a victim get two dials to the victim.
    #[test]
    fn each_address_of_a_record_counts() {
        let mut d = Dialer::new(32, Vec::new(), NetworkMode::Public);
        for n in 1..=20 {
            let own = format!("/ip4/9.9.{n}.1/tcp/9000");
            d.add(at(&[&own, "/ip4/8.8.8.8/tcp/22"]));
        }
        assert_eq!(due(&mut d, Instant::now()).len(), MAX_DIALS_PER_SUBNET);
    }

    /// The records of one subnet take the places of each other, not those of other peers.
    #[test]
    fn the_candidates_of_a_subnet_are_bounded() {
        let mut d = Dialer::new(8, Vec::new(), NetworkMode::Public);
        let honest = at(&["/ip4/8.8.9.1/tcp/9000"]);
        d.add(honest.clone());
        let sybils: Vec<_> = (0..2 * MAX_CANDIDATES)
            .map(|n| at(&[&format!("/ip4/8.8.8.{}/tcp/9000", n % 256)]))
            .collect();
        for sybil in &sybils {
            d.add(sybil.clone());
        }
        assert!(d.candidates.contains_key(&honest.peer));
        assert_eq!(d.candidates.len(), 1 + MAX_CANDIDATES_PER_SUBNET);
        assert_eq!(d.order.len(), d.candidates.len());
        // The newest ones stay.
        for sybil in &sybils[sybils.len() - MAX_CANDIDATES_PER_SUBNET..] {
            assert!(d.candidates.contains_key(&sybil.peer));
        }
    }

    /// The candidates of one AS, each in a subnet of its own, take the places of each other. The
    /// newest ones stay.
    #[test]
    fn the_candidates_of_an_as_are_bounded() {
        let mut d = Dialer::new(8, Vec::new(), NetworkMode::Public);
        let honest = at(&["/ip4/9.9.9.9/tcp/9000"]);
        d.add_in(honest.clone(), vec![AsnBucket::Asn(64501)]);
        let sybils: Vec<_> = (0..=MAX_CANDIDATES)
            .map(|n| at(&[&format!("/ip4/8.{}.{}.1/tcp/9000", n / 256, n % 256)]))
            .collect();
        for sybil in &sybils {
            d.add_in(sybil.clone(), vec![AsnBucket::Asn(64500)]);
        }
        assert!(d.candidates.contains_key(&honest.peer));
        assert_eq!(d.candidates.len(), 1 + MAX_CANDIDATES_PER_ASN);
        assert_eq!(d.order.len(), d.candidates.len());
        assert_eq!(d.order.back(), Some(&sybils[MAX_CANDIDATES].peer));
    }

    /// Outside a public network the peers can share one address or one private range, so nothing
    /// is counted: a whole target's worth is dialled at once.
    #[test]
    fn a_devnet_has_no_subnet_limit() {
        for mode in [NetworkMode::Devnet, NetworkMode::Local] {
            for shared in [true, false] {
                let mut d = Dialer::new(32, Vec::new(), mode);
                for n in 1..=32 {
                    let addr = if shared {
                        format!("/ip4/127.0.0.1/tcp/{}", 9000 + n)
                    } else {
                        format!("/ip4/172.16.0.{n}/tcp/9000")
                    };
                    d.add(at(&[&addr]));
                }
                let dialled = due(&mut d, Instant::now()).len();
                assert_eq!(dialled, 32, "{mode:?}, one address: {shared}");
            }
        }
    }

    /// A candidate that the caller does not allow takes no dial slot and does not rest: the next
    /// one is dialled in its place, and it is due again when the caller allows it. Static peers are
    /// not asked about.
    #[test]
    fn a_candidate_that_is_not_allowed_takes_no_slot() {
        let fixed = PinnedPeer {
            peer_id: peer(),
            addr: "/ip4/8.8.1.9/tcp/9000".parse().unwrap(),
        };
        let mut d = Dialer::new(3, vec![fixed.clone()], NetworkMode::Public);
        let other = at(&["/ip4/9.9.9.9/tcp/9000"]);
        d.add(other.clone());
        let full: Vec<_> = (1..=4)
            .map(|n| at(&[&format!("/ip4/8.8.{n}.1/tcp/9000")]))
            .collect();
        for candidate in &full {
            d.add(candidate.clone());
        }
        let now = Instant::now();
        let mut asked = 0;
        let first = d.due_where(now, |addrs| {
            asked += 1;
            *addrs == other.addrs[..]
        });
        let first: Vec<PeerId> = first.into_iter().map(|(peer, _)| peer).collect();
        assert_eq!(first, [fixed.peer_id, other.peer]);
        assert_eq!(asked, 5);
        assert_eq!(due(&mut d, now), [full[3].peer]);
    }

    /// Static peers are dialled whatever their subnet holds, and take none of its slots.
    #[test]
    fn static_peers_are_outside_the_subnet_limit() {
        let statics: Vec<PinnedPeer> = (1..=4)
            .map(|n| PinnedPeer {
                peer_id: peer(),
                addr: format!("/ip4/8.8.8.{n}/tcp/9000").parse().unwrap(),
            })
            .collect();
        let mut d = Dialer::new(32, statics, NetworkMode::Public);
        for n in 10..20 {
            d.add(at(&[&format!("/ip4/8.8.8.{n}/tcp/9000")]));
        }
        let dialled = due(&mut d, Instant::now()).len();
        assert_eq!(dialled, 4 + MAX_DIALS_PER_SUBNET);
    }
}
