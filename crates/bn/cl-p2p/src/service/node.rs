//! What cl-api reads for the Beacon API's `node/identity` and `node/peers` (beacon-APIs `01e99a6`):
//! `GetNodeIdentity` and `ListNodePeers` of `ethswarm.p2p.v1`.
//!
//! - **The caller** ([`check_acl`]): only cl-api. A config that gives either method to another UID,
//!   or the UID of cl-api to a second caller, is refused at the start.
//! - **The queue** ([`NodeCall`]): the reads go to the owner of the swarm over a queue of their own,
//!   of [`NODE_QUEUE`] calls. One more is `ERROR_CODE_OVERLOADED`. Many HTTP requests thus cannot
//!   fill the queue of cl-chain and cl-sync. The owner gives a copy of what it has, and the handler
//!   of the read writes the texts ([`Identity::answer`], [`Peer::answer`]).
//! - **The identity** ([`Identity`]): our peer ID, the addresses that the swarm listens on, the
//!   MetaData that it answers with, and the record that cl-discv5 last gave ([`LocalRecord`]).
//!   cl-discv5 keeps cl-p2p as its only caller, and a read does not wait for it.
//! - **The peers** ([`peers`]): the connected peers and the ones that we dial, at most
//!   [`MAX_NODE_PEERS`]. A connected peer keeps its record when the dialer forgets the candidate.
//!
//! The answers have the fields of the Beacon API and no other one.

use crate::enr_text::{self, EnrError};
use crate::service::peers::Dialer;
use crate::transport::Direction;
use ethswarm_proto::p2p as pb;
use ipc::acl::MethodAcl;
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use p2p_wire::rpc::messages::MetaDataV3;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::sync::oneshot;

/// The one caller of [`NODE_METHODS`] in `[callers]`: the UID of the user `ethswarm-api`.
pub const API_CALLER: &str = "cl-api";

/// The methods for [`API_CALLER`] only.
pub const NODE_METHODS: [&str; 2] = [
    "/ethswarm.p2p.v1.NetworkService/GetNodeIdentity",
    "/ethswarm.p2p.v1.NetworkService/ListNodePeers",
];

/// Reads of cl-api that wait for the owner of the swarm \[est\].
pub const NODE_QUEUE: usize = 4;

/// Peers of one `ListNodePeers` (`network.proto`). The swarm holds 160 connections and dials 32
/// peers, and the static peers come in addition.
pub const MAX_NODE_PEERS: usize = 256;

/// Listen addresses of one `GetNodeIdentity` (`network.proto`).
pub const MAX_P2P_ADDRESSES: usize = 32;

/// Bytes of one address in the answers (`network.proto`). The longest name of `/dns4` fits.
pub const MAX_ADDRESS_LEN: usize = 512;

/// Bytes of one peer ID in the answers (`network.proto`). The ID of a key has at most 60. But a
/// [`PeerId`] can also hold a SHA-256 multihash with a digest of up to 64 bytes, which has 90, so a
/// peer's ID is checked. Ours is the ID of our key.
pub const MAX_PEER_ID_LEN: usize = 64;

/// A read of cl-api on its way to the owner of the swarm, which does not wait to answer it.
#[derive(Debug)]
pub enum NodeCall {
    /// `GetNodeIdentity`. `None` before cl-discv5 gave our record.
    Identity(oneshot::Sender<Option<Identity>>),
    /// `ListNodePeers`.
    Peers(oneshot::Sender<Vec<Peer>>),
}

/// Fails if `acl` gives one of [`NODE_METHODS`] to a UID that is not [`API_CALLER`]'s in `callers`,
/// or if a second name of `callers` has that UID.
///
/// # Errors
///
/// The method and the UID that must not have it, or the second name.
pub fn check_acl(acl: &MethodAcl, callers: &BTreeMap<String, u32>) -> Result<(), String> {
    let api = callers.get(API_CALLER);
    let mut others = callers.iter().filter(|(name, _)| *name != API_CALLER);
    if let Some((name, uid)) = others.find(|(_, uid)| Some(*uid) == api) {
        return Err(format!(
            "[callers] {name}: UID {uid} is the one of {API_CALLER}, which must have its own"
        ));
    }
    for uid in acl.callers().iter().filter(|uid| Some(*uid) != api) {
        if let Some(method) = NODE_METHODS.iter().find(|m| acl.allows(m, *uid)) {
            return Err(format!(
                "[methods] {method}: only {API_CALLER} may call it, not UID {uid}"
            ));
        }
    }
    Ok(())
}

/// Our node record, as cl-discv5 gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalRecord {
    text: String,
    /// `/ip4|ip6/<addr>/udp/<port>` of the record, IPv4 first.
    discovery: Vec<Multiaddr>,
}

impl LocalRecord {
    /// Reads the textual record `text` and its UDP addresses. `udp` is the port of both addresses
    /// in a record without `udp6` (EIP-778).
    ///
    /// # Errors
    ///
    /// The record is malformed ([`enr_text::field`]).
    pub fn read(text: String) -> Result<Self, EnrError> {
        let field = |key: &str| enr_text::field(&text, key.as_bytes());
        let udp = field("udp")?.and_then(|v| port(&v));
        let udp6 = field("udp6")?.and_then(|v| port(&v)).or(udp);
        let ip = field("ip")?.and_then(|v| <[u8; 4]>::try_from(v).ok());
        let ip6 = field("ip6")?.and_then(|v| <[u8; 16]>::try_from(v).ok());
        let v4 = ip.map(|ip| IpAddr::from(Ipv4Addr::from(ip))).zip(udp);
        let v6 = ip6.map(|ip| IpAddr::from(Ipv6Addr::from(ip))).zip(udp6);
        let discovery = [v4, v6]
            .into_iter()
            .flatten()
            .map(|(ip, port)| Multiaddr::from(ip).with(Protocol::Udp(port)))
            .collect();
        Ok(Self { text, discovery })
    }
}

/// A port of a record: a big-endian integer, not 0.
fn port(value: &[u8]) -> Option<u16> {
    let port = match *value {
        [low] => u16::from(low),
        [high, low] => u16::from_be_bytes([high, low]),
        _ => 0,
    };
    (port != 0).then_some(port)
}

/// `address` with `/p2p/<peer>`, once. `None` if the text is longer than [`MAX_ADDRESS_LEN`].
fn named(address: Multiaddr, peer: PeerId) -> Option<String> {
    let named = address.with_p2p(peer).unwrap_or_else(|other| other);
    Some(named.to_string()).filter(|text| text.len() <= MAX_ADDRESS_LEN)
}

/// What `GetNodeIdentity` answers, as the owner of the swarm has it.
#[derive(Debug, Clone)]
pub struct Identity {
    /// Our peer ID.
    pub local: PeerId,
    /// Our record.
    pub record: LocalRecord,
    /// The addresses that the swarm listens on.
    pub listeners: Vec<Multiaddr>,
    /// The MetaData that our peers read.
    pub metadata: MetaDataV3,
}

impl Identity {
    /// The answer to `GetNodeIdentity`.
    #[must_use]
    pub fn answer(self) -> pb::GetNodeIdentityResponse {
        let Self {
            local,
            record,
            listeners,
            metadata,
        } = self;
        let named = |address| named(address, local);
        let listening: BTreeSet<String> = listeners.into_iter().filter_map(named).collect();
        pb::GetNodeIdentityResponse {
            peer_id: local.to_base58(),
            p2p_addresses: listening.into_iter().take(MAX_P2P_ADDRESSES).collect(),
            discovery_addresses: record.discovery.into_iter().filter_map(named).collect(),
            enr: record.text,
            metadata: Some(pb::NodeMetaData {
                seq_number: metadata.seq_number,
                attnets: metadata.attnets.as_slice().to_vec(),
                syncnets: metadata.syncnets.as_slice().to_vec(),
                custody_group_count: metadata.custody_group_count,
            }),
        }
    }
}

#[derive(Debug)]
struct Connection {
    address: Multiaddr,
    direction: Direction,
    enr: Option<Arc<str>>,
}

/// The connected peers, each with the address and the side of its last connection, and its last
/// node record. The owner of the swarm writes it from the swarm's events, so it holds as many
/// peers as the swarm. The dialer can forget a candidate that is connected, but its record stays
/// here.
#[derive(Debug, Default)]
pub struct ConnectedPeers(BTreeMap<PeerId, Connection>);

impl ConnectedPeers {
    /// A connection of `peer` at `address` opened. `enr` is the record of its candidate.
    pub fn opened(
        &mut self,
        peer: PeerId,
        address: Multiaddr,
        direction: Direction,
        enr: Option<Arc<str>>,
    ) {
        let connection = Connection {
            address,
            direction,
            enr,
        };
        self.0.insert(peer, connection);
    }

    /// cl-discv5 gave the record `enr` of `peer`, which can be connected already.
    pub fn learned(&mut self, peer: &PeerId, enr: &Arc<str>) {
        if let Some(connection) = self.0.get_mut(peer) {
            connection.enr = Some(Arc::clone(enr));
        }
    }

    /// The last connection of `peer` closed.
    pub fn closed(&mut self, peer: &PeerId) {
        self.0.remove(peer);
    }
}

/// One peer of `ListNodePeers`, as the owner of the swarm has it.
#[derive(Debug, Clone)]
pub struct Peer {
    id: PeerId,
    enr: Option<Arc<str>>,
    address: Multiaddr,
    state: pb::PeerConnectionState,
    direction: Direction,
}

impl Peer {
    /// The peer in the answer. `None` if its ID is longer than [`MAX_PEER_ID_LEN`] or its address
    /// than [`MAX_ADDRESS_LEN`].
    #[must_use]
    pub fn answer(self) -> Option<pb::NodePeer> {
        let peer_id = Some(self.id.to_base58()).filter(|id| id.len() <= MAX_PEER_ID_LEN)?;
        Some(pb::NodePeer {
            peer_id,
            enr: self.enr.as_deref().unwrap_or_default().to_owned(),
            last_seen_p2p_address: named(self.address, self.id)?,
            state: self.state as i32,
            direction: match self.direction {
                Direction::Inbound => pb::PeerConnectionDirection::Inbound,
                Direction::Outbound => pb::PeerConnectionDirection::Outbound,
            } as i32,
        })
    }
}

/// The peers for `ListNodePeers`: the `connected` ones, then the ones that `dialer` dials, each
/// peer once, at most [`MAX_NODE_PEERS`]. It copies only, because the owner of the swarm calls it:
/// [`Peer::answer`] writes the texts.
#[must_use]
pub fn peers(connected: &ConnectedPeers, dialer: &Dialer) -> Vec<Peer> {
    use pb::PeerConnectionState::{Connected, Connecting};
    let dialling: BTreeMap<_, _> = dialer
        .dialling()
        .filter(|(peer, _)| !connected.0.contains_key(peer))
        .collect();
    let up = connected.0.iter().map(|(id, connection)| Peer {
        id: *id,
        enr: connection.enr.clone(),
        address: connection.address.clone(),
        state: Connected,
        direction: connection.direction,
    });
    let coming = dialling.into_iter().map(|(id, address)| Peer {
        id: *id,
        enr: dialer.enr(id).cloned(),
        address: address.clone(),
        state: Connecting,
        direction: Direction::Outbound,
    });
    up.chain(coming).take(MAX_NODE_PEERS).collect()
}

#[cfg(test)]
mod tests;
