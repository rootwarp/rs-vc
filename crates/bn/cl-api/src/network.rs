//! What `node/identity`, `node/peers` and `node/peer_count` report: cl-p2p's `GetNodeIdentity` and
//! `ListNodePeers` (`ethswarm.p2p.v1`).
//!
//! - **One call for many requests** (`Shared`). At most one call of each method runs at a time, and
//!   its answer, good or bad, serves every request until [`KEEP`] after it came. So a flood of
//!   HTTP requests is at most one call of each method in each [`KEEP`]. The call has a task of its
//!   own: a client that goes away does not end it, and thus cannot cause a second one.
//! - **Absent or slow.** Without `p2p_socket`, with cl-p2p down, or after [`CALL_TIMEOUT`], the
//!   answer is [`Unavailable`], which the routes send as 503.
//! - **Log.** The first failure of a method is one WARN with its cause. The same cause is said again
//!   only each hour, another cause at once, and the next good answer is one INFO line.
//! - **Contract.** cl-p2p's answers are data from another process. [`Identity::read`] and
//!   [`read_peers`] check each limit of `network.proto` again, and one breach makes the whole answer
//!   [`Unavailable`]. A peer with an unknown state or direction is left out, as the wire rules say
//!   for an unknown enum value.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use beacon_api_types::Quoted;
use ethswarm_proto::p2p as pb;
use futures_util::future::BoxFuture;
use futures_util::FutureExt as _;
use ipc::uds::PeerCheckedConnector;
use pb::network_service_client::NetworkServiceClient;
use serde::Serialize;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::transport::Endpoint;

/// How long one call to cl-p2p may take \[est\]. cl-p2p answers from memory.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(2);

/// How long an answer of cl-p2p serves the requests \[est\]: the most that a response is behind.
pub const KEEP: Duration = Duration::from_secs(1);

/// How often the log says again that the same failure goes on \[est\].
const WARN_EVERY: Duration = Duration::from_secs(3600);

/// Peers of one `ListNodePeers` (`network.proto`).
pub const MAX_PEERS: usize = 256;
/// Listen addresses of one `GetNodeIdentity`.
pub const MAX_P2P_ADDRESSES: usize = 32;
/// Discovery addresses of one `GetNodeIdentity`.
pub const MAX_DISCOVERY_ADDRESSES: usize = 2;
/// Bytes of a peer ID.
pub const MAX_PEER_ID_LEN: usize = 64;
/// Bytes of an address.
pub const MAX_ADDRESS_LEN: usize = 512;
/// Bytes of a textual node record.
pub const MAX_ENR_LEN: usize = 512;

/// The largest answer that is decoded. [`MAX_PEERS`] peers with the longest texts are less than
/// 300 KiB.
const DECODE_LIMIT: usize = 512 * 1024;

/// Why there is no data from cl-p2p: the message of the 503.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unavailable(pub &'static str);

/// `p2p_socket` is not configured.
pub const P2P_ABSENT: Unavailable = Unavailable("cl-p2p is not configured");
/// cl-p2p did not answer, or its answer breaks the contract. The log has the cause.
pub const P2P_DOWN: Unavailable = Unavailable("Network data is unavailable");

/// What an answer of cl-p2p breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cl-p2p's answer breaks the contract: {0}")]
pub struct Breach(&'static str);

/// `Ok` if `holds`, otherwise a [`Breach`] of `rule`.
fn must(holds: bool, rule: &'static str) -> Result<(), Breach> {
    holds.then_some(()).ok_or(Breach(rule))
}

/// Whether `text` is a libp2p peer ID of at most [`MAX_PEER_ID_LEN`] bytes: the base58btc text of a
/// SHA-256 multihash, or of the identity multihash of at most 42 bytes. The digest can have any
/// length, as in libp2p, so one such peer of cl-p2p does not refuse the whole list.
#[must_use]
pub fn is_peer_id(text: &str) -> bool {
    let mut bytes = [0; MAX_PEER_ID_LEN];
    if text.len() > MAX_PEER_ID_LEN {
        return false;
    }
    let Ok(len) = bs58::decode(text).onto(&mut bytes) else {
        return false;
    };
    match bytes[..len] {
        [code, n, ref digest @ ..] => {
            let is_known = code == 0x12 || (code == 0x00 && n <= 42);
            is_known && digest.len() == usize::from(n)
        }
        _ => false,
    }
}

/// A peer ID of cl-p2p.
fn peer_id(text: String) -> Result<String, Breach> {
    must(is_peer_id(&text), "a peer_id is not a peer ID")?;
    Ok(text)
}

/// A textual node record of cl-p2p: `enr:` and base64url.
fn enr(text: String) -> Result<String, Breach> {
    must(text.len() <= MAX_ENR_LEN, "an enr is too long")?;
    let is_base64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    let body = text.strip_prefix("enr:").unwrap_or_default();
    let is_enr = !body.is_empty() && body.bytes().all(is_base64url);
    must(is_enr, "an enr is not a node record")?;
    Ok(text)
}

/// An address of the peer `id`, as cl-p2p gives it: a multiaddr that ends with `/p2p/<id>`.
fn address(text: String, id: &str) -> Result<String, Breach> {
    must(text.len() <= MAX_ADDRESS_LEN, "an address is too long")?;
    let transport = text
        .strip_suffix(id)
        .and_then(|rest| rest.strip_suffix("/p2p/"))
        .unwrap_or_default();
    let is_text = transport.bytes().all(|b| b.is_ascii_graphic());
    let is_address = transport.starts_with('/') && is_text;
    must(is_address, "an address is not one of its peer")?;
    Ok(text)
}

/// At most `most` addresses of the peer `id`.
fn addresses(
    texts: Vec<String>,
    id: &str,
    most: usize,
    rule: &'static str,
) -> Result<Vec<String>, Breach> {
    must(texts.len() <= most, rule)?;
    texts.into_iter().map(|text| address(text, id)).collect()
}

/// `node/identity`'s `data`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Identity {
    peer_id: String,
    enr: String,
    p2p_addresses: Vec<String>,
    discovery_addresses: Vec<String>,
    metadata: MetaData,
}

/// `node/identity`'s `metadata`. The bitvectors are the hex of their SSZ bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct MetaData {
    seq_number: Quoted,
    attnets: String,
    syncnets: String,
    custody_group_count: Quoted,
}

impl Identity {
    /// The answer to `GetNodeIdentity`, checked.
    ///
    /// # Errors
    ///
    /// The rule of `network.proto` that it breaks.
    pub fn read(wire: pb::GetNodeIdentityResponse) -> Result<Self, Breach> {
        let id = peer_id(wire.peer_id)?;
        let metadata = wire.metadata.ok_or(Breach("no metadata"))?;
        must(metadata.attnets.len() == 8, "attnets is not 8 bytes")?;
        // 4 subnets: the other bits of the byte are 0 in SSZ.
        let is_syncnets = matches!(metadata.syncnets[..], [bits] if bits < 1 << 4);
        must(is_syncnets, "syncnets is not a Bitvector[4]")?;
        let (p2p, discovery) = (wire.p2p_addresses, wire.discovery_addresses);
        let p2p_rule = "too many p2p_addresses";
        let discovery_rule = "too many discovery_addresses";
        Ok(Self {
            enr: enr(wire.enr)?,
            p2p_addresses: addresses(p2p, &id, MAX_P2P_ADDRESSES, p2p_rule)?,
            discovery_addresses: addresses(
                discovery,
                &id,
                MAX_DISCOVERY_ADDRESSES,
                discovery_rule,
            )?,
            metadata: MetaData {
                seq_number: Quoted(metadata.seq_number),
                attnets: hex(&metadata.attnets),
                syncnets: hex(&metadata.syncnets),
                custody_group_count: Quoted(metadata.custody_group_count),
            },
            peer_id: id,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    let digits = bytes.iter().map(|b| format!("{b:02x}"));
    std::iter::once("0x".to_owned()).chain(digits).collect()
}

/// `PeerConnectionState` of the Beacon API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
}

impl PeerState {
    /// Every state.
    pub const ALL: [(&'static str, Self); 4] = [
        ("disconnected", Self::Disconnected),
        ("connecting", Self::Connecting),
        ("connected", Self::Connected),
        ("disconnecting", Self::Disconnecting),
    ];

    /// `None` is a state that this version does not know.
    fn read(wire: i32) -> Result<Option<Self>, Breach> {
        use pb::PeerConnectionState as Wire;
        Ok(Some(match Wire::try_from(wire) {
            Ok(Wire::Unspecified) => return Err(Breach("a peer has no state")),
            Ok(Wire::Disconnected) => Self::Disconnected,
            Ok(Wire::Connecting) => Self::Connecting,
            Ok(Wire::Connected) => Self::Connected,
            Ok(Wire::Disconnecting) => Self::Disconnecting,
            Err(_) => return Ok(None),
        }))
    }
}

/// `PeerConnectionDirection` of the Beacon API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerDirection {
    Inbound,
    Outbound,
}

impl PeerDirection {
    /// Every direction.
    pub const ALL: [(&'static str, Self); 2] =
        [("inbound", Self::Inbound), ("outbound", Self::Outbound)];

    /// `None` is a direction that this version does not know.
    fn read(wire: i32) -> Result<Option<Self>, Breach> {
        use pb::PeerConnectionDirection as Wire;
        Ok(Some(match Wire::try_from(wire) {
            Ok(Wire::Unspecified) => return Err(Breach("a peer has no direction")),
            Ok(Wire::Inbound) => Self::Inbound,
            Ok(Wire::Outbound) => Self::Outbound,
            Err(_) => return Ok(None),
        }))
    }
}

/// One entry of `node/peers`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Peer {
    pub peer_id: String,
    /// `null` if cl-p2p has no record of the peer.
    pub enr: Option<String>,
    pub last_seen_p2p_address: String,
    pub state: PeerState,
    pub direction: PeerDirection,
}

/// The answer to `ListNodePeers`, checked.
///
/// # Errors
///
/// The rule of `network.proto` that it breaks.
pub fn read_peers(wire: pb::ListNodePeersResponse) -> Result<Vec<Peer>, Breach> {
    must(wire.peers.len() <= MAX_PEERS, "too many peers")?;
    let mut peers = Vec::with_capacity(wire.peers.len());
    for peer in wire.peers {
        let state = PeerState::read(peer.state)?;
        let direction = PeerDirection::read(peer.direction)?;
        let peer_id = peer_id(peer.peer_id)?;
        let address = address(peer.last_seen_p2p_address, &peer_id)?;
        let enr = match peer.enr {
            none if none.is_empty() => None,
            text => Some(enr(text)?),
        };
        if let (Some(state), Some(direction)) = (state, direction) {
            peers.push(Peer {
                peer_id,
                enr,
                last_seen_p2p_address: address,
                state,
                direction,
            });
        }
    }
    Ok(peers)
}

type Answer<T> = Result<Arc<T>, Unavailable>;
/// A call: empty until its answer came, with the time of it.
type Pending<T> = watch::Receiver<Option<(Instant, Answer<T>)>>;
type Call<T> = Box<dyn Fn() -> BoxFuture<'static, Result<T, String>> + Send + Sync>;

/// What the log last said of one method: the cause of its failure and the time of that line, or
/// `None` while its calls are good.
#[derive(Default)]
struct Told(Option<(String, Instant)>);

impl Told {
    /// Logs the failure `error` of `method`, or `None` for a good answer, if that is new or the
    /// last line about it is [`WARN_EVERY`] old.
    fn tell(&mut self, method: &'static str, error: Option<String>) {
        let Some(error) = error else {
            if self.0.take().is_some() {
                tracing::info!(method, "cl-p2p gives network data again");
            }
            return;
        };
        let is_told = |(last, at): &(String, Instant)| *last == error && at.elapsed() < WARN_EVERY;
        if !self.0.as_ref().is_some_and(is_told) {
            tracing::warn!(method, %error, "no network data from cl-p2p");
            self.0 = Some((error, Instant::now()));
        }
    }
}

/// One method of cl-p2p. Every request that comes while its call runs, or within [`KEEP`] after its
/// answer, gets that answer.
struct Shared<T> {
    /// The method's name in the log.
    method: &'static str,
    told: Arc<Mutex<Told>>,
    call: Call<T>,
    /// The last call.
    last: Mutex<Option<Pending<T>>>,
}

impl<T: Send + Sync + 'static> Shared<T> {
    fn new<F>(method: &'static str, call: impl Fn() -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = Result<T, String>> + Send + 'static,
    {
        Self {
            method,
            told: Arc::default(),
            call: Box::new(move || call().boxed()),
            last: Mutex::new(None),
        }
    }

    async fn get(&self) -> Answer<T> {
        let mut answer = self.running();
        let answered = answer.wait_for(Option::is_some).await;
        match answered.as_deref() {
            Ok(Some((_, answer))) => answer.clone(),
            _ => Err(P2P_DOWN),
        }
    }

    /// The call that answers now: the last one, or a new one if its answer is too old or its task
    /// ended without an answer.
    fn running(&self) -> Pending<T> {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        let usable = last.as_ref().is_some_and(|last| match &*last.borrow() {
            Some((at, _)) => at.elapsed() < KEEP,
            None => last.has_changed().is_ok(),
        });
        match &*last {
            Some(last) if usable => last.clone(),
            _ => last.insert(self.start()).clone(),
        }
    }

    fn start(&self) -> Pending<T> {
        let (answer, receiver) = watch::channel(None);
        let call = tokio::time::timeout(CALL_TIMEOUT, (self.call)());
        let (method, told) = (self.method, Arc::clone(&self.told));
        tokio::spawn(async move {
            let got = call
                .await
                .unwrap_or_else(|_| Err(format!("no answer within {CALL_TIMEOUT:?}")));
            // Before the answer, so the next call cannot come first.
            told.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .tell(method, got.as_ref().err().cloned());
            let got = got.map(Arc::new).map_err(|_| P2P_DOWN);
            answer.send_replace(Some((Instant::now(), got)));
        });
        receiver
    }
}

struct Reads {
    identity: Shared<Identity>,
    peers: Shared<Vec<Peer>>,
}

/// The node's network data.
#[derive(Clone)]
pub struct NodeNetwork(Option<Arc<Reads>>);

impl NodeNetwork {
    /// No `p2p_socket`: every read is [`P2P_ABSENT`].
    #[must_use]
    pub fn absent() -> Self {
        Self(None)
    }

    /// cl-p2p on `socket`, if its server runs as `uid`. Nothing connects until the first read.
    #[must_use]
    pub fn connect(socket: &Path, uid: u32) -> Self {
        let connector = PeerCheckedConnector::new(socket, uid);
        // The authority routes nothing: the connector picks the socket.
        let channel =
            Endpoint::from_static("http://localhost").connect_with_connector_lazy(connector);
        let client = NetworkServiceClient::new(channel).max_decoding_message_size(DECODE_LIMIT);
        let peers = client.clone();
        Self::calling(
            move || {
                let mut client = client.clone();
                async move {
                    let answer = client.get_node_identity(pb::GetNodeIdentityRequest {});
                    Ok(answer.await?.into_inner())
                }
            },
            move || {
                let mut client = peers.clone();
                async move {
                    let answer = client.list_node_peers(pb::ListNodePeersRequest {});
                    Ok(answer.await?.into_inner())
                }
            },
        )
    }

    /// The data of these two calls, checked.
    pub(crate) fn calling<I, P>(
        identity: impl Fn() -> I + Send + Sync + 'static,
        peers: impl Fn() -> P + Send + Sync + 'static,
    ) -> Self
    where
        I: Future<Output = Result<pb::GetNodeIdentityResponse, tonic::Status>> + Send + 'static,
        P: Future<Output = Result<pb::ListNodePeersResponse, tonic::Status>> + Send + 'static,
    {
        Self(Some(Arc::new(Reads {
            identity: Shared::new("GetNodeIdentity", move || {
                checked(identity(), Identity::read)
            }),
            peers: Shared::new("ListNodePeers", move || checked(peers(), read_peers)),
        })))
    }

    /// The node's identity.
    ///
    /// # Errors
    ///
    /// cl-p2p is absent, does not answer in time, has no identity yet, or breaks the contract.
    pub async fn identity(&self) -> Result<Arc<Identity>, Unavailable> {
        self.0.as_ref().ok_or(P2P_ABSENT)?.identity.get().await
    }

    /// The node's peers, at most [`MAX_PEERS`].
    ///
    /// # Errors
    ///
    /// cl-p2p is absent, does not answer in time, or breaks the contract.
    pub async fn peers(&self) -> Result<Arc<Vec<Peer>>, Unavailable> {
        self.0.as_ref().ok_or(P2P_ABSENT)?.peers.get().await
    }
}

/// `answer`, read with `read`. The error is for the log.
async fn checked<W, T>(
    answer: impl Future<Output = Result<W, tonic::Status>>,
    read: fn(W) -> Result<T, Breach>,
) -> Result<T, String> {
    let wire = answer.await.map_err(|status| status.to_string())?;
    read(wire).map_err(|breach| breach.to_string())
}

#[cfg(test)]
mod tests;
