//! `ethswarm.discv5.v1.DiscoveryService`, served to cl-p2p from the running discv5
//! ([`DiscoveryServer`]).
//!
//! - **`WatchPeers`**: our hello, then one `PeerCandidate` per record of the routing table that
//!   passes the filter now ([`PeerSource::table_records`]), then one per record that discv5
//!   reports from then on ([`PeerFeed`]). A watcher that falls behind the feed loses the oldest
//!   candidates (and the next lookup finds them again), so no watcher can hold discv5 back. The
//!   stream ends with `UNAVAILABLE` when cl-discv5 stops, so it does not hold the drain.
//! - **`FindPeers`**: our hello, then one `PeerCandidate` per peer that serves a wanted
//!   attestation subnet, sync-committee subnet or custody column ([`crate::subnet_query`]), at
//!   most the request's `target`, then the end of the stream. A malformed request is refused
//!   before any frame (`INVALID_ARGUMENT`; another fork digest `FAILED_PRECONDITION`), as is one
//!   past [`MAX_PENDING_REQUESTS`](crate::subnet_query::MAX_PENDING_REQUESTS)
//!   (`RESOURCE_EXHAUSTED`); a failed lookup ends the stream with `UNAVAILABLE`, and a request
//!   that got no peers in its `grpc-timeout`, or in [`MAX_REQUEST_TIME`], with
//!   `DEADLINE_EXCEEDED`.
//! - **`GetLocalEnr`**: the local record as it is now, in its `enr:` text form.
//! - **`UpdateEnr`**: sets `attnets` and `cgc` of the local record, the attestation subnets and the
//!   custody group count that cl-p2p has in its MetaData, and answers with the record. The same values
//!   again change nothing, and a `cgc` of 0 (not given) leaves the count. A request with another field
//!   set, with `attnets` not of 8 bytes, or with a `cgc` that is not 4 to 128 is `INVALID_ARGUMENT` and
//!   changes nothing: this process keeps the other fields itself.
//! - **`SetBannedNodes`**: the nodes that cl-p2p bans now, in place of the ones before. More than
//!   [`MAX_BANNED_NODES`], a node ID not of 32 bytes or a ban of no time or of more than
//!   [`MAX_BAN`] is `INVALID_ARGUMENT` and changes nothing.
//!
//! A request of more than [`MAX_REQUEST_BYTES`] is refused before it is decoded (`OUT_OF_RANGE`).
//!
//! A candidate ([`candidate`]) carries the record, its libp2p peer ID ([`peer_id_text`]: the
//! identity multihash of the protobuf-encoded secp256k1 key, base58btc, as libp2p prints it),
//! its QUIC addresses (`/ip4|ip6/<addr>/udp/<port>/quic-v1`, from `quic` and `quic6`) and its
//! TCP addresses, QUIC first, its `cgc` and its `nfd`. A record with neither a QUIC nor a TCP
//! address cannot be dialled and is not sent.

use crate::enr::{quic4, quic6, CombinedPublicKey, Enr, EnrFields, NodeId};
use crate::service::{Discovery, ServiceError};
use crate::subnet_query::{Finder, SlotClock, SubnetQuery, Wanted, MAX_REQUEST_TIME, MAX_TARGET};
use consensus_types::das::{CUSTODY_REQUIREMENT, NUMBER_OF_CUSTODY_GROUPS};
use ethswarm_proto::discv5 as pb;
use ipc::frame::OutFrame;
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::Link;
use p2p_wire::enr::decode_attnets;
use p2p_wire::rpc::messages::ForkDigest;
use pb::discovery_service_server::{DiscoveryService, DiscoveryServiceServer};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataMap;
use tonic::{Request, Response, Status};

/// The candidates the feed holds for a slow watcher at most \[est\]: a few lookups' worth.
pub const FEED_CAPACITY: usize = 256;

/// The nodes of one `SetBannedNodes` at most (`discovery.proto`).
pub const MAX_BANNED_NODES: usize = 1024;

/// The most bytes of one request. The largest that the contract allows, a `SetBannedNodes` of
/// [`MAX_BANNED_NODES`], takes about 42 KB.
pub const MAX_REQUEST_BYTES: usize = 64 << 10;

/// The longest ban that `SetBannedNodes` takes (`discovery.proto`).
pub const MAX_BAN: Duration = Duration::from_secs(86_400);

/// What the server reads from discv5.
pub trait PeerSource: Send + Sync + 'static {
    /// The local record now.
    fn local_enr(&self) -> Enr;
    /// The routing table's records that pass the filter now.
    fn table_records(&self) -> Vec<Enr>;
    /// Our fork digest now.
    fn fork_digest(&self) -> ForkDigest;
    /// Sets the attestation subnets of the local record (bit `i` is subnet `i`) and, if it is given, its
    /// custody group count, with one `seq` bump; whether it changed.
    ///
    /// # Errors
    ///
    /// The record refused them, and is as it was.
    fn set_attnets_and_cgc(&self, attnets: u64, cgc: Option<u64>) -> Result<bool, ServiceError>;
    /// Bans exactly `nodes`, each for the time given with it.
    fn set_banned(&self, nodes: &[(NodeId, Duration)]);
    /// Whether `node` is banned now.
    fn is_banned(&self, node: &NodeId) -> bool;
    /// A lookup for at most `max` records that pass the IP rules, have our exact `eth2` fork
    /// digest and that `wanted` matches.
    fn find_matching(
        &self,
        wanted: Wanted,
        max: usize,
    ) -> impl Future<Output = Result<Vec<Enr>, ServiceError>> + Send;
}

impl PeerSource for Discovery {
    fn local_enr(&self) -> Enr {
        Discovery::local_enr(self)
    }

    fn table_records(&self) -> Vec<Enr> {
        Discovery::table_records(self)
    }

    fn fork_digest(&self) -> ForkDigest {
        Discovery::fork_digest(self)
    }

    fn set_attnets_and_cgc(&self, attnets: u64, cgc: Option<u64>) -> Result<bool, ServiceError> {
        Discovery::set_attnets_and_cgc(self, attnets, cgc)
    }

    fn set_banned(&self, nodes: &[(NodeId, Duration)]) {
        Discovery::set_banned(self, nodes);
    }

    fn is_banned(&self, node: &NodeId) -> bool {
        Discovery::is_banned(self, node)
    }

    /// Towards a random node ID, as the periodic lookups.
    async fn find_matching(&self, wanted: Wanted, max: usize) -> Result<Vec<Enr>, ServiceError> {
        let wanted = move |enr: &Enr| wanted.matches(enr);
        self.find_peers_matching(NodeId::random(), wanted, max)
            .await
    }
}

/// The records discv5 reports, to every watcher.
#[derive(Debug, Clone)]
pub struct PeerFeed(broadcast::Sender<Enr>);

impl Default for PeerFeed {
    fn default() -> Self {
        Self(broadcast::channel(FEED_CAPACITY).0)
    }
}

impl PeerFeed {
    /// Hands `enr` to every watcher now; nothing waits for them.
    pub fn send(&self, enr: Enr) {
        let _ = self.0.send(enr);
    }

    fn subscribe(&self) -> broadcast::Receiver<Enr> {
        self.0.subscribe()
    }
}

/// The libp2p peer ID of a secp256k1 record, as libp2p prints it; `None` for another key type.
#[must_use]
pub fn peer_id_text(enr: &Enr) -> Option<String> {
    use enr::EnrPublicKey as _;
    let CombinedPublicKey::Secp256k1(_) = enr.public_key() else {
        return None;
    };
    let raw = enr.public_key().encode();
    let compressed: &[u8] = raw.as_ref();
    // libp2p's protobuf PublicKey { Type = Secp256k1 (2), Data = the 33-byte point }.
    let mut key = vec![0x08, 0x02, 0x12, u8::try_from(compressed.len()).ok()?];
    key.extend_from_slice(compressed);
    // The identity multihash (code 0x00), as for every key of at most 42 bytes.
    let mut multihash = vec![0x00, u8::try_from(key.len()).ok()?];
    multihash.extend_from_slice(&key);
    Some(base58btc(&multihash))
}

/// The Bitcoin base58 alphabet.
const BASE58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// `bytes` in base58btc.
fn base58btc(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    // Little-endian base58 digits.
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &byte in bytes {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|&d| char::from(BASE58[usize::from(d)])),
    );
    out
}

/// The candidate of `enr` (see the module docs); `None` without a secp256k1 key or a dialable
/// QUIC or TCP address. QUIC addresses come first: cl-p2p dials that one before TCP.
#[must_use]
pub fn candidate(enr: &Enr) -> Option<pb::PeerCandidate> {
    let peer_id = peer_id_text(enr)?;
    let mut multiaddrs = Vec::new();
    if let Some(ip) = enr.ip4() {
        if let Some(port) = quic4(enr) {
            multiaddrs.push(format!("/ip4/{ip}/udp/{port}/quic-v1"));
        }
        if let Some(port) = enr.tcp4() {
            multiaddrs.push(format!("/ip4/{ip}/tcp/{port}"));
        }
    }
    if let Some(ip) = enr.ip6() {
        if let Some(port) = quic6(enr) {
            multiaddrs.push(format!("/ip6/{ip}/udp/{port}/quic-v1"));
        }
        if let Some(port) = enr.tcp6() {
            multiaddrs.push(format!("/ip6/{ip}/tcp/{port}"));
        }
    }
    if multiaddrs.is_empty() {
        return None;
    }
    let fields = EnrFields::read(enr).ok();
    Some(pb::PeerCandidate {
        enr: Some(pb::Enr {
            text: enr.to_base64(),
        }),
        peer_id,
        multiaddrs,
        custody_group_count: fields.as_ref().and_then(|f| f.cgc).unwrap_or(0),
        next_fork_digest: fields
            .and_then(|f| f.nfd)
            .map(|d| d.to_vec())
            .unwrap_or_default(),
    })
}

/// `DiscoveryService` over a [`PeerSource`] and its [`PeerFeed`] (see the module docs).
pub struct DiscoveryServer<S> {
    link: Link,
    source: Arc<S>,
    feed: PeerFeed,
    stop: watch::Receiver<bool>,
    finder: Arc<Finder>,
}

impl<S> Clone for DiscoveryServer<S> {
    fn clone(&self) -> Self {
        Self {
            link: self.link.clone(),
            source: Arc::clone(&self.source),
            feed: self.feed.clone(),
            stop: self.stop.clone(),
            finder: Arc::clone(&self.finder),
        }
    }
}

impl<S: PeerSource> DiscoveryServer<S> {
    /// A server of `source` and `feed`, holding every stream to `link`; its streams end when
    /// `stop` turns true or its sender goes. `FindPeers` caches by the slot `slots` reads.
    #[must_use]
    pub fn new(
        link: Link,
        source: Arc<S>,
        feed: PeerFeed,
        stop: watch::Receiver<bool>,
        slots: SlotClock,
    ) -> Self {
        Self {
            link,
            source,
            feed,
            stop,
            finder: Arc::new(Finder::new(slots)),
        }
    }

    /// The tonic service, which refuses a request of more than [`MAX_REQUEST_BYTES`].
    #[must_use]
    pub fn into_service(self) -> DiscoveryServiceServer<Self> {
        DiscoveryServiceServer::new(self).max_decoding_message_size(MAX_REQUEST_BYTES)
    }
}

/// The status a `WatchPeers` or `FindPeers` stream ends with when cl-discv5 stops.
fn stopping() -> Status {
    Status::unavailable("cl-discv5 is stopping")
}

/// The deadline of a `FindPeers` call: its `grpc-timeout` from now, at most [`MAX_REQUEST_TIME`],
/// which is also that of a call without one.
fn deadline(metadata: &MetadataMap) -> Instant {
    let timeout = grpc_timeout(metadata).unwrap_or(MAX_REQUEST_TIME);
    Instant::now() + timeout.min(MAX_REQUEST_TIME)
}

/// The `grpc-timeout` of a call (gRPC over HTTP/2: 1 to 8 digits, then `H`, `M`, `S`, `m`, `u` or
/// `n`); none without one or for one that does not parse, as tonic's server reads it.
fn grpc_timeout(metadata: &MetadataMap) -> Option<Duration> {
    let text = metadata.get("grpc-timeout")?.to_str().ok()?;
    let (digits, unit) = text.split_at(text.len().checked_sub(1)?);
    if !(1..=8).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    match unit {
        "H" => Some(Duration::from_secs(n * 3600)),
        "M" => Some(Duration::from_secs(n * 60)),
        "S" => Some(Duration::from_secs(n)),
        "m" => Some(Duration::from_millis(n)),
        "u" => Some(Duration::from_micros(n)),
        "n" => Some(Duration::from_nanos(n)),
        _ => None,
    }
}

/// The subnets of an `UpdateEnr` request, and its custody group count if it has one (see the module
/// docs).
fn update_of(request: &pb::UpdateEnrRequest) -> Result<(u64, Option<u64>), Status> {
    let known = pb::UpdateEnrRequest {
        attnets: request.attnets.clone(),
        cgc: request.cgc,
        ..Default::default()
    };
    if *request != known {
        return Err(Status::invalid_argument(
            "cl-discv5 takes attnets and cgc only: it keeps the other fields of its record itself",
        ));
    }
    let cgc = (request.cgc != 0).then_some(request.cgc);
    if cgc.is_some_and(|cgc| !(CUSTODY_REQUIREMENT..=NUMBER_OF_CUSTODY_GROUPS).contains(&cgc)) {
        return Err(Status::invalid_argument("cgc: want 4 to 128"));
    }
    let attnets = decode_attnets(&request.attnets);
    let attnets = attnets.map_err(|e| Status::invalid_argument(e.to_string()))?;
    Ok((attnets, cgc))
}

/// The nodes of a `SetBannedNodes` request, checked (see the module docs).
fn banned_nodes(request: &pb::SetBannedNodesRequest) -> Result<Vec<(NodeId, Duration)>, Status> {
    if request.nodes.len() > MAX_BANNED_NODES {
        return Err(Status::invalid_argument(format!(
            "{} nodes, at most {MAX_BANNED_NODES}",
            request.nodes.len()
        )));
    }
    let node = |node: &pb::BannedNode| {
        let id = <[u8; 32]>::try_from(&node.node_id[..])
            .map_err(|_| Status::invalid_argument("a node_id is 32 bytes"))?;
        let left = Duration::from_millis(node.remaining_ms);
        if left.is_zero() || left > MAX_BAN {
            return Err(Status::invalid_argument("remaining_ms: want 1 to 86400000"));
        }
        Ok((NodeId::new(&id), left))
    };
    request.nodes.iter().map(node).collect()
}

/// Until `stop` turns true or its sender goes.
async fn stopped(mut stop: watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

#[tonic::async_trait]
impl<S: PeerSource> DiscoveryService for DiscoveryServer<S> {
    type WatchPeersStream = StubStream<pb::WatchPeersResponse>;

    async fn watch_peers(
        &self,
        request: Request<pb::WatchPeersRequest>,
    ) -> Result<Response<Self::WatchPeersStream>, Status> {
        self.link
            .accept_hello_field(request.get_ref().hello.as_ref())
            .map_err(|e| e.to_status())?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        // Subscribed before the snapshot, so no record falls between the two.
        let mut feed = self.feed.subscribe();
        let source = Arc::clone(&self.source);
        let table = source.table_records();
        let mut stop = self.stop.clone();
        let (tx, rx) = mpsc::channel(16);
        ipc::spawn_in_span(async move {
            let body =
                |c| pb::WatchPeersResponse::body(pb::WatchPeersResponseBody { candidate: Some(c) });
            if tx
                .send(Ok(pb::WatchPeersResponse::hello(ours)))
                .await
                .is_err()
            {
                return;
            }
            // A node can be banned after the table or the feed gave its record.
            let candidate =
                |enr: &Enr| candidate(enr).filter(|_| !source.is_banned(&enr.node_id()));
            for c in table.iter().filter_map(candidate) {
                if tx.send(Ok(body(c))).await.is_err() {
                    return;
                }
            }
            loop {
                if *stop.borrow_and_update() {
                    let _ = tx.send(Err(stopping())).await;
                    return;
                }
                tokio::select! {
                    next = feed.recv() => match next {
                        Ok(enr) => {
                            if let Some(c) = candidate(&enr) {
                                if tx.send(Ok(body(c))).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(lost)) => {
                            tracing::debug!(lost, "a slow peer watcher lost candidates");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            let _ = tx.send(Err(stopping())).await;
                            return;
                        }
                    },
                    changed = stop.changed() => if changed.is_err() {
                        let _ = tx.send(Err(stopping())).await;
                        return;
                    },
                    () = tx.closed() => return,
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    type FindPeersStream = StubStream<pb::FindPeersResponse>;

    async fn find_peers(
        &self,
        request: Request<pb::FindPeersRequest>,
    ) -> Result<Response<Self::FindPeersStream>, Status> {
        let deadline = deadline(request.metadata());
        let request = request.into_inner();
        self.link
            .accept_hello_field(request.hello.as_ref())
            .map_err(|e| e.to_status())?;
        let digest = self.source.fork_digest();
        let (query, target) = SubnetQuery::parse(&request, digest)?;
        let (_, ours) = stream_hello(&self.link.local()).map_err(|e| e.to_status())?;
        let place = self.finder.admit()?;
        let (source, finder) = (Arc::clone(&self.source), Arc::clone(&self.finder));
        let stop = self.stop.clone();
        // Our hello and the whole answer fit, so a client that does not read holds no place.
        let (tx, rx) = mpsc::channel(1 + MAX_TARGET);
        // The wait for a lookup runs after our hello, in the stream: tonic's own `grpc-timeout`
        // covers the handler only, and would end the call `CANCELLED`.
        ipc::spawn_in_span(async move {
            let _place = place;
            if tx
                .send(Ok(pb::FindPeersResponse::hello(ours)))
                .await
                .is_err()
            {
                return;
            }
            let asked = Arc::clone(&source);
            let lookup =
                |wanted: Wanted| async move { asked.find_matching(wanted, MAX_TARGET).await };
            let found = tokio::select! {
                biased;
                () = stopped(stop) => Err(stopping()),
                found = finder.find(query, digest, deadline, lookup) => found.map_err(Status::from),
                () = tx.closed() => return,
            };
            match found {
                Ok(found) => {
                    // The peers can be cached from before a ban.
                    let found = found.iter().filter(|e| !source.is_banned(&e.node_id()));
                    for c in found.filter_map(candidate).take(target) {
                        let body = pb::FindPeersResponseBody { candidate: Some(c) };
                        if tx
                            .send(Ok(pb::FindPeersResponse::body(body)))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                Err(status) => {
                    let _ = tx.send(Err(status)).await;
                }
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn update_enr(
        &self,
        request: Request<pb::UpdateEnrRequest>,
    ) -> Result<Response<pb::UpdateEnrResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let (attnets, cgc) = update_of(request.get_ref())?;
        let refused = |e: ServiceError| Status::internal(e.to_string());
        let changed = self.source.set_attnets_and_cgc(attnets, cgc);
        let changed = changed.map_err(refused)?;
        let enr = self.source.local_enr();
        if changed {
            tracing::info!(attnets = %format_args!("{attnets:#018x}"), cgc, seq = enr.seq(),
                enr = %enr.to_base64(), "our record has new attestation subnets or a new cgc");
        }
        Ok(Response::new(pb::UpdateEnrResponse {
            enr: Some(pb::Enr {
                text: enr.to_base64(),
            }),
        }))
    }

    async fn set_banned_nodes(
        &self,
        request: Request<pb::SetBannedNodesRequest>,
    ) -> Result<Response<pb::SetBannedNodesResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        let nodes = banned_nodes(request.get_ref())?;
        self.source.set_banned(&nodes);
        tracing::debug!(nodes = nodes.len(), "cl-p2p's bans");
        Ok(Response::new(pb::SetBannedNodesResponse {}))
    }

    async fn get_local_enr(
        &self,
        _: Request<pb::GetLocalEnrRequest>,
    ) -> Result<Response<pb::GetLocalEnrResponse>, Status> {
        self.link.check_unary(&[]).map_err(|e| e.to_status())?;
        Ok(Response::new(pb::GetLocalEnrResponse {
            enr: Some(pb::Enr {
                text: self.source.local_enr().to_base64(),
            }),
        }))
    }
}

#[cfg(test)]
mod tests;
