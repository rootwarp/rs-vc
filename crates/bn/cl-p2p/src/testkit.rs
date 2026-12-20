//! Test fixtures (feature `testkit`): the probe's req/resp behaviour over fixed sources
//! ([`control`]), and a loopback libp2p peer that answers Status v2 and, if asked to, MetaData
//! v3, Ping v1, BeaconBlocksByRange v2, DataColumnSidecarsByRoot v1 and BeaconBlocksByRoot v2.
//!
//! [`StatusPeer`] listens on an ephemeral 127.0.0.1 TCP port with TCP + Noise + yamux, serves
//! `/eth2/beacon_chain/req/status/2/ssz_snappy` (inbound), given a [`MetaDataResponder`]
//! `/eth2/beacon_chain/req/metadata/3/ssz_snappy`, given a [`PingResponder`]
//! `/eth2/beacon_chain/req/ping/1/ssz_snappy`, given a [`BlocksResponder`]
//! `/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy`, given a [`ColumnsResponder`]
//! `/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy`, given a
//! [`BlockRootsResponder`] `/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy`, and, given an
//! envelope responder, `/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy`.
//! It answers each request with whatever its responder returns. Nothing here leaves the host.
//!
//! [`serve`] answers the raw bytes of one request over a fixture chain, with no connection.

pub mod serve;

use crate::behaviour::ReqRespSlot;
use crate::m2a_session::PinnedPeer;
use crate::rpc::codec::Deadlines;
use crate::rpc::inbound::{ControlConfig, SharedMetaData, SharedStatus};
use crate::rpc::metrics::RpcMetrics;
use crate::service::record::EnrValues;
use ethswarm_proto::discv5 as dpb;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use ipc::stub::StubStream;
use libp2p::identity::Keypair;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{noise, tcp, yamux, Multiaddr, PeerId, SwarmBuilder};
use p2p_wire::rpc::codec::{decode_request, encode_error_chunk, encode_success_chunk};
use p2p_wire::rpc::messages::{
    BlocksByRangeV2Request, BlocksByRootV2Request, DataColumnsByRangeV1Request,
    DataColumnsByRootV1Request, EnvelopesByRangeV1Request, ForkDigest, MetaDataV3, Ping, StatusV2,
};
use p2p_wire::rpc::protocols::{Protocol, Request, ResultCode};
use prometheus_client::registry::Registry;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tonic::{Response, Status};

/// A record made by an independent encoder (Python, not [`crate::enr_text`]): eth2 with digest
/// 0x669e6c11 (the pinned Sepolia Gloas digest), next version 0x90000076, next epoch
/// FAR_FUTURE_EPOCH, plus attnets, id, ip, secp256k1, syncnets, tcp and udp.
pub const ENR_GLOAS: &str = "enr:-Ly4QBEREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREFh2F0dG5ldHOI__________-EZXRoMpBmnmwRkAAAdv__________gmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQIBAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIIhzeW5jbmV0cw-DdGNwgiMog3VkcIIjKA";
/// The same record with digest 0x74d01459 (the second Sepolia BPO digest).
pub const ENR_BPO2: &str = "enr:-Ly4QBEREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREFh2F0dG5ldHOI__________-EZXRoMpB00BRZkAAAdv__________gmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQIBAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIIhzeW5jbmV0cw-DdGNwgiMog3VkcIIjKA";

/// The textual form (`enr:` and unpadded URL-safe base64) of a node record with `pairs`, which
/// the caller gives in key order, after a dummy signature and seq 1: what [`crate::enr_text`]
/// reads. The signature is not valid, so only a reader that does not verify it accepts it.
#[must_use]
pub fn record_text(pairs: &[(&[u8], &[u8])]) -> String {
    fn header(short: u8, len: usize) -> Vec<u8> {
        if len < 56 {
            // A short item: one byte, as `len` < 56 fits.
            vec![short + len as u8]
        } else {
            let be = len.to_be_bytes();
            let first = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
            let mut out = vec![short + 55 + (be.len() - first) as u8];
            out.extend_from_slice(&be[first..]);
            out
        }
    }
    fn string(bytes: &[u8]) -> Vec<u8> {
        match bytes {
            [b] if *b < 0x80 => vec![*b],
            _ => [header(0x80, bytes.len()), bytes.to_vec()].concat(),
        }
    }
    let mut payload = [string(&[0x11; 64]), string(&[1])].concat();
    for (key, value) in pairs {
        payload.extend(string(key));
        payload.extend(string(value));
    }
    let raw = [header(0xc0, payload.len()), payload].concat();
    format!("enr:{}", data_encoding::BASE64URL_NOPAD.encode(&raw))
}

/// The custody group count [`control`] advertises.
pub const FIXTURE_CGC: u64 = 4;

/// The name of the OS user the tests run as: the `run_as` a test gives the `m2a-session`
/// binary, so its pre-flight takes the test's own effective UID. `None`, with the reason printed
/// to stderr for `test`, if there is no such name ([`session_user_name`]): the caller skips.
pub fn os_user_name(test: &str) -> Option<String> {
    let out = std::process::Command::new("id").arg("-un").output().ok();
    let name = out
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok());
    let euid = rustix::process::geteuid().as_raw();
    match session_user_name(name.as_deref(), crate::m2a_session::os_user::uid_of, euid) {
        Ok(name) => Some(name),
        Err(why) => {
            eprintln!("{test}: skipped: {why}");
            None
        }
    }
}

/// The session user of a test from the output of `id -un`: a portable name
/// ([`crate::m2a_session::os_user::is_valid_name`]) whose passwd entry (`uid_of`) is `euid`.
///
/// # Errors
///
/// Why there is none: no output (`id -un` failed, as under `docker --user <uid>` with no
/// passwd entry), a name that is not portable, or one with no entry or another UID.
pub fn session_user_name(
    id_un: Option<&str>,
    uid_of: fn(&str) -> Result<u32, crate::m2a_session::os_user::UserError>,
    euid: u32,
) -> Result<String, String> {
    let Some(name) = id_un.map(str::trim) else {
        return Err("`id -un` failed: the effective UID has no passwd entry".into());
    };
    if !crate::m2a_session::os_user::is_valid_name(name) {
        return Err(format!("the user name {name:?} is not portable"));
    }
    match uid_of(name) {
        Ok(uid) if uid == euid => Ok(name.to_owned()),
        Ok(uid) => Err(format!(
            "the user {name:?} is UID {uid}, not the effective UID {euid}"
        )),
        Err(_) => Err(format!("the user {name:?} has no passwd entry")),
    }
}

/// Where a test puts an m2a-session config: a root-owned, sticky temp directory reached
/// with no symlink (`/private/tmp` on macOS, whose `/tmp` and `/var` are symlinks; `/tmp`
/// elsewhere), so the session's config check takes every directory above the test's own.
pub fn config_root() -> std::path::PathBuf {
    let private = std::path::Path::new("/private/tmp");
    match std::fs::symlink_metadata(private) {
        Ok(meta) if meta.is_dir() => private.to_path_buf(),
        _ => std::path::PathBuf::from("/tmp"),
    }
}

/// A directory made read-only (0555) for as long as this lives, then 0700 again (so its temp
/// directory can be removed): a test that runs as the directory's owner needs it so, because
/// the session refuses a config in a directory its own user can write.
pub struct Sealed(std::path::PathBuf);

impl Sealed {
    /// Makes `dir` read-only.
    ///
    /// # Panics
    ///
    /// If its mode cannot be set.
    pub fn new(dir: &std::path::Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).expect("chmod 0555");
        Self(dir.to_path_buf())
    }
}

impl Drop for Sealed {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// MetaData with `seq_number` and `custody_group_count`, no subnets: what the probe advertises.
pub fn local_metadata(seq_number: u64, custody_group_count: u64) -> MetaDataV3 {
    MetaDataV3 {
        seq_number,
        attnets: Default::default(),
        syncnets: Default::default(),
        custody_group_count,
    }
}

/// A config with Status `status` (and MetaData `seq_number` 1, `custody_group_count`
/// [`FIXTURE_CGC`]), its context bytes from `p2p_wire::testkit::column_context_table`, and no
/// column store.
pub fn control_config(status: Option<StatusV2>) -> ControlConfig {
    ControlConfig {
        status: Arc::new(SharedStatus::new(status)),
        metadata: Arc::new(SharedMetaData::new(local_metadata(1, FIXTURE_CGC))),
        contexts: Arc::new(p2p_wire::testkit::column_context_table()),
        deadlines: Deadlines::default(),
        limits: crate::rpc::limits::RpcLimits::default(),
        ping_interval: crate::rpc::inbound::PING_INTERVAL,
        columns: None,
    }
}

/// The probe's req/resp behaviour answering with `cfg`, its metrics registered in `registry`.
pub fn control(registry: &mut Registry, cfg: ControlConfig) -> (ReqRespSlot, RpcMetrics) {
    let metrics = RpcMetrics::register(registry);
    (ReqRespSlot::new(cfg, metrics.clone()), metrics)
}

/// What the peer answers one Status request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusReply {
    /// A success chunk with this Status.
    Status(StatusV2),
    /// An error chunk.
    Error(ResultCode, Vec<u8>),
}

/// Answers the `n`th (0-based) Status request, given the request.
pub type Responder = Box<dyn Fn(&StatusV2, usize) -> StatusReply + Send + Sync>;

/// What the peer answers one MetaData request with.
#[derive(Debug, Clone, PartialEq, Eq)]
// `MetaData`'s inline bitvectors make it the largest variant, as in `p2p_wire`'s `Response`; a
// test fixture, not worth a box.
#[allow(clippy::large_enum_variant)]
pub enum MetaDataReply {
    /// A success chunk with this MetaData.
    MetaData(MetaDataV3),
    /// One success chunk per entry: more than one breaks the single-response rule.
    Chunks(Vec<MetaDataV3>),
    /// An error chunk.
    Error(ResultCode, Vec<u8>),
}

/// Answers the `n`th (0-based) MetaData request.
pub type MetaDataResponder = Box<dyn Fn(usize) -> MetaDataReply + Send + Sync>;

/// What the peer answers one Ping request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PingReply {
    /// A success chunk with this `seq_number`.
    Ping(u64),
    /// A success chunk with these SSZ bytes, whatever their length (a Ping is 8).
    Ssz(Vec<u8>),
    /// One success chunk per entry: more than one breaks the single-response rule.
    Chunks(Vec<u64>),
    /// An error chunk.
    Error(ResultCode, Vec<u8>),
}

/// Answers the `n`th (0-based) Ping request, given the requester's `seq_number`.
pub type PingResponder = Box<dyn Fn(u64, usize) -> PingReply + Send + Sync>;

/// What the peer answers one BlocksByRange or DataColumnSidecarsByRoot request with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlocksReply {
    /// One success chunk per entry: its context bytes, then the SSZ of a `SignedBeaconBlock` or
    /// a `DataColumnSidecar`.
    Blocks(Vec<(ForkDigest, Vec<u8>)>),
    /// These bytes on the wire.
    Wire(Vec<u8>),
    /// An error chunk.
    Error(ResultCode, Vec<u8>),
    /// Never answered. The request stays open until the peer is dropped.
    Hang,
}

/// Answers the `n`th (0-based) BlocksByRange request, given the request.
pub type BlocksResponder = Box<dyn Fn(&BlocksByRangeV2Request, usize) -> BlocksReply + Send + Sync>;

/// Answers the `n`th (0-based) DataColumnSidecarsByRoot request, given the request; `None`
/// leaves it open and never answers.
pub type ColumnsResponder =
    Box<dyn Fn(&DataColumnsByRootV1Request, usize) -> Option<BlocksReply> + Send + Sync>;

/// Answers the `n`th (0-based) BeaconBlocksByRoot request, given the request; `None` leaves it
/// open and never answers.
pub type BlockRootsResponder =
    Box<dyn Fn(&BlocksByRootV2Request, usize) -> Option<BlocksReply> + Send + Sync>;

/// The envelope listener and the disconnect count of [`StatusPeer::spawn_with_envelopes`].
pub struct EnvelopeSpawn {
    /// ExecutionPayloadEnvelopesByRoot v1, when the fixture should listen for it.
    pub answer: Option<BlockRootsResponder>,
    /// Close every connection after this many answers.
    pub disconnect_after: Option<usize>,
}

/// Answers the `n`th (0-based) ExecutionPayloadEnvelopesByRange request.
pub type EnvelopeRangeResponder =
    Box<dyn Fn(&EnvelopesByRangeV1Request, usize) -> Option<BlocksReply> + Send + Sync>;

/// The envelope-range listener of [`StatusPeer::spawn_with_envelope_range`].
pub struct EnvelopeRangeSpawn {
    /// ExecutionPayloadEnvelopesByRange v1, when the fixture should listen for it.
    pub answer: Option<EnvelopeRangeResponder>,
}

/// Answers the `n`th (0-based) DataColumnSidecarsByRange request.
pub type ColumnRangeResponder =
    Box<dyn Fn(&DataColumnsByRangeV1Request, usize) -> Option<BlocksReply> + Send + Sync>;

/// The column-range listener of [`StatusPeer::spawn_with_column_range`].
pub struct ColumnRangeSpawn {
    /// DataColumnSidecarsByRange v1, when the fixture should listen for it.
    pub answer: Option<ColumnRangeResponder>,
}

/// One answer of the fixture, by protocol.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // see `MetaDataReply`
enum Reply {
    Status(StatusReply),
    MetaData(MetaDataReply),
    Ping(PingReply),
    Blocks(BlocksReply),
}

/// A protocol the fixture listens for. Envelopes have a codec of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spoken {
    /// One of the served req/resp ids.
    Spec(Protocol),
    /// `execution_payload_envelopes_by_root/1`.
    Envelopes,
    /// `execution_payload_envelopes_by_range/1`.
    EnvelopeRange,
}

impl AsRef<str> for Spoken {
    fn as_ref(&self) -> &str {
        match self {
            Self::Spec(protocol) => protocol.id(),
            Self::Envelopes => Protocol::EnvelopesByRootV1.id(),
            Self::EnvelopeRange => Protocol::EnvelopesByRangeV1.id(),
        }
    }
}

/// A request the fixture decoded.
enum Incoming {
    /// A request of a served protocol.
    Spec(Request),
    /// An envelope request, the same SSZ list as blocks by root.
    Envelopes(BlocksByRootV2Request),
    /// An envelope range request.
    EnvelopeRange(EnvelopesByRangeV1Request),
}

/// The responder side of the fixture's protocols.
#[derive(Clone, Default)]
struct ResponderCodec;

/// How long after its last answer a disconnecting peer closes the connection.
const DISCONNECT_DELAY: Duration = Duration::from_millis(100);

/// The largest request chunk read: a Status v2 is 84 bytes, framed well under this. A
/// MetaData request must be empty: the requester writes nothing and closes its write half, so
/// the read ends at once, and any byte makes `decode_request` fail.
/// A BeaconBlocksByRoot request names up to 128 roots (4,096 SSZ bytes) plus the snappy framing.
const MAX_REQUEST_BYTES: u64 = 8192;

/// The success chunk of `ssz`, or the error chunk.
fn chunk(ssz: Result<Vec<u8>, (ResultCode, Vec<u8>)>) -> io::Result<Vec<u8>> {
    match ssz {
        Ok(ssz) => encode_success_chunk(None, &ssz),
        Err((code, message)) => encode_error_chunk(code, &message),
    }
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

/// `MetaData` v3's SSZ: `seq_number`, `attnets` (8 bytes), `syncnets` (1 byte),
/// `custody_group_count`, all fixed-size, so the fields are concatenated.
fn metadata_ssz(m: &MetaDataV3) -> Vec<u8> {
    let mut out = m.seq_number.to_le_bytes().to_vec();
    out.extend_from_slice(m.attnets.as_slice());
    out.extend_from_slice(m.syncnets.as_slice());
    out.extend_from_slice(&m.custody_group_count.to_le_bytes());
    out
}

/// `Ping`'s SSZ: the `uint64`, little-endian.
fn ping_ssz(seq_number: u64) -> Vec<u8> {
    Request::Ping(Ping(seq_number))
        .ssz_body()
        .unwrap_or_default()
}

impl request_response::Codec for ResponderCodec {
    type Protocol = Spoken;
    type Request = Incoming;
    type Response = Reply;

    async fn read_request<T>(&mut self, protocol: &Spoken, io: &mut T) -> io::Result<Incoming>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut buf = Vec::new();
        io.take(MAX_REQUEST_BYTES).read_to_end(&mut buf).await?;
        let refuse = |error: &dyn std::fmt::Display| {
            io::Error::new(io::ErrorKind::InvalidData, error.to_string())
        };
        match protocol {
            Spoken::Spec(protocol) => decode_request(*protocol, &buf)
                .map(Incoming::Spec)
                .map_err(|error| refuse(&error)),
            Spoken::Envelopes => match decode_request(Protocol::BlocksByRootV2, &buf) {
                Ok(Request::BlocksByRoot(roots)) => Ok(Incoming::Envelopes(roots)),
                Ok(_) => Err(refuse(&"an envelope request that is not a root list")),
                Err(error) => Err(refuse(&error)),
            },
            Spoken::EnvelopeRange => match decode_request(Protocol::EnvelopesByRangeV1, &buf) {
                Ok(Request::EnvelopesByRange(range)) => Ok(Incoming::EnvelopeRange(range)),
                Ok(_) => Err(refuse(&"an envelope range request that is not a range")),
                Err(error) => Err(refuse(&error)),
            },
        }
    }

    async fn read_response<T>(&mut self, _: &Spoken, _: &mut T) -> io::Result<Reply>
    where
        T: AsyncRead + Unpin + Send,
    {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn write_request<T>(&mut self, _: &Spoken, _: &mut T, _: Incoming) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn write_response<T>(&mut self, _: &Spoken, io: &mut T, reply: Reply) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let bytes = match reply {
            Reply::Status(StatusReply::Status(s)) => {
                chunk(Ok(Request::Status(s).ssz_body().unwrap_or_default()))?
            }
            Reply::Status(StatusReply::Error(code, message))
            | Reply::MetaData(MetaDataReply::Error(code, message))
            | Reply::Ping(PingReply::Error(code, message))
            | Reply::Blocks(BlocksReply::Error(code, message)) => chunk(Err((code, message)))?,
            Reply::MetaData(MetaDataReply::MetaData(m)) => chunk(Ok(metadata_ssz(&m)))?,
            Reply::MetaData(MetaDataReply::Chunks(all)) => {
                let mut bytes = Vec::new();
                for m in &all {
                    bytes.extend(chunk(Ok(metadata_ssz(m)))?);
                }
                bytes
            }
            Reply::Ping(PingReply::Ping(seq)) => chunk(Ok(ping_ssz(seq)))?,
            Reply::Ping(PingReply::Ssz(ssz)) => chunk(Ok(ssz))?,
            Reply::Ping(PingReply::Chunks(all)) => {
                let mut bytes = Vec::new();
                for &seq in &all {
                    bytes.extend(chunk(Ok(ping_ssz(seq)))?);
                }
                bytes
            }
            Reply::Blocks(BlocksReply::Wire(bytes)) => bytes,
            Reply::Blocks(BlocksReply::Hang) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a hung blocks reply is not written",
                ))
            }
            Reply::Blocks(BlocksReply::Blocks(all)) => {
                let mut bytes = Vec::new();
                for (digest, ssz) in &all {
                    bytes.extend(
                        encode_success_chunk(Some(*digest), ssz)
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
                    );
                }
                bytes
            }
        };
        io.write_all(&bytes).await?;
        io.flush().await
    }
}

/// A loopback peer that answers Status v2 and, if given their responders, MetaData v3 and
/// Ping v1.
pub struct StatusPeer {
    /// Its peer ID.
    pub id: PeerId,
    /// `/ip4/127.0.0.1/tcp/<port>`, without `/p2p/`.
    pub addr: Multiaddr,
    requests: Arc<Mutex<Vec<StatusV2>>>,
    metadata_requests: Arc<AtomicU32>,
    pings: Arc<Mutex<Vec<u64>>>,
    blocks_requests: Arc<Mutex<Vec<BlocksByRangeV2Request>>>,
    columns_requests: Arc<Mutex<Vec<DataColumnsByRootV1Request>>>,
    block_root_requests: Arc<Mutex<Vec<BlocksByRootV2Request>>>,
    envelope_requests: Arc<Mutex<Vec<BlocksByRootV2Request>>>,
    envelope_range_requests: Arc<Mutex<Vec<EnvelopesByRangeV1Request>>>,
    column_range_requests: Arc<Mutex<Vec<DataColumnsByRangeV1Request>>>,
    connections: Arc<AtomicU32>,
}

impl StatusPeer {
    /// Starts a peer that serves Status only. After answering `disconnect_after` requests (if
    /// given), it closes every connection to the requester shortly after (100 ms).
    pub async fn spawn(respond: Responder, disconnect_after: Option<usize>) -> Self {
        Self::spawn_with_metadata(respond, None, disconnect_after).await
    }

    /// Starts the peer; it serves MetaData v3 too if `metadata` is given. `disconnect_after`
    /// counts the answers of both protocols.
    pub async fn spawn_with_metadata(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        disconnect_after: Option<usize>,
    ) -> Self {
        Self::spawn_with_ping(respond, metadata, None, disconnect_after).await
    }

    /// Starts the peer; it serves MetaData v3 if `metadata` is given and Ping v1 if `ping` is.
    /// `disconnect_after` counts the answers of every protocol.
    pub async fn spawn_with_ping(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        disconnect_after: Option<usize>,
    ) -> Self {
        Self::spawn_with_blocks(respond, metadata, ping, None, disconnect_after).await
    }

    /// Starts the peer; it serves MetaData v3, Ping v1 and BeaconBlocksByRange v2 for each
    /// responder given. `disconnect_after` counts the answers of every protocol.
    pub async fn spawn_with_blocks(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        blocks: Option<BlocksResponder>,
        disconnect_after: Option<usize>,
    ) -> Self {
        Self::spawn_with_columns(respond, metadata, ping, blocks, None, disconnect_after).await
    }

    /// [`Self::spawn_with_blocks`], and DataColumnSidecarsByRoot v1 if `columns` is given.
    pub async fn spawn_with_columns(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        blocks: Option<BlocksResponder>,
        columns: Option<ColumnsResponder>,
        disconnect_after: Option<usize>,
    ) -> Self {
        Self::spawn_with_block_roots(
            respond,
            metadata,
            ping,
            blocks,
            columns,
            None,
            disconnect_after,
        )
        .await
    }

    /// [`Self::spawn_with_columns`], and BeaconBlocksByRoot v2 if `block_roots` is given.
    pub async fn spawn_with_block_roots(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        blocks: Option<BlocksResponder>,
        columns: Option<ColumnsResponder>,
        block_roots: Option<BlockRootsResponder>,
        disconnect_after: Option<usize>,
    ) -> Self {
        Self::spawn_with_envelopes(
            respond,
            metadata,
            ping,
            blocks,
            columns,
            block_roots,
            EnvelopeSpawn {
                answer: None,
                disconnect_after,
            },
        )
        .await
    }

    /// [`Self::spawn_with_block_roots`], and ExecutionPayloadEnvelopesByRoot v1 when
    /// `tail.answer` is given. The fixture listens for that id. The probe does not.
    pub async fn spawn_with_envelopes(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        blocks: Option<BlocksResponder>,
        columns: Option<ColumnsResponder>,
        block_roots: Option<BlockRootsResponder>,
        tail: EnvelopeSpawn,
    ) -> Self {
        Self::spawn_with_both(
            respond,
            metadata,
            ping,
            blocks,
            columns,
            block_roots,
            (
                tail,
                EnvelopeRangeSpawn { answer: None },
                ColumnRangeSpawn { answer: None },
            ),
        )
        .await
    }

    /// A peer that answers Status, MetaData, Ping and DataColumnSidecarsByRange v1.
    pub async fn spawn_with_column_range(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        range: ColumnRangeSpawn,
    ) -> Self {
        Self::spawn_with_both(
            respond,
            metadata,
            ping,
            None,
            None,
            None,
            (
                EnvelopeSpawn {
                    answer: None,
                    disconnect_after: None,
                },
                EnvelopeRangeSpawn { answer: None },
                range,
            ),
        )
        .await
    }

    /// A peer that answers Status, MetaData, Ping and ExecutionPayloadEnvelopesByRange v1.
    pub async fn spawn_with_envelope_range(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        range: EnvelopeRangeSpawn,
    ) -> Self {
        Self::spawn_with_both(
            respond,
            metadata,
            ping,
            None,
            None,
            None,
            (
                EnvelopeSpawn {
                    answer: None,
                    disconnect_after: None,
                },
                range,
                ColumnRangeSpawn { answer: None },
            ),
        )
        .await
    }

    async fn spawn_with_both(
        respond: Responder,
        metadata: Option<MetaDataResponder>,
        ping: Option<PingResponder>,
        blocks: Option<BlocksResponder>,
        columns: Option<ColumnsResponder>,
        block_roots: Option<BlockRootsResponder>,
        listeners: (EnvelopeSpawn, EnvelopeRangeSpawn, ColumnRangeSpawn),
    ) -> Self {
        let (tail, range, columns_range) = listeners;
        let EnvelopeSpawn {
            answer: envelopes,
            disconnect_after,
        } = tail;
        let envelopes_range = range.answer;
        let columns_range = columns_range.answer;
        let requests = Arc::new(Mutex::new(Vec::new()));
        let metadata_requests = Arc::new(AtomicU32::new(0));
        let pings = Arc::new(Mutex::new(Vec::new()));
        let blocks_requests = Arc::new(Mutex::new(Vec::new()));
        let columns_requests = Arc::new(Mutex::new(Vec::new()));
        let block_root_requests = Arc::new(Mutex::new(Vec::new()));
        let envelope_requests = Arc::new(Mutex::new(Vec::new()));
        let envelope_range_requests = Arc::new(Mutex::new(Vec::new()));
        let column_range_requests = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicU32::new(0));
        let mut protocols = vec![(Spoken::Spec(Protocol::StatusV2), ProtocolSupport::Inbound)];
        if metadata.is_some() {
            protocols.push((Spoken::Spec(Protocol::MetaDataV3), ProtocolSupport::Inbound));
        }
        if ping.is_some() {
            protocols.push((Spoken::Spec(Protocol::PingV1), ProtocolSupport::Inbound));
        }
        if blocks.is_some() {
            protocols.push((
                Spoken::Spec(Protocol::BlocksByRangeV2),
                ProtocolSupport::Inbound,
            ));
        }
        if columns.is_some() {
            protocols.push((
                Spoken::Spec(Protocol::DataColumnsByRootV1),
                ProtocolSupport::Inbound,
            ));
        }
        if block_roots.is_some() {
            protocols.push((
                Spoken::Spec(Protocol::BlocksByRootV2),
                ProtocolSupport::Inbound,
            ));
        }
        if envelopes.is_some() {
            protocols.push((Spoken::Envelopes, ProtocolSupport::Inbound));
        }
        if envelopes_range.is_some() {
            protocols.push((Spoken::EnvelopeRange, ProtocolSupport::Inbound));
        }
        if columns_range.is_some() {
            protocols.push((
                Spoken::Spec(Protocol::DataColumnsByRangeV1),
                ProtocolSupport::Inbound,
            ));
        }
        let mut swarm = SwarmBuilder::with_existing_identity(Keypair::generate_secp256k1())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .expect("tcp transport")
            .with_behaviour(|_| {
                request_response::Behaviour::with_codec(
                    ResponderCodec,
                    protocols,
                    request_response::Config::default(),
                )
            })
            .expect("behaviour")
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        let id = *swarm.local_peer_id();
        swarm
            .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("multiaddr"))
            .expect("listen");
        let addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = swarm.select_next_some().await {
                break address;
            }
        };
        let seen = Arc::clone(&requests);
        let metadata_seen = Arc::clone(&metadata_requests);
        let pings_seen = Arc::clone(&pings);
        let blocks_seen = Arc::clone(&blocks_requests);
        let columns_seen = Arc::clone(&columns_requests);
        let roots_seen = Arc::clone(&block_root_requests);
        let envelopes_seen = Arc::clone(&envelope_requests);
        let envelope_range_seen = Arc::clone(&envelope_range_requests);
        let column_range_seen = Arc::clone(&column_range_requests);
        let established = Arc::clone(&connections);
        tokio::spawn(async move {
            let mut answered = 0usize;
            let mut unanswered = Vec::new();
            // The requester to drop, and when: a moment after the answer, so the answer is
            // read before the connection goes.
            let mut drop_at: Option<(tokio::time::Instant, PeerId)> = None;
            loop {
                let event = match drop_at {
                    Some((at, peer)) => tokio::select! {
                        event = swarm.select_next_some() => event,
                        () = tokio::time::sleep_until(at) => {
                            let _ = swarm.disconnect_peer_id(peer);
                            drop_at = None;
                            continue;
                        }
                    },
                    None => swarm.select_next_some().await,
                };
                match event {
                    SwarmEvent::ConnectionEstablished { .. } => {
                        established.fetch_add(1, Ordering::SeqCst);
                    }
                    SwarmEvent::Behaviour(request_response::Event::Message {
                        message:
                            request_response::Message::Request {
                                request, channel, ..
                            },
                        ..
                    }) => {
                        let reply = match (&request, &metadata, &ping) {
                            (Incoming::EnvelopeRange(asked), _, _) => {
                                let Some(answer) = &envelopes_range else {
                                    continue;
                                };
                                let n = {
                                    let mut seen =
                                        envelope_range_seen.lock().expect("not poisoned");
                                    seen.push(*asked);
                                    seen.len() - 1
                                };
                                let Some(reply) = answer(asked, n) else {
                                    unanswered.push(channel);
                                    continue;
                                };
                                Reply::Blocks(reply)
                            }
                            (Incoming::Envelopes(asked), _, _) => {
                                let Some(answer) = &envelopes else { continue };
                                let n = {
                                    let mut seen = envelopes_seen.lock().expect("not poisoned");
                                    seen.push(asked.clone());
                                    seen.len() - 1
                                };
                                let Some(reply) = answer(asked, n) else {
                                    unanswered.push(channel);
                                    continue;
                                };
                                Reply::Blocks(reply)
                            }
                            (Incoming::Spec(Request::BlocksByRange(range)), _, _) => {
                                let Some(answer) = &blocks else { continue };
                                let n = {
                                    let mut seen = blocks_seen.lock().expect("not poisoned");
                                    seen.push(*range);
                                    seen.len() - 1
                                };
                                match answer(range, n) {
                                    BlocksReply::Hang => {
                                        unanswered.push(channel);
                                        continue;
                                    }
                                    reply => Reply::Blocks(reply),
                                }
                            }
                            (Incoming::Spec(Request::DataColumnsByRange(asked)), _, _) => {
                                let Some(answer) = &columns_range else {
                                    continue;
                                };
                                let n = {
                                    let mut seen = column_range_seen.lock().expect("not poisoned");
                                    seen.push(asked.clone());
                                    seen.len() - 1
                                };
                                let Some(reply) = answer(asked, n) else {
                                    unanswered.push(channel);
                                    continue;
                                };
                                Reply::Blocks(reply)
                            }
                            (Incoming::Spec(Request::DataColumnsByRoot(asked)), _, _) => {
                                let Some(answer) = &columns else { continue };
                                let n = {
                                    let mut seen = columns_seen.lock().expect("not poisoned");
                                    seen.push(asked.clone());
                                    seen.len() - 1
                                };
                                let Some(reply) = answer(asked, n) else {
                                    unanswered.push(channel);
                                    continue;
                                };
                                Reply::Blocks(reply)
                            }
                            (Incoming::Spec(Request::BlocksByRoot(asked)), _, _) => {
                                let Some(answer) = &block_roots else { continue };
                                let n = {
                                    let mut seen = roots_seen.lock().expect("not poisoned");
                                    seen.push(asked.clone());
                                    seen.len() - 1
                                };
                                let Some(reply) = answer(asked, n) else {
                                    unanswered.push(channel);
                                    continue;
                                };
                                Reply::Blocks(reply)
                            }
                            (Incoming::Spec(Request::Status(status)), _, _) => {
                                let n = {
                                    let mut seen = seen.lock().expect("not poisoned");
                                    seen.push(status.clone());
                                    seen.len() - 1
                                };
                                Reply::Status(respond(status, n))
                            }
                            (Incoming::Spec(Request::MetaData), Some(answer), _) => {
                                let n = metadata_seen.fetch_add(1, Ordering::SeqCst);
                                Reply::MetaData(answer(n as usize))
                            }
                            (Incoming::Spec(Request::Ping(Ping(seq))), _, Some(answer)) => {
                                let n = {
                                    let mut seen = pings_seen.lock().expect("not poisoned");
                                    seen.push(*seq);
                                    seen.len() - 1
                                };
                                Reply::Ping(answer(*seq, n))
                            }
                            // Not offered, so never negotiated.
                            _ => continue,
                        };
                        let _ = swarm.behaviour_mut().send_response(channel, reply);
                    }
                    SwarmEvent::Behaviour(request_response::Event::ResponseSent {
                        peer, ..
                    }) => {
                        answered += 1;
                        if disconnect_after == Some(answered) {
                            drop_at = Some((tokio::time::Instant::now() + DISCONNECT_DELAY, peer));
                        }
                    }
                    _ => {}
                }
            }
        });
        Self {
            id,
            addr,
            requests,
            metadata_requests,
            pings,
            blocks_requests,
            columns_requests,
            block_root_requests,
            envelope_requests,
            envelope_range_requests,
            column_range_requests,
            connections,
        }
    }

    /// A peer that echoes the requester's fork digest in a fixed Status otherwise.
    pub async fn echoing(status: StatusV2) -> Self {
        Self::spawn(
            Box::new(move |req, _| {
                StatusReply::Status(StatusV2 {
                    fork_digest: req.fork_digest,
                    ..status.clone()
                })
            }),
            None,
        )
        .await
    }

    /// The peer pinned at its address.
    pub fn pinned(&self) -> PinnedPeer {
        PinnedPeer {
            peer_id: self.id,
            addr: self.addr.clone(),
        }
    }

    /// Every Status request received, in order.
    pub fn requests(&self) -> Vec<StatusV2> {
        self.requests.lock().expect("not poisoned").clone()
    }

    /// MetaData requests received; each was empty, or the peer would have refused it.
    pub fn metadata_requests(&self) -> u32 {
        self.metadata_requests.load(Ordering::SeqCst)
    }

    /// The `seq_number` of every Ping request received, in order.
    pub fn pings(&self) -> Vec<u64> {
        self.pings.lock().expect("not poisoned").clone()
    }

    /// Every BlocksByRange request received, in order.
    pub fn blocks_requests(&self) -> Vec<BlocksByRangeV2Request> {
        self.blocks_requests.lock().expect("not poisoned").clone()
    }

    /// Every DataColumnSidecarsByRoot request received, in order.
    pub fn columns_requests(&self) -> Vec<DataColumnsByRootV1Request> {
        self.columns_requests.lock().expect("not poisoned").clone()
    }

    /// Every ExecutionPayloadEnvelopesByRoot request received, in order.
    pub fn envelope_requests(&self) -> Vec<BlocksByRootV2Request> {
        self.envelope_requests.lock().expect("not poisoned").clone()
    }

    /// Every ExecutionPayloadEnvelopesByRange request received, in order.
    pub fn envelope_range_requests(&self) -> Vec<EnvelopesByRangeV1Request> {
        self.envelope_range_requests
            .lock()
            .expect("not poisoned")
            .clone()
    }

    /// Every DataColumnSidecarsByRange request received, in order.
    pub fn column_range_requests(&self) -> Vec<DataColumnsByRangeV1Request> {
        self.column_range_requests
            .lock()
            .expect("not poisoned")
            .clone()
    }

    /// Every BeaconBlocksByRoot request received, in order.
    pub fn block_root_requests(&self) -> Vec<BlocksByRootV2Request> {
        self.block_root_requests
            .lock()
            .expect("not poisoned")
            .clone()
    }

    /// Connections ever established to the peer.
    pub fn connections(&self) -> u32 {
        self.connections.load(Ordering::SeqCst)
    }

    /// [`Self::connections`] once it reaches `want`, or the last count read after
    /// `CONNECTION_WAIT`, for the caller to assert on.
    ///
    /// The peer counts a connection on its own task, when its swarm reports it established. The
    /// dialler can see the connection, finish and return before that, so a single read right
    /// after the dial can still miss it. The count only grows: one past `want` returns at once.
    /// A zero is not proven by waiting, so a test that expects none reads
    /// [`Self::connections`] once.
    pub async fn wait_connections(&self, want: u32) -> u32 {
        let deadline = std::time::Instant::now() + CONNECTION_WAIT;
        loop {
            let n = self.connections();
            if n >= want || std::time::Instant::now() >= deadline {
                return n;
            }
            tokio::time::sleep(CONNECTION_POLL).await;
        }
    }
}

/// How long [`StatusPeer::wait_connections`] waits for the peer to count a connection.
const CONNECTION_WAIT: Duration = Duration::from_secs(5);

/// How often [`StatusPeer::wait_connections`] reads the count.
const CONNECTION_POLL: Duration = Duration::from_millis(10);

/// The TCP port of [`refused_tcp_addr`]: tcpmux, which nothing serves.
pub const REFUSED_PORT: u16 = 1;

/// A TCP address on loopback `ip` that refuses every connection, for a test whose dial must be
/// refused.
///
/// A port bound and then released can be taken by another socket before the test dials it,
/// which then connects instead of being refused. [`REFUSED_PORT`] lies below every ephemeral
/// port range, so the system never hands it to a socket that binds port 0; it is dialed once
/// here, and the test fails at once if anything accepts there.
pub fn refused_tcp_addr(ip: std::net::IpAddr) -> std::net::SocketAddr {
    refused(std::net::SocketAddr::new(ip, REFUSED_PORT)).unwrap_or_else(|e| panic!("{e}"))
}

/// `addr` if a dial to it is refused; why not otherwise.
fn refused(addr: std::net::SocketAddr) -> Result<std::net::SocketAddr, String> {
    match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5)) {
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(addr),
        Err(e) => Err(format!(
            "a dial to {addr} must be refused, it failed with: {e}"
        )),
        Ok(_) => Err(format!("a dial to {addr} must be refused, it connected")),
    }
}

/// cl-discv5 as cl-p2p uses it: the values it takes from `UpdateEnr` (which answers with its last
/// record), the bans it takes from `SetBannedNodes`, and a `WatchPeers` stream that sends its hello
/// and fails. `FindPeers` is a stub.
#[derive(Debug, Clone)]
pub struct FakeDiscovery {
    link: ipc::Link,
    records: Vec<String>,
    /// The values of the last `UpdateEnr`.
    told: tokio::sync::watch::Sender<Option<EnrValues>>,
    /// The nodes of the last `SetBannedNodes`.
    banned: tokio::sync::watch::Sender<Vec<dpb::BannedNode>>,
}

impl FakeDiscovery {
    /// One whose record is the last of `records`, and that holds its streams to `link`.
    pub fn new(link: ipc::Link, records: Vec<String>) -> Self {
        Self {
            link,
            records,
            told: tokio::sync::watch::Sender::new(None),
            banned: tokio::sync::watch::Sender::new(Vec::new()),
        }
    }

    /// Serves on `socket` until the task is aborted.
    pub fn serve(&self, socket: &std::path::Path) -> tokio::task::JoinHandle<()> {
        let listener = tokio::net::UnixListener::bind(socket).expect("a free socket path");
        let server = dpb::discovery_service_server::DiscoveryServiceServer::new(self.clone());
        let routes = tonic::service::Routes::new(server);
        tokio::spawn(async move {
            let _ = ipc::stub::serve_uds(listener, routes, std::future::pending()).await;
        })
    }

    /// Waits until the last `UpdateEnr` had `values`.
    ///
    /// # Panics
    ///
    /// None came in 60 s.
    pub async fn wait_for_values(&self, values: EnrValues) {
        let mut told = self.told.subscribe();
        let told = told.wait_for(|told| *told == Some(values));
        let waited = tokio::time::timeout(Duration::from_secs(60), told).await;
        assert!(waited.is_ok(), "no UpdateEnr with {values:x?}");
    }

    /// Waits until the last `SetBannedNodes` named exactly the nodes of `peers`, in any order;
    /// its nodes.
    ///
    /// # Panics
    ///
    /// None came in 60 s, or a peer has no node ID.
    pub async fn wait_for_bans(&self, peers: &[PeerId]) -> Vec<dpb::BannedNode> {
        let id = |peer| crate::rpc::by_root::peer_node_id(peer).expect("a secp256k1 peer");
        let wanted: Vec<_> = peers.iter().map(id).collect();
        let mut told = self.banned.subscribe();
        let named = |nodes: &Vec<dpb::BannedNode>| {
            let is_wanted = |n: &dpb::BannedNode| wanted.iter().any(|id| *id == n.node_id[..]);
            nodes.len() == wanted.len() && nodes.iter().all(is_wanted)
        };
        let waited = tokio::time::timeout(Duration::from_secs(60), told.wait_for(named)).await;
        assert!(waited.is_ok(), "no SetBannedNodes with these peers");
        self.banned.borrow().clone()
    }
}

#[tonic::async_trait]
impl dpb::discovery_service_server::DiscoveryService for FakeDiscovery {
    type WatchPeersStream = StubStream<dpb::WatchPeersResponse>;

    async fn watch_peers(
        &self,
        request: tonic::Request<dpb::WatchPeersRequest>,
    ) -> Result<Response<Self::WatchPeersStream>, Status> {
        ipc::stub::server_stream(&self.link, "watch_peers", request.get_ref())
    }

    type FindPeersStream = StubStream<dpb::FindPeersResponse>;

    async fn find_peers(
        &self,
        request: tonic::Request<dpb::FindPeersRequest>,
    ) -> Result<Response<Self::FindPeersStream>, Status> {
        ipc::stub::server_stream(&self.link, "find_peers", request.get_ref())
    }

    async fn update_enr(
        &self,
        request: tonic::Request<dpb::UpdateEnrRequest>,
    ) -> Result<Response<dpb::UpdateEnrResponse>, Status> {
        let attnets = p2p_wire::enr::decode_attnets(&request.get_ref().attnets)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let cgc = request.get_ref().cgc;
        self.told.send_replace(Some(EnrValues { attnets, cgc }));
        let enr = self.records.last().cloned().map(|text| dpb::Enr { text });
        Ok(Response::new(dpb::UpdateEnrResponse { enr }))
    }

    async fn set_banned_nodes(
        &self,
        request: tonic::Request<dpb::SetBannedNodesRequest>,
    ) -> Result<Response<dpb::SetBannedNodesResponse>, Status> {
        self.banned.send_replace(request.into_inner().nodes);
        Ok(Response::new(dpb::SetBannedNodesResponse {}))
    }

    async fn get_local_enr(
        &self,
        _: tonic::Request<dpb::GetLocalEnrRequest>,
    ) -> Result<Response<dpb::GetLocalEnrResponse>, Status> {
        let enr = self.records.last().cloned().map(|text| dpb::Enr { text });
        Ok(Response::new(dpb::GetLocalEnrResponse { enr }))
    }
}

#[cfg(test)]
mod tests {
    use super::session_user_name;
    use crate::m2a_session::os_user::UserError;

    fn uid_of(name: &str) -> Result<u32, UserError> {
        match name {
            "alice" => Ok(1000),
            "bob" => Ok(1001),
            other => Err(UserError::NotFound(other.to_owned())),
        }
    }

    /// The tests' session user: the `id -un` name, if it is a portable name whose passwd entry
    /// gives the effective UID. Else none, and the test that needs one is skipped: `id -un`
    /// fails under `docker --user <uid>` with no passwd entry.
    #[test]
    fn the_session_user_needs_a_portable_name_with_the_euid() {
        assert_eq!(
            session_user_name(Some("alice\n"), uid_of, 1000),
            Ok("alice".to_owned())
        );
        for (output, why) in [
            (
                None,
                "`id -un` failed: the effective UID has no passwd entry",
            ),
            (Some("a b\n"), "the user name \"a b\" is not portable"),
            (
                Some("bob\n"),
                "the user \"bob\" is UID 1001, not the effective UID 1000",
            ),
            (Some("carol\n"), "the user \"carol\" has no passwd entry"),
        ] {
            assert_eq!(
                session_user_name(output, uid_of, 1000),
                Err(why.to_owned()),
                "{output:?}"
            );
        }
    }
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};

    #[test]
    fn the_refused_address_refuses_a_dial() {
        for ip in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            Ipv6Addr::LOCALHOST.into(),
        ] {
            let addr = refused_tcp_addr(ip);
            assert_eq!(addr, SocketAddr::new(ip, REFUSED_PORT));
            let err = TcpStream::connect(addr).expect_err("nothing accepts there");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused, "{err}");
        }
    }

    /// An address that accepts is never handed out as a refused one.
    #[test]
    fn an_address_that_accepts_is_not_refused() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let err = refused(addr).expect_err("the listener accepts");
        assert!(err.contains(&addr.to_string()), "{err}");
    }
}
