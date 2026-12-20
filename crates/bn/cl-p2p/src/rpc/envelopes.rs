//! Our own `ExecutionPayloadEnvelopesByRoot` v1 requests.
//!
//! The behaviour dials `/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy`
//! and does not listen for it. [`super::envelopes_root`] answers the requests of the peers, when
//! the service has a store and `serve_envelopes` is not false. The request is the same `List[Root, MAX_REQUEST_PAYLOADS]` as
//! `BeaconBlocksByRoot` v2. Each success chunk is a Gloas `SignedExecutionPayloadEnvelope` under the
//! fork digest of its context bytes. An error chunk ends the answer. More chunks than roots, or bytes after the error chunk, are a fault.
//! A stream that closes before any byte is a miss.
//!
//! # Memory
//!
//! At most [`MAX_ENVELOPE_REQUESTS`] answers are open, and a request past that is refused and does
//! not wait. Together the answers hold at most [`MAX_ENVELOPE_BYTES`] (32 MiB), however many roots
//! they name. An answer takes the [`envelope_share`] of each chunk once its length prefix is there,
//! before the body is read, and has it until the caller drops the answer. An envelope of
//! [`MAX_PAYLOAD_SIZE`](caps::MAX_PAYLOAD_SIZE) has a share of 21.7 MiB, so one always fits when no
//! other answer is open. Two such answers do not fit together: the second one is refused.
//!
//! A chunk that does not fit is our limit and no fault of the peer. The answer then ends before that
//! chunk, with the envelopes that came ([`AnswerEnd::NoRoom`]). If none came it is an error, and the
//! caller asks again later.
//!
//! The share is the SSZ and one more copy of it: the compressed chunk while it is read, and the gRPC
//! frame while it is sent. There is no decoded envelope here, which could take 21 times the SSZ:
//! [`SignedExecutionPayloadEnvelope::check_ssz`] checks the bytes in place, and the caller decodes
//! them. The read of an envelope of 10 MiB peaks at 21.8 MiB, its share and the frame buffers of
//! snappy. Two answers of 7 MiB at once peak at 23.1 MiB (measured, `tests/envelope_memory.rs`).
//!
//! # Time
//!
//! The first byte has [`Deadlines::ttfb`]. A chunk has [`Deadlines::per_chunk`], and more time as its
//! bytes come: one second for each [`MIN_CHUNK_RATE`]. So an envelope of any size comes from a peer
//! that sends that fast, and a peer that sends nothing has no more time for a large length prefix.
//! [`Deadlines::total`] ends the answer when an envelope came. No exchange takes longer than
//! [`ENVELOPE_REQUEST_TIME`].
//!
//! # Faults
//!
//! A root that was not asked, a repeated root, a context that is not the digest of the envelope
//! slot's epoch, and a known digest that is not Gloas are faults of the peer. A stream that ends
//! inside a chunk is not: the peer left, or it ended an exchange that was too slow for it.
//!
//! A fault, a deadline or a stream that fails ends the answer. The envelopes before it are kept, and
//! [`FetchedEnvelopes::end`] says why there are no more. It is an error only if none came.

use super::codec::{Deadline, Deadlines, ReadError};
use super::outbound::OutboundError;
use super::{MAX_CONCURRENT_REQUESTS, PER_CHUNK_TIMEOUT, TTFB_TIMEOUT};
use consensus_types::caps::{self, ObjectKind};
use consensus_types::envelope::EnvelopeKey;
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::Root;
use consensus_types::{EthSpec, ForkName};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::PeerId;
use p2p_wire::rpc::codec::{
    decode_chunk, encode_request, max_compressed_len, ChunkScanner, CodecError, ContextTable, Scan,
    CONTEXT_BYTES_LEN,
};
use p2p_wire::rpc::messages::{
    BlocksByRootV2Request, ErrorMessage, ForkDigest, MAX_ERROR_MESSAGE_LEN,
};
use p2p_wire::rpc::protocols::{Protocol, Request, ResultCode, MAX_REQUEST_PAYLOADS};
use ssz::Decode as _;
use std::collections::{HashMap, HashSet};
use std::io;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Open envelope answers, over every peer.
pub const MAX_ENVELOPE_REQUESTS: usize = 2;

/// Bytes our envelope answers hold together. The 32 MiB row of the req/resp table in
/// [`super::by_root`]: two answers under `MemoryMax=1152M`.
pub const MAX_ENVELOPE_BYTES: usize = 32 << 20;

/// The bytes that an envelope of SSZ length `ssz_len` takes of [`MAX_ENVELOPE_BYTES`]: the SSZ, and
/// the largest compressed form of it.
#[must_use]
pub const fn envelope_share(ssz_len: usize) -> usize {
    ssz_len.saturating_add(max_compressed_len(ssz_len))
}

const _: () = assert!(envelope_share(caps::MAX_PAYLOAD_SIZE) <= MAX_ENVELOPE_BYTES);

/// The bytes a second that a peer must send of a chunk once [`Deadlines::per_chunk`] is over
/// \[est\]: 512 KiB, or 4 Mbit. The spec has no limit for the time of an answer.
pub const MIN_CHUNK_RATE: usize = 512 << 10;

/// The time of one exchange, above each deadline of the codec. An envelope of `MAX_PAYLOAD_SIZE`
/// that comes at [`MIN_CHUNK_RATE`] takes 34 s with the first byte.
pub const ENVELOPE_REQUEST_TIME: Duration = Duration::from_secs(40);

const _: () = assert!(
    TTFB_TIMEOUT.as_secs()
        + PER_CHUNK_TIMEOUT.as_secs()
        + (max_compressed_len(caps::MAX_PAYLOAD_SIZE) / MIN_CHUNK_RATE) as u64
        + 1
        < ENVELOPE_REQUEST_TIME.as_secs()
);

/// The protocol of our own requests: the id of [`Protocol::EnvelopesByRootV1`], with the codec of
/// this module. The requests of the peers have the codec of the other protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeProtocol;

impl AsRef<str> for EnvelopeProtocol {
    fn as_ref(&self) -> &str {
        Protocol::EnvelopesByRootV1.id()
    }
}

/// One envelope a peer sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedEnvelope {
    /// The chunk's context digest.
    pub context: ForkDigest,
    /// `message.beacon_block_root`.
    pub root: Root,
    /// `payload.slot_number`. The block's slot is checked by the caller.
    pub slot: u64,
    /// The SSZ of `SignedExecutionPayloadEnvelope`.
    pub ssz: Vec<u8>,
}

/// The envelopes of one answer.
#[derive(Debug, Default)]
pub struct FetchedEnvelopes {
    /// The envelopes, in the order of the peer.
    pub envelopes: Vec<FetchedEnvelope>,
    /// Why there are no more.
    pub end: AnswerEnd,
    /// Their part of [`MAX_ENVELOPE_BYTES`]. Keep it as long as the envelopes.
    pub bytes: Option<EnvelopeBytes>,
}

/// Why an answer has no more envelopes.
#[derive(Debug, Default)]
pub enum AnswerEnd {
    /// The stream ended or failed.
    #[default]
    Closed,
    /// The peer sent an error chunk with this code.
    Refused(ResultCode),
    /// The next one did not fit in what was left of [`MAX_ENVELOPE_BYTES`].
    NoRoom,
    /// The time was over.
    Late(Deadline),
    /// The peer broke a rule after these envelopes.
    Fault(ReadError),
}

/// A part of [`MAX_ENVELOPE_BYTES`], given back when it is dropped.
pub type EnvelopeBytes = OwnedSemaphorePermit;

/// One request of a caller. Roots are in the caller's order.
#[derive(Debug, Clone, Default)]
pub struct EnvelopesAsk {
    /// The peer to ask; `None` picks one.
    pub target: Option<PeerId>,
    /// The peers not to pick.
    pub exclude: HashSet<PeerId>,
    /// The roots, at most [`MAX_REQUEST_PAYLOADS`].
    pub roots: Vec<Root>,
}

/// One outbound envelope request: the peer, where its answer goes, and its place.
pub(crate) type OpenEnvelopes = (
    PeerId,
    oneshot::Sender<Result<FetchedEnvelopes, OutboundError>>,
    EnvelopePlace,
);

/// A request that went out.
#[derive(Debug)]
pub struct EnvelopesAsked {
    /// The peer asked.
    pub peer: PeerId,
    /// What it was asked for.
    pub request: BlocksByRootV2Request,
    /// The envelopes, or why there are none. Dropping it gives the answer up.
    pub answer: oneshot::Receiver<Result<FetchedEnvelopes, OutboundError>>,
    /// Held until this value, and every clone, is dropped.
    pub place: EnvelopePlace,
}

/// What is left of [`MAX_ENVELOPE_REQUESTS`]. The codec has the bytes.
#[derive(Debug)]
pub(crate) struct EnvelopePool {
    requests: Arc<Semaphore>,
}

impl EnvelopePool {
    /// The whole pool.
    pub(crate) fn new() -> Self {
        Self {
            requests: Arc::new(Semaphore::new(MAX_ENVELOPE_REQUESTS)),
        }
    }

    /// One answer's place; `None` when [`MAX_ENVELOPE_REQUESTS`] are open.
    pub(crate) fn reserve(&self) -> Option<EnvelopePlace> {
        let request = Arc::clone(&self.requests).try_acquire_owned().ok()?;
        Some(EnvelopePlace {
            _request: Arc::new(request),
        })
    }
}

/// One of [`MAX_ENVELOPE_REQUESTS`], given back with the last clone.
#[derive(Debug, Clone)]
pub struct EnvelopePlace {
    _request: Arc<OwnedSemaphorePermit>,
}

/// Why no peer was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeNotAsked {
    /// The target is not there, or no Status-valid peer has a free slot.
    #[error("no connected peer can be asked for these envelopes")]
    NoPeer,
    /// The roots do not fit one request of 128, or [`MAX_ENVELOPE_REQUESTS`] answers are open.
    #[error("the roots do not fit one envelope request")]
    Overloaded,
}

/// The codec of one outbound stream. `request_response` clones it per stream, and
/// `write_request` then `read_response` run on that clone. The clones share [`MAX_ENVELOPE_BYTES`].
#[derive(Debug, Clone)]
pub struct EnvelopeCodec<E: EthSpec> {
    contexts: Arc<ContextTable>,
    deadlines: Deadlines,
    bytes: Arc<Semaphore>,
    /// Each root written, and whether a chunk for it has come.
    asked: Option<HashMap<Root, bool>>,
    _spec: PhantomData<fn() -> E>,
}

impl<E: EthSpec> EnvelopeCodec<E> {
    /// A codec that reads context bytes from `contexts` under `deadlines`.
    #[must_use]
    pub fn new(contexts: Arc<ContextTable>, deadlines: Deadlines) -> Self {
        Self {
            contexts,
            deadlines,
            bytes: Arc::new(Semaphore::new(MAX_ENVELOPE_BYTES)),
            asked: None,
            _spec: PhantomData,
        }
    }
}

/// An outbound-only behaviour: two streams per connection, [`ENVELOPE_REQUEST_TIME`] for the exchange.
#[must_use]
pub fn behaviour<E: EthSpec>(
    contexts: Arc<ContextTable>,
    deadlines: Deadlines,
) -> request_response::Behaviour<EnvelopeCodec<E>> {
    request_response::Behaviour::with_codec(
        EnvelopeCodec::new(contexts, deadlines),
        [(EnvelopeProtocol, ProtocolSupport::Outbound)],
        request_response::Config::default()
            .with_request_timeout(ENVELOPE_REQUEST_TIME)
            .with_max_concurrent_streams(MAX_CONCURRENT_REQUESTS),
    )
}

/// The time of one chunk (see the module docs).
pub(crate) struct Pace {
    start: Instant,
    per_chunk: Duration,
    came: usize,
}

impl Pace {
    pub(crate) fn new(per_chunk: Duration) -> Self {
        Self {
            start: Instant::now(),
            per_chunk,
            came: 0,
        }
    }

    pub(crate) async fn read<T: AsyncRead + Unpin>(
        &mut self,
        io: &mut T,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        let sending = Duration::from_secs_f64(self.came as f64 / MIN_CHUNK_RATE as f64);
        let until = self.start + self.per_chunk + sending;
        let got = tokio::time::timeout_at(until, io.read(buf))
            .await
            .map_err(|_| ReadError::Deadline(Deadline::PerChunk))?
            .map_err(ReadError::Io)?;
        self.came += got;
        Ok(got)
    }

    /// Reads `n` more bytes to the end of `buf`, which grows to no more than twice its capacity, up
    /// to `max_len`.
    pub(crate) async fn read_more<T: AsyncRead + Unpin>(
        &mut self,
        io: &mut T,
        buf: &mut Vec<u8>,
        n: usize,
        max_len: usize,
    ) -> Result<(), ReadError> {
        let start = buf.len();
        let end = start + n;
        if end > buf.capacity() {
            let target = buf
                .capacity()
                .saturating_mul(2)
                .clamp(end, max_len.max(end));
            buf.reserve_exact(target - start);
        }
        buf.resize(end, 0);
        let mut filled = start;
        while filled < buf.len() {
            match self.read(io, &mut buf[filled..]).await? {
                0 => return Err(ReadError::Io(io::ErrorKind::UnexpectedEof.into())),
                got => filled += got,
            }
            tokio::task::consume_budget().await;
        }
        Ok(())
    }
}

/// Takes the share of an envelope of `declared` SSZ bytes from `pool`. Never waits.
pub(crate) fn take_share(
    pool: &Arc<Semaphore>,
    declared: usize,
) -> Result<EnvelopeBytes, ReadError> {
    let len = envelope_share(declared);
    u32::try_from(len)
        .ok()
        .and_then(|n| Arc::clone(pool).try_acquire_many_owned(n).ok())
        .ok_or_else(|| ReadError::EnvelopeShare {
            len,
            share: pool.available_permits(),
        })
}

pub(crate) enum One {
    Success(FetchedEnvelope, EnvelopeBytes),
    Error(ResultCode),
}

/// The largest SSZ of one envelope.
pub(crate) fn max_ssz<E: EthSpec>() -> usize {
    caps::max_size::<E>(ObjectKind::SignedExecutionPayloadEnvelope, ForkName::Gloas)
        .expect("a gloas envelope has an SSZ bound")
}

/// One chunk. `Ok(None)` is a clean end before any byte of it. The caller checks the root or the
/// slot of a success chunk.
pub(crate) async fn read_one<E: EthSpec, T: AsyncRead + Unpin>(
    io: &mut T,
    contexts: &ContextTable,
    per_chunk: Duration,
    pool: &Arc<Semaphore>,
) -> Result<Option<One>, ReadError> {
    let mut pace = Pace::new(per_chunk);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1];
    match pace.read(io, &mut tmp).await? {
        0 => return Ok(None),
        n => buf.extend_from_slice(&tmp[..n]),
    }
    let code = ResultCode::from_byte(buf[0])?;
    let (head, success, digest, mut scanner) = if code == ResultCode::Success {
        let need = 1 + CONTEXT_BYTES_LEN;
        if buf.len() < need {
            let missing = need - buf.len();
            pace.read_more(io, &mut buf, missing, need).await?;
        }
        let raw: ForkDigest = buf[1..need].try_into().expect("4 context bytes");
        let fork = contexts.fork(&raw).ok_or(CodecError::UnknownContext(raw))?;
        if fork != ForkName::Gloas {
            return Err(ReadError::EnvelopeNotGloas);
        }
        (need, true, raw, ChunkScanner::new(max_ssz::<E>()))
    } else {
        (1, false, [0; 4], ChunkScanner::new(MAX_ERROR_MESSAGE_LEN))
    };
    let mut share = None;
    let len = loop {
        let scan = scanner.scan(&buf[head..])?;
        // The body is read only with the share of its declared length.
        if let Some(declared) = scanner
            .declared_len()
            .filter(|_| success && share.is_none())
        {
            share = Some(take_share(pool, declared)?);
        }
        match scan {
            Scan::Complete { len } => break len,
            Scan::Incomplete { need, max_len } => {
                pace.read_more(io, &mut buf, need, head.saturating_add(max_len))
                    .await?;
            }
        }
    };
    let ssz = decode_chunk(
        &buf[head..head + len],
        if success {
            max_ssz::<E>()
        } else {
            MAX_ERROR_MESSAGE_LEN
        },
    )?;
    let Some(share) = share else {
        let _: ErrorMessage = ErrorMessage::from_ssz_bytes(&ssz).map_err(CodecError::from)?;
        return Ok(Some(One::Error(code)));
    };
    let EnvelopeKey {
        beacon_block_root: root,
        slot,
        ..
    } = SignedExecutionPayloadEnvelope::<E>::check_ssz(&ssz).map_err(CodecError::from)?;
    let want = contexts
        .at_epoch(slot / E::slots_per_epoch())
        .map(|(digest, _)| digest);
    if Some(digest) != want {
        return Err(ReadError::EnvelopeContext { slot });
    }
    let envelope = FetchedEnvelope {
        context: digest,
        root,
        slot,
        ssz,
    };
    Ok(Some(One::Success(envelope, share)))
}

/// The root of a by-root answer: asked once.
pub(crate) fn accept_root(asked: &mut HashMap<Root, bool>, root: Root) -> Result<(), ReadError> {
    match asked.get_mut(&root) {
        None => Err(ReadError::EnvelopeUnrequested { root }),
        Some(true) => Err(ReadError::EnvelopeDuplicate { root }),
        Some(seen) => {
            *seen = true;
            Ok(())
        }
    }
}

pub(crate) struct ChunkRead<'a> {
    pub contexts: &'a ContextTable,
    pub per_chunk: Duration,
    pub until: Instant,
    pub pool: &'a Arc<Semaphore>,
    pub max: u64,
}

/// Reads the chunks of an answer into `out`. After the first envelope, `until` is the end of it.
pub(crate) async fn read_chunks<E, T, F>(
    io: &mut T,
    limits: ChunkRead<'_>,
    out: &mut FetchedEnvelopes,
    mut check: F,
) -> Result<AnswerEnd, ReadError>
where
    E: EthSpec,
    T: AsyncRead + Unpin,
    F: FnMut(&FetchedEnvelope) -> Result<(), ReadError>,
{
    loop {
        let full = out.envelopes.len() as u64 == limits.max;
        let read = async {
            if full {
                return match Pace::new(limits.per_chunk).read(io, &mut [0]).await? {
                    0 => Ok(None),
                    _ => Err(ReadError::TooManyChunks { max: limits.max }),
                };
            }
            read_one::<E, _>(io, limits.contexts, limits.per_chunk, limits.pool).await
        };
        let one = if out.envelopes.is_empty() {
            read.await?
        } else {
            tokio::time::timeout_at(limits.until, read)
                .await
                .map_err(|_| ReadError::Deadline(Deadline::Total))??
        };
        match one {
            None => return Ok(AnswerEnd::Closed),
            Some(One::Error(code)) => {
                return match Pace::new(limits.per_chunk).read(io, &mut [0]).await? {
                    0 => Ok(AnswerEnd::Refused(code)),
                    _ => Err(ReadError::DataAfterError),
                }
            }
            Some(One::Success(envelope, share)) => {
                check(&envelope)?;
                out.envelopes.push(envelope);
                match &mut out.bytes {
                    Some(bytes) => bytes.merge(share),
                    None => out.bytes = Some(share),
                }
            }
        }
    }
}

/// The answer whose read ended with `read`: `out`, or the error if no envelope came.
pub(crate) fn finish(
    read: Result<AnswerEnd, ReadError>,
    mut out: FetchedEnvelopes,
) -> Result<FetchedEnvelopes, ReadError> {
    out.end = match read {
        Ok(end) => end,
        Err(error) if out.envelopes.is_empty() => return Err(error),
        Err(ReadError::EnvelopeShare { .. }) => AnswerEnd::NoRoom,
        Err(ReadError::Deadline(which)) => AnswerEnd::Late(which),
        Err(ReadError::Io(_)) => AnswerEnd::Closed,
        Err(error) => AnswerEnd::Fault(error),
    };
    Ok(out)
}

impl<E: EthSpec> request_response::Codec for EnvelopeCodec<E> {
    type Protocol = EnvelopeProtocol;
    type Request = BlocksByRootV2Request;
    type Response = FetchedEnvelopes;

    async fn read_request<T>(&mut self, _: &Self::Protocol, _: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this codec is only for our own execution_payload_envelopes_by_root requests",
        ))
    }

    async fn read_response<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let mut asked = self
            .asked
            .take()
            .ok_or_else(|| io::Error::other("read_response before write_request"))?;
        let deadlines = self.deadlines;
        let contexts = Arc::clone(&self.contexts);
        let pool = Arc::clone(&self.bytes);
        let until = Instant::now() + deadlines.total;
        let mut first = [0u8; 1];
        let n = tokio::time::timeout(deadlines.ttfb, io.read(&mut first))
            .await
            .map_err(|_| io::Error::from(ReadError::Deadline(Deadline::Ttfb)))??;
        let mut out = FetchedEnvelopes::default();
        if n == 0 {
            return Ok(out);
        }
        let mut stream = (&first[..n]).chain(&mut *io);
        let max = asked.len() as u64;
        let read = read_chunks::<E, _, _>(
            &mut stream,
            ChunkRead {
                contexts: &contexts,
                per_chunk: deadlines.per_chunk,
                until,
                pool: &pool,
                max,
            },
            &mut out,
            |envelope| accept_root(&mut asked, envelope.root),
        )
        .await;
        finish(read, out).map_err(io::Error::from)
    }

    async fn write_request<T>(
        &mut self,
        _: &Self::Protocol,
        io: &mut T,
        request: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let n = request.0.len();
        if n == 0 || n as u64 > MAX_REQUEST_PAYLOADS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an envelope request names 1 to 128 roots",
            ));
        }
        let asked = request.0.iter().map(|root| (*root, false)).collect();
        let bytes = encode_request(&Request::BlocksByRoot(request))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        io.write_all(&bytes).await?;
        io.flush().await?;
        self.asked = Some(asked);
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _: &Self::Protocol,
        _: &mut T,
        _: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this codec is only for our own execution_payload_envelopes_by_root requests",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::outbound::{outbound_failure, OutboundError};
    use consensus_types::gloas::{
        ExecutionPayload, ExecutionPayloadEnvelope, ExecutionRequests,
        SignedExecutionPayloadEnvelope,
    };
    use consensus_types::primitives::{Address, Hash32, U256};
    use consensus_types::{ForkName, Minimal};
    use futures::io::Cursor;
    use libp2p::request_response::{Codec, OutboundFailure};
    use p2p_wire::rpc::codec::encode_success_chunk;
    use p2p_wire::testkit::{FULU_DIGEST, GLOAS_DIGEST};
    use ssz::Encode;

    type E = Minimal;

    fn contexts() -> Arc<ContextTable> {
        let mut table = ContextTable::new();
        table.insert_from(0, FULU_DIGEST, ForkName::Fulu);
        table.insert_from(4, GLOAS_DIGEST, ForkName::Gloas);
        Arc::new(table)
    }

    fn gloas_slot() -> u64 {
        4 * E::slots_per_epoch()
    }

    fn signed(root: Root, slot: u64) -> Vec<u8> {
        SignedExecutionPayloadEnvelope::<E> {
            message: ExecutionPayloadEnvelope {
                payload: ExecutionPayload {
                    parent_hash: Hash32::ZERO,
                    fee_recipient: Address::ZERO,
                    state_root: Hash32::ZERO,
                    receipts_root: Hash32::ZERO,
                    logs_bloom: Default::default(),
                    prev_randao: Hash32::ZERO,
                    block_number: 1,
                    gas_limit: 1,
                    gas_used: 0,
                    timestamp: 1,
                    extra_data: Default::default(),
                    base_fee_per_gas: U256::from(0u64),
                    block_hash: Hash32::ZERO,
                    transactions: Default::default(),
                    withdrawals: Default::default(),
                    blob_gas_used: 0,
                    excess_blob_gas: 0,
                    block_access_list: Default::default(),
                    slot_number: slot,
                },
                execution_requests: ExecutionRequests {
                    deposits: Default::default(),
                    withdrawals: Default::default(),
                    consolidations: Default::default(),
                    builder_deposits: Default::default(),
                    builder_exits: Default::default(),
                },
                builder_index: 0,
                beacon_block_root: root,
                parent_beacon_block_root: Root::ZERO,
            },
            signature: [0; 96],
        }
        .as_ssz_bytes()
    }

    fn chunk(digest: ForkDigest, ssz: &[u8]) -> Vec<u8> {
        encode_success_chunk(Some(digest), ssz).unwrap()
    }

    /// A success header whose length prefix names `len` and whose body is absent.
    fn declared(digest: ForkDigest, len: usize) -> Vec<u8> {
        let mut out = vec![ResultCode::Success.as_byte()];
        out.extend(digest);
        p2p_wire::rpc::codec::encode_varint(len as u64, &mut out);
        out
    }

    async fn read(roots: Vec<Root>, wire: Vec<u8>) -> io::Result<FetchedEnvelopes> {
        read_within(MAX_ENVELOPE_BYTES, roots, wire).await
    }

    /// Reads `wire` while other answers leave `free` bytes of the pool.
    async fn read_within(
        free: usize,
        roots: Vec<Root>,
        wire: Vec<u8>,
    ) -> io::Result<FetchedEnvelopes> {
        let mut codec = EnvelopeCodec::<E>::new(contexts(), Deadlines::default());
        let pool = Arc::clone(&codec.bytes);
        let held = u32::try_from(MAX_ENVELOPE_BYTES - free).unwrap();
        let _others = pool.try_acquire_many(held).unwrap();
        let request = BlocksByRootV2Request(roots.try_into().unwrap());
        codec
            .write_request(&EnvelopeProtocol, &mut Cursor::new(Vec::new()), request)
            .await
            .unwrap();
        codec
            .read_response(&EnvelopeProtocol, &mut Cursor::new(wire))
            .await
    }

    fn peer_fault(err: io::Error) -> bool {
        match outbound_failure(OutboundFailure::Io(err)) {
            OutboundError::InvalidResponse(read) => !matches!(
                read,
                ReadError::Deadline(_) | ReadError::Io(_) | ReadError::BlockShare { .. }
            ),
            _ => false,
        }
    }

    /// The first chunk fits. The share of the second one, known from its length prefix, is one byte
    /// too large. The answer ends there with the first envelope, and the body, which is not there, is
    /// not read.
    #[tokio::test]
    async fn an_answer_past_the_pool_ends_before_the_chunk_that_does_not_fit() {
        let root = Root::repeat_byte(1);
        let roots = vec![root, Root::repeat_byte(2)];
        let ssz = signed(root, gloas_slot());
        let free = envelope_share(ssz.len()) + envelope_share(1 << 20);
        let wire = [chunk(GLOAS_DIGEST, &ssz), declared(GLOAS_DIGEST, 1 << 20)].concat();
        let answer = read_within(free - 1, roots.clone(), wire.clone())
            .await
            .expect("what came is kept");
        assert!(matches!(answer.end, AnswerEnd::NoRoom), "{answer:?}");
        assert_eq!(answer.envelopes.len(), 1);
        assert_eq!(answer.envelopes[0].ssz, ssz);
        // With one byte more the body is read, and the stream ends before it.
        let answer = read_within(free, roots, wire).await.unwrap();
        assert!(matches!(answer.end, AnswerEnd::Closed), "{:?}", answer.end);
    }

    /// The first chunk does not fit: our limit, and no fault of the peer.
    #[tokio::test]
    async fn a_first_chunk_that_does_not_fit_is_our_limit() {
        let root = Root::repeat_byte(1);
        let wire = declared(GLOAS_DIGEST, 1 << 20);
        let err = read_within(envelope_share(1 << 20) - 1, vec![root], wire)
            .await
            .unwrap_err();
        let failure = outbound_failure(OutboundFailure::Io(err));
        assert!(!failure.is_peer_fault(), "{failure}");
        assert!(failure.to_string().contains("does not fit a share"));
    }

    /// A Gloas digest on a slot whose epoch has another digest is the peer's fault.
    #[tokio::test]
    async fn a_gloas_context_on_another_epoch_is_a_peer_fault() {
        let root = Root::repeat_byte(3);
        let wire = chunk(GLOAS_DIGEST, &signed(root, 1));
        let err = read(vec![root], wire)
            .await
            .expect_err("the slot's epoch is not this digest");
        assert!(
            peer_fault(err),
            "a gloas digest on another epoch is a peer fault"
        );
    }

    /// A known Fulu digest is `ERROR_CODE_INVALID`, not an unavailable exchange.
    #[tokio::test]
    async fn a_known_fulu_context_is_invalid() {
        let root = Root::repeat_byte(4);
        let wire = chunk(FULU_DIGEST, &signed(root, 1));
        let err = read(vec![root], wire)
            .await
            .expect_err("a fulu context is refused");
        let failure = outbound_failure(OutboundFailure::Io(err));
        let code = if failure.is_peer_fault() {
            ethswarm_proto::common::ErrorCode::Invalid
        } else {
            ethswarm_proto::common::ErrorCode::ResourceUnavailable
        };
        assert_eq!(code, ethswarm_proto::common::ErrorCode::Invalid);
    }

    /// The same root twice ends the answer and is the peer's fault.
    #[tokio::test]
    async fn a_repeated_envelope_is_a_peer_fault() {
        let root = Root::repeat_byte(5);
        let one = chunk(GLOAS_DIGEST, &signed(root, gloas_slot()));
        let roots = vec![root, Root::repeat_byte(6)];
        let answer = read(roots, [one.clone(), one].concat())
            .await
            .expect("the first copy is good");
        assert_eq!(answer.envelopes.len(), 1);
        let AnswerEnd::Fault(error) = answer.end else {
            panic!("{answer:?}");
        };
        assert!(
            peer_fault(error.into()),
            "a repeated envelope is a peer fault"
        );
    }

    /// A root that was not in the request ends the answer and is the peer's fault.
    #[tokio::test]
    async fn an_envelope_that_was_not_asked_is_a_peer_fault() {
        let wire = chunk(GLOAS_DIGEST, &signed(Root::repeat_byte(7), gloas_slot()));
        let err = read(vec![Root::repeat_byte(6)], wire)
            .await
            .expect_err("an unrequested root is refused");
        assert!(peer_fault(err), "an unrequested envelope is a peer fault");
    }

    /// Reads the answer to `roots` from a peer that sends each piece after its delay. After the last
    /// one the stream stays open.
    async fn read_slowly(
        roots: Vec<Root>,
        pieces: Vec<(Duration, Vec<u8>)>,
    ) -> io::Result<FetchedEnvelopes> {
        use futures::{stream, StreamExt as _, TryStreamExt as _};
        let sent = stream::iter(pieces).then(|(delay, piece)| async move {
            tokio::time::sleep(delay).await;
            Ok::<_, io::Error>(piece)
        });
        let mut io = Box::pin(sent.chain(stream::pending())).into_async_read();
        let mut codec = EnvelopeCodec::<E>::new(contexts(), Deadlines::default());
        let request = BlocksByRootV2Request(roots.try_into().unwrap());
        codec
            .write_request(&EnvelopeProtocol, &mut Cursor::new(Vec::new()), request)
            .await
            .unwrap();
        codec.read_response(&EnvelopeProtocol, &mut io).await
    }

    fn small(root: Root) -> Vec<u8> {
        chunk(GLOAS_DIGEST, &signed(root, gloas_slot()))
    }

    /// A chunk of `len` bytes of SSZ or a few more that snappy does not make smaller.
    fn incompressible(root: Root, len: usize) -> Vec<u8> {
        let mut envelope =
            SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&signed(root, gloas_slot()))
                .unwrap();
        let mut word = 1u64;
        let noise: Vec<u8> = std::iter::repeat_with(|| {
            word ^= word << 13;
            word ^= word >> 7;
            word ^= word << 17;
            word as u8
        })
        .take(len)
        .collect();
        envelope.message.payload.transactions = vec![noise.try_into().unwrap()].try_into().unwrap();
        chunk(GLOAS_DIGEST, &envelope.as_ssz_bytes())
    }

    const SECOND: Duration = Duration::from_secs(1);

    /// The peer stops after the first envelope, or it is slow. What came in the time is kept.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_keeps_the_envelopes_that_came() {
        let roots: Vec<Root> = (1..=5).map(Root::repeat_byte).collect();
        let stops = vec![(SECOND, small(roots[0]))];
        let answer = read_slowly(roots.clone(), stops).await.expect("one came");
        assert_eq!(answer.envelopes.len(), 1);
        assert!(matches!(answer.end, AnswerEnd::Late(Deadline::PerChunk)));

        let slow = roots.iter().map(|root| (3 * SECOND, small(*root)));
        let answer = read_slowly(roots.clone(), slow.collect())
            .await
            .expect("three came in 10 s");
        assert_eq!(answer.envelopes.len(), 3);
        assert!(matches!(answer.end, AnswerEnd::Late(Deadline::Total)));
    }

    /// Each root has its envelope, and the peer does not close the stream.
    #[tokio::test(start_paused = true)]
    async fn an_answer_with_each_envelope_does_not_need_the_end_of_the_stream() {
        let root = Root::repeat_byte(1);
        let answer = read_slowly(vec![root], vec![(SECOND, small(root))])
            .await
            .expect("it came");
        assert_eq!(answer.envelopes.len(), 1);
    }

    /// 8 MiB at 640 KiB a second take more than the time of the whole answer. The bytes come fast
    /// enough, so the envelope is read to its end. At a quarter of that rate it is not, and a peer
    /// that sends nothing after the length has only the first seconds.
    #[tokio::test(start_paused = true)]
    async fn the_time_of_a_chunk_follows_its_bytes() {
        let root = Root::repeat_byte(1);
        let wire = incompressible(root, 8 << 20);
        let at = |delay: Duration| -> Vec<_> {
            let pieces = wire.chunks(64 << 10);
            pieces.map(|piece| (delay, piece.to_vec())).collect()
        };
        let answer = read_slowly(vec![root], at(SECOND / 10))
            .await
            .expect("640 KiB a second is fast enough");
        assert_eq!(answer.envelopes.len(), 1);

        let start = tokio::time::Instant::now();
        assert!(read_slowly(vec![root], at(SECOND / 2)).await.is_err());
        assert!(start.elapsed() < 10 * SECOND, "{:?}", start.elapsed());

        let start = tokio::time::Instant::now();
        let silent = vec![(SECOND, declared(GLOAS_DIGEST, 8 << 20))];
        assert!(read_slowly(vec![root], silent).await.is_err());
        assert!(start.elapsed() <= 7 * SECOND, "{:?}", start.elapsed());
    }

    /// The stream ends inside a chunk: the peer left, or it ended an exchange that took too long. That
    /// is no proof of a fault, at no place of the chunk.
    #[tokio::test]
    async fn a_stream_that_ends_inside_a_chunk_is_no_fault() {
        let roots = vec![Root::repeat_byte(1), Root::repeat_byte(2)];
        let (first, next) = (small(roots[0]), small(roots[1]));
        for cut in 1..next.len() {
            let cut = &next[..cut];
            let answer = read(roots.clone(), [&first, cut].concat())
                .await
                .expect("the first one is good");
            assert_eq!(answer.envelopes.len(), 1);
            assert!(matches!(answer.end, AnswerEnd::Closed), "{:?}", answer.end);

            let err = read(roots.clone(), cut.to_vec()).await.unwrap_err();
            let failure = outbound_failure(OutboundFailure::Io(err));
            assert!(!failure.is_peer_fault(), "{failure}");
        }
    }

    /// An error chunk ends the answer, and its code is known.
    #[tokio::test]
    async fn an_error_chunk_gives_its_code() {
        let roots = vec![Root::repeat_byte(1), Root::repeat_byte(2)];
        let refused =
            p2p_wire::rpc::codec::encode_error_chunk(ResultCode::ResourceUnavailable, b"later")
                .unwrap();
        for (wire, came) in [
            (refused.clone(), 0),
            ([small(roots[0]), refused.clone()].concat(), 1),
        ] {
            let answer = read(roots.clone(), wire).await.unwrap();
            assert_eq!(answer.envelopes.len(), came);
            let AnswerEnd::Refused(code) = answer.end else {
                panic!("{answer:?}");
            };
            assert_eq!(code, ResultCode::ResourceUnavailable);
        }
    }

    /// A chunk that breaks a rule ends the answer. The envelopes before it are kept.
    #[tokio::test]
    async fn a_fault_keeps_the_envelopes_before_it() {
        let root = Root::repeat_byte(1);
        let roots = vec![root, Root::repeat_byte(2)];
        for bad in [
            small(Root::repeat_byte(9)),
            small(root),
            chunk(FULU_DIGEST, &signed(roots[1], 1)),
            vec![9],
        ] {
            let answer = read(roots.clone(), [small(root), bad].concat())
                .await
                .expect("the first one is good");
            assert_eq!(answer.envelopes.len(), 1);
            assert_eq!(answer.envelopes[0].root, root);
            assert!(matches!(answer.end, AnswerEnd::Fault(_)), "{answer:?}");
        }
    }
}
