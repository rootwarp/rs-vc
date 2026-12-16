//! Outbound `ExecutionPayloadEnvelopesByRoot` v1.
//!
//! The behaviour dials `/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy`
//! and does not listen for it. A peer's request still fails negotiation. The request is the
//! same `List[Root, MAX_REQUEST_PAYLOADS]` as `BeaconBlocksByRoot` v2. Each success chunk is a
//! Gloas `SignedExecutionPayloadEnvelope` under the fork digest of its context bytes. An error
//! chunk ends the answer. More chunks than roots, or bytes after the error chunk, are a fault.
//! A stream that closes before any byte is a miss.
//!
//! At most [`MAX_ENVELOPE_REQUESTS`] answers are open, and together they hold at most
//! [`MAX_ENVELOPE_BYTES`]. Each reserves [`MAX_ENVELOPE_RESPONSE_BYTES`] until the caller drops
//! the answer. A request past that is refused and does not wait. A response whose chunks' decode
//! share exceeds that cap is cut off before the rest of the body is read: that is our limit.
//! A root that was not asked, a repeated root, a context that is not the digest of the envelope
//! slot's epoch, and a known digest that is not Gloas are faults of the peer.

use super::codec::{Deadline, Deadlines, ReadError};
use super::outbound::OutboundError;
use super::{MAX_CONCURRENT_REQUESTS, REQUEST_TIMEOUT};
use consensus_types::caps::{self, ObjectKind};
use consensus_types::gloas::SignedExecutionPayloadEnvelope;
use consensus_types::primitives::Root;
use consensus_types::{EthSpec, ForkName};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::PeerId;
use p2p_wire::rpc::codec::{
    decode_chunk, encode_request, ChunkScanner, CodecError, ContextTable, Scan, CONTEXT_BYTES_LEN,
};
use p2p_wire::rpc::messages::{
    BlocksByRootV2Request, ErrorMessage, ForkDigest, MAX_ERROR_MESSAGE_LEN,
};
use p2p_wire::rpc::protocols::{Request, ResultCode, MAX_REQUEST_PAYLOADS};
use ssz::Decode as _;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{oneshot, OwnedSemaphorePermit, Semaphore};

/// Open envelope answers, over every peer.
pub const MAX_ENVELOPE_REQUESTS: usize = 2;

/// Bytes our envelope answers hold together. The 32 MiB row of the req/resp table in
/// [`super::by_root`]: two answers under `MemoryMax=768M`.
pub const MAX_ENVELOPE_BYTES: usize = 32 << 20;

/// The most one answer may hold. A declared length whose [`envelope_share`] does not fit in what
/// is left is not read.
pub const MAX_ENVELOPE_RESPONSE_BYTES: usize = MAX_ENVELOPE_BYTES / MAX_ENVELOPE_REQUESTS;

const _: () = assert!(MAX_ENVELOPE_REQUESTS == 2);
const _: () = assert!(MAX_ENVELOPE_RESPONSE_BYTES == 16 << 20);

/// The bytes one envelope of SSZ length `ssz_len` is taken to hold: the decode peak, the SSZ
/// that is kept, and a sixth for the compressed wire.
#[must_use]
pub fn envelope_share(ssz_len: usize) -> usize {
    let decode = ssz_len.saturating_mul(caps::ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE);
    decode.saturating_add(ssz_len).saturating_add(ssz_len / 6)
}

/// The outbound protocol id. Not one of `Protocol::ALL`, which stays the nine served ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeProtocol;

impl AsRef<str> for EnvelopeProtocol {
    fn as_ref(&self) -> &str {
        crate::rpc::unsupported::Unsupported::EnvelopesByRootV1.id()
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

/// One outbound envelope request: the peer, where its answer goes, and the bytes it holds.
pub(crate) type OpenEnvelopes = (
    PeerId,
    oneshot::Sender<Result<Vec<FetchedEnvelope>, OutboundError>>,
    EnvelopeBytes,
);

/// A request that went out.
#[derive(Debug)]
pub struct EnvelopesAsked {
    /// The peer asked.
    pub peer: PeerId,
    /// What it was asked for.
    pub request: BlocksByRootV2Request,
    /// The envelopes, or why there are none. Dropping it gives the answer up.
    pub answer: oneshot::Receiver<Result<Vec<FetchedEnvelope>, OutboundError>>,
    /// Held until this value, and every clone, is dropped.
    pub bytes: EnvelopeBytes,
}

/// What is left of [`MAX_ENVELOPE_BYTES`], and of [`MAX_ENVELOPE_REQUESTS`].
#[derive(Debug)]
pub(crate) struct EnvelopePool {
    requests: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}

impl EnvelopePool {
    /// The whole pool.
    pub(crate) fn new() -> Self {
        Self {
            requests: Arc::new(Semaphore::new(MAX_ENVELOPE_REQUESTS)),
            bytes: Arc::new(Semaphore::new(MAX_ENVELOPE_BYTES)),
        }
    }

    /// One answer's place; `None` when the requests or the bytes are full.
    pub(crate) fn reserve(&self) -> Option<EnvelopeBytes> {
        let request = Arc::clone(&self.requests).try_acquire_owned().ok()?;
        let bytes = Arc::clone(&self.bytes)
            .try_acquire_many_owned(u32::try_from(MAX_ENVELOPE_RESPONSE_BYTES).ok()?)
            .ok()?;
        Some(EnvelopeBytes {
            _request: Arc::new(request),
            _bytes: Arc::new(bytes),
        })
    }
}

/// One answer's place in the pool, given back with the last clone.
#[derive(Debug, Clone)]
pub struct EnvelopeBytes {
    _request: Arc<OwnedSemaphorePermit>,
    _bytes: Arc<OwnedSemaphorePermit>,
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
/// `write_request` then `read_response` run on that clone.
#[derive(Debug, Clone)]
pub struct EnvelopeCodec<E: EthSpec> {
    contexts: Arc<ContextTable>,
    deadlines: Deadlines,
    expected: Option<usize>,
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
            expected: None,
            asked: None,
            _spec: PhantomData,
        }
    }
}

/// An outbound-only behaviour: two streams per connection, 10 s for the exchange.
#[must_use]
pub fn behaviour<E: EthSpec>(
    contexts: Arc<ContextTable>,
    deadlines: Deadlines,
) -> request_response::Behaviour<EnvelopeCodec<E>> {
    request_response::Behaviour::with_codec(
        EnvelopeCodec::new(contexts, deadlines),
        [(EnvelopeProtocol, ProtocolSupport::Outbound)],
        request_response::Config::default()
            .with_request_timeout(REQUEST_TIMEOUT)
            .with_max_concurrent_streams(MAX_CONCURRENT_REQUESTS),
    )
}

async fn within<F, T>(limit: Duration, which: Deadline, fut: F) -> Result<T, ReadError>
where
    F: Future<Output = Result<T, ReadError>>,
{
    match tokio::time::timeout(limit, fut).await {
        Ok(result) => result,
        Err(_) => Err(ReadError::Deadline(which)),
    }
}

/// Grows `buf` by `n` bytes, and never past twice its capacity up to `max_len`.
async fn read_more<T: AsyncRead + Unpin>(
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
        match io.read(&mut buf[filled..]).await.map_err(ReadError::Io)? {
            0 => return Err(CodecError::Truncated.into()),
            got => filled += got,
        }
        tokio::task::consume_budget().await;
    }
    Ok(())
}

/// The roots still owed, and how much of one answer's byte cap is used.
struct AnswerLimit<'a> {
    asked: &'a mut HashMap<Root, bool>,
    used: &'a mut usize,
    cap: usize,
}

/// `declared` SSZ bytes do not fit in what this answer has left. The body stays unread.
fn ensure_share(declared: usize, used: usize, cap: usize) -> Result<(), ReadError> {
    let next = used.saturating_add(envelope_share(declared));
    if next > cap {
        Err(ReadError::EnvelopeShare {
            len: next,
            share: cap,
        })
    } else {
        Ok(())
    }
}

/// A success chunk whose SSZ length is known must fit before any more of it is read.
fn refuse_declared(
    success: bool,
    declared: Option<usize>,
    used: usize,
    cap: usize,
) -> Result<(), ReadError> {
    match (success, declared) {
        (true, Some(declared)) => ensure_share(declared, used, cap),
        _ => Ok(()),
    }
}

enum One {
    Success(FetchedEnvelope),
    Error,
}

/// One chunk. `Ok(None)` is a clean end before any byte of it.
async fn read_one<E: EthSpec, T: AsyncRead + Unpin>(
    io: &mut T,
    contexts: &ContextTable,
    max_ssz: usize,
    limit: &mut AnswerLimit<'_>,
) -> Result<Option<One>, ReadError> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1];
    match io.read(&mut tmp).await.map_err(ReadError::Io)? {
        0 => return Ok(None),
        n => buf.extend_from_slice(&tmp[..n]),
    }
    let code = ResultCode::from_byte(buf[0])?;
    let (head, success, digest, mut scanner) = if code == ResultCode::Success {
        let need = 1 + CONTEXT_BYTES_LEN;
        if buf.len() < need {
            let missing = need - buf.len();
            read_more(io, &mut buf, missing, need).await?;
        }
        let raw: ForkDigest = buf[1..need].try_into().expect("4 context bytes");
        let fork = contexts.fork(&raw).ok_or(CodecError::UnknownContext(raw))?;
        if fork != ForkName::Gloas {
            return Err(ReadError::EnvelopeNotGloas);
        }
        (need, true, raw, ChunkScanner::new(max_ssz))
    } else {
        (1, false, [0; 4], ChunkScanner::new(MAX_ERROR_MESSAGE_LEN))
    };
    let len = loop {
        match scanner.scan(&buf[head..])? {
            Scan::Complete { len } => {
                refuse_declared(success, scanner.declared_len(), *limit.used, limit.cap)?;
                break len;
            }
            Scan::Incomplete { need, max_len } => {
                refuse_declared(success, scanner.declared_len(), *limit.used, limit.cap)?;
                read_more(io, &mut buf, need, head.saturating_add(max_len)).await?;
            }
        }
    };
    let ssz = decode_chunk(
        &buf[head..head + len],
        if success {
            max_ssz
        } else {
            MAX_ERROR_MESSAGE_LEN
        },
    )?;
    if !success {
        let _: ErrorMessage = ErrorMessage::from_ssz_bytes(&ssz).map_err(CodecError::from)?;
        return Ok(Some(One::Error));
    }
    let envelope =
        SignedExecutionPayloadEnvelope::<E>::from_ssz_bytes(&ssz).map_err(CodecError::from)?;
    let root = envelope.message.beacon_block_root;
    match limit.asked.get_mut(&root) {
        None => return Err(ReadError::EnvelopeUnrequested { root }),
        Some(true) => return Err(ReadError::EnvelopeDuplicate { root }),
        Some(seen) => *seen = true,
    }
    let slot = envelope.message.payload.slot_number;
    let want = contexts
        .at_epoch(slot / E::slots_per_epoch())
        .map(|(digest, _)| digest);
    if Some(digest) != want {
        return Err(ReadError::EnvelopeContext { slot });
    }
    let next = limit.used.saturating_add(envelope_share(ssz.len()));
    if next > limit.cap {
        return Err(ReadError::EnvelopeShare {
            len: next,
            share: limit.cap,
        });
    }
    *limit.used = next;
    Ok(Some(One::Success(FetchedEnvelope {
        context: digest,
        root,
        slot,
        ssz,
    })))
}

async fn at_end<T: AsyncRead + Unpin>(io: &mut T) -> Result<bool, ReadError> {
    let mut probe = [0u8; 1];
    Ok(io.read(&mut probe).await.map_err(ReadError::Io)? == 0)
}

async fn read_chunks<E: EthSpec, T: AsyncRead + Unpin>(
    io: &mut T,
    contexts: &ContextTable,
    expected: usize,
    per_chunk: Duration,
    max_ssz: usize,
    asked: &mut HashMap<Root, bool>,
) -> Result<Vec<FetchedEnvelope>, ReadError> {
    let mut used = 0;
    let mut limit = AnswerLimit {
        asked,
        used: &mut used,
        cap: MAX_ENVELOPE_RESPONSE_BYTES,
    };
    let mut out = Vec::new();
    loop {
        if out.len() == expected {
            let ended = within(per_chunk, Deadline::PerChunk, at_end(io)).await?;
            if !ended {
                return Err(ReadError::TooManyChunks {
                    max: expected as u64,
                });
            }
            break;
        }
        let chunk = within(per_chunk, Deadline::PerChunk, async {
            read_one::<E, _>(io, contexts, max_ssz, &mut limit).await
        })
        .await?;
        match chunk {
            None => break,
            Some(One::Error) => {
                let ended = within(per_chunk, Deadline::PerChunk, at_end(io)).await?;
                if !ended {
                    return Err(ReadError::DataAfterError);
                }
                break;
            }
            Some(One::Success(envelope)) => out.push(envelope),
        }
    }
    Ok(out)
}

impl<E: EthSpec> request_response::Codec for EnvelopeCodec<E> {
    type Protocol = EnvelopeProtocol;
    type Request = BlocksByRootV2Request;
    type Response = Vec<FetchedEnvelope>;

    async fn read_request<T>(&mut self, _: &Self::Protocol, _: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "execution_payload_envelopes_by_root is outbound only",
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
        let expected = self
            .expected
            .take()
            .ok_or_else(|| io::Error::other("read_response before write_request"))?;
        let mut asked = self
            .asked
            .take()
            .ok_or_else(|| io::Error::other("read_response before write_request"))?;
        let max_ssz =
            caps::max_size::<E>(ObjectKind::SignedExecutionPayloadEnvelope, ForkName::Gloas)
                .expect("a gloas envelope has an SSZ bound");
        let deadlines = self.deadlines;
        let contexts = Arc::clone(&self.contexts);
        let exchange = async {
            let mut first = [0u8; 1];
            let n = within(deadlines.ttfb, Deadline::Ttfb, async {
                io.read(&mut first).await.map_err(ReadError::Io)
            })
            .await?;
            if n == 0 {
                return Ok(Vec::new());
            }
            let mut stream = (&first[..n]).chain(&mut *io);
            read_chunks::<E, _>(
                &mut stream,
                &contexts,
                expected,
                deadlines.per_chunk,
                max_ssz,
                &mut asked,
            )
            .await
        };
        within(deadlines.total, Deadline::Total, exchange)
            .await
            .map_err(io::Error::from)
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
        self.expected = Some(n);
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
            "execution_payload_envelopes_by_root is outbound only",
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

    async fn read(roots: Vec<Root>, wire: Vec<u8>) -> io::Result<Vec<FetchedEnvelope>> {
        let mut codec = EnvelopeCodec::<E>::new(contexts(), Deadlines::default());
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

    /// The first chunk fits. The second chunk's declared length is under the SSZ bound, and the
    /// two shares together are over one response. The read stops instead of buffering the body.
    #[tokio::test]
    async fn a_response_past_its_byte_cap_is_cut_off() {
        let root = Root::repeat_byte(1);
        let first = chunk(GLOAS_DIGEST, &signed(root, gloas_slot()));
        let wire = [first, declared(GLOAS_DIGEST, 1 << 20)].concat();
        let err = read(vec![root, Root::repeat_byte(2)], wire)
            .await
            .expect_err("the second share does not fit");
        let cutoff = matches!(
            err.get_ref()
                .and_then(|inner| inner.downcast_ref::<ReadError>()),
            Some(ReadError::EnvelopeShare { .. })
        );
        assert!(
            cutoff,
            "summed response bytes over the cap are cut off, got {err}"
        );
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
        let err = read(vec![root, root], [one.clone(), one].concat())
            .await
            .expect_err("the second copy is refused");
        assert!(peer_fault(err), "a repeated envelope is a peer fault");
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
}
