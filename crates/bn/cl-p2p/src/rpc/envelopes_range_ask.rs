//! Our own `ExecutionPayloadEnvelopesByRange` v1 requests. Outbound only.
//! [`super::envelopes_range`] answers peers when the service has a store and `serve_envelopes` is
//! not false.

use super::codec::{Deadline, Deadlines, ReadError};
use super::envelopes::{
    finish, read_chunks, ChunkRead, EnvelopePlace, FetchedEnvelopes, ENVELOPE_REQUEST_TIME,
    MAX_ENVELOPE_BYTES,
};
use super::outbound::OutboundError;
use super::MAX_CONCURRENT_REQUESTS;
use consensus_types::EthSpec;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::PeerId;
use p2p_wire::rpc::codec::{encode_request, ContextTable};
use p2p_wire::rpc::messages::EnvelopesByRangeV1Request;
use p2p_wire::rpc::protocols::{Protocol, Request, MAX_REQUEST_PAYLOADS};
use std::io;
use std::marker::PhantomData;
use std::sync::Arc;
use tokio::sync::{oneshot, Semaphore};
use tokio::time::Instant;

/// The protocol of our own range requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeRangeProtocol;

impl AsRef<str> for EnvelopeRangeProtocol {
    fn as_ref(&self) -> &str {
        Protocol::EnvelopesByRangeV1.id()
    }
}

/// One request of a caller. The peer is named.
#[derive(Debug, Clone, Copy)]
pub struct EnvelopesRangeAsk {
    /// The peer to ask.
    pub peer: PeerId,
    /// The first slot.
    pub start_slot: u64,
    /// How many slots, at most [`MAX_REQUEST_PAYLOADS`].
    pub count: u64,
}

/// One outbound range request: where its answer goes, and its place.
pub(crate) type OpenEnvelopesRange = (
    oneshot::Sender<Result<FetchedEnvelopes, OutboundError>>,
    EnvelopePlace,
);

/// A range request that went out.
#[derive(Debug)]
pub struct EnvelopesRangeAsked {
    /// The peer asked.
    pub peer: PeerId,
    /// What it was asked for.
    pub request: EnvelopesByRangeV1Request,
    /// The envelopes, or why there are none. Dropping it gives the answer up.
    pub answer: oneshot::Receiver<Result<FetchedEnvelopes, OutboundError>>,
    /// Held until this value, and every clone, is dropped.
    pub place: EnvelopePlace,
}

/// Why no peer was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnvelopeRangeNotAsked {
    /// The peer is not there, or cannot serve the range.
    #[error("no connected peer can be asked for this envelope range")]
    NoPeer,
    /// The count does not fit one request of 128, or two answers are already open.
    #[error("the range does not fit one envelope request")]
    Overloaded,
}

/// The codec of one outbound stream. Clones share [`MAX_ENVELOPE_BYTES`].
#[derive(Debug, Clone)]
pub struct EnvelopeRangeCodec<E: EthSpec> {
    contexts: Arc<ContextTable>,
    deadlines: Deadlines,
    bytes: Arc<Semaphore>,
    asked: Option<EnvelopesByRangeV1Request>,
    _spec: PhantomData<fn() -> E>,
}

impl<E: EthSpec> EnvelopeRangeCodec<E> {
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
) -> request_response::Behaviour<EnvelopeRangeCodec<E>> {
    request_response::Behaviour::with_codec(
        EnvelopeRangeCodec::new(contexts, deadlines),
        [(EnvelopeRangeProtocol, ProtocolSupport::Outbound)],
        request_response::Config::default()
            .with_request_timeout(ENVELOPE_REQUEST_TIME)
            .with_max_concurrent_streams(MAX_CONCURRENT_REQUESTS),
    )
}

/// Slots of one answer: inside the range, strictly ascending.
struct Seen {
    start: u64,
    end: u64,
    previous: Option<u64>,
}

impl Seen {
    fn accept(&mut self, slot: u64) -> Result<(), ReadError> {
        if !(self.start..self.end).contains(&slot) || self.previous.is_some_and(|prev| slot <= prev)
        {
            return Err(ReadError::EnvelopeRange { slot });
        }
        self.previous = Some(slot);
        Ok(())
    }
}

impl<E: EthSpec> request_response::Codec for EnvelopeRangeCodec<E> {
    type Protocol = EnvelopeRangeProtocol;
    type Request = EnvelopesByRangeV1Request;
    type Response = FetchedEnvelopes;

    async fn read_request<T>(&mut self, _: &Self::Protocol, _: &mut T) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this codec is only for our own execution_payload_envelopes_by_range requests",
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
        let request = self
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
        let mut seen = Seen {
            start: request.start_slot,
            end: request.start_slot.saturating_add(request.count),
            previous: None,
        };
        let read = read_chunks::<E, _, _>(
            &mut stream,
            ChunkRead {
                contexts: &contexts,
                per_chunk: deadlines.per_chunk,
                until,
                pool: &pool,
                max: request.count,
            },
            &mut out,
            |envelope| seen.accept(envelope.slot),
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
        if request.count == 0
            || request.count > MAX_REQUEST_PAYLOADS
            || request.start_slot.checked_add(request.count).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an envelope range names 1 to 128 slots",
            ));
        }
        let bytes = encode_request(&Request::EnvelopesByRange(request))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        io.write_all(&bytes).await?;
        io.flush().await?;
        self.asked = Some(request);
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
            "this codec is only for our own execution_payload_envelopes_by_range requests",
        ))
    }
}
