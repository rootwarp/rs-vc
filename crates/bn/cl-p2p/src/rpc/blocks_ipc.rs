//! The production [`BlockSource`] (#146): [`IpcBlocks`], cl-store's `GetChainHead` (the split
//! point, `finalized_slot`, and the block floor, `earliest_available_slot`) and `GetBlocksByRange` (the finalized half), and cl-chain's
//! `ReqRespService/BlocksByRange` (the rest); for BeaconBlocksByHead, cl-store's parent walk
//! `GetBlocksByHead`, read as the store half (#230); for BeaconBlocksByRoot, cl-chain's
//! `BlocksByRoot` and cl-store's `GetBlocksByRoot`, whose bodies name a root it holds
//! unfinalized in place of a block.
//!
//! - **Contract.** Every stream is read through the `ipc` contract layer ([`Link::open`] on
//!   [`Inbound::from_server`]): the server's hello first, `seq` strictly from 1, and each
//!   envelope's fork digest checked against its slot's fork ([`Link::check_envelope`]), the
//!   fork the block is then decoded with. An envelope dropped by those checks, of another type
//!   than `PAYLOAD_TYPE_SIGNED_BEACON_BLOCK`, or without a 32-byte root breaks the contract:
//!   `2: ServerError`, never decoded.
//! - **The read stamp.** cl-p2p links no cl-store (`scripts/check-m2a-deps.sh`), so it checks
//!   cl-store's `ReadMeta` itself, as `cl_store::stamp::check_read_meta` does: a store answer or
//!   body without its full stamp breaks the contract. A `GetBlocksByRoot` answer is one read
//!   transaction, so a body with another stamp than the first breaks it too, and so does one with
//!   both a block and an `unfinalized_root`. That the bodies are of the roots asked for, once each
//!   and in order, [`super::blocks_root`] checks of both halves.
//! - **Codes.** A range that cl-store refuses `OUT_OF_RANGE` (below what it has) is
//!   `3: ResourceUnavailable`, any other failed store call `2`, one with nothing stamped or with an
//!   env that cannot be read included ([`super::store_status`]). cl-chain's
//!   error chunk `ERROR_CODE_RESOURCE_UNAVAILABLE` is `3`, any other `2`, `ERROR_CODE_INVALID`
//!   included: cl-p2p built the request, so an invalid one is ours, not the peer's (unlike a
//!   column request's).
//! - **Bounds.** Each step (the call, the server's hello, each body) runs under
//!   [`BLOCK_LOOKUP_TIMEOUT`]; past it the half fails `2` and its stream is dropped, which
//!   cancels the call. Bodies are read one at a time as the answer goes out; a by-root half's
//!   only as far as the peer's send budget reaches, then its stream is dropped
//!   ([`super::blocks_root`]). Messages are capped at `MAX_PAYLOAD_SIZE` plus 64 KiB.

use super::blocks::{
    BlockSource, Blocks, Failed, Half, Lookup, RootItem, RootItems, ServedBlock, StoreHead,
    BLOCK_LOOKUP_TIMEOUT,
};
use super::envelopes_range::{EnvelopePart, ServedEnvelope, MAX_PART_BYTES};
use super::envelopes_root::EnvelopeRootPart;
use super::store_status::store_result_code;
use consensus_types::caps::MAX_PAYLOAD_SIZE;
use ethswarm_proto::chain;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ethswarm_proto::store;
use futures::{Stream, StreamExt as _};
use ipc::envelope::Envelopes;
use ipc::frame::{InFrame, Inbound};
use ipc::link::{Accepted, Guarded};
use ipc::Link;
use p2p_wire::rpc::protocols::ResultCode;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;
use tonic::transport::Channel;
use tonic::Status;

/// The largest message either client decodes: one block of `MAX_PAYLOAD_SIZE` and its framing.
const MAX_MESSAGE_BYTES: usize = MAX_PAYLOAD_SIZE + 64 * 1024;

/// The blocks of an answer from cl-store and cl-chain (see the module docs).
#[derive(Clone, Debug)]
pub struct IpcBlocks {
    store: store::store_service_client::StoreServiceClient<Channel>,
    chain: chain::req_resp_service_client::ReqRespServiceClient<Channel>,
    link: Link,
}

impl IpcBlocks {
    /// Asks cl-store over `store` and cl-chain over `chain`, holding their streams to `link`.
    #[must_use]
    pub fn new(store: Channel, chain: Channel, link: Link) -> Self {
        Self {
            store: store::store_service_client::StoreServiceClient::new(store)
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
            chain: chain::req_resp_service_client::ReqRespServiceClient::new(chain)
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
            link,
        }
    }
}

impl BlockSource for IpcBlocks {
    fn finalized_slot(&self) -> Lookup<u64> {
        let head = self.store_head();
        Box::pin(async move { Ok(head.await?.finalized) })
    }

    fn store_head(&self) -> Lookup<StoreHead> {
        let mut store = self.store.clone();
        Box::pin(async move {
            let head = within(
                BLOCK_LOOKUP_TIMEOUT,
                store.get_chain_head(store::GetChainHeadRequest {}),
            )
            .await?
            .map_err(|status| call_failed(Half::Store, &status))?;
            store_head(head.get_ref())
        })
    }

    fn blocks(&self, half: Half, start_slot: u64, count: u64) -> Lookup<Blocks> {
        let (link, hello) = (self.link.clone(), Some(self.link.local()));
        let step = BLOCK_LOOKUP_TIMEOUT;
        let failed = move |status: Status| call_failed(half, &status);
        match half {
            Half::Store => {
                let mut store = self.store.clone();
                let request = store::GetBlocksByRangeRequest {
                    start_slot,
                    count,
                    include_envelopes: false,
                    hello,
                };
                Box::pin(async move {
                    let call = within(step, store.get_blocks_by_range(request)).await?;
                    Ok(read_blocks(
                        link,
                        call.map_err(failed)?.into_inner(),
                        half,
                        step,
                    ))
                })
            }
            Half::Chain => {
                let mut chain = self.chain.clone();
                let request = chain::BlocksByRangeRequest {
                    start_slot,
                    count,
                    hello,
                };
                Box::pin(async move {
                    let call = within(step, chain.blocks_by_range(request)).await?;
                    Ok(read_blocks(
                        link,
                        call.map_err(failed)?.into_inner(),
                        half,
                        step,
                    ))
                })
            }
        }
    }

    fn by_head(&self, root: [u8; 32], count: u64) -> Lookup<Blocks> {
        let (link, hello) = (self.link.clone(), Some(self.link.local()));
        let mut store = self.store.clone();
        let request = store::GetBlocksByHeadRequest {
            root: root.to_vec(),
            count,
            hello,
        };
        let step = BLOCK_LOOKUP_TIMEOUT;
        Box::pin(async move {
            let call = within(step, store.get_blocks_by_head(request)).await?;
            let stream = call.map_err(|status| call_failed(Half::Store, &status))?;
            Ok(read_blocks(link, stream.into_inner(), Half::Store, step))
        })
    }

    fn by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<RootItems> {
        let (link, hello) = (self.link.clone(), Some(self.link.local()));
        let roots = roots.iter().map(|root| root.to_vec()).collect();
        let step = BLOCK_LOOKUP_TIMEOUT;
        let failed = move |status: Status| call_failed(half, &status);
        let (mut chain, mut store) = (self.chain.clone(), self.store.clone());
        Box::pin(async move {
            if half == Half::Store {
                let request = store::GetBlocksByRootRequest { roots, hello };
                let call = within(step, store.get_blocks_by_root(request)).await?;
                return Ok(read_by_root(link, call.map_err(failed)?.into_inner(), step));
            }
            let request = chain::BlocksByRootRequest { roots, hello };
            let call = within(step, chain.blocks_by_root(request)).await?;
            let blocks = read_blocks(link, call.map_err(failed)?.into_inner(), half, step);
            Ok(Box::pin(blocks.map(|block| block.map(RootItem::Block))) as RootItems)
        })
    }

    /// The whole answer under one [`BLOCK_LOOKUP_TIMEOUT`], read as fast as it comes.
    fn envelopes(&self, half: Half, start_slot: u64, count: u64) -> Lookup<EnvelopePart> {
        let (link, hello) = (self.link.clone(), Some(self.link.local()));
        let (mut chain, mut store) = (self.chain.clone(), self.store.clone());
        let read = async move {
            let (envelopes, next_slot) = match half {
                Half::Store => {
                    let request = store::GetEnvelopesByRangeRequest {
                        start_slot,
                        count,
                        hello,
                    };
                    let call = store.get_envelopes_by_range(request).await;
                    let stream = call.map_err(|status| call_failed(half, &status))?;
                    read_part(&link, stream.into_inner(), half).await?
                }
                Half::Chain => {
                    let request = chain::PayloadEnvelopesByRangeRequest {
                        start_slot,
                        count,
                        hello,
                    };
                    let call = chain.payload_envelopes_by_range(request).await;
                    let stream = call.map_err(|status| call_failed(half, &status))?;
                    read_part(&link, stream.into_inner(), half).await?
                }
            };
            Ok(EnvelopePart {
                envelopes,
                next_slot,
            })
        };
        Box::pin(async move { within(BLOCK_LOOKUP_TIMEOUT, read).await? })
    }

    /// As [`Self::envelopes`].
    fn envelopes_by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<EnvelopeRootPart> {
        let (link, hello) = (self.link.clone(), Some(self.link.local()));
        let (mut chain, mut store) = (self.chain.clone(), self.store.clone());
        let roots = roots.iter().map(|root| root.to_vec()).collect();
        let read = async move {
            let (envelopes, next) = match half {
                Half::Store => {
                    let request = store::GetEnvelopesByRootRequest { roots, hello };
                    let call = store.get_envelopes_by_root(request).await;
                    let stream = call.map_err(|status| call_failed(half, &status))?;
                    read_part(&link, stream.into_inner(), half).await?
                }
                Half::Chain => {
                    let request = chain::PayloadEnvelopesByRootRequest { roots, hello };
                    let call = chain.payload_envelopes_by_root(request).await;
                    let stream = call.map_err(|status| call_failed(half, &status))?;
                    read_part(&link, stream.into_inner(), half).await?
                }
            };
            Ok(EnvelopeRootPart {
                envelopes,
                next_index: usize::try_from(next).unwrap_or(usize::MAX),
            })
        };
        Box::pin(async move { within(BLOCK_LOOKUP_TIMEOUT, read).await? })
    }
}

/// One body of an envelope answer.
enum PartBody {
    Envelope(Envelope),
    /// The last body, with its `next_slot` or `next_index`.
    End(u64),
}

/// The body of an envelope answer, read as a [`PartBody`].
trait EnvelopeBody {
    fn read(self) -> Result<PartBody, Failed>;
}

impl EnvelopeBody for store::GetEnvelopesByRangeResponseBody {
    fn read(self) -> Result<PartBody, Failed> {
        check_read_meta(self.meta.as_ref())?;
        store_part_body(self.envelope, self.error, self.next_slot)
    }
}

impl EnvelopeBody for store::GetEnvelopesByRootResponseBody {
    fn read(self) -> Result<PartBody, Failed> {
        check_read_meta(self.meta.as_ref())?;
        store_part_body(self.envelope, self.error, self.next_index.map(u64::from))
    }
}

/// A stamped body of cl-store: exactly one of an envelope, an error and the `next` of the last body.
fn store_part_body(
    envelope: Option<Envelope>,
    error: Option<ethswarm_proto::common::Error>,
    next: Option<u64>,
) -> Result<PartBody, Failed> {
    match (envelope, error, next) {
        (_, Some(e), _) => Err(store_refused(&e)),
        (Some(envelope), None, None) => Ok(PartBody::Envelope(envelope)),
        (None, None, Some(next)) => Ok(PartBody::End(next)),
        _ => Err(contract("a store body of no known shape")),
    }
}

impl EnvelopeBody for chain::PayloadEnvelopesByRangeResponseBody {
    fn read(self) -> Result<PartBody, Failed> {
        chain_part_body(self.item, self.next_slot)
    }
}

impl EnvelopeBody for chain::PayloadEnvelopesByRootResponseBody {
    fn read(self) -> Result<PartBody, Failed> {
        chain_part_body(self.item, self.next_index.map(u64::from))
    }
}

/// A body of cl-chain: a chunk, or the `next` of the last body.
fn chain_part_body(
    item: Option<chain::ResponseChunk>,
    next: Option<u64>,
) -> Result<PartBody, Failed> {
    match (item, next) {
        (None, Some(next)) => Ok(PartBody::End(next)),
        (item, None) => chain_envelope(item).map(PartBody::Envelope),
        _ => Err(contract("a chain body of no known shape")),
    }
}

/// The envelopes of the whole answer `stream` of `half`, at most [`MAX_PART_BYTES`] of SSZ, and the
/// `next_slot` or `next_index` of its last body. The contract layer fails a stream that ends without
/// that body.
async fn read_part<S, T>(
    link: &Link,
    stream: S,
    half: Half,
) -> Result<(Vec<ServedEnvelope>, u64), Failed>
where
    S: Stream<Item = Result<T, Status>> + Unpin + Send,
    T: InFrame + Send,
    T::Body: Envelopes + EnvelopeBody + Send,
{
    let broken = |e: ipc::ContractError| contract(format!("{}: {}", half.label(), e.detail()));
    let mut bodies = link
        .open(Inbound::from_server(stream))
        .await
        .map_err(broken)?;
    let (mut envelopes, mut bytes, mut end) = (Vec::new(), 0usize, None);
    while let Some(accepted) = bodies.body().await.map_err(broken)? {
        if let Some((_, reason)) = accepted.dropped.first() {
            return Err(contract(format!("an envelope dropped: {reason}")));
        }
        let envelope = match accepted.body.read()? {
            PartBody::Envelope(envelope) => envelope,
            PartBody::End(next) => {
                end = Some(next);
                continue;
            }
        };
        if envelope.payload_type != PayloadType::SignedExecutionPayloadEnvelope as i32 {
            let why = format!("payload_type {} for an envelope", envelope.payload_type);
            return Err(contract(why));
        }
        link.check_envelope(&envelope)
            .map_err(|e| contract(format!("a payload envelope: {e}")))?;
        let root = <[u8; 32]>::try_from(envelope.root.as_slice())
            .map_err(|_| contract("a payload envelope without a 32-byte root"))?;
        bytes = bytes.saturating_add(envelope.ssz.len());
        if bytes > MAX_PART_BYTES {
            return Err(contract(format!(
                "an answer of over {MAX_PART_BYTES} bytes"
            )));
        }
        envelopes.push(ServedEnvelope {
            slot: envelope.slot,
            root,
            ssz: envelope.ssz,
        });
    }
    let next = end.ok_or_else(|| contract("an answer without its last body"))?;
    Ok((envelopes, next))
}

/// cl-store's `GetBlocksByRoot` answer `stream`, a body at a time, each step within `step`: a
/// body without its block or an error names a root cl-store holds unfinalized. Every body has the
/// stamp of the first. The first failure ends it, and drops the stream.
fn read_by_root<S>(link: Link, stream: S, step: Duration) -> RootItems
where
    S: Stream<Item = Result<store::GetBlocksByRootResponse, Status>> + Unpin + Send + 'static,
{
    let mut stamp = None;
    read_items(link, stream, Half::Store, step, move |link, accepted| {
        root_item(link, accepted, &mut stamp)
    })
}

/// The read stamp of a body: `as_of_seq`, `as_of_root` and `as_of_slot`.
type Stamp = (u64, Vec<u8>, u64);

/// One accepted body of cl-store's `GetBlocksByRoot` answer: its block, or the root it holds
/// unfinalized. `stamp` is that of the bodies before it, `None` for the first.
fn root_item(
    link: &Link,
    accepted: Accepted<store::GetBlocksByRootResponseBody>,
    stamp: &mut Option<Stamp>,
) -> Result<RootItem, Failed> {
    let body = &accepted.body;
    if body.error.is_some() {
        return served(link, accepted).map(RootItem::Block);
    }
    check_read_meta(body.meta.as_ref())?;
    let read = body
        .meta
        .as_ref()
        .map(|m| (m.as_of_seq, m.as_of_root.clone(), m.as_of_slot));
    if stamp.is_some() && *stamp != read {
        return Err(contract("store bodies of one answer with two stamps"));
    }
    *stamp = read;
    if body.block.is_some() {
        if !body.unfinalized_root.is_empty() {
            return Err(contract(
                "a store body with a block and an unfinalized root",
            ));
        }
        return served(link, accepted).map(RootItem::Block);
    }
    let root = <[u8; 32]>::try_from(body.unfinalized_root.as_slice())
        .map_err(|_| contract("a store body with neither a block nor a 32-byte root"))?;
    Ok(RootItem::Unfinalized(root))
}

/// `step` around one IPC step; past it the step fails `2` (`timeout`).
async fn within<T>(step: Duration, future: impl Future<Output = T>) -> Result<T, Failed> {
    tokio::time::timeout(step, future)
        .await
        .map_err(|_| Failed::server_error("timeout", format!("no answer within {step:?}")))
}

fn contract(why: impl Into<String>) -> Failed {
    Failed::server_error("contract", why)
}

/// cl-store's read stamp, as `cl_store::stamp::check_read_meta` holds it: `as_of_seq`, a
/// 32-byte `as_of_root` and `as_of_slot`, none of them zero.
pub(super) fn check_read_meta(meta: Option<&store::ReadMeta>) -> Result<(), Failed> {
    match meta {
        Some(m) if m.as_of_seq > 0 && m.as_of_root.len() == 32 && m.as_of_slot > 0 => Ok(()),
        _ => Err(contract("a store answer without its full ReadMeta")),
    }
}

/// The body of one block of a range answer: its envelope, or why there is none.
pub(crate) trait BlockBody {
    fn envelope(self) -> Result<Envelope, Failed>;
}

/// An error cl-store sent in the stream, after it accepted the call: a failure of the store, `2`.
fn store_refused(error: &ethswarm_proto::common::Error) -> Failed {
    Failed::server_error("refused", format!("refused: {}", error.detail))
}

/// An error cl-chain sent in the stream: `ERROR_CODE_RESOURCE_UNAVAILABLE` is `3`, any other
/// `2`.
fn refused(code: i32, detail: &str) -> Failed {
    let code = match ErrorCode::try_from(code) {
        Ok(ErrorCode::ResourceUnavailable) => ResultCode::ResourceUnavailable,
        _ => ResultCode::ServerError,
    };
    Failed {
        code,
        kind: "refused",
        why: format!("refused: {detail}"),
    }
}

impl BlockBody for store::GetBlocksByRangeResponseBody {
    fn envelope(self) -> Result<Envelope, Failed> {
        check_read_meta(self.meta.as_ref())?;
        if let Some(e) = self.error {
            return Err(store_refused(&e));
        }
        self.item
            .ok_or_else(|| contract("a store body without its block"))
    }
}

impl BlockBody for store::GetBlocksByHeadResponseBody {
    fn envelope(self) -> Result<Envelope, Failed> {
        check_read_meta(self.meta.as_ref())?;
        if let Some(e) = self.error {
            return Err(store_refused(&e));
        }
        self.block
            .ok_or_else(|| contract("a store body without its block"))
    }
}

impl BlockBody for store::GetBlocksByRootResponseBody {
    fn envelope(self) -> Result<Envelope, Failed> {
        check_read_meta(self.meta.as_ref())?;
        if let Some(e) = self.error {
            return Err(store_refused(&e));
        }
        self.block
            .ok_or_else(|| contract("a store body without its block"))
    }
}

impl BlockBody for chain::BlocksByRootResponseBody {
    fn envelope(self) -> Result<Envelope, Failed> {
        chain_envelope(self.item)
    }
}

impl BlockBody for chain::BlocksByRangeResponseBody {
    fn envelope(self) -> Result<Envelope, Failed> {
        chain_envelope(self.item)
    }
}

/// The envelope of cl-chain's chunk `item`, or the refusal it carries.
fn chain_envelope(item: Option<chain::ResponseChunk>) -> Result<Envelope, Failed> {
    match item.and_then(|item| item.result) {
        Some(chain::response_chunk::Result::Chunk(envelope)) => Ok(envelope),
        Some(chain::response_chunk::Result::Error(e)) => Err(refused(e.code, &e.detail)),
        // `Envelopes::check_shape` refuses a chunk with neither.
        None => Err(contract("an empty chunk")),
    }
}

/// The store's finalized slot and block floor from its `GetChainHead` answer, which must carry its
/// stamp.
pub(crate) fn store_head(head: &store::GetChainHeadResponse) -> Result<StoreHead, Failed> {
    check_read_meta(head.meta.as_ref())?;
    Ok(StoreHead {
        finalized: head.finalized_slot,
        block_floor: head.earliest_available_slot,
    })
}

/// What a call of `half` that failed with `status` ends the answer with: cl-store's own
/// `OUT_OF_RANGE` is `3`, any other failure `2`.
pub(crate) fn call_failed(half: Half, status: &Status) -> Failed {
    let code = match half {
        Half::Store => store_result_code(status),
        Half::Chain => ResultCode::ServerError,
    };
    Failed {
        code,
        kind: "status",
        why: format!("{:?}: {}", status.code(), status.message()),
    }
}

/// One accepted body as a block.
fn served<B: BlockBody>(link: &Link, accepted: Accepted<B>) -> Result<ServedBlock, Failed> {
    if let Some((_, reason)) = accepted.dropped.first() {
        return Err(contract(format!("an envelope dropped: {reason}")));
    }
    let envelope = accepted.body.envelope()?;
    if envelope.payload_type != PayloadType::SignedBeaconBlock as i32 {
        let why = format!("payload_type {} in a block answer", envelope.payload_type);
        return Err(contract(why));
    }
    let fork = link
        .check_envelope(&envelope)
        .map_err(|e| contract(format!("a block envelope: {e}")))?
        .fork;
    let root = <[u8; 32]>::try_from(envelope.root.as_slice())
        .map_err(|_| contract("a block envelope without a 32-byte root"))?;
    Ok(ServedBlock {
        slot: envelope.slot,
        root,
        fork,
        ssz: envelope.ssz,
    })
}

/// Where a half's stream is.
enum Reading<S> {
    Opening(Inbound<S>),
    Open(Box<Guarded<S>>),
    Done,
}

/// The blocks of `half`'s response `stream` (see the module docs), each step within `step`.
/// The first failure ends them, and drops the stream.
pub(crate) fn read_blocks<S, T>(link: Link, stream: S, half: Half, step: Duration) -> Blocks
where
    S: Stream<Item = Result<T, Status>> + Unpin + Send + 'static,
    T: InFrame + Send + 'static,
    T::Body: Envelopes + BlockBody + Send,
{
    read_items(link, stream, half, step, served)
}

/// What `item` makes of each body of `half`'s response `stream`, one at a time as it is read,
/// each step within `step`. The first failure ends them, and drops the stream.
fn read_items<S, T, I, F>(
    link: Link,
    stream: S,
    half: Half,
    step: Duration,
    item: F,
) -> Pin<Box<dyn Stream<Item = Result<I, Failed>> + Send>>
where
    S: Stream<Item = Result<T, Status>> + Unpin + Send + 'static,
    T: InFrame + Send + 'static,
    T::Body: Envelopes + Send,
    I: Send + 'static,
    F: FnMut(&Link, Accepted<T::Body>) -> Result<I, Failed> + Send + 'static,
{
    let broken = move |e: ipc::ContractError| contract(format!("{}: {}", half.label(), e.detail()));
    let start = (Reading::Opening(Inbound::from_server(stream)), link, item);
    Box::pin(futures::stream::unfold(
        start,
        move |(state, link, mut item)| async move {
            let mut guarded = match state {
                Reading::Opening(inbound) => match within(step, link.open(inbound)).await {
                    Ok(Ok(guarded)) => Box::new(guarded),
                    Ok(Err(e)) => return Some((Err(broken(e)), (Reading::Done, link, item))),
                    Err(timeout) => return Some((Err(timeout), (Reading::Done, link, item))),
                },
                Reading::Open(guarded) => guarded,
                Reading::Done => return None,
            };
            let next = match within(step, guarded.body()).await {
                Ok(Ok(Some(accepted))) => item(&link, accepted),
                Ok(Ok(None)) => return None,
                Ok(Err(e)) => Err(broken(e)),
                Err(timeout) => Err(timeout),
            };
            let state = match next {
                Ok(_) => Reading::Open(guarded),
                Err(_) => Reading::Done,
            };
            Some((next, (state, link, item)))
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::blocks::testing::chain;
    use crate::rpc::blocks::ServedBlock;
    use consensus_types::Minimal;
    use ethswarm_proto::common::{Envelope, Error, ErrorCode, Hello, PayloadType};
    use ipc::envelope::DigestTable;
    use ipc::error::{to_status, wire_error};
    use ipc::frame::OutFrame;
    use network_config::{ForkName, ForkSchedule, ScheduledFork};
    use p2p_wire::rpc::protocols::ResultCode;
    use p2p_wire::testkit::{FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST};
    use prost::Message as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use store::ReadMeta;
    use tonic::Code;

    /// The fixture link: Fulu at epoch 0, its BPO digest at 2, Gloas at 4 (minimal preset).
    fn link() -> Link {
        let at = |version, epoch| ScheduledFork { version, epoch };
        let schedule = ForkSchedule::new(at([6, 0, 0, 1], 0), at([7, 0, 0, 1], 4)).unwrap();
        let digests = DigestTable::new(vec![
            (0, ForkName::Fulu, FULU_DIGEST),
            (2, ForkName::Fulu, FULU_BPO_DIGEST),
            (4, ForkName::Gloas, GLOAS_DIGEST),
        ])
        .unwrap();
        let hello = Hello {
            api_version: 1,
            min_api_version: 1,
            max_api_version: 1,
            ..Default::default()
        };
        Link::new::<Minimal>(hello, 1, schedule, digests)
    }

    fn server_hello(link: &Link) -> Hello {
        Hello {
            generation: 7,
            ..link.local()
        }
    }

    fn meta() -> Option<ReadMeta> {
        Some(ReadMeta {
            as_of_seq: 3,
            as_of_root: vec![9; 32],
            as_of_slot: 40,
            execution_optimistic: false,
            finalized: true,
        })
    }

    /// The envelope of `block` at `seq`, with the digest of its slot's epoch.
    fn envelope(block: &ServedBlock, seq: u64) -> Envelope {
        Envelope {
            fork_digest: link().fork_digest_at_slot(block.slot).unwrap().to_vec(),
            slot: block.slot,
            root: block.root.to_vec(),
            ssz: block.ssz.clone(),
            payload_type: PayloadType::SignedBeaconBlock as i32,
            trace_id: Vec::new(),
            seq,
        }
    }

    fn store_body(item: Envelope, meta: Option<ReadMeta>) -> store::GetBlocksByRangeResponse {
        store::GetBlocksByRangeResponse::body(store::GetBlocksByRangeResponseBody {
            item: Some(item),
            meta,
            error: None,
        })
    }

    fn head_body(
        block: Option<Envelope>,
        meta: Option<ReadMeta>,
        error: Option<Error>,
    ) -> store::GetBlocksByHeadResponse {
        store::GetBlocksByHeadResponse::body(store::GetBlocksByHeadResponseBody {
            block,
            meta,
            error,
        })
    }

    fn chain_chunk(item: Envelope) -> chain::BlocksByRangeResponse {
        chain::BlocksByRangeResponse::body(chain::BlocksByRangeResponseBody {
            item: Some(chain::ResponseChunk {
                result: Some(chain::response_chunk::Result::Chunk(item)),
            }),
        })
    }

    fn chain_error(code: ErrorCode) -> chain::BlocksByRangeResponse {
        chain::BlocksByRangeResponse::body(chain::BlocksByRangeResponseBody {
            item: Some(chain::ResponseChunk {
                result: Some(chain::response_chunk::Result::Error(Error {
                    code: code as i32,
                    detail: "refused".into(),
                })),
            }),
        })
    }

    /// What [`read_blocks`] makes of `frames`, to the end of the stream.
    async fn read<T>(frames: Vec<T>, half: Half) -> Vec<Result<ServedBlock, Failed>>
    where
        T: InFrame + Send + 'static,
        T::Body: Envelopes + BlockBody + Send,
    {
        let stream = futures::stream::iter(frames.into_iter().map(Ok));
        read_blocks(link(), stream, half, Duration::from_secs(2))
            .collect()
            .await
    }

    /// A `GetChainHead` answer of `meta` whose `finalized_slot` (8) is `finalized`, as cl-store
    /// writes it.
    fn head(meta: Option<ReadMeta>, finalized: u64) -> store::GetChainHeadResponse {
        let mut bytes = store::GetChainHeadResponse {
            head_slot: 40,
            head_root: vec![9; 32],
            meta,
            ..Default::default()
        }
        .encode_to_vec();
        prost::encoding::uint64::encode(8, &finalized, &mut bytes);
        store::GetChainHeadResponse::decode(bytes.as_slice()).unwrap()
    }

    fn code_of(failed: &Failed) -> ResultCode {
        failed.code
    }

    /// #146: cl-p2p links no cl-store, so it checks the read stamp itself. A store answer
    /// without its full `ReadMeta` (a stamp-less `GetChainHead`, a stamp-less range body)
    /// breaks the contract: `2: ServerError`, never a block or a split point.
    #[tokio::test]
    async fn store_body_without_stamp_refused() {
        let finalized_slot = |r: &store::GetChainHeadResponse| store_head(r).map(|h| h.finalized);
        assert_eq!(finalized_slot(&head(meta(), 20)), Ok(20));
        let floored = store::GetChainHeadResponse {
            earliest_available_slot: 12,
            ..head(meta(), 20)
        };
        let floored = store_head(&floored).map(|h| (h.finalized, h.block_floor));
        assert_eq!(floored, Ok((20, 12)));
        assert_eq!(
            finalized_slot(&head(meta(), 0)),
            Ok(0),
            "finalized at genesis"
        );
        let no_seq = meta().map(|m| ReadMeta { as_of_seq: 0, ..m });
        let short_root = meta().map(|m| ReadMeta {
            as_of_root: vec![9; 31],
            ..m
        });
        let no_slot = meta().map(|m| ReadMeta { as_of_slot: 0, ..m });
        for meta in [None, no_seq, short_root, no_slot] {
            let refused = finalized_slot(&head(meta.clone(), 20)).unwrap_err();
            assert_eq!(code_of(&refused), ResultCode::ServerError, "{meta:?}");
            assert_eq!(refused.kind, "contract");
        }
        let blocks = chain();
        let link = link();
        let served = read(
            vec![
                store::GetBlocksByRangeResponse::hello(server_hello(&link)),
                store_body(envelope(&blocks[0], 1), meta()),
                store_body(envelope(&blocks[1], 2), meta()),
            ],
            Half::Store,
        )
        .await;
        assert_eq!(served, [Ok(blocks[0].clone()), Ok(blocks[1].clone())]);
        let refused = read(
            vec![
                store::GetBlocksByRangeResponse::hello(server_hello(&link)),
                store_body(envelope(&blocks[0], 1), meta()),
                store_body(envelope(&blocks[1], 2), None),
            ],
            Half::Store,
        )
        .await;
        assert_eq!(refused[0], Ok(blocks[0].clone()));
        let failed = refused[1].clone().unwrap_err();
        assert_eq!(
            (failed.code, failed.kind),
            (ResultCode::ServerError, "contract")
        );
        assert_eq!(refused.len(), 2, "nothing after it");
    }

    /// An envelope range answer is read whole. One that breaks the contract is `2` and gives no
    /// envelope: a body without its stamp, another payload type, the digest of another fork, more
    /// bytes than a part has, and no last body. An error of the server keeps its code.
    #[tokio::test]
    async fn an_envelope_part_is_whole_or_fails() {
        type Body = store::GetEnvelopesByRangeResponseBody;
        let link = link();
        let item = |seq, ssz: usize| Envelope {
            fork_digest: GLOAS_DIGEST.to_vec(),
            slot: 32 + seq,
            root: vec![7; 32],
            ssz: vec![0; ssz],
            payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
            trace_id: Vec::new(),
            seq,
        };
        let body = |envelope| Body {
            envelope: Some(envelope),
            meta: meta(),
            ..Default::default()
        };
        let last = || Body {
            meta: meta(),
            next_slot: Some(40),
            ..Default::default()
        };
        let read = |bodies: Vec<Body>| {
            let hello = store::GetEnvelopesByRangeResponse::hello(server_hello(&link));
            let bodies = bodies
                .into_iter()
                .map(store::GetEnvelopesByRangeResponse::body);
            let frames: Vec<_> = std::iter::once(hello).chain(bodies).map(Ok).collect();
            let link = link.clone();
            async move { read_part(&link, futures::stream::iter(frames), Half::Store).await }
        };
        let part = read(vec![body(item(1, 9)), body(item(2, 9)), last()]).await;
        let (envelopes, next) = part.unwrap();
        let slots: Vec<u64> = envelopes.iter().map(|e| e.slot).collect();
        assert_eq!((slots, next), (vec![33, 34], 40));
        let full = read(vec![body(item(1, MAX_PART_BYTES)), last()]).await;
        assert_eq!(full.unwrap().0.len(), 1);

        let no_stamp = |body| Body { meta: None, ..body };
        let block = PayloadType::SignedBeaconBlock as i32;
        for broken in [
            vec![no_stamp(body(item(1, 9))), last()],
            vec![body(item(1, 9)), no_stamp(last())],
            vec![
                body(Envelope {
                    payload_type: block,
                    ..item(1, 9)
                }),
                last(),
            ],
            vec![
                body(Envelope {
                    fork_digest: FULU_DIGEST.to_vec(),
                    ..item(1, 9)
                }),
                last(),
            ],
            vec![body(item(1, MAX_PART_BYTES)), body(item(2, 1)), last()],
            vec![body(item(1, 9))],
        ] {
            let failed = read(broken).await.unwrap_err();
            assert_eq!(failed.code, ResultCode::ServerError, "{failed:?}");
            assert_eq!(failed.kind, "contract", "{failed:?}");
        }
        let refused = Body {
            meta: meta(),
            error: Some(Error {
                code: ErrorCode::ResourceUnavailable as i32,
                detail: "from cl-store".into(),
            }),
            ..Default::default()
        };
        let failed = read(vec![refused]).await.unwrap_err();
        assert_eq!(
            (failed.code, failed.kind),
            (ResultCode::ServerError, "refused")
        );
    }

    /// An envelope answer by root of either half is the envelopes and the `next_index` of its last
    /// body, and fails without that body.
    #[tokio::test]
    async fn an_envelope_part_by_root_ends_with_its_next_index() {
        let link = link();
        let item = |seq| Envelope {
            fork_digest: GLOAS_DIGEST.to_vec(),
            slot: 32 + seq,
            root: vec![7; 32],
            ssz: vec![0; 9],
            payload_type: PayloadType::SignedExecutionPayloadEnvelope as i32,
            trace_id: Vec::new(),
            seq,
        };
        let served = |part: Result<(Vec<ServedEnvelope>, u64), Failed>| {
            let (envelopes, next) = part.unwrap();
            let slots: Vec<u64> = envelopes.iter().map(|e| e.slot).collect();
            (slots, next)
        };

        type Stored = store::GetEnvelopesByRootResponse;
        type StoreBody = store::GetEnvelopesByRootResponseBody;
        let stored = StoreBody {
            envelope: Some(item(1)),
            meta: meta(),
            ..Default::default()
        };
        let last = StoreBody {
            meta: meta(),
            next_index: Some(5),
            ..Default::default()
        };
        for (bodies, whole) in [(vec![stored.clone(), last], true), (vec![stored], false)] {
            let hello = Stored::hello(server_hello(&link));
            let bodies = bodies.into_iter().map(Stored::body);
            let frames: Vec<_> = std::iter::once(hello).chain(bodies).map(Ok).collect();
            let part = read_part(&link, futures::stream::iter(frames), Half::Store).await;
            if whole {
                assert_eq!(served(part), (vec![33], 5));
            } else {
                assert_eq!(part.unwrap_err().kind, "contract");
            }
        }

        type Live = chain::PayloadEnvelopesByRootResponse;
        type ChainBody = chain::PayloadEnvelopesByRootResponseBody;
        let live = ChainBody {
            item: Some(chain::ResponseChunk {
                result: Some(chain::response_chunk::Result::Chunk(item(1))),
            }),
            next_index: None,
        };
        let last = ChainBody {
            item: None,
            next_index: Some(5),
        };
        for (bodies, whole) in [(vec![live.clone(), last], true), (vec![live], false)] {
            let hello = Live::hello(server_hello(&link));
            let bodies = bodies.into_iter().map(Live::body);
            let frames: Vec<_> = std::iter::once(hello).chain(bodies).map(Ok).collect();
            let part = read_part(&link, futures::stream::iter(frames), Half::Chain).await;
            if whole {
                assert_eq!(served(part), (vec![33], 5));
            } else {
                assert_eq!(part.unwrap_err().kind, "contract");
            }
        }
    }

    /// #146: an envelope whose fork digest is not its slot's epoch's, or whose type is not
    /// `SIGNED_BEACON_BLOCK`, or whose root is not 32 bytes, fails the answer (`2`), never
    /// decoded; so does a stream that breaks the frame contract (no hello first, a `seq`
    /// out of order). Each block carries the fork of its slot.
    #[tokio::test]
    async fn envelope_digest_or_type_mismatch_fails() {
        let blocks = chain();
        let gloas = blocks.iter().find(|b| b.slot >= 32).unwrap();
        let link = link();
        let hello = || chain::BlocksByRangeResponse::hello(server_hello(&link));
        let served = read(vec![hello(), chain_chunk(envelope(gloas, 1))], Half::Chain).await;
        assert_eq!(served, [Ok(gloas.clone())]);
        assert_eq!(served[0].as_ref().unwrap().fork, ForkName::Gloas);
        let wrong_digest = Envelope {
            fork_digest: FULU_DIGEST.to_vec(),
            ..envelope(gloas, 1)
        };
        let wrong_type = Envelope {
            payload_type: PayloadType::DataColumnSidecar as i32,
            ..envelope(&blocks[0], 1)
        };
        let short_root = Envelope {
            root: vec![1; 31],
            ..envelope(&blocks[0], 1)
        };
        for (case, frames) in [
            ("digest", vec![hello(), chain_chunk(wrong_digest)]),
            ("type", vec![hello(), chain_chunk(wrong_type)]),
            ("root", vec![hello(), chain_chunk(short_root)]),
            ("no hello", vec![chain_chunk(envelope(&blocks[0], 1))]),
            (
                "seq",
                vec![
                    hello(),
                    chain_chunk(envelope(&blocks[0], 1)),
                    chain_chunk(envelope(&blocks[1], 1)),
                ],
            ),
        ] {
            let served = read(frames, Half::Chain).await;
            let failed = served.last().unwrap().clone().unwrap_err();
            assert_eq!(failed.code, ResultCode::ServerError, "{case}");
            assert_eq!(failed.kind, "contract", "{case}");
        }
    }

    /// #146: cl-chain's error chunk ends the chain half: `ERROR_CODE_RESOURCE_UNAVAILABLE` is
    /// `3`; anything else is `2`, `ERROR_CODE_INVALID` too (cl-p2p built the request, so an
    /// invalid one is ours, not the peer's). A chain call that failed outright is `2`.
    #[tokio::test]
    async fn chain_error_codes_map() {
        let link = link();
        for (error, code) in [
            (
                ErrorCode::ResourceUnavailable,
                ResultCode::ResourceUnavailable,
            ),
            (ErrorCode::Overloaded, ResultCode::ServerError),
            (ErrorCode::Invalid, ResultCode::ServerError),
            (ErrorCode::DeadlineExceeded, ResultCode::ServerError),
        ] {
            let frames = vec![
                chain::BlocksByRangeResponse::hello(server_hello(&link)),
                chain_error(error),
            ];
            let served = read(frames, Half::Chain).await;
            let failed = served[0].clone().unwrap_err();
            assert_eq!((failed.code, failed.kind), (code, "refused"), "{error:?}");
        }
        for status in [
            Status::unavailable("connection refused"),
            Status::unimplemented("stub"),
            Status::internal("column store failed"),
        ] {
            let failed = call_failed(Half::Chain, &status);
            assert_eq!(failed.code, ResultCode::ServerError, "{status:?}");
            assert_eq!(failed.kind, "status");
        }
    }

    /// #1858: a store call that cl-store failed `OUT_OF_RANGE` with its
    /// `ERROR_CODE_RESOURCE_UNAVAILABLE` (a range below what it has) is `3`; any other failure, its
    /// `UNAVAILABLE` (nothing stamped, or an env that cannot be read) and the transport's included,
    /// is `2` (`store_status::store_result_code`).
    #[test]
    fn only_a_range_below_the_store_is_resource_unavailable() {
        let from_store = |code| {
            let details = to_status(&wire_error(ErrorCode::ResourceUnavailable, "from cl-store"))
                .details()
                .to_vec();
            Status::with_details(code, "from cl-store", details.into())
        };
        let failed = call_failed(Half::Store, &from_store(Code::OutOfRange));
        assert_eq!(
            (failed.code, failed.kind),
            (ResultCode::ResourceUnavailable, "status")
        );
        for status in [
            from_store(Code::Unavailable),
            Status::unavailable("connection refused"),
            Status::deadline_exceeded("late"),
        ] {
            assert_eq!(
                call_failed(Half::Store, &status).code,
                ResultCode::ServerError,
                "{status:?}"
            );
        }
    }

    /// #230: a `GetBlocksByHead` stream reads as the store half does: each body's envelope is
    /// a block, held to its slot's fork digest, newest first as the store walks; no body at
    /// all (a root the store does not hold) is no block. A body without the full read stamp,
    /// or with neither block nor error, breaks the contract (`2`); a body's error is `2`,
    /// and so is a failed call: cl-store's own `UNAVAILABLE` too.
    #[tokio::test]
    async fn by_head_reads_store_stream() {
        use crate::rpc::blocks::testing::at;
        let link = link();
        let hello = || store::GetBlocksByHeadResponse::hello(server_hello(&link));
        let (b40, b39) = (at(40), at(39));
        let served = read(
            vec![
                hello(),
                head_body(Some(envelope(&b40, 1)), meta(), None),
                head_body(Some(envelope(&b39, 2)), meta(), None),
            ],
            Half::Store,
        )
        .await;
        assert_eq!(served, [Ok(b40.clone()), Ok(b39)]);
        assert_eq!(served[0].as_ref().unwrap().fork, ForkName::Gloas);
        assert!(read(vec![hello()], Half::Store).await.is_empty(), "no body");
        let error = |code: ErrorCode| {
            Some(Error {
                code: code as i32,
                detail: "from cl-store".into(),
            })
        };
        for (case, body, code) in [
            (
                "stampless",
                head_body(Some(envelope(&b40, 1)), None, None),
                ResultCode::ServerError,
            ),
            (
                "neither",
                head_body(None, meta(), None),
                ResultCode::ServerError,
            ),
            (
                "unavailable",
                head_body(None, meta(), error(ErrorCode::ResourceUnavailable)),
                ResultCode::ServerError,
            ),
            (
                "deadline",
                head_body(None, meta(), error(ErrorCode::DeadlineExceeded)),
                ResultCode::ServerError,
            ),
        ] {
            let served = read(vec![hello(), body], Half::Store).await;
            let failed = served[0].clone().unwrap_err();
            assert_eq!(failed.code, code, "{case}");
            assert_eq!(served.len(), 1, "{case}: nothing after it");
        }
        let details = to_status(&wire_error(ErrorCode::ResourceUnavailable, "no stamp"))
            .details()
            .to_vec();
        let unstamped =
            Status::with_details(Code::Unavailable, "store unavailable", details.into());
        for (status, code) in [
            (unstamped, ResultCode::ServerError),
            (Status::deadline_exceeded("late"), ResultCode::ServerError),
            (Status::internal("walk"), ResultCode::ServerError),
            (
                Status::unavailable("connection refused"),
                ResultCode::ServerError,
            ),
        ] {
            assert_eq!(call_failed(Half::Store, &status).code, code, "{status:?}");
        }
    }

    fn root_body(
        block: Option<Envelope>,
        meta: Option<ReadMeta>,
        unfinalized_root: Vec<u8>,
    ) -> store::GetBlocksByRootResponse {
        store::GetBlocksByRootResponse::body(store::GetBlocksByRootResponseBody {
            block,
            meta,
            error: None,
            unfinalized_root,
        })
    }

    /// What [`read_by_root`] makes of `frames`, to the end of the stream or its first failure.
    async fn root_items(
        link: &Link,
        frames: Vec<store::GetBlocksByRootResponse>,
        step: Duration,
    ) -> Result<Vec<RootItem>, Failed> {
        let stream = futures::stream::iter(frames.into_iter().map(Ok));
        let items: Vec<_> = read_by_root(link.clone(), stream, step).collect().await;
        items.into_iter().collect()
    }

    /// cl-store's `GetBlocksByRoot` stream: a body's envelope is a finalized block, held to its
    /// slot's fork digest; a body with no block names a root held unfinalized; no body at all
    /// is nothing found. A body without its stamp, or with neither block nor a 32-byte root,
    /// breaks the contract (`2`); a body's error is refused with its code. cl-chain's
    /// `BlocksByRoot` chunks read as its range chunks do, and its error chunk maps the same.
    /// The store's stream is read a body at a time, never collected: a block is handed over
    /// as it comes, and a stream that then stops fails the half `2` (`timeout`) at the step's
    /// end, which drops it.
    #[tokio::test(start_paused = true)]
    async fn by_root_reads_both_halves() {
        use crate::rpc::blocks::testing::at;
        let link = link();
        let hello = || store::GetBlocksByRootResponse::hello(server_hello(&link));
        let step = Duration::from_secs(2);
        let read = |frames| root_items(&link, frames, step);
        let (b10, b30) = (at(10), at(30));
        let frames = vec![
            hello(),
            root_body(Some(envelope(&b10, 1)), meta(), Vec::new()),
            root_body(None, meta(), b30.root.to_vec()),
        ];
        let answer = read(frames).await.unwrap();
        assert_eq!(
            answer,
            [
                RootItem::Block(b10.clone()),
                RootItem::Unfinalized(b30.root)
            ]
        );
        assert_eq!(read(vec![hello()]).await.unwrap(), []);
        for (case, body) in [
            (
                "stampless block",
                root_body(Some(envelope(&b10, 1)), None, Vec::new()),
            ),
            ("stampless root", root_body(None, None, b30.root.to_vec())),
            ("neither", root_body(None, meta(), Vec::new())),
            ("short root", root_body(None, meta(), vec![1; 31])),
        ] {
            let failed = read(vec![hello(), body]).await.unwrap_err();
            assert_eq!(
                (failed.code, failed.kind),
                (ResultCode::ServerError, "contract"),
                "{case}"
            );
        }
        let refused = store::GetBlocksByRootResponse::body(store::GetBlocksByRootResponseBody {
            meta: meta(),
            error: Some(Error {
                code: ErrorCode::ResourceUnavailable as i32,
                detail: "from cl-store".into(),
            }),
            ..Default::default()
        });
        let failed = read(vec![hello(), refused]).await.unwrap_err();
        assert_eq!(failed.code, ResultCode::ServerError);

        let chain_hello = || chain::BlocksByRootResponse::hello(server_hello(&link));
        let chunk = |item| {
            chain::BlocksByRootResponse::body(chain::BlocksByRootResponseBody {
                item: Some(chain::ResponseChunk { result: Some(item) }),
            })
        };
        let served = read_blocks(
            link.clone(),
            futures::stream::iter(
                [
                    chain_hello(),
                    chunk(chain::response_chunk::Result::Chunk(envelope(&b30, 1))),
                    chunk(chain::response_chunk::Result::Error(Error {
                        code: ErrorCode::ResourceUnavailable as i32,
                        detail: "refused".into(),
                    })),
                ]
                .map(Ok),
            ),
            Half::Chain,
            step,
        )
        .collect::<Vec<_>>()
        .await;
        assert_eq!(served[0], Ok(b30));
        assert_eq!(
            served[1].clone().unwrap_err().code,
            ResultCode::ResourceUnavailable
        );

        let dropped = Arc::new(AtomicBool::new(false));
        let stream = Stalling {
            frames: vec![
                hello(),
                root_body(Some(envelope(&b10, 1)), meta(), Vec::new()),
            ]
            .into(),
            dropped: Arc::clone(&dropped),
        };
        let start = tokio::time::Instant::now();
        let mut items = read_by_root(link.clone(), stream, step);
        let first = items.next().await.unwrap();
        assert_eq!(first, Ok(RootItem::Block(b10)), "handed over as it comes");
        assert_eq!(tokio::time::Instant::now(), start);
        let failed = items.next().await.unwrap().unwrap_err();
        assert_eq!(
            (failed.code, failed.kind),
            (ResultCode::ServerError, "timeout")
        );
        assert_eq!(tokio::time::Instant::now() - start, step);
        assert!(items.next().await.is_none(), "the half ends with it");
        assert!(dropped.load(Ordering::SeqCst), "the call cancelled");
    }

    /// #1648: a body of cl-store's `GetBlocksByRoot` answer is a block or a name, never both, and
    /// every body has the stamp of the one read transaction. An answer that breaks either is `2`
    /// (`contract`) at that body. `finalized` is of the body, not of the stamp: it may differ.
    #[tokio::test]
    async fn by_root_bodies_have_one_shape_and_one_stamp() {
        use crate::rpc::blocks::testing::at;
        let link = link();
        let (b10, b30) = (at(10), at(30));
        let read = |bodies: Vec<store::GetBlocksByRootResponse>| {
            let hello = store::GetBlocksByRootResponse::hello(server_hello(&link));
            let frames = std::iter::once(hello).chain(bodies).map(Ok);
            let stream = futures::stream::iter(frames.collect::<Vec<_>>());
            read_by_root(link.clone(), stream, Duration::from_secs(2)).collect::<Vec<_>>()
        };
        let block = |seq| root_body(Some(envelope(&b10, seq)), meta(), Vec::new());
        let named = |meta| root_body(None, meta, b30.root.to_vec());
        let served = Ok(RootItem::Block(b10.clone()));

        let not_final = meta().map(|m| ReadMeta {
            finalized: false,
            ..m
        });
        let read_back = read(vec![block(1), named(not_final)]).await;
        assert_eq!(
            read_back,
            [served.clone(), Ok(RootItem::Unfinalized(b30.root))]
        );

        let both = root_body(Some(envelope(&b10, 1)), meta(), b30.root.to_vec());
        let failed = read(vec![both, block(2)]).await;
        assert_eq!(failed.len(), 1, "nothing after it");
        let failed = failed[0].clone().unwrap_err();
        assert_eq!(
            (failed.code, failed.kind),
            (ResultCode::ServerError, "contract")
        );

        let seq = meta().map(|m| ReadMeta { as_of_seq: 4, ..m });
        let root = meta().map(|m| ReadMeta {
            as_of_root: vec![8; 32],
            ..m
        });
        let slot = meta().map(|m| ReadMeta {
            as_of_slot: 41,
            ..m
        });
        for other in [seq, root, slot] {
            for second in [
                named(other.clone()),
                root_body(Some(envelope(&b30, 2)), other.clone(), Vec::new()),
            ] {
                let items = read(vec![block(1), second]).await;
                assert_eq!(items.len(), 2, "{other:?}");
                assert_eq!(items[0], served);
                let failed = items[1].clone().unwrap_err();
                assert_eq!(
                    (failed.code, failed.kind),
                    (ResultCode::ServerError, "contract"),
                    "{other:?}"
                );
            }
        }
    }

    /// A response stream that yields `frames`, then nothing for good; `dropped` once it is
    /// dropped (the gRPC call cancelled).
    struct Stalling<T> {
        frames: std::collections::VecDeque<T>,
        dropped: Arc<AtomicBool>,
    }

    impl<T: Unpin> Stream for Stalling<T> {
        type Item = Result<T, Status>;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            match self.frames.pop_front() {
                Some(frame) => std::task::Poll::Ready(Some(Ok(frame))),
                None => std::task::Poll::Pending,
            }
        }
    }

    impl<T> Drop for Stalling<T> {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    /// #146: each IPC step runs within its step timeout (`BLOCK_LOOKUP_TIMEOUT`, 2 s): a server
    /// that sends no hello, or stops between bodies, fails the half `2` (`timeout`) at the
    /// step's end, and the call's stream is dropped then, which cancels it.
    #[tokio::test(start_paused = true)]
    async fn step_timeout_ends_call() {
        let link = link();
        let blocks = chain();
        for frames in [
            vec![],
            vec![
                chain::BlocksByRangeResponse::hello(server_hello(&link)),
                chain_chunk(envelope(&blocks[0], 1)),
            ],
        ] {
            let ok = frames.len().saturating_sub(1);
            let dropped = Arc::new(AtomicBool::new(false));
            let stream = Stalling {
                frames: frames.into(),
                dropped: Arc::clone(&dropped),
            };
            let start = tokio::time::Instant::now();
            let mut served = read_blocks(link.clone(), stream, Half::Chain, Duration::from_secs(2));
            for _ in 0..ok {
                assert!(served.next().await.unwrap().is_ok());
            }
            let failed = served.next().await.unwrap().unwrap_err();
            assert_eq!(
                (failed.code, failed.kind),
                (ResultCode::ServerError, "timeout")
            );
            assert_eq!(tokio::time::Instant::now() - start, Duration::from_secs(2));
            assert!(served.next().await.is_none(), "the half ends with it");
            assert!(dropped.load(Ordering::SeqCst), "the call is cancelled");
        }
    }
}
