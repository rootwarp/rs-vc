//! The answer to the raw bytes of one request, with no connection ([`serve`]): the production
//! codec, checks, rate limits and responders over a fixture chain. The `responder` fuzz target
//! runs it.
//!
//! The chain has one block for each slot from [`FIRST_SLOT`] to [`LAST_SLOT`], on the mainnet
//! preset: Fulu from epoch 0, its BPO digest from epoch 1, and Gloas from epoch 2. Each block from
//! [`GLOAS_SLOT`] has a payload envelope. The slots of [`COLUMN_SLOTS`] have every column.

use super::control_config;
use crate::rpc::blocks::{
    BlockSource, Blocks, ByRangeResponder, Failed, Half, Lookup, RootItem, RootItems, ServedBlock,
    StoreHead, WindowStart,
};
use crate::rpc::codec::{Deadlines, InboundCodec, RpcCodec, RpcRequest};
use crate::rpc::columns::{ColumnLookup, ColumnReply, ColumnSource, ServedColumn};
use crate::rpc::envelopes_range::{EnvelopePart, EnvelopeRangeResponder, ServedEnvelope};
use crate::rpc::envelopes_root::EnvelopeRootPart;
use crate::rpc::inbound::{Control, ControlConfig, SharedStatus, StatusSource};
use crate::rpc::limits::RpcLimits;
use crate::rpc::metrics::RpcMetrics;
use consensus_types::caps::NetworkCaps;
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::{EthSpec, ForkName, Mainnet};
use futures::io::Cursor;
use libp2p::request_response::Codec as _;
use libp2p::PeerId;
use p2p_wire::rpc::codec::ContextTable;
use p2p_wire::rpc::messages::{DataColumnsByRangeV1Request, DataColumnsByRootV1Request, StatusV2};
use p2p_wire::rpc::protocols::{Protocol, Request};
use p2p_wire::testkit::{self as wire, FULU_BPO_DIGEST, FULU_DIGEST, GLOAS_DIGEST};
use prometheus_client::registry::Registry;
use ssz::Encode as _;
use std::collections::BTreeSet;
use std::io;
use std::ops::RangeInclusive;
use std::sync::{Arc, OnceLock};
use tree_hash::TreeHash as _;

type E = Mainnet;

/// The first slot of the chain, also the `earliest_available_slot` and the start of the window.
pub const FIRST_SLOT: u64 = 28;
/// The first Gloas slot.
pub const GLOAS_SLOT: u64 = 64;
/// The finalized slot: cl-store serves the blocks up to it, and cl-chain those after it.
pub const FINALIZED_SLOT: u64 = 66;
/// The slot of the head.
pub const LAST_SLOT: u64 = 72;
/// The slots with columns, in both forks.
pub const COLUMN_SLOTS: RangeInclusive<u64> = 62..=66;
/// The columns of each slot that a [`Backend::Greedy`] source gives.
const GREEDY_COLUMNS: u64 = 8;

/// What the fixture's cl-store and cl-chain do with a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// They give what the call asks for.
    Honest,
    /// They give all that they have, whatever the call asks for.
    Greedy,
    /// They fail each call.
    Failing,
}

/// One answered request.
#[derive(Debug)]
pub struct Served {
    /// The request; `None` if its bytes were malformed.
    pub request: Option<Request>,
    /// The bytes of the whole response.
    pub response: Vec<u8>,
}

/// Reads `wire` as a new peer's request on `protocol` and answers it over the fixture chain, whose
/// sources do as `backend` says. Run it on a paused tokio clock: an answer can wait for a token.
///
/// # Errors
///
/// The request got no answer, or its answer cannot be written. A malformed request is not one: it
/// gets an error chunk.
pub async fn serve(protocol: Protocol, wire: &[u8], backend: Backend) -> io::Result<Served> {
    let reader = RpcCodec::<E>::new(Arc::clone(table()), Deadlines::default());
    let mut codec = InboundCodec::new(reader);
    let mut stream = Cursor::new(wire);
    let read = codec.read_request(&protocol, &mut stream).await?;
    let request = match &read {
        RpcRequest::Valid(request) => Some(request.clone()),
        _ => None,
    };
    let peer = PeerId::from_bytes(&[0, 1, 1]).expect("an identity multihash of one byte");
    let answer = control(backend)
        .answer_offline(peer, protocol, read)
        .await
        .ok_or_else(|| io::Error::other("the request got no answer"))?;
    let mut response = Vec::new();
    codec
        .write_response(&protocol, &mut response, answer)
        .await?;
    Ok(Served { request, response })
}

/// The fork digests of the chain, by epoch, and the caps of its columns.
pub fn contexts() -> &'static ContextTable {
    table()
}

fn table() -> &'static Arc<ContextTable> {
    static TABLE: OnceLock<Arc<ContextTable>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = ContextTable::new().with_network_caps(NetworkCaps::PRESET_BOUND);
        table.insert_from(0, FULU_DIGEST, ForkName::Fulu);
        table.insert_from(1, FULU_BPO_DIGEST, ForkName::Fulu);
        table.insert_from(2, GLOAS_DIGEST, ForkName::Gloas);
        Arc::new(table)
    })
}

/// The root of the chain's block at `slot`: that of its message, because the by-root responder
/// hashes each block. A fuzzer has it from its seeds. A slot off the chain has no block: 32 times the
/// slot.
pub fn block_root(slot: u64) -> [u8; 32] {
    let block = blocks().iter().find(|b| b.slot == slot);
    block.map_or_else(|| absent_root(slot), |b| b.root)
}

/// The root that stands for the slot `slot`, which is off the chain.
fn absent_root(slot: u64) -> [u8; 32] {
    [u8::try_from(slot).expect("a slot of the fixture"); 32]
}

/// The block root of the sidecars at `slot`. A Fulu sidecar holds a block header, and cl-p2p
/// hashes it, so this is not [`block_root`] there.
pub fn column_root(slot: u64) -> [u8; 32] {
    if slot < GLOAS_SLOT {
        let sidecar = wire::fulu_sidecar::<E>(slot, 0);
        sidecar.signed_block_header.message.tree_hash_root().0
    } else {
        block_root(slot)
    }
}

/// The behaviour over the chain, with each responder that cl-p2p has.
fn control(backend: Backend) -> Control<E> {
    static METRICS: OnceLock<RpcMetrics> = OnceLock::new();
    let metrics = METRICS.get_or_init(|| RpcMetrics::register(&mut Registry::default()));
    let limits = RpcLimits::default();
    let source = Arc::new(Store(backend));
    let status: Arc<dyn StatusSource> = Arc::new(SharedStatus::new(Some(StatusV2 {
        head_slot: LAST_SLOT,
        earliest_available_slot: FIRST_SLOT,
        ..wire::status()
    })));
    let window: WindowStart = Arc::new(|| Some(FIRST_SLOT));
    let blocks: Arc<dyn BlockSource> = source.clone();
    let range = ByRangeResponder::new(
        Arc::clone(&blocks),
        limits.max_block_lookups,
        limits.max_block_lookups_per_ip,
        None,
    )
    .with_window(Arc::clone(&window));
    let envelopes = EnvelopeRangeResponder::new(blocks, Arc::clone(&status), window, &limits, None);
    let cfg = ControlConfig {
        status,
        contexts: Arc::clone(table()),
        limits,
        columns: Some(source),
        ..control_config(None)
    };
    Control::new(cfg, metrics.clone())
        .with_head_responder(Arc::new(range.head_responder()))
        .with_root_responder(Arc::new(range.root_responder()))
        .with_blocks_responder(Arc::new(range))
        .with_envelope_root_responder(Arc::new(envelopes.root_responder()))
        .with_envelope_responder(Arc::new(envelopes))
}

/// The blocks of the chain, ascending, each on the one before.
fn blocks() -> &'static [ServedBlock] {
    static BLOCKS: OnceLock<Vec<ServedBlock>> = OnceLock::new();
    BLOCKS.get_or_init(|| {
        let mut parent = absent_root(FIRST_SLOT - 1);
        (FIRST_SLOT..=LAST_SLOT)
            .map(|slot| {
                let block = block(slot, parent);
                parent = block.root;
                block
            })
            .collect()
    })
}

/// The envelopes of the chain, ascending.
fn envelopes() -> &'static [ServedEnvelope] {
    static ENVELOPES: OnceLock<Vec<ServedEnvelope>> = OnceLock::new();
    ENVELOPES.get_or_init(|| (GLOAS_SLOT..=LAST_SLOT).map(envelope).collect())
}

fn block(slot: u64, parent: [u8; 32]) -> ServedBlock {
    let block = if slot < GLOAS_SLOT {
        let mut block = wire::fulu_block::<E>(slot);
        block.message.parent_root = parent.into();
        SignedBeaconBlock::Fulu(block)
    } else {
        let mut block = wire::gloas_block::<E>(slot);
        block.message.parent_root = parent.into();
        SignedBeaconBlock::Gloas(block)
    };
    ServedBlock {
        slot,
        root: block.message_root().0,
        fork: block.fork_name(),
        ssz: block.as_ssz_bytes(),
    }
}

/// The envelope of the block at `slot`. Its `block_hash` is the root of the block.
fn envelope(slot: u64) -> ServedEnvelope {
    let root = block_root(slot);
    let mut envelope = wire::gloas_envelope::<E>(slot, Vec::new());
    envelope.message.beacon_block_root = root.into();
    envelope.message.payload.parent_hash = block_root(slot - 1).into();
    envelope.message.payload.block_hash = root.into();
    ServedEnvelope {
        slot,
        root,
        ssz: envelope.as_ssz_bytes(),
    }
}

fn sidecar(slot: u64, index: u64) -> ServedColumn {
    let epoch = E::epoch_at_slot(slot);
    let (context, fork) = table().at_epoch(epoch).expect("a digest for each epoch");
    let block_root = column_root(slot);
    let ssz = if slot < GLOAS_SLOT {
        wire::fulu_sidecar::<E>(slot, index).as_ssz_bytes()
    } else {
        let mut sidecar = wire::gloas_sidecar::<E>(slot, index);
        sidecar.beacon_block_root = block_root.into();
        sidecar.as_ssz_bytes()
    };
    ServedColumn {
        context,
        fork,
        slot,
        block_root,
        ssz,
    }
}

/// The fixture's cl-store and cl-chain.
#[derive(Clone, Copy)]
struct Store(Backend);

impl Store {
    fn greedy(self) -> bool {
        self.0 == Backend::Greedy
    }

    fn answer<T: Send + 'static>(self, value: impl FnOnce() -> T) -> Lookup<T> {
        let answer = if self.0 == Backend::Failing {
            Err(Failed::server_error(
                "status",
                "the fixture fails each call",
            ))
        } else {
            Ok(value())
        };
        Box::pin(std::future::ready(answer))
    }

    /// The sidecars of the `(slot, index)` pairs, no more than one answer on `protocol` may hold.
    fn columns(self, protocol: Protocol, wanted: BTreeSet<(u64, u64)>) -> ColumnLookup {
        let most = RpcLimits::default().column_answer_sidecars(protocol);
        let held = wanted.into_iter().zip(0..most);
        let reply = match self.0 {
            Backend::Honest => ColumnReply::Sidecars(
                held.map(|((slot, index), _)| sidecar(slot, index))
                    .collect(),
            ),
            Backend::Greedy => ColumnReply::Sidecars(
                COLUMN_SLOTS
                    .flat_map(|slot| (0..GREEDY_COLUMNS).map(move |index| sidecar(slot, index)))
                    .collect(),
            ),
            Backend::Failing => ColumnReply::server_error("the fixture fails each call"),
        };
        Box::pin(std::future::ready(reply))
    }
}

/// Whether `half` serves the block at `slot`.
fn holds(half: Half, slot: u64) -> bool {
    (half == Half::Store) == (slot <= FINALIZED_SLOT)
}

impl BlockSource for Store {
    fn finalized_slot(&self) -> Lookup<u64> {
        self.answer(|| FINALIZED_SLOT)
    }

    fn store_head(&self) -> Lookup<StoreHead> {
        self.answer(|| StoreHead {
            finalized: FINALIZED_SLOT,
            block_floor: FIRST_SLOT,
        })
    }

    fn blocks(&self, half: Half, start: u64, count: u64) -> Lookup<Blocks> {
        let asked = start..start.saturating_add(count);
        self.answer(|| {
            let found: Vec<Result<ServedBlock, Failed>> = blocks()
                .iter()
                .filter(|b| self.greedy() || (asked.contains(&b.slot) && holds(half, b.slot)))
                .cloned()
                .map(Ok)
                .collect();
            Box::pin(futures::stream::iter(found)) as Blocks
        })
    }

    fn by_head(&self, root: [u8; 32], count: u64) -> Lookup<Blocks> {
        let most = if self.greedy() { u64::MAX } else { count };
        self.answer(|| {
            let walk: Vec<Result<ServedBlock, Failed>> = (0..most)
                .zip(blocks().iter().rev().skip_while(|b| b.root != root))
                .map(|(_, block)| Ok(block.clone()))
                .collect();
            Box::pin(futures::stream::iter(walk)) as Blocks
        })
    }

    fn by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<RootItems> {
        self.answer(|| {
            let held: Vec<&ServedBlock> = if self.greedy() {
                blocks().iter().collect()
            } else {
                let held = |root: &[u8; 32]| blocks().iter().find(|b| b.root == *root);
                roots.iter().filter_map(held).collect()
            };
            let found: Vec<Result<RootItem, Failed>> = held
                .into_iter()
                .filter_map(|b| {
                    if self.greedy() || holds(half, b.slot) {
                        Some(Ok(RootItem::Block(b.clone())))
                    } else if half == Half::Store {
                        Some(Ok(RootItem::Unfinalized(b.root)))
                    } else {
                        None
                    }
                })
                .collect();
            Box::pin(futures::stream::iter(found)) as RootItems
        })
    }

    fn envelopes(&self, half: Half, start: u64, count: u64) -> Lookup<EnvelopePart> {
        let end = start.saturating_add(count);
        // cl-store decides the slots before the finalized one.
        let next_slot = match half {
            Half::Store => end.min(FINALIZED_SLOT).max(start),
            Half::Chain => end,
        };
        self.answer(|| EnvelopePart {
            envelopes: envelopes()
                .iter()
                .filter(|e| self.greedy() || (start..next_slot).contains(&e.slot))
                .cloned()
                .collect(),
            next_slot,
        })
    }

    fn envelopes_by_root(&self, half: Half, roots: Vec<[u8; 32]>) -> Lookup<EnvelopeRootPart> {
        self.answer(|| {
            let held = envelopes();
            let envelopes = if self.greedy() {
                held.to_vec()
            } else {
                roots
                    .iter()
                    .filter_map(|root| held.iter().find(|e| e.root == *root))
                    .filter(|e| holds(half, e.slot))
                    .cloned()
                    .collect()
            };
            EnvelopeRootPart {
                envelopes,
                next_index: roots.len(),
            }
        })
    }
}

impl ColumnSource for Store {
    fn by_range(&self, request: &DataColumnsByRangeV1Request) -> ColumnLookup {
        let asked = request.start_slot..request.start_slot.saturating_add(request.count);
        let slots = COLUMN_SLOTS.filter(|slot| asked.contains(slot));
        let wanted = slots.flat_map(|slot| request.columns.iter().map(move |index| (slot, *index)));
        self.columns(Protocol::DataColumnsByRangeV1, wanted.collect())
    }

    fn by_root(&self, request: &DataColumnsByRootV1Request) -> ColumnLookup {
        let roots: Vec<_> = COLUMN_SLOTS.map(|slot| (slot, column_root(slot))).collect();
        let wanted = request.0.iter().flat_map(|id| {
            let found = roots.iter().find(|(_, root)| *root == id.block_root.0);
            let slot = found.map(|(slot, _)| *slot);
            slot.into_iter()
                .flat_map(move |slot| id.columns.iter().map(move |index| (slot, *index)))
        });
        self.columns(Protocol::DataColumnsByRootV1, wanted.collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::codec::read_response_chunks;
    use consensus_types::primitives::Root;
    use p2p_wire::rpc::codec::encode_request;
    use p2p_wire::rpc::messages::{
        BlocksByHeadV1Request, BlocksByRangeV2Request, BlocksByRootV2Request,
        DataColumnsByRootIdentifier, EnvelopesByRangeV1Request, EnvelopesByRootV1Request, Goodbye,
        Ping,
    };
    use p2p_wire::rpc::protocols::{Response, ResponseChunk, ResultCode};

    const FAILED: (Vec<u64>, Option<ResultCode>) = (Vec::new(), Some(ResultCode::ServerError));
    const INVALID: (Vec<u64>, Option<ResultCode>) = (Vec::new(), Some(ResultCode::InvalidRequest));

    /// The slot of each success chunk of the answer (0 for an object without one), then the code
    /// of an error chunk.
    async fn answer(
        protocol: Protocol,
        wire: &[u8],
        backend: Backend,
    ) -> (Vec<u64>, Option<ResultCode>) {
        let served = serve(protocol, wire, backend).await.unwrap();
        let most = served.request.map_or(1, |r| r.max_response_chunks().max(1));
        let mut response = Cursor::new(served.response);
        let chunks = read_response_chunks::<E, _>(&mut response, protocol, most, contexts())
            .await
            .unwrap();
        let (mut slots, mut error) = (Vec::new(), None);
        for chunk in chunks {
            match chunk {
                ResponseChunk::Success(Response::Block(block)) => slots.push(block.slot()),
                ResponseChunk::Success(Response::DataColumn(sidecar)) => slots.push(sidecar.slot()),
                ResponseChunk::Success(Response::Envelope(envelope)) => {
                    slots.push(envelope.key().slot);
                }
                ResponseChunk::Success(_) => slots.push(0),
                ResponseChunk::Error { code, .. } => error = Some(code),
            }
        }
        (slots, error)
    }

    async fn ask(request: Request, backend: Backend) -> (Vec<u64>, Option<ResultCode>) {
        let wire = encode_request(&request).unwrap();
        answer(request.protocol(), &wire, backend).await
    }

    fn blocks(start_slot: u64, count: u64, step: u64) -> Request {
        Request::BlocksByRange(BlocksByRangeV2Request {
            start_slot,
            count,
            step,
        })
    }

    fn head(slot: u64, count: u64) -> Request {
        Request::BlocksByHead(BlocksByHeadV1Request {
            beacon_root: block_root(slot).into(),
            count,
        })
    }

    fn blocks_by_root(slots: &[u64]) -> Request {
        let roots: Vec<Root> = slots.iter().map(|s| block_root(*s).into()).collect();
        Request::BlocksByRoot(BlocksByRootV2Request(roots.try_into().unwrap()))
    }

    fn envelopes(start_slot: u64, count: u64) -> Request {
        Request::EnvelopesByRange(EnvelopesByRangeV1Request { start_slot, count })
    }

    fn envelopes_by_root(slots: &[u64]) -> Request {
        let roots: Vec<Root> = slots.iter().map(|s| block_root(*s).into()).collect();
        Request::EnvelopesByRoot(EnvelopesByRootV1Request(roots.try_into().unwrap()))
    }

    fn columns(start_slot: u64, count: u64, columns: &[u64]) -> Request {
        Request::DataColumnsByRange(DataColumnsByRangeV1Request {
            start_slot,
            count,
            columns: columns.to_vec().try_into().unwrap(),
        })
    }

    fn columns_by_root(ids: &[(u64, &[u64])]) -> Request {
        let ids: Vec<_> = ids
            .iter()
            .map(|(slot, columns)| DataColumnsByRootIdentifier {
                block_root: column_root(*slot).into(),
                columns: columns.to_vec().try_into().unwrap(),
            })
            .collect();
        Request::DataColumnsByRoot(DataColumnsByRootV1Request(ids.try_into().unwrap()))
    }

    /// Each protocol answers with what the chain has, over both forks and both halves.
    #[tokio::test(start_paused = true)]
    async fn each_protocol_answers_from_the_chain() {
        for (request, slots) in [
            (Request::Status(wire::status()), vec![0]),
            (Request::MetaData, vec![0]),
            (Request::Ping(Ping(3)), vec![0]),
            (Request::Goodbye(Goodbye(1)), vec![0]),
            (blocks(62, 7, 1), (62..69).collect()),
            (blocks(70, 128, 1), vec![70, 71, 72]),
            (head(66, 4), vec![66, 65, 64, 63]),
            (blocks_by_root(&[70, 40, 90]), vec![70, 40]),
            (blocks_by_root(&[66, 72, 40, 71]), vec![66, 72, 40, 71]),
            (envelopes(60, 9), (64..69).collect()),
            (envelopes_by_root(&[70, 64, 63]), vec![70, 64]),
            (columns(63, 2, &[0, 127]), vec![63, 63, 64, 64]),
            (
                columns_by_root(&[(62, &[1]), (65, &[2, 3])]),
                vec![62, 65, 65],
            ),
        ] {
            let what = format!("{request:?}");
            assert_eq!(ask(request, Backend::Honest).await, (slots, None), "{what}");
        }
    }

    /// A source that gives too much adds no chunk to an answer.
    #[tokio::test(start_paused = true)]
    async fn a_greedy_source_gets_no_extra_chunk_out() {
        for (request, want) in [
            (blocks(FIRST_SLOT, 2, 1), (vec![28, 29], None)),
            (blocks(62, 2, 1), FAILED),
            (head(70, 2), (vec![70, 69], None)),
            (blocks_by_root(&[70, 40]), FAILED),
            (envelopes(GLOAS_SLOT, 1), (vec![64], None)),
            (envelopes(60, 9), (vec![64, 65], None)),
            (envelopes_by_root(&[70]), FAILED),
            (columns(64, 1, &[3]), (vec![64], None)),
            (columns(63, 2, &[0, 127]), FAILED),
            (columns_by_root(&[(62, &[1])]), (vec![62], None)),
        ] {
            let what = format!("{request:?}");
            assert_eq!(ask(request, Backend::Greedy).await, want, "{what}");
        }
    }

    /// The largest request, which names each column many times, gets each one once.
    #[tokio::test]
    async fn the_column_source_gives_a_repeated_pair_once() {
        let every: Vec<u64> = (0..128).collect();
        let ids: Vec<_> = COLUMN_SLOTS.cycle().zip([&every[..]; 128]).collect();
        let Request::DataColumnsByRoot(request) = columns_by_root(&ids) else {
            unreachable!()
        };
        let reply = ColumnSource::by_root(&Store(Backend::Honest), &request).await;
        assert!(matches!(reply, ColumnReply::Sidecars(s) if s.len() == 5 * 128));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_source_gives_one_error_chunk() {
        for request in [
            blocks(62, 2, 1),
            head(70, 2),
            blocks_by_root(&[70]),
            envelopes(64, 1),
            envelopes_by_root(&[70]),
            columns(64, 1, &[3]),
            columns_by_root(&[(62, &[1])]),
        ] {
            let what = format!("{request:?}");
            assert_eq!(ask(request, Backend::Failing).await, FAILED, "{what}");
        }
    }

    /// The checks before a responder run too, and so does the one for malformed bytes.
    #[tokio::test(start_paused = true)]
    async fn an_invalid_request_gets_one_error_chunk() {
        for request in [
            blocks(62, 0, 0),
            blocks(62, 129, 1),
            envelopes(64, 129),
            columns(64, 1, &[128]),
        ] {
            let what = format!("{request:?}");
            assert_eq!(ask(request, Backend::Honest).await, INVALID, "{what}");
        }
        for protocol in Protocol::ALL {
            let got = answer(protocol, &[0xff; 12], Backend::Honest).await;
            assert_eq!(got, INVALID, "{protocol}");
        }
        let cut = answer(Protocol::PingV1, &[8], Backend::Honest).await;
        assert_eq!(cut, INVALID);
        let nothing = (Vec::new(), None);
        assert_eq!(ask(blocks_by_root(&[]), Backend::Honest).await, nothing);
        assert_eq!(ask(columns(64, 1, &[]), Backend::Honest).await, nothing);
    }
}
