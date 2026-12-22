//! cl-store `GetBlock`, or [`Catalog`] in tests. One id is one read. A root is two reads
//! from one stamp. An unfiltered headers list is the head block. A `slot` filter is one
//! read of that slot. Only `parent_root` alone walks from the head, at most
//! [`HEADER_READ_BOUND`] blocks, all from one stamp. `justified` is not sent.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use consensus_types::caps::MAX_PAYLOAD_SIZE;
use ethswarm_proto::common::{Envelope, PayloadType};
use ethswarm_proto::store::store_service_client::StoreServiceClient;
use ethswarm_proto::store::{self as store_pb, block_id};
use ipc::uds::PeerCheckedConnector;
use network_config::ForkSchedule;
use tonic::transport::{Channel, Endpoint};

use super::header::{decode_signed_header, Preset, SignedHeader};
use super::id::BlockId;

/// cl-store is not configured.
pub const STORE_ABSENT: &str = "cl-store is not configured";
/// cl-store did not answer.
pub const STORE_DOWN: &str = "Beacon store is unavailable";
/// The stored bytes are not a block this client can decode.
pub const STORE_BAD: &str = "Stored block could not be decoded";
/// cl-store refused the id this process sent.
pub const STORE_REJECTED: &str = "Beacon store rejected the request";

/// How many blocks one `parent_root` headers walk reads, counting the head.
pub const HEADER_READ_BOUND: u32 = 64;

/// `GetBlock` may carry [`MAX_PAYLOAD_SIZE`] of SSZ plus the protobuf around it.
/// tonic's default decode limit is 4 MiB, which refuses a valid larger block.
const STORE_DECODE_LIMIT: usize = MAX_PAYLOAD_SIZE + 64 * 1024;

/// Why a block read failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// No such block.
    NotFound,
    /// 503, with this message.
    Unavailable(&'static str),
    /// 500, with this message.
    Server(&'static str),
}

/// One block. The header routes use `header`. The v2 route also returns `ssz`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockView {
    pub header: SignedHeader,
    pub canonical: bool,
    pub finalized: bool,
    pub store_optimistic: bool,
    /// cl-store `ReadMeta` for this read. Catalog uses one stamp until a test changes it.
    pub stamp: Stamp,
    /// Signed-block SSZ. Empty when the row was stored as a header only.
    pub ssz: Arc<[u8]>,
}

/// The chain head a store read was opened on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub seq: u64,
    pub root: [u8; 32],
    pub slot: u64,
}

/// The fork schedule and preset a store envelope is decoded with.
#[derive(Clone, Copy)]
pub struct ChainCtx {
    /// `PRESET_BASE`.
    pub preset: Preset,
    /// The network's Fulu and Gloas schedule.
    pub schedule: ForkSchedule,
}

/// The block source the handlers read.
#[derive(Clone)]
pub enum BeaconBlocks {
    /// An in-memory chain.
    Catalog(Catalog),
    /// cl-store `GetBlock`.
    Store(StoreClient),
    /// No `store_socket`. Block routes answer 503.
    Absent,
}

impl BeaconBlocks {
    /// A lazy cl-store channel. Nothing connects until the first `GetBlock`.
    #[must_use]
    pub fn connect(socket: &Path, uid: u32) -> Self {
        let connector = PeerCheckedConnector::new(socket, uid);
        let channel =
            Endpoint::from_static("http://localhost").connect_with_connector_lazy(connector);
        Self::Store(StoreClient {
            client: StoreServiceClient::new(channel).max_decoding_message_size(STORE_DECODE_LIMIT),
        })
    }

    /// One block. A root reads the slot too, and both reads must share a stamp.
    pub async fn get(&self, id: BlockId, ctx: &ChainCtx) -> Result<BlockView, BlockError> {
        let BlockId::Root(root) = id else {
            return self.load(id, ctx).await;
        };
        self.root_at_one_stamp(root, ctx).await
    }

    /// One store read, with no extra canonical lookup.
    async fn load(&self, id: BlockId, ctx: &ChainCtx) -> Result<BlockView, BlockError> {
        match self {
            Self::Absent => Err(BlockError::Unavailable(STORE_ABSENT)),
            Self::Catalog(catalog) => catalog.lookup(id),
            Self::Store(store) => store.fetch(id, ctx).await,
        }
    }

    /// Two reads. A stamp change retries once, then 503.
    async fn root_at_one_stamp(
        &self,
        root: [u8; 32],
        ctx: &ChainCtx,
    ) -> Result<BlockView, BlockError> {
        for _ in 0..2 {
            let mut view = self.load(BlockId::Root(root), ctx).await?;
            match self.load(BlockId::Slot(view.header.slot), ctx).await {
                Ok(at) if at.stamp == view.stamp => {
                    view.canonical = at.header.root == root;
                    return Ok(view);
                }
                Ok(_) => {}
                Err(BlockError::NotFound) => {
                    view.canonical = false;
                    return Ok(view);
                }
                Err(err) => return Err(err),
            }
        }
        Err(BlockError::Unavailable(STORE_DOWN))
    }

    /// Headers for the query. No filter is the head block. `slot` is one read of that
    /// slot, dropped when `parent` does not match. Only `parent` alone walks.
    ///
    /// The walk uses one stamp. One stamp change restarts it once, then 503.
    /// A block is canonical only when its own read shares that stamp.
    pub async fn headers(
        &self,
        slot: Option<u64>,
        parent: Option<[u8; 32]>,
        ctx: &ChainCtx,
    ) -> Result<Vec<BlockView>, BlockError> {
        match (slot, parent) {
            (None, None) => match self.load(BlockId::Head, ctx).await {
                Ok(view) => Ok(vec![view]),
                Err(BlockError::NotFound) => Ok(Vec::new()),
                Err(err) => Err(err),
            },
            (Some(wanted), parent) => match self.load(BlockId::Slot(wanted), ctx).await {
                Ok(view) if parent.is_none_or(|root| view.header.parent_root == root) => {
                    Ok(vec![view])
                }
                Ok(_) | Err(BlockError::NotFound) => Ok(Vec::new()),
                Err(err) => Err(err),
            },
            (None, Some(parent)) => {
                for _ in 0..2 {
                    if let Some(found) = self.walk(parent, ctx).await? {
                        return Ok(found);
                    }
                }
                Err(BlockError::Unavailable(STORE_DOWN))
            }
        }
    }

    /// `Ok(None)` is a stamp change. `Ok(Some)` is the block with this parent, or none.
    async fn walk(
        &self,
        parent: [u8; 32],
        ctx: &ChainCtx,
    ) -> Result<Option<Vec<BlockView>>, BlockError> {
        let head = match self.load(BlockId::Head, ctx).await {
            Ok(view) => view,
            Err(BlockError::NotFound) => return Ok(Some(Vec::new())),
            Err(err) => return Err(err),
        };
        let stamp = head.stamp;
        let mut current = head;
        let mut found = Vec::new();
        for n in 1..=HEADER_READ_BOUND {
            if current.stamp != stamp {
                return Ok(None);
            }
            // A canonical chain has one block per parent. Stop there so the
            // walk does not read the next ancestor after the match.
            let matched = current.header.parent_root == parent;
            if matched {
                found.push(current.clone());
            }
            if n == HEADER_READ_BOUND || matched || current.header.slot == 0 {
                break;
            }
            let parent_root = current.header.parent_root;
            current = match self.load(BlockId::Root(parent_root), ctx).await {
                Ok(view) => view,
                Err(BlockError::NotFound) => break,
                Err(err) => return Err(err),
            };
        }
        Ok(Some(found))
    }
}

/// cl-store `GetBlock`. The channel connects on the first call.
#[derive(Clone)]
pub struct StoreClient {
    client: StoreServiceClient<Channel>,
}

impl StoreClient {
    async fn fetch(&self, id: BlockId, ctx: &ChainCtx) -> Result<BlockView, BlockError> {
        let Some(proto) = wire_id(id) else {
            return Err(BlockError::NotFound);
        };
        let mut client = self.client.clone();
        let response = client
            .get_block(store_pb::GetBlockRequest { id: Some(proto) })
            .await
            .map_err(status_error)?;
        let body = response.into_inner();
        let (Some(envelope), Some(meta)) = (body.block, body.meta) else {
            return Err(BlockError::Server(STORE_BAD));
        };
        let stamp = stamp_of(&meta)?;
        // A slot or a name is the canonical block. A root is corrected by [`BeaconBlocks::get`].
        view_from_envelope(
            &envelope,
            meta.finalized,
            meta.execution_optimistic,
            true,
            stamp,
            ctx,
        )
    }
}

fn stamp_of(meta: &store_pb::ReadMeta) -> Result<Stamp, BlockError> {
    if meta.as_of_seq == 0 || meta.as_of_root.len() != 32 || meta.as_of_slot == 0 {
        return Err(BlockError::Server(STORE_BAD));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&meta.as_of_root);
    Ok(Stamp {
        seq: meta.as_of_seq,
        root,
        slot: meta.as_of_slot,
    })
}

fn wire_id(id: BlockId) -> Option<store_pb::BlockId> {
    let inner = match id {
        BlockId::Justified => return None,
        BlockId::Head => block_id::Id::Named("head".to_owned()),
        BlockId::Finalized => block_id::Id::Named("finalized".to_owned()),
        BlockId::Genesis => block_id::Id::Slot(0),
        BlockId::Slot(slot) => block_id::Id::Slot(slot),
        BlockId::Root(root) => block_id::Id::Root(root.to_vec()),
    };
    Some(store_pb::BlockId { id: Some(inner) })
}

fn status_error(status: tonic::Status) -> BlockError {
    match status.code() {
        tonic::Code::NotFound => BlockError::NotFound,
        tonic::Code::InvalidArgument => BlockError::Server(STORE_REJECTED),
        _ => {
            tracing::debug!(code = %status.code(), "cl-store GetBlock failed");
            BlockError::Unavailable(STORE_DOWN)
        }
    }
}

/// The header of one store envelope.
///
/// # Errors
///
/// The payload is not a signed block, the bytes do not decode, or the envelope root or slot
/// disagrees with the block.
fn view_from_envelope(
    envelope: &Envelope,
    finalized: bool,
    store_optimistic: bool,
    canonical: bool,
    stamp: Stamp,
    ctx: &ChainCtx,
) -> Result<BlockView, BlockError> {
    if envelope.payload_type != PayloadType::SignedBeaconBlock as i32
        || envelope.ssz.len() > MAX_PAYLOAD_SIZE
    {
        return Err(BlockError::Server(STORE_BAD));
    }
    let header = decode_signed_header(&envelope.ssz, ctx.preset, &ctx.schedule)
        .map_err(|_| BlockError::Server(STORE_BAD))?;
    if header.slot != envelope.slot {
        return Err(BlockError::Server(STORE_BAD));
    }
    if !envelope.root.is_empty() && envelope.root.as_slice() != header.root {
        return Err(BlockError::Server(STORE_BAD));
    }
    Ok(BlockView {
        header,
        canonical,
        finalized,
        store_optimistic,
        stamp,
        ssz: Arc::from(envelope.ssz.as_slice()),
    })
}

struct Stored {
    header: SignedHeader,
    ssz: Arc<[u8]>,
    finalized: bool,
    store_optimistic: bool,
}

struct Inner {
    by_root: HashMap<[u8; 32], Stored>,
    by_slot: BTreeMap<u64, [u8; 32]>,
    head: Option<[u8; 32]>,
    finalized: Option<[u8; 32]>,
    justified: Option<[u8; 32]>,
    /// 0 one stamp, 1 a new stamp every read, 2 the stamp changes after the first read.
    mode: u8,
    /// 0 means snapshot slot 1.
    as_of_slot: u64,
}

/// An in-memory chain. Each lookup counts as one read.
#[derive(Clone)]
pub struct Catalog {
    inner: Arc<Mutex<Inner>>,
    reads: Arc<AtomicU64>,
}

impl Catalog {
    /// An empty chain.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                by_root: HashMap::new(),
                by_slot: BTreeMap::new(),
                head: None,
                finalized: None,
                justified: None,
                mode: 0,
                as_of_slot: 0,
            })),
            reads: Arc::new(AtomicU64::new(0)),
        }
    }

    /// How many lookups this catalog has served.
    #[must_use]
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    /// Stores `header`. `canonical` makes it the block a slot lookup returns.
    pub fn insert(
        &self,
        header: SignedHeader,
        finalized: bool,
        store_optimistic: bool,
        canonical: bool,
    ) {
        let mut inner = self.lock();
        let root = header.root;
        if canonical {
            inner.by_slot.insert(header.slot, root);
        }
        inner.by_root.insert(
            root,
            Stored {
                header,
                ssz: Arc::from([]),
                finalized,
                store_optimistic,
            },
        );
    }

    /// The signed-block bytes a v2 read returns for `root`.
    pub fn set_ssz(&self, root: [u8; 32], ssz: Vec<u8>) {
        if let Some(stored) = self.lock().by_root.get_mut(&root) {
            stored.ssz = Arc::from(ssz);
        }
    }

    /// The head a `head` lookup returns.
    pub fn set_head(&self, root: [u8; 32]) {
        self.lock().head = Some(root);
    }

    /// The block a `justified` lookup returns.
    pub fn set_justified(&self, root: [u8; 32]) {
        self.lock().justified = Some(root);
    }

    /// The block a `finalized` lookup returns.
    pub fn set_finalized(&self, root: [u8; 32]) {
        self.lock().finalized = Some(root);
    }

    /// Each lookup carries a new `as_of_seq`.
    pub fn stamps_differ_every_read(&self) {
        self.lock().mode = 1;
    }

    /// The second lookup onward carries a different stamp.
    pub fn stamp_flips_after_first_read(&self) {
        self.lock().mode = 2;
    }

    /// Every lookup reports this `as_of_slot`.
    pub fn set_as_of_slot(&self, slot: u64) {
        self.lock().as_of_slot = slot;
    }

    fn lookup(&self, id: BlockId) -> Result<BlockView, BlockError> {
        let n = self.reads.fetch_add(1, Ordering::Relaxed) + 1;
        let inner = self.lock();
        let root = match id {
            BlockId::Head => inner.head,
            BlockId::Finalized => inner.finalized,
            BlockId::Justified => inner.justified,
            BlockId::Genesis => inner.by_slot.get(&0).copied(),
            BlockId::Slot(slot) => inner.by_slot.get(&slot).copied(),
            BlockId::Root(root) => Some(root),
        };
        let Some(root) = root else {
            return Err(BlockError::NotFound);
        };
        let stored = inner.by_root.get(&root).ok_or(BlockError::NotFound)?;
        let canonical = inner
            .by_slot
            .get(&stored.header.slot)
            .is_some_and(|at| *at == root);
        let seq = match inner.mode {
            1 => n,
            2 => u64::from(n > 1) + 1,
            _ => 1,
        };
        Ok(BlockView {
            header: stored.header.clone(),
            canonical,
            finalized: stored.finalized,
            store_optimistic: stored.store_optimistic,
            ssz: Arc::clone(&stored.ssz),
            stamp: Stamp {
                seq,
                root: [seq as u8; 32],
                // One snapshot shares one head slot. 1 is that slot until a test sets another.
                slot: if inner.as_of_slot == 0 {
                    1
                } else {
                    inner.as_of_slot
                },
            },
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for Catalog {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::routes::beacon::header::{fulu_block, Preset};
    use consensus_types::Minimal;
    use network_config::{ForkSchedule, ScheduledFork, FAR_FUTURE_EPOCH};
    use ssz::Encode;
    use tree_hash::TreeHash;

    fn ctx() -> ChainCtx {
        ChainCtx {
            preset: Preset::Minimal,
            schedule: ForkSchedule::new(
                ScheduledFork {
                    version: [6, 0, 0, 1],
                    epoch: 0,
                },
                ScheduledFork {
                    version: [7, 0, 0, 1],
                    epoch: FAR_FUTURE_EPOCH,
                },
            )
            .unwrap(),
        }
    }

    #[tokio::test]
    async fn a_finalized_lookup_returns_the_block_set_finalized_names() {
        let (catalog, root) = one_block();
        catalog.set_finalized(root);
        let view = BeaconBlocks::Catalog(catalog)
            .get(BlockId::Finalized, &ctx())
            .await
            .expect("finalized names the stored block");
        assert_eq!(view.header.root, root);
    }

    #[tokio::test]
    async fn justified_does_not_call_the_store() {
        let blocks = BeaconBlocks::connect(Path::new("/no/such/cl-store.sock"), 1);
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            blocks.get(BlockId::Justified, &ctx()),
        )
        .await;
        let err = result
            .expect("justified returns before any RPC")
            .unwrap_err();
        assert_eq!(err, BlockError::NotFound);
    }

    #[test]
    fn an_envelope_root_must_match_the_block() {
        let ctx = ctx();
        let block = fulu_block::<Minimal>(4, [0x01; 32], 3);
        let root = block.message.tree_hash_root().0;
        let mut envelope = Envelope {
            slot: block.message.slot,
            root: root.to_vec(),
            ssz: block.as_ssz_bytes(),
            payload_type: PayloadType::SignedBeaconBlock as i32,
            ..Envelope::default()
        };
        let stamp = Stamp {
            seq: 1,
            root: [1; 32],
            slot: block.message.slot,
        };
        let view = view_from_envelope(&envelope, false, true, true, stamp, &ctx).unwrap();
        assert_eq!(view.header.root, root);
        assert_eq!(view.header.body_root, block.message.body.tree_hash_root().0);
        assert!(view.store_optimistic);
        envelope.root = vec![0xee; 32];
        assert!(view_from_envelope(&envelope, false, false, true, stamp, &ctx).is_err());
        envelope.root = root.to_vec();
        envelope.payload_type = PayloadType::Unspecified as i32;
        assert!(view_from_envelope(&envelope, false, false, true, stamp, &ctx).is_err());
    }

    fn signed(slot: u64, parent: [u8; 32], n: u8) -> SignedHeader {
        SignedHeader {
            slot,
            proposer_index: 1,
            parent_root: parent,
            state_root: [2; 32],
            body_root: [3; 32],
            signature: [4; 96],
            root: [n; 32],
            fork: network_config::ForkName::Fulu,
        }
    }

    fn one_block() -> (Catalog, [u8; 32]) {
        let catalog = Catalog::new();
        let header = signed(20, [1; 32], 9);
        let root = header.root;
        catalog.insert(header, false, false, true);
        catalog.set_head(root);
        (catalog, root)
    }

    #[test]
    fn a_stamp_needs_a_seq_a_root_and_a_slot() {
        let mut meta = store_pb::ReadMeta {
            as_of_seq: 1,
            as_of_root: vec![1; 32],
            as_of_slot: 4,
            ..store_pb::ReadMeta::default()
        };
        assert!(stamp_of(&meta).is_ok());
        meta.as_of_seq = 0;
        assert!(stamp_of(&meta).is_err());
        meta.as_of_seq = 1;
        meta.as_of_root = vec![1; 31];
        assert!(stamp_of(&meta).is_err());
        meta.as_of_root = vec![1; 32];
        meta.as_of_slot = 0;
        assert!(stamp_of(&meta).is_err());
    }

    #[tokio::test]
    async fn a_root_read_retries_one_stamp_change() {
        let (catalog, root) = one_block();
        catalog.stamp_flips_after_first_read();
        let blocks = BeaconBlocks::Catalog(catalog.clone());
        let view = blocks
            .get(BlockId::Root(root), &ctx())
            .await
            .expect("one stamp change retries");
        assert!(view.canonical);
        assert_eq!(catalog.reads(), 4);
    }

    #[tokio::test]
    async fn a_root_read_stops_when_the_stamp_keeps_changing() {
        let (catalog, root) = one_block();
        catalog.stamps_differ_every_read();
        let err = blocks_err(catalog, BlockId::Root(root)).await;
        assert_eq!(err, BlockError::Unavailable(STORE_DOWN));
    }

    #[tokio::test]
    async fn a_parent_walk_restarts_once_after_one_stamp_change() {
        let catalog = Catalog::new();
        let target = [1; 32];
        let parent = signed(11, target, 8);
        let child = signed(12, parent.root, 9);
        catalog.insert(parent, false, false, true);
        catalog.insert(child.clone(), false, false, true);
        catalog.set_head(child.root);
        catalog.stamp_flips_after_first_read();
        let found = BeaconBlocks::Catalog(catalog.clone())
            .headers(None, Some(target), &ctx())
            .await
            .expect("one restart");
        assert_eq!(found.len(), 1);
        assert!(found[0].canonical);
        assert_eq!(found[0].stamp.seq, 2);
        assert_eq!(catalog.reads(), 4);
    }

    #[tokio::test]
    async fn a_parent_walk_does_not_mark_a_mixed_stamp_canonical() {
        let catalog = Catalog::new();
        let target = [1; 32];
        let parent = signed(11, target, 8);
        let child = signed(12, parent.root, 9);
        catalog.insert(parent, false, false, true);
        catalog.insert(child.clone(), false, false, true);
        catalog.set_head(child.root);
        catalog.stamps_differ_every_read();
        let err = BeaconBlocks::Catalog(catalog)
            .headers(None, Some(target), &ctx())
            .await
            .unwrap_err();
        assert_eq!(err, BlockError::Unavailable(STORE_DOWN));
    }

    #[tokio::test]
    async fn a_block_over_four_mebibytes_is_not_store_down() {
        use ethswarm_proto::common::{Envelope, PayloadType};
        use ethswarm_proto::store::store_service_server::{StoreService, StoreServiceServer};
        use ethswarm_proto::store::{GetBlockRequest, GetBlockResponse};
        use ipc::peercred::effective_uid;
        use std::pin::Pin;
        use tokio::net::UnixListener;
        use tokio_stream::wrappers::UnixListenerStream;
        use tonic::{Request, Response, Status};

        const OVER_FOUR_MIB: usize = 4 * 1024 * 1024 + 1;

        struct Big;
        type Empty<T> = Pin<Box<dyn futures_util::Stream<Item = Result<T, Status>> + Send>>;

        #[tonic::async_trait]
        impl StoreService for Big {
            type GetDataColumnsStream = Empty<store_pb::GetDataColumnsResponse>;
            type GetBlocksByRangeStream = Empty<store_pb::GetBlocksByRangeResponse>;
            type GetDataColumnsByRangeStream = Empty<store_pb::GetDataColumnsByRangeResponse>;
            type GetBlocksByHeadStream = Empty<store_pb::GetBlocksByHeadResponse>;
            type GetBlocksByRootStream = Empty<store_pb::GetBlocksByRootResponse>;
            type GetEnvelopesByRangeStream = Empty<store_pb::GetEnvelopesByRangeResponse>;
            type GetEnvelopesByRootStream = Empty<store_pb::GetEnvelopesByRootResponse>;
            type GetValidatorsStream = Empty<store_pb::GetValidatorsResponse>;
            type GetStateSszStream = Empty<store_pb::GetStateSszResponse>;

            async fn get_block(
                &self,
                _: Request<GetBlockRequest>,
            ) -> Result<Response<GetBlockResponse>, Status> {
                Ok(Response::new(GetBlockResponse {
                    block: Some(Envelope {
                        slot: 1,
                        payload_type: PayloadType::SignedBeaconBlock as i32,
                        ssz: vec![0; OVER_FOUR_MIB],
                        ..Envelope::default()
                    }),
                    meta: Some(store_pb::ReadMeta {
                        as_of_seq: 1,
                        as_of_root: vec![1; 32],
                        as_of_slot: 1,
                        ..store_pb::ReadMeta::default()
                    }),
                    error: None,
                }))
            }

            async fn get_state(
                &self,
                _: Request<store_pb::GetStateRequest>,
            ) -> Result<Response<store_pb::GetStateResponse>, Status> {
                Err(Status::unimplemented("get_state"))
            }

            async fn get_data_columns(
                &self,
                _: Request<store_pb::GetDataColumnsRequest>,
            ) -> Result<Response<Self::GetDataColumnsStream>, Status> {
                Err(Status::unimplemented("get_data_columns"))
            }

            async fn get_payload_envelope(
                &self,
                _: Request<store_pb::GetPayloadEnvelopeRequest>,
            ) -> Result<Response<store_pb::GetPayloadEnvelopeResponse>, Status> {
                Err(Status::unimplemented("get_payload_envelope"))
            }

            async fn get_blocks_by_range(
                &self,
                _: Request<store_pb::GetBlocksByRangeRequest>,
            ) -> Result<Response<Self::GetBlocksByRangeStream>, Status> {
                Err(Status::unimplemented("get_blocks_by_range"))
            }

            async fn get_data_columns_by_range(
                &self,
                _: Request<store_pb::GetDataColumnsByRangeRequest>,
            ) -> Result<Response<Self::GetDataColumnsByRangeStream>, Status> {
                Err(Status::unimplemented("get_data_columns_by_range"))
            }

            async fn get_chain_head(
                &self,
                _: Request<store_pb::GetChainHeadRequest>,
            ) -> Result<Response<store_pb::GetChainHeadResponse>, Status> {
                Err(Status::unimplemented("get_chain_head"))
            }

            async fn get_blocks_by_head(
                &self,
                _: Request<store_pb::GetBlocksByHeadRequest>,
            ) -> Result<Response<Self::GetBlocksByHeadStream>, Status> {
                Err(Status::unimplemented("get_blocks_by_head"))
            }

            async fn get_blocks_by_root(
                &self,
                _: Request<store_pb::GetBlocksByRootRequest>,
            ) -> Result<Response<Self::GetBlocksByRootStream>, Status> {
                Err(Status::unimplemented("get_blocks_by_root"))
            }

            async fn get_envelopes_by_range(
                &self,
                _: Request<store_pb::GetEnvelopesByRangeRequest>,
            ) -> Result<Response<Self::GetEnvelopesByRangeStream>, Status> {
                Err(Status::unimplemented("get_envelopes_by_range"))
            }

            async fn get_envelopes_by_root(
                &self,
                _: Request<store_pb::GetEnvelopesByRootRequest>,
            ) -> Result<Response<Self::GetEnvelopesByRootStream>, Status> {
                Err(Status::unimplemented("get_envelopes_by_root"))
            }

            async fn get_validators(
                &self,
                _: Request<store_pb::GetValidatorsRequest>,
            ) -> Result<Response<Self::GetValidatorsStream>, Status> {
                Err(Status::unimplemented("get_validators"))
            }

            async fn get_state_ssz(
                &self,
                _: Request<store_pb::GetStateSszRequest>,
            ) -> Result<Response<Self::GetStateSszStream>, Status> {
                Err(Status::unimplemented("get_state_ssz"))
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let svc = StoreServiceServer::new(Big).max_encoding_message_size(STORE_DECODE_LIMIT);
        tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(svc)
                .serve_with_incoming(UnixListenerStream::new(listener))
                .await
                .unwrap();
        });
        let err = BeaconBlocks::connect(&path, effective_uid())
            .get(BlockId::Head, &ctx())
            .await
            .unwrap_err();
        assert_eq!(err, BlockError::Server(STORE_BAD));
    }

    async fn blocks_err(catalog: Catalog, id: BlockId) -> BlockError {
        BeaconBlocks::Catalog(catalog)
            .get(id, &ctx())
            .await
            .unwrap_err()
    }
}
