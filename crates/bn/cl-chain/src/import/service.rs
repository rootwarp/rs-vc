//! `ImportService/ImportBatch`: cl-sync hands over blocks in batches, and gets one answer for each
//! batch. One stream goes like this:
//!
//! 1. **The hellos**, as on a `Validate` stream ([`crate::gossip::server`]): cl-sync's hello is
//!    checked, then ours goes out with a fresh server generation.
//! 2. **Each batch.** The contract layer checks the frame, `Envelope.seq`, and the payload type and
//!    fork digest of each envelope. Then the batch must have a `request_id` above the one before
//!    it, the stream's generation, a `batch_id` of at most 32 bytes, and at most
//!    [`MAX_BATCH_BLOCKS`] blocks and as many payload envelopes. Else the stream fails with
//!    `ERROR_CODE_CONTRACT_VIOLATION`, and nothing of the batch is imported.
//! 3. **The blocks**, in the order of the batch, which is the order of their slots. Each one is
//!    decoded by the fork of its slot and goes to the chain core alone. The next one waits for its
//!    answer, so a batch has one block at most in the queue of the core. The first block that
//!    fails stops the batch.
//! 4. **The payload envelopes.** An envelope goes to the core before the first block of a later
//!    slot (B0, E0, B1, E1), or after the last block. So a block on the FULL payload of its parent
//!    finds it verified. An envelope that fails does not stop the batch: a block on the EMPTY node
//!    of its parent needs no payload, and the chain goes on without a payload that nobody reveals.
//! 5. **The answer**, with the fence of the batch and one credit, also on an error. So cl-sync
//!    always has a credit or a batch in flight. The next batch is read after the answer.
//!
//! # The answer
//!
//! `imported` counts the blocks that the core has: imported now, or before. So a batch that comes
//! again goes on where it stopped. Each of them is on disk with its import record
//! ([`crate::import`]). `failed_item` says what the error is about, and the comments of
//! `import.proto` say what cl-sync does then:
//!
//! | `failed_item` | `imported` | `failed_root` |
//! |---|---|---|
//! | a block | its index | the block |
//! | an envelope, and the next block needs its payload | the index of that block | the block of the envelope |
//! | the first envelope that failed, and each block imported | the number of blocks | the block of the envelope |
//! | a data column, or nothing: the batch is refused | 0 | empty |
//!
//! `failed_root` is empty if the object does not decode.
//!
//! The second row is only for a block that the core refused as
//! [`Outcome::ParentPayloadUnverified`], and the envelope is the first failed one of that parent,
//! from anywhere in the batch. An envelope that does not decode names no block, so it counts as the
//! one of the parent if no other failed envelope does and its `Envelope.slot` is the slot of the
//! parent. In each other case the failed item is the block.
//!
//! **The code of an error says if a peer is at fault.** `ERROR_CODE_INVALID` and
//! `ERROR_CODE_SSZ_DECODE` are proven spec violations (REJECT). Each other code is no verdict
//! (IGNORE): `ERROR_CODE_NOT_FOUND` for a parent, or a block of an envelope, that the core never
//! had, `ERROR_CODE_FORK_DIGEST_MISMATCH` for an object that is not decoded,
//! `ERROR_CODE_OVERLOADED` for a full queue, and `ERROR_CODE_RESOURCE_UNAVAILABLE` for the rest,
//! such as no verdict of cl-verify, or a core that halted.
//!
//! # Backfill
//!
//! A batch with `backfill` has blocks below the anchor, and the payload envelopes of its Gloas
//! blocks. It takes another way ([`crate::import::backfill`]): it is checked as a whole, and
//! `imported` is the number of its blocks if each one is stored, else 0. `failed_item` is a block
//! that does not decode or does not link, or an envelope that does not match, and nothing for each
//! other error. `ERROR_CODE_INVALID` says that a block is not the parent of the one after it in
//! the batch, that a signature is not valid, or that an envelope does not match its block.
//! `ERROR_CODE_NOT_FOUND` says that the last block is not the
//! parent of the lowest stored block. `GetChainStatus` says which one is next.
//!
//! # Not served yet
//!
//! A batch with `data_columns` and `backfill` unset, and one with `backfill` until
//! [`ImportServer::with_backfill`], gets `ERROR_CODE_RESOURCE_UNAVAILABLE`, and nothing of it is
//! imported. A column batch without [`ImportServer::with_column_import`] gets the same answer.
//! `Bootstrap` is a stub. `BootstrapStream` is one too, until [`ImportServer::with_anchor_install`]
//! ([`crate::import::bootstrap`]), and so is `GetChainStatus` until [`ImportServer::with_status`].

use crate::core::publish::ChainViews;
use crate::core::{CoreSender, Outcome, Served, SubmitError};
use crate::da::fetch::{ColumnFetch, CommittedBlock};
use crate::engine::reach::ElReach;
use crate::fetch::ParentHandle;
use crate::gossip::server::{stopped, stopping};
use crate::import::backfill::{Backfill, BackfillError};
use crate::import::bootstrap::{BootstrapServer, InstallAnchor};
use crate::import::columns::{ColumnError, ColumnImport};
use crate::query::{last_view, sync_status};
use consensus_types::caps::ObjectKind;
use consensus_types::codec::{decode, DecodeError, Object};
use consensus_types::forked::SignedBeaconBlock;
use consensus_types::gloas;
use consensus_types::primitives::{Root, Slot};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ipc::envelope::EnvelopeError;
use ipc::error::wire_error;
use ipc::fence::{check_request, FencedRequest, FencedResult};
use ipc::frame::{Inbound, OutFrame};
use ipc::hello::stream_hello;
use ipc::stub::StubStream;
use ipc::{ContractError, Link};
use pb::import_failed_item::Item;
use pb::import_service_server::{ImportService, ImportServiceServer};
use state_transition::Preset;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};
use tree_hash::TreeHash;

/// The most blocks of a batch, and the most payload envelopes: `MAX_REQUEST_BLOCKS_DENEB`, the
/// most blocks of one req/resp answer.
pub const MAX_BATCH_BLOCKS: usize = 128;

pub const MAX_BATCH_COLUMNS: usize = 16_384;

/// The most bytes of `ImportBatchRequestBody.batch_id`.
const MAX_BATCH_ID_BYTES: usize = 32;

/// The largest `ImportBatch` request frame that cl-chain decodes \[est\]: six objects of
/// `MAX_PAYLOAD_SIZE` (10 MiB). cl-sync splits a range with larger blocks.
pub const MAX_IMPORT_REQUEST_BYTES: usize = 64 * 1024 * 1024;

/// The `ImportBatch` streams open at once at most \[est\]: cl-sync holds one, and a reconnect may
/// briefly hold a second.
pub const MAX_IMPORT_STREAMS: usize = 2;

/// The credits of each answer: one more batch.
const CREDITS: u32 = 1;

/// `ethswarm.chain.v1.ImportService` with `ImportBatch` served by a chain core, and
/// `BootstrapStream` by an install ([`Self::with_anchor_install`]), and `GetChainStatus` from the
/// view of the core ([`Self::with_status`]). The rest are stubs
/// (contract checks, then `UNIMPLEMENTED`).
pub struct ImportServer<E: Preset> {
    importer: Importer<E>,
    stop: watch::Receiver<bool>,
    /// A place per open `ImportBatch` stream ([`MAX_IMPORT_STREAMS`]).
    places: Arc<Semaphore>,
    /// `None` until [`Self::with_anchor_install`].
    bootstrap: Option<BootstrapServer>,
    /// `None` until [`Self::with_status`].
    status: Option<ChainViews>,
    /// `None` until [`Self::with_el_reach`].
    el: Option<ElReach>,
}

impl<E: Preset> ImportServer<E> {
    /// A server that holds each stream to `link` and imports into `core`. Each stream ends with
    /// `UNAVAILABLE` when `stop` turns true or its sender is dropped.
    #[must_use]
    pub fn new(link: Link, core: CoreSender<E>, stop: watch::Receiver<bool>) -> Self {
        Self {
            importer: Importer {
                link,
                core,
                columns: None,
                parents: None,
                backfill: None,
                columns_import: None,
                place: None,
                decoding: Arc::new(Semaphore::new(1)),
            },
            stop,
            places: Arc::new(Semaphore::new(MAX_IMPORT_STREAMS)),
            bootstrap: None,
            status: None,
            el: None,
        }
    }

    /// The same server with `GetChainStatus` served from `views`. While the chain has no anchor, it
    /// fails with `ERROR_CODE_NOT_FOUND`. While it has one and no view, or a `BootstrapStream` runs, it
    /// fails with `ERROR_CODE_RESOURCE_UNAVAILABLE`, and so it does without [`Self::with_anchor_install`].
    #[must_use]
    pub fn with_status(mut self, views: ChainViews) -> Self {
        self.status = Some(views);
        self
    }

    /// The same server that sets `SyncStatus.el_offline` from `el`. Without it, the field is false.
    #[must_use]
    pub fn with_el_reach(mut self, el: ElReach) -> Self {
        self.el = Some(el);
        self
    }

    /// The same server with `BootstrapStream` served: each anchor goes to `install`. Without it,
    /// `BootstrapStream` is a stub.
    #[must_use]
    pub fn with_anchor_install(mut self, install: Arc<dyn InstallAnchor>) -> Self {
        self.bootstrap = Some(BootstrapServer::new(self.importer.link.clone(), install));
        self
    }

    /// The same server that decodes a payload envelope only with a permit of `decoding`, and keeps
    /// it until the core is done with the envelope. A semaphore of one permit that the envelope fetch has too
    /// ([`crate::fetch::envelopes::EnvelopeFetch::with_decoding`]) lets one envelope of both be
    /// decoded.
    #[must_use]
    pub fn with_decoding(mut self, decoding: Arc<Semaphore>) -> Self {
        self.importer.decoding = decoding;
        self
    }

    /// The same server that tells `columns` of each block the core has, so it fetches the custody
    /// columns of the block. No import waits for it.
    #[must_use]
    pub fn with_column_fetch(mut self, columns: ColumnFetch) -> Self {
        self.importer.columns = Some(columns);
        self
    }

    /// The same server that tells `parents` when a block's parent is missing. The import still
    /// answers `NOT_FOUND`. [`crate::fetch::ParentFetch::run`] asks for it, and nothing starts range
    /// sync.
    #[must_use]
    pub fn with_parent_fetch(mut self, parents: ParentHandle) -> Self {
        self.importer.parents = Some(parents);
        self
    }

    /// The same server that gives the `backfill` batches to `backfill`, and its progress to
    /// `GetChainStatus`.
    #[must_use]
    pub fn with_backfill(mut self, backfill: Backfill<E>) -> Self {
        self.importer.backfill = Some(Arc::new(backfill));
        self
    }

    #[must_use]
    pub fn with_column_import<V>(mut self, import: ColumnImport<E, V>) -> Self
    where
        V: crate::verify::client::KzgVerifier + 'static,
    {
        self.importer.columns_import = Some(Arc::new(import));
        self
    }

    /// The tonic service. It decodes request frames of up to [`MAX_IMPORT_REQUEST_BYTES`].
    #[must_use]
    pub fn into_service(self) -> ImportServiceServer<Self> {
        ImportServiceServer::new(self).max_decoding_message_size(MAX_IMPORT_REQUEST_BYTES)
    }
}

#[tonic::async_trait]
impl<E: Preset> ImportService for ImportServer<E> {
    async fn bootstrap(
        &self,
        request: Request<pb::BootstrapRequest>,
    ) -> Result<Response<pb::BootstrapResponse>, Status> {
        let r = request.get_ref();
        let parts = r.state.iter().chain(&r.block).chain(&r.payload_envelope);
        ipc::stub::unary(&self.importer.link, "bootstrap", &parts.collect::<Vec<_>>())
    }

    async fn get_chain_status(
        &self,
        _: Request<pb::GetChainStatusRequest>,
    ) -> Result<Response<pb::GetChainStatusResponse>, Status> {
        let Some(views) = &self.status else {
            return ipc::stub::unary(&self.importer.link, "get_chain_status", &[]);
        };
        let view = last_view(views).map_err(|e| {
            let bootstrap = self.bootstrap.as_ref();
            // cl-sync fetches an anchor on NOT_FOUND only, so no other error has that code.
            let why = if bootstrap.is_none_or(BootstrapServer::may_have_anchor) {
                let why = "the chain can have an anchor, and its core has no view yet";
                ContractError::new(ErrorCode::ResourceUnavailable, why)
            } else {
                ContractError::new(ErrorCode::NotFound, e.message())
            };
            why.to_status()
        })?;
        let el_offline = self.el.as_ref().is_some_and(ElReach::is_offline);
        let status = Some(sync_status(&view, el_offline));
        let backfill = match self.importer.backfill.clone() {
            // It reads the store, which can wait for the disk.
            Some(backfill) => tokio::task::spawn_blocking(move || backfill.progress())
                .await
                .map_err(|e| Status::internal(format!("the read of the progress: {e}")))?
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "the store does not say how far down its blocks go");
                    None
                }),
            None => None,
        };
        Ok(Response::new(pb::GetChainStatusResponse {
            status,
            backfill,
        }))
    }

    type BootstrapStreamStream = StubStream<pb::BootstrapStreamResponse>;

    async fn bootstrap_stream(
        &self,
        request: Request<Streaming<pb::BootstrapStreamRequest>>,
    ) -> Result<Response<Self::BootstrapStreamStream>, Status> {
        let Some(server) = &self.bootstrap else {
            return ipc::stub::bidi(&self.importer.link, "bootstrap_stream", request);
        };
        let answers = server.serve(request.into_inner(), self.stop.clone())?;
        Ok(Response::new(answers))
    }

    type ImportBatchStream = StubStream<pb::ImportBatchResponse>;

    /// If cl-sync drops the stream, the import that runs stops at the next check of the core.
    async fn import_batch(
        &self,
        request: Request<Streaming<pb::ImportBatchRequest>>,
    ) -> Result<Response<Self::ImportBatchStream>, Status> {
        let place = Arc::clone(&self.places).try_acquire_owned().map_err(|_| {
            Status::resource_exhausted(format!(
                "{MAX_IMPORT_STREAMS} ImportBatch streams are open already"
            ))
        })?;
        let (mut importer, mut stop) = (self.importer.clone(), self.stop.clone());
        importer.place = Some(Arc::new(place));
        let (tx, rx) = mpsc::channel(1);
        ipc::spawn_in_span(async move {
            let served = tokio::select! {
                served = importer.serve(request.into_inner(), &tx) => served,
                () = stopped(&mut stop) => Err(stopping()),
                () = tx.closed() => return,
            };
            if let Err(status) = served {
                let _ = tx.send(Err(status)).await;
            }
        });
        Ok(Response::new(Box::pin(ReceiverStream::new(rx))))
    }
}

/// Why a batch has an error: its code, the item that it is about (`None` for the whole batch), and
/// the block of that item if its root is known.
struct Failure {
    item: Option<Item>,
    /// The parent, and its slot, whose payload the block needs: it is not verified.
    needs: Option<(Root, Slot)>,
    root: Option<Root>,
    code: ErrorCode,
    why: String,
}

/// No verdict and no proof (IGNORE).
fn no_verdict(why: impl Into<String>) -> Failure {
    Failure {
        item: None,
        needs: None,
        root: None,
        code: ErrorCode::ResourceUnavailable,
        why: why.into(),
    }
}

type ImportFut<'a> = Pin<Box<dyn Future<Output = Result<(), ColumnError>> + Send + 'a>>;

trait ColumnImporting: Send + Sync {
    fn import(&self, wires: Vec<ethswarm_proto::common::Envelope>) -> ImportFut<'_>;
}

impl<E, V> ColumnImporting for ColumnImport<E, V>
where
    E: Preset,
    V: crate::verify::client::KzgVerifier + 'static,
{
    fn import(&self, wires: Vec<ethswarm_proto::common::Envelope>) -> ImportFut<'_> {
        Box::pin(async move { ColumnImport::import(self, wires).await })
    }
}

/// What serves the batches of a stream.
struct Importer<E: Preset> {
    link: Link,
    core: CoreSender<E>,
    /// `None` until [`ImportServer::with_column_fetch`].
    columns: Option<ColumnFetch>,
    /// `None` until [`ImportServer::with_parent_fetch`].
    parents: Option<ParentHandle>,
    /// `None` until [`ImportServer::with_backfill`].
    backfill: Option<Arc<Backfill<E>>>,
    /// `None` until [`ImportServer::with_column_import`].
    columns_import: Option<Arc<dyn ColumnImporting>>,
    /// The place of the stream that this one serves. A check of a backfill holds it too: it goes on
    /// with its batch after the stream is closed.
    place: Option<Arc<OwnedSemaphorePermit>>,
    /// [`ImportServer::with_decoding`].
    decoding: Arc<Semaphore>,
}

impl<E: Preset> Clone for Importer<E> {
    fn clone(&self) -> Self {
        Self {
            link: self.link.clone(),
            core: self.core.clone(),
            columns: self.columns.clone(),
            parents: self.parents.clone(),
            backfill: self.backfill.clone(),
            columns_import: self.columns_import.clone(),
            place: self.place.clone(),
            decoding: Arc::clone(&self.decoding),
        }
    }
}

impl Failure {
    fn of(self, item: Item) -> Self {
        Self {
            item: Some(item),
            ..self
        }
    }
}

impl<E: Preset> Importer<E> {
    /// The frames of one stream, into `tx`, until cl-sync closes its side. `Err` is the status that
    /// the stream ends with.
    async fn serve(
        &self,
        requests: Streaming<pb::ImportBatchRequest>,
        tx: &mpsc::Sender<Result<pb::ImportBatchResponse, Status>>,
    ) -> Result<(), Status> {
        let link = &self.link;
        let mut guarded = link
            .open(Inbound::new(requests))
            .await
            .map_err(|e| e.to_status())?;
        let (generation, ours) = stream_hello(&link.local()).map_err(|e| e.to_status())?;
        let mut last_id = 0;
        let mut frame = pb::ImportBatchResponse::hello(ours);
        while tx.send(Ok(frame)).await.is_ok() {
            let Some(accepted) = guarded.body().await.map_err(|e| e.to_status())? else {
                return Ok(());
            };
            let batch = accepted.body;
            check_batch(&batch, last_id)
                .and_then(|()| check_request(&batch, generation))
                .map_err(|e| link.fail(&e))?;
            last_id = batch.request_id;
            let dropped = accepted.dropped.into_iter().collect();
            frame = pb::ImportBatchResponse::body(self.answer(batch, dropped).await);
        }
        Ok(())
    }

    /// The fenced answer to `batch`, whose envelopes at the `dropped` indexes are not to be used.
    async fn answer(
        &self,
        mut batch: pb::ImportBatchRequestBody,
        dropped: HashMap<usize, EnvelopeError>,
    ) -> pb::ImportBatchResponseBody {
        let fences = batch.result_fences();
        let mut answer = pb::ImportBatchResponseBody {
            batch_id: std::mem::take(&mut batch.batch_id),
            request_id: batch.request_id,
            credits: CREDITS,
            ..Default::default()
        };
        if let Err(failure) = self.import(batch, dropped, &mut answer.imported).await {
            tracing::warn!(
                code = failure.code.as_str_name(),
                why = failure.why,
                imported = answer.imported,
                "an import batch failed"
            );
            answer.failed_root = failure.root.map(|root| root.to_vec()).unwrap_or_default();
            answer.failed_item = Some(pb::ImportFailedItem { item: failure.item });
            answer.error = Some(wire_error(failure.code, failure.why));
        }
        answer.stamp(&fences);
        answer
    }

    /// Imports the blocks and the payload envelopes of `batch` (see the module docs, steps 3 and
    /// 4), and counts the blocks in `imported`.
    async fn import(
        &self,
        batch: pb::ImportBatchRequestBody,
        mut dropped: HashMap<usize, EnvelopeError>,
        imported: &mut u64,
    ) -> Result<(), Failure> {
        if batch.backfill {
            if !batch.data_columns.is_empty() {
                return self.import_columns(batch, dropped).await;
            }
            return self.import_backfill(batch, dropped, imported).await;
        }
        if !batch.data_columns.is_empty() {
            return Err(no_verdict("no import of data columns yet").of(Item::DataColumn(0)));
        }
        // The contract layer counts the payload envelopes after the blocks.
        let mut payloads: VecDeque<_> = batch
            .payload_envelopes
            .into_iter()
            .zip(0u32..)
            .map(|(wire, at)| {
                let dropped = dropped.remove(&(batch.blocks.len() + at as usize));
                (at, wire, dropped)
            })
            .collect();
        let mut failed = Vec::new();
        for (at, wire) in (0u32..).zip(batch.blocks) {
            let (before, rest) = payloads
                .into_iter()
                .partition(|(_, payload, _)| payload.slot < wire.slot);
            payloads = rest;
            self.import_payloads(before, &mut failed).await;
            let dropped = dropped.remove(&(at as usize));
            if let Err(failure) = self.import_block(&wire, dropped).await {
                let cause = failure.needs.and_then(|parent| envelope_of(parent, failed));
                return Err(cause.unwrap_or_else(|| failure.of(Item::Block(at))));
            }
            *imported += 1;
        }
        self.import_payloads(payloads, &mut failed).await;
        failed
            .into_iter()
            .next()
            .map_or(Ok(()), |(_, first)| Err(first))
    }

    /// Imports a batch of blocks below the anchor, as a whole (see the module docs).
    async fn import_backfill(
        &self,
        batch: pb::ImportBatchRequestBody,
        mut dropped: HashMap<usize, EnvelopeError>,
        imported: &mut u64,
    ) -> Result<(), Failure> {
        let Some(backfill) = &self.backfill else {
            return Err(no_verdict("no backfill import here"));
        };
        let mut blocks = Vec::with_capacity(batch.blocks.len());
        for (at, wire) in (0u32..).zip(batch.blocks) {
            let dropped = dropped.remove(&(at as usize));
            usable(&wire, dropped, PayloadType::SignedBeaconBlock)
                .and_then(|()| same_slot(SignedBeaconBlock::<E>::peek_slot(&wire.ssz)?, &wire))
                .map_err(|failure| failure.of(Item::Block(at)))?;
            blocks.push(wire.ssz);
        }
        let mut envelopes = Vec::with_capacity(batch.payload_envelopes.len());
        let envelope_base = blocks.len();
        for (at, wire) in (0u32..).zip(batch.payload_envelopes) {
            let dropped = dropped.remove(&(envelope_base + at as usize));
            usable(&wire, dropped, PayloadType::SignedExecutionPayloadEnvelope)
                .map_err(|failure| failure.of(Item::PayloadEnvelope(at)))?;
            envelopes.push(wire.ssz);
        }
        let count = blocks.len() as u64;
        let place = self.place.clone();
        backfill.import_holding(blocks, envelopes, place).await?;
        *imported = count;
        Ok(())
    }

    async fn import_columns(
        &self,
        batch: pb::ImportBatchRequestBody,
        mut dropped: HashMap<usize, EnvelopeError>,
    ) -> Result<(), Failure> {
        if !batch.blocks.is_empty() || !batch.payload_envelopes.is_empty() {
            return Err(
                no_verdict("a column backfill batch has columns only").of(Item::DataColumn(0))
            );
        }
        let Some(import) = &self.columns_import else {
            return Err(no_verdict("no import of data columns yet").of(Item::DataColumn(0)));
        };
        let mut wires = Vec::with_capacity(batch.data_columns.len());
        for (at, wire) in (0u32..).zip(batch.data_columns) {
            if let Some(why) = dropped.remove(&(at as usize)) {
                return Err(dropped_for(why).of(Item::DataColumn(at)));
            }
            wires.push(wire);
        }
        import.import(wires).await.map_err(|error| Failure {
            item: error.at.map(Item::DataColumn),
            needs: None,
            root: None,
            code: error.code,
            why: error.why,
        })
    }

    async fn import_block(
        &self,
        wire: &Envelope,
        dropped: Option<EnvelopeError>,
    ) -> Result<(), Failure> {
        let block = self.block(wire, dropped)?;
        let root = block.message.tree_hash_root();
        let parent = block.message.parent_root;
        let slot = block.message.slot;
        let columns = self.columns.as_ref();
        let told = columns.map(|columns| (columns, CommittedBlock::new(root, &block)));
        let imported = core_answer(self.core.import(block), root).await;
        if let Err(failure) = &imported {
            if failure.code == ErrorCode::NotFound {
                if let Some(parents) = &self.parents {
                    parents.want(parent, slot);
                }
            }
        }
        imported?;
        if let Some((columns, block)) = told {
            columns.committed(block);
        }
        Ok(())
    }

    /// Sends each of `payloads` to the core, one at a time, and waits for its answer. Decoded one
    /// at a time too: an envelope can take many times its size in memory. Each
    /// failure goes to `failed`, with the slot of its wire envelope.
    async fn import_payloads(
        &self,
        payloads: VecDeque<(u32, Envelope, Option<EnvelopeError>)>,
        failed: &mut Vec<(Slot, Failure)>,
    ) {
        for (at, wire, dropped) in payloads {
            // It goes with the envelope, because the stream can end before the core is done with it.
            let decoding = Arc::clone(&self.decoding).acquire_owned().await.ok();
            let imported = match self.payload(&wire, dropped) {
                Ok(payload) => {
                    let root = payload.message.beacon_block_root;
                    core_answer(self.core.envelope_with(payload, decoding), root).await
                }
                Err(failure) => Err(failure),
            };
            if let Err(failure) = imported {
                tracing::warn!(
                    slot = wire.slot,
                    why = failure.why,
                    "a payload envelope failed"
                );
                failed.push((wire.slot, failure.of(Item::PayloadEnvelope(at))));
            }
        }
    }

    /// The Gloas block of `wire`, decoded by the fork of its slot. The contract layer checked the
    /// digest for the slot of `wire` only, so a block of another slot is not decoded.
    fn block(
        &self,
        wire: &Envelope,
        dropped: Option<EnvelopeError>,
    ) -> Result<gloas::SignedBeaconBlock<E>, Failure> {
        usable(wire, dropped, PayloadType::SignedBeaconBlock)?;
        same_slot(SignedBeaconBlock::<E>::peek_slot(&wire.ssz)?, wire)?;
        match SignedBeaconBlock::from_ssz_bytes_by_slot(&wire.ssz, self.link.schedule())? {
            SignedBeaconBlock::Gloas(block) => Ok(block),
            SignedBeaconBlock::Fulu(_) => Err(no_verdict("no import of a Fulu block")),
        }
    }

    /// The payload envelope of `wire`, decoded by the fork of its slot.
    fn payload(
        &self,
        wire: &Envelope,
        dropped: Option<EnvelopeError>,
    ) -> Result<gloas::SignedExecutionPayloadEnvelope<E>, Failure> {
        usable(wire, dropped, PayloadType::SignedExecutionPayloadEnvelope)?;
        let checked = self.link.check_envelope(wire).map_err(dropped_for)?;
        let kind = ObjectKind::SignedExecutionPayloadEnvelope;
        let Object::SignedExecutionPayloadEnvelope(payload) =
            decode::<E>(kind, checked.fork, checked.ssz)?
        else {
            return Err(no_verdict("no payload envelope"));
        };
        same_slot(payload.message.payload.slot_number, wire).map_err(|failure| Failure {
            root: Some(payload.message.beacon_block_root),
            ..failure
        })?;
        Ok(payload)
    }
}

/// The first of the `failed` envelopes that is the one of the block `parent`. One that did not
/// decode has no root: it counts by the slot of its wire envelope, if no other one has the root.
fn envelope_of((parent, slot): (Root, Slot), mut failed: Vec<(Slot, Failure)>) -> Option<Failure> {
    let at = failed
        .iter()
        .position(|(_, failure)| failure.root == Some(parent))
        .or_else(|| {
            let same_slot = |(at, failure): &(Slot, Failure)| failure.root.is_none() && *at == slot;
            failed.iter().position(same_slot)
        })?;
    Some(failed.swap_remove(at).1)
}

/// `Ok` if the contract layer did not drop `wire`, and it is of the type `want`.
fn usable(
    wire: &Envelope,
    dropped: Option<EnvelopeError>,
    want: PayloadType,
) -> Result<(), Failure> {
    match dropped {
        Some(why) => Err(dropped_for(why)),
        None if wire.payload_type == want as i32 => Ok(()),
        None => Err(no_verdict(format!(
            "payload_type {} is not {want:?}",
            wire.payload_type
        ))),
    }
}

/// The failure of an object that the contract layer dropped.
fn dropped_for(why: EnvelopeError) -> Failure {
    Failure {
        item: None,
        needs: None,
        root: None,
        code: why.code().unwrap_or(ErrorCode::ResourceUnavailable),
        why: why.to_string(),
    }
}

fn same_slot(slot: Slot, wire: &Envelope) -> Result<(), Failure> {
    if slot == wire.slot {
        return Ok(());
    }
    Err(no_verdict(format!(
        "the slot {slot} of the object is not the slot of its envelope, {}",
        wire.slot
    )))
}

/// A proof only for bytes that are not the object. A slot without a shape is none.
impl From<DecodeError> for Failure {
    fn from(e: DecodeError) -> Self {
        let code = match e {
            DecodeError::TooLarge { .. } | DecodeError::Ssz(_) => ErrorCode::SszDecode,
            DecodeError::NotInFork { .. }
            | DecodeError::NeedsNetworkCaps { .. }
            | DecodeError::PreFulu { .. } => ErrorCode::ResourceUnavailable,
        };
        Self {
            item: None,
            needs: None,
            root: None,
            code,
            why: e.to_string(),
        }
    }
}

impl From<BackfillError> for Failure {
    fn from(e: BackfillError) -> Self {
        let why = e.to_string();
        let (code, item, root) = match e {
            BackfillError::Decode { at, why } => {
                return Self::from(why).of(Item::Block(at));
            }
            BackfillError::NotLinked { at, root, .. } => (ErrorCode::Invalid, Some(at), Some(root)),
            BackfillError::NotNext { at, root, .. } => (ErrorCode::NotFound, Some(at), Some(root)),
            BackfillError::Genesis { at } => (ErrorCode::ResourceUnavailable, Some(at), None),
            BackfillError::BadSignature | BackfillError::BadEnvelopeSignature => {
                (ErrorCode::Invalid, None, None)
            }
            BackfillError::EnvelopeDecode { at, .. } | BackfillError::BadEnvelope { at, .. } => {
                return Self {
                    item: Some(Item::PayloadEnvelope(at)),
                    needs: None,
                    root: None,
                    code: ErrorCode::Invalid,
                    why,
                };
            }
            BackfillError::NoAnchor | BackfillError::NoVerdict(_) | BackfillError::Store(_) => {
                (ErrorCode::ResourceUnavailable, None, None)
            }
        };
        Self {
            item: item.map(Item::Block),
            needs: None,
            root,
            code,
            why,
        }
    }
}

/// `Ok` if the core has the item of block `root` now. The core bounds each wait of an item
/// (`ChainCore::with_verify_timeout`, `ChainCore::with_engine_timeout`).
async fn core_answer(
    answer: Result<oneshot::Receiver<Served>, SubmitError>,
    root: Root,
) -> Result<(), Failure> {
    let mut needs = None;
    let (code, why) = match answer {
        Err(why @ (SubmitError::Full | SubmitError::PeerShare)) => {
            (ErrorCode::Overloaded, why.to_string())
        }
        Err(SubmitError::Stopped) => (
            ErrorCode::ResourceUnavailable,
            SubmitError::Stopped.to_string(),
        ),
        Ok(answer) => match answer.await.map(|served| served.outcome) {
            Ok(
                Outcome::Committed { .. }
                | Outcome::AlreadyImported { .. }
                | Outcome::PayloadVerified { .. },
            ) => return Ok(()),
            Ok(Outcome::Invalid(e)) => (ErrorCode::Invalid, e.to_string()),
            Ok(Outcome::InvalidEnvelope(bad)) => (ErrorCode::Invalid, bad.to_string()),
            Ok(Outcome::UnknownBlock { block_root }) => (
                ErrorCode::NotFound,
                format!("block {block_root} is unknown"),
            ),
            Ok(Outcome::ParentPayloadUnverified {
                parent_root,
                parent_slot,
            }) => {
                needs = Some((parent_root, parent_slot));
                let why = format!("the payload of the parent {parent_root} is not verified");
                (ErrorCode::ResourceUnavailable, why)
            }
            Ok(Outcome::EnvelopeNotTaken(why) | Outcome::Ignored(why)) => {
                (ErrorCode::ResourceUnavailable, why)
            }
            Err(_) => (
                ErrorCode::ResourceUnavailable,
                SubmitError::Stopped.to_string(),
            ),
        },
    };
    Err(Failure {
        item: None,
        needs,
        root: Some(root),
        code,
        why,
    })
}

/// The checks of a batch that fail the stream (see the module docs, step 2), apart from the
/// generation.
fn check_batch(batch: &pb::ImportBatchRequestBody, last_id: u64) -> Result<(), ContractError> {
    let id = batch.request_id;
    let violation = |why: String| Err(ContractError::violation(format!("request {id}: {why}")));
    if id <= last_id {
        return violation(format!("the request_id does not increase on {last_id}"));
    }
    if batch.batch_id.len() > MAX_BATCH_ID_BYTES {
        return violation(format!("a batch_id of {} bytes", batch.batch_id.len()));
    }
    let most = batch.blocks.len().max(batch.payload_envelopes.len());
    if most > MAX_BATCH_BLOCKS {
        return violation(format!(
            "{most} blocks or payload envelopes, want at most {MAX_BATCH_BLOCKS}"
        ));
    }
    if batch.data_columns.len() > MAX_BATCH_COLUMNS {
        return violation(format!(
            "{} data columns, want at most {MAX_BATCH_COLUMNS}",
            batch.data_columns.len()
        ));
    }
    Ok(())
}
