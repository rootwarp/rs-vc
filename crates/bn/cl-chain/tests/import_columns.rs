//! `ImportBatch` stores a verified custody column of a block that the store already has.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, CoreSender};
use cl_chain::import::columns::ColumnImport;
use cl_chain::import::service::ImportServer;
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::{BlockLink, Column, ColumnWriter};
use consensus_types::gloas::{DataColumnSidecar, SignedBeaconBlock};
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::chain::import_service_client::ImportServiceClient;
use ethswarm_proto::common::{Envelope, PayloadType};
use ethswarm_proto::verify::KzgCellProof;
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::Generation;
use ipc::testkit::{Connection, Mode, Server};
use ipc::Link;
use network_config::{ChainConfig, ForkSchedule, Genesis, ScheduledFork, FAR_FUTURE_EPOCH};
use ssz::Encode;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use support::{fixture, Answer, FakeVerify};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tree_hash::TreeHash;

type Block = SignedBeaconBlock<Minimal>;

const COMMITMENT: [u8; 48] = [0xc0; 48];
const COLUMN: u64 = 1;
const BAD_PROOF: u8 = 0xbb;

/// cl-verify: a proof whose first byte is [`BAD_PROOF`] is invalid. Each other proof is valid.
struct FakeKzg;

impl KzgVerifier for FakeKzg {
    async fn verify_cells(&self, cells: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        if cells.first().is_some_and(|cell| cell.proof[0] == BAD_PROOF) {
            KzgOutcome::Invalid
        } else {
            KzgOutcome::Valid
        }
    }
}

/// Column `index` of `block`, with `proof`.
fn column_of(block: &Block, index: u64, proof: u8) -> DataColumnSidecar<Minimal> {
    DataColumnSidecar {
        index,
        column: vec![vec![0; 2048].try_into().unwrap()].try_into().unwrap(),
        kzg_proofs: vec![[proof; 48]].try_into().unwrap(),
        slot: block.message.slot,
        beacon_block_root: block.message.tree_hash_root(),
    }
}

/// A store that holds `block`, and a column store with custody column [`COLUMN`].
fn stores(dir: &Path, block: &Block, config: &ChainConfig) -> (Arc<WriterEnv>, Arc<ColumnWriter>) {
    let env = Arc::new(
        open_writer(
            &dir.join("env"),
            WriterOptions {
                max_size: MIN_MAX_SIZE,
            },
        )
        .unwrap(),
    );
    let schedule = *config.fork_schedule();
    let txn = txn::begin(&env).unwrap();
    let ssz = block.as_ssz_bytes();
    let (slot, root) = store_schema::blocks::put::<Minimal>(&txn, &schedule, &ssz).unwrap();
    let stamp = Stamp {
        head_seq: 1,
        head_root: root,
        head_slot: slot,
        finalized_root: root,
        finalized_slot: slot,
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
    let columns = ColumnWriter::open_seeded(dir.join("columns")).unwrap();
    columns.set_custody_columns(&[COLUMN]).unwrap();
    (env, Arc::new(columns))
}

struct Stream {
    link: Link,
    tx: mpsc::Sender<pb::ImportBatchRequest>,
    rx: tonic::Streaming<pb::ImportBatchResponse>,
    out: Outstanding,
    seq: u64,
    _server: Connection,
    _core: (CoreSender<Minimal>, JoinHandle<ChainCore<Minimal>>),
    _stop: watch::Sender<bool>,
}

impl Stream {
    async fn open(
        env: Arc<WriterEnv>,
        columns: Arc<ColumnWriter>,
        config: ChainConfig,
        core: ChainCore<Minimal>,
    ) -> Self {
        let state = core.state(&core.head().block_root).unwrap();
        let genesis = Genesis {
            genesis_time: state.genesis_time,
            genesis_validators_root: *state.genesis_validators_root,
        };
        let net = ChainNetwork::new("cl-chain/test", config, genesis).unwrap();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let (sender, items) = queue::<Minimal>(8);
        let verify = FakeVerify::new(Answer::Valid);
        let writer = core.spawn(items, verify, Handle::current()).unwrap();
        let (stop, stopped) = watch::channel(false);
        let import = ColumnImport::<Minimal, FakeKzg>::new(
            env,
            columns,
            Arc::new(FakeKzg),
            Duration::from_secs(5),
        );
        let server =
            ImportServer::new(link.clone(), sender.clone(), stopped).with_column_import(import);
        let server = Mode::InProcess
            .connect(Server::new(tonic::service::Routes::new(
                server.into_service(),
            )))
            .await;
        let (tx, frames) = mpsc::channel(8);
        tx.send(pb::ImportBatchRequest::hello(link.local()))
            .await
            .unwrap();
        let mut rx = ImportServiceClient::new(server.transport.clone())
            .import_batch(ReceiverStream::new(frames))
            .await
            .unwrap()
            .into_inner();
        let hello = match rx.message().await.unwrap().unwrap().frame {
            Some(pb::import_batch_response::Frame::Hello(hello)) => hello,
            other => panic!("a hello, got {other:?}"),
        };
        Self {
            link,
            tx,
            rx,
            out: Outstanding::new(Generation::from_hello(&hello).unwrap(), 4),
            seq: 0,
            _server: server,
            _core: (sender, writer),
            _stop: stop,
        }
    }

    fn wire_column(&mut self, column: &DataColumnSidecar<Minimal>) -> Envelope {
        self.seq += 1;
        Envelope {
            fork_digest: self.link.fork_digest_at_slot(column.slot).unwrap().to_vec(),
            slot: column.slot,
            ssz: column.as_ssz_bytes(),
            payload_type: PayloadType::DataColumnSidecar as i32,
            seq: self.seq,
            ..Default::default()
        }
    }

    fn wire_ssz(&mut self, slot: u64, ssz: Vec<u8>) -> Envelope {
        self.seq += 1;
        Envelope {
            fork_digest: self.link.fork_digest_at_slot(slot).unwrap().to_vec(),
            slot,
            ssz,
            payload_type: PayloadType::DataColumnSidecar as i32,
            seq: self.seq,
            ..Default::default()
        }
    }

    async fn import_columns(
        &mut self,
        columns: Vec<DataColumnSidecar<Minimal>>,
    ) -> pb::ImportBatchResponseBody {
        let data_columns = columns
            .iter()
            .map(|column| self.wire_column(column))
            .collect();
        self.import_wires(data_columns).await
    }

    async fn import_ssz(&mut self, columns: Vec<(u64, Vec<u8>)>) -> pb::ImportBatchResponseBody {
        let data_columns = columns
            .into_iter()
            .map(|(slot, ssz)| self.wire_ssz(slot, ssz))
            .collect();
        self.import_wires(data_columns).await
    }

    async fn import_wires(&mut self, data_columns: Vec<Envelope>) -> pb::ImportBatchResponseBody {
        let body = pb::ImportBatchRequestBody {
            batch_id: vec![7; 32],
            data_columns,
            backfill: true,
            ..Default::default()
        };
        let (_, request) = self
            .out
            .issue(|tag| {
                let body = pb::ImportBatchRequestBody {
                    request_id: tag.request_id,
                    generation: tag.generation.get(),
                    ..body
                };
                let hashes = body.item_hashes();
                (body, hashes)
            })
            .unwrap();
        self.tx
            .send(pb::ImportBatchRequest::body(request))
            .await
            .unwrap();
        match self.rx.message().await.unwrap().unwrap().frame {
            Some(pb::import_batch_response::Frame::Body(body)) => {
                self.out.settle_body(&body).unwrap();
                body
            }
            other => panic!("an answer, got {other:?}"),
        }
    }
}

fn blob_block() -> (Block, ChainConfig, ChainCore<Minimal>) {
    let f = fixture();
    let mut block = f.block;
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.blob_kzg_commitments = vec![COMMITMENT].try_into().unwrap();
    (block, f.config, f.core)
}

async fn ready() -> (
    tempfile::TempDir,
    Block,
    Arc<ColumnWriter>,
    Stream,
    Arc<WriterEnv>,
    ChainConfig,
) {
    let (block, config, core) = blob_block();
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = stores(dir.path(), &block, &config);
    let stream = Stream::open(Arc::clone(&env), Arc::clone(&columns), config.clone(), core).await;
    (dir, block, columns, stream, env, config)
}

fn held(columns: &ColumnWriter, root: Root) -> bool {
    columns.reader().get(&root.0, COLUMN).unwrap().is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verified_column_of_a_stored_block_is_imported() {
    let (_dir, block, columns, mut stream, _, _) = ready().await;
    let answer = stream
        .import_columns(vec![column_of(&block, COLUMN, 0x11)])
        .await;
    assert!(
        answer.error.is_none(),
        "the batch of one verified column has no error: {:?}",
        answer.error
    );
    assert!(
        held(&columns, block.message.tree_hash_root()),
        "the column store holds custody column {COLUMN} of the stored block"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalid_column_is_not_imported() {
    let (_dir, block, columns, mut stream, _, _) = ready().await;
    let answer = stream
        .import_columns(vec![column_of(&block, COLUMN, BAD_PROOF)])
        .await;
    assert_eq!(
        answer.error.as_ref().map(|e| e.code),
        Some(ethswarm_proto::common::ErrorCode::Invalid as i32),
        "an invalid proof is ERROR_CODE_INVALID"
    );
    assert!(
        !held(&columns, block.message.tree_hash_root()),
        "the column store holds no column of an invalid proof"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_column_at_a_finalized_slot_is_imported() {
    let (_dir, block, columns, mut stream, _, _) = ready().await;
    let root = block.message.tree_hash_root();
    columns
        .finalize(
            block.message.slot,
            &std::collections::HashSet::from([root.0]),
            0,
        )
        .unwrap();
    let answer = stream
        .import_columns(vec![column_of(&block, COLUMN, 0x11)])
        .await;
    assert!(
        answer.error.is_none(),
        "the batch of a finalized slot has no error: {:?}",
        answer.error
    );
    assert!(
        held(&columns, root),
        "the column store holds the custody column of the finalized slot"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_orphan_column_below_finality_is_not_imported() {
    let (_dir, block, columns, mut stream, env, config) = ready().await;
    let mut orphan = block.clone();
    orphan.message.body.graffiti = [0x11; 32].into();
    let txn = txn::begin(&env).unwrap();
    store_schema::blocks::put::<Minimal>(&txn, config.fork_schedule(), &orphan.as_ssz_bytes())
        .unwrap();
    txn::commit(txn, Update::Carry).unwrap();
    let answer = stream
        .import_columns(vec![column_of(&orphan, COLUMN, 0x11)])
        .await;
    assert_eq!(
        answer.error.as_ref().map(|error| error.code),
        Some(ethswarm_proto::common::ErrorCode::Invalid as i32),
        "an orphan below finality is ERROR_CODE_INVALID"
    );
    assert!(
        !held(&columns, orphan.message.tree_hash_root()),
        "an orphan below finality is not stored"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_column_links_past_a_blobless_parent() {
    let (_dir, block_a, columns, mut stream, env, config) = ready().await;
    let mut block_b = block_a.clone();
    block_b.message.slot = block_a.message.slot + 1;
    block_b.message.parent_root = block_a.message.tree_hash_root();
    block_b
        .message
        .body
        .signed_execution_payload_bid
        .message
        .blob_kzg_commitments = Default::default();
    let mut block_c = block_a.clone();
    block_c.message.slot = block_b.message.slot + 1;
    block_c.message.parent_root = block_b.message.tree_hash_root();
    let txn = txn::begin(&env).unwrap();
    store_schema::blocks::put::<Minimal>(&txn, config.fork_schedule(), &block_b.as_ssz_bytes())
        .unwrap();
    store_schema::blocks::put::<Minimal>(&txn, config.fork_schedule(), &block_c.as_ssz_bytes())
        .unwrap();
    txn::commit(txn, Update::Carry).unwrap();
    let a_root = block_a.message.tree_hash_root();
    let ssz = column_of(&block_a, COLUMN, 0x11).as_ssz_bytes();
    let row = [cl_chain_columns::Column {
        index: COLUMN,
        ssz: &ssz,
    }];
    columns
        .write_block_columns(
            block_a.message.slot,
            &a_root.0,
            cl_chain_columns::BlockLink::Start,
            &row,
        )
        .unwrap();
    let answer = stream
        .import_columns(vec![column_of(&block_c, COLUMN, 0x11)])
        .await;
    assert!(answer.error.is_none(), "the child column has no error");
    let link = columns
        .reader()
        .link_of(&block_c.message.tree_hash_root().0)
        .unwrap();
    assert_eq!(
        link,
        Some(cl_chain_columns::BlockLink::Parent(a_root.0)),
        "the child links to the nearest blob-carrying ancestor"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fulu_blob_ancestor_is_the_pending_parent() {
    let (mut block, config, core) = blob_block();
    let mut fulu = p2p_wire::testkit::fulu_block::<Minimal>(0);
    fulu.message.body.blob_kzg_commitments = vec![COMMITMENT].try_into().unwrap();
    let fulu_root = fulu.message.tree_hash_root();
    block.message.parent_root = fulu_root;
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = stores(dir.path(), &block, &config);
    let schedule = ForkSchedule::new(
        ScheduledFork {
            version: [1, 0, 0, 0],
            epoch: 0,
        },
        ScheduledFork {
            version: [2, 0, 0, 0],
            epoch: FAR_FUTURE_EPOCH,
        },
    )
    .unwrap();
    let txn = txn::begin(&env).unwrap();
    store_schema::blocks::put::<Minimal>(&txn, &schedule, &fulu.as_ssz_bytes()).unwrap();
    txn::commit(txn, Update::Carry).unwrap();
    let stored = {
        let txn = txn::begin(&env).unwrap();
        let stored = store_schema::blocks::stored(&txn, &fulu_root.0)
            .unwrap()
            .unwrap();
        store_schema::blocks::bid_has_blobs(&stored.ssz)
    };
    assert_eq!(stored, None, "a Fulu block has no Gloas bid");
    let mut stream = Stream::open(Arc::clone(&env), Arc::clone(&columns), config, core).await;
    let answer = stream
        .import_columns(vec![column_of(&block, COLUMN, 0x11)])
        .await;
    assert!(
        answer.error.is_none(),
        "a Fulu ancestor does not fail the import: {:?}",
        answer.error
    );
    let link = columns
        .reader()
        .link_of(&block.message.tree_hash_root().0)
        .unwrap();
    assert_eq!(
        link,
        Some(cl_chain_columns::BlockLink::Pending(fulu_root.0, 0)),
        "a Fulu blob ancestor is the pending parent of the Gloas column"
    );
}

fn shifted(base: &Block, slot: u64, parent: Root) -> Block {
    let mut block = base.clone();
    block.message.slot = slot;
    block.message.parent_root = parent;
    block
}

fn below_anchor(base: &Block) -> Vec<Block> {
    let origin = base.message.slot;
    let mut parent = base.message.parent_root;
    let mut out = Vec::new();
    for slot in origin..origin + 3 {
        let block = shifted(base, slot, parent);
        parent = block.message.tree_hash_root();
        out.push(block);
    }
    out
}

fn open_chain(
    dir: &Path,
    blocks: &[Block],
    config: &ChainConfig,
) -> (Arc<WriterEnv>, Arc<ColumnWriter>) {
    let env = Arc::new(
        open_writer(
            &dir.join("env"),
            WriterOptions {
                max_size: MIN_MAX_SIZE,
            },
        )
        .unwrap(),
    );
    let schedule = *config.fork_schedule();
    let txn = txn::begin(&env).unwrap();
    let mut top = None;
    for block in blocks {
        let placed =
            store_schema::blocks::put::<Minimal>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
        top = Some(placed);
    }
    let (slot, root) = top.unwrap();
    txn::commit(
        txn,
        Update::New(Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        }),
    )
    .unwrap();
    let columns = ColumnWriter::open_seeded(dir.join("columns")).unwrap();
    columns.set_custody_columns(&[COLUMN]).unwrap();
    (env, Arc::new(columns))
}

fn gap_at(columns: &ColumnWriter, block: &Block) {
    let root = block.message.tree_hash_root().0;
    let bytes = column_of(block, COLUMN, 0x11).as_ssz_bytes();
    columns
        .write_block_columns(
            block.message.slot,
            &root,
            BlockLink::Gap,
            &[Column {
                index: COLUMN,
                ssz: &bytes,
            }],
        )
        .unwrap();
    columns
        .finalize_held(
            block.message.slot,
            &HashSet::from([root]),
            block.message.slot,
            block.message.slot,
        )
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_backfill_lowers_the_serving_floor() {
    let (base, config, core) = blob_block();
    let blocks = below_anchor(&base);
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_chain(dir.path(), &blocks, &config);
    let anchor = blocks.last().unwrap();
    gap_at(&columns, anchor);
    let anchor_slot = anchor.message.slot;
    assert_eq!(
        columns.reader().contiguous_from().unwrap(),
        Some(anchor_slot)
    );
    let mut stream = Stream::open(env, Arc::clone(&columns), config, core).await;
    for block in &blocks[..blocks.len() - 1] {
        let answer = stream
            .import_columns(vec![column_of(block, COLUMN, 0x11)])
            .await;
        assert!(
            answer.error.is_none(),
            "the backfill column imports: {:?}",
            answer.error
        );
    }
    let floor = columns.reader().contiguous_from().unwrap();
    assert_eq!(
        floor,
        Some(blocks[0].message.slot),
        "the serving floor drops to the backfill: {floor:?}"
    );
    assert_eq!(
        columns.reader().backfill_from().unwrap(),
        Some(blocks[0].message.slot)
    );
    let anchor_root = anchor.message.tree_hash_root().0;
    let previous = blocks[blocks.len() - 2].message.tree_hash_root().0;
    assert_eq!(
        columns.reader().link_of(&anchor_root).unwrap(),
        Some(BlockLink::Parent(previous)),
        "the anchor links to the previous blob block"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_blob_block_does_not_drop_the_serving_floor() {
    let (base, config, core) = blob_block();
    let blocks = below_anchor(&base);
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_chain(dir.path(), &blocks, &config);
    let anchor = blocks.last().unwrap();
    gap_at(&columns, anchor);
    let anchor_slot = anchor.message.slot;
    let mut stream = Stream::open(env, Arc::clone(&columns), config, core).await;
    let answer = stream
        .import_columns(vec![column_of(&blocks[0], COLUMN, 0x11)])
        .await;
    assert!(
        answer.error.is_none(),
        "the first chunk imports: {:?}",
        answer.error
    );
    assert_eq!(
        columns.reader().contiguous_from().unwrap(),
        Some(anchor_slot),
        "one missing blob block keeps the serving floor at the anchor"
    );
    let backfill = columns.reader().backfill_from().unwrap();
    assert!(
        backfill.is_none_or(|slot| slot >= anchor_slot),
        "the backfill floor does not cross the missing block: {backfill:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pruned_prefix_does_not_pin_the_serving_floor() {
    let (base, config, core) = blob_block();
    let origin = base.message.slot;
    let mut parent = base.message.parent_root;
    let mut blocks = Vec::new();
    for slot in origin..origin + 4 {
        let block = shifted(&base, slot, parent);
        parent = block.message.tree_hash_root();
        blocks.push(block);
    }
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_chain(dir.path(), &blocks, &config);
    let oldest = &blocks[0];
    let bytes = column_of(oldest, COLUMN, 0x11).as_ssz_bytes();
    columns
        .write_block_columns(
            oldest.message.slot,
            &oldest.message.tree_hash_root().0,
            BlockLink::Start,
            &[Column {
                index: COLUMN,
                ssz: &bytes,
            }],
        )
        .unwrap();
    let anchor = blocks.last().unwrap();
    gap_at(&columns, anchor);
    let kept = blocks[1].message.slot;
    columns.prune_before(kept).unwrap();
    assert_eq!(
        columns.reader().first_stored_slot().unwrap(),
        Some(oldest.message.slot),
        "pruning does not raise the historical first slot"
    );
    assert_eq!(columns.reader().retained_from().unwrap(), Some(kept));
    let mut stream = Stream::open(env, Arc::clone(&columns), config, core).await;
    for block in &blocks[1..blocks.len() - 1] {
        let answer = stream
            .import_columns(vec![column_of(block, COLUMN, 0x11)])
            .await;
        assert!(
            answer.error.is_none(),
            "the columns above the prune import: {:?}",
            answer.error
        );
    }
    assert_eq!(
        columns.reader().contiguous_from().unwrap(),
        Some(kept),
        "the serving floor lowers to the retained slot"
    );
    assert_eq!(
        columns.reader().backfill_from().unwrap(),
        Some(kept),
        "earliest_available_slot can move to the retained slot"
    );
}

fn fulu_schedule() -> ForkSchedule {
    ForkSchedule::new(
        ScheduledFork {
            version: [6, 0, 0, 1],
            epoch: 0,
        },
        ScheduledFork {
            version: [7, 0, 0, 1],
            epoch: FAR_FUTURE_EPOCH,
        },
    )
    .unwrap()
}

/// A minimal config whose slots are all Fulu.
fn fulu_config() -> ChainConfig {
    const YAML: &str = "PRESET_BASE: 'minimal'\nCONFIG_NAME: 'replay-minimal'\nGENESIS_FORK_VERSION: 0x00000001\nCAPELLA_FORK_VERSION: 0x03000001\nELECTRA_FORK_EPOCH: 0\nFULU_FORK_VERSION: 0x06000001\nFULU_FORK_EPOCH: 0\nGLOAS_FORK_VERSION: 0x07000001\nGLOAS_FORK_EPOCH: 18446744073709551615\nSLOT_DURATION_MS: 6000\nMAX_PAYLOAD_SIZE: 10485760\nMAX_BLOBS_PER_BLOCK_ELECTRA: 9\n";
    ChainConfig::from_devnet_yaml(YAML.as_bytes()).expect("the Fulu test config loads")
}

fn fulu_blob_block(slot: u64, parent: Root) -> consensus_types::fulu::SignedBeaconBlock<Minimal> {
    let mut block = p2p_wire::testkit::fulu_block::<Minimal>(slot);
    block.message.parent_root = parent;
    block.message.body.blob_kzg_commitments = vec![COMMITMENT].try_into().unwrap();
    block
}

fn fulu_column(
    block: &consensus_types::fulu::SignedBeaconBlock<Minimal>,
    proof: u8,
) -> consensus_types::fulu::DataColumnSidecar<Minimal> {
    consensus_types::fulu::DataColumnSidecar {
        index: COLUMN,
        column: vec![vec![0; 2048].try_into().unwrap()].try_into().unwrap(),
        kzg_commitments: vec![COMMITMENT].try_into().unwrap(),
        kzg_proofs: vec![[proof; 48]].try_into().unwrap(),
        signed_block_header: consensus_types::common::SignedBeaconBlockHeader {
            message: consensus_types::common::BeaconBlockHeader {
                slot: block.message.slot,
                proposer_index: block.message.proposer_index,
                parent_root: block.message.parent_root,
                state_root: block.message.state_root,
                body_root: block.message.body.tree_hash_root(),
            },
            signature: block.signature,
        },
        kzg_commitments_inclusion_proof: consensus_types::fulu::kzg_commitments_inclusion_proof(
            &block.message.body,
        ),
    }
}

fn open_fulu_chain(
    dir: &Path,
    blocks: &[consensus_types::fulu::SignedBeaconBlock<Minimal>],
) -> (Arc<WriterEnv>, Arc<ColumnWriter>) {
    let env = Arc::new(
        open_writer(
            &dir.join("env"),
            WriterOptions {
                max_size: MIN_MAX_SIZE,
            },
        )
        .unwrap(),
    );
    let txn = txn::begin(&env).unwrap();
    let mut top = None;
    for block in blocks {
        top = Some(
            store_schema::blocks::put::<Minimal>(&txn, &fulu_schedule(), &block.as_ssz_bytes())
                .unwrap(),
        );
    }
    let (slot, root) = top.unwrap();
    txn::commit(
        txn,
        Update::New(Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        }),
    )
    .unwrap();
    let columns = ColumnWriter::open_seeded(dir.join("columns")).unwrap();
    columns.set_custody_columns(&[COLUMN]).unwrap();
    (env, Arc::new(columns))
}

/// A Fulu sidecar of a stored Fulu blob block is imported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fulu_column_of_a_stored_fulu_block_is_imported() {
    let block = fulu_blob_block(4, Root::repeat_byte(1));
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_fulu_chain(dir.path(), std::slice::from_ref(&block));
    let (_, _, core) = blob_block();
    let mut stream = Stream::open(env, Arc::clone(&columns), fulu_config(), core).await;
    let answer = stream
        .import_ssz(vec![(
            block.message.slot,
            fulu_column(&block, 0x11).as_ssz_bytes(),
        )])
        .await;
    assert!(
        answer.error.is_none(),
        "a Fulu column of a stored Fulu block imports: {:?}",
        answer.error
    );
    assert!(
        columns
            .reader()
            .get(&block.message.tree_hash_root().0, COLUMN)
            .unwrap()
            .is_some(),
        "the column store holds the Fulu custody column"
    );
}

/// A Fulu sidecar whose commitments are not the block's is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fulu_column_with_other_commitments_is_not_imported() {
    let block = fulu_blob_block(4, Root::repeat_byte(1));
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_fulu_chain(dir.path(), std::slice::from_ref(&block));
    let (_, _, core) = blob_block();
    let mut stream = Stream::open(env, Arc::clone(&columns), fulu_config(), core).await;
    let mut sidecar = fulu_column(&block, 0x11);
    sidecar.kzg_commitments = vec![[0x99; 48]].try_into().unwrap();
    let answer = stream
        .import_ssz(vec![(block.message.slot, sidecar.as_ssz_bytes())])
        .await;
    assert_eq!(
        answer.error.as_ref().map(|error| error.code),
        Some(ethswarm_proto::common::ErrorCode::Invalid as i32),
        "commitments that are not the block's are ERROR_CODE_INVALID"
    );
    assert!(
        columns
            .reader()
            .get(&block.message.tree_hash_root().0, COLUMN)
            .unwrap()
            .is_none(),
        "the column store holds no Fulu column of other commitments"
    );
}

/// A Fulu sidecar whose inclusion proof is not the branch of the block is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fulu_column_with_an_invalid_inclusion_proof_is_not_imported() {
    let block = fulu_blob_block(4, Root::repeat_byte(1));
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_fulu_chain(dir.path(), std::slice::from_ref(&block));
    let (_, _, core) = blob_block();
    let mut stream = Stream::open(env, Arc::clone(&columns), fulu_config(), core).await;
    let mut sidecar = fulu_column(&block, 0x11);
    sidecar.kzg_commitments_inclusion_proof[0] = Root::repeat_byte(0xff);
    let answer = stream
        .import_ssz(vec![(block.message.slot, sidecar.as_ssz_bytes())])
        .await;
    assert_eq!(
        answer.error.as_ref().map(|error| error.code),
        Some(ethswarm_proto::common::ErrorCode::Invalid as i32),
        "an inclusion proof that is not the branch of the block is ERROR_CODE_INVALID"
    );
    assert!(
        columns
            .reader()
            .get(&block.message.tree_hash_root().0, COLUMN)
            .unwrap()
            .is_none(),
        "the column store must not hold a Fulu column with an invalid inclusion proof"
    );
}

/// A Fulu sidecar whose header signature is not the signature of the stored block is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fulu_column_with_another_header_signature_is_not_imported() {
    let block = fulu_blob_block(4, Root::repeat_byte(1));
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_fulu_chain(dir.path(), std::slice::from_ref(&block));
    let (_, _, core) = blob_block();
    let mut stream = Stream::open(env, Arc::clone(&columns), fulu_config(), core).await;
    let mut sidecar = fulu_column(&block, 0x11);
    sidecar.signed_block_header.signature = [0x44; 96];
    let answer = stream
        .import_ssz(vec![(block.message.slot, sidecar.as_ssz_bytes())])
        .await;
    assert_eq!(
        answer.error.as_ref().map(|error| error.code),
        Some(ethswarm_proto::common::ErrorCode::Invalid as i32),
        "a header signature that is not the signature of the stored block is ERROR_CODE_INVALID"
    );
    assert!(
        columns
            .reader()
            .get(&block.message.tree_hash_root().0, COLUMN)
            .unwrap()
            .is_none(),
        "the column store must not hold a Fulu column with another header signature"
    );
}

/// Truncated Fulu sidecar bytes are not imported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncated_fulu_column_is_not_imported() {
    let block = fulu_blob_block(4, Root::repeat_byte(1));
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_fulu_chain(dir.path(), std::slice::from_ref(&block));
    let (_, _, core) = blob_block();
    let mut stream = Stream::open(env, Arc::clone(&columns), fulu_config(), core).await;
    let answer = stream
        .import_ssz(vec![(block.message.slot, vec![0; 8])])
        .await;
    assert_eq!(
        answer.error.as_ref().map(|error| error.code),
        Some(ethswarm_proto::common::ErrorCode::SszDecode as i32),
        "truncated Fulu sidecar bytes are ERROR_CODE_SSZ_DECODE"
    );
    assert!(
        columns
            .reader()
            .get(&block.message.tree_hash_root().0, COLUMN)
            .unwrap()
            .is_none(),
        "the column store holds no truncated Fulu column"
    );
}

/// The serving floor walks Fulu blob blocks below a later finalized slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fulu_backfill_lowers_the_serving_floor_across_fulu_blob_blocks() {
    let mut parent = Root::repeat_byte(1);
    let mut blocks = Vec::new();
    for slot in 4..7 {
        let block = fulu_blob_block(slot, parent);
        parent = block.message.tree_hash_root();
        blocks.push(block);
    }
    let dir = tempfile::tempdir().unwrap();
    let (env, columns) = open_fulu_chain(dir.path(), &blocks);
    let anchor = blocks.last().unwrap();
    let bytes = fulu_column(anchor, 0x11).as_ssz_bytes();
    columns
        .write_block_columns(
            anchor.message.slot,
            &anchor.message.tree_hash_root().0,
            BlockLink::Gap,
            &[Column {
                index: COLUMN,
                ssz: &bytes,
            }],
        )
        .unwrap();
    columns
        .finalize_held(
            anchor.message.slot,
            &HashSet::from([anchor.message.tree_hash_root().0]),
            anchor.message.slot,
            anchor.message.slot,
        )
        .unwrap();
    assert_eq!(
        columns.reader().contiguous_from().unwrap(),
        Some(anchor.message.slot)
    );
    let (_, _, core) = blob_block();
    let mut stream = Stream::open(env, Arc::clone(&columns), fulu_config(), core).await;
    for block in &blocks[..blocks.len() - 1] {
        let answer = stream
            .import_ssz(vec![(
                block.message.slot,
                fulu_column(block, 0x11).as_ssz_bytes(),
            )])
            .await;
        assert!(
            answer.error.is_none(),
            "the Fulu backfill column imports: {:?}",
            answer.error
        );
    }
    assert_eq!(
        columns.reader().contiguous_from().unwrap(),
        Some(blocks[0].message.slot),
        "the serving floor drops across the Fulu blob blocks"
    );
}
