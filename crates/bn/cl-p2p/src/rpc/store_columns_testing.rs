//! The real cl-store and cl-chain column servers behind a [`StoreColumns`], each over its own
//! copy of one column env (MDBX refuses a second open of one env in one process).

use super::StoreColumns;
use crate::rpc::columns::ColumnSource;
use crate::rpc::limits::RpcLimits;
use cl_chain::canon::{CanonicalChain, ChainView};
use cl_chain::reqresp::{ColumnServer, ColumnStore, ReqRespServer, ServeBudget, ServeClock};
use cl_chain_columns::{BlockLink, Column, ColumnReader, ColumnWriter, CustodyRecord};
use consensus_types::primitives::U256;
use consensus_types::{das, Minimal};
use ethswarm_proto::common::Hello;
use ipc::envelope::DigestTable;
use ipc::Link;
use network_config::{ForkName, ForkSchedule, ScheduledFork};
use p2p_wire::testkit::{gloas_block, gloas_sidecar, GLOAS_DIGEST};
use ssz::Encode as _;
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use tokio::sync::oneshot;
use tonic::transport::Channel;

type E = Minimal;

/// The slot custody was set at, and stored from.
pub(crate) const FIRST: u64 = 10;
/// The finalized slot of cl-store's stamp and of cl-chain's column env.
pub(crate) const FINALIZED: u64 = 20;
/// The head's slot.
pub(crate) const HEAD: u64 = 30;
/// Canonical blocks without blobs: no columns.
pub(crate) const NO_BLOBS: [u64; 2] = [14, 21];
/// A block with larger sidecars (two cells) than the others.
pub(crate) const LARGE: u64 = 22;
/// The slots that also hold a fork block: one finality removes, one above it.
pub(crate) const FORKS: [u64; 2] = [19, 25];
/// A stored column outside the custody of 4 groups.
pub(crate) const SAMPLED: u64 = 5;

/// What the two servers hold and serve.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Plan {
    /// The custody group count.
    pub cgc: u64,
    /// The finalized slot of cl-store's column env: below [`FINALIZED`], it is behind its stamp.
    pub store_finalized: u64,
    /// A `(slot, column)` that neither env holds.
    pub hole: Option<(u64, u64)>,
    /// The slot of a block with blobs that neither env holds: the next one waits for it.
    pub missing: Option<u64>,
    /// Whether cl-store has a column env (`columns_dir`).
    pub store_columns: bool,
}

impl Default for Plan {
    fn default() -> Self {
        Self {
            cgc: 4,
            store_finalized: FINALIZED,
            hole: None,
            missing: None,
            store_columns: true,
        }
    }
}

/// The running servers.
pub(crate) struct Servers {
    pub custody: Vec<u64>,
    store: Channel,
    chain: Channel,
    chain_reads: Arc<AtomicUsize>,
    stop_store: Option<oneshot::Sender<()>>,
    stop_chain: Option<oneshot::Sender<()>>,
    dir: tempfile::TempDir,
}

impl Servers {
    pub(crate) async fn start(plan: Plan) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let custody = das::custody_columns(U256::MAX, plan.cgc).unwrap();
        let path = |name: &str| dir.path().join(name);

        let blocks = store_schema::env::test_writer(&path("store")).unwrap();
        stamp(&blocks);
        let reader = Arc::new(cl_store::Reader::over(Env(blocks)));
        let mut store = cl_store::StoreServer::new(link(), reader);
        if plan.store_columns {
            drop(fill(&path("a"), &custody, plan.store_finalized, plan));
            let columns = cl_store::Columns::open(&path("a")).unwrap();
            store = store.with_columns(Arc::new(cl_store::Recovering::fixed(Arc::new(columns))));
        }
        let (store, stop_store) = serve(&path("store.sock"), store.routes()).await;

        let chain_reads = Arc::new(AtomicUsize::new(0));
        let columns = Counted {
            writer: fill(&path("b"), &custody, FINALIZED, plan),
            reads: Arc::clone(&chain_reads),
        };
        let canonical = ChainView::new((FIRST..=HEAD).map(|slot| (slot, root(slot)))).unwrap();
        let columns = ColumnServer::new(
            Arc::new(columns),
            U256::MAX,
            Arc::new(Clock),
            ServeBudget::default(),
        )
        .following(Arc::new(CanonicalChain::fixed(canonical)));
        let chain = ReqRespServer::new(link(), Arc::new(columns)).into_service();
        let routes = tonic::service::Routes::new(chain);
        let (chain, stop_chain) = serve(&path("chain.sock"), routes).await;
        Self {
            custody,
            store,
            chain,
            chain_reads,
            stop_store: Some(stop_store),
            stop_chain: Some(stop_chain),
            dir,
        }
    }

    /// The source of a service, with or without a cl-store.
    pub(crate) fn source(&self, with_store: bool) -> Arc<dyn ColumnSource> {
        let store = with_store.then(|| self.store.clone());
        super::column_source(store, self.chain.clone(), link(), &RpcLimits::default())
    }

    pub(crate) fn source_within(&self, max_bytes: usize, max_sidecars: u64) -> StoreColumns {
        let (store, chain) = (self.store.clone(), self.chain.clone());
        StoreColumns::new(store, chain, link(), max_bytes, max_sidecars)
    }

    /// The column reads cl-chain ran so far, and forgets them.
    pub(crate) fn chain_reads(&self) -> usize {
        self.chain_reads.swap(0, Ordering::SeqCst)
    }

    /// From now on cl-store takes each call and never answers.
    pub(crate) async fn stall_store(&mut self) {
        self.store = stalled(&self.dir.path().join("stalled-store.sock")).await;
    }

    /// From now on cl-chain takes each call and never answers.
    pub(crate) async fn stall_chain(&mut self) {
        self.chain = stalled(&self.dir.path().join("stalled-chain.sock")).await;
    }

    pub(crate) fn stop_store(&mut self) {
        self.stop_store = None;
    }

    pub(crate) fn stop_chain(&mut self) {
        self.stop_chain = None;
    }
}

/// The canonical sidecars of `columns` in `slots`, in `(slot, column_index)` order.
pub(crate) fn canonical(slots: std::ops::Range<u64>, columns: &[u64]) -> Vec<Vec<u8>> {
    let mut columns = columns.to_vec();
    columns.sort_unstable();
    slots
        .filter(|slot| (FIRST..=HEAD).contains(slot) && !NO_BLOBS.contains(slot))
        .flat_map(|slot| {
            let sidecar = |&index: &u64| sidecar(slot, index, root(slot));
            columns.iter().map(sidecar).collect::<Vec<_>>()
        })
        .collect()
}

/// The stored sidecar of column `index` of the block `root` at `slot`.
pub(crate) fn sidecar(slot: u64, index: u64, root: [u8; 32]) -> Vec<u8> {
    let mut sidecar = gloas_sidecar::<E>(slot, index);
    sidecar.beacon_block_root = root.into();
    if slot == LARGE {
        let (cell, proof) = (sidecar.column[0].clone(), sidecar.kzg_proofs[0]);
        sidecar.column.push(cell).unwrap();
        sidecar.kzg_proofs.push(proof).unwrap();
    }
    sidecar.as_ssz_bytes()
}

/// The root of the canonical block at `slot`.
pub(crate) fn root(slot: u64) -> [u8; 32] {
    salted(slot, 0x77)
}

/// The root of the fork block at `slot`, one of [`FORKS`].
pub(crate) fn fork_root(slot: u64) -> [u8; 32] {
    salted(slot, 0x66)
}

fn salted(slot: u64, salt: u8) -> [u8; 32] {
    let mut root = [salt; 32];
    root[..8].copy_from_slice(&slot.to_be_bytes());
    root
}

/// A column env at `path`: every canonical block with blobs, the fork blocks, finalized at
/// `finalized`.
fn fill(path: &Path, custody: &[u64], finalized: u64, plan: Plan) -> ColumnWriter {
    let writer = ColumnWriter::open_seeded(path).unwrap();
    let record = CustodyRecord {
        cgc: plan.cgc,
        cgc_set_slot: FIRST,
        advertised_cgc: plan.cgc,
        ..Default::default()
    };
    writer.set_custody(&record).unwrap();
    writer.set_custody_columns(custody).unwrap();
    let mut held: Vec<u64> = custody.to_vec();
    if !held.contains(&SAMPLED) {
        held.push(SAMPLED);
    }
    let put = |slot: u64, root: [u8; 32], link: BlockLink| {
        let sidecars: Vec<(u64, Vec<u8>)> = held
            .iter()
            .filter(|&&index| plan.hole != Some((slot, index)))
            .map(|&index| (index, sidecar(slot, index, root)))
            .collect();
        let columns: Vec<Column<'_>> = sidecars
            .iter()
            .map(|(index, ssz)| Column { index: *index, ssz })
            .collect();
        writer
            .write_block_columns(slot, &root, link, &columns)
            .unwrap();
    };
    let mut link = BlockLink::Start;
    for slot in (FIRST..=HEAD).filter(|slot| !NO_BLOBS.contains(slot)) {
        if plan.missing == Some(slot) {
            link = BlockLink::Pending(root(slot), slot);
            continue;
        }
        if FORKS.contains(&slot) {
            put(slot, fork_root(slot), link);
        }
        put(slot, root(slot), link);
        link = BlockLink::Parent(root(slot));
    }
    let canonical: HashSet<[u8; 32]> = (FIRST..=HEAD).map(root).collect();
    writer.finalize(finalized, &canonical, FIRST).unwrap();
    writer
}

/// The stamp of cl-store: head [`HEAD`], finalized [`FINALIZED`].
fn stamp(writer: &store_schema::env::WriterEnv) {
    let blocks = [FINALIZED, HEAD].map(gloas_block::<E>);
    let txn = txn::begin(writer).unwrap();
    for block in &blocks {
        store_schema::blocks::put::<E>(&txn, &schedule(), &block.as_ssz_bytes()).unwrap();
    }
    let root = |i: usize| {
        let block = consensus_types::forked::SignedBeaconBlock::Gloas(blocks[i].clone());
        block.message_root().0
    };
    let stamp = Stamp {
        head_seq: 5,
        head_root: root(1),
        head_slot: HEAD,
        finalized_root: root(0),
        finalized_slot: FINALIZED,
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
}

struct Env(store_schema::env::WriterEnv);

impl std::borrow::Borrow<store_schema::env::Env> for Env {
    fn borrow(&self) -> &store_schema::env::Env {
        self.0.raw_env()
    }
}

/// cl-chain's column env, counting its reads.
struct Counted {
    writer: ColumnWriter,
    reads: Arc<AtomicUsize>,
}

impl ColumnStore for Counted {
    fn reader(&self) -> &ColumnReader {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.writer.reader()
    }
}

/// Every slot in range.
struct Clock;

impl ServeClock for Clock {
    fn serve_range(&self) -> Option<(u64, u64)> {
        Some((0, 10_000))
    }

    fn fork_digest(&self, _: u64) -> Option<[u8; 4]> {
        Some(GLOAS_DIGEST)
    }
}

/// Gloas from genesis.
fn schedule() -> ForkSchedule {
    let gloas = ScheduledFork {
        version: [7, 0, 0, 0],
        epoch: 0,
    };
    ForkSchedule::new(gloas, gloas).unwrap()
}

/// The link of all three services.
fn link() -> Link {
    let hello = Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    let digests = DigestTable::new(vec![(0, ForkName::Gloas, GLOAS_DIGEST)]).unwrap();
    Link::new::<E>(hello, 1, schedule(), digests)
}

/// Serves `routes` at `path` until the sender goes; a channel to them.
async fn serve(path: &Path, routes: tonic::service::Routes) -> (Channel, oneshot::Sender<()>) {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(ipc::stub::serve_uds(listener, routes, async {
        let _ = stopped.await;
    }));
    let uid = ipc::uds::Ownership::current().uid;
    (ipc::uds::connect_path(path, uid).await.unwrap(), stop)
}

/// A channel to a server at `path` that takes connections and answers nothing.
async fn stalled(path: &Path) -> Channel {
    let listener = tokio::net::UnixListener::bind(path).unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let uid = ipc::uds::Ownership::current().uid;
    ipc::uds::connect_path(path, uid).await.unwrap()
}
