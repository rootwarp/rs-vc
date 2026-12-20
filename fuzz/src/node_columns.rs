//! The column path of node mode: gossip `data_column_sidecar_{subnet_id}`, the fetch of
//! columns that peers give, a temporary `cl-chain-columns` env, and the two column
//! requests of `ColumnServer`.
//!
//! Each input gets a node of its own. The chain is one committed Gloas block of the
//! pinned Sepolia schedule. The KZG verdict comes from the first byte of the first
//! proof: `1` is INVALID, `2` is no verdict, and any other byte is VALID. A scripted
//! [`ColumnSource`] gives the columns of a fetch. The serve clock covers the slot of
//! the committed block.
//!
//! The input is a sequence of operations. The first byte of each operation, modulo 8,
//! selects it:
//!
//! - `0`: a sidecar of the committed block (index, flags, verdict, fill).
//! - `1`: a raw gossip message (subnet, 2-byte length, snappy bytes).
//! - `2`: a fetch from the scripted source (count, then that many sidecars).
//! - `3`: tell the fetch that the block is committed.
//! - `4` / `5`: a range or a root request from bytes.
//! - `6` / `7`: a raw range or root request (3-byte length, then the wire).
//!
//! After each operation the fetch settles, and the harness holds these invariants:
//!
//! - a served column passed its KZG check, is in custody, and belongs to the committed
//!   block;
//! - a column with other commitments, another root, an INVALID verdict or no verdict
//!   is never served;
//! - timeout, overload or no verdict is IGNORE, never ACCEPT; REJECT is only for a
//!   proven violation;
//! - an answer stays in its bounds, and a range answer is in `(slot, column_index)`
//!   order;
//! - retained gossip bytes stay at most [`RETAINED_COLUMN_BYTES`].

use crate::E;
use cl_chain::canon::{CanonicalChain, ChainView};
use cl_chain::core::{queue, ChainCore};
use cl_chain::da::custody::{Advertise, Custody, NoEnr};
use cl_chain::da::fetch::{
    ColumnFetch, CommittedBlock, FetchLimits, Fetcher, Inputs, RETAINED_COLUMN_BYTES,
};
use cl_chain::da::sampling::sampling_columns;
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::gossip::Dispatch;
use cl_chain::network::NetworkParams;
use cl_chain::reqresp::{
    range_request_bounds, root_request_bounds, ColumnServer, ServeBudget, ServeClock, Served,
    WallClock, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_RESPONSE_SIDECARS,
};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier, KzgOutcome, KzgVerifier};
use cl_chain_columns::ColumnWriter;
use consensus_types::das::CUSTODY_REQUIREMENT;
use consensus_types::gloas::{
    BeaconBlockHeader, BeaconState, BuilderPendingPayment, Checkpoint, DataColumnSidecar, Eth1Data,
    Fork, SyncCommittee,
};
use consensus_types::primitives::{ColumnIndex, Root, U256};
use consensus_types::EthSpec;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, PeerId, Verdict};
use ethswarm_proto::verify::{BlsSet, KzgCellProof};
use network_config::{ChainConfig, Network};
use p2p_wire::rpc::codec::decode_request;
use p2p_wire::rpc::messages::{DataColumnsByRangeV1Request, DataColumnsByRootV1Request};
use p2p_wire::rpc::protocols::{Protocol, Request};
use p2p_wire::testkit;
use prometheus_client::encoding::text::encode as encode_metrics;
use prometheus_client::registry::Registry;
use ssz::{BitVector, Decode, Encode};
use ssz_types::typenum::Unsigned;
use ssz_types::FixedVector;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::runtime::{Handle, Runtime};
use tokio::sync::watch;

/// Sepolia Gloas starts at this slot. The committed block is the next slot, past the
/// first slot of the epoch, so a column of that slot is not before the seen floor.
const SLOT: u64 = 353_024 * 32 + 1;
const OPS: u8 = 8;
const MAX_OPS: usize = 32;
const KZG_INVALID: u8 = 1;
const KZG_NO_VERDICT: u8 = 2;
const FLAG_OTHER_ROOT: u8 = 1;
const FLAG_OTHER_CELLS: u8 = 2;
const FLAG_WRONG_SUBNET: u8 = 4;
const SETTLE: Duration = Duration::from_millis(400);

/// `node_columns`: see the module docs.
pub fn node_columns(data: &[u8]) {
    let _ = run(data, false);
}

/// The trace of one input, for the named-seed tests.
pub fn node_columns_trace(data: &[u8]) -> Vec<String> {
    run(data, true)
}

fn run(data: &[u8], trace: bool) -> Vec<String> {
    runtime().block_on(drive(data, trace))
}

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime for the column path")
    })
}

async fn drive(data: &[u8], trace: bool) -> Vec<String> {
    let node = Node::open().await;
    let mut lines = Vec::new();
    let mut rest = data;
    for _ in 0..MAX_OPS {
        let Some((&op, tail)) = rest.split_first() else {
            break;
        };
        rest = tail;
        match op % OPS {
            0 => {
                let Some((spec, tail)) = GossipSpec::read(rest) else {
                    break;
                };
                rest = tail;
                node.gossip_spec(spec, trace, &mut lines).await;
            }
            1 => {
                let Some((subnet, body, tail)) = raw_gossip(rest) else {
                    break;
                };
                rest = tail;
                node.raw_gossip(subnet, body, trace, &mut lines).await;
            }
            2 => {
                let Some(tail) = node.fetch_script(rest) else {
                    break;
                };
                rest = tail;
            }
            3 => node.commit(),
            4 => {
                let Some((req, tail)) = RangeSpec::read(rest) else {
                    break;
                };
                rest = tail;
                node.serve_range(req, trace, &mut lines);
            }
            5 => {
                let Some((req, tail)) = RootSpec::read(rest) else {
                    break;
                };
                rest = tail;
                let req =
                    req.into_iter().map(|(root, cols)| (node.resolve_root(root), cols)).collect();
                node.serve_root(req, trace, &mut lines);
            }
            6 => {
                let Some((wire, tail)) = raw_request(rest) else {
                    break;
                };
                rest = tail;
                node.raw_range(wire, trace, &mut lines);
            }
            _ => {
                let Some((wire, tail)) = raw_request(rest) else {
                    break;
                };
                rest = tail;
                node.raw_root(wire, trace, &mut lines);
            }
        }
        node.settle().await;
        if trace {
            let asked = node.source.asked_scripted.load(Ordering::Relaxed);
            if asked > 0 {
                lines.push(format!("fetch {asked}"));
            }
        }
        node.check_store();
        node.check_memory();
    }
    node.serve_range(
        DataColumnsByRangeV1Request {
            start_slot: SLOT,
            count: 1,
            columns: node.custody.iter().copied().collect::<Vec<_>>().try_into().expect("custody"),
        },
        trace,
        &mut lines,
    );
    lines
}

struct Node {
    dispatch: Dispatch<E, FakeBls>,
    fetch: ColumnFetch,
    store: Arc<ColumnWriter>,
    server: ColumnServer,
    block: CommittedBlock,
    custody: BTreeSet<ColumnIndex>,
    source: Arc<Scripted>,
    sampling: watch::Sender<BTreeSet<ColumnIndex>>,
    fetch_pending: AtomicBool,
    _core: cl_chain::core::CoreSender<E>,
    _inputs: (watch::Sender<Option<Root>>, watch::Sender<u64>),
    _dir: tempfile::TempDir,
}

impl Node {
    async fn open() -> Self {
        let config = ChainConfig::load(Network::Sepolia).expect("the pinned Sepolia config");
        let genesis = Network::Sepolia.genesis().expect("Sepolia genesis");
        let slot_ms = config.slot_duration_ms();
        let genesis_ms = u128::from(genesis.genesis_time) * 1_000;
        let now_ms = genesis_ms + u128::from(SLOT) * u128::from(slot_ms);
        let mut state =
            empty_state(genesis.genesis_time, Root::from(genesis.genesis_validators_root));
        let mut block = testkit::gloas_block::<E>(SLOT);
        block.message.state_root = state_transition::state_root(&mut state).expect("state root");
        let chain = ChainCore::from_anchor(state, block.clone(), config.clone())
            .expect("the Gloas anchor")
            .with_clock(Arc::new(move || now_ms));
        let root = chain.head().block_root;
        let committed = CommittedBlock::new(root, &block);
        let (core, items) = queue::<E>(8);
        let bls = Arc::new(FakeBls);
        let _ = chain.spawn(items, Arc::clone(&bls), Handle::current());

        let dir = tempfile::tempdir().expect("a temp dir");
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).expect("a seeded env"));
        let custody = Custody::open(Arc::clone(&store), NoEnr, U256::MAX, Advertise::Custody, SLOT)
            .expect("custody");
        let custody_cols: BTreeSet<_> = custody.custody_columns().into_iter().collect();
        let sampling: BTreeSet<_> = sampling_columns(U256::MAX, CUSTODY_REQUIREMENT)
            .expect("sampling")
            .into_iter()
            .collect();

        let (sampling_tx, sampling_rx) = watch::channel(sampling);
        let (head_tx, head_rx) = watch::channel(Some(root));
        let (final_tx, final_rx) = watch::channel(0);
        let source = Arc::new(Scripted::default());
        let kzg = Arc::new(FakeKzg);
        let fetch = Fetcher::<E, _, _>::new(
            Arc::clone(&source),
            Arc::clone(&kzg),
            Arc::clone(&store),
            Inputs { sampling: sampling_rx, head: head_rx, finalized: final_rx },
            Arc::new(|_| Duration::ZERO),
        )
        .with_limits(FetchLimits {
            request_time: Duration::from_millis(50),
            job_time: Duration::from_millis(200),
            retry_every: Duration::from_millis(10),
            ..FetchLimits::default()
        })
        .spawn();
        fetch.committed(committed.clone());

        let params = NetworkParams {
            config: config.clone(),
            genesis,
            slots_per_epoch: E::slots_per_epoch(),
        };
        let clock: Arc<dyn ServeClock> = Arc::new(FixedClock {
            inner: WallClock::new(params).expect("serve clock"),
            slot: SLOT,
        });
        let view = ChainView::new([(SLOT, root.0)])
            .expect("one block")
            .with_blobs([(SLOT, root.0, false)]);
        let server = ColumnServer::new(
            Arc::clone(&store) as Arc<dyn cl_chain::reqresp::ColumnStore>,
            U256::MAX,
            clock,
            ServeBudget::default(),
        )
        .following(Arc::new(CanonicalChain::fixed(view)));
        let dispatch = Dispatch::new(core.clone(), bls, *config.fork_schedule())
            .with_timeout(Duration::from_millis(450))
            .with_columns(kzg, fetch.clone());
        Self {
            dispatch,
            fetch,
            store,
            server,
            block: committed,
            custody: custody_cols,
            source,
            sampling: sampling_tx,
            fetch_pending: AtomicBool::new(false),
            _core: core,
            _inputs: (head_tx, final_tx),
            _dir: dir,
        }
    }

    fn commit(&self) {
        self.fetch.committed(self.block.clone());
    }

    async fn gossip_spec(&self, spec: GossipSpec, trace: bool, lines: &mut Vec<String>) {
        let sidecar = spec.sidecar(&self.block);
        let mut subnet = sidecar.index % 128;
        if spec.flags & FLAG_WRONG_SUBNET != 0 {
            subnet = (subnet + 1) % 128;
        }
        self.judge(message(&sidecar, subnet), Some(&sidecar), trace, lines).await;
    }

    async fn raw_gossip(&self, subnet: u8, body: &[u8], trace: bool, lines: &mut Vec<String>) {
        let cap = usize::try_from(crate::spec_max_sidecar_size(
            crate::column_network().max_blobs_per_block(),
        ))
        .expect("the sidecar cap fits in usize");
        let declared = snap::raw::decompress_len(body).ok();
        if declared.is_none_or(|len| len > cap) {
            if trace {
                lines.push("ignore decode".into());
            }
            return;
        }
        let Ok(ssz) = snap::raw::Decoder::new().decompress_vec(body) else {
            if trace {
                lines.push("ignore decode".into());
            }
            return;
        };
        let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(&ssz).ok();
        let slot = sidecar.as_ref().map(|s| s.slot).unwrap_or(SLOT);
        self.judge(raw_message(subnet, slot, ssz), sidecar.as_ref(), trace, lines).await;
    }

    async fn judge(
        &self,
        message: pb::GossipMessage,
        sidecar: Option<&DataColumnSidecar<E>>,
        trace: bool,
        lines: &mut Vec<String>,
    ) {
        let proof = sidecar.and_then(|s| s.kzg_proofs.first().map(|p| p[0])).unwrap_or(0);
        let subnet = message.subnet_id;
        let (verdict, why) = self.dispatch.verdict(message).await;
        match verdict {
            Verdict::Accept => {
                assert_ne!(proof, KZG_INVALID, "ACCEPT of an INVALID column: {why}");
                assert_ne!(proof, KZG_NO_VERDICT, "ACCEPT of a column with no verdict: {why}");
                if trace {
                    lines.push("accept".into());
                }
            }
            Verdict::Reject => {
                if trace {
                    lines.push(format!("reject {why}"));
                }
            }
            Verdict::Ignore => {
                if trace {
                    lines.push(format!("ignore {why}"));
                }
            }
            other => panic!("unexpected verdict {other:?}: {why}"),
        }
        if proof == KZG_NO_VERDICT {
            assert_ne!(verdict, Verdict::Accept, "no verdict is ACCEPT: {why}");
            if sidecar.is_some_and(|s| self.well_formed(s, subnet)) {
                assert_eq!(verdict, Verdict::Ignore, "no verdict is not IGNORE: {why}");
            }
        }
        if proof == KZG_INVALID {
            assert_ne!(verdict, Verdict::Accept, "INVALID is ACCEPT: {why}");
        }
    }

    fn well_formed(&self, sidecar: &DataColumnSidecar<E>, subnet: u32) -> bool {
        sidecar.beacon_block_root == self.block.root
            && sidecar.slot == self.block.slot
            && sidecar.column.len() == self.block.commitments.len()
            && sidecar.kzg_proofs.len() == sidecar.column.len()
            && sidecar.index < 128
            && sidecar.index % 128 == u64::from(subnet)
    }

    fn fetch_script<'a>(&self, rest: &'a [u8]) -> Option<&'a [u8]> {
        let (&count, rest) = rest.split_first()?;
        let mut rest = rest;
        let mut columns = Vec::new();
        for _ in 0..count.min(8) {
            let spec = GossipSpec::read(rest)?;
            rest = spec.1;
            columns.push(spec.0.sidecar(&self.block).as_ssz_bytes());
        }
        let scripted = !columns.is_empty();
        *self.source.columns.lock().expect("script") = columns;
        // An empty script never asks the source, so settle must not wait.
        if scripted {
            self.reopen_fetch();
            self.fetch_pending.store(true, Ordering::Relaxed);
        }
        Some(rest)
    }

    /// A finished fetch starts a new round when the sampling set grows. The extra index
    /// makes that happen after the script is set, so the source is asked with columns.
    fn reopen_fetch(&self) {
        let mut set = self.sampling.borrow().clone();
        for index in 0..128 {
            if set.insert(index) {
                break;
            }
        }
        let _ = self.sampling.send(set);
    }

    fn serve_range(&self, req: DataColumnsByRangeV1Request, trace: bool, lines: &mut Vec<String>) {
        let cols = req.columns.to_vec();
        match range_request_bounds(req.count, &cols) {
            Err(_) => {
                if trace {
                    lines.push("range-refused".into());
                }
            }
            Ok(_) => match self.server.by_range(req.start_slot, req.count, &cols, None) {
                Ok(served) => {
                    self.check_served(&served, true);
                    if trace {
                        lines.push("range-ok".into());
                        if !served.is_empty() {
                            lines.push(served_line(&served));
                        }
                    }
                }
                Err(_) => {
                    if trace {
                        lines.push("range-refused".into());
                    }
                }
            },
        }
    }

    fn serve_root(&self, ids: RootIds, trace: bool, lines: &mut Vec<String>) {
        let ids: Vec<_> = ids.into_iter().map(|(root, cols)| (root.0, cols)).collect();
        match root_request_bounds(&ids) {
            Err(_) => {
                if trace {
                    lines.push("root-refused".into());
                }
            }
            Ok(_) => match self.server.by_root(&ids, None) {
                Ok(served) => {
                    self.check_served(&served, false);
                    if trace {
                        lines.push("root-ok".into());
                        if !served.is_empty() {
                            lines.push(served_line(&served));
                        }
                    }
                }
                Err(_) => {
                    if trace {
                        lines.push("root-refused".into());
                    }
                }
            },
        }
    }

    fn raw_range(&self, wire: &[u8], trace: bool, lines: &mut Vec<String>) {
        match decode_request(Protocol::DataColumnsByRangeV1, wire) {
            Ok(Request::DataColumnsByRange(req)) => self.serve_range(req, trace, lines),
            _ => {
                if trace {
                    lines.push("not a request".into());
                }
            }
        }
    }

    fn raw_root(&self, wire: &[u8], trace: bool, lines: &mut Vec<String>) {
        match decode_request(Protocol::DataColumnsByRootV1, wire) {
            Ok(Request::DataColumnsByRoot(DataColumnsByRootV1Request(ids))) => {
                let ids = ids
                    .iter()
                    .map(|id| (Root::from(id.block_root.0), id.columns.to_vec()))
                    .collect();
                self.serve_root(ids, trace, lines);
            }
            _ => {
                if trace {
                    lines.push("not a request".into());
                }
            }
        }
    }

    fn check_served(&self, served: &[Served], range: bool) {
        assert!(
            served.len() <= DEFAULT_MAX_RESPONSE_SIDECARS,
            "an answer of {} sidecars",
            served.len()
        );
        let bytes: usize = served.iter().map(|s| s.ssz.len()).sum();
        assert!(bytes <= DEFAULT_MAX_RESPONSE_BYTES, "an answer of {bytes} bytes");
        if range {
            let mut prev = None;
            for item in served {
                let key = (item.slot, item.index);
                if let Some(before) = prev {
                    assert!(key > before, "range answer is not in (slot, column_index) order");
                }
                prev = Some(key);
            }
        }
        for item in served {
            assert_eq!(item.block_root, self.block.root.0, "served a column of another root");
            assert_eq!(item.slot, self.block.slot, "served a column of another slot");
            assert!(
                self.custody.contains(&item.index),
                "served column {} that the node does not custody",
                item.index
            );
            let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(&item.ssz)
                .expect("a served sidecar decodes");
            let proof = sidecar.kzg_proofs.first().map(|p| p[0]).unwrap_or(0);
            assert_ne!(proof, KZG_INVALID, "served an INVALID column");
            assert_ne!(proof, KZG_NO_VERDICT, "served a column with no verdict");
            assert_eq!(
                sidecar.column.len(),
                self.block.commitments.len(),
                "served a column with other commitments"
            );
            let stored = self.store.reader().get(&item.block_root, item.index).expect("store read");
            assert_eq!(
                stored.as_deref(),
                Some(item.ssz.as_slice()),
                "served bytes are not the stored copy"
            );
        }
    }

    fn check_store(&self) {
        let other = Root::repeat_byte(0xee);
        let foreign = self.store.reader().columns_for_root(&other.0).expect("store read");
        assert!(foreign.is_empty(), "stored a column of another root");
        for (index, ssz) in
            self.store.reader().columns_for_root(&self.block.root.0).expect("store read")
        {
            let sidecar = DataColumnSidecar::<E>::from_ssz_bytes(&ssz).expect("stored sidecar");
            let proof = sidecar.kzg_proofs.first().map(|p| p[0]).unwrap_or(0);
            assert_ne!(proof, KZG_INVALID, "stored an INVALID column {index}");
            assert_ne!(proof, KZG_NO_VERDICT, "stored a column {index} with no verdict");
            assert_eq!(sidecar.beacon_block_root, self.block.root);
            assert_eq!(sidecar.column.len(), self.block.commitments.len());
        }
    }

    fn check_memory(&self) {
        let held = retained(&self.fetch);
        assert!(
            held <= RETAINED_COLUMN_BYTES,
            "retained {held} bytes, limit {RETAINED_COLUMN_BYTES}"
        );
    }

    async fn settle(&self) {
        let deadline = tokio::time::Instant::now() + SETTLE;
        if self.fetch_pending.swap(false, Ordering::Relaxed) {
            loop {
                if self.fetch_settled() {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
        loop {
            if retained(&self.fetch) == 0 {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                self.check_memory();
                return;
            }
            tokio::task::yield_now().await;
        }
    }

    /// An empty script is settled. A non-empty script is settled after the fetch asks
    /// with that script and each valid scripted column of a sampling index is in the store.
    fn fetch_settled(&self) -> bool {
        let script = self.source.columns.lock().expect("script").clone();
        if script.is_empty() {
            return true;
        }
        if self.source.asked_scripted.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let sampling = self.sampling.borrow();
        for ssz in script {
            let Ok(sidecar) = DataColumnSidecar::<E>::from_ssz_bytes(&ssz) else {
                continue;
            };
            let proof = sidecar.kzg_proofs.first().map(|p| p[0]).unwrap_or(0);
            if proof == KZG_INVALID || proof == KZG_NO_VERDICT {
                continue;
            }
            if sidecar.beacon_block_root != self.block.root
                || sidecar.slot != self.block.slot
                || sidecar.column.len() != self.block.commitments.len()
                || !sampling.contains(&sidecar.index)
            {
                continue;
            }
            let stored =
                self.store.reader().get(&self.block.root.0, sidecar.index).expect("store read");
            if stored.is_none() {
                return false;
            }
        }
        true
    }
}

fn retained(fetch: &ColumnFetch) -> usize {
    let mut registry = Registry::default();
    fetch.register_metrics(&mut registry);
    let mut text = String::new();
    encode_metrics(&mut text, &registry).expect("metrics");
    text.lines()
        .find_map(|line| line.strip_prefix("da_gossip_column_retained_bytes "))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn served_line(served: &[Served]) -> String {
    let parts: Vec<_> = served.iter().map(|s| format!("{}:{}", s.slot, s.index)).collect();
    format!("served {}", parts.join(" "))
}

struct GossipSpec {
    index: u8,
    flags: u8,
    verdict: u8,
    fill: u8,
}

impl GossipSpec {
    fn read(data: &[u8]) -> Option<(Self, &[u8])> {
        let [index, flags, verdict, fill, rest @ ..] = data else {
            return None;
        };
        Some((Self { index: *index, flags: *flags, verdict: *verdict, fill: *fill }, rest))
    }

    fn sidecar(&self, block: &CommittedBlock) -> DataColumnSidecar<E> {
        let cells =
            if self.flags & FLAG_OTHER_CELLS != 0 { 2 } else { block.commitments.len().max(1) };
        let root =
            if self.flags & FLAG_OTHER_ROOT != 0 { Root::repeat_byte(0xee) } else { block.root };
        DataColumnSidecar {
            index: u64::from(self.index),
            column: vec![vec![self.fill; 2048].try_into().expect("cell"); cells]
                .try_into()
                .expect("cells"),
            kzg_proofs: vec![[self.verdict; 48]; cells].try_into().expect("proofs"),
            slot: block.slot,
            beacon_block_root: root,
        }
    }
}

struct RangeSpec;

impl RangeSpec {
    fn read(data: &[u8]) -> Option<(DataColumnsByRangeV1Request, &[u8])> {
        let [start, count, n, rest @ ..] = data else {
            return None;
        };
        let n = usize::from(*n).min(8);
        if rest.len() < n {
            return None;
        }
        let (cols, rest) = rest.split_at(n);
        Some((
            DataColumnsByRangeV1Request {
                start_slot: SLOT.saturating_sub(1) + u64::from(*start % 3),
                count: u64::from(*count % 4),
                columns: cols.iter().map(|c| u64::from(*c)).collect::<Vec<_>>().try_into().ok()?,
            },
            rest,
        ))
    }
}

struct RootSpec;

type RootIds = Vec<(Root, Vec<u64>)>;

impl RootSpec {
    fn read(data: &[u8]) -> Option<(RootIds, &[u8])> {
        let [flag, n, rest @ ..] = data else {
            return None;
        };
        let n = usize::from(*n).min(8);
        if rest.len() < n {
            return None;
        }
        let (cols, rest) = rest.split_at(n);
        let root = if flag & 1 != 0 { Root::repeat_byte(0xee) } else { Root::ZERO };
        Some((vec![(root, cols.iter().map(|c| u64::from(*c)).collect())], rest))
    }
}

fn raw_gossip(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let [subnet, lo, hi, rest @ ..] = data else {
        return None;
    };
    let len = usize::from(u16::from_le_bytes([*lo, *hi]));
    if rest.len() < len {
        return None;
    }
    let (body, rest) = rest.split_at(len);
    Some((*subnet, body, rest))
}

fn raw_request(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let [a, b, c, rest @ ..] = data else {
        return None;
    };
    let len = usize::from(*a) | (usize::from(*b) << 8) | (usize::from(*c) << 16);
    if rest.len() < len {
        return None;
    }
    Some(rest.split_at(len))
}

fn message(sidecar: &DataColumnSidecar<E>, subnet: u64) -> pb::GossipMessage {
    let mut message = raw_message(0, sidecar.slot, sidecar.as_ssz_bytes());
    message.subnet_id = u32::try_from(subnet).unwrap_or(0);
    message
}

fn raw_message(subnet: u8, slot: u64, ssz: Vec<u8>) -> pb::GossipMessage {
    pb::GossipMessage {
        propagation_source: Some(PeerId { id: "p".into() }),
        topic: pb::Topic::DataColumnSidecar as i32,
        subnet_id: u32::from(subnet),
        payload: Some(Envelope {
            slot,
            ssz,
            payload_type: PayloadType::DataColumnSidecar as i32,
            ..Default::default()
        }),
        ..Default::default()
    }
}

struct FakeKzg;

impl KzgVerifier for FakeKzg {
    async fn verify_cells(&self, cells: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        let byte = cells.first().and_then(|c| c.proof.first().copied()).unwrap_or(0);
        match byte {
            KZG_INVALID => KzgOutcome::Invalid,
            KZG_NO_VERDICT => KzgOutcome::NoVerdict("no verdict".into()),
            _ => KzgOutcome::Valid,
        }
    }
}

struct FakeBls;

impl BlsVerifier for FakeBls {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: tokio::time::Instant) -> BlsOutcome {
        BlsOutcome::Valid
    }
}

#[derive(Default)]
struct Scripted {
    columns: Mutex<Vec<Vec<u8>>>,
    asked_scripted: AtomicUsize,
}

impl ColumnSource for Scripted {
    async fn by_root(
        &self,
        _: Root,
        _: BTreeSet<ColumnIndex>,
        _: Vec<String>,
        _: Duration,
    ) -> Fetched {
        let script = self.columns.lock().expect("script").clone();
        if !script.is_empty() {
            self.asked_scripted.fetch_add(1, Ordering::Relaxed);
        }
        Fetched { peer: Some("p".into()), columns: script, none_left: false }
    }
}

struct FixedClock {
    inner: WallClock,
    slot: u64,
}

impl ServeClock for FixedClock {
    fn serve_range(&self) -> Option<(u64, u64)> {
        Some((self.slot, self.slot))
    }

    fn fork_digest(&self, slot: u64) -> Option<[u8; 4]> {
        self.inner.fork_digest(slot)
    }
}

fn empty_state(genesis_time: u64, genesis_validators_root: Root) -> BeaconState<E> {
    let checkpoint = || Checkpoint { epoch: 0, root: Root::ZERO };
    let sync_committee =
        || SyncCommittee { pubkeys: FixedVector::from_elem([0; 48]), aggregate_pubkey: [0; 48] };
    let payments = vec![
        0;
        <BuilderPendingPayment as Decode>::ssz_fixed_len()
            * <E as EthSpec>::BuilderPendingPaymentsLength::to_usize()
    ];
    BeaconState {
        genesis_time,
        genesis_validators_root,
        slot: SLOT,
        fork: Fork { previous_version: [0; 4], current_version: [0; 4], epoch: 0 },
        latest_block_header: BeaconBlockHeader {
            slot: SLOT,
            proposer_index: 0,
            parent_root: Root::ZERO,
            state_root: Root::ZERO,
            body_root: Root::ZERO,
        },
        block_roots: Default::default(),
        state_roots: Default::default(),
        historical_roots: Default::default(),
        eth1_data: Eth1Data { deposit_root: Root::ZERO, deposit_count: 0, block_hash: Root::ZERO },
        eth1_data_votes: Default::default(),
        eth1_deposit_index: 0,
        validators: Default::default(),
        balances: Default::default(),
        randao_mixes: Default::default(),
        slashings: Default::default(),
        previous_epoch_participation: Default::default(),
        current_epoch_participation: Default::default(),
        justification_bits: BitVector::new(),
        previous_justified_checkpoint: checkpoint(),
        current_justified_checkpoint: checkpoint(),
        finalized_checkpoint: checkpoint(),
        inactivity_scores: Default::default(),
        current_sync_committee: sync_committee(),
        next_sync_committee: sync_committee(),
        latest_block_hash: Root::ZERO,
        next_withdrawal_index: 0,
        next_withdrawal_validator_index: 0,
        historical_summaries: Default::default(),
        deposit_requests_start_index: 0,
        deposit_balance_to_consume: 0,
        exit_balance_to_consume: 0,
        earliest_exit_epoch: 0,
        consolidation_balance_to_consume: 0,
        earliest_consolidation_epoch: 0,
        pending_deposits: Default::default(),
        pending_partial_withdrawals: Default::default(),
        pending_consolidations: Default::default(),
        proposer_lookahead: Default::default(),
        builders: Default::default(),
        next_withdrawal_builder_index: 0,
        execution_payload_availability: BitVector::new(),
        builder_pending_payments: Decode::from_ssz_bytes(&payments).expect("payments of 0"),
        builder_pending_withdrawals: Default::default(),
        latest_execution_payload_bid: testkit::gloas_block::<E>(SLOT)
            .message
            .body
            .signed_execution_payload_bid
            .message
            .clone(),
        payload_expected_withdrawals: Default::default(),
        ptc_window: Default::default(),
    }
}

impl Node {
    fn resolve_root(&self, root: Root) -> Root {
        if root == Root::ZERO {
            self.block.root
        } else {
            root
        }
    }
}
