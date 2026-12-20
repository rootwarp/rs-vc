//! The verdict of the chain core on a `data_column_sidecar_{subnet_id}` message, and what the column fetch
//! stores of it. The block is the anchor: it has one blob. cl-verify is a fake.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::canon::{CanonicalChain, ChainView};
use cl_chain::core::{queue, ChainCore, CoreSender};
use cl_chain::da::custody::{Advertise, Custody, NoEnr};
use cl_chain::da::fetch::{BadColumn, ColumnFetch, CommittedBlock, Fetcher, GossipColumn, Inputs};
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::gossip::Dispatch;
use cl_chain::reqresp::{ColumnServer, ColumnStore, ServeBudget, ServeClock};
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::ColumnWriter;
use consensus_types::das;
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, Root, U256};
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, PeerId, Verdict};
use ethswarm_proto::verify::KzgCellProof;
use ssz::Encode as _;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{fixture, slot_start_clock, Answer, FakeVerify, Random};
use tokio::runtime::Handle;
use tokio::sync::watch;

/// The slot of the block: past the start of the finalized epoch, up to which a column is too old.
const SLOT: u64 = 9;
const WAIT: Duration = Duration::from_secs(30);
const BAD_PROOF: u8 = 0xbb;
const NO_VERDICT: u8 = 0xee;
const BAD_AT_LAST: u8 = 0xef;
const COMMITMENT: [u8; 48] = [0xc0; 48];

/// cl-verify: the first byte of the proof says the verdict. The first call for a [`NO_VERDICT`] or a
/// [`BAD_AT_LAST`] has no verdict. The next one finds it valid or invalid.
#[derive(Default)]
struct FakeKzg(Mutex<Vec<KzgCellProof>>);

impl KzgVerifier for FakeKzg {
    async fn verify_cells(&self, cells: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        let mut calls = self.0.lock().unwrap();
        let again = calls.contains(&cells[0]);
        calls.extend(cells.iter().cloned());
        match cells[0].proof[0] {
            BAD_PROOF => KzgOutcome::Invalid,
            NO_VERDICT | BAD_AT_LAST if !again => KzgOutcome::NoVerdict("a fake".into()),
            BAD_AT_LAST => KzgOutcome::Invalid,
            _ => KzgOutcome::Valid,
        }
    }
}

/// No peer is asked: each column comes from gossip.
struct NoPeer;

impl ColumnSource for NoPeer {
    async fn by_root(
        &self,
        _: Root,
        _: BTreeSet<ColumnIndex>,
        _: Vec<String>,
        _: Duration,
    ) -> Fetched {
        Fetched::default()
    }
}

struct Node {
    core: CoreSender<Minimal>,
    dispatch: Dispatch<Minimal, FakeVerify>,
    fetch: ColumnFetch,
    kzg: Arc<FakeKzg>,
    store: Arc<ColumnWriter>,
    bad: Arc<Mutex<Vec<BadColumn>>>,
    /// The block with one blob.
    block: CommittedBlock,
    _inputs: (watch::Sender<Option<Root>>, watch::Sender<u64>),
    _dir: tempfile::TempDir,
}

/// Column `index` of `block`, with `proof`.
fn column_of(block: &CommittedBlock, index: ColumnIndex, proof: u8) -> DataColumnSidecar<Minimal> {
    DataColumnSidecar {
        index,
        column: vec![vec![0; 2048].try_into().unwrap()].try_into().unwrap(),
        kzg_proofs: vec![[proof; 48]].try_into().unwrap(),
        slot: block.slot,
        beacon_block_root: block.root,
    }
}

impl Node {
    fn new() -> Self {
        Self::sampling(BTreeSet::from([1, 2, 3, 4]))
    }

    fn sampling(columns: BTreeSet<ColumnIndex>) -> Self {
        let f = fixture();
        let mut state = f.core.state(&f.anchor.block_root).unwrap().clone();
        let genesis_ms = u128::from(state.genesis_time) * 1_000;
        let slot_ms = u128::from(f.config.slot_duration_ms());
        state.slot = SLOT;
        let mut block = f.block.clone();
        block.message.slot = SLOT;
        block.message.state_root = state_transition::state_root(&mut state).unwrap();
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.blob_kzg_commitments = vec![COMMITMENT].try_into().unwrap();
        let chain = ChainCore::from_anchor(state, block.clone(), f.config.clone())
            .unwrap()
            .with_clock(slot_start_clock(genesis_ms, slot_ms));
        let block = CommittedBlock::new(chain.head().block_root, &block);
        let (core, items) = queue::<Minimal>(8);
        let verify = FakeVerify::new(Answer::Valid);
        let _ = chain.spawn(items, Arc::clone(&verify), Handle::current());

        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        let (kzg, bad) = (Arc::new(FakeKzg::default()), Arc::default());
        let (head, head_seen) = watch::channel(None);
        let (finalized, final_seen) = watch::channel(0);
        let inputs = Inputs {
            sampling: watch::channel(columns).1,
            head: head_seen,
            finalized: final_seen,
        };
        let log: Arc<Mutex<Vec<BadColumn>>> = Arc::clone(&bad);
        let fetch = Fetcher::<Minimal, _, _>::new(
            Arc::new(NoPeer),
            Arc::clone(&kzg),
            Arc::clone(&store),
            inputs,
            Arc::new(|_| WAIT * 10),
        )
        .on_bad_column(move |column| log.lock().unwrap().push(column))
        .spawn();
        let dispatch = Dispatch::new(core.clone(), verify, *f.config.fork_schedule())
            .with_timeout(WAIT)
            .with_columns(Arc::clone(&kzg), fetch.clone());
        Self {
            core,
            dispatch,
            fetch,
            kzg,
            store,
            bad,
            block,
            _inputs: (head, finalized),
            _dir: dir,
        }
    }

    /// Column `index` of the block, with `proof`.
    fn column(&self, index: ColumnIndex, proof: u8) -> DataColumnSidecar<Minimal> {
        column_of(&self.block, index, proof)
    }

    /// The verdict on `sidecar`, on the subnet of its index.
    async fn judge(&self, sidecar: &DataColumnSidecar<Minimal>) -> (Verdict, String) {
        self.dispatch.verdict(message(sidecar)).await
    }

    /// Waits until column `index` of the block `root` is stored.
    async fn stores(&self, root: Root, index: ColumnIndex) {
        let stored = async {
            while self.store.reader().get(&root.0, index).unwrap().is_none() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let stored = tokio::time::timeout(WAIT, stored).await;
        stored.unwrap_or_else(|_| panic!("column {index} is not stored"));
    }

    /// Gives the fetch valid copies of column `index` of `block` until it is stored. The fetch drops a copy
    /// that comes while it checks another one.
    async fn gets(&self, block: &CommittedBlock, index: ColumnIndex) {
        let stored = async {
            while self
                .store
                .reader()
                .get(&block.root.0, index)
                .unwrap()
                .is_none()
            {
                self.fetch.gossip(GossipColumn {
                    block_root: block.root,
                    index,
                    ssz: column_of(block, index, 1).as_ssz_bytes(),
                    source: Some("p".into()),
                });
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let stored = tokio::time::timeout(WAIT, stored).await;
        stored.unwrap_or_else(|_| panic!("column {index} is not stored"));
    }

    /// Waits until the fetch holds no gossip column, so that it writes nothing more.
    async fn settles(&self) {
        let mut registry = prometheus_client::registry::Registry::default();
        self.fetch.register_metrics(&mut registry);
        let empty = async {
            loop {
                let mut text = String::new();
                prometheus_client::encoding::text::encode(&mut text, &registry).unwrap();
                if text.contains("da_gossip_column_retained_bytes 0\n") {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        let empty = tokio::time::timeout(WAIT, empty).await;
        empty.expect("the fetch still holds a column");
    }

    fn kzg_calls(&self) -> Vec<(ColumnIndex, Vec<u8>)> {
        let calls = self.kzg.0.lock().unwrap();
        let calls = calls.iter().map(|c| (c.cell_index, c.commitment.clone()));
        calls.collect()
    }
}

fn message(sidecar: &DataColumnSidecar<Minimal>) -> pb::GossipMessage {
    pb::GossipMessage {
        propagation_source: Some(PeerId { id: "p".into() }),
        topic: pb::Topic::DataColumnSidecar as i32,
        subnet_id: u32::try_from(sidecar.index).unwrap(),
        payload: Some(Envelope {
            slot: sidecar.slot,
            ssz: sidecar.as_ssz_bytes(),
            payload_type: PayloadType::DataColumnSidecar as i32,
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The commitment of the proofs comes from the bid of the block. A copy costs no call to cl-verify.
#[tokio::test(flavor = "multi_thread")]
async fn a_valid_column_is_accepted_once_and_stored() {
    let node = Node::new();
    node.fetch.committed(node.block.clone());
    let column = node.column(1, 1);
    assert_eq!(node.judge(&column).await.0, Verdict::Accept);
    let (verdict, why) = node.judge(&column).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("DataColumnSidecarAlreadySeen"), "{why}");
    node.stores(node.block.root, 1).await;
    assert_eq!(node.kzg_calls(), [(1, COMMITMENT.to_vec())]);
}

/// A column with a proven fault is a REJECT and is not stored. A valid copy is ACCEPT after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_column_is_rejected() {
    let node = Node::new();
    node.fetch.committed(node.block.clone());
    let (verdict, why) = node.judge(&node.column(1, BAD_PROOF)).await;
    assert_eq!(verdict, Verdict::Reject);
    assert!(why.contains("InvalidKzgProofs"), "{why}");

    let mut other_subnet = message(&node.column(1, 1));
    other_subnet.subnet_id = 2;
    let mut no_ssz = message(&node.column(1, 1));
    no_ssz.payload.as_mut().unwrap().ssz.truncate(60);
    let mut two_cells = node.column(1, 1);
    let cell = two_cells.column[0].clone();
    two_cells.column = vec![cell.clone(), cell].try_into().unwrap();
    let mut other_slot = node.column(1, 1);
    other_slot.slot = SLOT + 1;
    for (bad, why) in [
        (other_subnet, "WrongSubnet"),
        (no_ssz, "REJECT"),
        (message(&two_cells), "ColumnLengthMismatch"),
        (message(&other_slot), "ColumnSlotMismatch"),
    ] {
        let (verdict, reason) = node.dispatch.verdict(bad).await;
        assert_eq!(verdict, Verdict::Reject, "{reason}");
        assert!(reason.contains(why), "{why}: {reason}");
    }
    assert_eq!(node.kzg_calls().len(), 1, "only the first one has a proof");
    let stored = node.store.reader().get(&node.block.root.0, 1).unwrap();
    assert_eq!(stored, None);
    assert_eq!(node.judge(&node.column(1, 1)).await.0, Verdict::Accept);
}

/// A message that cl-verify does not judge is IGNORE. The fetch checks the column again and stores it. The
/// fetch finds a bad one too, and knows its peer.
#[tokio::test(flavor = "multi_thread")]
async fn a_column_without_a_verdict_goes_to_the_fetch() {
    let node = Node::new();
    node.fetch.committed(node.block.clone());
    let (verdict, why) = node.judge(&node.column(1, NO_VERDICT)).await;
    assert_eq!(verdict, Verdict::Ignore, "{why}");
    node.stores(node.block.root, 1).await;
    assert_eq!(node.kzg_calls().len(), 2);
}

/// The fetch keeps a column whose block the core does not know, and checks it when the block is there.
#[tokio::test(flavor = "multi_thread")]
async fn a_column_before_its_block_is_stored_after_it() {
    let node = Node::new();
    let root = Root::repeat_byte(7);
    for (index, proof) in [(1, 1), (2, BAD_PROOF)] {
        let mut column = node.column(index, proof);
        column.beacon_block_root = root;
        let (verdict, why) = node.judge(&column).await;
        assert_eq!(verdict, Verdict::Ignore);
        assert!(why.contains("UnknownBlock"), "{why}");
    }
    assert!(node.kzg_calls().is_empty(), "not before the block");
    let parent = node.block.root;
    let block = node.block.clone();
    node.fetch.committed(CommittedBlock {
        root,
        parent,
        ..block
    });
    node.stores(root, 1).await;
    let found = async {
        while node.bad.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(WAIT, found)
        .await
        .expect("a bad column");
    let bad = node.bad.lock().unwrap();
    assert_eq!((bad[0].peer.as_str(), bad[0].index), ("p", 2));
}

/// No proof, no REJECT: the envelope of another slot, and a core that stopped. A dispatch without a column
/// store decodes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_column_that_cannot_be_judged_is_ignored() {
    let node = Node::new();
    let mut late = message(&node.column(1, 1));
    late.payload.as_mut().unwrap().slot = SLOT + 1;
    let (verdict, why) = node.dispatch.verdict(late).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("not the slot of its envelope"), "{why}");

    let schedule = *fixture().config.fork_schedule();
    let verify = FakeVerify::new(Answer::Valid);
    let plain = Dispatch::new(node.core.clone(), Arc::clone(&verify), schedule);
    let mut no_ssz = message(&node.column(1, 1));
    no_ssz.payload.as_mut().unwrap().ssz.clear();
    let (verdict, why) = plain.verdict(no_ssz).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(why.contains("no column store"), "{why}");

    let (stopped, items) = queue::<Minimal>(1);
    drop(items);
    let stopped = Dispatch::new(stopped, verify, schedule)
        .with_columns(Arc::clone(&node.kzg), node.fetch.clone());
    let (verdict, _) = stopped.verdict(message(&node.column(1, 1))).await;
    assert_eq!(verdict, Verdict::Ignore);
    assert!(node.kzg_calls().is_empty());
}

/// How a column differs from a valid one.
#[derive(Debug, Clone, Copy)]
enum Fault {
    None,
    /// cl-verify finds it valid only at its second call.
    Late,
    BadProof,
    /// cl-verify finds the bad proof only at its second call.
    LateBadProof,
    OtherSubnet,
    Truncated,
    TwoCells,
    OtherSlot,
}

const FAULTS: [Fault; 8] = [
    Fault::None,
    Fault::Late,
    Fault::BadProof,
    Fault::LateBadProof,
    Fault::OtherSubnet,
    Fault::Truncated,
    Fault::TwoCells,
    Fault::OtherSlot,
];

/// The faults of the first columns of a seed, all of the block that the core knows. Nothing is stored yet,
/// so they get a REJECT, a [`BadColumn`] and an ACCEPT.
const FIRST: [Fault; 3] = [Fault::BadProof, Fault::LateBadProof, Fault::None];

impl Fault {
    /// Column `index` of `block` with this fault.
    fn message(self, block: &CommittedBlock, index: ColumnIndex) -> pb::GossipMessage {
        let proof = match self {
            Self::Late => NO_VERDICT,
            Self::BadProof => BAD_PROOF,
            Self::LateBadProof => BAD_AT_LAST,
            _ => 1,
        };
        let mut column = column_of(block, index, proof);
        match self {
            Self::TwoCells => {
                let cell = column.column[0].clone();
                column.column = vec![cell.clone(), cell].try_into().unwrap();
            }
            Self::OtherSlot => column.slot = 2 * SLOT + 1 - block.slot,
            _ => {}
        }
        let mut message = message(&column);
        match self {
            Self::OtherSubnet => message.subnet_id = (message.subnet_id + 1) % 128,
            Self::Truncated => message.payload.as_mut().unwrap().ssz.truncate(60),
            _ => {}
        }
        message
    }
}

/// The time of the [`ColumnServer`]: each slot of the test is in the range to serve.
struct AllSlots;

impl ServeClock for AllSlots {
    fn serve_range(&self) -> Option<(u64, u64)> {
        Some((0, 1_000))
    }

    fn fork_digest(&self, _: u64) -> Option<[u8; 4]> {
        Some([1; 4])
    }
}

/// Valid columns and columns with each fault, in an order that comes from a seed, of a block that the core
/// knows and of one that comes only after them. No column with a fault is ACCEPT, no valid one is REJECT, and
/// what the node stores and serves in the end is valid, byte for byte. Each seed gets an ACCEPT, a REJECT for a
/// bad proof, and a bad column that the fetch finds.
#[tokio::test(flavor = "multi_thread")]
async fn a_column_with_a_fault_is_never_accepted_stored_or_served() {
    const STEPS: usize = 120;
    let custody = das::custody_columns(U256::MAX, das::CUSTODY_REQUIREMENT).unwrap();
    for seed in 0x1503..0x1507 {
        let mut random = Random(seed);
        let node = Node::sampling(custody.iter().copied().collect());
        let store = Arc::clone(&node.store);
        Custody::open(store, NoEnr, U256::MAX, Advertise::Custody, SLOT).unwrap();
        let known = node.block.clone();
        let later = CommittedBlock {
            root: Root::repeat_byte(7),
            parent: known.root,
            slot: SLOT + 1,
            ..known.clone()
        };
        let all_valid = |step: &str| {
            for block in [&known, &later] {
                let stored = node.store.reader().columns_for_root(&block.root.0);
                for (index, ssz) in stored.unwrap() {
                    let valid = [1, NO_VERDICT].map(|p| column_of(block, index, p).as_ssz_bytes());
                    assert!(valid.contains(&ssz), "seed {seed:#x}, {step}: {index}");
                }
            }
        };

        node.fetch.committed(known.clone());
        let (mut accepted, mut bad_proofs) = (0, 0);
        for step in 0..STEPS {
            let (block, fault) = match FIRST.get(step) {
                Some(&fault) => (&known, fault),
                None => (
                    if random.below(3) == 0 { &later } else { &known },
                    FAULTS[random.below(FAULTS.len() as u64) as usize],
                ),
            };
            let index = custody[random.below(custody.len() as u64) as usize];
            let message = fault.message(block, index);
            let (verdict, why) = node.dispatch.verdict(message).await;
            let never = match fault {
                Fault::None | Fault::Late => Verdict::Reject,
                _ => Verdict::Accept,
            };
            let step = format!("step {step}, {fault:?}");
            assert_ne!(verdict, never, "seed {seed:#x}, {step}: {why}");
            accepted += usize::from(verdict == Verdict::Accept);
            let is_bad_proof = matches!(fault, Fault::BadProof) && verdict == Verdict::Reject;
            bad_proofs += usize::from(is_bad_proof);
            all_valid(&step);
        }
        for block in [&known, &later] {
            node.fetch.committed(block.clone());
            for &index in &custody {
                node.gets(block, index).await;
            }
        }
        node.settles().await;
        all_valid("the end");
        let found = node.bad.lock().unwrap().len();
        let each = accepted > 0 && bad_proofs > 0 && found > 0;
        assert!(
            each,
            "seed {seed:#x}: {accepted} ACCEPT, {bad_proofs} REJECT, {found} bad"
        );

        let blocks = [&known, &later].map(|block| (block.slot, block.root.0));
        let chain = ChainView::new(blocks).unwrap();
        let chain = chain.with_blobs(blocks.map(|(slot, root)| (slot, root, true)));
        let store = Arc::clone(&node.store) as Arc<dyn ColumnStore>;
        let server =
            ColumnServer::new(store, U256::MAX, Arc::new(AllSlots), ServeBudget::default())
                .following(Arc::new(CanonicalChain::fixed(chain)));
        let ids = blocks.map(|(_, root)| (root, custody.clone()));
        let by_root = server.by_root(&ids, None).unwrap();
        let by_range = server.by_range(SLOT, 2, &custody, None).unwrap();
        assert_eq!(by_range, by_root, "seed {seed:#x}");
        let served: Vec<_> = by_root.iter().map(|s| (s.block_root, s.index)).collect();
        let each = blocks
            .iter()
            .flat_map(|(_, root)| custody.iter().map(move |&index| (*root, index)));
        assert_eq!(served, each.collect::<Vec<_>>(), "seed {seed:#x}");
        for column in by_root {
            let stored = node.store.reader().get(&column.block_root, column.index);
            assert_eq!(stored.unwrap(), Some(column.ssz), "seed {seed:#x}");
        }
    }
}
