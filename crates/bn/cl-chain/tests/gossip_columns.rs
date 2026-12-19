//! The verdict of the chain core on a `data_column_sidecar_{subnet_id}` message, and what the column fetch
//! stores of it. The block is the anchor: it has one blob. cl-verify is a fake.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, CoreSender};
use cl_chain::da::fetch::{BadColumn, ColumnFetch, CommittedBlock, Fetcher, Inputs};
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::gossip::Dispatch;
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::ColumnWriter;
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, Root};
use consensus_types::Minimal;
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, PayloadType, PeerId, Verdict};
use ethswarm_proto::verify::KzgCellProof;
use ssz::Encode as _;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use support::{fixture, slot_start_clock, Answer, FakeVerify};
use tokio::runtime::Handle;
use tokio::sync::watch;

/// The slot of the block: past the start of the finalized epoch, up to which a column is too old.
const SLOT: u64 = 9;
const WAIT: Duration = Duration::from_secs(30);
const BAD_PROOF: u8 = 0xbb;
const NO_VERDICT: u8 = 0xee;
const COMMITMENT: [u8; 48] = [0xc0; 48];

/// cl-verify: the first byte of the proof says the verdict. Each [`NO_VERDICT`] is valid at its second call.
#[derive(Default)]
struct FakeKzg(Mutex<Vec<KzgCellProof>>);

impl KzgVerifier for FakeKzg {
    async fn verify_cells(&self, cells: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        let mut calls = self.0.lock().unwrap();
        let again = calls.contains(&cells[0]);
        calls.extend(cells.iter().cloned());
        match cells[0].proof[0] {
            BAD_PROOF => KzgOutcome::Invalid,
            NO_VERDICT if !again => KzgOutcome::NoVerdict("a fake".into()),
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

impl Node {
    fn new() -> Self {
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
            sampling: watch::channel(BTreeSet::from([1, 2, 3, 4])).1,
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
        DataColumnSidecar {
            index,
            column: vec![vec![0; 2048].try_into().unwrap()].try_into().unwrap(),
            kzg_proofs: vec![[proof; 48]].try_into().unwrap(),
            slot: SLOT,
            beacon_block_root: self.block.root,
        }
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
