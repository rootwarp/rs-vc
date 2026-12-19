//! #1515: the sampling set, and whether a block's data is available.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use cl_chain::da::fetch::{
    ColumnFetch, CommittedBlock, FetchLimits, Fetcher, GossipColumn, Inputs,
};
use cl_chain::da::sampling::{sampling_columns, sampling_groups, DaStatus, SAMPLES_PER_SLOT};
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::reqresp::{columns_by_root, ServeBudget, ServeView};
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::{Column, ColumnWriter};
use consensus_types::das::custody_columns;
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, KZGCommitment, Root, Slot, U256};
use consensus_types::Minimal;
use ethswarm_proto::verify::KzgCellProof;
use proptest::prelude::*;
use ssz::Encode;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

const SLOT: Slot = 20;
const BID: KZGCommitment = [7; 48];
/// The proof byte a column for other commitments carries.
const OTHER: u8 = 0xbb;
/// The proof byte cl-verify answers with no verdict.
const NONE: u8 = 0xee;

fn set(cgc: u64) -> BTreeSet<ColumnIndex> {
    sampling_columns(U256::MAX, cgc)
        .unwrap()
        .into_iter()
        .collect()
}

fn block_root() -> Root {
    Root::repeat_byte(1)
}

fn sidecar(root: Root, index: ColumnIndex, proof: u8) -> Vec<u8> {
    DataColumnSidecar::<Minimal> {
        index,
        column: vec![vec![0u8; 2048].try_into().unwrap()]
            .try_into()
            .unwrap(),
        kzg_proofs: vec![[proof; 48]].try_into().unwrap(),
        slot: SLOT,
        beacon_block_root: root,
    }
    .as_ssz_bytes()
}

fn block(commitments: Vec<KZGCommitment>) -> CommittedBlock {
    CommittedBlock {
        root: block_root(),
        parent: Root::ZERO,
        slot: SLOT,
        commitments: commitments.into(),
    }
}

fn one_try() -> FetchLimits {
    FetchLimits {
        max_attempts: 1,
        ..FetchLimits::default()
    }
}

/// The columns a test peer returns, and the commitments cl-verify is shown.
#[derive(Clone)]
struct Rec {
    asked: Arc<Mutex<Vec<Vec<ColumnIndex>>>>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    proof: u8,
    /// `false`: the peer answers, with no column.
    answer: bool,
    release: Option<watch::Receiver<bool>>,
}

impl ColumnSource for Rec {
    async fn by_root(
        &self,
        root: Root,
        columns: BTreeSet<ColumnIndex>,
        _: Vec<String>,
        _: Duration,
    ) -> Fetched {
        self.asked
            .lock()
            .unwrap()
            .push(columns.iter().copied().collect());
        if let Some(release) = &self.release {
            let mut release = release.clone();
            let _ = release.wait_for(|go| *go).await;
        }
        if !self.answer {
            return Fetched {
                peer: Some("p".into()),
                ..Fetched::default()
            };
        }
        let columns = columns
            .into_iter()
            .map(|index| sidecar(root, index, self.proof))
            .collect();
        Fetched {
            peer: Some("p".into()),
            columns,
            none_left: false,
        }
    }
}

impl KzgVerifier for Rec {
    async fn verify_cells(&self, cells: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        let cell = &cells[0];
        self.seen.lock().unwrap().push(cell.commitment.clone());
        match cell.proof.first().copied() {
            Some(OTHER) => KzgOutcome::Invalid,
            Some(NONE) => KzgOutcome::NoVerdict("no verdict".into()),
            _ => KzgOutcome::Valid,
        }
    }
}

struct Lab {
    fetch: ColumnFetch,
    rec: Rec,
    store: Arc<ColumnWriter>,
    sampling: watch::Sender<BTreeSet<ColumnIndex>>,
    _dir: tempfile::TempDir,
}

impl Lab {
    async fn open(
        columns: BTreeSet<ColumnIndex>,
        proof: u8,
        answer: bool,
        limits: FetchLimits,
        release: Option<watch::Receiver<bool>>,
        stored: bool,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
        if stored {
            let rows: Vec<_> = columns
                .iter()
                .map(|index| Column {
                    index: *index,
                    ssz: b"stored",
                })
                .collect();
            store.write_columns(SLOT, &block_root().0, &rows).unwrap();
        }
        let rec = Rec {
            asked: Arc::default(),
            seen: Arc::default(),
            proof,
            answer,
            release,
        };
        let (sampling, sampling_rx) = watch::channel(columns);
        let fetch = Fetcher::<Minimal, _, _>::new(
            Arc::new(rec.clone()),
            Arc::new(rec.clone()),
            Arc::clone(&store),
            Inputs {
                sampling: sampling_rx,
                head: watch::channel(None).1,
                finalized: watch::channel(0).1,
            },
            Arc::new(|_| Duration::ZERO),
        )
        .with_limits(limits)
        .spawn();
        Self {
            fetch,
            rec,
            store,
            sampling,
            _dir: dir,
        }
    }

    fn asked(&self) -> Vec<Vec<ColumnIndex>> {
        self.rec.asked.lock().unwrap().clone()
    }

    fn stored(&self) -> Vec<ColumnIndex> {
        self.store
            .reader()
            .columns_for_root(&block_root().0)
            .unwrap()
            .into_iter()
            .map(|(index, _)| index)
            .collect()
    }
}

async fn until_asked(lab: &Lab) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while lab.asked().is_empty() {
        assert!(std::time::Instant::now() < deadline, "no request");
        tokio::task::yield_now().await;
    }
}

async fn status(fetch: &ColumnFetch, want: DaStatus) {
    let mut statuses = fetch.statuses();
    let found = statuses.wait_for(move |map| map.get(&block_root()) == Some(&want));
    tokio::time::timeout(Duration::from_secs(60), found)
        .await
        .expect("a status")
        .unwrap();
}

#[test]
fn set_size() {
    let id = U256::MAX;
    assert_eq!(SAMPLES_PER_SLOT, 8);
    for cgc in [0, 4] {
        assert_eq!(sampling_groups(id, cgc).unwrap().len(), 8, "cgc {cgc}");
        assert_eq!(sampling_columns(id, cgc).unwrap().len(), 8, "cgc {cgc}");
    }
    assert_eq!(sampling_groups(id, 16).unwrap().len(), 16);
    assert_eq!(sampling_columns(id, 16).unwrap().len(), 16);
    assert!(sampling_groups(id, 129).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn custody_subset(bytes in any::<[u8; 32]>(), cgc in 0u64..=128) {
        let id = U256::from_be_bytes(bytes);
        let custody = custody_columns(id, cgc).unwrap();
        let sampling = sampling_columns(id, cgc).unwrap();
        for column in custody {
            prop_assert!(sampling.binary_search(&column).is_ok());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn bound_to_bid() {
    let lab = Lab::open(set(4), OTHER, true, one_try(), None, false).await;
    lab.fetch.committed(block(vec![BID]));
    status(&lab.fetch, DaStatus::Unavailable).await;
    assert!(lab.stored().is_empty());
    let seen = lab.rec.seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    assert!(seen.iter().all(|commitment| commitment.as_slice() == BID));
}

#[tokio::test(start_paused = true)]
async fn no_blobs_available() {
    let lab = Lab::open(set(4), 1, true, FetchLimits::default(), None, false).await;
    lab.fetch.committed(block(Vec::new()));
    status(&lab.fetch, DaStatus::Available).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(lab.asked().is_empty());
}

#[tokio::test(start_paused = true)]
async fn an_unknown_root_is_pending() {
    let lab = Lab::open(set(4), 1, true, FetchLimits::default(), None, false).await;
    assert_eq!(
        lab.fetch.is_data_available(Root::repeat_byte(9)),
        DaStatus::Pending
    );
}

#[tokio::test(start_paused = true)]
async fn a_block_is_available_only_after_sampling_succeeds() {
    let (go, release) = watch::channel(false);
    let columns = set(4);
    let n = columns.len();
    let lab = Lab::open(
        columns,
        1,
        true,
        FetchLimits::default(),
        Some(release),
        false,
    )
    .await;
    lab.fetch.committed(block(vec![BID]));
    until_asked(&lab).await;
    assert_eq!(lab.fetch.is_data_available(block_root()), DaStatus::Pending);
    assert!(lab.stored().is_empty());
    go.send_replace(true);
    status(&lab.fetch, DaStatus::Available).await;
    assert_eq!(lab.stored().len(), n);
}

#[tokio::test(start_paused = true)]
async fn a_restart_with_every_column_stored_sends_no_request() {
    let columns = set(4);
    let n = columns.len();
    let lab = Lab::open(columns, 1, true, FetchLimits::default(), None, true).await;
    lab.fetch.committed(block(vec![BID]));
    status(&lab.fetch, DaStatus::Available).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(lab.asked().is_empty());
    assert_eq!(lab.stored().len(), n);
}

#[tokio::test(start_paused = true)]
async fn a_grown_sampling_set_is_fetched() {
    let (go, release) = watch::channel(false);
    let eight = set(4);
    let sixteen = set(16);
    let lab = Lab::open(
        eight.clone(),
        1,
        true,
        FetchLimits::default(),
        Some(release),
        true,
    )
    .await;
    lab.fetch.committed(block(vec![BID]));
    status(&lab.fetch, DaStatus::Available).await;
    assert!(lab.asked().is_empty());
    lab.sampling.send_replace(sixteen.clone());
    until_asked(&lab).await;
    assert_eq!(lab.fetch.is_data_available(block_root()), DaStatus::Pending);
    let got: BTreeSet<_> = lab.asked()[0].iter().copied().collect();
    let want: BTreeSet<_> = sixteen.difference(&eight).copied().collect();
    assert_eq!(got, want);
    go.send_replace(true);
    status(&lab.fetch, DaStatus::Available).await;
    assert_eq!(lab.stored().len(), sixteen.len());
}

#[tokio::test(start_paused = true)]
async fn late_gossip_after_gave_up_becomes_available() {
    let columns = set(4);
    let lab = Lab::open(columns.clone(), 1, false, one_try(), None, false).await;
    lab.fetch.committed(block(vec![BID]));
    status(&lab.fetch, DaStatus::Unavailable).await;
    assert!(lab.stored().is_empty());
    for index in &columns {
        lab.fetch.gossip(GossipColumn {
            block_root: block_root(),
            index: *index,
            ssz: sidecar(block_root(), *index, 1),
            source: None,
        });
    }
    status(&lab.fetch, DaStatus::Available).await;
    assert_eq!(lab.stored().len(), columns.len());
}

#[tokio::test(start_paused = true)]
async fn a_column_without_a_verdict_is_not_available() {
    let lab = Lab::open(set(4), NONE, true, one_try(), None, false).await;
    lab.fetch.committed(block(vec![BID]));
    status(&lab.fetch, DaStatus::Unavailable).await;
    assert!(lab.stored().is_empty());
    assert!(!lab.rec.seen.lock().unwrap().is_empty());
}

#[test]
fn a_sampling_column_outside_custody_is_not_served() {
    let dir = tempfile::tempdir().unwrap();
    let writer = ColumnWriter::open_seeded(dir.path()).unwrap();
    let root = Root::repeat_byte(4);
    let columns = [
        Column {
            index: 1,
            ssz: b"custody",
        },
        Column {
            index: 9,
            ssz: b"sampled",
        },
    ];
    writer.write_columns(SLOT, &root.0, &columns).unwrap();
    let snap = writer.reader().snapshot().unwrap();
    let view = ServeView {
        custody: vec![1],
        earliest: Some(0),
        serve_range: Some((0, SLOT)),
        budget: ServeBudget::default(),
        deadline: None,
        chain: None,
    };
    let served = columns_by_root(&snap, &[(root.0, vec![1, 9])], &view).unwrap();
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].index, 1);
}
