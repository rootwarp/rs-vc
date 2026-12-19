//! #1590: an invalid KZG column disconnects its sender, rotates that peer out of the
//! candidate set, and is retried from another custody peer at once.
//!
//! Peers are `testkit::da_peers`. `InvalidKzg` flips one proof byte of a Fulu sidecar.
//! The fetcher checks Gloas sidecars, so the source copies that proof into a Gloas column.
//! The clock is paused. Withholding and a deadline that does not promote availability are
//! `da_withholding.rs`: `withheld_column_envelope_never_accepted` and `timeout_never_promotes`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cl_chain::da::fetch::{
    column_gossip_verdict, BadColumn, ColumnFetch, CommittedBlock, FetchLimits, FetchResult,
    Fetcher, GossipColumn, Inputs,
};
use cl_chain::da::sampling::DaStatus;
use cl_chain::da::source::{ColumnSource, Fetched, P2pColumns};
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::ColumnWriter;
use consensus_types::fulu;
use consensus_types::gloas::DataColumnSidecar;
use consensus_types::primitives::{ColumnIndex, Root, Slot};
use consensus_types::{ForkName, Minimal};
use ethswarm_proto::common::Verdict;
use ethswarm_proto::p2p::network_service_server::NetworkServiceServer;
use ethswarm_proto::verify::KzgCellProof;
use ipc::testkit::fixture::{digest_epochs, v1_link};
use ipc::testkit::{Mode as TransportMode, Server};
use ipc::Link;
use p2p_wire::testkit::fulu_sidecar;
use ssz::{Decode, Encode};
use testkit::da_peers::{Custody, DaPeer, Mode};
use tokio::sync::watch;

/// The first byte of `p2p_wire::testkit`'s Fulu proof. `InvalidKzg` flips it.
const HONEST_PROOF: u8 = 0xbb;
const INDEX: ColumnIndex = 1;
const SLOT: Slot = 1;

struct Ask {
    root: Root,
    peer: String,
    at: tokio::time::Instant,
}

struct World {
    peers: Vec<(String, DaPeer<Minimal>)>,
    link: Link,
    cooled: Mutex<HashSet<String>>,
    asks: Mutex<Vec<Ask>>,
    cuts: Mutex<Vec<(String, tokio::time::Instant)>>,
    confirmed: Mutex<Vec<(String, Root, Vec<ColumnIndex>)>>,
}

fn fulu_at(link: &Link) -> Slot {
    let epoch = digest_epochs()
        .iter()
        .find(|row| row.fork == ForkName::Fulu)
        .expect("the fixture schedule has a Fulu epoch")
        .epoch;
    epoch * link.slots_per_epoch()
}

fn gloas_column(root: Root, index: ColumnIndex, proof: [u8; 48]) -> Vec<u8> {
    DataColumnSidecar::<Minimal> {
        index,
        column: vec![vec![0u8; 2048].try_into().unwrap()]
            .try_into()
            .unwrap(),
        kzg_proofs: vec![proof].try_into().unwrap(),
        slot: SLOT,
        beacon_block_root: root,
    }
    .as_ssz_bytes()
}

async fn served(
    peer: &DaPeer<Minimal>,
    link: &Link,
    root: Root,
    columns: BTreeSet<ColumnIndex>,
) -> Vec<Vec<u8>> {
    let routes = tonic::service::Routes::new(NetworkServiceServer::new(peer.clone()));
    let conn = TransportMode::InProcess.connect(Server::new(routes)).await;
    let source = P2pColumns::new(conn.transport.clone(), link.clone());
    let fetched = source
        .by_root(root, columns, Vec::new(), Duration::from_secs(5))
        .await;
    let mut out = Vec::new();
    for ssz in fetched.columns {
        let Ok(sidecar) = fulu::DataColumnSidecar::<Minimal>::from_ssz_bytes(&ssz) else {
            continue;
        };
        out.push(gloas_column(root, sidecar.index, sidecar.kzg_proofs[0]));
    }
    out
}

fn hold(name: &str, mode: Mode, link: &Link, roots: &[Root]) -> (String, DaPeer<Minimal>) {
    let slot = fulu_at(link);
    let held = roots
        .iter()
        .map(|root| Custody {
            block_root: *root,
            sidecar: fulu_sidecar::<Minimal>(slot, INDEX),
        })
        .collect();
    (
        name.to_owned(),
        DaPeer::new(mode).hold(held).on(link.clone()),
    )
}

impl ColumnSource for World {
    async fn by_root(
        &self,
        root: Root,
        columns: BTreeSet<ColumnIndex>,
        exclude: Vec<String>,
        _: Duration,
    ) -> Fetched {
        let picked = {
            let cooled = self.cooled.lock().unwrap();
            self.peers.iter().find_map(|(name, peer)| {
                if exclude.iter().any(|id| id == name) || cooled.contains(name) {
                    None
                } else {
                    Some((name.clone(), peer.clone()))
                }
            })
        };
        let Some((name, peer)) = picked else {
            return Fetched::default();
        };
        self.asks.lock().unwrap().push(Ask {
            root,
            peer: name.clone(),
            at: tokio::time::Instant::now(),
        });
        Fetched {
            peer: Some(name),
            columns: served(&peer, &self.link, root, columns).await,
            none_left: false,
        }
    }

    async fn confirm(&self, peer: String, root: Root, columns: Vec<ColumnIndex>) {
        self.confirmed.lock().unwrap().push((peer, root, columns));
    }

    async fn invalid_kzg(&self, peer: String) {
        self.cooled.lock().unwrap().insert(peer.clone());
        self.cuts
            .lock()
            .unwrap()
            .push((peer, tokio::time::Instant::now()));
    }
}

/// The verdict of each column comes after this time.
struct ProofKzg(Duration);

impl KzgVerifier for ProofKzg {
    async fn verify_cells(&self, cells: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        tokio::time::sleep(self.0).await;
        match cells.first().and_then(|cell| cell.proof.first().copied()) {
            Some(HONEST_PROOF) => KzgOutcome::Valid,
            _ => KzgOutcome::Invalid,
        }
    }
}

fn limits() -> FetchLimits {
    FetchLimits {
        max_jobs: 4,
        max_blocks: 8,
        max_attempts: 3,
        request_time: Duration::from_secs(30),
        job_time: Duration::from_secs(30),
        retry_every: Duration::from_secs(30),
    }
}

struct Lab {
    fetch: ColumnFetch,
    store: Arc<ColumnWriter>,
    world: Arc<World>,
    bads: Arc<Mutex<Vec<BadColumn>>>,
    _dir: tempfile::TempDir,
}

fn lab(peers: Vec<(String, DaPeer<Minimal>)>) -> Lab {
    lab_with(peers, limits(), Duration::ZERO)
}

fn lab_with(peers: Vec<(String, DaPeer<Minimal>)>, limits: FetchLimits, verify: Duration) -> Lab {
    let link = v1_link();
    let world = Arc::new(World {
        peers,
        link,
        cooled: Mutex::new(HashSet::new()),
        asks: Mutex::new(Vec::new()),
        cuts: Mutex::new(Vec::new()),
        confirmed: Mutex::default(),
    });
    let bads = Arc::new(Mutex::new(Vec::new()));
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
    let recorded = Arc::clone(&bads);
    let fetch = Fetcher::<Minimal, _, _>::new(
        Arc::clone(&world),
        Arc::new(ProofKzg(verify)),
        Arc::clone(&store),
        Inputs {
            sampling: watch::channel(BTreeSet::from([INDEX])).1,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        },
        Arc::new(|_| Duration::ZERO),
    )
    .with_limits(limits)
    .on_bad_column(move |bad| recorded.lock().unwrap().push(bad))
    .spawn();
    Lab {
        fetch,
        store,
        world,
        bads,
        _dir: dir,
    }
}

fn commit(fetch: &ColumnFetch, root: Root) {
    commit_blobs(fetch, root, 1);
}

/// Commits a block whose bid has `blobs` commitments. Each column of these tests has one cell.
fn commit_blobs(fetch: &ColumnFetch, root: Root, blobs: usize) {
    fetch.committed(CommittedBlock {
        root,
        parent: Root::ZERO,
        slot: SLOT,
        commitments: Arc::from(vec![[0xc0; 48]; blobs]),
    });
}

async fn until(label: &str, mut ready: impl FnMut() -> bool) {
    let wall = std::time::Instant::now();
    while !ready() {
        assert!(
            wall.elapsed() < Duration::from_secs(5),
            "{label} after {:?}",
            wall.elapsed()
        );
        tokio::task::yield_now().await;
    }
}

fn invalid(columns: BTreeSet<ColumnIndex>) -> Mode {
    Mode::InvalidKzg { columns }
}

#[tokio::test(start_paused = true)]
async fn sender_disconnected() {
    let link = v1_link();
    let root = Root::repeat_byte(0x41);
    let (name, peer) = hold("by-root", invalid(BTreeSet::from([INDEX])), &link, &[root]);
    let gossip_peer = peer.clone();
    let scene = lab(vec![(name, peer)]);
    commit(&scene.fetch, root);
    until("the ByRoot sender is disconnected", || {
        scene
            .world
            .cuts
            .lock()
            .unwrap()
            .iter()
            .any(|(peer, _)| peer == "by-root")
    })
    .await;
    let by_root = scene
        .bads
        .lock()
        .unwrap()
        .iter()
        .find(|bad| bad.peer == "by-root")
        .expect("the ByRoot fault")
        .clone();
    assert!(by_root.why.contains("invalid KZG"));
    assert!(by_root.gossip_verdict.is_none());

    let columns = gossip_peer.gossip().await.expect("invalid-KZG gossip");
    let sidecar =
        fulu::DataColumnSidecar::<Minimal>::from_ssz_bytes(&columns[0].envelope.ssz).unwrap();
    assert_ne!(sidecar.kzg_proofs[0][0], HONEST_PROOF);
    scene.fetch.gossip(GossipColumn {
        block_root: root,
        index: sidecar.index,
        ssz: gloas_column(root, sidecar.index, sidecar.kzg_proofs[0]),
        source: Some("gossip-src".to_owned()),
    });
    until("the gossip source is disconnected", || {
        scene
            .world
            .cuts
            .lock()
            .unwrap()
            .iter()
            .any(|(peer, _)| peer == "gossip-src")
    })
    .await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    let gossip = scene
        .bads
        .lock()
        .unwrap()
        .iter()
        .find(|bad| bad.peer == "gossip-src")
        .expect("the gossip fault")
        .clone();
    assert_eq!(gossip.gossip_verdict, Some(column_gossip_verdict()));
    assert_eq!(column_gossip_verdict(), Verdict::Ignore);
    assert!(scene
        .store
        .reader()
        .columns_for_root(&root.0)
        .unwrap()
        .is_empty());
    assert_ne!(scene.fetch.is_data_available(root), DaStatus::Available);
}

/// A column with another number of cells than the bid has commitments disconnects its sender, as an
/// invalid proof does. It is not stored.
#[tokio::test(start_paused = true)]
async fn a_wrong_number_of_cells_disconnects_the_sender() {
    let root = Root::repeat_byte(0x42);
    let scene = lab(vec![hold("by-root", Mode::Honest, &v1_link(), &[root])]);
    commit_blobs(&scene.fetch, root, 2);
    let cut = |name: &'static str| {
        let cuts = &scene.world.cuts;
        move || cuts.lock().unwrap().iter().any(|(peer, _)| peer == name)
    };
    until("the ByRoot sender is disconnected", cut("by-root")).await;
    scene.fetch.gossip(GossipColumn {
        block_root: root,
        index: INDEX,
        ssz: gloas_column(root, INDEX, [HONEST_PROOF; 48]),
        source: Some("gossip-src".to_owned()),
    });
    until("the gossip source is disconnected", cut("gossip-src")).await;
    until("both faults are told", || {
        scene.bads.lock().unwrap().len() == 2
    })
    .await;
    for bad in &*scene.bads.lock().unwrap() {
        assert!(bad.why.contains("cells and proofs"), "{}", bad.why);
    }
    let stored = scene.store.reader().columns_for_root(&root.0).unwrap();
    assert!(stored.is_empty());
    assert_ne!(scene.fetch.is_data_available(root), DaStatus::Available);
}

/// The check of an answer goes on when its job ended. A bad column still disconnects its sender, and a
/// valid one is confirmed and stored.
#[tokio::test(start_paused = true)]
async fn an_answer_is_checked_after_the_end_of_its_job() {
    let root = Root::repeat_byte(0x43);
    for honest in [false, true] {
        let mode = if honest {
            Mode::Honest
        } else {
            invalid(BTreeSet::from([INDEX]))
        };
        let limits = FetchLimits {
            job_time: Duration::from_secs(1),
            ..limits()
        };
        let peers = vec![hold("by-root", mode, &v1_link(), &[root])];
        let scene = lab_with(peers, limits, Duration::from_secs(2));
        commit(&scene.fetch, root);
        let results = scene.fetch.results();
        let gave_up = || results.borrow().get(&root) == Some(&FetchResult::GaveUp);
        let cuts = || scene.world.cuts.lock().unwrap().len();
        let confirmed = || scene.world.confirmed.lock().unwrap().clone();
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        assert!(gave_up(), "the job ended");
        assert_eq!((cuts(), confirmed().len()), (0, 0), "no verdict yet");
        tokio::time::sleep(Duration::from_secs(1)).await;
        let want = honest.then(|| ("by-root".to_owned(), root, vec![INDEX]));
        assert_eq!(confirmed(), Vec::from_iter(want));
        assert_eq!(cuts(), usize::from(!honest));
        if honest {
            until("the column is stored", || {
                scene.fetch.is_data_available(root) == DaStatus::Available
            })
            .await;
        }
    }
}

#[tokio::test(start_paused = true)]
async fn rotated_out() {
    let link = v1_link();
    let root1 = Root::repeat_byte(0x51);
    let root2 = Root::repeat_byte(0x52);
    let roots = [root1, root2];
    let bad = hold("bad", invalid(BTreeSet::from([INDEX])), &link, &roots);
    let good = hold("good", Mode::Honest, &link, &roots);
    let scene = lab(vec![bad, good]);
    commit(&scene.fetch, root1);
    until("the honest peer completes the first block", || {
        scene.fetch.is_data_available(root1) == DaStatus::Available
    })
    .await;
    commit(&scene.fetch, root2);
    until("the second block asks a peer", || {
        scene
            .world
            .asks
            .lock()
            .unwrap()
            .iter()
            .any(|ask| ask.root == root2)
    })
    .await;
    let asks: Vec<_> = scene
        .world
        .asks
        .lock()
        .unwrap()
        .iter()
        .filter(|ask| ask.root == root2)
        .map(|ask| ask.peer.clone())
        .collect();
    assert!(
        asks.iter().all(|peer| peer == "good"),
        "the cooled peer was asked for the next block: {asks:?}"
    );
    assert!(scene
        .world
        .cuts
        .lock()
        .unwrap()
        .iter()
        .any(|(peer, _)| peer == "bad"));
}

#[tokio::test(start_paused = true)]
async fn retried_elsewhere() {
    let link = v1_link();
    let root = Root::repeat_byte(0x61);
    let bad = hold("bad", invalid(BTreeSet::from([INDEX])), &link, &[root]);
    let good = hold("good", Mode::Honest, &link, &[root]);
    let scene = lab(vec![bad, good]);
    let start = tokio::time::Instant::now();
    commit(&scene.fetch, root);
    until("the column is asked of a second peer", || {
        scene.world.asks.lock().unwrap().len() >= 2
    })
    .await;
    let asks = scene.world.asks.lock().unwrap().clone();
    assert_eq!(asks[0].peer, "bad");
    assert_eq!(asks[1].peer, "good");
    assert!(
        asks[1].at < start + limits().retry_every,
        "the next peer waited for the retry timer"
    );
    let cuts = scene.world.cuts.lock().unwrap().clone();
    assert!(
        cuts.iter()
            .any(|(peer, at)| peer == "bad" && *at <= asks[1].at),
        "the bad peer was not disconnected before the other peer was asked: {cuts:?}"
    );
}

/// One invalid gossip column before the payload is due disconnects the sender and does not
/// start by-root. Honest columns that arrive after that still make the block available.
#[tokio::test(start_paused = true)]
async fn bad_gossip_before_payload_due_does_not_give_up() {
    let root = Root::repeat_byte(0x71);
    let asks = Arc::new(Mutex::new(0u32));
    let cuts = Arc::new(Mutex::new(Vec::new()));
    let source = Arc::new(EmptyUntilDue {
        asks: Arc::clone(&asks),
        cuts: Arc::clone(&cuts),
    });
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ColumnWriter::open_seeded(dir.path()).unwrap());
    let fetch = Fetcher::<Minimal, _, _>::new(
        source,
        Arc::new(ProofKzg(Duration::ZERO)),
        Arc::clone(&store),
        Inputs {
            sampling: watch::channel(BTreeSet::from([INDEX])).1,
            head: watch::channel(None).1,
            finalized: watch::channel(0).1,
        },
        Arc::new(|_| Duration::from_secs(12)),
    )
    .with_limits(limits())
    .spawn();
    commit(&fetch, root);
    until("the job is waiting for gossip", || {
        fetch.is_data_available(root) == DaStatus::Pending
    })
    .await;

    let mut proof = [HONEST_PROOF; 48];
    proof[0] ^= 0x01;
    fetch.gossip(GossipColumn {
        block_root: root,
        index: INDEX,
        ssz: gloas_column(root, INDEX, proof),
        source: Some("liar".to_owned()),
    });
    until("the gossip source is disconnected", || {
        cuts.lock().unwrap().iter().any(|peer| peer == "liar")
    })
    .await;
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        *asks.lock().unwrap(),
        0,
        "by-root started before the payload was due"
    );
    assert_eq!(fetch.is_data_available(root), DaStatus::Pending);

    fetch.gossip(GossipColumn {
        block_root: root,
        index: INDEX,
        ssz: gloas_column(root, INDEX, [HONEST_PROOF; 48]),
        source: None,
    });
    until("honest columns make the block available", || {
        fetch.is_data_available(root) == DaStatus::Available
    })
    .await;
    assert_eq!(*asks.lock().unwrap(), 0);
}

struct EmptyUntilDue {
    asks: Arc<Mutex<u32>>,
    cuts: Arc<Mutex<Vec<String>>>,
}

impl ColumnSource for EmptyUntilDue {
    async fn by_root(
        &self,
        _: Root,
        _: BTreeSet<ColumnIndex>,
        _: Vec<String>,
        _: Duration,
    ) -> Fetched {
        *self.asks.lock().unwrap() += 1;
        Fetched {
            peer: Some("honest".to_owned()),
            ..Fetched::default()
        }
    }

    async fn invalid_kzg(&self, peer: String) {
        self.cuts.lock().unwrap().push(peer);
    }
}

impl Clone for Ask {
    fn clone(&self) -> Self {
        Self {
            root: self.root,
            peer: self.peer.clone(),
            at: self.at,
        }
    }
}
