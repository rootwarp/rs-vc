//! The custody group count and the stored columns survive a killed cl-chain: a child process (this
//! test binary, selected by `CHILD_MODE`) opens the custody on a temp column env, changes it or
//! stores columns through the column fetch, says it is ready and is then killed with SIGKILL; the
//! parent reopens the same env.
//!
//! The tests run under [`serial`]: MDBX locks its files with open-file-description locks, and a
//! child spawned by one test briefly holds copies of this process's fds, so a reopen in another
//! test could find its own released lock still held (see `cl-chain-columns/tests/sole_writer.rs`).

use cl_chain::da::custody::{Advertise, Custody, CustodyError, EnrCgc, EnrError};
use cl_chain::da::fetch::{ColumnFetch, CommittedBlock, Fetcher, GossipColumn, Inputs};
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::verify::client::{KzgOutcome, KzgVerifier};
use cl_chain_columns::ColumnWriter;
use consensus_types::primitives::{ColumnIndex, Root, Slot, U256};
use consensus_types::Minimal;
use ethswarm_proto::verify::KzgCellProof;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;
use tokio::sync::watch;

const CHILD_MODE: &str = "CL_CHAIN_CUSTODY_CHILD_MODE";
const CHILD_PATH: &str = "CL_CHAIN_CUSTODY_CHILD_PATH";
const READY: &str = "CL_CHAIN_CUSTODY_CHILD_READY";
const CHILD_DEADLINE: Duration = Duration::from_secs(60);
/// A node id whose four custody groups are `[1, 47, 87, 102]`.
const NODE: U256 = U256::MAX;
const COLUMNS: [ColumnIndex; 4] = [1, 47, 87, 102];
/// The slot of a block whose columns are all stored before the kill, and the slot of its child, whose
/// second column is in the write that the kill cuts.
const WHOLE: Slot = 117;
const CUT: Slot = 118;

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The ENR `cgc` values the custody set, in order.
#[derive(Debug, Default)]
struct RecordedEnr(Vec<u64>);

impl EnrCgc for RecordedEnr {
    fn set_cgc(&mut self, cgc: u64) -> Result<(), EnrError> {
        self.0.push(cgc);
        Ok(())
    }
}

fn open(path: &Path, slot: u64) -> Custody<ColumnWriter, RecordedEnr> {
    let writer = ColumnWriter::open_seeded(path).unwrap();
    Custody::open(
        writer,
        RecordedEnr::default(),
        NODE,
        Advertise::Custody,
        slot,
    )
    .unwrap()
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

/// The columns of these tests are past their check.
struct NoCheck;

impl KzgVerifier for NoCheck {
    async fn verify_cells(&self, _: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        KzgOutcome::NoVerdict("not used".into())
    }
}

/// The column fetch of a cl-chain on the env at a path.
struct Chain {
    store: Arc<ColumnWriter>,
    fetch: ColumnFetch,
    _inputs: (watch::Sender<Option<Root>>, watch::Sender<Slot>),
    _runtime: Runtime,
}

impl Chain {
    fn open(path: &Path) -> Self {
        let runtime = Runtime::new().unwrap();
        let store = Arc::new(ColumnWriter::open_seeded(path).unwrap());
        let (head, head_seen) = watch::channel(None);
        let (finalized, final_seen) = watch::channel(0);
        let inputs = Inputs {
            sampling: watch::channel(BTreeSet::from(COLUMNS)).1,
            head: head_seen,
            finalized: final_seen,
        };
        let fetcher = Fetcher::<Minimal, _, _>::new(
            Arc::new(NoPeer),
            Arc::new(NoCheck),
            Arc::clone(&store),
            inputs,
            Arc::new(|_| CHILD_DEADLINE * 10),
        );
        let fetch = {
            let _context = runtime.enter();
            fetcher.spawn()
        };
        for slot in [WHOLE, CUT] {
            fetch.committed(CommittedBlock {
                root: root(slot),
                parent: root(slot - 1),
                slot,
                commitments: [[0xc0; 48]].into(),
            });
        }
        Self {
            store,
            fetch,
            _inputs: (head, finalized),
            _runtime: runtime,
        }
    }

    /// Gives the fetch column `index` of the block at `slot`, as gossip does after its ACCEPT.
    fn gossip(&self, slot: Slot, index: ColumnIndex) {
        self.fetch.gossip(GossipColumn {
            block_root: root(slot),
            index,
            ssz: column(slot, index),
            source: None,
        });
    }

    /// Waits until the block at `slot` has exactly the columns `want`, each one whole.
    fn has(&self, slot: Slot, want: &[ColumnIndex]) {
        let want: Vec<_> = want.iter().map(|&i| (i, column(slot, i))).collect();
        let by = Instant::now() + CHILD_DEADLINE;
        loop {
            let stored = self.store.reader().columns_for_root(&root(slot).0).unwrap();
            if stored == want {
                return;
            }
            let held: Vec<_> = stored.iter().map(|(index, _)| index).collect();
            assert!(Instant::now() < by, "slot {slot} has {held:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// The root of the block at `slot`.
fn root(slot: Slot) -> Root {
    Root::repeat_byte(u8::try_from(slot).unwrap())
}

/// Bytes that stand for column `index` of the block at `slot`: the store does not decode them.
fn column(slot: Slot, index: ColumnIndex) -> Vec<u8> {
    let mut ssz = vec![u8::try_from(index).unwrap(); 8 * 1024];
    ssz[0] = u8::try_from(slot).unwrap();
    ssz
}

/// Says that the parent can kill this process, which then waits for it.
fn wait_for_the_kill() -> ! {
    println!("{READY}");
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}

/// Stores five columns, and then stops in the write of a sixth one: after its puts, before its commit.
fn stop_in_a_write(path: &Path) -> ! {
    let chain = Chain::open(path);
    let cut = Arc::new(AtomicBool::new(false));
    let in_write = Arc::clone(&cut);
    chain.store.set_before_commit(Box::new(move |_| {
        if in_write.load(Ordering::SeqCst) {
            wait_for_the_kill();
        }
    }));
    for index in COLUMNS {
        chain.gossip(WHOLE, index);
    }
    chain.has(WHOLE, &COLUMNS);
    chain.gossip(CUT, COLUMNS[0]);
    chain.has(CUT, &COLUMNS[..1]);
    cut.store(true, Ordering::SeqCst);
    chain.gossip(CUT, COLUMNS[1]);
    loop {
        std::thread::park();
    }
}

/// Runs the child in `mode` on `path` until it is ready, then kills it with SIGKILL.
fn run_and_kill(mode: &str, path: &Path) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(CHILD_MODE, mode)
        .env(CHILD_PATH, path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = BufReader::new(stdout).lines();
        let ready = lines.any(|l| l.is_ok_and(|l| l.contains(READY)));
        let _ = tx.send(ready);
        lines.for_each(drop);
    });
    let ready = rx.recv_timeout(CHILD_DEADLINE);
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(ready, Ok(true), "the child never got ready");
}

/// Runs only when spawned by [`run_and_kill`]; a normal run passes straight through.
#[test]
fn child_entry() {
    let (Ok(mode), Ok(path)) = (std::env::var(CHILD_MODE), std::env::var(CHILD_PATH)) else {
        return;
    };
    if mode == "stop-in-a-write" {
        stop_in_a_write(Path::new(&path));
    }
    let mut custody = open(Path::new(&path), 100);
    match mode.as_str() {
        "first-start" => {}
        "raise-to-8" => assert!(custody.set_cgc(8, 200).unwrap()),
        other => panic!("unknown child mode {other}"),
    }
    wait_for_the_kill();
}

#[test]
fn the_first_count_survives_a_kill() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    run_and_kill("first-start", dir.path());
    let custody = open(dir.path(), 500);
    assert_eq!((custody.cgc(), custody.cgc_set_slot()), (4, 100));
    assert_eq!(custody.enr().0, vec![4], "the ENR cgc is 4");
    assert_eq!(custody.custody_columns(), vec![1, 47, 87, 102]);
}

#[test]
fn a_raised_count_survives_a_kill_and_never_decreases() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    run_and_kill("raise-to-8", dir.path());

    let mut custody = open(dir.path(), 500);
    assert_eq!((custody.cgc(), custody.cgc_set_slot()), (8, 200));
    let seq = custody.metadata().seq_number;
    assert_eq!(seq, 1, "one raise, one MetaData bump; a restart adds none");
    let err = custody.set_cgc(4, 600).unwrap_err();
    assert!(
        matches!(
            err,
            CustodyError::Decrease {
                stored: 8,
                requested: 4
            }
        ),
        "{err:?}"
    );
    drop(custody);

    // The refused decrease left the stored count alone.
    let custody = open(dir.path(), 700);
    assert_eq!((custody.cgc(), custody.cgc_set_slot()), (8, 200));
    assert_eq!(custody.metadata().seq_number, seq);
    assert_eq!(custody.enr().0, vec![8]);
}

/// A kill after the puts of a column write and before its commit. The next start has the columns of the
/// earlier writes, also the one of the same block, and nothing of the cut write. The fetch then stores the
/// columns that are missing.
#[test]
fn a_kill_in_a_column_write_loses_only_that_write() {
    let _serial = serial();
    let dir = tempfile::tempdir().unwrap();
    run_and_kill("stop-in-a-write", dir.path());

    let chain = Chain::open(dir.path());
    chain.has(WHOLE, &COLUMNS);
    chain.has(CUT, &COLUMNS[..1]);
    assert_eq!(chain.store.reader().column_count().unwrap(), 5);

    for &index in &COLUMNS[1..] {
        chain.gossip(CUT, index);
    }
    chain.has(CUT, &COLUMNS);
    chain.has(WHOLE, &COLUMNS);
}
