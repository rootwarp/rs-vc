//! An install of an anchor that dies at each of its steps, and the restart after it.
//!
//! A child process (this test binary, selected by `CHILD_POINT`) installs the anchor of slot 16 in a
//! fresh datadir. At one step its hook says so on stdout and never returns, and the parent kills it
//! there with SIGKILL. The parent waits for the line, never for a time. Then it opens the same datadir
//! as a restart does. An install needs a datadir with no anchor, so here the old anchor is no anchor.
//! (`durable.rs` has the crashes of the file set with an old anchor in it.)
//!
//! The anchors are blocks of the pinned minimal export with their post-states, from a replay that
//! compares each state root with the one of the block.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::ChainCore;
use cl_chain::import::bootstrap::{BootstrapError, InstallAnchor};
use cl_chain::import::install::{Installer, Parts, Stage};
use cl_chain::import::store::ImportStore;
use cl_chain::persist::budget::{Budget, DiskBudget};
use cl_chain::persist::durable::{Base, BaseKind, FileSet, Step};
use cl_chain::verify::client::BlsOutcome;
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use cl_chain::verify::key_feeds::KeyFeeds;
use consensus_types::primitives::Root;
use consensus_types::Minimal;
use el::{sealed, Block, State};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope, ErrorCode, PayloadType};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ipc::testkit::fixture::v1_link;
use network_config::{ChainConfig, Genesis};
use ssz::{Decode, Encode};
use state_transition::{state_root, SignatureSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use store_schema::blocks;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::{self, Stamp};
use store_schema::txn::{self, Update};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::transport::Endpoint;
use tree_hash::TreeHash;

const CHILD_POINT: &str = "CL_CHAIN_INSTALL_CHILD_POINT";
const CHILD_DIR: &str = "CL_CHAIN_INSTALL_CHILD_DIR";
/// What the child says at its point.
const STOPPED_LINE: &str = "CL_CHAIN_INSTALL_CHILD_STOPPED";

/// The slot of the anchor that dies, and of an older one. Both are the checkpoint block of epoch 2, the
/// second one on a chain with no block at slot 16.
const SLOT: u64 = 16;
const OLDER: u64 = 15;
/// The root of the block at [`SLOT`], as the manifest of the export has it.
const ROOT_OF_SLOT_16: &str = "80dc3339cb8f475babdf421524ee0233a13f03ff873d225664fce11cb8d08c3a";

/// A step of the install: one of the file set, with the start of the name that it writes, or one of the
/// installer.
#[derive(Clone, Copy, Debug)]
enum Point {
    Files(Step, &'static str),
    Install(Stage),
}
use Point::{Files, Install};

const DOWNLOAD: &[Point] = &[Install(Stage::Downloaded)];
const VERIFY: &[Point] = &[Install(Stage::Verified)];
/// In `.tmp-anchor-<root>/`, and then with all of `anchor-<root>/` in place.
const WRITE: &[Point] = &[
    Files(Step::Written, "block.ssz"),
    Files(Step::Written, "state.ssz"),
    Files(Step::Synced, "anchor-"),
    Files(Step::Renamed, "anchor-"),
];
const BEFORE_SWAP: &[Point] = &[
    Files(Step::Written, "CURRENT"),
    Files(Step::Synced, "CURRENT"),
];
/// The first three are between the two stores: MDBX has nothing of the anchor.
const AFTER_SWAP: &[Point] = &[
    Files(Step::Renamed, "CURRENT"),
    Files(Step::Swapped, "anchor-"),
    Install(Stage::Swapped),
    Install(Stage::Stamped),
];

/// An anchor: the SSZ of a block and of its post-state.
struct Anchor {
    slot: u64,
    root: Root,
    block: Vec<u8>,
    state: Vec<u8>,
    envelope: Option<Vec<u8>>,
}

impl Anchor {
    /// The block of the export at `slot`.
    fn at(slot: u64) -> Self {
        let pinned = pinned_export().unwrap();
        let genesis = AnchorFiles::genesis(&pinned.export).unwrap().state_ssz;
        let mut state = State::from_ssz_bytes(&genesis).unwrap();
        for entry in pinned.export.manifest().blocks.iter().skip(1) {
            let block = Block::from_ssz_bytes(&pinned.export.block_ssz(entry).unwrap()).unwrap();
            let named = block.message.state_root;
            let (block, post) = sealed(&state, block, &pinned.config);
            assert_eq!(block.message.state_root, named, "slot {}", entry.slot);
            if entry.slot == slot {
                let envelope = support::envelope_of(&block, &post, &pinned.config);
                return Self {
                    slot,
                    root: block.message.tree_hash_root(),
                    block: block.as_ssz_bytes(),
                    state: post.as_ssz_bytes(),
                    envelope: Some(envelope.as_ssz_bytes()),
                };
            }
            state = post;
        }
        panic!("the export has no block at slot {slot}");
    }

    fn request(&self) -> pb::BootstrapRequest {
        let wire = |payload_type: PayloadType, ssz: &[u8]| Envelope {
            slot: self.slot,
            payload_type: payload_type as i32,
            ssz: ssz.to_vec(),
            ..Default::default()
        };
        pb::BootstrapRequest {
            block: Some(wire(PayloadType::SignedBeaconBlock, &self.block)),
            state: Some(wire(PayloadType::BeaconState, &self.state)),
            payload_envelope: (self.envelope.as_ref())
                .map(|ssz| wire(PayloadType::SignedExecutionPayloadEnvelope, ssz)),
        }
    }
}

const SMALL: WriterOptions = WriterOptions {
    max_size: MIN_MAX_SIZE,
};

fn parts(config: ChainConfig, env: &Arc<WriterEnv>, runtime: &Runtime) -> Parts {
    let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
    Parts {
        config,
        genesis: Genesis {
            genesis_time: 1_700_000_000,
            genesis_validators_root: [0x42; 32],
        },
        env: Arc::clone(env),
        deposits: Arc::new(AllValid),
        feeds: KeyFeeds::new(
            VerifyServiceClient::new(nowhere),
            v1_link(),
            watch::channel(false).1,
        ),
        runtime: runtime.handle().clone(),
        disk_budget: Arc::new(Budget::new(DiskBudget::default().caps())),
    }
}

struct AllValid;

impl DepositVerifier for AllValid {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        Box::pin(async move { vec![BlsOutcome::Valid; sets.len()] })
    }
}

/// cl-chain on a datadir, from its start on.
struct Node<'a> {
    dir: &'a Path,
    env: Arc<WriterEnv>,
    /// The base that the start found.
    base: Option<Base>,
    /// The stamp that the start found, before the installer.
    stamp: Option<Stamp>,
    installer: Installer<Minimal>,
    /// Each core that an install or the start started.
    cores: Arc<Mutex<Vec<ChainCore<Minimal>>>>,
    _runtime: Runtime,
}

impl<'a> Node<'a> {
    fn start(dir: &'a Path) -> Self {
        Self::start_with(dir, |_, _| false)
    }

    fn start_with(
        dir: &'a Path,
        files_hook: impl Fn(Step, &str) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self::start_core(dir, files_hook, |_| Ok(()))
    }

    /// The same, whose start of a core then gives `after`.
    fn start_core(
        dir: &'a Path,
        files_hook: impl Fn(Step, &str) -> bool + Send + Sync + 'static,
        after: impl FnOnce(()) -> std::io::Result<()> + Send + 'static,
    ) -> Self {
        let runtime = Runtime::new().unwrap();
        let _entered = runtime.enter();
        let env = Arc::new(open_writer(&dir.join("env"), SMALL).unwrap());
        let (files, loaded) = FileSet::open_crashing(dir, files_hook).unwrap();
        let parts = parts(pinned_export().unwrap().config, &env, &runtime);
        let stamp = stamp_of(&env);
        let cores = Arc::<Mutex<Vec<_>>>::default();
        let started = Arc::clone(&cores);
        let start = move |core| {
            started.lock().unwrap().push(core);
            after(())
        };
        // As `cl_chain::node` does.
        let base = loaded.base.clone();
        let installer = if base.is_some() {
            Installer::resume(parts, files, loaded, Arc::new(|| ()), start).map(|(one, _)| one)
        } else {
            Installer::new(parts, files, &loaded, start)
        };
        Self {
            dir,
            env,
            base,
            stamp,
            installer: installer.unwrap(),
            cores,
            _runtime: runtime,
        }
    }

    /// The same node whose install runs `hook` at each of its stages.
    fn with_stop_at(mut self, hook: impl Fn(Stage) -> bool + Send + Sync + 'static) -> Self {
        self.installer = self.installer.with_stop_at(hook);
        self
    }

    fn install(&self, anchor: &Anchor) -> Result<pb::SyncStatus, BootstrapError> {
        self.installer.install(anchor.request())
    }

    /// The install of `anchor` is a success that starts `cores` cores, and both stores have it.
    fn assert_installs(&self, anchor: &Anchor, cores: usize, what: &str) {
        let status = self
            .install(anchor)
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(status.head_root, anchor.root.0, "{what}");
        assert_eq!(status.anchor_slot, anchor.slot, "{what}");
        assert_eq!(self.cores.lock().unwrap().len(), cores, "{what}");
        self.assert_has(anchor, what);
    }

    /// `anchor` is refused, as the chain has the anchor of root `installed`.
    fn assert_refuses(&self, anchor: &Anchor, installed: Root, what: &str) {
        match self.install(anchor) {
            Err(BootstrapError::OtherAnchor { installed: i, got }) => {
                assert_eq!((i, got), (installed, anchor.root), "{what}");
            }
            other => panic!("{what}: another anchor, got {other:?}"),
        }
    }

    /// Both stores have `anchor` and nothing else. Each root is computed again from the bytes, and a
    /// core starts on them.
    fn assert_has(&self, anchor: &Anchor, what: &str) {
        let (files, loaded) = FileSet::open(self.dir).unwrap();
        let base = loaded.base.unwrap_or_else(|| panic!("{what}: no base"));
        assert_eq!(
            (base.kind, base.root),
            (BaseKind::Anchor, anchor.root.0),
            "{what}"
        );
        assert_eq!(
            (base.anchor.root, base.anchor.epoch),
            (anchor.root.0, 2),
            "{what}"
        );
        let block = Block::from_ssz_bytes(&base.block).unwrap();
        let mut state = State::from_ssz_bytes(&base.state).unwrap();
        assert_eq!(block.message.tree_hash_root(), anchor.root, "{what}");
        let named = block.message.state_root;
        assert_eq!(state_root(&mut state).unwrap(), named, "{what}");
        let name = format!("anchor-{}", hex::encode(anchor.root));
        assert_eq!(
            entries(self.dir),
            ["CURRENT", "VERSION", name.as_str()],
            "{what}"
        );
        let want = Stamp {
            head_seq: 1,
            head_root: anchor.root.0,
            head_slot: anchor.slot,
            finalized_root: anchor.root.0,
            finalized_slot: anchor.slot,
        };
        assert_eq!(stamp_of(&self.env), Some(want), "{what}");
        let config = pinned_export().unwrap().config;
        let schedule = *config.fork_schedule();
        let store = ImportStore::new(Arc::clone(&self.env), files, schedule).unwrap();
        let core = ChainCore::from_anchor(state, block, config).unwrap();
        drop(core.with_import_store(store));
    }
}

fn stamp_of(env: &WriterEnv) -> Option<Stamp> {
    stamp::read(&env.begin_ro_txn().unwrap()).unwrap()
}

/// The names in `durable/`, sorted.
fn entries(dir: &Path) -> Vec<String> {
    let entries = fs::read_dir(dir.join("durable")).unwrap();
    let mut names: Vec<_> = entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Says that the install is at its point, and waits for the SIGKILL.
fn stop_here() -> ! {
    println!("\n{STOPPED_LINE}");
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}

/// Runs only in a child of [`crashed`]. A normal run passes straight through.
#[test]
fn child_entry() {
    let (Ok(point), Ok(dir)) = (std::env::var(CHILD_POINT), std::env::var(CHILD_DIR)) else {
        return;
    };
    let points = [DOWNLOAD, VERIFY, WRITE, BEFORE_SWAP, AFTER_SWAP].concat();
    let point = points.into_iter().find(|p| format!("{p:?}") == point);
    let point = point.expect("a point of the install");
    let dir = Path::new(&dir);
    let read = |name: &str| fs::read(dir.join(name)).unwrap();
    let block = read("block.ssz");
    let root = Block::from_ssz_bytes(&block)
        .unwrap()
        .message
        .tree_hash_root();
    let anchor = Anchor {
        slot: SLOT,
        root,
        block,
        state: read("state.ssz"),
        envelope: None,
    };
    let data = dir.join("data");
    let node = Node::start_with(&data, move |step, name| match point {
        Files(at, start) if at == step && name.starts_with(start) => stop_here(),
        _ => false,
    });
    let node = node.with_stop_at(move |stage| match point {
        Install(at) if at == stage => stop_here(),
        _ => false,
    });
    let end = node.install(&anchor);
    panic!("the install went past its point: {end:?}");
}

/// A directory whose `data/` is the datadir of a cl-chain that was killed at `point` of the install of
/// `anchor`.
fn crashed(point: Point, anchor: &Anchor) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("data")).unwrap();
    fs::write(dir.path().join("block.ssz"), &anchor.block).unwrap();
    fs::write(dir.path().join("state.ssz"), &anchor.state).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(CHILD_POINT, format!("{point:?}"))
        .env(CHILD_DIR, dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The end of the pipe comes if the child ends, so this never waits for a child that is gone.
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let stopped = stdout.lines().any(|line| line.unwrap() == STOPPED_LINE);
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(stopped, "{point:?}: the child did not get there: {status}");
    assert_eq!(status.signal(), Some(9), "{point:?}: {status}");
    dir
}

/// After a kill at each of `points` there is no anchor in either store. The same anchor installs, and
/// so does an older one.
fn leaves_the_old(points: &[Point]) {
    let (anchor, older) = (Anchor::at(SLOT), Anchor::at(OLDER));
    for &point in points {
        for next in [&anchor, &older] {
            let what = format!("{point:?}, then the anchor of slot {}", next.slot);
            let dir = crashed(point, &anchor);
            let data = dir.path().join("data");
            let node = Node::start(&data);
            assert_eq!(node.base, None, "{what}");
            assert_eq!(node.stamp, None, "{what}");
            assert_eq!(stamp_of(&node.env), None, "{what}");
            assert_eq!(entries(&data), ["VERSION"], "{what}");
            node.assert_installs(next, 1, &what);
        }
    }
}

#[test]
fn crash_at_download() {
    leaves_the_old(DOWNLOAD);
}

#[test]
fn crash_at_verify() {
    leaves_the_old(VERIFY);
}

#[test]
fn crash_at_write() {
    leaves_the_old(WRITE);
}

#[test]
fn crash_at_before_swap() {
    leaves_the_old(BEFORE_SWAP);
}

/// After a kill at each step from the rename of `CURRENT` on, the restart has the whole new anchor. It
/// writes the part in MDBX if the kill was before it. The same bootstrap is a success, and another
/// anchor is refused.
#[test]
fn crash_at_after_swap() {
    let (anchor, older) = (Anchor::at(SLOT), Anchor::at(OLDER));
    for &point in AFTER_SWAP {
        let what = format!("{point:?}");
        let dir = crashed(point, &anchor);
        let data = dir.path().join("data");
        let node = Node::start(&data);
        assert_eq!(
            node.base.as_ref().map(|b| b.root),
            Some(anchor.root.0),
            "{what}"
        );
        let stamped = matches!(point, Install(Stage::Stamped));
        assert_eq!(node.stamp.is_some(), stamped, "{what}");
        node.assert_has(&anchor, &what);
        node.assert_refuses(&older, anchor.root, &what);
        // The core of the start. The install starts no other one.
        node.assert_installs(&anchor, 1, &what);
    }
}

/// The same rules without a restart: MDBX fails once, after `CURRENT` names the anchor.
#[test]
fn a_failed_stamp_is_completed_by_the_same_anchor_only() {
    let (anchor, older) = (Anchor::at(SLOT), Anchor::at(OLDER));
    let dir = tempfile::tempdir().unwrap();
    let failed = AtomicBool::new(false);
    let mut node = Node::start(dir.path())
        .with_stop_at(move |stage| stage == Stage::Swapped && !failed.swap(true, Ordering::SeqCst));
    let dead = Arc::new(AtomicUsize::new(0));
    let told = Arc::clone(&dead);
    node.installer = node.installer.with_on_dead(move || {
        told.fetch_add(1, Ordering::SeqCst);
    });
    let mut other_network = anchor.request();
    other_network.state.as_mut().unwrap().ssz[0] ^= 1;
    assert!(node.installer.install(other_network).is_err());
    assert_eq!(dead.load(Ordering::SeqCst), 0, "nothing is written");
    let err = node.install(&anchor).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ResourceUnavailable, "{err}");
    assert!(node.cores.lock().unwrap().is_empty());
    assert_eq!(stamp_of(&node.env), None);
    assert_eq!(dead.load(Ordering::SeqCst), 1, "only a restart helps");
    node.assert_refuses(&older, anchor.root, "after the failure");
    node.assert_installs(&anchor, 1, "again");
    assert_eq!(dead.load(Ordering::SeqCst), 2, "the success is no failure");
}

/// An I/O error after the rename of `CURRENT`, as of the fsync that follows it, is told: only a restart
/// completes that install. One before the rename leaves no anchor. The fsync is done again before MDBX
/// gets the anchor.
#[test]
fn an_error_after_the_rename_is_told() {
    let (anchor, older) = (Anchor::at(SLOT), Anchor::at(OLDER));
    let synced_again = |steps: &Mutex<Vec<(Step, String)>>| {
        let synced = (Step::DirSynced, "CURRENT".to_owned());
        steps.lock().unwrap().contains(&synced)
    };
    for (fault, named) in [
        (Step::Synced, false),
        (Step::Renamed, true),
        (Step::Swapped, true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let steps = Arc::<Mutex<Vec<_>>>::default();
        let (seen, failed) = (Arc::clone(&steps), AtomicBool::new(false));
        let mut node = Node::start_with(dir.path(), move |step, name| {
            seen.lock().unwrap().push((step, name.to_owned()));
            let here = step == fault && (name == "CURRENT" || step == Step::Swapped);
            here && !failed.swap(true, Ordering::SeqCst)
        });
        let dead = Arc::new(AtomicBool::new(false));
        let told = Arc::clone(&dead);
        node.installer = node
            .installer
            .with_on_dead(move || told.store(true, Ordering::SeqCst));
        let err = node.install(&anchor).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ResourceUnavailable, "{err}");
        assert_eq!(dead.load(Ordering::SeqCst), named, "{fault:?}");
        assert_eq!(stamp_of(&node.env), None, "{fault:?}");
        assert!(!synced_again(&steps), "{fault:?}");
        if !named {
            node.assert_installs(&older, 1, "no anchor is there");
            continue;
        }
        node.assert_refuses(&older, anchor.root, "after the error");
        node.assert_installs(&anchor, 1, "again");
        assert!(synced_again(&steps), "{fault:?}: the same process");
        drop(node);

        let steps = Arc::<Mutex<Vec<_>>>::default();
        let seen = Arc::clone(&steps);
        Node::start_with(dir.path(), move |step, name| {
            seen.lock().unwrap().push((step, name.to_owned()));
            false
        });
        assert!(synced_again(&steps), "{fault:?}: a restart");
    }
}

/// A core that does not start, and a panic in the install, leave a chain that only a restart completes.
#[test]
fn an_install_without_a_core_is_told() {
    let anchor = Anchor::at(SLOT);
    for stage in [None, Some(Stage::Downloaded), Some(Stage::Stamped)] {
        let dir = tempfile::tempdir().unwrap();
        let mut node = Node::start_core(
            dir.path(),
            |_, _| false,
            |_| Err(std::io::Error::other("no thread")),
        );
        if let Some(stage) = stage {
            node = node.with_stop_at(move |at| {
                assert!(at != stage, "a panic");
                false
            });
        }
        let dead = Arc::new(AtomicBool::new(false));
        let told = Arc::clone(&dead);
        node.installer = node
            .installer
            .with_on_dead(move || told.store(true, Ordering::SeqCst));
        let installed = catch_unwind(AssertUnwindSafe(|| node.install(&anchor)));
        assert_eq!(installed.is_err(), stage.is_some(), "{stage:?}");
        assert!(!matches!(installed, Ok(Ok(_))), "{stage:?}");
        assert!(dead.load(Ordering::SeqCst), "{stage:?}");
    }
}

/// A restart asks of the anchor on disk what an install asks: the network of the config, also its forks,
/// and the block of the root that names it.
#[test]
fn a_restart_refuses_an_anchor_that_an_install_refuses() {
    let anchor = Anchor::at(SLOT);
    let dir = tempfile::tempdir().unwrap();
    Node::start(dir.path()).assert_installs(&anchor, 1, "the install");
    let refusal = |yaml: &str| {
        let env = Arc::new(open_writer(&dir.path().join("env"), SMALL).unwrap());
        let (files, loaded) = FileSet::open(dir.path()).unwrap();
        let runtime = Runtime::new().unwrap();
        let _entered = runtime.enter();
        let config = ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap();
        let parts = parts(config, &env, &runtime);
        let start = |_: ChainCore<Minimal>| panic!("no core starts");
        Installer::resume(parts, files, loaded, Arc::new(|| ()), start)
            .err()
            .map(|e| e.to_string())
            .expect("a refusal")
    };
    let replay = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testing/replay");
    let yaml = fs::read_to_string(replay.join("config.yaml")).unwrap();
    assert!(!yaml.contains("0x7f000001"));
    for (key, other) in [
        ("GLOAS_FORK_VERSION", "0x7f000001"),
        ("GLOAS_FORK_EPOCH", "1"),
    ] {
        let start = format!("{key}:");
        let line = yaml.lines().find(|l| l.starts_with(&start)).unwrap();
        let why = refusal(&yaml.replace(line, &format!("{key}: {other}")));
        assert!(
            why.contains("has fork.") && why.contains("another network"),
            "{why}"
        );
    }
    // One bit of the graffiti: the state root is still the one of the state.
    let path = dir
        .path()
        .join(format!("durable/anchor-{ROOT_OF_SLOT_16}/block.ssz"));
    let mut block = Block::from_ssz_bytes(&fs::read(&path).unwrap()).unwrap();
    block.message.body.graffiti.0[0] ^= 1;
    fs::write(&path, block.as_ssz_bytes()).unwrap();
    let why = refusal(&yaml);
    assert!(why.contains(ROOT_OF_SLOT_16), "{why}");
}

/// A stamp with no file set, which no install leaves: an anchor that the stamp cannot go back to is
/// refused before a write, so it does not get `CURRENT` and then no stamp.
#[test]
fn an_anchor_older_than_the_store_writes_nothing() {
    let (anchor, older) = (Anchor::at(SLOT), Anchor::at(OLDER));
    let dir = tempfile::tempdir().unwrap();
    Node::start(dir.path()).assert_installs(&anchor, 1, "first");
    fs::remove_dir_all(dir.path().join("durable")).unwrap();
    let node = Node::start(dir.path());
    let err = node.install(&older).unwrap_err();
    assert_eq!(err.code(), ErrorCode::Invalid, "{err}");
    assert!(err.to_string().contains("remove the datadir"), "{err}");
    assert_eq!(entries(dir.path()), ["VERSION"]);
    node.assert_installs(&anchor, 1, "the anchor of the stamp");
}

/// A start repairs only what is behind the anchor. The log can be empty with a stamp that moved on: the
/// commit of an import comes before its record, and a crash can be between them. The start does not
/// take the head back to the anchor, and it does not fail if the finalized block moved.
#[test]
fn a_restart_keeps_a_stamp_that_moved_on() {
    let (anchor, next) = (Anchor::at(OLDER), Anchor::at(SLOT));
    let dir = tempfile::tempdir().unwrap();
    Node::start(dir.path()).assert_installs(&anchor, 1, "the install");
    let head = Stamp {
        head_seq: 2,
        head_root: next.root.0,
        head_slot: next.slot,
        finalized_root: anchor.root.0,
        finalized_slot: anchor.slot,
    };
    let finalized = Stamp {
        head_seq: 3,
        finalized_root: next.root.0,
        finalized_slot: next.slot,
        ..head
    };
    for moved in [head, finalized] {
        let node = Node::start(dir.path());
        let txn = txn::begin(&node.env).unwrap();
        let config = pinned_export().unwrap().config;
        blocks::put::<Minimal>(&txn, config.fork_schedule(), &next.block).unwrap();
        txn::commit(txn, Update::New(moved)).unwrap();
        drop(node);
        let node = Node::start(dir.path());
        assert_eq!(node.base.as_ref().map(|b| b.root), Some(anchor.root.0));
        assert_eq!(stamp_of(&node.env), Some(moved));
    }
}

/// The core of an install and that of a restart get the payload envelope of the provider, and the file
/// set still has it.
#[test]
fn the_core_gets_the_payload_envelope_of_its_anchor() {
    let anchor = Anchor::at(SLOT);
    let dir = tempfile::tempdir().unwrap();
    let parked = |node: &Node<'_>| node.cores.lock().unwrap()[0].parked_envelopes();
    let node = Node::start(dir.path());
    node.assert_installs(&anchor, 1, "the install");
    assert_eq!(parked(&node), 1);
    drop(node);
    let node = Node::start(dir.path());
    assert_eq!(parked(&node), 1, "after a restart");
    assert_eq!(node.base.unwrap().envelope, anchor.envelope);
}

/// What the install writes is the format of `persist::durable`, byte for byte: the names, `CURRENT`,
/// `anchor` (the root and the epoch, big-endian), and each SSZ as it came.
#[test]
fn anchor_format_pinned() {
    let anchor = Anchor::at(SLOT);
    let dir = tempfile::tempdir().unwrap();
    Node::start(dir.path()).assert_installs(&anchor, 1, "the install");
    let durable = dir.path().join("durable");
    let name = format!("anchor-{ROOT_OF_SLOT_16}");
    assert_eq!(entries(dir.path()), ["CURRENT", "VERSION", name.as_str()]);
    let read = |path: &str| fs::read(durable.join(path)).unwrap();
    assert_eq!(read("VERSION"), b"1\n");
    assert_eq!(read("CURRENT"), format!("{name}\n").into_bytes());
    let mut checkpoint = hex::decode(ROOT_OF_SLOT_16).unwrap();
    checkpoint.extend([0, 0, 0, 0, 0, 0, 0, 2]);
    let want = [
        ("anchor", &checkpoint),
        ("block.ssz", &anchor.block),
        ("envelope.ssz", anchor.envelope.as_ref().unwrap()),
        ("state.ssz", &anchor.state),
    ];
    for (file, bytes) in want {
        assert!(read(&format!("{name}/{file}")) == *bytes, "{file}");
    }
    assert_eq!(fs::read_dir(durable.join(&name)).unwrap().count(), 4);
}
