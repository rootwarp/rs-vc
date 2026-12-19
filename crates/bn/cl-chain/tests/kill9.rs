//! cl-chain killed with SIGKILL at random points of a sync, and the start after each kill (#1589).
//!
//! A child process (this test binary, selected by `CHILD_DATA`) starts from the datadir as node mode
//! does: the MDBX env in `store/`, the durable file set beside it. It imports the blocks and the
//! envelopes of one chain in order, and says each acknowledgement on stdout. The parent kills it and
//! starts the next one on the same datadir. A start must have each acknowledged import, and it must ask
//! nobody for data.
//!
//! The points come from a seed (`CL_CHAIN_KILL9_SEED` sets another one), as a number of steps of the file
//! set. Each second point is a step of the advance of the restart base, and the kills reach each one of
//! its steps. The child stops there, so the kill is exactly at the step. It stops at half of the other
//! points too. At the rest it goes on, so the kill comes anywhere, also in an MDBX commit. The parent
//! waits for lines, and a child that says nothing more within [`CHILD_LIMIT`] fails the test.
//!
//! Before a third of the starts the fork-choice snapshots are deleted, so the start uses the base.
//!
//! The chain has full votes, so finality moves each epoch. It ends before slot 64: the sync committee
//! period ends there, and the local transition aggregates no keys.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/el.rs"]
#[allow(dead_code)]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::publish::Publisher;
use cl_chain::core::{queue, ChainCore, CoreSender, Outcome};
use cl_chain::engine::client::{NewPayload, NewPayloadFuture};
use cl_chain::engine::verdict::ElVerdict;
use cl_chain::events::ChainEvents;
use cl_chain::import::block::PermitAll;
use cl_chain::import::install::{Installer, Parts};
use cl_chain::node::STORE_DIR;
use cl_chain::persist::budget::{Budget, DiskBudget};
use cl_chain::persist::durable::{
    BaseFiles, BaseKind, Checkpoint, ElStatus, FileSet, ImportRecord, PayloadStatus, Step,
};
use cl_chain::verify::client::BlsOutcome;
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use cl_chain::verify::key_feeds::KeyFeeds;
use consensus_types::common::AttestationData;
use consensus_types::gloas::{self, Attestation, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::Root;
use consensus_types::{EthSpec, Minimal};
use el::{advanced, empty_child, full_child_at, root, sealed, Block, Data, Envelope, State};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use fork_choice::{is_payload_verified, DataAvailability};
use ipc::testkit::fixture::v1_link;
use network_config::{ChainConfig, Genesis};
use ssz::{BitVector, Decode, Encode, ProgressiveBitList};
use state_transition::accessors::{get_block_root, get_block_root_at_slot};
use state_transition::caches::CommitteeCache;
use state_transition::{state_root, SignatureSet};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant as WallInstant, SystemTime, UNIX_EPOCH};
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::tables::FC_SNAPSHOT;
use store_schema::txn::{self, Update};
use support::{clock_at, envelope_of, Answer, FakeVerify, QUEUE, VERIFY_TIMEOUT};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use testkit::anchor::load_anchor;
use tokio::runtime::Runtime;
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::transport::Endpoint;
use tree_hash::TreeHash;

const CHILD_DATA: &str = "CL_CHAIN_KILL9_DATA";
const CHILD_ITEMS: &str = "CL_CHAIN_KILL9_ITEMS";
/// `<steps> <park|go> <any|advance>`: the [`Point`] of the child.
const CHILD_POINT: &str = "CL_CHAIN_KILL9_POINT";
/// The start of each line of the child, so that no line of the test harness is one.
const SAYS: &str = "KILL9 ";

const SEED_VAR: &str = "CL_CHAIN_KILL9_SEED";

const KILLS: usize = 50;
const SEED: u64 = 0x1589;
/// The steps of one advance: the block, the state and the anchor are each written and synced, the dir is
/// synced and renamed, `CURRENT` is written, synced, renamed and swapped, and then the shorter
/// `import.log` is synced and renamed. Its write looks the same as the one of an append.
const ADVANCE_STEPS: u64 = 14;
/// How long one child can run.
const CHILD_LIMIT: Duration = Duration::from_secs(60);
/// The last slot of the chain, the last one of the first sync committee period.
const LAST_SLOT: u64 = 63;
/// How many slots the genesis is in the past: the chain is over at the wall clock. It is not years, as
/// fork choice ticks each slot at each start.
const AGE_SLOTS: u64 = 100;

// ---------------------------------------------------------------------------------------------
// The chain.

/// An anchor at slot 0, and a chain on it with one block and one envelope in each slot.
struct Chain {
    config: ChainConfig,
    anchor: Block,
    state: State,
    blocks: Vec<(Block, Envelope)>,
}

impl Chain {
    fn new(last_slot: u64) -> Self {
        let pinned = pinned_export().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let genesis = AnchorFiles::genesis(&pinned.export).unwrap();
        genesis.write(dir.path()).unwrap();
        let (mut state, mut anchor) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        let config = pinned.config;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        state.genesis_time = now.as_secs() - AGE_SLOTS * config.slot_duration_ms() / 1000;
        // The payload of the anchor is not the one the first block builds on, so nothing waits for it.
        let hash = el::hash(0xaa);
        assert_ne!(state.latest_block_hash, hash);
        let body = &mut anchor.message.body;
        body.signed_execution_payload_bid.message.block_hash = hash;
        state.latest_execution_payload_bid.block_hash = hash;
        state.latest_block_header.body_root = body.tree_hash_root();
        anchor.message.state_root = state_root(&mut state).unwrap();

        let mut blocks = Vec::new();
        let (mut parent, mut pre) = (anchor.clone(), state.clone());
        for slot in 1..=last_slot {
            let n = u8::try_from(slot).unwrap();
            let child = if slot == 1 {
                empty_child
            } else {
                full_child_at
            };
            let (mut block, _) = child(&config, &parent, &pre, slot, n);
            let votes = votes(&advanced(&pre, slot, &config));
            block.message.body.attestations.push(votes).unwrap();
            let (block, post) = sealed(&pre, block, &config);
            let envelope = envelope_of(&block, &post, &config);
            blocks.push((block.clone(), envelope));
            (parent, pre) = (block, post);
        }
        Self {
            config,
            anchor,
            state,
            blocks,
        }
    }

    /// The root of the block at `slot`.
    fn root_at(&self, slot: u64) -> Root {
        match usize::try_from(slot).unwrap() {
            0 => root(&self.anchor),
            slot => root(&self.blocks[slot - 1].0),
        }
    }

    /// Writes the items for a child: `<index>.ssz`, the block and then the envelope of each slot.
    fn write_items(&self, dir: &Path) {
        for (n, (block, envelope)) in self.blocks.iter().enumerate() {
            fs::write(item(dir, 2 * n), block.as_ssz_bytes()).unwrap();
            fs::write(item(dir, 2 * n + 1), envelope.as_ssz_bytes()).unwrap();
        }
    }

    /// A new datadir with the anchor in its file set. The first start writes the part in MDBX.
    fn datadir(&self) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let files = BaseFiles {
            block: &self.anchor.as_ssz_bytes(),
            state: &self.state.as_ssz_bytes(),
            envelope: None,
        };
        let anchor = Checkpoint {
            root: root(&self.anchor).0,
            epoch: 0,
        };
        let mut set = FileSet::open(dir.path()).unwrap().0;
        set.install_anchor(anchor, &files).unwrap();
        dir
    }
}

fn item(dir: &Path, index: usize) -> std::path::PathBuf {
    dir.join(format!("{index}.ssz"))
}

/// The vote of each validator of the slot before `state.slot`, for the chain of `state`.
fn votes(state: &State) -> Attestation<Minimal> {
    let slot = state.slot - 1;
    let epoch = Minimal::epoch_at_slot(slot);
    let cache = CommitteeCache::new(state, epoch).unwrap();
    let mut committee_bits = BitVector::new();
    let mut voters = 0;
    for index in 0..cache.committees_per_slot() {
        let bit = usize::try_from(index).unwrap();
        committee_bits.set(bit, true).unwrap();
        voters += cache.committee(slot, index).unwrap().len();
    }
    let mut aggregation_bits = ProgressiveBitList::with_capacity(voters);
    for voter in 0..voters {
        aggregation_bits.set(voter, true).unwrap();
    }
    let source = if epoch == Minimal::epoch_at_slot(state.slot) {
        &state.current_justified_checkpoint
    } else {
        &state.previous_justified_checkpoint
    };
    Attestation {
        aggregation_bits,
        data: AttestationData {
            slot,
            index: 0,
            beacon_block_root: get_block_root_at_slot(state, slot).unwrap(),
            source: source.clone(),
            target: gloas::Checkpoint {
                epoch,
                root: get_block_root(state, epoch).unwrap(),
            },
        },
        signature: [0x33; 96],
        committee_bits,
    }
}

// ---------------------------------------------------------------------------------------------
// A start of cl-chain.

struct AllValid;

impl DepositVerifier for AllValid {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        Box::pin(async move { vec![BlsOutcome::Valid; sets.len()] })
    }
}

impl NewPayload<Minimal> for AllValid {
    fn new_payload<'a>(
        &'a self,
        _: &'a ExecutionPayloadEnvelope<Minimal>,
        _: &'a ExecutionPayloadBid<Minimal>,
    ) -> NewPayloadFuture<'a> {
        Box::pin(async { ElVerdict::Valid })
    }
}

/// What a start found on the disk.
#[derive(Debug)]
struct Resumed {
    /// The index of the first item that the chain does not have.
    next: usize,
    slot: u64,
    root: Root,
    /// The base was a finalized block, not the anchor.
    finalized_base: bool,
    /// Fork choice came from a snapshot, not from the base.
    from_snapshot: bool,
}

/// A running cl-chain.
struct Node {
    sender: CoreSender<Minimal>,
    writer: JoinHandle<ChainCore<Minimal>>,
}

impl Node {
    /// Waits until nothing has the datadir open.
    fn stop(self) {
        drop(self.sender);
        drop(self.writer.join().unwrap());
    }
}

fn open_env(data: &Path) -> Arc<WriterEnv> {
    let options = WriterOptions {
        max_size: MIN_MAX_SIZE,
    };
    Arc::new(open_writer(&data.join(STORE_DIR), options).unwrap())
}

/// Starts cl-chain on `data` with the layout and the resume of node mode, and no peer. `hook` sees each
/// step of the file set, and `asked` each request for data. `found` gets what is on the disk before the
/// core writes: its first head can already move the base.
fn start(
    data: &Path,
    runtime: &Runtime,
    hook: impl Fn(Step, &str) -> bool + Send + Sync + 'static,
    asked: impl Fn(Root, u64) + Send + 'static,
    found: impl FnOnce(&Resumed),
) -> Result<(Resumed, Node), String> {
    let _entered = runtime.enter();
    let env = open_env(data);
    let (files, loaded) = FileSet::open_crashing(data, hook).map_err(|e| e.to_string())?;
    let base = loaded
        .base
        .as_ref()
        .expect("the parent installed an anchor");
    let finalized_base = base.kind == BaseKind::Finalized;
    let genesis_time = State::from_ssz_bytes(&base.state).unwrap().genesis_time;
    let config = pinned_export().unwrap().config;
    let (genesis_ms, slot_ms) = (genesis_time * 1000, config.slot_duration_ms());
    let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
    let parts = Parts {
        config,
        genesis: Genesis {
            genesis_time,
            genesis_validators_root: [0x42; 32],
        },
        env,
        deposits: Arc::new(AllValid),
        feeds: KeyFeeds::new(
            VerifyServiceClient::new(nowhere),
            v1_link(),
            watch::channel(false).1,
        ),
        runtime: runtime.handle().clone(),
        disk_budget: Arc::new(Budget::new(DiskBudget::default().caps())),
    };
    let handle = runtime.handle().clone();
    let mut started = None;
    let run = |core: ChainCore<Minimal>| -> std::io::Result<()> {
        let head = core.head();
        let full = is_payload_verified(core.fork_choice(), head.block_root);
        let next = match usize::try_from(head.slot).unwrap() {
            0 => 0,
            slot => 2 * slot - 1 + usize::from(full),
        };
        let resumed = Resumed {
            next,
            slot: head.slot,
            root: head.block_root,
            finalized_base,
            from_snapshot: core.restore_stats().snapshot_epoch.is_some(),
        };
        found(&resumed);
        // A slot start at or after the time of the restore, which used the system clock.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = u64::try_from(now.as_millis()).unwrap() - genesis_ms;
        let wall = genesis_ms + now.div_ceil(slot_ms) * slot_ms;
        let (publisher, _) = Publisher::new(ChainEvents::new(Minimal::slots_per_epoch()));
        let core = core
            .with_clock(clock_at(wall.into()))
            .with_verify_timeout(VERIFY_TIMEOUT)
            .with_payload_gate(PermitAll)
            .with_data_availability(Data(DataAvailability::Available))
            .with_engine(AllValid)
            .with_engine_timeout(el::ENGINE_TIMEOUT)
            .with_lost_envelopes(asked)
            .with_publisher(publisher)
            .map_err(std::io::Error::other)?;
        let (sender, queue) = queue(QUEUE);
        let writer = core.spawn(queue, FakeVerify::new(Answer::Valid), handle)?;
        started = Some((resumed, Node { sender, writer }));
        Ok(())
    };
    Installer::resume(parts, files, loaded, Arc::new(|| ()), run).map_err(|e| e.to_string())?;
    Ok(started.unwrap())
}

// ---------------------------------------------------------------------------------------------
// The child.

/// One write for a whole line, so a kill never cuts one.
fn say(line: &str) {
    let line = format!("\n{SAYS}{line}\n");
    let mut out = std::io::stdout().lock();
    out.write_all(line.as_bytes()).unwrap();
    out.flush().unwrap();
}

fn wait_for_the_kill() -> ! {
    loop {
        std::thread::park();
    }
}

/// Runs only in a child of [`run_killed`]. A normal run passes straight through.
#[test]
fn child_entry() {
    let var = |name| std::env::var(name).ok();
    let (Some(data), Some(items), Some(point)) =
        (var(CHILD_DATA), var(CHILD_ITEMS), var(CHILD_POINT))
    else {
        return;
    };
    let point: Vec<_> = point.split(' ').collect();
    let [steps, then, of] = point[..] else {
        panic!("not a point: {point:?}");
    };
    let steps: usize = steps.parse().unwrap();
    let (parks, in_advance) = (then == "park", of == "advance");
    let seen = AtomicUsize::new(0);
    let hook = move |step: Step, name: &str| {
        // An open syncs the directory, before the child says what it found.
        if step == Step::DirSynced {
            return false;
        }
        // A child writes only the records and the base. An append to the log is only `Written`.
        let advance = name != "import.log" || step != Step::Written;
        let name = name.split('-').next().unwrap_or_default();
        if (advance || !in_advance) && seen.fetch_add(1, Ordering::SeqCst) + 1 == steps {
            let of = if advance { "advance" } else { "log" };
            say(&format!("STEP {of} {step:?} {name}"));
            if parks {
                wait_for_the_kill();
            }
        }
        false
    };
    let runtime = Runtime::new().unwrap();
    let asked = |root, slot| say(&format!("ASKED {root} {slot}"));
    let found = |resumed: &Resumed| {
        let base = if resumed.finalized_base {
            "finalized"
        } else {
            "anchor"
        };
        let from = if resumed.from_snapshot {
            "snapshot"
        } else {
            "base"
        };
        let (next, slot, root) = (resumed.next, resumed.slot, hex::encode(resumed.root));
        say(&format!("RESUMED {next} {slot} {root} {base} {from}"));
    };
    let (resumed, node) = start(Path::new(&data), &runtime, hook, asked, found).unwrap();
    for index in resumed.next.. {
        let Ok(ssz) = fs::read(item(Path::new(&items), index)) else {
            break;
        };
        let reply = if index % 2 == 0 {
            node.sender.import(Block::from_ssz_bytes(&ssz).unwrap())
        } else {
            node.sender
                .envelope(Envelope::from_ssz_bytes(&ssz).unwrap())
        };
        let outcome = runtime.block_on(reply.unwrap()).unwrap().outcome;
        let done = match outcome {
            Outcome::Committed { .. } => index % 2 == 0,
            Outcome::PayloadVerified { .. } => index % 2 == 1,
            _ => false,
        };
        assert!(done, "item {index}: {outcome:?}");
        say(&format!("ACK {index}"));
    }
    say("DONE");
    wait_for_the_kill();
}

// ---------------------------------------------------------------------------------------------
// The parent.

/// Where a child is killed: at the `steps`-th step of the file set from its start on, only of the
/// advances of the restart base if `in_advance`.
#[derive(Clone, Copy, Debug)]
struct Point {
    steps: u64,
    parks: bool,
    in_advance: bool,
}

/// What a killed child said.
#[derive(Debug)]
struct Run {
    resumed: Resumed,
    /// The items that the chain has for sure: those of the start, and each acknowledged one.
    has: usize,
    /// The step of an advance of the restart base where it stopped and was killed.
    died_in_advance: Option<String>,
    /// Its requests for data.
    asked: Vec<String>,
}

/// Runs a child on `data`, and kills it at `point` or when it has no more items.
fn run_killed(data: &Path, items: &Path, point: Point) -> Run {
    let then = if point.parks { "park" } else { "go" };
    let of = if point.in_advance { "advance" } else { "any" };
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(CHILD_DATA, data)
        .env(CHILD_ITEMS, items)
        .env(CHILD_POINT, format!("{} {then} {of}", point.steps))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The end of the pipe comes if the child ends, so this never waits for a child that is gone.
    let (tell, lines) = mpsc::channel();
    let pipe = BufReader::new(child.stdout.take().unwrap());
    let reader = std::thread::spawn(move || {
        pipe.lines().for_each(|line| {
            let _ = tell.send(line.unwrap());
        });
    });
    let until = WallInstant::now() + CHILD_LIMIT;
    let mut said = Vec::new();
    loop {
        let line = match lines.recv_timeout(until.saturating_duration_since(WallInstant::now())) {
            Ok(line) => line,
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{point:?}: the child did not end within {CHILD_LIMIT:?}: {said:?}");
            }
        };
        let Some(line) = line.strip_prefix(SAYS) else {
            continue;
        };
        if line.starts_with("STEP") || line == "DONE" {
            // It is possibly gone already, after a panic.
            let _ = child.kill();
        }
        said.push(line.to_owned());
    }
    reader.join().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{point:?}: {status}, {said:?}");

    let resumed = said.iter().find_map(|line| line.strip_prefix("RESUMED "));
    let resumed = resumed.unwrap_or_else(|| panic!("{point:?}: no start: {said:?}"));
    let fields: Vec<_> = resumed.split(' ').collect();
    let [next, slot, head, base, from] = fields[..] else {
        panic!("{resumed}");
    };
    let resumed = Resumed {
        next: next.parse().unwrap(),
        slot: slot.parse().unwrap(),
        root: Root::from_slice(&hex::decode(head).unwrap()),
        finalized_base: base == "finalized",
        from_snapshot: from == "snapshot",
    };
    let acked = said.iter().filter_map(|line| line.strip_prefix("ACK "));
    let acked = acked.map(|index| index.parse::<usize>().unwrap() + 1).max();
    let step = said
        .iter()
        .find_map(|line| line.strip_prefix("STEP advance "));
    Run {
        has: acked.unwrap_or(resumed.next),
        resumed,
        died_in_advance: step.filter(|_| point.parks).map(str::to_owned),
        asked: said
            .into_iter()
            .filter(|l| l.starts_with("ASKED"))
            .collect(),
    }
}

/// SplitMix64, so that a seed gives the same points on each host.
struct Random(u64);

impl Random {
    fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % end
    }
}

/// Deletes the fork-choice snapshots of `data`, which nothing has open.
fn forget_snapshots(data: &Path) {
    let env = open_env(data);
    let txn = txn::begin(&env).unwrap();
    let table = txn.open_table(Some(FC_SNAPSHOT)).unwrap();
    let mut keys = Vec::new();
    for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
        keys.push(row.unwrap().0);
    }
    for key in keys {
        assert!(txn.del(&table, key, None).unwrap());
    }
    txn::commit(txn, Update::Carry).unwrap();
}

/// 50 kills at seeded points. Each start after one has every acknowledged import, at most the one more
/// that was under way, and it asks for nothing.
#[test]
fn random_points() {
    let begun = WallInstant::now();
    let chain = Chain::new(LAST_SLOT);
    let items = tempfile::tempdir().unwrap();
    chain.write_items(items.path());
    let all = 2 * chain.blocks.len();
    let built = begun.elapsed();

    let seed = std::env::var(SEED_VAR).map_or(SEED, |seed| seed.parse().unwrap());
    let mut random = Random(seed);
    // The steps of an advance that no kill reached yet, in a seeded order.
    let mut unreached: Vec<u64> = (1..=ADVANCE_STEPS).collect();
    for end in (2..=ADVANCE_STEPS).rev() {
        let (a, b) = (end - 1, random.below(end));
        unreached.swap(usize::try_from(a).unwrap(), usize::try_from(b).unwrap());
    }
    let mut data = chain.datadir();
    // What the chain in `data` has, and how often a child was killed in it.
    let (mut has, mut kills) = (0, 0);
    let (mut reached, mut on_finalized, mut without_snapshot) = (BTreeSet::new(), 0, 0);
    let mut checked = false;
    // The start after the last kill is checked too.
    while kills < KILLS || !checked {
        let in_advance = kills % 2 == 1;
        let steps = 1 + random.below(if in_advance { ADVANCE_STEPS } else { 16 });
        let point = Point {
            steps: unreached
                .last()
                .copied()
                .filter(|_| in_advance)
                .unwrap_or(steps),
            parks: in_advance || random.below(2) == 0,
            in_advance,
        };
        // A new datadir has no table yet.
        let forgets = random.below(3) == 0 && has > 0;
        if forgets {
            forget_snapshots(data.path());
        }
        // Before the child, so it is there if the child fails.
        println!("seed {seed}, kill {kills}, {point:?}, without snapshots: {forgets}");
        let run = run_killed(data.path(), items.path(), point);
        let what = format!("seed {seed}, kill {kills}, {point:?}: {run:?}");
        println!("{what}");
        assert!(!(forgets && run.resumed.from_snapshot), "{what}");
        assert!(
            (has..=has + 1).contains(&run.resumed.next),
            "{has} items were there. {what}"
        );
        assert_eq!(run.resumed.root, chain.root_at(run.resumed.slot), "{what}");
        assert_eq!(run.asked, Vec::<String>::new(), "{what}");
        on_finalized += usize::from(run.resumed.finalized_base);
        without_snapshot += usize::from(run.resumed.finalized_base && !run.resumed.from_snapshot);
        if let Some(step) = run.died_in_advance {
            unreached.retain(|left| !in_advance || *left != point.steps);
            reached.insert(step);
        }
        checked = kills == KILLS;
        if run.resumed.next == all {
            // The start after the kill at the end of the chain. The next one has a new datadir.
            (data, has) = (chain.datadir(), 0);
            continue;
        }
        has = run.has;
        kills += usize::from(!checked);
    }
    assert_eq!(unreached, Vec::<u64>::new(), "seed {seed}: {reached:?}");
    assert_eq!(reached.len() as u64, ADVANCE_STEPS, "{reached:?}");
    assert!(without_snapshot > 0, "no start from the state of the base");
    println!(
        "seed {seed}: {kills} kills, {on_finalized} starts on a finalized base, {without_snapshot} of \
         them without a snapshot: {:?}, and {built:?} of it for the chain",
        begun.elapsed()
    );
}

/// The log names a stored block that does not lead to the anchor of the operator: no start. With the
/// block between them in the store and in the log, the same datadir starts.
#[test]
fn ws_ancestry_broken_refuses() {
    let chain = Chain::new(2);
    let data = chain.datadir();
    let runtime = Runtime::new().unwrap();
    let resume = || {
        let started = start(data.path(), &runtime, |_, _| false, |_, _| (), |_| ());
        started.map(|(found, node)| {
            node.stop();
            found
        })
    };
    let found = resume().unwrap();
    assert_eq!((found.next, found.root), (0, chain.root_at(0)));

    let import = |slot: u64| {
        let (block, _) = &chain.blocks[usize::try_from(slot).unwrap() - 1];
        let env = open_env(data.path());
        let txn = txn::begin(&env).unwrap();
        let schedule = chain.config.fork_schedule();
        store_schema::blocks::put::<Minimal>(&txn, schedule, &block.as_ssz_bytes()).unwrap();
        txn::commit(txn, Update::Carry).unwrap();
        ImportRecord {
            root: root(block).0,
            slot,
            payload_status: PayloadStatus::Full,
            el_status: ElStatus::Valid,
        }
    };
    let log = |records: &[ImportRecord]| {
        let _ = fs::remove_file(data.path().join("durable/import.log"));
        let mut files = FileSet::open(data.path()).unwrap().0;
        for record in records {
            files.record_import(record).unwrap();
        }
    };
    let second = import(2);
    log(&[second]);
    let why = resume().expect_err("a chain that the operator did not name");
    let (from, operator) = (chain.root_at(1), chain.root_at(0));
    let want = format!("block {from} does not lead to the operator anchor {operator}");
    assert!(why.contains(&want), "{why}");

    log(&[import(1), second]);
    let found = resume().unwrap();
    assert_eq!((found.next, found.root), (4, chain.root_at(2)));
}
