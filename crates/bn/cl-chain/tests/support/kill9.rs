//! A cl-chain in a child process that a test kills with SIGKILL, on the datadir layout of node mode.
//!
//! [`run_killed`] starts the test binary again for the test `child_entry`, which must call [`child`].
//! The child resumes the datadir, imports the items of a [`Chain`] in order, and says each
//! acknowledgement on stdout. The chain has any preset; the pinned one is minimal. Included by the test
//! files that need it (`#[path]`), next to `support` and `el`.

use crate::el::{self, advanced, child_of, root, sealed, Data};
use crate::support::{
    clock_at, envelope_of, export_block, Answer, FakeVerify, QUEUE, VERIFY_TIMEOUT,
};
use cl_chain::core::publish::Publisher;
use cl_chain::core::{queue, ChainCore, CoreSender, Outcome};
use cl_chain::engine::client::{NewPayload, NewPayloadFuture};
use cl_chain::engine::verdict::ElVerdict;
use cl_chain::events::ChainEvents;
use cl_chain::import::block::PermitAll;
use cl_chain::import::install::{Installer, Parts};
use cl_chain::node::STORE_DIR;
use cl_chain::persist::budget::{Budget, DiskBudget};
use cl_chain::persist::durable::{BaseFiles, BaseKind, Checkpoint, FileSet, Step};
use cl_chain::verify::client::BlsOutcome;
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use cl_chain::verify::key_feeds::KeyFeeds;
use consensus_types::common::AttestationData;
use consensus_types::gloas::{
    self, Attestation, BeaconState, ExecutionPayloadBid, ExecutionPayloadEnvelope,
    SignedBeaconBlock, SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::Root;
use consensus_types::{EthSpec, Minimal};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use fork_choice::{is_payload_verified, DataAvailability};
use ipc::testkit::fixture::v1_link;
use network_config::{ChainConfig, Genesis};
use ssz::{BitVector, Decode, Encode, ProgressiveBitList};
use state_transition::accessors::{get_block_root, get_block_root_at_slot};
use state_transition::caches::CommitteeCache;
use state_transition::{state_root, Preset, SignatureSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant as WallInstant};
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use testkit::anchor::load_anchor;
use tokio::runtime::{Handle, Runtime};
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::transport::Endpoint;
use tree_hash::TreeHash;

const CHILD_DATA: &str = "CL_CHAIN_KILL9_DATA";
const CHILD_ITEMS: &str = "CL_CHAIN_KILL9_ITEMS";
/// `<steps> <park|go> <any|advance> <now|base>`: the [`Point`] of the child.
const CHILD_POINT: &str = "CL_CHAIN_KILL9_POINT";
/// The slot of the clock of the child.
const CHILD_SLOT: &str = "CL_CHAIN_KILL9_SLOT";
/// The start of each line of the child, so that no line of the test harness is one.
const SAYS: &str = "KILL9 ";
/// How long one child can run.
const CHILD_LIMIT: Duration = Duration::from_secs(60);
/// How long a child waits for a restart base that it must write. Below [`CHILD_LIMIT`], so the child
/// says what it waited for.
const BASE_LIMIT: Duration = Duration::from_secs(40);

// ---------------------------------------------------------------------------------------------
// The chain.

/// The name in the items dir of the slot of each block, one in a line.
const SLOTS: &str = "slots";

/// An anchor, and a chain on it with a block and its envelope in some slots.
pub struct Chain<E: Preset = Minimal> {
    pub config: ChainConfig,
    anchor: SignedBeaconBlock<E>,
    pub state: BeaconState<E>,
    pub blocks: Vec<(SignedBeaconBlock<E>, SignedExecutionPayloadEnvelope<E>)>,
}

/// The config of the pinned export.
pub fn pinned_config() -> ChainConfig {
    pinned_export().unwrap().config
}

impl Chain {
    /// The chain on the genesis of the pinned export, with a block in each slot up to `last_slot`.
    pub fn new(last_slot: u64) -> Self {
        let pinned = pinned_export().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let genesis = AnchorFiles::genesis(&pinned.export).unwrap();
        genesis.write(dir.path()).unwrap();
        let (mut state, mut anchor) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        // The payload of the anchor is not the one the first block builds on, so nothing waits for it.
        let hash = el::hash(0xaa);
        assert_ne!(state.latest_block_hash, hash);
        let body = &mut anchor.message.body;
        body.signed_execution_payload_bid.message.block_hash = hash;
        state.latest_execution_payload_bid.block_hash = hash;
        state.latest_block_header.body_root = body.tree_hash_root();
        anchor.message.state_root = state_root(&mut state).unwrap();
        Self::on(
            pinned.config,
            anchor,
            state,
            &export_block(2),
            1..=last_slot,
            last_slot,
        )
    }
}

impl<E: Preset> Chain<E> {
    /// The chain on `anchor`, whose post-state is `state`, with a copy of `template` in each one of
    /// `slots`. Each block up to the slot `voted_to` has the votes of the slot before it. The first block
    /// builds on the EMPTY node of the anchor, and each later one on the FULL node of its parent.
    pub fn on(
        config: ChainConfig,
        anchor: SignedBeaconBlock<E>,
        state: BeaconState<E>,
        template: &SignedBeaconBlock<E>,
        slots: impl IntoIterator<Item = u64>,
        voted_to: u64,
    ) -> Self {
        let mut blocks = Vec::new();
        let (mut parent, mut pre) = (anchor.clone(), state.clone());
        for (n, slot) in (1..).zip(slots) {
            let parent_hash = if n == 1 {
                pre.latest_block_hash
            } else {
                pre.latest_execution_payload_bid.block_hash
            };
            let block = template.clone();
            let mut block = child_of(&config, block, &parent, &pre, slot, n, parent_hash);
            if slot <= voted_to {
                let votes = votes(&advanced(&pre, slot, &config));
                block.message.body.attestations.push(votes).unwrap();
            }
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

    /// The slot of each block after the anchor.
    pub fn slots(&self) -> Vec<u64> {
        self.blocks.iter().map(|(b, _)| b.message.slot).collect()
    }

    /// The root of the block at `slot`.
    pub fn root_at(&self, slot: u64) -> Root {
        std::iter::once(&self.anchor)
            .chain(self.blocks.iter().map(|(block, _)| block))
            .find(|block| block.message.slot == slot)
            .map(root)
            .unwrap_or_else(|| panic!("no block at slot {slot}"))
    }

    /// Writes the items for a child up to `last_slot`: `<index>.ssz`, the block and then the envelope of
    /// each slot that has a block.
    pub fn write_items(&self, dir: &Path, last_slot: u64) {
        let mut slots = String::new();
        for (n, (block, envelope)) in self.blocks.iter().enumerate() {
            let slot = block.message.slot;
            if slot > last_slot {
                break;
            }
            slots += &format!("{slot}\n");
            fs::write(item(dir, 2 * n), block.as_ssz_bytes()).unwrap();
            fs::write(item(dir, 2 * n + 1), envelope.as_ssz_bytes()).unwrap();
        }
        fs::write(dir.join(SLOTS), slots).unwrap();
    }

    /// A new datadir with the anchor in its file set. The first start writes the part in MDBX.
    pub fn datadir(&self) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let files = BaseFiles {
            block: &self.anchor.as_ssz_bytes(),
            state: &self.state.as_ssz_bytes(),
            envelope: None,
        };
        let anchor = Checkpoint {
            root: root(&self.anchor).0,
            epoch: E::epoch_at_slot(self.anchor.message.slot),
        };
        let mut set = FileSet::open(dir.path()).unwrap().0;
        set.install_anchor(anchor, &files).unwrap();
        dir
    }

    /// A start on a datadir of this chain, with its clock at the start of `wall_slot`.
    pub fn setup(&self, wall_slot: u64) -> Setup {
        Setup {
            config: self.config.clone(),
            slots: self.slots(),
            wall_slot,
        }
    }
}

fn item(dir: &Path, index: usize) -> std::path::PathBuf {
    dir.join(format!("{index}.ssz"))
}

/// The vote of each validator of the slot before `state.slot`, for the chain of `state`.
fn votes<E: Preset>(state: &BeaconState<E>) -> Attestation<E> {
    let slot = state.slot - 1;
    let epoch = E::epoch_at_slot(slot);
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
    let source = if epoch == E::epoch_at_slot(state.slot) {
        &state.current_justified_checkpoint
    } else {
        &state.previous_justified_checkpoint
    };
    Attestation {
        aggregation_bits,
        data: AttestationData {
            slot,
            // A vote in an empty slot is for the FULL node of the last block.
            index: u64::from(state.latest_block_header.slot < slot),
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

impl<E: EthSpec> NewPayload<E> for AllValid {
    fn new_payload<'a>(
        &'a self,
        _: &'a ExecutionPayloadEnvelope<E>,
        _: &'a ExecutionPayloadBid<E>,
    ) -> NewPayloadFuture<'a> {
        Box::pin(async { ElVerdict::Valid })
    }
}

/// What a start works with, next to its datadir.
pub struct Setup {
    config: ChainConfig,
    /// The slot of each block of the chain after the anchor.
    slots: Vec<u64>,
    wall_slot: u64,
}

/// What a start found on the disk.
#[derive(Debug)]
pub struct Resumed {
    /// The index of the first item that the chain does not have.
    pub next: usize,
    pub slot: u64,
    pub root: Root,
    /// The base was a finalized block, not the anchor.
    pub finalized_base: bool,
    /// The epoch of the snapshot that fork choice came from. `None` if it came from the base.
    pub snapshot_epoch: Option<u64>,
    /// The slot of the newest block of that snapshot, or the slot of the base.
    pub snapshot_slot: u64,
    /// The slot of the last replayed block. `snapshot_slot` if there was none.
    pub replayed_to_slot: u64,
    /// States that the restore rebuilt because they had no row.
    pub rebuilt_states: u64,
    /// Transitions that those rebuilds ran.
    pub rebuilt_transitions: u64,
}

impl Resumed {
    /// The slots that the start replayed, with those that have no block.
    pub fn span(&self) -> u64 {
        self.replayed_to_slot - self.snapshot_slot
    }
}

/// A running cl-chain.
pub struct Node<E: Preset = Minimal> {
    pub sender: CoreSender<E>,
    writer: JoinHandle<ChainCore<E>>,
}

impl<E: Preset> Node<E> {
    /// Runs `core` on a thread of its own.
    pub fn spawn(core: ChainCore<E>, runtime: &Handle) -> std::io::Result<Self> {
        let (sender, queue) = queue(QUEUE);
        let writer = core.spawn(queue, FakeVerify::new(Answer::Valid), runtime.clone())?;
        Ok(Self { sender, writer })
    }

    /// Stops the thread. Once the core is dropped, nothing has the datadir open.
    pub fn stop(self) -> ChainCore<E> {
        drop(self.sender);
        self.writer.join().unwrap()
    }
}

pub fn open_env(data: &Path) -> Arc<WriterEnv> {
    let options = WriterOptions {
        max_size: MIN_MAX_SIZE,
    };
    Arc::new(open_writer(&data.join(STORE_DIR), options).unwrap())
}

/// Starts cl-chain on `data` with the layout and the resume of node mode, and no peer. `hook` sees each
/// step of the file set, and `asked` each request for data. `found` gets what is on the disk before the
/// core writes: its first head can already move the base. `arm` has the last word on the core.
///
/// The clock stands at the start of the wall slot of `setup`, for the restore too. So no result depends on the time
/// that a start, a kill or the host takes.
pub fn start<E: Preset>(
    data: &Path,
    runtime: &Runtime,
    setup: Setup,
    hook: impl Fn(Step, &str) -> bool + Send + Sync + 'static,
    asked: impl Fn(Root, u64) + Send + 'static,
    found: impl FnOnce(&Resumed),
    arm: impl FnOnce(ChainCore<E>) -> ChainCore<E>,
) -> Result<(Resumed, Node<E>), String> {
    let Setup {
        config,
        slots,
        wall_slot,
    } = setup;
    let _entered = runtime.enter();
    let env = open_env(data);
    let (files, loaded) = FileSet::open_crashing(data, hook).map_err(|e| e.to_string())?;
    let base = loaded
        .base
        .as_ref()
        .expect("the parent installed an anchor");
    let finalized_base = base.kind == BaseKind::Finalized;
    let state = BeaconState::<E>::from_ssz_bytes(&base.state).unwrap();
    let (genesis_time, base_slot) = (state.genesis_time, state.slot);
    let clock = clock_at((genesis_time * 1000 + wall_slot * config.slot_duration_ms()).into());
    let nowhere = Endpoint::from_static("http://[::1]:1").connect_lazy();
    let parts = Parts {
        config,
        genesis: Genesis {
            genesis_time,
            genesis_validators_root: state.genesis_validators_root.0,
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
    let run = |core: ChainCore<E>| -> std::io::Result<()> {
        let head = core.head();
        let full = is_payload_verified(core.fork_choice(), head.block_root);
        let next = match slots.partition_point(|slot| *slot <= head.slot) {
            0 => 0,
            blocks => 2 * blocks - 1 + usize::from(full),
        };
        let stats = core.restore_stats();
        let snapshot_slot = stats.snapshot_slot.unwrap_or(base_slot);
        let resumed = Resumed {
            next,
            slot: head.slot,
            root: head.block_root,
            finalized_base,
            snapshot_epoch: stats.snapshot_epoch,
            snapshot_slot,
            replayed_to_slot: stats.replayed_to_slot.unwrap_or(snapshot_slot),
            rebuilt_states: stats.rebuilt_states,
            rebuilt_transitions: stats.rebuilt_transitions,
        };
        found(&resumed);
        let (publisher, _) = Publisher::new(ChainEvents::new(E::slots_per_epoch()));
        let core = core
            .with_verify_timeout(VERIFY_TIMEOUT)
            .with_payload_gate(PermitAll)
            .with_data_availability(Data(DataAvailability::Available))
            .with_engine(AllValid)
            .with_engine_timeout(el::ENGINE_TIMEOUT)
            .with_lost_envelopes(asked)
            .with_publisher(publisher)
            .map_err(std::io::Error::other)?;
        started = Some((resumed, Node::spawn(arm(core), &handle)?));
        Ok(())
    };
    let progress = Arc::new(|| ());
    Installer::resume_at(parts, files, loaded, progress, clock, run).map_err(|e| e.to_string())?;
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

/// The body of the test `child_entry`, which each test binary with [`run_killed`] must have. It runs
/// only in a child, on the network of `config`. A normal run passes straight through.
pub fn child<E: Preset>(config: ChainConfig) {
    let var = |name| std::env::var(name).ok();
    let (Some(data), Some(items), Some(point)) =
        (var(CHILD_DATA), var(CHILD_ITEMS), var(CHILD_POINT))
    else {
        return;
    };
    let slots = fs::read_to_string(Path::new(&items).join(SLOTS)).unwrap();
    let slots: Vec<u64> = slots.lines().map(|slot| slot.parse().unwrap()).collect();
    let wall_slot: u64 = var(CHILD_SLOT).unwrap().parse().unwrap();
    let end = 2 * slots.partition_point(|slot| *slot <= wall_slot);
    let setup = Setup {
        config,
        slots,
        wall_slot,
    };
    let point: Vec<_> = point.split(' ').collect();
    let [steps, then, of, at_the_end] = point[..] else {
        panic!("not a point: {point:?}");
    };
    let steps: usize = steps.parse().unwrap();
    let (parks, in_advance) = (then == "park", of == "advance");
    let seen = AtomicUsize::new(0);
    let (swapped, base) = mpsc::channel();
    let hook = move |step: Step, name: &str| {
        // An open syncs the directory, before the child says what it found.
        if step == Step::DirSynced {
            return false;
        }
        if step == Step::Swapped {
            let _ = swapped.send(());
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
        let epoch = resumed.snapshot_epoch;
        let epoch = epoch.map_or_else(|| "none".to_owned(), |epoch| epoch.to_string());
        let (next, slot, root) = (resumed.next, resumed.slot, hex::encode(resumed.root));
        let (from, to) = (resumed.snapshot_slot, resumed.replayed_to_slot);
        say(&format!(
            "RESUMED {next} {slot} {root} {base} {epoch} {from} {to} {} {}",
            resumed.rebuilt_states, resumed.rebuilt_transitions
        ));
    };
    let (resumed, node) = start::<E>(
        Path::new(&data),
        &runtime,
        setup,
        hook,
        asked,
        found,
        |core| core,
    )
    .unwrap();
    // `next` comes from the head, so it is wrong for a head that is not the last block on the disk.
    assert_eq!(
        resumed.slot, resumed.replayed_to_slot,
        "the head is not the last block: {resumed:?}"
    );
    for index in resumed.next..end {
        let ssz = fs::read(item(Path::new(&items), index)).unwrap();
        let reply = if index % 2 == 0 {
            let block = SignedBeaconBlock::from_ssz_bytes(&ssz).unwrap();
            node.sender.import(block)
        } else {
            let envelope = SignedExecutionPayloadEnvelope::from_ssz_bytes(&ssz).unwrap();
            node.sender.envelope(envelope)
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
    if at_the_end == "base" && !resumed.finalized_base {
        let swapped = base.recv_timeout(BASE_LIMIT);
        swapped.expect("no finalized block became the restart base");
    }
    say("DONE");
    wait_for_the_kill();
}

// ---------------------------------------------------------------------------------------------
// The parent.

/// Where a child is killed: at the `steps`-th step of the file set from its start on, only of the
/// advances of the restart base if `in_advance`.
#[derive(Clone, Copy, Debug)]
pub struct Point {
    pub steps: u64,
    pub parks: bool,
    pub in_advance: bool,
    /// The kill after the last item waits until a finalized block is the restart base.
    pub awaits_base: bool,
}

impl Point {
    /// After the last item.
    pub const AT_THE_END: Self = Self {
        steps: u64::MAX,
        parks: false,
        in_advance: false,
        awaits_base: false,
    };
}

/// The seed of the points of a test: `CL_CHAIN_KILL9_SEED`, or `default`.
pub fn seed(default: u64) -> u64 {
    std::env::var("CL_CHAIN_KILL9_SEED").map_or(default, |seed| seed.parse().unwrap())
}

/// What a killed child said.
#[derive(Debug)]
pub struct Run {
    pub resumed: Resumed,
    /// The items that the chain has for sure: those of the start, and each acknowledged one.
    pub has: usize,
    /// It was killed at a step of the file set, not after its last item.
    pub at_a_step: bool,
    /// The step of an advance of the restart base where it stopped and was killed.
    pub died_in_advance: Option<String>,
    /// Its requests for data.
    pub asked: Vec<String>,
}

/// Runs a child on `data` with its clock at `wall_slot`. It imports the items of the slots up to that
/// one. Kills it at `point`, or after its last item.
pub fn run_killed(data: &Path, items: &Path, wall_slot: u64, point: Point) -> Run {
    let then = if point.parks { "park" } else { "go" };
    let of = if point.in_advance { "advance" } else { "any" };
    let at_the_end = if point.awaits_base { "base" } else { "now" };
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(CHILD_DATA, data)
        .env(CHILD_ITEMS, items)
        .env(CHILD_SLOT, wall_slot.to_string())
        .env(
            CHILD_POINT,
            format!("{} {then} {of} {at_the_end}", point.steps),
        )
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
    let [next, slot, head, base, epoch, from, to, rebuilt, transitions] = fields[..] else {
        panic!("{resumed}");
    };
    let resumed = Resumed {
        next: next.parse().unwrap(),
        slot: slot.parse().unwrap(),
        root: Root::from_slice(&hex::decode(head).unwrap()),
        finalized_base: base == "finalized",
        snapshot_epoch: (epoch != "none").then(|| epoch.parse().unwrap()),
        snapshot_slot: from.parse().unwrap(),
        replayed_to_slot: to.parse().unwrap(),
        rebuilt_states: rebuilt.parse().unwrap(),
        rebuilt_transitions: transitions.parse().unwrap(),
    };
    let acked = said.iter().filter_map(|line| line.strip_prefix("ACK "));
    let acked = acked.map(|index| index.parse::<usize>().unwrap() + 1).max();
    let step = said
        .iter()
        .find_map(|line| line.strip_prefix("STEP advance "));
    Run {
        has: acked.unwrap_or(resumed.next),
        resumed,
        at_a_step: said.iter().any(|line| line.starts_with("STEP")),
        died_in_advance: step.filter(|_| point.parks).map(str::to_owned),
        asked: said
            .into_iter()
            .filter(|l| l.starts_with("ASKED"))
            .collect(),
    }
}
