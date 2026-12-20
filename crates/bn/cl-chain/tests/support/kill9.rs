//! A cl-chain in a child process that a test kills with SIGKILL, on the datadir layout of node mode.
//!
//! [`run_killed`] starts the test binary again for the test `child_entry`, which must call [`child`].
//! The child resumes the datadir, imports the items of a [`Chain`] in order, and says each
//! acknowledgement on stdout. Included by the test files that need it (`#[path]`), next to `support`
//! and `el`.

use crate::el::{self, advanced, empty_child, full_child_at, root, sealed};
use crate::el::{Block, Data, Envelope, State};
use crate::support::{clock_at, envelope_of, Answer, FakeVerify, QUEUE, VERIFY_TIMEOUT};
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
use consensus_types::gloas::{self, Attestation, ExecutionPayloadBid, ExecutionPayloadEnvelope};
use consensus_types::primitives::Root;
use consensus_types::{EthSpec, Minimal};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use fork_choice::{is_payload_verified, DataAvailability};
use ipc::testkit::fixture::v1_link;
use network_config::{ChainConfig, Genesis};
use ssz::{BitVector, Decode, Encode, ProgressiveBitList};
use state_transition::accessors::{get_block_root, get_block_root_at_slot};
use state_transition::caches::CommitteeCache;
use state_transition::{state_root, SignatureSet};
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
/// `<steps> <park|go> <any|advance>`: the [`Point`] of the child.
const CHILD_POINT: &str = "CL_CHAIN_KILL9_POINT";
/// The slot of the clock of the child.
const CHILD_SLOT: &str = "CL_CHAIN_KILL9_SLOT";
/// The start of each line of the child, so that no line of the test harness is one.
const SAYS: &str = "KILL9 ";
/// How long one child can run.
const CHILD_LIMIT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------------------------
// The chain.

/// An anchor at slot 0, and a chain on it with one block and one envelope in each slot.
pub struct Chain {
    pub config: ChainConfig,
    anchor: Block,
    pub state: State,
    pub blocks: Vec<(Block, Envelope)>,
}

impl Chain {
    pub fn new(last_slot: u64) -> Self {
        let pinned = pinned_export().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let genesis = AnchorFiles::genesis(&pinned.export).unwrap();
        genesis.write(dir.path()).unwrap();
        let (mut state, mut anchor) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        let config = pinned.config;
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
    pub fn root_at(&self, slot: u64) -> Root {
        match usize::try_from(slot).unwrap() {
            0 => root(&self.anchor),
            slot => root(&self.blocks[slot - 1].0),
        }
    }

    /// Writes the items for a child up to `last_slot`: `<index>.ssz`, the block and then the envelope of
    /// each slot.
    pub fn write_items(&self, dir: &Path, last_slot: u64) {
        let slots = usize::try_from(last_slot).unwrap();
        for (n, (block, envelope)) in self.blocks[..slots].iter().enumerate() {
            fs::write(item(dir, 2 * n), block.as_ssz_bytes()).unwrap();
            fs::write(item(dir, 2 * n + 1), envelope.as_ssz_bytes()).unwrap();
        }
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
pub struct Resumed {
    /// The index of the first item that the chain does not have.
    pub next: usize,
    pub slot: u64,
    pub root: Root,
    /// The base was a finalized block, not the anchor.
    pub finalized_base: bool,
    /// Fork choice came from a snapshot, not from the base.
    pub from_snapshot: bool,
}

/// A running cl-chain.
pub struct Node {
    pub sender: CoreSender<Minimal>,
    writer: JoinHandle<ChainCore<Minimal>>,
}

impl Node {
    /// Runs `core` on a thread of its own.
    pub fn spawn(core: ChainCore<Minimal>, runtime: &Handle) -> std::io::Result<Self> {
        let (sender, queue) = queue(QUEUE);
        let writer = core.spawn(queue, FakeVerify::new(Answer::Valid), runtime.clone())?;
        Ok(Self { sender, writer })
    }

    /// Stops the thread. Once the core is dropped, nothing has the datadir open.
    pub fn stop(self) -> ChainCore<Minimal> {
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
/// The clock stands at the start of `wall_slot`, for the restore too. So no result depends on the time
/// that a start, a kill or the host takes.
pub fn start(
    data: &Path,
    runtime: &Runtime,
    wall_slot: u64,
    hook: impl Fn(Step, &str) -> bool + Send + Sync + 'static,
    asked: impl Fn(Root, u64) + Send + 'static,
    found: impl FnOnce(&Resumed),
    arm: impl FnOnce(ChainCore<Minimal>) -> ChainCore<Minimal>,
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
    let clock = clock_at((genesis_time * 1000 + wall_slot * config.slot_duration_ms()).into());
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
        let (publisher, _) = Publisher::new(ChainEvents::new(Minimal::slots_per_epoch()));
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
/// only in a child. A normal run passes straight through.
pub fn child() {
    let var = |name| std::env::var(name).ok();
    let (Some(data), Some(items), Some(point)) =
        (var(CHILD_DATA), var(CHILD_ITEMS), var(CHILD_POINT))
    else {
        return;
    };
    let wall_slot = var(CHILD_SLOT).unwrap().parse().unwrap();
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
    let (resumed, node) = start(
        Path::new(&data),
        &runtime,
        wall_slot,
        hook,
        asked,
        found,
        |core| core,
    )
    .unwrap();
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
pub struct Point {
    pub steps: u64,
    pub parks: bool,
    pub in_advance: bool,
}

/// What a killed child said.
#[derive(Debug)]
pub struct Run {
    pub resumed: Resumed,
    /// The items that the chain has for sure: those of the start, and each acknowledged one.
    pub has: usize,
    /// The step of an advance of the restart base where it stopped and was killed.
    pub died_in_advance: Option<String>,
    /// Its requests for data.
    pub asked: Vec<String>,
}

/// Runs a child on `data` with its clock at `wall_slot`. Kills it at `point`, or after its last item.
pub fn run_killed(data: &Path, items: &Path, wall_slot: u64, point: Point) -> Run {
    let then = if point.parks { "park" } else { "go" };
    let of = if point.in_advance { "advance" } else { "any" };
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(CHILD_DATA, data)
        .env(CHILD_ITEMS, items)
        .env(CHILD_SLOT, wall_slot.to_string())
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
