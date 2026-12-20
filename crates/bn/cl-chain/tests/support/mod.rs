//! The fixture of the chain core tests.
//!
//! Each test installs the genesis anchor of the pinned minimal Gloas export. The anchor comes
//! from a temporary directory in the `anchor-fetch` layout, through
//! `testkit::anchor::load_anchor`. The block to import is the slot 1 block of the same export.
//! A fake cl-verify behind `BlsVerifier` gives the VerifyBls verdicts.

use cl_chain::core::{queue, ChainCore, CoreSender, Head, Outcome};
use cl_chain::engine::fcu::PayloadStatus;
use cl_chain::import::block::PermitAll;
use cl_chain::import::store::ImportStore;
use cl_chain::verify::client::{BlsOutcome, BlsVerifier, UnixClock};
use consensus_types::gloas::{
    BeaconState, ExecutionPayload, ExecutionPayloadEnvelope, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{Bytes32, Domain, Root, U256};
use consensus_types::signing::{compute_signing_root, DOMAIN_BEACON_PROPOSER};
use consensus_types::{EthSpec, Minimal};
use ethswarm_proto::verify::{BlsSet, KeyNamespace, Signer};
use network_config::ChainConfig;
use ssz::Decode;
use ssz_types::{FixedVector, ProgressiveVariableList, VariableList};
use state_transition::accessors::get_domain;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::Duration;
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use testkit::anchor::load_anchor;
use tokio::runtime::Handle;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;
use tree_hash::TreeHash;

/// Room in each queue of the core.
pub const QUEUE: usize = 4;
/// The VerifyBls deadline of the core in these tests.
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(4);

/// What the fake cl-verify answers.
#[derive(Clone, Copy, Debug)]
pub enum Answer {
    /// `VERIFY_STATUS_VALID` for each set.
    Valid,
    /// `VERIFY_STATUS_INVALID`.
    Invalid,
    /// No answer.
    Never,
    /// `VERIFY_STATUS_VALID`, but only after two deadlines.
    Late,
    /// `VERIFY_STATUS_VALID` after this wait, for each call.
    ValidAfter(Duration),
    /// `VERIFY_STATUS_VALID` at the deadline of the call, not before.
    AtDeadline,
    /// `VERIFY_STATUS_VALID` once the test notifies [`FakeVerify::go`].
    Held,
}

/// One call to the fake cl-verify: when it came, and its deadline.
#[derive(Clone, Copy, Debug)]
pub struct Called {
    /// The time of the call.
    pub at: Instant,
    /// The deadline of the call.
    pub deadline: Instant,
}

/// A fake cl-verify. It answers each call and keeps the sets and the deadline of each call.
pub struct FakeVerify {
    /// The answer to each call in order. The last answer is also the answer to each later call.
    answers: Vec<Answer>,
    calls: Mutex<Vec<Vec<BlsSet>>>,
    called: Mutex<Vec<Called>>,
    /// The number of calls, and how many of them are out.
    count: watch::Sender<(usize, usize)>,
    /// Ends one [`Answer::Held`].
    pub go: Notify,
}

impl FakeVerify {
    /// A fake that gives `answer` to each call.
    pub fn new(answer: Answer) -> Arc<Self> {
        Self::answers(vec![answer])
    }

    /// A fake that gives `answers` to its calls in order, and the last one to each later call.
    pub fn answers(answers: Vec<Answer>) -> Arc<Self> {
        assert!(!answers.is_empty(), "the fake needs an answer");
        Arc::new(Self {
            answers,
            calls: Mutex::default(),
            called: Mutex::default(),
            count: watch::channel((0, 0)).0,
            go: Notify::new(),
        })
    }

    /// Waits for call `calls`.
    pub async fn has_calls(&self, calls: usize) {
        let mut count = self.count.subscribe();
        let count = count.wait_for(|(made, _)| *made >= calls).await;
        count.expect("the fake has the sender");
    }

    /// How many calls are out: not answered and not dropped.
    pub fn calls_out(&self) -> usize {
        self.count.borrow().1
    }

    /// The sets of each call.
    pub fn calls(&self) -> Vec<Vec<BlsSet>> {
        self.calls.lock().unwrap().clone()
    }

    /// The time and the deadline of each call.
    pub fn called(&self) -> Vec<Called> {
        self.called.lock().unwrap().clone()
    }
}

/// A call that is out, until its drop.
struct CallOut<'a>(&'a watch::Sender<(usize, usize)>);

impl Drop for CallOut<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|(_, out)| *out -= 1);
    }
}

impl BlsVerifier for FakeVerify {
    async fn verify_sets(&self, sets: Vec<BlsSet>, deadline: Instant) -> BlsOutcome {
        let call = {
            let mut called = self.called.lock().unwrap();
            called.push(Called {
                at: Instant::now(),
                deadline,
            });
            called.len() - 1
        };
        self.calls.lock().unwrap().push(sets);
        self.count.send_modify(|(made, out)| {
            *made += 1;
            *out += 1;
        });
        let _out = CallOut(&self.count);
        match self.answers[call.min(self.answers.len() - 1)] {
            Answer::Valid => BlsOutcome::Valid,
            Answer::Invalid => BlsOutcome::Invalid,
            Answer::Never => std::future::pending().await,
            Answer::Late => {
                tokio::time::sleep(VERIFY_TIMEOUT * 2).await;
                BlsOutcome::Valid
            }
            Answer::ValidAfter(wait) => {
                tokio::time::sleep(wait).await;
                BlsOutcome::Valid
            }
            Answer::AtDeadline => {
                tokio::time::sleep_until(deadline).await;
                BlsOutcome::Valid
            }
            Answer::Held => {
                self.go.notified().await;
                BlsOutcome::Valid
            }
        }
    }
}

/// The installed genesis anchor and the slot 1 block.
pub struct Fixture {
    pub core: ChainCore<Minimal>,
    pub anchor: Head,
    pub block: SignedBeaconBlock<Minimal>,
    pub config: ChainConfig,
}

/// [`ungated_fixture`] with the explicit gate [`PermitAll`].
pub fn fixture() -> Fixture {
    let f = ungated_fixture();
    Fixture {
        core: f.core.with_payload_gate(PermitAll),
        ..f
    }
}

/// [`anchored`] with the payload of the anchor verified ([`PayloadVerified`]), and no payload
/// gate.
///
/// The export's blocks on the anchor build on its FULL payload: their bid's
/// `parent_block_hash` is the anchor bid's `block_hash` (both zero). Its envelope cannot verify:
/// the anchor bid names builder 0, which is not in the registry. So the fixture marks that
/// payload verified, as an imported envelope would.
pub fn ungated_fixture() -> Fixture {
    let f = anchored();
    let root = f.anchor.block_root;
    Fixture {
        core: f.core.with_payload_verified(root),
        ..f
    }
}

/// A core with the payload of a block verified in its fork choice store, as if its envelope
/// imported: `fork_choice::testing::mark_payload_verified` through the test seam
/// `ChainCore::with_fork_choice`.
pub trait PayloadVerified {
    /// The same core with the payload of block `block_root` verified.
    fn with_payload_verified(self, block_root: Root) -> Self;
}

impl PayloadVerified for ChainCore<Minimal> {
    fn with_payload_verified(self, block_root: Root) -> Self {
        self.with_fork_choice(|store| {
            fork_choice::testing::mark_payload_verified(store, block_root);
        })
    }
}

/// The core of `ChainCore::from_anchor`, with [`VERIFY_TIMEOUT`], [`slot_start_clock`], no
/// payload gate and no verified payload.
pub fn anchored() -> Fixture {
    let pinned = pinned_export().expect("the pinned export must open");
    let dir = tempfile::tempdir().unwrap();
    AnchorFiles::genesis(&pinned.export)
        .unwrap()
        .write(dir.path())
        .unwrap();
    let loaded = load_anchor::<Minimal>(dir.path()).expect("the anchor must load");
    // No payload is verified yet: the head is the EMPTY node of the anchor.
    let anchor = Head {
        block_root: loaded.block_root(),
        slot: loaded.slot(),
        state_root: loaded.state_root(),
        payload_status: PayloadStatus::Empty,
    };
    let (state, block) = loaded.into_parts();
    let genesis_ms = u128::from(state.genesis_time) * 1000;
    let slot_ms = u128::from(pinned.config.slot_duration_ms());
    let core = ChainCore::from_anchor(state, block, pinned.config.clone())
        .expect("the anchor must install")
        .with_verify_timeout(VERIFY_TIMEOUT)
        .with_import_store(ImportStore::memory_only())
        .with_clock(slot_start_clock(genesis_ms, slot_ms));
    assert_eq!(core.head(), anchor, "the head must be the anchor");
    Fixture {
        core,
        anchor,
        block: export_block(1),
        config: pinned.config,
    }
}

/// The block at `slot` of the pinned export.
pub fn export_block(slot: u64) -> SignedBeaconBlock<Minimal> {
    let pinned = pinned_export().expect("the pinned export must open");
    let entry = pinned
        .export
        .manifest()
        .blocks
        .iter()
        .find(|entry| entry.slot == slot)
        .expect("the export must hold a block at the slot");
    let bytes = pinned.export.block_ssz(entry).unwrap();
    SignedBeaconBlock::from_ssz_bytes(&bytes).unwrap()
}

/// Holds the paused clock still until dropped: Tokio does not auto-advance paused time while a
/// blocking task runs (`tokio::time::pause`, "Preventing auto-advance"), so only
/// `tokio::time::advance` moves it.
pub struct Frozen {
    _release: std::sync::mpsc::Sender<()>,
}

pub fn freeze() -> Frozen {
    let (release, released) = std::sync::mpsc::channel::<()>();
    tokio::task::spawn_blocking(move || {
        // Returns once the sender is dropped.
        let _ = released.recv();
    });
    Frozen { _release: release }
}

/// The cl-verify `V`. A paused clock moves only while a call to it waits: else it can go to the slot timer
/// of the core before the core takes an answer.
struct MovesClock<V> {
    verifier: Arc<V>,
    frozen: Mutex<Option<Frozen>>,
}

/// Holds the clock again at the end of a call, also of one that its deadline drops.
struct Freezes<'a>(&'a Mutex<Option<Frozen>>);

impl Drop for Freezes<'_> {
    fn drop(&mut self) {
        if let Ok(mut frozen) = self.0.lock() {
            *frozen = Some(freeze());
        }
    }
}

impl<V: BlsVerifier> BlsVerifier for MovesClock<V> {
    async fn verify_sets(&self, sets: Vec<BlsSet>, deadline: Instant) -> BlsOutcome {
        drop(self.frozen.lock().unwrap().take());
        let _freezes = Freezes(&self.frozen);
        self.verifier.verify_sets(sets, deadline).await
    }
}

/// Imports `block` on a core with a fake cl-verify that gives `answer`. Returns the outcome,
/// the core after its writer thread stops, and the fake.
pub async fn import_one(
    core: ChainCore<Minimal>,
    block: SignedBeaconBlock<Minimal>,
    answer: Answer,
) -> (Outcome, ChainCore<Minimal>, Arc<FakeVerify>) {
    let verify = FakeVerify::new(answer);
    let (outcome, core) = import_with(core, block, Arc::clone(&verify)).await;
    (outcome, core, verify)
}

/// Imports `block` on a core that sends its sets to `verifier`. Returns the outcome and the
/// core after its writer thread stops.
pub async fn import_with<V: BlsVerifier + 'static>(
    core: ChainCore<Minimal>,
    block: SignedBeaconBlock<Minimal>,
    verifier: Arc<V>,
) -> (Outcome, ChainCore<Minimal>) {
    let (sender, queue) = queue::<Minimal>(QUEUE);
    // Queued before the core starts, so that an idle core serves it in its first turn.
    let reply = sender
        .import(block)
        .expect("the import queue must have room");
    let verifier = Arc::new(MovesClock {
        verifier,
        frozen: Mutex::new(Some(freeze())),
    });
    let writer = core.spawn(queue, verifier, Handle::current()).unwrap();
    let served = reply.await.expect("the core must answer");
    drop(sender);
    let core = writer.join().expect("the writer thread must not panic");
    (served.outcome, core)
}

/// The head of the core is the block of `anchor`. The payload status can differ: the fixture
/// verifies the payload of the anchor with no new head, so a slot start in a slow test makes the
/// head FULL.
pub fn assert_head_stays(core: &ChainCore<Minimal>, anchor: Head) {
    let head = Head {
        payload_status: anchor.payload_status,
        ..core.head()
    };
    assert_eq!(head, anchor, "the head must stay the anchor");
}

/// The core holds only the anchor: its head and its pre-state did not change.
pub fn assert_unchanged(core: &ChainCore<Minimal>, anchor: Head, block_root: Root) {
    assert_head_stays(core, anchor);
    assert_eq!(core.pre_states(), 1, "the core must hold only the anchor");
    assert!(
        core.state(&block_root).is_none(),
        "the core must not hold a post-state of the block"
    );
    let mut state = core.state(&anchor.block_root).unwrap().clone();
    assert_eq!(
        state_transition::state_root(&mut state).unwrap(),
        anchor.state_root,
        "the anchor state must not change"
    );
}

/// The envelope of `block`, whose post-state is `post`, on the network of `config`. It passes
/// each check of `verify_execution_payload_envelope` on `post` when the bid of the block commits
/// to the empty execution requests. Its signature is no real one.
pub fn envelope_of<E: EthSpec>(
    block: &SignedBeaconBlock<E>,
    post: &BeaconState<E>,
    config: &ChainConfig,
) -> SignedExecutionPayloadEnvelope<E> {
    let bid = &post.latest_execution_payload_bid;
    let payload = ExecutionPayload::<E> {
        parent_hash: post.latest_block_hash,
        fee_recipient: bid.fee_recipient,
        state_root: Bytes32::repeat_byte(0x33),
        receipts_root: Bytes32::repeat_byte(0x44),
        logs_bloom: FixedVector::from_elem(0),
        prev_randao: bid.prev_randao,
        block_number: post.slot,
        gas_limit: bid.gas_limit,
        gas_used: 0,
        timestamp: post.genesis_time + post.slot * config.slot_duration_ms() / 1000,
        extra_data: VariableList::empty(),
        base_fee_per_gas: U256::from(7u64),
        block_hash: bid.block_hash,
        transactions: ProgressiveVariableList::new(vec![]).unwrap(),
        withdrawals: ProgressiveVariableList::new(
            post.payload_expected_withdrawals.iter().cloned().collect(),
        )
        .unwrap(),
        blob_gas_used: 0,
        excess_blob_gas: 0,
        // The RLP encoding of an empty list.
        block_access_list: ProgressiveVariableList::new(vec![0xc0]).unwrap(),
        slot_number: post.slot,
    };
    SignedExecutionPayloadEnvelope {
        message: ExecutionPayloadEnvelope {
            payload,
            // The export's blocks carry the empty requests for their parent payload.
            execution_requests: block.message.body.parent_execution_requests.clone(),
            builder_index: bid.builder_index,
            beacon_block_root: block.message.tree_hash_root(),
            parent_beacon_block_root: post.latest_block_header.parent_root,
        },
        // Any bytes: the fake cl-verify gives the verdict.
        signature: block.signature,
    }
}

/// An envelope of the slot 1 block, for the tests that only queue one.
pub fn some_envelope(f: &Fixture) -> SignedExecutionPayloadEnvelope<Minimal> {
    let anchor = f.core.state(&f.anchor.block_root).unwrap();
    envelope_of(&f.block, anchor, &f.config)
}

/// A clock that always reads `unix_ms`.
pub fn clock_at(unix_ms: u128) -> UnixClock {
    Arc::new(move || unix_ms)
}

/// The slot of the fixture clock at the start of a test: after each block of the tests that use that
/// clock. One turn of the core ticks fork choice from the anchor to it
/// (`MAX_TICK_SLOTS_PER_TURN`). A store that is still behind has more turns with no event, and each
/// turn takes an answer of the EL that a test can read.
const FIXTURE_SLOT: u128 = 1_000;

/// A clock at the start of slot [`FIXTURE_SLOT`], on a chain whose genesis is `genesis_ms` (Unix
/// milliseconds) with slots of `slot_ms`. It moves with the system clock, one whole slot at a time.
/// An import waits for cl-verify only until the next slot start of the clock of its core, so on the
/// system clock a test would get a wait that depends on when it runs. This clock always leaves the
/// whole slot.
pub fn slot_start_clock(genesis_ms: u128, slot_ms: u128) -> UnixClock {
    let start = std::time::Instant::now();
    Arc::new(move || {
        let slot = FIXTURE_SLOT + start.elapsed().as_millis() / slot_ms;
        genesis_ms + slot * slot_ms
    })
}

/// A clock that reads `unix_ms` now and moves with the Tokio clock of the current runtime: on a
/// paused clock, `tokio::time::advance` moves it too. Must be called within a Tokio runtime.
pub fn tokio_clock(unix_ms: u128) -> UnixClock {
    let runtime = Handle::current();
    let start = Instant::now();
    Arc::new(move || {
        let _context = runtime.enter();
        unix_ms + Instant::now().duration_since(start).as_millis()
    })
}

/// A test clock that the test sets, in Unix milliseconds.
#[derive(Clone)]
pub struct SetClock(Arc<AtomicU64>);

impl SetClock {
    /// A clock at `unix_ms`.
    pub fn at(unix_ms: u128) -> Self {
        Self(Arc::new(AtomicU64::new(u64::try_from(unix_ms).unwrap())))
    }

    /// Moves the clock to `unix_ms`.
    pub fn set(&self, unix_ms: u128) {
        self.0
            .store(u64::try_from(unix_ms).unwrap(), Ordering::SeqCst);
    }

    /// The clock for the core.
    pub fn clock(&self) -> UnixClock {
        let ms = Arc::clone(&self.0);
        Arc::new(move || u128::from(ms.load(Ordering::SeqCst)))
    }
}

/// Holds the core thread at a read of its clock, so that the core serves nothing meanwhile.
#[derive(Clone, Default)]
pub struct HoldCore(Arc<(Mutex<Hold>, Condvar)>);

#[derive(Default)]
struct Hold {
    is_on: bool,
    has_core: bool,
}

impl HoldCore {
    /// `clock`, for the core to hold.
    pub fn clock(&self, clock: UnixClock) -> UnixClock {
        let hold = Arc::clone(&self.0);
        Arc::new(move || {
            let (state, released) = &*hold;
            let mut state = state.lock().unwrap();
            while state.is_on {
                state.has_core = true;
                state = released.wait(state).unwrap();
            }
            state.has_core = false;
            drop(state);
            clock()
        })
    }

    /// The clock of the fixture `f`, for its core to hold.
    pub fn fixture_clock(&self, f: &Fixture) -> UnixClock {
        let slot_ms = u128::from(f.config.slot_duration_ms());
        self.clock(slot_start_clock(slot_start(f, 0), slot_ms))
    }

    /// Holds the idle core of `sender`, in a turn for a gossip item. Returns once it is held.
    pub async fn hold(&self, sender: &CoreSender<Minimal>) {
        let start = std::time::Instant::now();
        self.0 .0.lock().unwrap().is_on = true;
        drop(sender.gossip().expect("the gossip queue must have room"));
        while !self.0 .0.lock().unwrap().has_core {
            assert!(start.elapsed() < Duration::from_secs(10), "no turn");
            std::thread::sleep(Duration::from_millis(1));
            tokio::task::yield_now().await;
        }
    }

    /// Lets the core go on.
    pub fn release(&self) {
        self.0 .0.lock().unwrap().is_on = false;
        self.0 .1.notify_all();
    }
}

/// A block on a parent that no core has. Its import ends in one turn, with no VerifyBls call.
pub fn orphan() -> SignedBeaconBlock<Minimal> {
    static ORPHAN: LazyLock<SignedBeaconBlock<Minimal>> = LazyLock::new(|| {
        let mut block = export_block(1);
        block.message.parent_root = Root::repeat_byte(0xee);
        block
    });
    ORPHAN.clone()
}

/// Waits until the core of `sender` ended each import that it has: the one of this comes after them.
pub async fn after_imports(sender: &CoreSender<Minimal>) {
    let reply = sender.import(orphan());
    let reply = reply.expect("the import queue must have room");
    reply.await.expect("the core must answer");
}

/// The start of slot `slot` of the fixture chain, in Unix milliseconds.
pub fn slot_start(f: &Fixture, slot: u64) -> u128 {
    let genesis = f.core.state(&f.anchor.block_root).unwrap().genesis_time;
    u128::from(genesis) * 1000 + u128::from(slot) * u128::from(f.config.slot_duration_ms())
}

/// The proposer set of `block` on `pre`, the state that the core checks the proposer on: the
/// registry key of `proposer_index`, and the signing root in the proposer domain of the epoch
/// of the block.
pub fn proposer_set(pre: &BeaconState<Minimal>, block: &SignedBeaconBlock<Minimal>) -> BlsSet {
    let epoch = Minimal::epoch_at_slot(block.message.slot);
    let domain = get_domain(pre, DOMAIN_BEACON_PROPOSER, Some(epoch));
    proposer_set_in(pre, block, domain)
}

/// The proposer set of `block` with the registry key of `proposer_index` in `keys`, and the
/// signing root in `domain`.
pub fn proposer_set_in(
    keys: &BeaconState<Minimal>,
    block: &SignedBeaconBlock<Minimal>,
    domain: Domain,
) -> BlsSet {
    let proposer = block.message.proposer_index;
    let key = keys
        .validators
        .get(usize::try_from(proposer).unwrap())
        .unwrap()
        .pubkey;
    BlsSet {
        signers: vec![Signer {
            validator_index: proposer,
            inline_pubkey: key.to_vec(),
            namespace: KeyNamespace::Validator as i32,
            builder: None,
        }],
        signing_root: compute_signing_root(&block.message, domain).to_vec(),
        signature: block.signature.to_vec(),
    }
}

/// SplitMix64, so that a seed gives the same numbers on each host.
pub struct Random(pub u64);

impl Random {
    pub fn below(&mut self, end: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % end
    }
}
