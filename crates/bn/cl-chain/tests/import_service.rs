//! Tests of the import transaction of the chain core: the deposit verdicts before the state
//! transition, then fork choice, the `blocks` commit, the import record and the answer
//! (`cl_chain::import` has the order).
//!
//! The blocks come from the pinned minimal devnet export. A test edits its genesis state, moves
//! the slot 1 block onto it and computes the state root with a local transition. A fake
//! cl-verify gives each verdict.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, Head, Outcome};
use cl_chain::engine::client::FcuOutcome;
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink};
use cl_chain::import::block::PermitAll;
use cl_chain::import::store::{ImportStore, StoreError};
use cl_chain::persist::durable::{
    AppendFault, ElStatus, FileSet, ImportRecord, PayloadStatus as Recorded, Step,
};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier, UnixClock};
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use consensus_types::common::PendingDeposit;
use consensus_types::gloas::{
    BeaconState, BuilderDepositRequest, Checkpoint, ExecutionRequests, SignedBeaconBlock,
};
use consensus_types::primitives::{BLSPubkey, BLSSignature, Bytes32, Root};
use consensus_types::Minimal;
use crypto_bls::{Error as BlsError, PublicKey, Signature};
use ethswarm_proto::verify::BlsSet;
use fork_choice::testing::{remove_checkpoint_state, set_justified_checkpoint};
use network_config::ChainConfig;
use ssz::Encode;
use ssz_types::ProgressiveVariableList;
use state_transition::caches::proposer::get_beacon_proposer_index;
use state_transition::per_block::builder::builder_deposit_signature_set;
use state_transition::per_epoch::pending_deposit_signature_sets;
use state_transition::per_slot::process_slots;
use state_transition::{
    state_root, state_transition, AggregationError, BackendError, BlsContext, PubkeyAggregator,
    SignatureBackend, SignatureSet,
};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use support::{
    anchored, envelope_of, export_block, import_with, slot_start, slot_start_clock, Answer,
    FakeVerify, Fixture, PayloadVerified, SetClock, QUEUE, VERIFY_TIMEOUT,
};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use testkit::anchor::load_anchor;
use tokio::runtime::Handle;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::time::Instant;
use tree_hash::TreeHash;

type Block = SignedBeaconBlock<Minimal>;
type State = BeaconState<Minimal>;
type Core = ChainCore<Minimal>;

/// The G1 generator: a key that passes `KeyValidate` and is in no registry of the export.
const NEW_KEY: &str = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac58\
                       6c55e83ff97a1aeffb3af00adb22c6bb";

fn new_key() -> BLSPubkey {
    hex::decode(NEW_KEY).unwrap().try_into().unwrap()
}

/// A signature that decodes. A fake cl-verify gives its verdict.
fn some_signature() -> BLSSignature {
    export_block(1).signature
}

/// What the fake cl-verify answers for each deposit set.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Deposit {
    Valid,
    Invalid,
    Withheld,
}

/// A call to cl-verify, in the order of all calls.
#[derive(Clone, Debug, PartialEq)]
enum Call {
    /// VerifyBls for the proposer or the block sets.
    Block,
    /// The deposit sets.
    Deposits(Vec<SignatureSet>),
}

/// A fake cl-verify: VALID for each block set, and `deposit` for each deposit set.
struct Verify {
    deposit: Deposit,
    calls: Mutex<Vec<Call>>,
}

impl Verify {
    fn new(deposit: Deposit) -> Arc<Self> {
        Arc::new(Self {
            deposit,
            calls: Mutex::default(),
        })
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

impl BlsVerifier for Verify {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        self.calls.lock().unwrap().push(Call::Block);
        BlsOutcome::Valid
    }
}

impl DepositVerifier for Verify {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        let answer = match self.deposit {
            Deposit::Valid => BlsOutcome::Valid,
            Deposit::Invalid => BlsOutcome::Invalid,
            Deposit::Withheld => BlsOutcome::NoVerdict("withheld".into()),
        };
        let answers = vec![answer; sets.len()];
        self.calls.lock().unwrap().push(Call::Deposits(sets));
        Box::pin(async move { answers })
    }
}

/// The verdict of each deposit in a local transition.
struct Local(bool);

impl SignatureBackend for Local {
    fn verify_signature_sets(&self, _: &[SignatureSet]) -> Result<bool, BackendError> {
        Ok(self.0)
    }
}

impl PubkeyAggregator for Local {
    fn aggregate_pubkeys(&self, _: &[BLSPubkey]) -> Result<BLSPubkey, AggregationError> {
        Err(AggregationError("no sync committee period ends".into()))
    }
}

/// An anchor: the genesis of the export, edited.
struct Chain {
    state: State,
    anchor: Block,
    config: ChainConfig,
}

impl Chain {
    fn new(edit: impl FnOnce(&mut State)) -> Self {
        let pinned = pinned_export().unwrap();
        let dir = tempfile::tempdir().unwrap();
        AnchorFiles::genesis(&pinned.export)
            .unwrap()
            .write(dir.path())
            .unwrap();
        let (mut state, mut anchor) = load_anchor::<Minimal>(dir.path()).unwrap().into_parts();
        edit(&mut state);
        anchor.message.state_root = state_root(&mut state).unwrap();
        Self {
            state,
            anchor,
            config: pinned.config,
        }
    }

    fn root(&self) -> Root {
        self.anchor.message.tree_hash_root()
    }

    /// A block at `slot` on the FULL payload of the anchor, which made `requests`. The state
    /// root is that of a transition where each deposit signature is `valid`.
    fn block(&self, slot: u64, requests: ExecutionRequests<Minimal>, valid: bool) -> Block {
        let config = &self.config;
        let blobs = |epoch| config.get_blob_parameters(epoch).max_blobs_per_block;
        let bls = BlsContext {
            backend: &Local(valid),
            aggregator: &Local(valid),
            genesis_fork_version: config.genesis_fork_version(),
            capella_fork_version: config.capella_fork_version().unwrap(),
            blob_schedule: &blobs,
        };
        let mut at = self.state.clone();
        process_slots(&mut at, slot, &bls).unwrap();
        let mut block = export_block(1);
        block.message.slot = slot;
        block.message.parent_root = self.root();
        block.message.proposer_index = get_beacon_proposer_index(&at).unwrap();
        let body = &mut block.message.body;
        body.attestations = vec![].try_into().unwrap();
        body.payload_attestations = vec![].try_into().unwrap();
        body.parent_execution_requests = requests;
        let bid = &mut body.signed_execution_payload_bid.message;
        bid.slot = slot;
        bid.parent_block_root = self.root();
        let mut post = self.state.clone();
        state_transition(&mut post, &block, false, &bls).expect("the block must apply");
        block.message.state_root = state_root(&mut post).unwrap();
        block
    }

    /// A core on the anchor with its payload verified, that keeps its imports in `store` and
    /// gets its deposit verdicts from `verify`.
    fn core(&self, store: ImportStore, verify: &Arc<Verify>) -> Core {
        let genesis_ms = u128::from(self.state.genesis_time) * 1000;
        let slot_ms = u128::from(self.config.slot_duration_ms());
        ChainCore::from_anchor(self.state.clone(), self.anchor.clone(), self.config.clone())
            .unwrap()
            .with_verify_timeout(VERIFY_TIMEOUT)
            .with_clock(slot_start_clock(genesis_ms, slot_ms))
            .with_payload_gate(PermitAll)
            .with_payload_verified(self.root())
            .with_import_store(store)
            .with_deposit_verifier(Arc::clone(verify) as Arc<dyn DepositVerifier>)
    }

    /// A store on `env` and `files`. A new env gets the anchor block and the first stamp.
    fn store(&self, env: &Arc<WriterEnv>, files: FileSet) -> ImportStore {
        store_with_anchor(env, files, &self.anchor, &self.config)
    }
}

fn open_env(dir: &Path) -> Arc<WriterEnv> {
    let options = WriterOptions {
        max_size: MIN_MAX_SIZE,
    };
    Arc::new(open_writer(&dir.join("env"), options).unwrap())
}

fn store_with_anchor(
    env: &Arc<WriterEnv>,
    files: FileSet,
    anchor: &Block,
    config: &ChainConfig,
) -> ImportStore {
    let schedule = *config.fork_schedule();
    let txn = txn::begin(env).unwrap();
    let ssz = anchor.as_ssz_bytes();
    let (slot, root) = store_schema::blocks::put::<Minimal>(&txn, &schedule, &ssz).unwrap();
    let stamp = Stamp {
        head_seq: 1,
        head_root: root,
        head_slot: slot,
        finalized_root: root,
        finalized_slot: slot,
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
    ImportStore::new(Arc::clone(env), files, schedule).unwrap()
}

/// The bytes of block `root` that are committed in `env`.
fn stored(env: &WriterEnv, root: Root) -> Option<Vec<u8>> {
    let txn = env.begin_ro_txn().unwrap();
    store_schema::blocks::stored(&txn, &root.0)
        .unwrap()
        .map(|block| block.ssz.to_vec())
}

/// The record of an import of `block` with no payload yet.
fn record_of(block: &Block) -> ImportRecord {
    ImportRecord {
        root: block.message.tree_hash_root().0,
        slot: block.message.slot,
        payload_status: Recorded::Pending,
        el_status: ElStatus::NotVerified,
    }
}

fn committed(block: &Block) -> Outcome {
    Outcome::Committed {
        block_root: block.message.tree_hash_root(),
        state_root: block.message.state_root,
    }
}

/// Nothing of `block` is in the core or on disk, and its root is not refused for good.
fn assert_nothing_committed(core: &Core, chain: &Chain, block: &Block) {
    let root = block.message.tree_hash_root();
    assert_eq!(core.head().block_root, chain.root());
    assert!(core.state(&root).is_none());
    assert!(core.fork_choice().block(root).is_none());
    assert!(!core.is_refused(&root), "no verdict is no proof");
}

fn builder_deposit(key: BLSPubkey, amount: u64, signature: BLSSignature) -> BuilderDepositRequest {
    let mut withdrawal_credentials = Bytes32::ZERO;
    withdrawal_credentials[0] = 0xb0;
    withdrawal_credentials[12..].fill(0x11);
    BuilderDepositRequest {
        pubkey: key,
        withdrawal_credentials,
        amount,
        signature,
    }
}

fn requests(deposits: Vec<BuilderDepositRequest>) -> ExecutionRequests<Minimal> {
    let mut requests = export_block(1).message.body.parent_execution_requests;
    requests.builder_deposits = ProgressiveVariableList::new(deposits).unwrap();
    requests
}

/// The anchor whose payload made `deposits`, and those requests.
fn chain_with(deposits: Vec<BuilderDepositRequest>) -> (Chain, ExecutionRequests<Minimal>) {
    let requests = requests(deposits);
    let commitment = requests.tree_hash_root();
    let chain = Chain::new(|state| {
        assert!(state.builders.is_empty());
        state.latest_execution_payload_bid.execution_requests_root = commitment;
    });
    (chain, requests)
}

/// #1581: the deposit verdicts of a block go to cl-verify in one call before the transition,
/// each 0xb0 request included, also one for a key that an earlier request registers. Without a
/// verdict the block is IGNORE, and it commits once the verdicts come.
#[tokio::test]
async fn deposit_prefetch_before_stf() {
    let signature = some_signature();
    let mut other_prefix = builder_deposit(new_key(), 9, signature);
    other_prefix.withdrawal_credentials[0] = 0x01;
    let deposits = vec![
        builder_deposit(new_key(), 5, signature),
        other_prefix,
        builder_deposit(new_key(), 7, signature),
    ];
    let (chain, requests) = chain_with(deposits.clone());
    let block = chain.block(1, requests, true);
    let version = chain.config.genesis_fork_version();
    let sets = vec![
        builder_deposit_signature_set(&deposits[0], version),
        builder_deposit_signature_set(&deposits[2], version),
    ];

    let withheld = Verify::new(Deposit::Withheld);
    let core = chain.core(ImportStore::memory_only(), &withheld);
    let (outcome, core) = import_with(core, block.clone(), Arc::clone(&withheld)).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_nothing_committed(&core, &chain, &block);
    let calls = withheld.calls();
    assert_eq!(
        calls[..2],
        [Call::Block, Call::Deposits(sets.clone())],
        "the proposer set, then each deposit set at once"
    );

    let valid = Verify::new(Deposit::Valid);
    let core = core.with_deposit_verifier(Arc::clone(&valid) as Arc<dyn DepositVerifier>);
    let (outcome, core) = import_with(core, block.clone(), Arc::clone(&valid)).await;
    assert_eq!(outcome, committed(&block));
    assert_eq!(
        valid.calls(),
        [Call::Block, Call::Deposits(sets), Call::Block],
        "a missing verdict is asked for again, before the block sets of the transition"
    );
    let post = core.state(&block.message.tree_hash_root()).unwrap();
    let builders: Vec<_> = post
        .builders
        .iter()
        .map(|b| (b.pubkey, b.balance))
        .collect();
    assert_eq!(builders, [(new_key(), 12)]);
}

/// The anchor with one pending deposit of a new key. The first epoch boundary, slot 8, needs its
/// verdict.
fn chain_with_pending_deposit() -> Chain {
    let mut credentials = Bytes32::ZERO;
    credentials[0] = 0x01;
    Chain::new(|state| {
        assert!(state.pending_deposits.is_empty());
        let deposit = PendingDeposit {
            pubkey: new_key(),
            withdrawal_credentials: credentials,
            amount: 1_000_000_000,
            signature: some_signature(),
            slot: 0,
        };
        state.pending_deposits.push(deposit).unwrap();
    })
}

/// A block far after its parent: the deposit verdicts of the empty slots come in one call before
/// the walk over them.
#[tokio::test]
async fn a_far_block_gets_its_deposit_verdicts_before_the_walk() {
    let chain = chain_with_pending_deposit();
    let block = chain.block(20, requests(vec![]), true);
    let verify = Verify::new(Deposit::Valid);
    let at_walk = Arc::new(Mutex::new(None));
    let (first, calls) = (Arc::clone(&at_walk), Arc::clone(&verify));
    let core = chain
        .core(ImportStore::memory_only(), &verify)
        .with_walk_hook(move |_| {
            first.lock().unwrap().get_or_insert(calls.calls().len());
        });
    let (outcome, core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
    assert_eq!(outcome, committed(&block));
    assert_eq!(
        *at_walk.lock().unwrap(),
        Some(2),
        "the proposer, the deposits"
    );
    assert_eq!(verify.calls().len(), 3);
    let post = core.state(&block.message.tree_hash_root()).unwrap();
    assert_eq!(post.validators.len(), chain.state.validators.len() + 1);
}

/// The state of a justified checkpoint past a deposit needs its verdict too: without it,
/// `get_head` fails and the head stays.
#[tokio::test]
async fn the_justified_state_reads_the_deposit_verdicts() {
    let chain = chain_with_pending_deposit();
    let block = chain.block(8, requests(vec![]), true);
    let verify = Verify::new(Deposit::Valid);
    let justified = Checkpoint {
        epoch: 1,
        root: chain.root(),
    };
    let core = chain
        .core(ImportStore::memory_only(), &verify)
        .with_fork_choice(|store| {
            set_justified_checkpoint(store, justified.clone());
            // The state that the seam keeps is not advanced to the epoch.
            remove_checkpoint_state(store, &justified);
        });
    assert!(core.fork_choice().checkpoint_state(&justified).is_none());
    let (outcome, core) = import_with(core, block.clone(), verify).await;
    assert_eq!(outcome, committed(&block));
    let state = core.fork_choice().checkpoint_state(&justified).unwrap();
    assert_eq!(state.validators.len(), chain.state.validators.len() + 1);
}

/// #1581, for [5.1b]: a pending deposit of the anchor whose verdict is missing. The first block
/// past the epoch boundary needs it: IGNORE, nothing committed.
#[tokio::test]
async fn anchor_verdict_missing_ignores() {
    let chain = chain_with_pending_deposit();
    let block = chain.block(8, requests(vec![]), true);
    let root = block.message.tree_hash_root();
    let version = chain.config.genesis_fork_version();
    let sets = pending_deposit_signature_sets(&chain.state, 8, version);
    assert_eq!(sets.len(), 1);

    let dir = tempfile::tempdir().unwrap();
    let (files, _) = FileSet::open(dir.path()).unwrap();
    let verify = Verify::new(Deposit::Withheld);
    let env = open_env(dir.path());
    let core = chain.core(chain.store(&env, files), &verify);
    let (outcome, core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert_eq!(verify.calls()[1], Call::Deposits(sets));
    assert_nothing_committed(&core, &chain, &block);
    assert_eq!(stored(&env, root), None);

    // The same core commits it once cl-verify answers.
    let verify = Verify::new(Deposit::Valid);
    let core = core.with_deposit_verifier(Arc::clone(&verify) as Arc<dyn DepositVerifier>);
    let (outcome, core) = import_with(core, block.clone(), verify).await;
    assert_eq!(outcome, committed(&block));
    let post = core.state(&root).unwrap();
    assert_eq!(post.validators.len(), chain.state.validators.len() + 1);
}

/// #1581: an INVALID verdict skips the deposit, as the spec says, and the block imports.
#[tokio::test]
async fn invalid_builder_deposit_signature_skipped() {
    let (chain, requests) = chain_with(vec![builder_deposit(new_key(), 5, some_signature())]);
    let block = chain.block(1, requests, false);
    let verify = Verify::new(Deposit::Invalid);
    let core = chain.core(ImportStore::memory_only(), &verify);
    let (outcome, core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
    assert_eq!(outcome, committed(&block));
    assert_eq!(verify.calls().len(), 3);
    let post = core.state(&block.message.tree_hash_root()).unwrap();
    assert!(post.builders.is_empty(), "the deposit registers no builder");
}

/// #1581: a deposit key that fails `KeyValidate`, or a signature that does not decode, is
/// `Ok(false)`: the block stays valid, and cl-verify gets no request, which it would refuse.
#[tokio::test]
async fn a_bad_deposit_key_or_signature_is_skipped_with_no_request() {
    let mut infinity = [0; 48];
    infinity[0] = 0xc0;
    // x = 1: x^3 + 4 = 5 has no square root in the field.
    let mut off_curve = [0; 48];
    off_curve[0] = 0x80;
    off_curve[47] = 1;
    let key = |bytes| PublicKey::from_validated_bytes(bytes).unwrap_err();
    assert_eq!(key(&infinity), BlsError::PublicKeyIsInfinity);
    assert_eq!(key(&off_curve), BlsError::PointNotOnCurve);
    assert!(Signature::from_validated_bytes(&[0x22; 96]).is_err());

    for (what, key, signature) in [
        ("the infinity key", infinity, some_signature()),
        ("a key off the curve", off_curve, some_signature()),
        ("a bad signature", new_key(), [0x22; 96]),
    ] {
        let (chain, requests) = chain_with(vec![builder_deposit(key, 5, signature)]);
        let block = chain.block(1, requests, false);
        // Each request would be VALID: only the check of cl-chain can skip the deposit.
        let verify = Verify::new(Deposit::Valid);
        let core = chain.core(ImportStore::memory_only(), &verify);
        let (outcome, core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
        assert_eq!(outcome, committed(&block), "{what}");
        assert_eq!(verify.calls(), [Call::Block, Call::Block], "{what}");
        let post = core.state(&block.message.tree_hash_root()).unwrap();
        assert!(post.builders.is_empty(), "{what}");
    }
}

/// Keeps the forkchoiceUpdated arguments of the core.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<ForkchoiceArgs>>>);

impl ForkchoiceSink for Sink {
    fn send(&self, args: ForkchoiceArgs) {
        self.0.lock().unwrap().push(args);
    }
    fn take_outcome(&self) -> Option<FcuOutcome> {
        None
    }
    fn halt(&self) {}
}

/// #1581: when the frame of the record is written, the `blocks` row is committed, the import has
/// no answer, and the EL has no new head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_record_comes_after_the_blocks_commit_and_before_the_answer() {
    let chain = Chain::new(|_| ());
    let block = chain.block(1, requests(vec![]), true);
    let root = block.message.tree_hash_root();
    let (sender, queue) = queue::<Minimal>(QUEUE);
    let reply = Arc::new(Mutex::new(sender.import(block.clone()).unwrap()));
    let sink = Sink::default();
    let seen = Arc::new(Mutex::new(Vec::new()));

    let dir = tempfile::tempdir().unwrap();
    let env = open_env(dir.path());
    let hook = {
        let (reply, sink, seen) = (Arc::clone(&reply), sink.clone(), Arc::clone(&seen));
        let env = Arc::clone(&env);
        move |step, name: &str| {
            if (step, name) == (Step::Written, "import.log") {
                seen.lock().unwrap().push((
                    stored(&env, root),
                    reply.lock().unwrap().try_recv().unwrap_err(),
                    sink.0.lock().unwrap().len(),
                ));
            }
            false
        }
    };
    let (files, _) = FileSet::open_crashing(dir.path(), hook).unwrap();
    let verify = Verify::new(Deposit::Valid);
    let core = chain
        .core(chain.store(&env, files), &verify)
        .with_forkchoice_sink(sink.clone(), [0; 16]);
    let writer = core.spawn(queue, verify, Handle::current()).unwrap();
    drop(sender);
    let core = writer.join().unwrap();

    assert_eq!(
        *seen.lock().unwrap(),
        [(Some(block.as_ssz_bytes()), TryRecvError::Empty, 0)]
    );
    let served = reply.lock().unwrap().try_recv().unwrap();
    assert_eq!(served.outcome, committed(&block));
    assert_eq!(core.head().block_root, root);
    drop(core);
    let (_, loaded) = FileSet::open(dir.path()).unwrap();
    assert_eq!(loaded.imports, [record_of(&block)]);
}

/// Where an import stops on its way to the disk.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Stop {
    BeforeCommit,
    /// After the commit, with nothing of the record on disk: the append fails.
    BeforeRecord,
    /// The frame is written and not fsync'd: the process dies.
    DuringRecord,
}

/// A clock that reads 50 ms before `slot` now, and moves with the system clock.
fn before_slot(chain: &Chain, slot: u128) -> UnixClock {
    let slot_ms = u128::from(chain.config.slot_duration_ms());
    let start_ms = u128::from(chain.state.genesis_time) * 1000 + slot * slot_ms;
    let since = std::time::Instant::now();
    Arc::new(move || start_ms - 50 + since.elapsed().as_millis())
}

/// #1581: an import that stops between two steps is not acknowledged. The core halts: the head
/// stays, also at the next slot start, and each later item is IGNORE with no call to cl-verify. After a restart, only a block
/// with a record is imported, and the same block imports again.
#[tokio::test]
async fn a_stopped_import_halts_the_core_and_imports_after_a_restart() {
    let chain = Chain::new(|_| ());
    let block = chain.block(1, requests(vec![]), true);
    let later = chain.block(2, requests(vec![]), true);
    let root = block.message.tree_hash_root();
    for stop in [Stop::BeforeCommit, Stop::BeforeRecord, Stop::DuringRecord] {
        let dir = tempfile::tempdir().unwrap();
        let (mut files, _) = FileSet::open_crashing(dir.path(), move |step, name| {
            stop == Stop::DuringRecord && (step, name) == (Step::Written, "import.log")
        })
        .unwrap();
        if stop == Stop::BeforeRecord {
            files.fail_next_append(AppendFault {
                short_write: Some(0),
                ..AppendFault::default()
            });
        }
        let store = chain
            .store(&open_env(dir.path()), files)
            .with_before_commit(move || stop == Stop::BeforeCommit);
        let verify = Verify::new(Deposit::Valid);
        let core = chain.core(store, &verify);
        let (outcome, core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
        assert!(
            matches!(outcome, Outcome::Ignored(_)),
            "{stop:?}: {outcome:?}"
        );
        assert_eq!(core.head().block_root, chain.root(), "{stop:?}");
        assert!(!core.is_committed(&root), "{stop:?}");

        let calls = verify.calls().len();
        let (outcome, core) = import_with(core, later.clone(), Arc::clone(&verify)).await;
        assert!(
            matches!(outcome, Outcome::Ignored(_)),
            "{stop:?}: {outcome:?}"
        );
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let envelope = envelope_of(&block, &chain.state, &chain.config);
        let answer = sender.envelope(envelope).unwrap();
        let core = core.with_clock(before_slot(&chain, 1_001));
        let writer = core
            .spawn(queue, Arc::clone(&verify), Handle::current())
            .unwrap();
        let Outcome::Ignored(why) = answer.await.unwrap().outcome else {
            panic!("{stop:?}: a halted core must ignore an envelope");
        };
        assert!(why.contains("did not reach the disk"), "{stop:?}: {why}");
        // Past the slot start.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(sender);
        let core = writer.join().unwrap();
        assert_eq!(
            verify.calls().len(),
            calls,
            "{stop:?}: no call after the halt"
        );
        assert_eq!(core.head().block_root, chain.root(), "{stop:?}");
        drop(core);

        // The restart.
        let env = open_env(dir.path());
        let row = stored(&env, root);
        assert_eq!(row.is_some(), stop != Stop::BeforeCommit, "{stop:?}");
        let (files, loaded) = FileSet::open(dir.path()).unwrap();
        assert_eq!(
            loaded.is_imported(&root.0),
            stop == Stop::DuringRecord,
            "{stop:?}: the page cache keeps a whole frame when only the process dies"
        );
        let core = chain.core(chain.store(&env, files), &verify);
        let (outcome, core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
        assert_eq!(outcome, committed(&block), "{stop:?}");
        drop(core);
        assert_eq!(stored(&env, root), Some(block.as_ssz_bytes()), "{stop:?}");
        let (_, loaded) = FileSet::open(dir.path()).unwrap();
        assert!(loaded.is_imported(&root.0), "{stop:?}");
    }
}

/// A core that nobody gave an import store commits nothing, and an env with no anchor is no
/// import store.
#[tokio::test]
async fn no_import_store_commits_nothing() {
    let Fixture { config, .. } = anchored();
    let chain = Chain::new(|_| ());
    let block = chain.block(1, requests(vec![]), true);
    let core = ChainCore::from_anchor(chain.state.clone(), chain.anchor.clone(), config.clone())
        .unwrap()
        .with_payload_gate(PermitAll)
        .with_payload_verified(chain.root());
    let verify = FakeVerify::new(Answer::Valid);
    let (outcome, core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert!(verify.calls().is_empty());
    assert_nothing_committed(&core, &chain, &block);

    let dir = tempfile::tempdir().unwrap();
    let env = open_env(dir.path());
    let (files, _) = FileSet::open(dir.path()).unwrap();
    let refused = ImportStore::new(env, files, *config.fork_schedule());
    assert!(matches!(refused, Err(StoreError::NoStamp)), "{refused:?}");
}

/// The blocks of the pinned minimal devnet export, slots 1 to 16, through the import
/// transaction: each post-state has the `state_root` of its block, and the disk has each block
/// and one record for each, in order. It is a devnet, not the Sepolia segment of #1581.
#[tokio::test]
async fn a_devnet_epoch_is_stored_and_recorded_in_order() {
    let blocks: Vec<Block> = (0..=16)
        .filter(|slot| *slot != 3)
        .map(export_block)
        .collect();
    let f = anchored();
    let starts: Vec<u128> = (0..=16).map(|slot| slot_start(&f, slot)).collect();
    let clock = SetClock::at(starts[0]);
    let dir = tempfile::tempdir().unwrap();
    let (files, _) = FileSet::open(dir.path()).unwrap();
    let env = open_env(dir.path());
    let store = store_with_anchor(&env, files, &blocks[0], &f.config);
    let Fixture { core, anchor, .. } = f;
    let mut core = core
        .with_payload_gate(PermitAll)
        .with_payload_verified(anchor.block_root)
        .with_clock(clock.clock())
        .with_import_store(store);
    for block in &blocks[1..] {
        clock.set(starts[usize::try_from(block.message.slot).unwrap()]);
        let verify = FakeVerify::new(Answer::Valid);
        let (outcome, imported) = import_with(core, block.clone(), verify).await;
        core = imported;
        assert_eq!(outcome, committed(block), "slot {}", block.message.slot);
        let root = block.message.tree_hash_root();
        let mut post = core.state(&root).unwrap().clone();
        assert_eq!(state_root(&mut post).unwrap(), block.message.state_root);
        assert!(matches!(core.head(), Head { block_root, .. } if block_root == root));
    }
    drop(core);
    for block in &blocks {
        let root = block.message.tree_hash_root();
        assert_eq!(stored(&env, root), Some(block.as_ssz_bytes()));
    }
    let (_, loaded) = FileSet::open(dir.path()).unwrap();
    let records: Vec<_> = blocks[1..].iter().map(record_of).collect();
    assert_eq!(loaded.imports, records);
}
