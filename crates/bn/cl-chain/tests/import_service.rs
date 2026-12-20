//! Tests of the import transaction of the chain core: the deposit verdicts before the state
//! transition, then fork choice, the `blocks` commit, the import record and the answer
//! (`cl_chain::import` has the order).
//!
//! The blocks come from the pinned minimal devnet export. A test edits its genesis state, moves
//! the slot 1 block onto it and computes the state root with a local transition. A fake
//! cl-verify gives each verdict.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;

use cl_chain::core::publish::Publisher;
use cl_chain::core::{queue, ChainCore, CoreSender, Head, Outcome};

use cl_chain::da::fetch::{FetchResult, Fetcher, Inputs};
use cl_chain::da::source::{ColumnSource, Fetched};
use cl_chain::engine::client::FcuOutcome;
use cl_chain::engine::fcu::{ForkchoiceArgs, ForkchoiceSink};
use cl_chain::events::ChainEvents;
use cl_chain::import::block::PermitAll;
use cl_chain::import::bootstrap::InstallAnchor;
use cl_chain::import::install::{arm_core, Installer, Parts};
use cl_chain::import::service::{ImportServer, MAX_BATCH_BLOCKS};
use cl_chain::import::store::{ImportStore, StoreError};
use cl_chain::network::{chain_link, system_ms, ChainNetwork};
use cl_chain::persist::budget::{Branch, Budget, Caps, DiskBudget, Kind, Usage};
use cl_chain::persist::durable::{
    AppendFault, BaseFiles, Checkpoint as AnchorCheckpoint, ElStatus, FileSet, ImportRecord,
    PayloadStatus as Recorded, Step,
};
use cl_chain::persist::state_snapshot::{self, Outcome as Snap};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier, KzgOutcome, KzgVerifier, UnixClock};
use cl_chain::verify::deposits::{DepositVerdictsFuture, DepositVerifier};
use cl_chain::verify::key_feeds::KeyFeeds;
use cl_chain_columns::ColumnWriter;
use consensus_types::common::PendingDeposit;
use consensus_types::gloas::{
    BeaconState, BuilderDepositRequest, Checkpoint, ExecutionRequests, SignedBeaconBlock,
    SignedExecutionPayloadEnvelope,
};
use consensus_types::primitives::{BLSPubkey, BLSSignature, Bytes32, Root};
use consensus_types::{EthSpec, Minimal};
use crypto_bls::{Error as BlsError, PublicKey, Signature};
use el::{
    block_item, commit_all, empty_child, envelope, full_child, full_child_at, hash, invalid_on,
    payload_block, ready, step, Data, El, Item,
};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope as Wire, ErrorCode, PayloadType};
use ethswarm_proto::engine::{ForkchoiceUpdatedResponse, PayloadStatus, PayloadStatusKind};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ethswarm_proto::verify::{BlsSet, KzgCellProof};
use fork_choice::testing::{
    remove_checkpoint_state, set_finalized_checkpoint, set_justified_checkpoint,
};
use fork_choice::DataAvailability;
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::Generation;
use ipc::testkit::fixture::v1_link;
use ipc::testkit::{Connection, Mode, Server};
use ipc::{ContractError, Link};
use network_config::{ChainConfig, Genesis};
use pb::import_failed_item::Item as Failed;
use pb::import_service_client::ImportServiceClient;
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
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::keys::{decode_epoch_state_key, deposit_verdict_key};
use store_schema::stamp::Stamp;
use store_schema::tables::{DEPOSIT_VERDICTS, STATES};
use store_schema::txn::{self, Update};
use support::{
    anchored, envelope_of, export_block, fixture, import_with, slot_start, slot_start_clock,
    Answer, FakeVerify, Fixture, PayloadVerified, SetClock, QUEUE, VERIFY_TIMEOUT,
};
use testkit::anchor::fixtures::{pinned_export, AnchorFiles};
use testkit::anchor::load_anchor;
use tokio::runtime::Handle;
use tokio::sync::oneshot::error::TryRecvError;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Endpoint;
use tonic::Status;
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

/// A cl-verify that says VALID for the deposits of a block once the test notifies `go`.
#[derive(Default)]
struct HeldDeposits {
    called: Notify,
    go: Notify,
}

impl DepositVerifier for HeldDeposits {
    fn verify_deposits(&self, sets: Vec<SignatureSet>, _: Instant) -> DepositVerdictsFuture<'_> {
        self.called.notify_one();
        Box::pin(async move {
            self.go.notified().await;
            vec![BlsOutcome::Valid; sets.len()]
        })
    }
}

/// #1863: the core goes on with other work while cl-verify has the deposits of a block, with and without a
/// walk over empty slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_deposits_of_a_block_do_not_hold_the_core() {
    for slot in [8, 20] {
        let chain = chain_with_pending_deposit();
        let block = chain.block(slot, requests(vec![]), true);
        let (verify, held) = (
            Verify::new(Deposit::Valid),
            Arc::new(HeldDeposits::default()),
        );
        let core = chain
            .core(ImportStore::memory_only(), &verify)
            .with_deposit_verifier(Arc::clone(&held) as Arc<dyn DepositVerifier>);
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let writer = core.spawn(queue, verify, Handle::current()).unwrap();
        let mut answer = sender.import(block.clone()).unwrap();
        let called = tokio::time::timeout(VERIFY_TIMEOUT, held.called.notified()).await;
        called.expect("no call for the deposits");
        let other = tokio::time::timeout(VERIFY_TIMEOUT / 2, sender.gossip().unwrap()).await;
        other.expect("the core must be free").unwrap();
        assert_eq!(answer.try_recv(), Err(TryRecvError::Empty), "slot {slot}");
        held.go.notify_one();
        assert_eq!(answer.await.unwrap().outcome, committed(&block));
        drop(sender);
        let stopped = tokio::task::spawn_blocking(move || writer.join().map(drop));
        assert!(stopped.await.unwrap().is_ok());
    }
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

/// Keeps the forkchoiceUpdated arguments of the core and its halt, and gives it `answer` once.
#[derive(Clone, Default)]
struct Sink {
    sent: Arc<Mutex<Vec<ForkchoiceArgs>>>,
    halted: Arc<AtomicBool>,
    answer: Arc<Mutex<Option<FcuOutcome>>>,
}

impl ForkchoiceSink for Sink {
    fn send(&self, args: ForkchoiceArgs) {
        self.sent.lock().unwrap().push(args);
    }
    fn take_outcome(&self) -> Option<FcuOutcome> {
        self.answer.lock().unwrap().take()
    }
    fn halt(&self) {
        self.halted.store(true, Ordering::SeqCst);
    }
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
                    sink.sent.lock().unwrap().len(),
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

/// #1581: a lost import stops the EL side too. The sink halts, so no call that waits in it goes
/// out. An answer of the EL that comes later, and a later finality of the store, change nothing
/// in the table of the EL's verdicts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_import_halts_the_sink_and_the_el_verdicts_stay() {
    let el = El::start().await;
    let f = fixture();
    let (parent, post) = payload_block(&f, 0x31, 1);
    let (child, _) = full_child(&f, &parent, &post, 0x32);
    let dir = tempfile::tempdir().unwrap();
    let (files, _) = FileSet::open(dir.path()).unwrap();
    let env = open_env(dir.path());
    let commits = AtomicUsize::new(0);
    // The parent, its envelope, then the child.
    let store = store_with_anchor(&env, files, &export_block(0), &f.config)
        .with_before_commit(move || commits.fetch_add(1, Ordering::SeqCst) == 2);
    let sink = Sink::default();
    let verify = FakeVerify::new(Answer::Valid);
    let core = ready(f.core, &el)
        .with_import_store(store)
        .with_forkchoice_sink(sink.clone(), [0; 16]);
    let core = commit_all(core, &[&parent], &verify).await;
    let (outcome, core) = step(core, envelope(&f.config, &parent, &post), &verify).await;
    let block_root = parent.message.tree_hash_root();
    assert_eq!(outcome, Outcome::PayloadVerified { block_root });
    assert!(!sink.halted.load(Ordering::SeqCst));

    let (outcome, core) = step(core, block_item(&child), &verify).await;
    assert!(matches!(outcome, Outcome::Ignored(_)), "{outcome:?}");
    assert!(sink.halted.load(Ordering::SeqCst), "the sink must halt");

    let finalized = Checkpoint {
        epoch: 1,
        root: child.message.tree_hash_root(),
    };
    let core = core.with_fork_choice(|store| set_finalized_checkpoint(store, finalized));
    *sink.answer.lock().unwrap() = Some(FcuOutcome {
        seq: 1,
        args: *sink.sent.lock().unwrap().last().unwrap(),
        response: ForkchoiceUpdatedResponse {
            status: Some(PayloadStatus {
                status: PayloadStatusKind::InvalidBlockHash as i32,
                ..Default::default()
            }),
            ..Default::default()
        },
    });
    let before = format!("{:?}", core.execution_statuses());
    let (_, core) = step(core, Item::Gossip, &verify).await;
    assert_eq!(format!("{:?}", core.execution_statuses()), before);
    assert!(sink.answer.lock().unwrap().is_some(), "no answer is taken");
}

/// The envelope of a payload that the EL accepts is in the env, with the bytes that came. One that
/// the EL refuses is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_is_stored_only_after_the_el_accepts_its_payload() {
    for valid in [true, false] {
        let el = El::start().await;
        let f = fixture();
        let (parent, post) = payload_block(&f, 0x31, 1);
        let dir = tempfile::tempdir().unwrap();
        let (files, _) = FileSet::open(dir.path()).unwrap();
        let env = open_env(dir.path());
        let store = store_with_anchor(&env, files, &export_block(0), &f.config);
        let verify = FakeVerify::new(Answer::Valid);
        let core = ready(f.core, &el).with_import_store(store);
        let core = commit_all(core, &[&parent], &verify).await;
        if !valid {
            let bid = &parent.message.body.signed_execution_payload_bid;
            el.answer(bid.message.block_hash, invalid_on(&post));
        }
        let (outcome, _) = step(core, envelope(&f.config, &parent, &post), &verify).await;
        let block_root = parent.message.tree_hash_root();
        let verified = outcome == Outcome::PayloadVerified { block_root };
        assert_eq!(verified, valid, "{outcome:?}");
        let want = envelope_of(&parent, &post, &f.config).as_ssz_bytes();
        let txn = env.begin_ro_txn().unwrap();
        let row = store_schema::envelopes::stored(&txn, &block_root.0).unwrap();
        assert_eq!(row.map(|row| row.ssz.into_owned()), valid.then_some(want));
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

/// The core that a start arms on `dir` and `env`, at the clock of `slot`, with no cl-verify. The
/// first start installs the anchor of `chain`.
fn start_at(chain: &Chain, dir: &Path, env: &Arc<WriterEnv>, slot: u64) -> Core {
    try_start_at(chain, dir, env, slot).unwrap_or_else(|err| panic!("the start: {err}"))
}

fn try_start_at(
    chain: &Chain,
    dir: &Path,
    env: &Arc<WriterEnv>,
    slot: u64,
) -> Result<Core, StoreError> {
    let (mut files, loaded) = FileSet::open(dir).unwrap();
    let store = if loaded.base.is_none() {
        let checkpoint = AnchorCheckpoint {
            root: chain.root().0,
            epoch: 0,
        };
        let base = BaseFiles {
            block: &chain.anchor.as_ssz_bytes(),
            state: &chain.state.as_ssz_bytes(),
            envelope: None,
        };
        files.install_anchor(checkpoint, &base).unwrap();
        chain.store(env, files)
    } else {
        ImportStore::new(Arc::clone(env), files, *chain.config.fork_schedule()).unwrap()
    };
    let genesis_ms = u128::from(chain.state.genesis_time) * 1000;
    let slot_ms = u128::from(chain.config.slot_duration_ms());
    let clock = SetClock::at(genesis_ms + u128::from(slot) * slot_ms);
    let core = ChainCore::from_anchor(
        chain.state.clone(),
        chain.anchor.clone(),
        chain.config.clone(),
    )
    .unwrap()
    .with_verify_timeout(VERIFY_TIMEOUT)
    .with_clock(clock.clock())
    .with_payload_gate(PermitAll);
    let budget = Arc::new(Budget::new(DiskBudget::default().caps()));
    arm_core(core, store, env, budget)
}

fn stamp_of(env: &WriterEnv) -> Stamp {
    let txn = env.begin_ro_txn().unwrap();
    store_schema::stamp::read(&txn).unwrap().expect("a stamp")
}

/// The stamp is the head that the view has, with the `seq` of its HEAD. A restart goes on from it. A
/// stamp that the store refuses holds the HEAD back, and the view stays at the head of its `seq`.
#[tokio::test]
async fn the_stamp_follows_the_head_over_a_restart() {
    let chain = Chain::new(|_| ());
    let block = chain.block(1, requests(vec![]), true);
    let root = block.message.tree_hash_root();
    for refused in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let env = open_env(dir.path());
        let events = ChainEvents::new(Minimal::slots_per_epoch());
        let (publisher, views) = Publisher::new(events.clone());
        let core = start_at(&chain, dir.path(), &env, 1)
            .with_payload_verified(chain.root())
            .with_publisher(publisher)
            .unwrap();
        // The installed stamp has 1.
        let anchor = stamp_of(&env);
        assert_eq!((anchor.head_seq, anchor.head_root), (2, chain.root().0));
        if refused {
            let ahead = Stamp {
                head_seq: 1_000,
                ..anchor
            };
            txn::commit(txn::begin(&env).unwrap(), Update::New(ahead)).unwrap();
        }
        let (outcome, core) =
            import_with(core, block.clone(), FakeVerify::new(Answer::Valid)).await;
        assert_eq!(outcome, committed(&block));
        let view = views.borrow().clone().unwrap();
        assert_eq!(core.head().block_root, root);
        let head = if refused { chain.root() } else { root };
        assert_eq!(view.head.block_root, head);
        drop(core);
        // The BLOCK is 3.
        let (seqs, stamped) = if refused {
            ((3, 2), 1_000)
        } else {
            ((4, 4), 4)
        };
        assert_eq!((events.seq(), view.seq), seqs);
        let stamp = stamp_of(&env);
        assert_eq!(stamp.head_seq, stamped);
        assert_eq!(stamp.head_root, head.0);
        assert_eq!(stamp.finalized_root, chain.root().0);

        let events = ChainEvents::new(Minimal::slots_per_epoch());
        let (publisher, _views) = Publisher::new(events.clone());
        let core = start_at(&chain, dir.path(), &env, 1);
        drop(core.with_publisher(publisher).unwrap());
        let stamp = stamp_of(&env);
        assert_eq!((stamp.head_seq, stamp.head_root), (stamped + 1, root.0));
        assert_eq!(events.seq(), stamped + 1);
    }
}

/// #1793: anyone can make a builder deposit with an invalid signature. The live import skips it,
/// and a restart that replays the block skips it too, with no cl-verify.
#[tokio::test]
async fn a_restart_replays_an_invalid_builder_deposit() {
    for (deposit, valid) in [(Deposit::Invalid, false), (Deposit::Valid, true)] {
        let (chain, requests) = chain_with(vec![builder_deposit(new_key(), 5, some_signature())]);
        // Slot 1 opens no epoch, so the block has no `states` row.
        let block = chain.block(1, requests, valid);
        let dir = tempfile::tempdir().unwrap();
        let env = open_env(dir.path());
        let verify = Verify::new(deposit);
        let core = start_at(&chain, dir.path(), &env, 1)
            .with_payload_verified(chain.root())
            .with_deposit_verifier(Arc::clone(&verify) as Arc<dyn DepositVerifier>);
        let (outcome, core) = import_with(core, block.clone(), verify).await;
        assert_eq!(outcome, committed(&block));
        drop(core);
        assert_eq!(state_epochs(&env), []);

        let restarted = start_at(&chain, dir.path(), &env, 1);
        let root = block.message.tree_hash_root();
        assert_eq!(restarted.head().block_root, root, "{deposit:?}");
        let mut post = restarted.state(&root).unwrap().clone();
        assert_eq!(state_root(&mut post).unwrap(), block.message.state_root);
        assert_eq!(post.builders.len(), usize::from(valid));
    }
}

/// #1793: a data directory from before the verdicts were stored, with an invalid builder deposit.
/// The start is refused, and the operator reads the block, the probable cause and the way out.
#[tokio::test]
async fn a_builder_deposit_without_a_stored_verdict_is_explained() {
    let request = builder_deposit(new_key(), 5, some_signature());
    let (chain, requests) = chain_with(vec![request.clone()]);
    let block = chain.block(1, requests, false);
    let dir = tempfile::tempdir().unwrap();
    let env = open_env(dir.path());
    let verify = Verify::new(Deposit::Invalid);
    let core = start_at(&chain, dir.path(), &env, 1)
        .with_payload_verified(chain.root())
        .with_deposit_verifier(Arc::clone(&verify) as Arc<dyn DepositVerifier>);
    let (outcome, core) = import_with(core, block.clone(), verify).await;
    assert_eq!(outcome, committed(&block));
    drop(core);
    let version = chain.config.genesis_fork_version();
    let deposit = builder_deposit_signature_set(&request, version).signing_root();
    let txn = txn::begin(&env).unwrap();
    let table = txn.open_table(Some(DEPOSIT_VERDICTS)).unwrap();
    let key = deposit_verdict_key(&deposit.0, &request.signature);
    assert!(txn.del(&table, key, None).unwrap());
    txn::commit(txn, Update::Carry).unwrap();

    let refused = try_start_at(&chain, dir.path(), &env, 1).map(|_| ());
    let err = refused.unwrap_err().to_string();
    let root = block.message.tree_hash_root();
    for part in [
        format!("block {root} did not replay at slot 1"),
        format!("no stored verdict for the deposit with the signing root {deposit}"),
        "The probable cause is".into(),
        "start with a new data directory from a checkpoint".into(),
    ] {
        assert!(err.contains(&part), "{part}: {err}");
    }
}

/// #1793: a restart that replays a block far after its parent starts at the post-state of the
/// parent. The live walk can start later, at a state that an earlier walk kept, past a boundary that
/// judged a deposit. The import stores the verdict of that deposit too.
#[tokio::test]
async fn a_walk_from_a_kept_state_stores_the_verdicts_before_it() {
    let chain = chain_with_pending_deposit();
    let dir = tempfile::tempdir().unwrap();
    let env = open_env(dir.path());
    let verify = Verify::new(Deposit::Invalid);
    let core = start_at(&chain, dir.path(), &env, 21)
        .with_payload_verified(chain.root())
        .with_deposit_verifier(Arc::clone(&verify) as Arc<dyn DepositVerifier>);
    // The walk passes slot 8, which judges the deposit, and keeps the state of slot 15.
    let mut refused = chain.block(20, requests(vec![]), false);
    refused.message.state_root = Root::ZERO;
    let (outcome, core) = import_with(core, refused, Arc::clone(&verify)).await;
    assert!(matches!(outcome, Outcome::Invalid(_)), "{outcome:?}");
    assert_eq!(
        core.advanced_state(&chain.root(), 2).map(|kept| kept.slot),
        Some(15)
    );
    assert_eq!(verdicts(&env), [] as [Vec<u8>; 0]);

    let block = chain.block(21, requests(vec![]), false);
    let (outcome, _core) = import_with(core, block.clone(), Arc::clone(&verify)).await;
    assert_eq!(outcome, committed(&block));
    let deposits = |call: &Call| matches!(call, Call::Deposits(_));
    assert_eq!(verify.calls().into_iter().filter(deposits).count(), 1);
    assert_eq!(verdicts(&env), [vec![0]], "the one deposit, invalid");
}

/// The values of the deposit verdicts in `env`.
fn verdicts(env: &WriterEnv) -> Vec<Vec<u8>> {
    let txn = env.begin_ro_txn().unwrap();
    let table = txn.open_table(Some(DEPOSIT_VERDICTS)).unwrap();
    let mut cursor = txn.cursor(&table).unwrap();
    let rows = cursor.iter::<Vec<u8>, Vec<u8>>();
    rows.map(|row| row.unwrap().1).collect()
}

/// The epochs of the snapshots in `env`, in order.
fn state_epochs(env: &WriterEnv) -> Vec<(u64, [u8; 32])> {
    let txn = env.begin_ro_txn().unwrap();
    let table = txn.open_table(Some(STATES)).unwrap();
    let mut rows = Vec::new();
    for row in txn.cursor(&table).unwrap().iter::<Vec<u8>, Vec<u8>>() {
        let (key, _) = row.unwrap();
        rows.push(decode_epoch_state_key(&key).unwrap());
    }
    rows.sort_unstable();
    rows
}

/// The core `arm_core` starts, which is the core `Installer::install` hands to its start
/// callback, writes the snapshot of an epoch's first imported block. Without the disk budget
/// on that core the block is stored and the states table stays empty.
#[tokio::test]
async fn epoch_first_import_writes_a_snapshot() {
    let chain = Chain::new(|_| ());
    let slot = Minimal::slots_per_epoch();
    let block = chain.block(slot, requests(vec![]), true);
    let dir = tempfile::tempdir().unwrap();
    let (mut files, _) = FileSet::open(dir.path()).unwrap();
    let env = open_env(dir.path());
    // `arm_core` restores from the durable anchor. Installer writes that anchor first.
    let state_ssz = chain.state.as_ssz_bytes();
    let block_ssz = chain.anchor.as_ssz_bytes();
    files
        .install_anchor(
            AnchorCheckpoint {
                root: chain.root().0,
                epoch: 0,
            },
            &BaseFiles {
                block: &block_ssz,
                state: &state_ssz,
                envelope: None,
            },
        )
        .unwrap();
    let store = chain.store(&env, files);
    let genesis_ms = u128::from(chain.state.genesis_time) * 1000;
    let slot_ms = u128::from(chain.config.slot_duration_ms());
    let clock = SetClock::at(genesis_ms + u128::from(block.message.slot) * slot_ms);
    let verify = Verify::new(Deposit::Valid);
    let core = ChainCore::from_anchor(
        chain.state.clone(),
        chain.anchor.clone(),
        chain.config.clone(),
    )
    .unwrap()
    .with_verify_timeout(VERIFY_TIMEOUT)
    .with_clock(clock.clock())
    .with_payload_gate(PermitAll)
    .with_payload_verified(chain.root())
    .with_deposit_verifier(Arc::clone(&verify) as Arc<dyn DepositVerifier>);
    let budget = Arc::new(Budget::new(DiskBudget::default().caps()));
    let core = arm_core(core, store, &env, budget).unwrap();
    let (outcome, core) = import_with(core, block.clone(), verify).await;
    assert_eq!(outcome, committed(&block));
    drop(core);
    let root = block.message.tree_hash_root();
    assert_eq!(stored(&env, root), Some(block.as_ssz_bytes()));
    let epoch = Minimal::epoch_at_slot(block.message.slot);
    assert_eq!(
        state_epochs(&env),
        vec![(epoch, block.message.state_root.0)],
        "an epoch-first import must store that epoch's snapshot"
    );
}

/// The anchor as [`Installer::install`] takes it.
fn anchor_request(chain: &Chain) -> pb::BootstrapRequest {
    let wire = |slot, payload_type: PayloadType, ssz| Wire {
        slot,
        payload_type: payload_type as i32,
        ssz,
        ..Default::default()
    };
    pb::BootstrapRequest {
        state: Some(wire(
            chain.state.slot,
            PayloadType::BeaconState,
            chain.state.as_ssz_bytes(),
        )),
        block: Some(wire(
            chain.anchor.message.slot,
            PayloadType::SignedBeaconBlock,
            chain.anchor.as_ssz_bytes(),
        )),
        payload_envelope: None,
    }
}

/// Installs `chain`'s anchor the way production does, with the caller's `budget`.
async fn install_armed(
    chain: &Chain,
    dir: &Path,
    env: Arc<WriterEnv>,
    budget: Arc<Budget>,
) -> Core {
    let (files, loaded) = FileSet::open(dir).unwrap();
    let deposits = Verify::new(Deposit::Valid);
    let parts = Parts {
        config: chain.config.clone(),
        genesis: Genesis {
            genesis_time: chain.state.genesis_time,
            genesis_validators_root: chain.state.genesis_validators_root.0,
        },
        env,
        deposits: Arc::clone(&deposits) as Arc<dyn DepositVerifier>,
        feeds: KeyFeeds::new(
            VerifyServiceClient::new(Endpoint::from_static("http://[::1]:1").connect_lazy()),
            v1_link(),
            watch::channel(false).1,
        ),
        runtime: Handle::current(),
        disk_budget: budget,
    };
    let cores = Arc::new(Mutex::new(Vec::new()));
    let started = Arc::clone(&cores);
    let installer = Arc::new(
        Installer::new(parts, files, &loaded, move |core| {
            started.lock().unwrap().push(core);
            Ok(())
        })
        .unwrap(),
    );
    let request = anchor_request(chain);
    tokio::task::spawn_blocking(move || installer.install(request))
        .await
        .unwrap()
        .expect("the anchor installs");
    let started = cores.lock().unwrap().pop();
    started.expect("the install starts a core")
}

/// The anchor block, one states row, and its counter, charged to an account the caller does not hold.
fn seed_states(env: &WriterEnv, chain: &Chain) -> Usage {
    let schedule = *chain.config.fork_schedule();
    let txn = txn::begin(env).unwrap();
    let (slot, root) =
        store_schema::blocks::put::<Minimal>(&txn, &schedule, &chain.anchor.as_ssz_bytes())
            .unwrap();
    let account = Budget::new(Caps::unlimited());
    let mut state = chain.state.clone();
    let written = state_snapshot::write(&txn, 0, &mut state, Branch::Canonical, &account).unwrap();
    let Snap::Stored {
        bytes,
        charged: true,
        ..
    } = written
    else {
        panic!("the seeded snapshot must be stored and charged, got {written:?}");
    };
    txn::commit(
        txn,
        Update::New(Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        }),
    )
    .unwrap();
    Usage { bytes, items: 1 }
}

fn states_usage(env: &WriterEnv) -> Usage {
    let txn = env.begin_ro_txn().unwrap();
    cl_chain::persist::budget::stored(&txn, Kind::States)
        .unwrap()
        .unwrap_or_default()
}

/// After `Installer::install` arms a core on an env that already holds states, the caller's
/// account mirrors the MDBX counter before any further write.
#[tokio::test(flavor = "multi_thread")]
async fn arming_loads_the_states_counter() {
    let chain = Chain::new(|_| ());
    let dir = tempfile::tempdir().unwrap();
    let env = open_env(dir.path());
    let seeded = seed_states(&env, &chain);
    assert!(
        seeded.bytes > 0,
        "the env must already hold a states counter"
    );
    assert!(
        !state_epochs(&env).is_empty(),
        "the env must already hold a states row"
    );
    let budget = Arc::new(Budget::new(DiskBudget::default().caps()));
    let core = install_armed(&chain, dir.path(), Arc::clone(&env), Arc::clone(&budget)).await;
    assert_eq!(
        budget.used(Kind::States),
        states_usage(&env),
        "arming must load the states counter before any write"
    );
    assert_eq!(budget.used(Kind::States), seeded);
    drop(core);
}

/// A snapshot the armed core refuses is counted on the same account the caller passed in.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_refusal_is_on_the_callers_budget() {
    let chain = Chain::new(|_| ());
    let dir = tempfile::tempdir().unwrap();
    let env = open_env(dir.path());
    let mut caps = Caps {
        aggregate: 0,
        headroom_percent: 0,
        ..Caps::unlimited()
    };
    caps.bytes[Kind::States as usize] = Some(0);
    let budget = Arc::new(Budget::new(caps));
    let core = install_armed(&chain, dir.path(), Arc::clone(&env), Arc::clone(&budget)).await;
    let slot = Minimal::slots_per_epoch();
    let block = chain.block(slot, requests(vec![]), true);
    let genesis_ms = u128::from(chain.state.genesis_time) * 1000;
    let slot_ms = u128::from(chain.config.slot_duration_ms());
    let clock = SetClock::at(genesis_ms + u128::from(block.message.slot) * slot_ms);
    let core = core
        .with_verify_timeout(VERIFY_TIMEOUT)
        .with_clock(clock.clock())
        .with_payload_gate(PermitAll)
        .with_payload_verified(chain.root());
    let (outcome, core) = import_with(core, block.clone(), Verify::new(Deposit::Valid)).await;
    assert_eq!(outcome, committed(&block));
    assert_eq!(budget.refusals(Kind::States, Branch::Canonical), 1);
    assert!(
        budget.reached(),
        "a refusal marks the caller's account reached"
    );
    drop(core);
    let root = block.message.tree_hash_root();
    assert_eq!(stored(&env, root), Some(block.as_ssz_bytes()));
    let epoch = Minimal::epoch_at_slot(block.message.slot);
    assert!(
        !state_epochs(&env).iter().any(|row| row.0 == epoch),
        "a refusal stores the block and no snapshot"
    );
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

/// A stream of import batches to an `ImportServer` over a core.
struct Batches {
    link: Link,
    tx: mpsc::Sender<pb::ImportBatchRequest>,
    rx: tonic::Streaming<pb::ImportBatchResponse>,
    out: Outstanding,
    seq: u64,
    credits: u32,
    core: CoreSender<Minimal>,
    writer: JoinHandle<Core>,
    stop: watch::Sender<bool>,
    _server: Connection,
}

impl Batches {
    async fn new<V: BlsVerifier + 'static>(
        core: Core,
        config: ChainConfig,
        verify: Arc<V>,
    ) -> Self {
        Self::on(core, config, verify, |server| server).await
    }

    /// [`Self::new`] on the server that `serve` makes of it.
    async fn on<V: BlsVerifier + 'static>(
        core: Core,
        config: ChainConfig,
        verify: Arc<V>,
        serve: impl FnOnce(ImportServer<Minimal>) -> ImportServer<Minimal>,
    ) -> Self {
        let state = core.state(&core.head().block_root).unwrap();
        let genesis = Genesis {
            genesis_time: state.genesis_time,
            genesis_validators_root: *state.genesis_validators_root,
        };
        let net = ChainNetwork::new("cl-chain/test", config, genesis).unwrap();
        let link = chain_link::<Minimal>(&net, system_ms()).unwrap();
        let (sender, items) = queue::<Minimal>(QUEUE);
        let writer = core.spawn(items, verify, Handle::current()).unwrap();
        let (stop, stopped) = watch::channel(false);
        let server = serve(ImportServer::new(link.clone(), sender.clone(), stopped));
        let routes = tonic::service::Routes::new(server.into_service());
        let server = Mode::InProcess.connect(Server::new(routes)).await;
        let (tx, frames) = mpsc::channel(8);
        let hello = pb::ImportBatchRequest::hello(link.local());
        tx.send(hello).await.unwrap();
        let mut rx = ImportServiceClient::new(server.transport.clone())
            .import_batch(ReceiverStream::new(frames))
            .await
            .unwrap()
            .into_inner();
        let hello = match rx.message().await.unwrap().unwrap().frame {
            Some(pb::import_batch_response::Frame::Hello(hello)) => hello,
            other => panic!("a hello, got {other:?}"),
        };
        Self {
            link,
            tx,
            rx,
            out: Outstanding::new(Generation::from_hello(&hello).unwrap(), 4),
            seq: 0,
            credits: 1,
            core: sender,
            writer,
            stop,
            _server: server,
        }
    }

    fn wire(&mut self, payload_type: PayloadType, slot: u64, ssz: Vec<u8>) -> Wire {
        self.seq += 1;
        Wire {
            fork_digest: self.link.fork_digest_at_slot(slot).unwrap().to_vec(),
            slot,
            ssz,
            payload_type: payload_type as i32,
            seq: self.seq,
            ..Default::default()
        }
    }

    fn blocks(&mut self, blocks: &[Block]) -> pb::ImportBatchRequestBody {
        let wire = |b: &Block| {
            let ssz = b.as_ssz_bytes();
            self.wire(PayloadType::SignedBeaconBlock, b.message.slot, ssz)
        };
        pb::ImportBatchRequestBody {
            batch_id: vec![7; 32],
            blocks: blocks.iter().map(wire).collect(),
            ..Default::default()
        }
    }

    fn with_envelope(
        &mut self,
        mut body: pb::ImportBatchRequestBody,
        envelope: &SignedExecutionPayloadEnvelope<Minimal>,
    ) -> pb::ImportBatchRequestBody {
        let slot = envelope.message.payload.slot_number;
        let kind = PayloadType::SignedExecutionPayloadEnvelope;
        let wire = self.wire(kind, slot, envelope.as_ssz_bytes());
        body.payload_envelopes.push(wire);
        body
    }

    async fn next(&mut self) -> Result<pb::ImportBatchResponseBody, Status> {
        match self.rx.message().await?.expect("a frame").frame {
            Some(pb::import_batch_response::Frame::Body(body)) => Ok(body),
            other => panic!("an answer, got {other:?}"),
        }
    }

    /// Sends `body` and gives its answer, which must have its fence and its batch ID. The credits
    /// follow the rule of `import.proto`, so a batch is never stuck without one.
    async fn import(&mut self, body: pb::ImportBatchRequestBody) -> pb::ImportBatchResponseBody {
        let (_, request) = self
            .out
            .issue(|tag| {
                let body = pb::ImportBatchRequestBody {
                    request_id: tag.request_id,
                    generation: tag.generation.get(),
                    ..body
                };
                let hashes = body.item_hashes();
                (body, hashes)
            })
            .unwrap();
        let batch_id = request.batch_id.clone();
        self.credits = self.credits.checked_sub(1).expect("a credit");
        let frame = pb::ImportBatchRequest::body(request);
        self.tx.send(frame).await.unwrap();
        let answer = self.next().await.unwrap();
        self.out.settle_body(&answer).expect("a fenced answer");
        assert_eq!(answer.batch_id, batch_id);
        self.credits += answer.credits;
        answer
    }

    /// Sends `body` as it is. The stream must fail with a contract violation.
    async fn refused(mut self, body: pb::ImportBatchRequestBody) {
        self.tx
            .send(pb::ImportBatchRequest::body(body))
            .await
            .unwrap();
        let status = self.next().await.unwrap_err();
        let error = ContractError::from_status(&status);
        assert_eq!(error.code(), ErrorCode::ContractViolation, "{status:?}");
    }

    async fn into_core(self) -> Core {
        let writer = self.writer;
        drop((self.core, self.tx, self.rx, self.stop, self._server));
        tokio::task::spawn_blocking(move || writer.join().unwrap())
            .await
            .unwrap()
    }
}

/// How many blocks the core has, and the error: its code, the failed root and the failed item.
type Answered = (u64, Option<(ErrorCode, Vec<u8>, Option<Failed>)>);

fn result(answer: &pb::ImportBatchResponseBody) -> Answered {
    let item = answer.failed_item.as_ref().map(|failed| failed.item);
    let Some(error) = &answer.error else {
        assert_eq!((&answer.failed_root, item), (&vec![], None));
        return (answer.imported, None);
    };
    let item = item.expect("an error has a failed item");
    let failed = (error.code(), answer.failed_root.clone(), item);
    (answer.imported, Some(failed))
}

/// The blocks of the devnet export after genesis, and a core on its genesis at slot 16 that
/// keeps its imports in `dir`.
fn devnet(dir: &Path) -> (Vec<Block>, Core, ChainConfig, Arc<WriterEnv>) {
    let blocks: Vec<Block> = (1..=16).filter(|s| *s != 3).map(export_block).collect();
    let f = fixture();
    let clock = SetClock::at(slot_start(&f, 16));
    let (files, _) = FileSet::open(dir).unwrap();
    let env = open_env(dir);
    let store = store_with_anchor(&env, files, &export_block(0), &f.config);
    let core = f.core.with_clock(clock.clock()).with_import_store(store);
    (blocks, core, f.config, env)
}

/// No peer has a column, and cl-verify is never asked.
struct NoColumns;

impl ColumnSource for NoColumns {
    async fn by_root(&self, _: Root, _: BTreeSet<u64>, _: Vec<String>, _: Duration) -> Fetched {
        Fetched::default()
    }
}

impl KzgVerifier for NoColumns {
    async fn verify_cells(&self, _: Vec<KzgCellProof>, _: Duration) -> KzgOutcome {
        panic!("no column came")
    }
}

/// #1514: the column fetch hears of each block that the core has, and of no refused one. The
/// blocks of the export have no blobs, so each one is complete at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_imported_block_is_told_to_the_column_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let (mut blocks, core, config, _env) = devnet(dir.path());
    blocks.truncate(3);
    blocks[2].message.state_root = Root::repeat_byte(0x66);
    let roots: Vec<Root> = blocks.iter().map(|b| b.message.tree_hash_root()).collect();
    let columns = tempfile::tempdir().unwrap();
    let inputs = Inputs {
        sampling: watch::channel(BTreeSet::from([1])).1,
        head: watch::channel(None).1,
        finalized: watch::channel(0).1,
    };
    let fetch = Fetcher::<Minimal, _, _>::new(
        Arc::new(NoColumns),
        Arc::new(NoColumns),
        Arc::new(ColumnWriter::open_seeded(columns.path()).unwrap()),
        inputs,
        Arc::new(|_| Duration::ZERO),
    )
    .spawn();

    let verify = FakeVerify::new(Answer::Valid);
    let serve = |server: ImportServer<Minimal>| server.with_column_fetch(fetch.clone());
    let mut batches = Batches::on(core, config, verify, serve).await;
    let body = batches.blocks(&blocks);
    assert_eq!(result(&batches.import(body).await).0, 2);
    batches.into_core().await;

    let mut results = fetch.results();
    let both = results.wait_for(|results| results.len() == 2);
    let results = both.await.unwrap().clone();
    let want = roots[..2].iter().map(|root| (*root, FetchResult::Complete));
    assert_eq!(results, want.collect());
}

/// The blocks that `dir` has a record of, in order.
fn recorded(dir: &Path) -> Vec<[u8; 32]> {
    let (_, loaded) = FileSet::open(dir).unwrap();
    loaded.imports.iter().map(|record| record.root).collect()
}

/// #1581: the first block that fails stops the batch. The answer has its index and its root, the
/// blocks before it stay committed, and the one after it is not imported. The same batch without
/// the fault then imports to its end: a block that is already committed counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batch_stops_at_first_failure() {
    let dir = tempfile::tempdir().unwrap();
    let (blocks, core, config, _env) = devnet(dir.path());
    let good = &blocks[..4];
    let mut bad = good.to_vec();
    bad[2].message.state_root = Root::repeat_byte(0x66);
    let roots: Vec<Root> = good.iter().map(|b| b.message.tree_hash_root()).collect();
    let bad_root = bad[2].message.tree_hash_root();

    let mut batches = Batches::new(core, config, FakeVerify::new(Answer::Valid)).await;
    let body = batches.blocks(&bad);
    let answer = batches.import(body).await;
    let failed = (
        ErrorCode::Invalid,
        bad_root.to_vec(),
        Some(Failed::Block(2)),
    );
    assert_eq!(result(&answer), (2, Some(failed)));

    let body = batches.blocks(good);
    let answer = batches.import(body).await;
    assert_eq!(result(&answer), (4, None));
    let core = batches.into_core().await;
    assert_eq!(core.head().block_root, roots[3]);
    assert!(!core.is_committed(&bad_root));
    drop(core);
    let want: Vec<[u8; 32]> = roots.iter().map(|root| root.0).collect();
    assert_eq!(recorded(dir.path()), want, "one record for each block");
}

/// The 15 blocks of the pinned minimal devnet export after genesis in one batch. It is a devnet,
/// not the Sepolia segment of #1581.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_devnet_epoch_imports_through_the_import_service() {
    let dir = tempfile::tempdir().unwrap();
    let (blocks, core, config, env) = devnet(dir.path());
    let mut batches = Batches::new(core, config, FakeVerify::new(Answer::Valid)).await;
    let body = batches.blocks(&blocks);
    let answer = batches.import(body).await;
    assert_eq!(result(&answer), (15, None), "{:?}", answer.error);
    let core = batches.into_core().await;
    let last = blocks.last().unwrap();
    assert_eq!(core.head().block_root, last.message.tree_hash_root());
    assert_eq!(core.head().state_root, last.message.state_root);
    drop(core);
    for block in &blocks {
        let root = block.message.tree_hash_root();
        assert_eq!(stored(&env, root), Some(block.as_ssz_bytes()));
    }
    assert_eq!(recorded(dir.path()).len(), 15);
}

/// A core where the payload `0x31` of the first block can verify, that block with its envelope,
/// and a child on the FULL and one on the EMPTY node of it.
async fn payloads(
    el: &El,
    data: DataAvailability,
) -> (
    Batches,
    Block,
    SignedExecutionPayloadEnvelope<Minimal>,
    [Block; 2],
) {
    let f = fixture();
    let (parent, post) = payload_block(&f, 0x31, 1);
    let (full, _) = full_child(&f, &parent, &post, 0x32);
    let (empty, _) = empty_child(&f.config, &parent, &post, 2, 0x33);
    let envelope = envelope_of(&parent, &post, &f.config);
    let core = ready(f.core, el).with_data_availability(Data(data));
    let batches = Batches::new(core, f.config, FakeVerify::new(Answer::Valid)).await;
    (batches, parent, envelope, [full, empty])
}

/// The envelope of a block goes to the core before the next block: a block on the FULL payload
/// imports. The same batch again imports nothing twice, and has no error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_child_finds_the_payload_of_its_parent_verified() {
    let el = El::start().await;
    let (mut batches, parent, envelope, [full, _]) =
        payloads(&el, DataAvailability::Available).await;
    for _ in 0..2 {
        let body = batches.blocks(&[parent.clone(), full.clone()]);
        let body = batches.with_envelope(body, &envelope);
        let answer = batches.import(body).await;
        assert_eq!(result(&answer), (2, None), "{:?}", answer.error);
        assert_eq!(el.new_payloads().len(), 1);
    }
    let core = batches.into_core().await;
    assert_eq!(core.head().block_root, full.message.tree_hash_root());
}

/// A payload whose data is not there does not stop the chain: a block on the EMPTY node of its
/// block imports. The answer still names the block of that envelope, with no proof against a peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_that_fails_stops_no_block_and_is_reported() {
    let el = El::start().await;
    let (mut batches, parent, envelope, [_, empty]) =
        payloads(&el, DataAvailability::Unavailable).await;
    let body = batches.blocks(&[parent.clone(), empty.clone()]);
    let body = batches.with_envelope(body, &envelope);
    let answer = batches.import(body).await;
    let failed = parent.message.tree_hash_root().to_vec();
    let item = Some(Failed::PayloadEnvelope(0));
    let want = (2, Some((ErrorCode::ResourceUnavailable, failed, item)));
    assert_eq!(result(&answer), want, "{:?}", answer.error);
    let core = batches.into_core().await;
    assert_eq!(core.head().block_root, empty.message.tree_hash_root());
}

/// A block on the FULL payload of its parent gets no verdict if the envelope of the parent failed:
/// the answer has the envelope, which is the cause, and the block to go on from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_that_stops_its_full_child_is_the_failed_item() {
    let el = El::start().await;
    let (mut batches, parent, envelope, [full, _]) =
        payloads(&el, DataAvailability::Available).await;
    let root = parent.message.tree_hash_root().to_vec();
    let mut invalid = envelope.clone();
    invalid.message.payload.gas_limit += 1;
    let item = Some(Failed::PayloadEnvelope(0));

    let body = batches.blocks(&[parent.clone(), full.clone()]);
    let body = batches.with_envelope(body, &invalid);
    let answer = batches.import(body).await;
    let failed = (ErrorCode::Invalid, root, item);
    assert_eq!(result(&answer), (1, Some(failed)), "{:?}", answer.error);

    let body = batches.blocks(std::slice::from_ref(&full));
    let mut body = batches.with_envelope(body, &envelope);
    body.payload_envelopes[0].ssz.truncate(100);
    let answer = batches.import(body).await;
    let failed = (ErrorCode::SszDecode, vec![], item);
    assert_eq!(result(&answer), (0, Some(failed)), "{:?}", answer.error);

    let body = batches.blocks(std::slice::from_ref(&full));
    let body = batches.with_envelope(body, &envelope);
    let answer = batches.import(body).await;
    assert_eq!(result(&answer), (1, None), "{:?}", answer.error);
}

/// The block `p` of slot 1, the block `empty` of slot 2 on its EMPTY node, and the block `full` of
/// slot 3 on its FULL node. `ep` and `ee` are the envelopes of `p` and `empty`, and `bad` is `ep`
/// with another gas limit, a proven violation.
struct Fork {
    p: Block,
    empty: Block,
    full: Block,
    ep: SignedExecutionPayloadEnvelope<Minimal>,
    ee: SignedExecutionPayloadEnvelope<Minimal>,
    bad: SignedExecutionPayloadEnvelope<Minimal>,
    post: el::State,
}

impl Fork {
    fn new() -> (Self, Core, ChainConfig) {
        let f = fixture();
        let (p, post) = payload_block(&f, 0x31, 1);
        let (empty, empty_post) = empty_child(&f.config, &p, &post, 2, 0x33);
        let (full, _) = full_child_at(&f.config, &p, &post, 3, 0x34);
        let ep = envelope_of(&p, &post, &f.config);
        let ee = envelope_of(&empty, &empty_post, &f.config);
        let mut bad = ep.clone();
        bad.message.payload.gas_limit += 1;
        let fork = Self {
            p,
            empty,
            full,
            ep,
            ee,
            bad,
            post,
        };
        (fork, f.core, f.config)
    }
}

/// A block on the FULL payload of `p` fails as the envelope of `p` failed. The answer has that
/// envelope, wherever it is in the list and whatever other envelopes failed: ones of an unknown
/// fork block, of a block in between, and a duplicate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_failed_item_is_the_envelope_of_the_parent() {
    type Pick = fn(&Fork) -> Vec<SignedExecutionPayloadEnvelope<Minimal>>;
    let cases: [(&str, bool, Pick, u32); 6] = [
        (
            "then a fork",
            false,
            |f| vec![f.bad.clone(), f.ee.clone()],
            0,
        ),
        (
            "out of order",
            false,
            |f| vec![f.ee.clone(), f.bad.clone()],
            1,
        ),
        (
            "twice, then a fork",
            false,
            |f| vec![f.bad.clone(), f.bad.clone(), f.ee.clone()],
            0,
        ),
        ("a block in between", true, |f| vec![f.bad.clone()], 0),
        (
            "a block in between that fails too",
            true,
            |f| {
                let mut other = f.ee.clone();
                other.message.payload.gas_limit += 1;
                vec![f.bad.clone(), other]
            },
            0,
        ),
        (
            "a block in between, out of order",
            true,
            |f| vec![f.ee.clone(), f.bad.clone()],
            1,
        ),
    ];
    let mut wrong = Vec::new();
    for (name, between, pick, at) in cases {
        let el = El::start().await;
        let (fork, core, config) = Fork::new();
        let verify = FakeVerify::new(Answer::Valid);
        let mut batches = Batches::new(ready(core, &el), config, verify).await;
        let mut blocks = vec![fork.p.clone(), fork.full.clone()];
        if between {
            blocks.insert(1, fork.empty.clone());
        }
        let imported = blocks.len() as u64 - 1;
        let mut body = batches.blocks(&blocks);
        for envelope in pick(&fork) {
            body = batches.with_envelope(body, &envelope);
        }
        let answer = batches.import(body).await;
        let root = fork.p.message.tree_hash_root().to_vec();
        let failed = (ErrorCode::Invalid, root, Some(Failed::PayloadEnvelope(at)));
        let want = (imported, Some(failed));
        if result(&answer) != want {
            wrong.push((name, answer.imported, answer.failed_item, answer.error));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The same if the EL finds the payload INVALID, and if the envelope does not decode: that one has
/// no root, and is found by the slot of its wire envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_envelope_of_the_parent_is_found_by_its_payload_or_its_slot() {
    let mut wrong = Vec::new();
    for decodes in [true, false] {
        let el = El::start().await;
        let (fork, core, config) = Fork::new();
        el.answer(hash(0x31), invalid_on(&fork.post));
        let verify = FakeVerify::new(Answer::Valid);
        let mut batches = Batches::new(ready(core, &el), config, verify).await;
        let body = batches.blocks(&[fork.p.clone(), fork.full.clone()]);
        let body = batches.with_envelope(body, &fork.ep);
        let mut body = batches.with_envelope(body, &fork.ee);
        let (code, root) = if decodes {
            (ErrorCode::Invalid, fork.p.message.tree_hash_root().to_vec())
        } else {
            body.payload_envelopes[0].ssz.truncate(100);
            (ErrorCode::SszDecode, vec![])
        };
        let answer = batches.import(body).await;
        let failed = (code, root, Some(Failed::PayloadEnvelope(0)));
        if result(&answer) != (1, Some(failed)) {
            wrong.push((decodes, answer.imported, answer.failed_item, answer.error));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A block that fails for another reason than the payload of its parent is the failed item, also
/// after a failed envelope: no verdict of cl-verify, and an import that did not reach the disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_that_fails_on_its_own_is_the_failed_item() {
    let mut wrong = Vec::new();
    for lost in [false, true] {
        let el = El::start().await;
        let (fork, core, config) = Fork::new();
        let dir = tempfile::tempdir().unwrap();
        let (files, _) = FileSet::open(dir.path()).unwrap();
        let env = open_env(dir.path());
        let commits = AtomicUsize::new(0);
        let store = store_with_anchor(&env, files, &export_block(0), &config)
            .with_before_commit(move || lost && commits.fetch_add(1, Ordering::SeqCst) == 1);
        let core = ready(core.with_import_store(store), &el)
            .with_data_availability(Data(DataAvailability::Unavailable));
        // The block of slot 1 takes two calls, and its envelope none.
        let third = if lost { Answer::Valid } else { Answer::Never };
        let verify = FakeVerify::answers(vec![Answer::Valid, Answer::Valid, third]);
        let mut batches = Batches::new(core, config, verify).await;
        let body = batches.blocks(&[fork.p.clone(), fork.empty.clone()]);
        let body = batches.with_envelope(body, &fork.ep);
        let answer = batches.import(body).await;
        let root = fork.empty.message.tree_hash_root().to_vec();
        let failed = (ErrorCode::ResourceUnavailable, root, Some(Failed::Block(1)));
        if result(&answer) != (1, Some(failed)) {
            wrong.push((lost, answer.imported, answer.failed_item, answer.error));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A batch of envelopes only: `imported` is the number of blocks, 0, with an error and without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_of_envelopes_only_names_the_one_that_failed() {
    let el = El::start().await;
    let (mut batches, parent, envelope, _) = payloads(&el, DataAvailability::Available).await;
    let root = parent.message.tree_hash_root().to_vec();
    let body = batches.with_envelope(Default::default(), &envelope);
    let answer = batches.import(body).await;
    let item = Some(Failed::PayloadEnvelope(0));
    let failed = (ErrorCode::NotFound, root, item);
    assert_eq!(result(&answer), (0, Some(failed)), "{:?}", answer.error);

    let body = batches.blocks(&[parent]);
    assert_eq!(result(&batches.import(body).await), (1, None));
    for _ in 0..2 {
        let body = batches.with_envelope(Default::default(), &envelope);
        assert_eq!(result(&batches.import(body).await), (0, None));
    }
}

/// Only a proven violation has a code that blames a peer. Nothing here is imported.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_proven_violation_blames_a_peer() {
    let dir = tempfile::tempdir().unwrap();
    let (blocks, core, config, _env) = devnet(dir.path());
    let mut batches = Batches::new(core, config, FakeVerify::new(Answer::Never)).await;
    let first = &blocks[..1];
    let root = first[0].message.tree_hash_root().to_vec();
    let orphan = &blocks[1..2];
    let orphan_root = orphan[0].message.tree_hash_root().to_vec();
    let unavailable = ErrorCode::ResourceUnavailable;

    let mut cases = Vec::new();
    cases.push(("no verdict", batches.blocks(first), unavailable, root));
    let body = batches.blocks(orphan);
    cases.push(("an unknown parent", body, ErrorCode::NotFound, orphan_root));
    let mut body = batches.blocks(first);
    body.blocks[0].ssz.truncate(200);
    cases.push(("no block", body, ErrorCode::SszDecode, vec![]));
    let mut body = batches.blocks(first);
    body.blocks[0].slot = 2;
    cases.push(("another slot", body, unavailable, vec![]));
    let mut body = batches.blocks(first);
    body.blocks[0].fork_digest = vec![0; 4];
    cases.push((
        "another digest",
        body,
        ErrorCode::ForkDigestMismatch,
        vec![],
    ));
    let mut body = batches.blocks(first);
    body.blocks[0].payload_type = PayloadType::SignedVoluntaryExit as i32;
    cases.push(("another type", body, unavailable, vec![]));
    let mut body = batches.blocks(first);
    body.blocks[0].payload_type = 99;
    cases.push(("an unknown type", body, unavailable, vec![]));
    for (name, body, code, root) in cases {
        let answer = batches.import(body).await;
        let failed = (code, root, Some(Failed::Block(0)));
        assert_eq!(result(&answer), (0, Some(failed)), "{name}");
    }
    let mut backfill = batches.blocks(first);
    backfill.backfill = true;
    let mut columns = batches.blocks(first);
    columns.data_columns = vec![batches.wire(PayloadType::DataColumnSidecar, 1, vec![1])];
    let only = pb::ImportBatchRequestBody {
        data_columns: vec![batches.wire(PayloadType::DataColumnSidecar, 1, vec![1])],
        ..Default::default()
    };
    let column = Some(Failed::DataColumn(0));
    for (name, body, item) in [
        ("backfill", backfill, None),
        ("data columns", columns, column),
        ("data columns only", only, column),
    ] {
        let answer = batches.import(body).await;
        let failed = (unavailable, vec![], item);
        assert_eq!(result(&answer), (0, Some(failed)), "{name}");
    }
    let core = batches.into_core().await;
    assert_eq!(core.pre_states(), 1);
    drop(core);
    assert!(recorded(dir.path()).is_empty());
}

/// A core that halted takes no block, also not one that it has: no proof against a peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_halted_core_blames_no_peer() {
    let chain = Chain::new(|_| ());
    let block = chain.block(1, requests(vec![]), true);
    let dir = tempfile::tempdir().unwrap();
    let (files, _) = FileSet::open(dir.path()).unwrap();
    let store = chain
        .store(&open_env(dir.path()), files)
        .with_before_commit(|| true);
    let verify = Verify::new(Deposit::Valid);
    let core = chain.core(store, &verify);
    let mut batches = Batches::new(core, chain.config.clone(), verify).await;
    for block in [block.clone(), chain.anchor.clone()] {
        let body = batches.blocks(std::slice::from_ref(&block));
        let answer = batches.import(body).await;
        assert_eq!(answer.imported, 0);
        let error = answer.error.unwrap();
        assert_eq!(error.code(), ErrorCode::ResourceUnavailable);
        assert!(error.detail.contains("did not reach the disk"), "{error:?}");
    }
}

/// A batch that breaks the contract fails the stream, and a stop ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_rules_fail_the_stream() {
    let start = || async {
        let f = fixture();
        Batches::new(f.core, f.config, FakeVerify::new(Answer::Valid)).await
    };
    let tagged = |batches: &Batches| pb::ImportBatchRequestBody {
        request_id: 1,
        generation: batches.out.generation().get(),
        ..Default::default()
    };
    type Edit = fn(&mut pb::ImportBatchRequestBody);
    let edits: [Edit; 5] = [
        |body| body.request_id = 0,
        |body| body.generation ^= 1,
        |body| body.batch_id = vec![0; 33],
        |body| body.blocks = vec![Wire::default(); MAX_BATCH_BLOCKS + 1],
        |body| body.payload_envelopes = vec![Wire::default(); MAX_BATCH_BLOCKS + 1],
    ];
    for edit in edits {
        let mut batches = start().await;
        let mut body = tagged(&batches);
        edit(&mut body);
        let envelopes = body.blocks.iter_mut().chain(&mut body.payload_envelopes);
        for (wire, seq) in envelopes.zip(1..) {
            wire.seq = seq;
            wire.payload_type = PayloadType::SignedBeaconBlock as i32;
        }
        batches.seq = 0;
        batches.refused(body).await;
    }
    let mut batches = start().await;
    let body = batches.blocks(&[]);
    assert_eq!(result(&batches.import(body).await), (0, None));
    let again = tagged(&batches);
    batches.refused(again).await;

    let mut batches = start().await;
    batches.stop.send(true).unwrap();
    let status = batches.next().await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
}
