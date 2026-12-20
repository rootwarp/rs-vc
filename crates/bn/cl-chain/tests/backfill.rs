//! The import of the blocks below the anchor (`cl_chain::import::backfill`): the roots before the
//! signatures, the signatures before the store, and how far down the store says it goes.
//!
//! The blocks are copies of a block of the pinned export on each other: a backfill runs no state
//! transition. A fake cl-verify gives each verdict. `tests/service.rs` has the real one, with the blocks
//! and the signatures of the export.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::core::{queue, ChainCore, CoreSender, Served};
use cl_chain::import::backfill::{Backfill, BackfillError, MAX_PART_BLOCKS, MAX_PART_BYTES};
use cl_chain::import::block::schedule_proposer_domain;
use cl_chain::import::store::ImportStore;
use cl_chain::network::ChainNetwork;
use cl_chain::persist::budget::{Floor, FloorWatcher, FsSpace, FsStats, GIB, MIB};
use cl_chain::persist::durable::FileSet;
use cl_chain::verify::client::{BlsOutcome, BlsVerifier, MAX_BLS_SETS};
use consensus_types::fulu::Transaction;
use consensus_types::gloas::SignedBeaconBlock;
use consensus_types::primitives::Root;
use consensus_types::signing::{compute_domain, compute_signing_root, DOMAIN_BEACON_PROPOSER};
use consensus_types::{EthSpec, Minimal};
use ethswarm_proto::chain as pb;
use ethswarm_proto::verify::BlsSet;
use network_config::{ChainConfig, Genesis};
use ssz::Encode;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::keys::{BACKFILL_COMPLETE_KEY, OLDEST_SLOT_KEY};
use store_schema::stamp::Stamp;
use store_schema::tables::META;
use store_schema::txn::{self, Update};
use store_schema::{backfill, finalized};
use support::{export_block, fixture, orphan, Answer, FakeVerify, SetClock, QUEUE, VERIFY_TIMEOUT};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::time::Instant;
use tree_hash::TreeHash;

type Block = SignedBeaconBlock<Minimal>;

/// The config of the export with the values of the serve window, which is then 262 epochs.
fn config() -> ChainConfig {
    gloas_from(0)
}

/// [`config`] with the fork to Gloas at `epoch`, and Fulu before it.
fn gloas_from(epoch: u64) -> ChainConfig {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testing/replay/config.yaml"
    );
    let yaml = std::fs::read_to_string(path).unwrap();
    let fork = "GLOAS_FORK_EPOCH: 0";
    assert!(yaml.contains(fork));
    let yaml = yaml.replace(fork, &format!("GLOAS_FORK_EPOCH: {epoch}"))
        + "MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256\n\
           CHURN_LIMIT_QUOTIENT_GLOAS: 16\n\
           CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 32\n";
    ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap()
}

const WINDOW_EPOCHS: u64 = 262;
const GENESIS: Genesis = Genesis {
    genesis_time: 1_000,
    genesis_validators_root: [5; 32],
};

/// The time at which the window starts at the first slot of `epoch`.
fn window_at(epoch: u64) -> u128 {
    let slot = (epoch + WINDOW_EPOCHS) * Minimal::slots_per_epoch();
    u128::from(GENESIS.genesis_time * 1_000 + slot * config().slot_duration_ms())
}

/// Blocks at `slots`, each one on the one before.
fn chain(slots: impl IntoIterator<Item = u64>) -> Vec<Block> {
    let block = export_block(1);
    let mut parent = Root::repeat_byte(0x77);
    let at = |slot| {
        let mut block = block.clone();
        block.message.slot = slot;
        block.message.parent_root = parent;
        block.message.proposer_index = slot % 64;
        parent = root(&block);
        block
    };
    slots.into_iter().map(at).collect()
}

fn root(block: &Block) -> Root {
    block.message.tree_hash_root()
}

/// A Fulu block at `slot` on `parent` with `bytes` in one transaction: its root and its SSZ.
fn fulu(slot: u64, parent: Root, bytes: usize) -> (Root, Vec<u8>) {
    let mut block = p2p_wire::testkit::fulu_block::<Minimal>(slot);
    block.message.parent_root = parent;
    let transaction: Transaction<Minimal> = vec![7; bytes].try_into().unwrap();
    block.message.body.execution_payload.transactions = vec![transaction].try_into().unwrap();
    (block.message.tree_hash_root(), block.as_ssz_bytes())
}

fn ssz(blocks: &[Block]) -> Vec<Vec<u8>> {
    blocks.iter().map(Encode::as_ssz_bytes).collect()
}

/// The free bytes of a volume of 100 GiB.
#[derive(Clone, Debug)]
struct Volume(Arc<AtomicU64>);

impl FsStats for Volume {
    fn space(&self, _: &Path) -> std::io::Result<FsSpace> {
        let free = self.0.load(Ordering::SeqCst);
        let total = 100 * GIB;
        Ok(FsSpace { free, total })
    }
}

/// A backfill into a running core, whose store has one block: the anchor.
struct Node {
    backfill: Backfill<Minimal>,
    env: Arc<WriterEnv>,
    verify: Arc<FakeVerify>,
    clock: SetClock,
    free: Arc<AtomicU64>,
    floor: Arc<FloorWatcher>,
    commits: Arc<AtomicUsize>,
    sender: CoreSender<Minimal>,
    core: JoinHandle<ChainCore<Minimal>>,
}

/// The hook of [`Setup::before_commit`].
type BeforeCommit = Box<dyn Fn(usize, &AtomicU64) -> bool + Send>;

/// What a [`Node`] has that is not the same in each test.
struct Setup {
    config: ChainConfig,
    /// [`Floor::sync_over_bytes`].
    sync_over_bytes: u64,
    /// Called before each commit with its number, from 1 on, and the free bytes of the volume. `true`
    /// stops that commit.
    before_commit: BeforeCommit,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            config: config(),
            sync_over_bytes: 16 * MIB,
            before_commit: Box::new(|_, _| false),
        }
    }
}

impl Node {
    /// On a new store in `dir`.
    fn new(dir: &Path, anchor: &Block, verify: Arc<FakeVerify>) -> Self {
        Self::with(dir, &anchor.as_ssz_bytes(), verify, Setup::default())
    }

    /// [`Self::new`] with `setup`, on the anchor of the SSZ `anchor`.
    fn with(dir: &Path, anchor: &[u8], verify: Arc<FakeVerify>, setup: Setup) -> Self {
        let env = open(dir);
        let txn = txn::begin(&env).unwrap();
        let schedule = *setup.config.fork_schedule();
        let (slot, root) = store_schema::blocks::put::<Minimal>(&txn, &schedule, anchor).unwrap();
        backfill::start(&txn, slot).unwrap();
        let stamp = Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        };
        txn::commit(txn, Update::New(stamp)).unwrap();
        Self::on(env, dir, verify, setup)
    }

    /// On the store `env`. The window starts at slot 1.
    fn on(env: Arc<WriterEnv>, dir: &Path, verify: Arc<FakeVerify>, setup: Setup) -> Self {
        let Setup {
            config,
            sync_over_bytes,
            before_commit,
        } = setup;
        let (files, _) = FileSet::open(dir).unwrap();
        let free = Arc::new(AtomicU64::new(20 * GIB));
        let space = Arc::clone(&free);
        let commits = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&commits);
        let store = ImportStore::new(Arc::clone(&env), files, *config.fork_schedule())
            .unwrap()
            .with_before_commit(move || {
                before_commit(count.fetch_add(1, Ordering::SeqCst) + 1, &space)
            });
        let floor = Floor {
            min_bytes: 10 * GIB,
            percent: 0,
            hysteresis_bytes: 0,
            sync_over_bytes,
        };
        let volume = Box::new(Volume(Arc::clone(&free)));
        let floor = Arc::new(FloorWatcher::new("/", volume, floor));
        // The fork choice of the core is on another chain. No block here goes to it.
        let core = fixture()
            .core
            .with_import_store(store)
            .with_floor(Arc::clone(&floor));
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let of_core = FakeVerify::new(Answer::Never);
        let core = core.spawn(queue, of_core, Handle::current()).unwrap();
        let clock = SetClock::at(window_at(0));
        let network = ChainNetwork::new("test", config, GENESIS).unwrap();
        let backfill = Backfill::new(
            sender.clone(),
            Arc::clone(&env),
            network.params(),
            Arc::clone(&verify),
            VERIFY_TIMEOUT,
            clock.clock(),
        );
        Self {
            backfill,
            env,
            verify,
            clock,
            free,
            floor,
            commits,
            sender,
            core,
        }
    }

    async fn import(&self, blocks: &[Block]) -> Result<(), BackfillError> {
        self.backfill.import_backfill(ssz(blocks)).await
    }

    fn commits(&self) -> usize {
        self.commits.load(Ordering::SeqCst)
    }

    /// The oldest slot and the window flag.
    fn progress(&self) -> (u64, bool) {
        let progress = self.backfill.progress().unwrap().unwrap();
        (progress.oldest_slot, progress.window_complete)
    }

    /// The number of sets in each call to cl-verify.
    fn asked(&self) -> Vec<usize> {
        self.verify.calls().iter().map(Vec::len).collect()
    }

    /// Nothing but the anchor is stored.
    fn assert_only(&self, anchor: &Block, others: &[Block]) {
        assert_eq!(self.commits(), 0);
        assert_eq!(self.progress(), (anchor.message.slot, false));
        for block in others {
            assert!(!self.holds(block));
        }
    }

    /// `block` is stored, and a reader finds it at its slot.
    fn holds(&self, block: &Block) -> bool {
        let txn = self.env.begin_ro_txn().unwrap();
        let root = root(block).0;
        let stored = store_schema::blocks::stored(&txn, &root).unwrap();
        let Some(stored) = stored else {
            return false;
        };
        assert_eq!(*stored.ssz, block.as_ssz_bytes());
        let slot = block.message.slot;
        assert_eq!(finalized::root_at(&txn, slot).unwrap(), Some(root));
        assert!(finalized::indexed_from(&txn).unwrap().unwrap() <= slot);
        true
    }

    /// Stops the core, and closes the store.
    fn stop(self) {
        let Self {
            backfill,
            sender,
            core,
            ..
        } = self;
        drop((backfill, sender));
        drop(core.join().unwrap());
    }
}

fn open(dir: &Path) -> Arc<WriterEnv> {
    let options = WriterOptions {
        max_size: MIN_MAX_SIZE,
    };
    Arc::new(open_writer(&dir.join("env"), options).unwrap())
}

/// A batch with one block that is not the parent of the next one gets no call to cl-verify, and nothing
/// of it is stored. So does one whose last block is not the parent of the anchor, one with bytes that
/// are no block, and one with the genesis block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_root_no_bls() {
    let chain = chain(0..=12);
    let (anchor, below) = chain.split_last().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), anchor, FakeVerify::new(Answer::Valid));

    let mut broken = below[1..].to_vec();
    broken[4].message.body.graffiti.0[0] ^= 1;
    let bad = root(&broken[4]);
    let error = node.import(&broken).await.unwrap_err();
    assert!(
        matches!(error, BackfillError::NotLinked { at: 4, root, slot: 5 } if root == bad),
        "{error:?}"
    );
    // Blocks of the chain, with one left out.
    let mut gap = below[1..].to_vec();
    gap.remove(6);
    let error = node.import(&gap).await.unwrap_err();
    assert!(
        matches!(error, BackfillError::NotLinked { at: 5, slot: 6, .. }),
        "{error:?}"
    );
    let error = node.import(&below[1..11]).await.unwrap_err();
    assert!(
        matches!(
            error,
            BackfillError::NotNext {
                at: 9,
                slot: 10,
                ..
            }
        ),
        "{error:?}"
    );
    let mut bytes = ssz(&below[1..]);
    bytes[3].truncate(200);
    let error = node.backfill.import_backfill(bytes).await.unwrap_err();
    assert!(
        matches!(error, BackfillError::Decode { at: 3, .. }),
        "{error:?}"
    );
    let error = node.import(below).await.unwrap_err();
    assert!(
        matches!(error, BackfillError::Genesis { at: 0 }),
        "{error:?}"
    );
    assert!(node.verify.calls().is_empty());
    node.assert_only(anchor, below);
}

/// Each block of a batch is the parent of the block after it, also where the chain has both. A gap, a
/// block that comes twice and another order refuse the batch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_is_in_order_also_where_it_is_stored() {
    let chain = chain(1..=9);
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), &chain[8], FakeVerify::new(Answer::Valid));
    node.import(&chain[4..]).await.unwrap();
    let of = |slots: &[usize]| -> Vec<Block> {
        slots.iter().map(|slot| chain[slot - 1].clone()).collect()
    };
    // The slots of the batch, and the index of the block that is not in its place.
    for (slots, bad) in [
        (&[4, 9][..], 0),
        (&[4, 5, 7], 1),
        (&[5, 4], 0),
        (&[6, 5, 7], 1),
        (&[4, 4], 0),
        (&[4, 5, 5], 1),
    ] {
        let error = node.import(&of(slots)).await.unwrap_err();
        assert!(
            matches!(error, BackfillError::NotLinked { at, .. } if at == bad),
            "{slots:?}: {error:?}"
        );
    }
    assert_eq!((node.progress(), node.commits()), ((5, false), 1));
    assert_eq!(node.asked(), [4], "only the first batch");
    node.import(&of(&[3, 4, 5, 6])).await.unwrap();
    assert_eq!(node.progress(), (3, false));
}

/// A cl-verify with no verdict.
struct NoVerdict;

impl BlsVerifier for NoVerdict {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        BlsOutcome::NoVerdict("the stream is closed".into())
    }
}

/// No verdict of cl-verify stores nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_verdict_stores_nothing() {
    let chain = chain(1..=5);
    let (anchor, below) = chain.split_last().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), anchor, FakeVerify::new(Answer::Valid));
    let network = ChainNetwork::new("test", config(), GENESIS).unwrap();
    let backfill = Backfill::new(
        node.sender.clone(),
        Arc::clone(&node.env),
        network.params(),
        Arc::new(NoVerdict),
        VERIFY_TIMEOUT,
        node.clock.clock(),
    );
    let error = backfill.import_backfill(ssz(below)).await.unwrap_err();
    assert!(
        matches!(&error, BackfillError::NoVerdict(why) if why.contains("is closed")),
        "{error:?}"
    );
    node.assert_only(anchor, below);
}

/// A batch over the fork to Gloas: each signature has the domain of the fork of its own slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_block_has_the_domain_of_its_own_fork() {
    // Epoch 2 starts at slot 16.
    let setup = Setup {
        config: gloas_from(2),
        ..Setup::default()
    };
    let mut parent = Root::repeat_byte(0x77);
    let (mut roots, mut batch) = (Vec::new(), Vec::new());
    for slot in 13..=19 {
        let bytes;
        (parent, bytes) = if slot < 16 {
            fulu(slot, parent, 1)
        } else {
            let mut block = export_block(1);
            block.message.slot = slot;
            block.message.parent_root = parent;
            (root(&block), block.as_ssz_bytes())
        };
        roots.push(parent);
        batch.push(bytes);
    }
    let anchor = batch.pop().unwrap();
    roots.pop();
    let dir = tempfile::tempdir().unwrap();
    let verify = FakeVerify::new(Answer::Valid);
    let node = Node::with(dir.path(), &anchor, verify, setup);
    node.backfill.import_backfill(batch).await.unwrap();
    assert_eq!(node.progress(), (13, false));
    let (fulu, gloas) = ([6, 0, 0, 1], [7, 0, 0, 1]);
    let versions = [fulu, fulu, fulu, gloas, gloas, gloas];
    let genesis = Root::from(GENESIS.genesis_validators_root);
    let want = roots.iter().zip(versions).map(|(root, version)| {
        let domain = compute_domain(DOMAIN_BEACON_PROPOSER, version, genesis);
        compute_signing_root(root, domain).to_vec()
    });
    let calls = node.verify.calls();
    assert_eq!(calls.len(), 1);
    let asked = calls[0].iter().rev().map(|set| set.signing_root.clone());
    assert_eq!(asked.collect::<Vec<_>>(), want.collect::<Vec<_>>());
}

/// Good roots and a signature that is not valid: nothing of the batch is stored, also if the calls
/// before it are VALID.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_bad_signature_rejects_batch() {
    let last = MAX_BLS_SETS as u64 + 2;
    let chain = chain(1..=last);
    let (anchor, below) = chain.split_last().unwrap();
    let verify = FakeVerify::answers(vec![Answer::Valid, Answer::Invalid]);
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), anchor, verify);
    let error = node.import(below).await.unwrap_err();
    assert!(matches!(error, BackfillError::BadSignature), "{error:?}");
    assert_eq!(node.asked(), [MAX_BLS_SETS, 1]);
    node.assert_only(anchor, below);
}

/// `window_complete` is set exactly when a stored block is at the first slot of the window or below it.
/// An empty slot there leaves it unset, until the window is past the slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn window_complete_flag() {
    // Slot 8 is the first one of epoch 1. The chain has no block there.
    let chain = chain([7, 9, 10, 11]);
    let (anchor, below) = chain.split_last().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), anchor, FakeVerify::new(Answer::Valid));
    node.clock.set(window_at(1));
    assert_eq!(node.progress(), (11, false));
    node.import(&below[1..]).await.unwrap();
    assert_eq!(node.progress(), (9, false), "slot 8 can have a block");
    node.import(&[]).await.unwrap();
    assert_eq!(node.progress(), (9, false));
    // The last millisecond of that window.
    node.clock.set(window_at(2) - 1);
    node.import(&[]).await.unwrap();
    assert_eq!(node.progress(), (9, false));
    node.import(&below[..1]).await.unwrap();
    assert_eq!(node.progress(), (7, true));
    // It stays.
    node.clock.set(window_at(0));
    node.import(&[]).await.unwrap();
    assert_eq!(node.progress(), (7, true));

    // The window moves past the empty slot.
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), anchor, FakeVerify::new(Answer::Valid));
    node.clock.set(window_at(1));
    node.import(&below[1..]).await.unwrap();
    node.clock.set(window_at(2));
    node.import(&[]).await.unwrap();
    assert_eq!(node.progress(), (9, true));

    // The window starts at slot 1 at the earliest, and its block can be at that slot.
    let chain = self::chain([1, 2, 3]);
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), &chain[2], FakeVerify::new(Answer::Valid));
    node.import(&chain[1..2]).await.unwrap();
    assert_eq!(node.progress(), (2, false));
    node.import(&chain[..1]).await.unwrap();
    assert_eq!(node.progress(), (1, true));
}

/// Each block has one set: its proposer by index, with no key, and the block root in the proposer domain.
/// A batch can come again, and only new blocks get a set. The store takes it in parts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_new_blocks_are_checked_and_stored() {
    let last = 2 * MAX_PART_BLOCKS as u64 + 2;
    let chain = chain(1..=last);
    let (anchor, below) = chain.split_last().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), anchor, FakeVerify::new(Answer::Valid));
    let (low, high) = below.split_at(2);
    node.import(high).await.unwrap();
    assert_eq!(node.commits(), 2);
    let stored = node.backfill.progress().unwrap().unwrap();
    let want = pb::BackfillProgress {
        oldest_slot: 3,
        oldest_parent_root: root(&low[1]).to_vec(),
        window_complete: false,
    };
    assert_eq!(stored, want);

    node.import(&chain).await.unwrap();
    assert!(chain.iter().all(|block| node.holds(block)));
    assert_eq!((node.progress(), node.commits()), ((1, true), 3));
    node.import(below).await.unwrap();
    assert_eq!(node.commits(), 3, "nothing is new");

    let calls = node.verify.calls();
    assert_eq!(node.asked(), [high.len(), 2]);
    let sets = calls.iter().flatten();
    for (set, block) in sets.zip(below.iter().rev()) {
        let epoch = Minimal::epoch_at_slot(block.message.slot);
        let genesis = Root::from(GENESIS.genesis_validators_root);
        let domain = schedule_proposer_domain(&config(), epoch, genesis).unwrap();
        let signing_root = compute_signing_root(&block.message, domain);
        assert_eq!(set.signing_root, signing_root.to_vec());
        assert_eq!(set.signature, block.signature.to_vec());
        let signer = &set.signers[0];
        assert_eq!(set.signers.len(), 1);
        assert_eq!(signer.validator_index, block.message.proposer_index);
        assert!(signer.inline_pubkey.is_empty());
    }
}

/// A process that starts again on the store goes on from `oldest_slot`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_goes_on_from_the_oldest_slot() {
    let chain = chain(1..=9);
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), &chain[8], FakeVerify::new(Answer::Valid));
    node.import(&chain[4..8]).await.unwrap();
    node.stop();

    let node = Node::on(
        open(dir.path()),
        dir.path(),
        FakeVerify::new(Answer::Valid),
        Setup::default(),
    );
    assert_eq!(node.progress(), (5, false));
    node.import(&chain[..4]).await.unwrap();
    assert_eq!(node.progress(), (1, true));
    assert!(chain.iter().all(|block| node.holds(block)));
}

/// Below the reserved floor the core stores no block, and it does not halt. The same batch is good once
/// there is room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_floor_refuses_a_backfill() {
    let chain = chain(1..=5);
    let (anchor, below) = chain.split_last().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(dir.path(), anchor, FakeVerify::new(Answer::Valid));
    node.free.store(10 * GIB - 1, Ordering::SeqCst);
    assert!(!node.floor.tick().unwrap());
    let error = node.import(below).await.unwrap_err();
    assert!(
        matches!(&error, BackfillError::Store(why) if why.contains("reserved floor")),
        "{error:?}"
    );
    node.assert_only(anchor, below);
    node.free.store(20 * GIB, Ordering::SeqCst);
    assert!(node.floor.tick().unwrap());
    node.import(below).await.unwrap();
    assert_eq!(node.progress(), (1, true));
}

/// A store with no room for the rows has none of them. A chain from genesis still has its whole window,
/// and one from slot 1 has not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_from_genesis_is_complete_without_the_rows() {
    for (first, complete) in [(0, true), (1, false)] {
        let dir = tempfile::tempdir().unwrap();
        let verify = FakeVerify::new(Answer::Valid);
        let node = Node::new(dir.path(), &chain([first])[0], verify);
        assert_eq!(node.progress(), (first, complete));
        let txn = node.env.raw_env().begin_rw_txn().unwrap();
        let meta = txn.open_table(Some(META)).unwrap();
        for key in [OLDEST_SLOT_KEY, BACKFILL_COMPLETE_KEY] {
            txn.del(&meta, key, None).unwrap();
        }
        txn.commit().unwrap();
        let rows = node.env.begin_ro_txn().unwrap();
        assert_eq!(backfill::oldest_slot(&rows).unwrap(), None);
        assert_eq!(backfill::complete_from(&rows).unwrap(), None);
        assert_eq!(node.progress(), (first, complete));
    }
}

/// Three parts of 32 blocks and fewer, each of them far below the sync threshold of the floor. The free
/// space falls in the first one. The core looks again before it is over the threshold with the parts
/// together, with no other look.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_floor_counts_the_parts_together() {
    let part = MAX_PART_BLOCKS as u64;
    let chain = chain(1..=3 * part);
    let (anchor, below) = chain.split_last().unwrap();
    let of_part: usize = ssz(&below[..MAX_PART_BLOCKS]).iter().map(Vec::len).sum();
    let setup = Setup {
        // One part and a half.
        sync_over_bytes: of_part as u64 * 3 / 2,
        before_commit: Box::new(|at, free| {
            if at == 1 {
                free.store(10 * GIB - 1, Ordering::SeqCst);
            }
            false
        }),
        ..Setup::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let verify = FakeVerify::new(Answer::Valid);
    let node = Node::with(dir.path(), &anchor.as_ssz_bytes(), verify, setup);
    let error = node.import(below).await.unwrap_err();
    assert!(
        matches!(&error, BackfillError::Store(why) if why.contains("reserved floor")),
        "{error:?}"
    );
    assert_eq!(node.commits(), 1);
    assert_eq!(node.progress(), (2 * part, false));
}

/// A part has at most 4 MiB, and at least one block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_part_ends_at_4_mib() {
    const MB: usize = 1_000_000;
    assert_eq!(MAX_PART_BYTES, 4 * 1024 * 1024);
    let setup = Setup {
        config: gloas_from(1_000),
        ..Setup::default()
    };
    let (mut parent, mut batch) = (Root::repeat_byte(0x77), Vec::new());
    // From the newest one: 5 MB alone, 2 and 2, then 2 and 1.
    for (slot, bytes) in (5..).zip([MB, 2 * MB, 2 * MB, 2 * MB, 5 * MB, 1]) {
        let block;
        (parent, block) = fulu(slot, parent, bytes);
        batch.push(block);
    }
    let anchor = batch.pop().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let verify = FakeVerify::new(Answer::Valid);
    let node = Node::with(dir.path(), &anchor, verify, setup);
    node.backfill.import_backfill(batch).await.unwrap();
    assert_eq!((node.commits(), node.progress()), (3, (5, false)));
}

/// The store fails in the second part. The first one is there with its `oldest_slot`, and the same batch
/// goes on from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_goes_on_after_a_part_that_failed() {
    let part = MAX_PART_BLOCKS as u64;
    let chain = chain(1..=2 * part);
    let (anchor, below) = chain.split_last().unwrap();
    let setup = Setup {
        before_commit: Box::new(|at, _| at == 2),
        ..Setup::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let verify = FakeVerify::new(Answer::Valid);
    let node = Node::with(dir.path(), &anchor.as_ssz_bytes(), verify, setup);
    let error = node.import(below).await.unwrap_err();
    assert!(matches!(error, BackfillError::Store(_)), "{error:?}");
    assert_eq!(node.progress(), (part, false));
    let (missing, stored) = below.split_at(MAX_PART_BLOCKS - 1);
    assert!(stored.iter().all(|block| node.holds(block)));
    assert!(!missing.iter().any(|block| node.holds(block)));

    node.import(below).await.unwrap();
    assert!(chain.iter().all(|block| node.holds(block)));
    assert_eq!(node.progress(), (1, true));
    assert_eq!(node.asked(), [below.len(), missing.len()]);
}

/// A block import that comes while the core stores a part is served before the next part.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_goes_before_the_next_part() {
    let chain = chain(1..=2 * MAX_PART_BLOCKS as u64);
    let (anchor, below) = chain.split_last().unwrap();
    let (storing, mut stores) = tokio::sync::mpsc::unbounded_channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let import = Arc::new(Mutex::new(None));
    let served = Arc::new(Mutex::new(Vec::new()));
    let setup = Setup {
        before_commit: {
            let (import, served) = (Arc::clone(&import), Arc::clone(&served));
            Box::new(move |at, _| {
                if at == 1 {
                    storing.send(()).unwrap();
                    wait.recv().unwrap();
                } else {
                    let import: Option<oneshot::Receiver<Served>> = import.lock().unwrap().take();
                    let answer = import.map(|mut import| import.try_recv().is_ok());
                    served.lock().unwrap().push(answer);
                }
                false
            })
        },
        ..Setup::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let verify = FakeVerify::new(Answer::Valid);
    let node = Node::with(dir.path(), &anchor.as_ssz_bytes(), verify, setup);
    let comes = async {
        stores.recv().await.unwrap();
        // It ends in one turn.
        *import.lock().unwrap() = Some(node.sender.import(orphan()).unwrap());
        go.send(()).unwrap();
    };
    let (stored, ()) = tokio::join!(node.import(below), comes);
    stored.unwrap();
    let served = served.lock().unwrap();
    assert_eq!(*served, [Some(true)], "the import before part 2");
    assert_eq!(node.progress(), (1, true));
}
