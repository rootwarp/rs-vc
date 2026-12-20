//! Backfill across the Fulu to Gloas fork.
//!
//! The [5.31] Kurtosis export is not in the tree. This test uses a synthetic
//! Minimal chain: Fulu from genesis, Gloas from epoch 2, and a Gloas anchor at
//! epoch 4. Each proposer signs with the domain of the fork of the block slot.
//! An in-process cl-verify checks the signatures.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;
#[allow(dead_code)]
#[path = "../src/testing.rs"]
mod testing;

mod verify {
    pub use cl_chain::verify::client;
}

use blst::min_pk::SecretKey;
use cl_chain::core::queue;
use cl_chain::import::backfill::{Backfill, BackfillError};
use cl_chain::import::store::ImportStore;
use cl_chain::network::ChainNetwork;
use cl_chain::persist::durable::FileSet;
use cl_verify::feed::SharedCache;
use consensus_types::fulu::SignedBeaconBlock as FuluBlock;
use consensus_types::gloas::SignedBeaconBlock as GloasBlock;
use consensus_types::primitives::Root;
use consensus_types::signing::{compute_signing_root, proposer_domain_at};
use consensus_types::{EthSpec, Minimal};
use network_config::{ChainConfig, Genesis};
use ssz::Encode;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use store_schema::{backfill, finalized};
use support::{export_block, fixture, Answer, FakeVerify, QUEUE, VERIFY_TIMEOUT};
use tokio::runtime::Handle;
use tree_hash::TreeHash;

/// Gloas starts at this epoch. Epoch 4 is after the fork.
const GLOAS_EPOCH: u64 = 2;
/// The first slot of epoch 4 on the Minimal preset.
const ANCHOR_SLOT: u64 = 32;
/// Keys in the cl-verify cache. Each proposer index is below this.
const VALIDATORS: u64 = 64;
/// A Fulu slot below the fork. The swapped-domain case re-signs this block.
const FULU_SLOT: u64 = 8;

const GENESIS: Genesis = Genesis {
    genesis_time: 1_000,
    genesis_validators_root: [5; 32],
};

/// One signed block of the synthetic chain.
struct Block {
    slot: u64,
    root: Root,
    ssz: Vec<u8>,
}

/// The config of the replay fixture, with Gloas at [`GLOAS_EPOCH`].
fn config() -> ChainConfig {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testing/replay/config.yaml"
    );
    let yaml = std::fs::read_to_string(path).unwrap();
    let fork = "GLOAS_FORK_EPOCH: 0";
    assert!(
        yaml.contains(fork),
        "the replay config names GLOAS_FORK_EPOCH: 0"
    );
    let yaml = yaml.replace(fork, &format!("GLOAS_FORK_EPOCH: {GLOAS_EPOCH}"))
        + "MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256\n\
           CHURN_LIMIT_QUOTIENT_GLOAS: 16\n\
           CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 32\n";
    ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap()
}

fn key_of(proposer: u64) -> SecretKey {
    let mut seed = [7; 32];
    seed[..8].copy_from_slice(&proposer.to_le_bytes());
    SecretKey::key_gen(&seed, &[]).unwrap()
}

fn sign(key: &SecretKey, root: &[u8]) -> [u8; 96] {
    key.sign(root, crypto_bls::DST, &[]).to_bytes()
}

fn proposer_of(slot: u64) -> u64 {
    slot % VALIDATORS
}

fn domain_at(slot: u64) -> consensus_types::primitives::Domain {
    let epoch = Minimal::epoch_at_slot(slot);
    let genesis = Root::from(GENESIS.genesis_validators_root);
    proposer_domain_at(epoch, config().fork_schedule(), genesis)
        .expect("the synthetic schedule has a fork at each epoch of the chain")
}

fn sign_fulu(mut block: FuluBlock<Minimal>, domain: consensus_types::primitives::Domain) -> Block {
    let key = key_of(block.message.proposer_index);
    let signing_root = compute_signing_root(&block.message, domain);
    block.signature = sign(&key, signing_root.as_slice());
    Block {
        slot: block.message.slot,
        root: block.message.tree_hash_root(),
        ssz: block.as_ssz_bytes(),
    }
}

fn sign_gloas(
    mut block: GloasBlock<Minimal>,
    domain: consensus_types::primitives::Domain,
) -> Block {
    let key = key_of(block.message.proposer_index);
    let signing_root = compute_signing_root(&block.message, domain);
    block.signature = sign(&key, signing_root.as_slice());
    Block {
        slot: block.message.slot,
        root: block.message.tree_hash_root(),
        ssz: block.as_ssz_bytes(),
    }
}

/// A Fulu block at `slot` on `parent`.
fn fulu_at(slot: u64, parent: Root) -> FuluBlock<Minimal> {
    let mut block = p2p_wire::testkit::fulu_block::<Minimal>(slot);
    block.message.parent_root = parent;
    block.message.proposer_index = proposer_of(slot);
    block
}

/// A Gloas block at `slot` on `parent`.
fn gloas_at(slot: u64, parent: Root) -> GloasBlock<Minimal> {
    let mut block = export_block(1);
    block.message.slot = slot;
    block.message.parent_root = parent;
    block.message.proposer_index = proposer_of(slot);
    block
}

/// The chain from genesis to the epoch 4 anchor. Index 0 is genesis.
fn chain() -> Vec<Block> {
    let first_gloas = Minimal::slots_per_epoch() * GLOAS_EPOCH;
    let mut genesis = fulu_at(0, Root::repeat_byte(0x77));
    genesis.signature = [0; 96];
    let mut parent = genesis.message.tree_hash_root();
    let mut blocks = vec![Block {
        slot: 0,
        root: parent,
        ssz: genesis.as_ssz_bytes(),
    }];
    for slot in 1..=ANCHOR_SLOT {
        let block = if slot < first_gloas {
            sign_fulu(fulu_at(slot, parent), domain_at(slot))
        } else {
            sign_gloas(gloas_at(slot, parent), domain_at(slot))
        };
        parent = block.root;
        blocks.push(block);
    }
    blocks
}

fn cache() -> SharedCache {
    let cache = SharedCache::default();
    let keys = (0..VALIDATORS)
        .map(|i| {
            let compressed = key_of(i).sk_to_pk().compress();
            cl_verify::bls::decode_pubkey(&compressed).expect("the fixture key is valid")
        })
        .collect();
    cache.write().unwrap().append_range(0, keys).unwrap();
    cache
}

fn open(dir: &Path) -> Arc<WriterEnv> {
    let options = WriterOptions {
        max_size: MIN_MAX_SIZE,
    };
    Arc::new(open_writer(&dir.join("env"), options).unwrap())
}

/// A backfill into a running core. The store holds the Gloas anchor only.
struct Node {
    backfill: Backfill<Minimal>,
    env: Arc<WriterEnv>,
    _verify: testing::Served,
    sender: cl_chain::core::CoreSender<Minimal>,
    core: JoinHandle<cl_chain::core::ChainCore<Minimal>>,
}

impl Node {
    async fn with_anchor(dir: &Path, anchor: &Block) -> Self {
        let env = open(dir);
        let config = config();
        let txn = txn::begin(&env).unwrap();
        let schedule = *config.fork_schedule();
        let (slot, root) =
            store_schema::blocks::put::<Minimal>(&txn, &schedule, &anchor.ssz).unwrap();
        backfill::start(&txn, slot).unwrap();
        let stamp = Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        };
        txn::commit(txn, Update::New(stamp)).unwrap();

        let (files, _) = FileSet::open(dir).unwrap();
        let store = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
        let core = fixture().core.with_import_store(store);
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let of_core = FakeVerify::new(Answer::Never);
        let core = core.spawn(queue, of_core, Handle::current()).unwrap();

        let served = testing::ClVerify::start_with_cache(cache());
        let verifier = Arc::new(served.bls_client().await);
        let network = ChainNetwork::new("test", config, GENESIS).unwrap();
        let clock: cl_chain::verify::client::UnixClock = Arc::new(|| 0);
        let backfill = Backfill::new(
            sender.clone(),
            Arc::clone(&env),
            network.params(),
            verifier,
            VERIFY_TIMEOUT,
            clock,
        );
        Self {
            backfill,
            env,
            _verify: served,
            sender,
            core,
        }
    }

    async fn import(&self, blocks: &[Block]) -> Result<(), BackfillError> {
        let batch = blocks.iter().map(|block| block.ssz.clone()).collect();
        self.backfill.import_backfill(batch).await
    }

    fn holds(&self, block: &Block) -> bool {
        let txn = self.env.begin_ro_txn().unwrap();
        let stored = store_schema::blocks::stored(&txn, &block.root.0).unwrap();
        let Some(stored) = stored else {
            return false;
        };
        assert_eq!(*stored.ssz, block.ssz, "slot {} SSZ", block.slot);
        assert_eq!(
            finalized::root_at(&txn, block.slot).unwrap(),
            Some(block.root.0),
            "slot {} is in the finalized index",
            block.slot
        );
        true
    }

    fn oldest_slot(&self) -> u64 {
        self.backfill.progress().unwrap().unwrap().oldest_slot
    }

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

/// Backfill from a Gloas anchor at epoch 4 down to genesis stores every signed
/// block. A Fulu block re-signed with the Gloas domain is rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backfill_across_fork() {
    let blocks = chain();
    let anchor = &blocks[ANCHOR_SLOT as usize];
    let below = &blocks[1..ANCHOR_SLOT as usize];
    assert_eq!(anchor.slot, ANCHOR_SLOT);
    assert_eq!(
        Minimal::epoch_at_slot(anchor.slot),
        4,
        "the anchor is at epoch 4"
    );
    assert!(
        below.iter().any(|block| block.slot < 16),
        "the batch has Fulu blocks"
    );
    assert!(
        below.iter().any(|block| block.slot >= 16),
        "the batch has Gloas blocks"
    );

    let dir = tempfile::tempdir().unwrap();
    let node = Node::with_anchor(dir.path(), anchor).await;
    node.import(below)
        .await
        .expect("each block verifies with the domain of its own fork");
    assert_eq!(
        node.oldest_slot(),
        1,
        "backfill stores the signed blocks down to slot 1"
    );
    for block in below {
        assert!(
            node.holds(block),
            "slot {} is stored after backfill",
            block.slot
        );
    }
    assert!(node.holds(anchor), "the Gloas anchor stays stored");
    node.stop();

    let mut swapped = chain();
    let first_gloas = Minimal::slots_per_epoch() * GLOAS_EPOCH;
    let gloas_domain = domain_at(first_gloas);
    let fulu = fulu_at(FULU_SLOT, swapped[FULU_SLOT as usize - 1].root);
    swapped[FULU_SLOT as usize] = sign_fulu(fulu, gloas_domain);
    let swapped_below = &swapped[1..ANCHOR_SLOT as usize];

    let dir = tempfile::tempdir().unwrap();
    let node = Node::with_anchor(dir.path(), &swapped[ANCHOR_SLOT as usize]).await;
    let error = node.import(swapped_below).await.unwrap_err();
    assert!(
        matches!(error, BackfillError::BadSignature),
        "a Fulu block with the Gloas domain is rejected: {error:?}"
    );
    assert_eq!(
        node.oldest_slot(),
        ANCHOR_SLOT,
        "the rejected batch stores nothing below the anchor"
    );
    for block in swapped_below {
        assert!(
            !node.holds(block),
            "slot {} is not stored after the swapped-domain reject",
            block.slot
        );
    }
    node.stop();
}
