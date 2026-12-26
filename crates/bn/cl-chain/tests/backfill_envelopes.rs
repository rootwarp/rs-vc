//! Backfill of Gloas payload envelopes below the anchor.
//!
//! A backfill batch can carry the envelopes of its Gloas blocks. cl-chain checks each
//! envelope against its block and bid, then stores it with the block. A Fulu block has
//! no envelope. An envelope that does not match is refused, and nothing of the batch
//! is stored.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
mod support;

use cl_chain::core::queue;
use cl_chain::import::backfill::Backfill;
use cl_chain::import::store::ImportStore;
use cl_chain::network::ChainNetwork;
use cl_chain::persist::durable::FileSet;
use consensus_types::gloas::{SignedBeaconBlock, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::Root;
use consensus_types::signing::BUILDER_INDEX_SELF_BUILD;
use consensus_types::{EthSpec, Minimal};
use network_config::{ChainConfig, Genesis};
use ssz::Encode;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;
use store_schema::env::{open_writer, WriterEnv, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use store_schema::{backfill, envelopes};
use support::{export_block, fixture, Answer, FakeVerify, SetClock, QUEUE, VERIFY_TIMEOUT};
use tokio::runtime::Handle;
use tree_hash::TreeHash;

type Block = SignedBeaconBlock<Minimal>;
type Envelope = SignedExecutionPayloadEnvelope<Minimal>;

const GENESIS: Genesis = Genesis {
    genesis_time: 1_000,
    genesis_validators_root: [5; 32],
};

fn config() -> ChainConfig {
    gloas_from(0)
}

fn gloas_from(epoch: u64) -> ChainConfig {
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
    let yaml = yaml.replace(fork, &format!("GLOAS_FORK_EPOCH: {epoch}"))
        + "MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256\n\
           CHURN_LIMIT_QUOTIENT_GLOAS: 16\n\
           CONSOLIDATION_CHURN_LIMIT_QUOTIENT: 32\n";
    ChainConfig::from_devnet_yaml(yaml.as_bytes()).unwrap()
}

fn window_at() -> u128 {
    let slot = 262 * Minimal::slots_per_epoch();
    u128::from(GENESIS.genesis_time * 1_000 + slot * config().slot_duration_ms())
}

/// Empty execution requests, whose root a test bid can name.
fn empty_requests() -> consensus_types::gloas::ExecutionRequests<Minimal> {
    consensus_types::gloas::ExecutionRequests {
        deposits: Default::default(),
        withdrawals: Default::default(),
        consolidations: Default::default(),
        builder_deposits: Default::default(),
        builder_exits: Default::default(),
    }
}

/// A Gloas chain whose bids name empty requests and a self-build, so a matching envelope
/// can be built from the block. Each block builds on the payload of the one before.
fn chain(slots: impl IntoIterator<Item = u64>) -> Vec<Block> {
    let template = export_block(1);
    let requests_root = empty_requests().tree_hash_root();
    let mut parent = Root::repeat_byte(0x77);
    let mut parent_payload = Root::repeat_byte(0x30);
    let at = |slot| {
        let mut block = template.clone();
        block.message.slot = slot;
        block.message.parent_root = parent;
        block.message.proposer_index = slot % 64;
        let bid = &mut block.message.body.signed_execution_payload_bid.message;
        bid.slot = slot;
        bid.builder_index = BUILDER_INDEX_SELF_BUILD;
        bid.execution_requests_root = requests_root;
        bid.parent_block_hash = parent_payload;
        bid.block_hash = Root::repeat_byte(slot as u8);
        parent_payload = bid.block_hash;
        parent = block.message.tree_hash_root();
        block
    };
    slots.into_iter().map(at).collect()
}

/// The envelope that matches `block` and its bid.
fn envelope_of(block: &Block) -> Envelope {
    let bid = &block.message.body.signed_execution_payload_bid.message;
    let mut envelope = p2p_wire::testkit::gloas_envelope::<Minimal>(block.message.slot, vec![]);
    envelope.message.beacon_block_root = block.message.tree_hash_root();
    envelope.message.parent_beacon_block_root = block.message.parent_root;
    envelope.message.builder_index = bid.builder_index;
    envelope.message.payload.slot_number = block.message.slot;
    envelope.message.payload.prev_randao = bid.prev_randao;
    envelope.message.payload.gas_limit = bid.gas_limit;
    envelope.message.payload.block_hash = bid.block_hash;
    envelope.message.payload.parent_hash = bid.parent_block_hash;
    envelope.message.execution_requests = empty_requests();
    envelope
}

fn ssz_blocks(blocks: &[Block]) -> Vec<Vec<u8>> {
    blocks.iter().map(Encode::as_ssz_bytes).collect()
}

fn ssz_envelopes(envelopes: &[Envelope]) -> Vec<Vec<u8>> {
    envelopes.iter().map(Encode::as_ssz_bytes).collect()
}

struct Node {
    backfill: Backfill<Minimal>,
    env: Arc<WriterEnv>,
    _core: JoinHandle<cl_chain::core::ChainCore<Minimal>>,
}

impl Node {
    fn new(dir: &Path, anchor: &[u8], verify: Arc<FakeVerify>, config: ChainConfig) -> Self {
        let env = Arc::new(
            open_writer(
                &dir.join("env"),
                WriterOptions {
                    max_size: MIN_MAX_SIZE,
                },
            )
            .unwrap(),
        );
        let txn = txn::begin(&env).unwrap();
        let schedule = *config.fork_schedule();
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
        let (files, _) = FileSet::open(dir).unwrap();
        let store = ImportStore::new(Arc::clone(&env), files, schedule).unwrap();
        let core = fixture().core.with_import_store(store);
        let (sender, queue) = queue::<Minimal>(QUEUE);
        let of_core = FakeVerify::new(Answer::Never);
        let core = core.spawn(queue, of_core, Handle::current()).unwrap();
        let clock = SetClock::at(window_at());
        let network = ChainNetwork::new("test", config, GENESIS).unwrap();
        let backfill = Backfill::new(
            sender,
            Arc::clone(&env),
            network.params(),
            verify,
            VERIFY_TIMEOUT,
            clock.clock(),
        );
        Self {
            backfill,
            env,
            _core: core,
        }
    }

    fn holds_envelope(&self, block: &Block) -> bool {
        let txn = self.env.begin_ro_txn().unwrap();
        envelopes::stored(&txn, &block.message.tree_hash_root().0)
            .unwrap()
            .is_some()
    }

    fn holds_block(&self, block: &Block) -> bool {
        let txn = self.env.begin_ro_txn().unwrap();
        store_schema::blocks::stored(&txn, &block.message.tree_hash_root().0)
            .unwrap()
            .is_some()
    }
}

/// A backfill batch of Gloas blocks stores the matching payload envelopes with the blocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backfill_stores_the_envelope_of_each_gloas_block() {
    let chain = chain(1..=4);
    let (anchor, below) = chain.split_last().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(
        dir.path(),
        &anchor.as_ssz_bytes(),
        FakeVerify::new(Answer::Valid),
        config(),
    );
    let envelopes: Vec<_> = below.iter().map(envelope_of).collect();
    node.backfill
        .import_with_envelopes(ssz_blocks(below), ssz_envelopes(&envelopes))
        .await
        .expect("a batch of Gloas blocks and matching envelopes is stored");
    for block in below {
        assert!(
            node.holds_block(block),
            "the backfilled Gloas block at slot {} is stored",
            block.message.slot
        );
        assert!(
            node.holds_envelope(block),
            "the payload envelope of the backfilled Gloas slot {} is stored",
            block.message.slot
        );
    }
}

/// A Fulu block in a backfill batch has no envelope, and a Gloas block of the same batch
/// stores its envelope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mixed_batch_stores_gloas_envelopes_and_fulu_blocks() {
    let gloas_slot = Minimal::slots_per_epoch();
    let mut parent = Root::repeat_byte(0x77);
    let mut fulu_ssz = Vec::new();
    for slot in (gloas_slot - 2)..gloas_slot {
        let mut block = p2p_wire::testkit::fulu_block::<Minimal>(slot);
        block.message.parent_root = parent;
        parent = block.message.tree_hash_root();
        fulu_ssz.push((block.message.tree_hash_root(), block.as_ssz_bytes()));
    }
    let mut gloas = chain(gloas_slot..=gloas_slot + 2);
    gloas[0].message.parent_root = parent;
    for i in 1..gloas.len() {
        gloas[i].message.parent_root = gloas[i - 1].message.tree_hash_root();
    }
    let (anchor, gloas_below) = gloas.split_last().unwrap();
    let mut blocks: Vec<Vec<u8>> = fulu_ssz.iter().map(|(_, ssz)| ssz.clone()).collect();
    blocks.extend(ssz_blocks(gloas_below));
    let envelopes: Vec<_> = gloas_below.iter().map(envelope_of).collect();
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(
        dir.path(),
        &anchor.as_ssz_bytes(),
        FakeVerify::new(Answer::Valid),
        gloas_from(1),
    );
    node.backfill
        .import_with_envelopes(blocks, ssz_envelopes(&envelopes))
        .await
        .expect("a mixed Fulu and Gloas batch is stored");
    for (root, _) in &fulu_ssz {
        let txn = node.env.begin_ro_txn().unwrap();
        assert!(
            store_schema::blocks::stored(&txn, &root.0)
                .unwrap()
                .is_some(),
            "the Fulu block of the mixed batch is stored"
        );
        assert!(
            envelopes::stored(&txn, &root.0).unwrap().is_none(),
            "a Fulu block of the mixed batch has no payload envelope"
        );
    }
    for block in gloas_below {
        assert!(
            node.holds_block(block),
            "the Gloas block at slot {} of the mixed batch is stored",
            block.message.slot
        );
        assert!(
            node.holds_envelope(block),
            "the Gloas envelope at slot {} of the mixed batch is stored",
            block.message.slot
        );
    }
}

/// An envelope attached to a Fulu block is refused, and nothing of the batch is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_envelope_on_a_fulu_block_stores_nothing() {
    let gloas_slot = Minimal::slots_per_epoch();
    let mut fulu = p2p_wire::testkit::fulu_block::<Minimal>(gloas_slot - 1);
    fulu.message.parent_root = Root::repeat_byte(0x77);
    let mut anchor = chain(gloas_slot..=gloas_slot).pop().unwrap();
    anchor.message.parent_root = fulu.message.tree_hash_root();
    let mut envelope = envelope_of(&anchor);
    envelope.message.beacon_block_root = fulu.message.tree_hash_root();
    envelope.message.payload.slot_number = fulu.message.slot;
    let dir = tempfile::tempdir().unwrap();
    let node = Node::new(
        dir.path(),
        &anchor.as_ssz_bytes(),
        FakeVerify::new(Answer::Valid),
        gloas_from(1),
    );
    let error = node
        .backfill
        .import_with_envelopes(vec![fulu.as_ssz_bytes()], vec![envelope.as_ssz_bytes()])
        .await
        .expect_err("an envelope on a Fulu block");
    assert!(
        matches!(
            error,
            cl_chain::import::backfill::BackfillError::BadEnvelope { .. }
        ),
        "{error:?}"
    );
    let txn = node.env.begin_ro_txn().unwrap();
    assert!(
        store_schema::blocks::stored(&txn, &fulu.message.tree_hash_root().0)
            .unwrap()
            .is_none(),
        "an envelope on a Fulu block stores no block"
    );
}

/// An envelope that does not match its block is refused, and nothing of the batch is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mismatched_envelope_stores_nothing() {
    let chain = chain(1..=3);
    let (anchor, below) = chain.split_last().unwrap();
    type Edit = fn(&mut Envelope);
    let cases: [(&str, Edit); 4] = [
        ("another block root", |envelope| {
            envelope.message.beacon_block_root = Root::repeat_byte(0xee);
        }),
        ("another slot", |envelope| {
            envelope.message.payload.slot_number ^= 1;
        }),
        ("another block hash", |envelope| {
            envelope.message.payload.block_hash = Root::repeat_byte(0xee);
        }),
        ("another builder index", |envelope| {
            envelope.message.builder_index = 1;
        }),
    ];
    for (why, edit) in cases {
        let dir = tempfile::tempdir().unwrap();
        let node = Node::new(
            dir.path(),
            &anchor.as_ssz_bytes(),
            FakeVerify::new(Answer::Valid),
            config(),
        );
        let mut envelopes: Vec<_> = below.iter().map(envelope_of).collect();
        edit(&mut envelopes[0]);
        let error = node
            .backfill
            .import_with_envelopes(ssz_blocks(below), ssz_envelopes(&envelopes))
            .await
            .expect_err(why);
        assert!(
            matches!(
                error,
                cl_chain::import::backfill::BackfillError::BadEnvelope { .. }
            ),
            "{why}: {error:?}"
        );
        for block in below {
            assert!(
                !node.holds_block(block),
                "{why}: a refused envelope stores no block"
            );
            assert!(
                !node.holds_envelope(block),
                "{why}: a refused envelope is not stored"
            );
        }
    }
}

/// A bad envelope signature is refused, and nothing of the batch is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_envelope_signature_stores_nothing() {
    let chain = chain(1..=3);
    let (anchor, below) = chain.split_last().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let verify = FakeVerify::answers(vec![Answer::Valid, Answer::Invalid]);
    let node = Node::new(dir.path(), &anchor.as_ssz_bytes(), verify, config());
    let envelopes: Vec<_> = below.iter().map(envelope_of).collect();
    let error = node
        .backfill
        .import_with_envelopes(ssz_blocks(below), ssz_envelopes(&envelopes))
        .await
        .expect_err("a bad envelope signature");
    assert!(
        matches!(
            error,
            cl_chain::import::backfill::BackfillError::BadEnvelopeSignature
        ),
        "{error:?}"
    );
    for block in below {
        assert!(!node.holds_block(block), "a bad signature stores no block");
        assert!(
            !node.holds_envelope(block),
            "a bad signature stores no envelope"
        );
    }
}
