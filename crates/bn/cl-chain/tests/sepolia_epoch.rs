//! #1581: one epoch of Sepolia through the `ImportService`. After each block, the post-state has the
//! `state_root` of the block. `tests/fixtures/sepolia-epoch/README.md` says where the data comes
//! from and how it was checked.
//!
//! The state transition, fork choice, the checks of each envelope and each BLS signature are real:
//! the sets go to an in-process cl-verify. Two parts are stand-ins, and neither has a part in a
//! state root: the execution layer is the mock EL behind a real cl-engine, VALID for each payload,
//! and the blob data of each block is taken as available. No deposit verifier is set, so a block
//! that needs a deposit verdict does not import.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[allow(dead_code)]
#[path = "support/el.rs"]
mod el;
#[allow(dead_code)]
mod support;
#[allow(dead_code)]
#[path = "../src/testing.rs"]
mod testing;

#[path = "fixtures/sepolia-epoch/capture.rs"]
mod capture;

/// [`testing`] names cl-chain's verify.v1 client by its path inside the library.
mod verify {
    pub use cl_chain::verify::client;
}

use cl_chain::core::{queue, ChainCore};
use cl_chain::import::block::PermitAll;
use cl_chain::import::service::ImportServer;
use cl_chain::import::store::ImportStore;
use cl_chain::persist::budget::{Branch, Budget, Caps};
use cl_chain::persist::durable::{
    BaseFiles, Checkpoint, ElStatus, FileSet, ImportRecord, PayloadStatus,
};
use cl_chain::persist::fc_restore::restore_latest;
use cl_chain::persist::{fc_snapshot, state_snapshot};
use cl_chain::probe::service::{chain_link, system_ms, ProbeNetwork};
use consensus_types::gloas::{BeaconState, SignedBeaconBlock, SignedExecutionPayloadEnvelope};
use consensus_types::primitives::Slot;
use consensus_types::{EthSpec, Mainnet};
use el::{Data, El, ENGINE_TIMEOUT};
use ethswarm_proto::chain as pb;
use ethswarm_proto::common::{Envelope as Wire, PayloadType};
use flate2::read::GzDecoder;
use fork_choice::persist::{encode_snapshot, set_header_epoch};
use fork_choice::{
    get_forkchoice_store, get_head, insert_verified_payload, DataAvailability, LatestMessage,
};
use ipc::fence::{FencedRequest, Outstanding};
use ipc::frame::OutFrame;
use ipc::hello::Generation;
use ipc::testkit::{Mode, Server};
use network_config::{ChainConfig, Network};
use pb::import_batch_response::Frame;
use pb::import_service_client::ImportServiceClient;
use sha2::{Digest, Sha256};
use ssz::{Decode, Encode};
use state_transition::accessors::get_attesting_indices_with;
use state_transition::caches::CommitteeCache;
use std::collections::BTreeMap;
use std::io::Read;
use std::num::NonZeroU64;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use store_schema::blocks;
use store_schema::env::{open_writer, WriterOptions, MIN_MAX_SIZE};
use store_schema::stamp::Stamp;
use store_schema::txn::{self, Update};
use support::{SetClock, QUEUE};
use testing::ClVerify;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tree_hash::TreeHash;

type Block = SignedBeaconBlock<Mainnet>;
type Payload = SignedExecutionPayloadEnvelope<Mainnet>;

/// The anchor: the first slot of epoch 368448.
const ANCHOR_SLOT: Slot = 11_790_336;
/// The last slot of the segment: the first slot of epoch 368449, so its import runs the epoch
/// transition.
const LAST_SLOT: Slot = 11_790_368;
/// The one slot of the segment without a block.
const EMPTY_SLOT: Slot = 11_790_340;
/// The finalized root of epoch 368448 at both checkpoint providers.
const ANCHOR_ROOT: &str = "0xc0326f36828a572701aea34382b2bba93b4237dff0f32861bec886f51286c7ef";
/// The checkpoint root of epoch 368449 at both checkpoint providers: the last block.
const LAST_ROOT: &str = "0xed2e6e28caefa37b65bce61616ad553996d3c1a7a049ed1d1fef562f4a184a67";
/// The `state_root` of the last block on Sepolia.
const LAST_STATE_ROOT: &str = "0x9deb6df717c9ff2f061f60626f3c7d305a586a2ea1499dfcb60525a4bb6f3c1d";

/// A gzip file of the fixture: its name, its sha256, and its size without gzip.
struct Pinned(&'static str, &'static str, usize);

/// The anchor state as SSZ.
const STATE: Pinned = Pinned(
    "state.ssz.gz",
    "258a9d7804fa3e924efd85b1545171f3d9b73f9015f7528a8665c351df53addc",
    3_512_891,
);
/// The anchor block and its envelope, then each block with its envelope, in the order of their
/// slots. Each one is SSZ after its length in 4 bytes, little-endian.
const SEGMENT: Pinned = Pinned(
    "segment.bin.gz",
    "117a28b4698c2dc747590741ac292c64071a3300fe55989d24ea527173602a76",
    8_208_307,
);

/// The content of `file`. Nothing is decompressed before its sha256 is checked, and never more
/// than its size.
fn read(Pinned(name, sha256, size): Pinned) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sepolia-epoch");
    let gz = std::fs::read(dir.join(name)).unwrap();
    assert_eq!(hex::encode(Sha256::digest(&gz)), sha256, "{name}");
    let mut bytes = Vec::with_capacity(size);
    let most = u64::try_from(size).unwrap() + 1;
    GzDecoder::new(gz.as_slice())
        .take(most)
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes.len(), size, "{name}");
    bytes
}

/// The blocks and the envelopes of the segment, the ones of the anchor first.
fn segment() -> (Vec<Block>, Vec<Payload>) {
    let bytes = read(SEGMENT);
    let mut rest = bytes.as_slice();
    let mut next = || {
        let (len, tail) = rest.split_first_chunk::<4>()?;
        let (ssz, tail) = tail.split_at(u32::from_le_bytes(*len) as usize);
        rest = tail;
        Some(ssz)
    };
    let (mut blocks, mut payloads) = (Vec::new(), Vec::new());
    while let Some(block) = next() {
        blocks.push(Block::from_ssz_bytes(block).unwrap());
        payloads.push(Payload::from_ssz_bytes(next().unwrap()).unwrap());
    }
    (blocks, payloads)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_post_state_of_a_sepolia_epoch_has_the_state_root_of_its_block() {
    let state = BeaconState::<Mainnet>::from_ssz_bytes(&read(STATE)).unwrap();
    let (mut blocks, payloads) = segment();
    let anchor = blocks.remove(0);
    assert_eq!(
        format!("{:#x}", anchor.message.tree_hash_root()),
        ANCHOR_ROOT
    );
    let slots: Vec<Slot> = blocks.iter().map(|b| b.message.slot).collect();
    let want: Vec<Slot> = (ANCHOR_SLOT + 1..=LAST_SLOT)
        .filter(|slot| *slot != EMPTY_SLOT)
        .collect();
    assert_eq!(slots, want);
    assert_eq!((blocks.len(), payloads.len()), (31, 32));

    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let genesis = Network::Sepolia.genesis().unwrap();
    let net = ProbeNetwork::new("cl-chain/test", config.clone(), genesis).unwrap();
    let link = chain_link::<Mainnet>(&net, system_ms()).unwrap();
    // The start of the slot after the segment. The clock stands still, so a slow machine has a
    // whole slot for each import.
    let slot_ms = config.slot_duration_ms();
    let now_ms = state.genesis_time * 1000 + (LAST_SLOT + 1) * slot_ms;
    let el = El::start().await;
    let core = ChainCore::from_anchor(state, anchor, config)
        .unwrap()
        .with_clock(SetClock::at(now_ms.into()).clock())
        .with_verify_timeout(Duration::from_millis(slot_ms))
        .with_import_store(ImportStore::memory_only())
        .with_payload_gate(PermitAll)
        .with_data_availability(Data(DataAvailability::Available))
        .with_engine(el.client())
        .with_engine_timeout(ENGINE_TIMEOUT);

    let cl_verify = ClVerify::start();
    let bls = Arc::new(cl_verify.bls_client().await);
    let (sender, items) = queue::<Mainnet>(QUEUE);
    let writer = core.spawn(items, bls, Handle::current()).unwrap();
    let (stop, stopped) = watch::channel(false);
    let server = ImportServer::new(link.clone(), sender, stopped).into_service();
    let server = Mode::InProcess
        .connect(Server::new(tonic::service::Routes::new(server)))
        .await;

    let (tx, frames) = mpsc::channel(2);
    tx.send(pb::ImportBatchRequest::hello(link.local()))
        .await
        .unwrap();
    let mut answers = ImportServiceClient::new(server.transport.clone())
        .max_encoding_message_size(usize::MAX)
        .import_batch(ReceiverStream::new(frames))
        .await
        .unwrap()
        .into_inner();
    let Some(Frame::Hello(hello)) = answers.message().await.unwrap().unwrap().frame else {
        panic!("a hello comes first");
    };
    let mut seq = 0;
    let mut wire = |payload_type: PayloadType, slot: Slot, ssz: Vec<u8>| {
        seq += 1;
        Wire {
            fork_digest: link.fork_digest_at_slot(slot).unwrap().to_vec(),
            slot,
            ssz,
            payload_type: payload_type as i32,
            seq,
            ..Default::default()
        }
    };
    let batch = pb::ImportBatchRequestBody {
        blocks: blocks
            .iter()
            .map(|b| {
                wire(
                    PayloadType::SignedBeaconBlock,
                    b.message.slot,
                    b.as_ssz_bytes(),
                )
            })
            .collect(),
        payload_envelopes: payloads
            .iter()
            .map(|p| {
                let slot = p.message.payload.slot_number;
                let kind = PayloadType::SignedExecutionPayloadEnvelope;
                wire(kind, slot, p.as_ssz_bytes())
            })
            .collect(),
        ..Default::default()
    };
    let (_, request) = Outstanding::new(Generation::from_hello(&hello).unwrap(), 1)
        .issue(|tag| {
            let body = pb::ImportBatchRequestBody {
                request_id: tag.request_id,
                generation: tag.generation.get(),
                ..batch
            };
            let hashes = body.item_hashes();
            (body, hashes)
        })
        .unwrap();
    tx.send(pb::ImportBatchRequest::body(request))
        .await
        .unwrap();
    let Some(Frame::Body(answer)) = answers.message().await.unwrap().unwrap().frame else {
        panic!("an answer");
    };
    assert_eq!(
        (answer.error, answer.failed_item, answer.imported),
        (None, None, 31)
    );
    drop((tx, answers, stop, server));
    let core = tokio::task::spawn_blocking(move || writer.join().unwrap())
        .await
        .unwrap();

    for block in &blocks {
        let (slot, root) = (block.message.slot, block.message.tree_hash_root());
        let post = core
            .state(&root)
            .expect("the core keeps two epochs of post-states");
        assert_eq!(post.slot, slot);
        // Decoded again, so that no hash that the import kept counts.
        let post = BeaconState::<Mainnet>::from_ssz_bytes(&post.as_ssz_bytes()).unwrap();
        assert_eq!(
            post.tree_hash_root(),
            block.message.state_root,
            "slot {slot}"
        );
    }
    // The spec gives each attestation of a block to `on_attestation`: the latest one of a validator
    // is its latest message. It refuses those that name a block before the anchor.
    let store = core.fork_choice();
    let (mut want, mut refused) = (BTreeMap::new(), 0);
    for block in &blocks {
        let post = core.state(&block.message.tree_hash_root()).unwrap();
        for attestation in block.message.body.attestations.iter() {
            let data = &attestation.data;
            let named = [data.beacon_block_root, data.target.root];
            if named.iter().any(|root| store.block(*root).is_none()) {
                refused += 1;
                continue;
            }
            let committees = CommitteeCache::new(post, data.target.epoch).unwrap();
            let message = LatestMessage {
                slot: data.slot,
                root: data.beacon_block_root,
                payload_present: data.index == 1,
            };
            for index in get_attesting_indices_with(post, &committees, attestation).unwrap() {
                let latest = want.entry(index).or_insert(message);
                if message.slot > latest.slot {
                    *latest = message;
                }
            }
        }
    }
    assert!(want.len() > 1_000, "{}", want.len());
    let got = |index: &u64| store.latest_message(*index).copied();
    assert!(want
        .iter()
        .all(|(index, message)| got(index) == Some(*message)));
    assert_eq!(core.dropped_votes(), refused);
    let head = core.head();
    assert_eq!(
        (head.slot, format!("{:#x}", head.block_root)),
        (LAST_SLOT, LAST_ROOT.into())
    );
    let hashes: Vec<_> = payloads
        .iter()
        .map(|p| p.message.payload.block_hash)
        .collect();
    assert_eq!(el.new_payloads(), hashes);
    let verified = |p: &Payload| core.payload_verified(&p.message.beacon_block_root);
    assert!(payloads.iter().all(verified));
}

/// A restart on the disk of a node that imported the segment and was killed: the newest snapshot
/// has only the anchor, so the restore reads its state from the `states` row and replays one whole
/// epoch and its transition. The head has the state root that Sepolia has for the last block. The times are printed for the record:
/// `cargo test --release --locked -p cl-chain --test sepolia_epoch restart -- --nocapture`
#[test]
fn a_restart_replays_a_sepolia_epoch_to_the_same_head() {
    let ssz = read(STATE);
    let mut state = BeaconState::<Mainnet>::from_ssz_bytes(&ssz).unwrap();
    let (blocks, _) = segment();
    let anchor = &blocks[0];
    let config = ChainConfig::load(Network::Sepolia).unwrap();
    let schedule = *config.fork_schedule();
    let epoch = Mainnet::epoch_at_slot(ANCHOR_SLOT);

    let dir = tempfile::tempdir().unwrap();
    let max_size = MIN_MAX_SIZE;
    let env = open_writer(&dir.path().join("env"), WriterOptions { max_size }).unwrap();
    let (mut files, _) = FileSet::open(dir.path()).unwrap();
    let root = anchor.message.tree_hash_root();
    // The operator anchor is the parent, so the state of `anchor` can only come from its row.
    let operator = Checkpoint {
        root: anchor.message.parent_root.0,
        epoch: epoch - 1,
    };
    let base = BaseFiles {
        block: &[],
        state: &[],
        envelope: None,
    };
    files.install_anchor(operator, &base).unwrap();
    let slot_ms = NonZeroU64::new(config.slot_duration_ms()).unwrap();
    let mut store = get_forkchoice_store(state.clone(), anchor.message.clone(), slot_ms).unwrap();
    insert_verified_payload(&mut store, root).unwrap();
    let mut snapshot = encode_snapshot(&store);
    set_header_epoch(&mut snapshot, epoch - 1).unwrap();

    let budget = Budget::new(Caps::unlimited());
    let txn = txn::begin(&env).unwrap();
    for block in &blocks {
        blocks::put::<Mainnet>(&txn, &schedule, &block.as_ssz_bytes()).unwrap();
    }
    let _ = state_snapshot::write(&txn, epoch, &mut state, Branch::Canonical, &budget).unwrap();
    let _ = fc_snapshot::write(&txn, epoch - 1, &snapshot, Branch::Canonical, &budget, 0).unwrap();
    let stamp = Stamp {
        head_seq: 1,
        head_root: root.0,
        head_slot: ANCHOR_SLOT,
        finalized_root: root.0,
        finalized_slot: ANCHOR_SLOT,
    };
    txn::commit(txn, Update::New(stamp)).unwrap();
    for block in &blocks[1..] {
        let record = ImportRecord {
            root: block.message.tree_hash_root().0,
            slot: block.message.slot,
            payload_status: PayloadStatus::Full,
            el_status: ElStatus::Valid,
        };
        files.record_import(&record).unwrap();
    }
    let genesis_ms = state.genesis_time * 1000;
    drop((store, files));

    let (mut files, _) = FileSet::open(dir.path()).unwrap();
    let restore = |files: &mut FileSet, slot: Slot| {
        let now = genesis_ms + slot * slot_ms.get();
        let started = Instant::now();
        let outcome =
            restore_latest::<Mainnet>(&env, files, &schedule, &config, now, &|| ()).unwrap();
        (outcome, started.elapsed())
    };
    let (outcome, all) = restore(&mut files, LAST_SLOT + 1);
    let stats = outcome.stats;
    assert_eq!(
        (stats.snapshot_epoch, stats.fallbacks),
        (Some(epoch - 1), 0)
    );
    assert_eq!(stats.replayed_from_slot, Some(ANCHOR_SLOT + 1));
    assert_eq!(stats.replayed_to_slot, Some(LAST_SLOT));
    let store = outcome.store.unwrap();
    let head = get_head(&store).unwrap().root;
    assert_eq!(format!("{head:#x}"), LAST_ROOT);
    let state = store.block_state(head).unwrap();
    let state = BeaconState::<Mainnet>::from_ssz_bytes(&state.as_ssz_bytes()).unwrap();
    assert_eq!(format!("{:#x}", state.tree_hash_root()), LAST_STATE_ROOT);

    // The same disk with an empty log: what the restore costs without the replay.
    std::fs::remove_file(dir.path().join("durable/import.log")).unwrap();
    let (outcome, load) = restore(&mut files, ANCHOR_SLOT);
    assert!(outcome.store.is_some());
    println!(
        "state={} B, restore without replay={load:?}, with a replay of 31 blocks={all:?}",
        ssz.len()
    );
}
