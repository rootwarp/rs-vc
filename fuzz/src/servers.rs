//! The servers of the `proto_<svc>_request` targets (see [`crate::proto`]): here the services of
//! cl-chain and cl-store over small stores, which are written once and only read after that, and those
//! of the other packages in [`storeless`].
//!
//! cl-chain has the same services as in node mode, with these differences:
//!
//! - No chain core runs. A task answers its queue with IGNORE, as before the core starts, so a block,
//!   a payload envelope or an operation is decoded and goes to the queue, and no rule of the state or
//!   of fork choice runs on it.
//! - No cl-verify: each signature has no verdict.
//! - No anchor is installed: a whole one is refused at the end, because an install writes the stores.
//! - The clock is the first Gloas slot of Sepolia.
//!
//! The paused clock of the runtime is not the clock of a read of a store, which looks at the real one.
//! cl-store has a day for a read, and three minutes for a validator list. A column read of cl-chain has
//! its 2 s, which nothing here can set: on a machine that stops that long in one read, the request ends
//! with an error instead of the columns.
//!
//! These RPCs are stubs in the services too, or need a part that the harness does not start. A request
//! to one of them gets to the contract layer only:
//!
//! - cl-chain: `Bootstrap`, `GetMetadata`, `WatchPublish`, `GetForkSchedule`, and each call of
//!   `QueryService` but `GetStateSummary`. In `ImportBatch`, the data columns and the backfill. In
//!   `Validate`, a `DataColumnSidecar`: no column store is set, so it is ignored before the decode.
//!   `Subscribe` has no publisher, so its stream has the hello and no event.
//! - cl-store: `GetDataColumns` and `GetPayloadEnvelope`. `GetState` with an empty path, the whole state.

mod storeless;

pub(crate) use storeless::{api, discv5, engine, p2p, sync, unhex, verify, PEER, PUBKEY, SESSION};

use crate::E;
use cl_chain::core::publish::{ChainView, ChainViews};
use cl_chain::core::Head;
use cl_chain::events::{ChainEvents, EventsServer};
use cl_chain::gossip::subscriptions::Subscriptions;
use cl_chain::gossip::{Dispatch, GossipServer};
use cl_chain::import::bootstrap::{BootstrapError, InstallAnchor};
use cl_chain::import::service::ImportServer;
use cl_chain::network::{ChainNetwork, WallMs};
use cl_chain::persist::durable::PayloadStatus;
use cl_chain::query::QueryServer;
use cl_chain::reqresp::{ColumnServer, ReqRespServer, ServeBudget, ServeClock, ViewStatus};
use cl_chain::verify::client::{BlsOutcome, BlsVerifier};
use cl_chain_columns::testing::Seeded;
use cl_chain_columns::{BlockLink, Column, ColumnWriter, CustodyRecord};
use cl_store::fixture::Chain;
use cl_store::{Columns, Recovering, StoreServer};
use consensus_types::common::{Fork, Validator};
use consensus_types::gloas::{BeaconState, Checkpoint};
use consensus_types::primitives::{Slot, B256, FAR_FUTURE_EPOCH, U256};
use consensus_types::{EthSpec, ForkName, ForkSchedule, Minimal};
use ethswarm_proto::chain::{BootstrapRequest, SyncStatus};
use ethswarm_proto::common::Hello;
use ethswarm_proto::verify::BlsSet;
use ipc::envelope::DigestTable;
use ipc::testkit::fixture::{digest_epochs, v1_link, SLOTS_PER_EPOCH};
use ipc::Link;
use network_config::{ChainConfig, Network, ScheduledFork};
use p2p_wire::testkit;
use ssz::Encode;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use store_schema::env::{test_writer, WriterEnv};
use store_schema::keys::{epoch_state_key, slot_root_key};
use store_schema::stamp::Stamp;
use store_schema::tables::{BLOCKS, BLOCK_INDEX, ENVELOPES, STATES};
use store_schema::txn::{self, Update};
use tokio::sync::watch;
use tokio::time::Instant;
use tonic::service::Routes;
use tree_hash::TreeHash;

/// The services for one input, and what ends their streams when it is dropped.
pub(crate) type Served = (Routes, watch::Sender<bool>);
/// The link of a server, and its services for one input. They are made in the runtime of the inputs.
pub(crate) type Started = (Link, Box<dyn Fn() -> Served>);

/// The columns that both column stores hold: the custody of the node `U256::MAX` with 4 groups.
pub(crate) const COLUMNS: [u64; 4] = [1, 47, 87, 102];
/// The slots of the Gloas blocks that cl-store has in addition to the Fulu blocks of its fixture chain,
/// which are at 0, 8 and 9. Block 0 is on the one at slot 8, and has a payload envelope that cl-store
/// serves. Block 1 is the head and finalized, with a stored state. Block 2 is above the head.
pub(crate) const STORE_SLOTS: [u64; 3] = [16, 24, 25];
/// The time of one read of cl-store. It is finite: the server adds it to an `Instant`.
pub(crate) const STORE_TIMEOUT: Duration = Duration::from_secs(86_400);

/// The slot of the block `n` of cl-chain: 0 is the last block of Fulu, 1 is finalized, and 3 is the head.
/// The columns are those of the block 1. The blocks 1 and 2 have a payload envelope.
pub(crate) fn chain_slot(n: u8) -> u64 {
    let gloas = digest_epochs().last().expect("the epoch of Gloas").epoch;
    gloas * SLOTS_PER_EPOCH + u64::from(n) - 1
}

/// The root that a store has for its block `n`. It is made up, so that a seed can name it.
pub(crate) fn block_root(n: u8) -> [u8; 32] {
    [0xb0 + n; 32]
}

/// What `open` opens in a temporary directory, which goes at once: an open env does not need its path,
/// and libFuzzer ends the process without a destructor.
fn detached<T>(open: impl FnOnce(&Path) -> T) -> T {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let opened = open(dir.path());
    dir.close().expect("the directory goes");
    opened
}

/// A block to store, and its payload envelope.
struct Row {
    slot: u64,
    root: [u8; 32],
    block: Vec<u8>,
    envelope: Option<Vec<u8>>,
}

fn put(env: &WriterEnv, blocks: &[Row]) {
    let mut rows = Vec::new();
    for b in blocks {
        let key = slot_root_key(b.slot, &b.root).to_vec();
        let slot = b.slot.to_be_bytes().to_vec();
        rows.push((BLOCK_INDEX, b.root.to_vec(), slot));
        if let Some(envelope) = &b.envelope {
            rows.push((ENVELOPES, key.clone(), envelope.clone()));
        }
        rows.push((BLOCKS, key, b.block.clone()));
    }
    let rows: Vec<_> = rows.iter().map(|(t, k, v)| (*t, &k[..], &v[..])).collect();
    txn::seed_unstamped_rows(env, &rows).expect("the rows are stored");
}

/// The Gloas block `n` of a store, on the payload of the block before it, with its payload envelope.
fn gloas_row<P: EthSpec>(n: u8, slot: u64, parent: [u8; 32], state_root: [u8; 32]) -> Row {
    let mut block = testkit::gloas_block::<P>(slot);
    block.message.parent_root = parent.into();
    block.message.state_root = state_root.into();
    let bid = &mut block.message.body.signed_execution_payload_bid.message;
    bid.parent_block_hash = B256::repeat_byte(0xdf + n);
    bid.block_hash = B256::repeat_byte(0xe0 + n);
    let mut envelope = testkit::gloas_envelope::<P>(slot, Vec::new());
    envelope.message.beacon_block_root = block_root(n).into();
    Row {
        slot,
        root: block_root(n),
        block: block.as_ssz_bytes(),
        envelope: Some(envelope.as_ssz_bytes()),
    }
}

/// Writes the stamp: the block `head` at its slot, then the finalized one.
fn stamp(env: &WriterEnv, head_seq: u64, head: (u64, u8), finalized: (u64, u8)) {
    let stamp = Stamp {
        head_seq,
        head_root: block_root(head.1),
        head_slot: head.0,
        finalized_root: block_root(finalized.1),
        finalized_slot: finalized.0,
    };
    let write = txn::begin(env).expect("a write transaction");
    txn::commit(write, Update::New(stamp)).expect("the stamp");
}

/// No verdict on any signature, as while cl-verify is away.
struct NoVerdict;

impl BlsVerifier for NoVerdict {
    async fn verify_sets(&self, _: Vec<BlsSet>, _: Instant) -> BlsOutcome {
        BlsOutcome::NoVerdict("no cl-verify".into())
    }
}

/// Installs no anchor: see the module docs.
struct NoInstall;

impl InstallAnchor for NoInstall {
    fn install(&self, _: BootstrapRequest) -> Result<SyncStatus, BootstrapError> {
        Err(BootstrapError::Unavailable("no install".into()))
    }

    fn may_have_anchor(&self) -> bool {
        false
    }
}

/// Each slot up to 2^40 is in the serve range. The digests are those of the link.
struct Always(Link);

impl ServeClock for Always {
    fn serve_range(&self) -> Option<(Slot, Slot)> {
        Some((0, 1 << 40))
    }

    fn fork_digest(&self, slot: Slot) -> Option<[u8; 4]> {
        self.0.fork_digest_at_slot(slot)
    }
}

/// The blocks of cl-chain, each on the one before it. Each Gloas block builds on the payload of the one
/// before it.
fn chain_blocks(dir: &Path) -> WriterEnv {
    let mut blocks = vec![Row {
        slot: chain_slot(0),
        root: block_root(0),
        block: testkit::fulu_block::<E>(chain_slot(0)).as_ssz_bytes(),
        envelope: None,
    }];
    for n in 1..4 {
        blocks.push(gloas_row::<E>(n, chain_slot(n), block_root(n - 1), [2; 32]));
    }
    blocks[3].envelope = None;
    let env = test_writer(dir).expect("the env of the blocks");
    put(&env, &blocks);
    stamp(&env, 1, (chain_slot(3), 3), (chain_slot(1), 1));
    env
}

/// The columns of the block 1 of cl-chain.
fn chain_columns(dir: &Path) -> ColumnWriter {
    let writer = ColumnWriter::open_seeded(dir).expect("a column store");
    let (slot, root) = (chain_slot(1), block_root(1));
    let custody = CustodyRecord {
        cgc: 4,
        cgc_set_slot: 0,
        metadata_seq: 1,
        advertised_cgc: 4,
        attnets: 0,
        configured_supernode: false,
    };
    let ssz = &b"column"[..];
    let columns = COLUMNS.map(|index| Column { index, ssz });
    let stored = writer
        .set_custody(&custody)
        .and_then(|()| writer.write_block_columns(slot, &root, BlockLink::Start, &columns))
        .and_then(|_| writer.finalize(slot, &HashSet::from([root]), 0));
    stored.expect("the columns are stored");
    writer
}

/// The view of a core with the blocks of [`chain_blocks`]. The payload of the head is not there yet.
fn chain_view() -> ChainView {
    let checkpoint = Checkpoint {
        epoch: chain_slot(1) / SLOTS_PER_EPOCH,
        root: block_root(1).into(),
    };
    ChainView {
        head: Head {
            block_root: block_root(3).into(),
            slot: chain_slot(3),
            state_root: B256::repeat_byte(2),
            payload_status: PayloadStatus::Empty,
        },
        optimistic: false,
        anchor_slot: chain_slot(1),
        finalized: checkpoint.clone(),
        finalized_slot: chain_slot(1),
        fork: Fork {
            previous_version: [0; 4],
            current_version: [1; 4],
            epoch: checkpoint.epoch,
        },
        state_justified: checkpoint.clone(),
        state_finalized: checkpoint,
        seq: 1,
    }
}

/// cl-chain: see the module docs.
pub(crate) fn chain() -> Started {
    let link = v1_link();
    let blocks = Arc::new(detached(chain_blocks));
    let columns = Arc::new(detached(chain_columns));
    let config = ChainConfig::load(Network::Sepolia).expect("the pinned config");
    let genesis = Network::Sepolia.genesis().expect("the pinned genesis");
    let network = ChainNetwork::new("fuzz", config, genesis).expect("a network with Fulu");
    let now = network.epoch_start_ms(chain_slot(1) / SLOTS_PER_EPOCH);
    let clock: WallMs = Arc::new(move || now);

    let (ours, view) = (link.clone(), chain_view());
    let routes = move || {
        let link = ours.clone();
        let (stop, stopped) = watch::channel(false);
        let (core, queue) = cl_chain::core::queue::<E>(64);
        let mut until = stopped.clone();
        tokio::spawn(queue.ignore_until(
            async move {
                let _ = until.changed().await;
            },
            "no chain core",
        ));
        let views: ChainViews = watch::channel(Some(view.clone())).1;
        let columns = Arc::new(ColumnServer::new(
            columns.clone(),
            U256::MAX,
            Arc::new(Always(link.clone())),
            ServeBudget::default(),
        ));
        let status = ViewStatus::new(&network, views.clone(), clock.clone(), columns.clone());
        let req_resp = ReqRespServer::new(link.clone(), columns)
            .serving_status(Arc::new(status))
            .serving_blocks(blocks.clone())
            .serving_envelopes(blocks.clone(), views.clone())
            .stopping(stopped.clone());
        let dispatch = Dispatch::new(core.clone(), Arc::new(NoVerdict), *link.schedule());
        let gossip = GossipServer::new(link.clone(), dispatch, stopped.clone()).with_subscriptions(
            Subscriptions::new(&network, COLUMNS.to_vec()),
            clock.clone(),
        );
        let imports = ImportServer::new(link.clone(), core, stopped.clone())
            .with_status(views.clone())
            .with_anchor_install(Arc::new(NoInstall));
        let bus = ChainEvents::new(link.slots_per_epoch());
        let events = EventsServer::new(link.clone(), bus).stopping(stopped);
        // The services of `ChainStub::services_of_node`, which decodes the descriptor set for each one.
        let routes = Routes::new(gossip.into_service())
            .add_service(req_resp.into_service())
            .add_service(QueryServer::new(link, views).into_service())
            .add_service(imports.into_service())
            .add_service(events.into_service());
        (routes, stop)
    };
    (link, Box::new(routes))
}

/// The link of cl-store: the Minimal preset, with Fulu from genesis and Gloas from the first block of
/// [`STORE_SLOTS`].
fn store_link() -> Link {
    let gloas = STORE_SLOTS[0] / Minimal::slots_per_epoch();
    let (v6, v7) = ([6, 0, 0, 1], [7, 0, 0, 1]);
    let fork = |version, epoch| ScheduledFork { version, epoch };
    let schedule = ForkSchedule::new(fork(v6, 0), fork(v7, gloas)).expect("Fulu, then Gloas");
    let digests = vec![(0, ForkName::Fulu, v6), (gloas, ForkName::Gloas, v7)];
    let digests = DigestTable::new(digests).expect("Fulu, then Gloas");
    let hello = Hello {
        api_version: 1,
        min_api_version: 1,
        max_api_version: 1,
        ..Default::default()
    };
    Link::new::<Minimal>(hello, 1, schedule, digests)
}

/// The root and the row of a Gloas state at `slot`, with one validator and the block `justified`.
fn store_state(slot: u64, justified: [u8; 32]) -> ([u8; 32], Vec<u8>) {
    let mut state = BeaconState::<Minimal>::default();
    state.slot = slot;
    state.current_justified_checkpoint.root = justified.into();
    let validator = Validator {
        pubkey: [0x22; 48],
        withdrawal_credentials: B256::repeat_byte(1),
        effective_balance: 32_000_000_000,
        slashed: false,
        activation_eligibility_epoch: 0,
        activation_epoch: 0,
        exit_epoch: FAR_FUTURE_EPOCH,
        withdrawable_epoch: FAR_FUTURE_EPOCH,
    };
    let balance = validator.effective_balance;
    state.validators.push(validator).expect("a validator");
    state.balances.push(balance).expect("a balance");
    state.apply_updates().expect("a whole tree");
    let row = snap::raw::Encoder::new().compress_vec(&state.as_ssz_bytes());
    (state.tree_hash_root().0, row.expect("a snappy row"))
}

/// cl-store over its fixture chain, the blocks at [`STORE_SLOTS`], and the columns of slot 8. A read
/// may take `timeout` on the real clock.
pub(crate) fn store(timeout: Duration) -> Started {
    let link = store_link();
    let chain = detached(|dir| Chain::open(dir, true));
    let [first, head, above] = STORE_SLOTS;
    let (state_root, state) = store_state(head, chain.epoch_block);
    let blocks = [
        gloas_row::<Minimal>(0, first, chain.epoch_block, [2; 32]),
        gloas_row::<Minimal>(1, head, block_root(0), state_root),
        gloas_row::<Minimal>(2, above, block_root(1), [2; 32]),
    ];
    put(chain.writer(), &blocks);
    let key = epoch_state_key(head / Minimal::slots_per_epoch(), &state_root);
    txn::seed_unstamped(chain.writer(), STATES, &[(&key, &state)]).expect("the state");
    stamp(chain.writer(), chain.seq + 1, (head, 1), (head, 1));
    let reader = Arc::new(chain.reader());

    let columns = detached(|dir| {
        let path = dir.join("columns");
        let (slot, root) = (chain.finalized_slot, chain.epoch_block);
        // One process cannot have the env open twice.
        let writer = Seeded::open(&path).expect("a column store");
        let stored = writer
            .custody(&COLUMNS)
            .and_then(|()| writer.store(slot, &root, &COLUMNS, b"column"))
            .and_then(|()| writer.finalize(slot, &[root], 0));
        stored.expect("the columns are stored");
        drop(writer);
        Columns::open(&path).expect("the column store")
    });
    let columns = Arc::new(columns);

    let ours = link.clone();
    let routes = move || {
        let routes = StoreServer::new(ours.clone(), reader.clone())
            .with_columns(Arc::new(Recovering::fixed(columns.clone())))
            .with_timeout(timeout)
            .routes();
        (routes, watch::channel(false).0)
    };
    (link, Box::new(routes))
}
