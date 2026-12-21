//! Node mode: cl-chain as a beacon node, on the files of its own data directory.
//!
//! # The data directory
//!
//! | Path under `data_dir` | What | Mode |
//! |---|---|---|
//! | `.` | [`DATA_DIR_MODE`] at its creation. An existing one keeps its mode | 0700 |
//! | [`STORE_DIR`] | the MDBX env of blocks, states and the stamp ([`store_schema::env`]). cl-store reads it | 0750, a setgid bit kept |
//! | `durable` | the restart base and the import log ([`crate::persist::durable`]) | 0700, its base directories too, and each file 0600. A start takes the bits of other users off an older one |
//! | [`COLUMNS_DIR`] | the MDBX env of the data columns ([`cl_chain_columns`]), in `env`. cl-store reads it | 0700 at its creation. An existing one keeps its mode |
//!
//! cl-store opens the two envs read-only, as another user. It needs three things:
//!
//! - It must reach the directory. Its user is in the group of cl-chain's socket, which is also the
//!   group of `data_dir`. cl-chain's unit makes that 0710, so the group can pass and not list it. The
//!   other callers are in that group too, so the unit also gives [`STORE_DIR`] a group that only
//!   cl-store shares. It gives [`COLUMNS_DIR`] the same group, and the mode 0710. A start on an open
//!   `data_dir` is refused if the socket's group can pass one of them.
//! - It must read the env. The files are in the group of cl-chain, or in the directory's if that is
//!   setgid, and [`open_writer`] sets their modes.
//! - It must write the reader tables, `mdbx.lck`. So the directories must not be on a read-only mount
//!   for cl-store: MDBX then reads without the lock, and the writer can reuse a page that is read.
//!
//! # The start
//!
//! 1. The network config must have the values that the state transition compiles in
//!    ([`check_config`]). This comes before the wait for cl-verify and before any file.
//! 2. The env opens, and then the file set and the column env. The env has a guard, so a second cl-chain
//!    on the same directory stops before it changes the others.
//! 3. The free-space floor has its first look.
//! 4. **No anchor**: `BootstrapStream` installs one ([`Installer`]). Until then each import is
//!    IGNORE. **An anchor**: the core of the anchor gets its fork choice back from the disk, and the
//!    key feeds start with the registries of the finalized state ([`Installer::resume`]).
//! 5. The socket serves.
//!
//! Step 4 replays the imports since the last snapshot, or since the restart base if no snapshot is
//! good. The base follows finality, so there is no bound on a chain that does not finalize. While the
//! replay goes forward it asks systemd for more time (`EXTEND_TIMEOUT_USEC`). `cl-node launch` does not
//! read that: there `--ready-timeout` is the bound.
//!
//! A stop during step 2 to 4 ends the process at once. The files are safe at each point of a write.
//!
//! # What runs
//!
//! - The chain core, with cl-verify for its signatures and cl-engine for its payloads. If its thread
//!   ends before the stop, the process ends with 70. It does the same if an install fails after its
//!   anchor is on disk: the next start completes it.
//! - The forkchoiceUpdated of the last head again, when no call to cl-engine ended for one slot. So
//!   `SyncStatus.el_offline` also follows the EL of a node without a new head ([`crate::engine::reach`]).
//! - The [`FloorWatcher`], one look for each slot. Below the floor the core takes no block and no
//!   envelope, and no anchor is installed.
//! - The key feeds to cl-verify.
//! - The gossip of cl-p2p ([`crate::gossip`]): `Validate`, which imports a block after its ACCEPT, and
//!   `WatchSubscriptions`, with the custody columns and the attestation subnets of the node ID and the fork
//!   digests. The subnets come when the node has an anchor, with the MetaData `seq_number`. Both are in
//!   the custody record, so a restart does not take the number back. Its signatures have
//!   streams of their own to cl-verify, so a late one closes no stream of an import.
//! - The req/resp of cl-p2p ([`crate::reqresp`]): our Status from the head of the core
//!   ([`ViewStatus`]), and the stored blocks, payload envelopes and custody columns. The columns are of the
//!   chain of that head, and `earliest_available_slot` is the first slot from which each one is there.
//! - The fetch of the blocks that are missing ([`crate::fetch`]), from peers through the socket of
//!   cl-p2p: the parent that a block of cl-sync needs, and a gossip block whose parent is not known, with
//!   its ancestors. cl-p2p waits for cl-chain at its start, so the channel connects at its first call,
//!   and again after a break. While cl-p2p is away each lookup waits.
//! - The import of the blocks below the anchor ([`crate::import::backfill`]), from the `backfill`
//!   batches of cl-sync. The core stores them when it has nothing else to do. It goes on from the
//!   lowest stored block after a restart.
//! - The fetch of the sampling columns of each imported block ([`crate::da::fetch`]). It is the data
//!   availability check of the core. The columns come from gossip, and by root if gossip did not bring them.
//!   They go to the column env, and the old ones leave it.
//! - The fetch of the payload envelopes that a block needs and gossip did not bring
//!   ([`crate::fetch::envelopes`]), once the data of its block is available.
//!
//! # Memory
//!
//! The unit of cl-chain has `MemoryHigh` 2 GiB. These caps can all be in use at once, and their sum leaves
//! 512 MiB or more for the states and fork choice:
//!
//! | What | Parts | MiB |
//! |---|---|---|
//! | Accepted envelopes and their newPayload calls (`core/park.rs`) | 20 of SSZ, 80 decoded, 80 of JSON, 4 of requests, 10 for the store | 194 |
//! | Column fetch ([`crate::da::fetch`]) | 16 answers of 16, 32 of gossip, 2 for the block table | 290 |
//! | Envelope fetch ([`crate::fetch::envelopes`]) | 62 of SSZ, 210 for the one that this fetch or `ImportBatch` decodes, 20 for the queue | 292 |
//! | Block fetch ([`crate::fetch`]) | 32 of SSZ, 20 for the answer that comes, 20 for one block that is decoded | 72 |
//! | Answers to cl-p2p ([`crate::reqresp`]) | 4 envelopes and 16 blocks of 10, 8 column answers of 8 | 264 |
//! | `Validate` ([`crate::gossip`]) | 5 frames of 10.1, 102 for their decoded votes, 64 for the decoded blocks and envelopes | 216 |
//! | `ImportBatch` ([`crate::import::service`]) | 2 frames of 64, 20 for each one's decoded block. A `backfill` batch is the same: it keeps the SSZ of its frame | 168 |
//! | Blocks that wait for the payload of the anchor (`core/anchor.rs`) | 20 of SSZ, kept decoded | 40 |
//! | The write of the restart base ([`crate::persist::durable`]) | a piece of 64 KiB. The block is read from the map of the store, and the state is the one of fork choice | 1 |
//! | The import that waits for cl-verify (`core/pause.rs`) | One post-state, of the part of the states. The messages that wait for it are in the row of `Validate` | 0 |
//! | Sum of the parts before they are rounded up | | 1,536 |
//!
//! A frame is one copy. The decoder of a frame has a second copy while it reads the frame, which is
//! not in the sum. Nor is a block that gossip accepted and that waits for its import: it has a
//! signature of its proposer. Nor are the signature sets of the one import that cl-verify has.
//!
//! # Not here yet (#1503)
//!
//! - Gossip brings the custody columns only. The other sampling columns come by root.
//! - A peer that sends a block that is not valid is only logged, and not asked again for that block.
//! - A block that gossip accepted, and whose import ended without a verdict on it, is not imported
//!   again. A later copy is IGNORE, so it comes from cl-sync.
//! - `BootstrapStream`, `ImportBatch`, `GetChainStatus`, `Subscribe`, `Validate`,
//!   `WatchSubscriptions`, `GetStatus`, `BlocksByRange`, `BlocksByRoot`, `PayloadEnvelopesByRange`,
//!   `PayloadEnvelopesByRoot`, `DataColumnsByRange`, `DataColumnsByRoot`, the head of `GetStateSummary`
//!   and `NoteNodeValidators` do their work. The other methods check the contract and answer `UNIMPLEMENTED`.

mod columns;
mod custody;
pub(crate) mod validators;

pub use columns::COLUMNS_DIR;

use crate::canon::CanonicalChain;
use crate::compiled_config::check_compiled_config;
use crate::core::clock::steady;
use crate::core::publish::{ChainViews, Publisher};
use crate::core::{
    queue, ChainCore, ConfirmMetrics, DaMetrics, Progress, MAX_BLOCK_CHECKS_PER_PEER,
};
use crate::da::fetch::CommittedBlock;
use crate::da::source::P2pColumns;
use crate::engine::client::{
    EngineSeq, FcuMetrics, FcuSender, NewPayloadClient, NewPayloadMetrics,
};
use crate::events::{ChainEvents, EventsServer};
use crate::fetch::envelopes::{import_envelope, lost_envelopes, EnvelopeFetch, EnvelopeQuery};
use crate::fetch::{self, submit_import, wanted_parents, P2pBlocks, ParentFetch};
use crate::gossip::subscriptions::Subscriptions;
use crate::gossip::{Dispatch, GossipServer, MAX_GOSSIP_IMPORTS};
use crate::import::backfill::Backfill;
use crate::import::block::PermitAll;
use crate::import::columns::ColumnImport;
use crate::import::install::{Installer, Parts};
use crate::import::service::{ImportServer, MAX_IMPORT_STREAMS};
use crate::network::{chain_link, system_ms, ChainNetwork};
use crate::persist::budget::{Budget, BudgetMetrics, FloorWatcher, FreePages, Statvfs, GIB};
use crate::persist::durable::FileSet;
use crate::persist::envelopes::EnvelopeMetrics;
use crate::persist::fc_restore::RestoreStats;
use crate::query::QueryServer;
use crate::reqresp::{
    BlockStore, ColumnServer, ColumnStore, ReqRespServer, ServeBudget, ViewStatus, WallClock,
};
use crate::service::{ChainSettings, ServeError, STORE_CLOSE};
use crate::store_dir::open_own_dir;
use crate::verify::client::BlsClient;
use crate::verify::key_feeds::KeyFeeds;
use crate::verify::link::verify_client;
use crate::ChainStub;
use columns::{Claim, Columns, Follower, Pruner, Source};
use consensus_types::primitives::{Root, Slot};
use consensus_types::{ForkName, Mainnet, Minimal};
use custody::StoreBackbone;
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ipc::hello::Preset as PresetBase;
use ipc::uds::{Ownership, PeerCheckedConnector};
use ipc::Link;
use state_transition::Preset;
use std::fmt::Display;
use std::future::{pending, Future};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use store_schema::env::{open_writer, WriterEnv, WriterOptions, DIR_MODE};
use store_schema::{backfill, blocks};
use svc_runtime::notify::Notifier;
use svc_runtime::{Config, Hooks};
use tokio::runtime::Handle;
use tokio::sync::{oneshot, watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tonic::transport::{Channel, Endpoint};

/// The store env under `data_dir`: cl-store's `store_dir`.
pub const STORE_DIR: &str = "store";

/// The mode of a new `data_dir`: only its user passes through it. The unit opens its own to the group.
pub const DATA_DIR_MODE: u32 = 0o700;

/// The room in each queue of the core \[est\]. Each import stream waits for its block, so more than
/// the streams of cl-sync and the blocks of gossip together is enough. The blocks of gossip have a queue
/// of their own, where [`MAX_GOSSIP_IMPORTS`] places are for the commits. A queue that is full is an
/// overload: IGNORE.
const CORE_QUEUE: usize = 64;
const _: () = assert!(MAX_GOSSIP_IMPORTS + MAX_IMPORT_STREAMS < CORE_QUEUE);
const _: () = assert!(MAX_GOSSIP_IMPORTS <= CORE_QUEUE / 2);
const _: () = assert!(8 * MAX_BLOCK_CHECKS_PER_PEER <= CORE_QUEUE - MAX_GOSSIP_IMPORTS);

/// The network of `net` has the config values that the state transition compiles in.
///
/// # Errors
///
/// [`ServeError::Config`] names the first value that differs.
pub fn check_config(net: &ChainNetwork) -> Result<(), ServeError> {
    match net.preset() {
        PresetBase::Minimal => check_compiled_config::<Minimal>(net.config()),
        PresetBase::Mainnet => check_compiled_config::<Mainnet>(net.config()),
    }
    .map_err(|e| ServeError::Config(format!("the network config: {e}")))
}

/// How long systemd waits for the next step of a restore \[est\]: more than one step takes, which is
/// the load of a state or the replay of one block.
const STEP_TIMEOUT: Duration = Duration::from_secs(120);

/// The time between two messages to systemd in a restore.
const STEP_EVERY: Duration = Duration::from_secs(1);

/// The end of the core: `Err` says what went wrong. `None` while it runs, or before it starts.
type End = Option<Result<(), &'static str>>;
type CoreEnd = watch::Receiver<End>;

/// Opens `data_dir`, starts the chain on it and serves `ethswarm.chain.v1` until `hooks.shutdown`
/// (see the module docs). `verify` is the channel to cl-verify. Must be called within a
/// multi-threaded tokio runtime.
///
/// # Errors
///
/// The clock is before genesis ([`ServeError::Unavailable`]), the data directory does not open or its chain does not restore
/// ([`ServeError::Failed`]), the core stopped early or does not stop ([`ServeError::Software`]), or
/// the runtime stopped on an error.
pub async fn serve<E: Preset>(
    config: Config,
    settings: &ChainSettings,
    verify: Channel,
    mut hooks: Hooks,
) -> Result<(), ServeError> {
    let (data_dir, engine_uid) = (&settings.data_dir, settings.engine_uid);
    let net = &settings.network;
    let options = WriterOptions {
        max_size: usize::try_from(u64::from(settings.store_map_gib) * GIB)
            .map_err(|e| ServeError::Config(format!("store_map_gib: {e}")))?,
    };
    let link = chain_link::<E>(net, system_ms()).map_err(ServeError::Unavailable)?;
    let clock = WallClock::new(net.params()).map_err(ServeError::Config)?;
    let schedule = *net.config().fork_schedule();

    let floor = settings.disk_budget.floor();
    let floor = Arc::new(FloorWatcher::new(data_dir, Box::new(Statvfs), floor));
    let budget = Arc::new(Budget::new(settings.disk_budget.caps()));
    let metrics = &mut hooks.unprefixed;
    BudgetMetrics::register(metrics, Arc::clone(&budget), Some(Arc::clone(&floor)));

    let p2p = p2p_channel(&settings.p2p_socket, settings.caller_uid);
    let (head, head_seen) = watch::channel(None);
    let (finalized, final_seen) = watch::channel(0);
    let (lost, told) = lost_envelopes();
    let column_publish = crate::gossip::publish::Publisher::new(net.clone());
    let source = {
        let (genesis_ms, slot_ms) = (
            net.genesis().genesis_time.saturating_mul(1000),
            net.config().slot_duration_ms(),
        );
        Source {
            peers: P2pColumns::new(p2p.clone(), link.clone()),
            kzg: verify_client(net, verify.clone()),
            head: head_seen,
            finalized: final_seen.clone(),
            gossip_wait: columns::gossip_wait(genesis_ms, slot_ms, steady()),
            window: columns::window(clock.clone()),
            reconstruct: settings.reconstruct,
            publisher: column_publish.clone(),
        }
    };

    // A client of its own: a late verdict closes no stream of the fetch.
    let kzg = Arc::new(verify_client(net, verify.clone()));
    let kzg_import = Arc::clone(&kzg);
    let verify = VerifyServiceClient::new(verify);
    // Not the stop of the streams: the imports of the drain still need the keys.
    let (_feeding, fed) = watch::channel(false);
    let feeds = KeyFeeds::new(verify.clone(), link.clone(), fed);
    let judge = BlsClient::network(verify.clone(), Arc::clone(net.hello())).for_gossip();
    // The proposers of the backfill go by index, so this one needs no key feeds.
    let old_proposers = Arc::new(BlsClient::network(verify.clone(), Arc::clone(net.hello())));
    let verifier = BlsClient::network(verify, Arc::clone(net.hello()));
    let verifier = Arc::new(verifier.with_key_feeds(feeds.clone()));

    let slot = Duration::from_millis(net.config().slot_duration_ms());
    let seq = EngineSeq::new(link.clone());
    let el = seq.reach().clone();
    let payloads = NewPayloadClient::new(
        &settings.engine_socket,
        engine_uid,
        seq.clone(),
        NewPayloadMetrics::register(metrics),
    );
    let heads = FcuSender::spawn(
        &settings.engine_socket,
        engine_uid,
        link.clone(),
        seq,
        FcuMetrics::register(metrics),
        Some(slot),
    );

    let envelopes = EnvelopeMetrics::register(metrics);
    let waiting = DaMetrics::register(metrics);
    let confirming = settings
        .fast_confirmation
        .then(|| ConfirmMetrics::register(metrics));

    let runtime = Handle::current();
    let (core, items) = queue::<E>(CORE_QUEUE);
    core.metrics().register_in(metrics);
    // Until the core serves them, each item is IGNORE.
    let (serving, served) = oneshot::channel::<()>();
    let served = async { served.await.unwrap_or(()) };
    let idle = tokio::spawn(items.ignore_until(served, "the chain has no anchor yet"));
    let bus = ChainEvents::new(link.slots_per_epoch());
    let (publisher, views) = Publisher::new(bus.clone());
    let (end, ended) = watch::channel(None);
    let dead = end.clone();
    let start = {
        let (floor, verifier) = (Arc::clone(&floor), Arc::clone(&verifier));
        let (runtime, verify_timeout) = (runtime.clone(), settings.verify_timeout);
        let custody_groups = settings.custody_groups;
        move |env: Arc<WriterEnv>, columns: Arc<Columns>| {
            move |core: ChainCore<E>| {
                columns
                    .arm::<E>(&env, &schedule, custody_groups, core.head().slot)
                    .map_err(std::io::Error::other)?;
                let head = core.head().block_root;
                // After a restart the core imports this block no more.
                if let Some(block) = core.fork_choice().block(head) {
                    columns.fetch.committed(CommittedBlock::of(head, block));
                }
                let core = core
                    .with_payload_gate(PermitAll)
                    .with_envelope_metrics(envelopes)
                    .with_da_metrics(waiting)
                    .with_floor(floor)
                    .with_verify_timeout(verify_timeout)
                    .with_engine(payloads)
                    .with_forkchoice_sink(heads, columns.custody.now().forkchoice_custody_bits())
                    .with_custody(columns.custody.forkchoice_bits())
                    .with_column_fetch(columns.fetch.clone())
                    .with_lost_envelopes(lost.hook())
                    .with_publisher(publisher)
                    .map_err(std::io::Error::other)?;
                let core = match confirming {
                    Some(metrics) => core.with_fast_confirmation(metrics),
                    None => core,
                };
                let _ = serving.send(());
                let items = runtime.block_on(idle).map_err(std::io::Error::other)?;
                let thread = core.spawn(items, verifier, runtime)?;
                let wait = move || tell_end(|| thread.join(), &end);
                let waiter = std::thread::Builder::new().name("chain-core-end".into());
                waiter.spawn(wait).map(drop)
            }
        }
    };
    let (chain_config, genesis) = (net.config().clone(), net.genesis());
    let columns = {
        let (budget, uid, node_id) = (Arc::clone(&budget), config.ownership.uid, settings.node_id);
        move |dir: &Path| Columns::open::<E>(dir, uid, node_id, budget, source)
    };
    let parts = move |env| Parts {
        config: chain_config,
        genesis,
        env,
        deposits: verifier,
        feeds,
        runtime,
        disk_budget: budget,
    };
    let open = {
        let files = Files {
            data_dir: data_dir.clone(),
            owner: config.ownership,
            options,
            floor: Arc::clone(&floor),
        };
        let step = extend_start(Arc::clone(&hooks.notifier));
        // The load of the anchor comes before the first step.
        extend(&*hooks.notifier);
        move || open_chain(files, columns, parts, step, start)
    };
    let opened = tokio::select! {
        () = &mut hooks.shutdown => {
            tracing::info!("stopped before the chain was open");
            return Ok(());
        }
        opened = tokio::task::spawn_blocking(open) => opened,
    };
    let opened = opened.map_err(|e| ServeError::Software(format!("the start panicked: {e}")))?;
    let Opened {
        installer,
        restored,
        env,
        columns,
    } = opened.map_err(ServeError::Failed)?;
    if let Some(restored) = restored {
        restored.register(&mut hooks.unprefixed);
    }

    let metrics = &mut hooks.unprefixed;
    columns.fetch.register_metrics(metrics);
    let free_pages = FreePages::register(metrics, Arc::clone(&env), Arc::clone(&columns.writer));
    // Two of them have a sender of the core.
    let mut tasks = JoinSet::new();
    tasks.spawn(columns::follow::<E>(views.clone(), head, finalized));
    tasks.spawn(free_pages.run(slot));
    let validators = Arc::new(validators::NodeValidators::new());
    let pruner = Pruner {
        writer: Arc::clone(&columns.writer),
        env: Arc::clone(&env),
        clock: clock.clone(),
    };
    tasks.spawn(pruner.run::<E>(views.clone()));
    let chain = Arc::new(CanonicalChain::default());
    let gloas = schedule.fork_epoch(ForkName::Gloas).unwrap_or(u64::MAX);
    let follower = Follower {
        env: Arc::clone(&env),
        writer: Arc::clone(&columns.writer),
        chain: Arc::clone(&chain),
        gloas_from: gloas.saturating_mul(link.slots_per_epoch()),
    };
    tasks.spawn(follower.run(views.clone()));
    let served = {
        let store = Arc::clone(&columns.writer) as Arc<dyn ColumnStore>;
        let budget = ServeBudget::default();
        let served = ColumnServer::new(store, settings.node_id, Arc::new(clock), budget);
        Arc::new(served.following(Arc::clone(&chain)))
    };
    let peers = P2pBlocks::new(p2p, link.clone());
    // One envelope that did not come from gossip is decoded at a time (see Memory above).
    let decoding = Arc::new(Semaphore::new(1));
    {
        let data = columns.fetch.statuses();
        let fetch = EnvelopeFetch::<E>::new(digests(&link), data, metrics);
        let fetch = fetch.with_decoding(Arc::clone(&decoding));
        let (peers, core) = (peers.clone(), core.clone());
        let ask = move |query: EnvelopeQuery| {
            let peers = peers.clone();
            async move { peers.envelopes_by_root(&query).await }
        };
        let import = move |envelope| {
            let core = core.clone();
            async move { import_envelope(&core, envelope).await }
        };
        tasks.spawn(fetch.run(ask, import, told, final_seen));
    }
    let (parents, wanted) = wanted_parents();
    {
        let view = missing_blocks::<E>(&link, Arc::clone(&env), views.clone());
        let fetch = ParentFetch::<E>::new(schedule, view, metrics);
        let core = core.clone();
        let ask = move |query: fetch::BlocksQuery| {
            let peers = peers.clone();
            async move { peers.by_roots(&query).await }
        };
        let import = move |block: fetch::HeldBlock| {
            let core = core.clone();
            async move {
                let imported = submit_import(&core, &block.ssz, &schedule).await;
                (block, imported)
            }
        };
        tasks.spawn(fetch.run(ask, import, wanted));
    }

    let (stop, stopped) = watch::channel(false);
    tasks.spawn(validators::follow::<E>(
        Arc::clone(&env),
        Arc::clone(&columns.custody),
        Arc::clone(&validators),
        settings.custody_groups,
        data_dir.clone(),
        views.clone(),
        stopped.clone(),
    ));
    let dispatch = Dispatch::new(core.clone(), Arc::new(judge), schedule)
        .with_parent_fetch(parents.clone())
        .with_columns(kzg, columns.fetch.clone());
    // The backbone has the custody columns, which can change.
    let subscriptions = Subscriptions::new(net, Vec::new());
    let backbone = StoreBackbone::<E>::new(Arc::clone(&columns.custody));
    let gossip = GossipServer::new(link.clone(), dispatch, stopped.clone())
        .with_subscriptions(
            subscriptions.with_backbone(Arc::new(backbone)),
            Arc::new(system_ms),
        )
        .with_publish(column_publish);
    let backfill = Backfill::new(
        core.clone(),
        Arc::clone(&env),
        net.params(),
        old_proposers,
        settings.verify_timeout,
        Arc::new(system_ms),
    );
    let imports = ImportServer::new(link.clone(), core, stopped.clone())
        .with_backfill(backfill)
        .with_column_import(ColumnImport::<E, _>::new(
            Arc::clone(&env),
            Arc::clone(&columns.writer),
            kzg_import,
            settings.verify_timeout,
        ));
    let installer = installer.with_on_dead(move || {
        dead.send_replace(Some(Err("the anchor is on disk and no core runs")));
    });
    let imports = imports
        .with_decoding(decoding)
        .with_anchor_install(Arc::new(installer))
        .with_parent_fetch(parents)
        .with_status(views.clone())
        .with_el_reach(el);
    let events = EventsServer::new(link.clone(), bus).stopping(stopped.clone());
    let env: Arc<dyn BlockStore> = env;
    let claim = Claim {
        served: Arc::clone(&served),
        chain,
        views: views.clone(),
    };
    let status = ViewStatus::new(net, views.clone(), steady(), Arc::new(claim));
    let req_resp = ReqRespServer::new(link.clone(), served)
        .serving_status(Arc::new(status))
        .serving_blocks(Arc::clone(&env))
        .serving_envelopes(env, views.clone())
        .stopping(stopped);
    let services = ChainStub::new(link.clone())
        .serving(req_resp)
        .serving_events(events)
        .serving_queries(QueryServer::new(link, views).with_validators(validators))
        .services_of_node(imports, gossip);

    let shutdown = std::mem::replace(&mut hooks.shutdown, Box::pin(pending()));
    let early = ended.clone();
    hooks.shutdown = Box::pin(async move {
        stop_or_end(shutdown, early).await;
        // Open streams would hold the drain to its deadline: they end first.
        stop.send_replace(true);
    });
    let looks = tokio::spawn(floor.run(slot));
    let served = svc_runtime::run_with(config, services, hooks).await;
    looks.abort();
    tasks.shutdown().await;
    // The services are gone, and with them each other sender of the core: its thread ends.
    let closed = core_closed(ended, STORE_CLOSE).await;
    served.map_err(ServeError::from)?;
    closed
}

/// The channel to cl-p2p at `socket`, whose server must run as `uid`. It connects at the first call, and
/// again after a break.
fn p2p_channel(socket: &Path, uid: u32) -> Channel {
    let connector = PeerCheckedConnector::new(socket, uid);
    // The authority routes nothing: the connector picks the socket.
    Endpoint::from_static("http://localhost").connect_with_connector_lazy(connector)
}

/// The fork digest of the epoch of a slot. A slot without one has no object: the zeros match none.
fn digests(link: &Link) -> Arc<dyn Fn(Slot) -> [u8; 4] + Send + Sync> {
    let link = link.clone();
    Arc::new(move |slot| link.fork_digest_at_slot(slot).unwrap_or_default())
}

/// What the parent fetch reads of the chain in `env` and `views`. Each block in `env` is imported.
/// Without an anchor each slot is final, so nothing is asked for.
fn missing_blocks<E: Preset>(
    link: &Link,
    env: Arc<WriterEnv>,
    views: ChainViews,
) -> fetch::ChainView {
    let stored = move |root: Root| {
        let txn = env.begin_ro_txn().map_err(|e| e.to_string())?;
        let block = blocks::stored(&txn, &root.0).map_err(|e| e.to_string())?;
        Ok::<_, String>(block.is_some())
    };
    let heads = views.clone();
    fetch::ChainView {
        digest_at: digests(link),
        known: Arc::new(move |root| {
            stored(root).unwrap_or_else(|why| {
                tracing::warn!(%root, why, "the store does not say if it has a block");
                false
            })
        }),
        finalized: Arc::new(move || {
            views.borrow().as_ref().map_or(Slot::MAX, |view| {
                E::start_slot_at_epoch(view.finalized.epoch).max(view.anchor_slot)
            })
        }),
        head: Arc::new(move || heads.borrow().as_ref().map_or(0, |view| view.head.slot)),
    }
}

/// The chain on an open data directory.
struct Opened<E: Preset> {
    installer: Installer<E>,
    /// What the restore did, if there was an anchor.
    restored: Option<RestoreStats>,
    env: Arc<WriterEnv>,
    columns: Arc<Columns>,
}

/// What [`open_chain`] opens.
struct Files {
    data_dir: PathBuf,
    /// Its group is the one of the socket.
    owner: Ownership,
    /// Those of the store env.
    options: WriterOptions,
    floor: Arc<FloorWatcher>,
}

/// Opens `files`, the column store with `columns`, and the chain on them (steps 2 to 4 of the module
/// docs). `start` gives what gets the core. It blocks. The error says what does not open.
fn open_chain<E: Preset, S: FnOnce(ChainCore<E>) -> std::io::Result<()> + Send + 'static>(
    files: Files,
    columns: impl FnOnce(&Path) -> Result<Columns, columns::Failure>,
    parts: impl FnOnce(Arc<WriterEnv>) -> Parts,
    step: Progress,
    start: impl FnOnce(Arc<WriterEnv>, Arc<Columns>) -> S,
) -> Result<Opened<E>, String> {
    let Files {
        data_dir,
        owner,
        options,
        floor,
    } = files;
    let data_dir = &*data_dir;
    open_own_dir("data directory", data_dir, DATA_DIR_MODE, owner.uid)?;
    let store = data_dir.join(STORE_DIR);
    let failed = |what: &str, e: &dyn Display| format!("{what} of {}: {e}", data_dir.display());
    // `mode` is the one that the directory gets, if it does not keep its own.
    let out_of_reach = |what: &str, dir: &Path, mode: Option<u32>| {
        let meta = |path: &Path| std::fs::metadata(path).map_err(|e| failed("the modes", &e));
        let (outer, dir) = (meta(data_dir)?.mode(), meta(dir)?);
        if callers_reach(outer, mode.unwrap_or(dir.mode()), dir.gid(), owner.gid) {
            let why = "its group is the one of the socket, or it is open to all. So each caller \
                       can lock it: close data_dir (0700), or give it a group of its own";
            return Err(failed(what, &why));
        }
        Ok(())
    };
    let store_out_of_reach = || out_of_reach("the store", &store, Some(DIR_MODE));
    // Also before the open, which fails without this reason while a caller holds a lock.
    if store.exists() {
        store_out_of_reach()?;
    }
    let columns_dir = data_dir.join(COLUMNS_DIR);
    if columns_dir.exists() {
        out_of_reach("the column store", &columns_dir, None)?;
    }
    let env =
        open_writer(&store, options).map_err(|e| format!("the store {}: {e}", store.display()))?;
    store_out_of_reach()?;
    let (files, loaded) = FileSet::open(data_dir).map_err(|e| failed("the file set", &e))?;
    let room = floor.tick().map_err(|e| failed("the free space", &e))?;
    mark_oldest(&env).map_err(|e| failed("the oldest slot", &e))?;
    let env = Arc::new(env);
    let columns = columns(&columns_dir);
    let columns = Arc::new(columns.map_err(|e| failed("the column store", &e))?);
    let parts = parts(Arc::clone(&env));
    let start = start(Arc::clone(&env), Arc::clone(&columns));
    let chain = |e| failed("the chain", &e);
    let (installer, restored) = if loaded.base.is_some() {
        let resumed = Installer::resume(parts, files, loaded, step, start);
        let (installer, stats) = resumed.map_err(chain)?;
        (installer, Some(stats))
    } else {
        let installer = Installer::new(parts, files, &loaded, start).map_err(chain)?;
        (installer, None)
    };
    tracing::info!(
        data_dir = %data_dir.display(),
        anchor = restored.is_some(),
        room,
        "node mode: the chain is open"
    );
    Ok(Opened {
        installer: installer.with_floor(floor),
        restored,
        env,
        columns,
    })
}

/// Gives a store of a version before it the row of its lowest block ([`backfill::adopt`]). A store with no
/// room for the row starts without it: each reader then finds the lowest block in the index
/// ([`store_schema::finalized::indexed_from`]).
fn mark_oldest(env: &WriterEnv) -> Result<(), store_schema::Error> {
    match backfill::adopt(env) {
        Err(error) if error.is_full() => {
            tracing::warn!(
                %error,
                "no room in the store for its oldest slot: the node goes on without it, and the next \
                 start tries again"
            );
            Ok(())
        }
        marked => marked.map(drop),
    }
}

/// The callers of the socket, whose group is `callers`, can pass to an env: `data_dir` of mode `data_dir`
/// lets them pass, and so does the directory of the env, which has the mode `dir` and the group `group`.
fn callers_reach(data_dir: u32, dir: u32, group: u32, callers: u32) -> bool {
    let passes = dir & 0o001 != 0 || (dir & 0o010 != 0 && group == callers);
    data_dir & 0o011 != 0 && passes
}

/// Asks systemd to wait [`STEP_TIMEOUT`] more for READY, from now.
fn extend(notifier: &dyn Notifier) {
    let state = format!("EXTEND_TIMEOUT_USEC={}", STEP_TIMEOUT.as_micros());
    if let Err(e) = notifier.notify(&state) {
        tracing::warn!(error = %e, "cannot ask systemd for more time");
    }
}

/// Calls [`extend`] at a step of the restore, once in [`STEP_EVERY`]. With no more steps the messages
/// stop, and then systemd stops the start.
fn extend_start(notifier: Arc<dyn Notifier>) -> Progress {
    let last = Mutex::new(None::<Instant>);
    Arc::new(move || {
        let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
        if last.is_none_or(|at| at.elapsed() >= STEP_EVERY) {
            *last = Some(Instant::now());
            extend(&*notifier);
        }
    })
}

/// Joins the thread of the core, drops the core, which closes its store, and then tells the end.
fn tell_end<T>(join: impl FnOnce() -> std::thread::Result<T>, end: &watch::Sender<End>) {
    let ended = join().map(drop).map_err(|_| "the chain core panicked");
    end.send_replace(Some(ended));
}

/// Waits for `shutdown`, or for the end of the core if that comes first. A core that never started
/// has no end.
async fn stop_or_end(shutdown: impl Future<Output = ()>, mut core: CoreEnd) {
    let end = async {
        if core.wait_for(Option::is_some).await.is_err() {
            pending::<()>().await;
        }
    };
    tokio::select! {
        () = shutdown => {}
        () = end => tracing::error!("the chain core ended before the stop"),
    }
}

/// Waits until the core has ended and its store is closed, `limit` at most.
///
/// An install that runs at the stop holds the core's end too. Its calls to cl-verify can take longer
/// than `limit` ([`PREFETCH_TIMEOUT`](crate::import::install::PREFETCH_TIMEOUT)). That stop ends with
/// 70, though nothing is wrong. The files are safe.
async fn core_closed(mut core: CoreEnd, limit: Duration) -> Result<(), ServeError> {
    let ended = timeout(limit, core.wait_for(Option::is_some)).await;
    match ended.map(|end| end.map(|end| *end)) {
        // It ended, or it never started.
        Ok(Ok(Some(Ok(()))) | Err(_)) => Ok(()),
        Ok(Ok(Some(Err(why)))) => Err(ServeError::Software(why.into())),
        Ok(Ok(None)) => unreachable!("the wait is for an end"),
        Err(_) => Err(ServeError::Software(format!(
            "the chain core did not stop within {limit:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(5);

    /// The table of the module docs, from the constants.
    #[test]
    fn the_caps_leave_memory_for_the_states() {
        use crate::core::{MAX_GOSSIP_DECODED_BYTES, MAX_HELD_ANCHOR_BYTES, MAX_PARKED_BYTES};
        use crate::da::fetch::{fetcher_memory, FetchLimits, CHAIN_MEMORY_HIGH};
        use crate::fetch::envelopes::{MAX_REQUESTS, MAX_WAITING_BYTES};
        use crate::fetch::MAX_PENDING_BYTES;
        use crate::gossip::server::{MAX_GOSSIP_REQUEST_BYTES, MAX_VALIDATE_STREAMS};
        use crate::gossip::MAX_ENVELOPE_DECODED_PER_BYTE;
        use crate::import::service::MAX_IMPORT_REQUEST_BYTES;
        use crate::persist::atomic::PIECE_BYTES;
        use crate::reqresp::{DEFAULT_MAX_RESPONSE_BYTES, MAX_COLUMN_ANSWERS};
        use crate::reqresp::{MAX_BLOCK_ANSWERS, MAX_ENVELOPE_ANSWERS};
        use consensus_types::caps::{
            BLOCK_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE as BLOCK_DECODED,
            ENVELOPE_DECODE_PEAK_HEAP_MODEL_PER_INPUT_BYTE as DECODED, MAX_PAYLOAD_SIZE,
        };
        const MIB: usize = 1 << 20;
        /// SSZ, decoded, and twice as JSON.
        const PARK: usize = MAX_PARKED_BYTES * (1 + MAX_ENVELOPE_DECODED_PER_BYTE + 2 * 2)
            + MAX_PARKED_BYTES / MAX_PAYLOAD_SIZE * 2 * MIB
            + MAX_PAYLOAD_SIZE;
        /// The most SSZ in one envelope answer of cl-p2p, 14.7 MiB.
        const ENVELOPE_ANSWER: usize = 15 * MIB;
        const ENVELOPES: usize = MAX_WAITING_BYTES
            + MAX_REQUESTS * ENVELOPE_ANSWER
            + DECODED * MAX_PAYLOAD_SIZE
            + 20 * MIB;
        /// cl-p2p asks for two blocks at once.
        const BLOCKS: usize = MAX_PENDING_BYTES + (2 + BLOCK_DECODED) * MAX_PAYLOAD_SIZE;
        const ANSWERS: usize = (MAX_ENVELOPE_ANSWERS + MAX_BLOCK_ANSWERS) * MAX_PAYLOAD_SIZE
            + MAX_COLUMN_ANSWERS * DEFAULT_MAX_RESPONSE_BYTES;
        /// Only the decoded form is kept.
        const ON_ANCHOR: usize = MAX_HELD_ANCHOR_BYTES * BLOCK_DECODED;
        /// The peers in the block table of the column fetch.
        const PEERS: usize = 256 * 64 * 64;
        // The commitments of the largest blob limit of a network of today.
        let columns = fetcher_memory(&FetchLimits::default(), 21).total + PEERS;
        /// The votes have one form that the core checks, and one that it keeps.
        const VALIDATE: usize =
            MAX_VALIDATE_STREAMS * MAX_GOSSIP_REQUEST_BYTES * (1 + 2) + MAX_GOSSIP_DECODED_BYTES;
        const IMPORT: usize =
            MAX_IMPORT_STREAMS * (MAX_IMPORT_REQUEST_BYTES + BLOCK_DECODED * MAX_PAYLOAD_SIZE);
        let all = [
            PARK,
            columns,
            ENVELOPES,
            BLOCKS,
            ANSWERS,
            VALIDATE,
            IMPORT,
            ON_ANCHOR,
            PIECE_BYTES,
        ];
        let mib = all.map(|bytes| bytes.div_ceil(MIB));
        assert_eq!(mib, [194, 290, 292, 72, 264, 216, 168, 40, 1]);
        assert!(all.iter().sum::<usize>() + 512 * MIB <= CHAIN_MEMORY_HIGH);
    }

    /// The process stops when its core does, and a panic of the core is an error that a restart can
    /// fix. A core that never started is neither.
    #[tokio::test(start_paused = true)]
    async fn the_end_of_the_core_ends_the_process() {
        for (clean, code) in [
            (Ok(()), None),
            (Err("x"), Some(crate::service::EXIT_SOFTWARE)),
        ] {
            let (end, ended) = watch::channel(None);
            end.send_replace(Some(clean));
            let stop = stop_or_end(pending(), ended.clone());
            timeout(LIMIT, stop).await.expect("the end is a stop");
            let closed = core_closed(ended, LIMIT).await;
            assert_eq!(closed.err().map(|e| e.exit_code()), code, "{clean:?}");
        }
        let (end, ended) = watch::channel(None);
        let late = core_closed(ended.clone(), LIMIT).await.unwrap_err();
        assert_eq!(late.exit_code(), crate::service::EXIT_SOFTWARE);
        drop(end);
        let stop = stop_or_end(pending(), ended.clone());
        assert!(timeout(LIMIT, stop).await.is_err(), "no core, no stop");
        assert!(core_closed(ended, LIMIT).await.is_ok());
    }

    /// A caller of the socket reaches an env through an open `data_dir` only in its own group, or if the
    /// directory of the env is open to all.
    #[test]
    fn only_an_env_in_another_group_is_behind_an_open_directory() {
        const CALLERS: u32 = 7;
        for (mode, dir, group, reached) in [
            (0o700, DIR_MODE, CALLERS, false),
            (0o740, DIR_MODE, CALLERS, false),
            (0o710, DIR_MODE, CALLERS, true),
            (0o701, DIR_MODE, CALLERS, true),
            (0o755, DIR_MODE, CALLERS, true),
            (0o710, DIR_MODE, CALLERS + 1, false),
            // The column directory: as it is made, as the unit opens it, and open to all.
            (0o710, 0o700, CALLERS, false),
            (0o710, 0o710, CALLERS, true),
            (0o710, 0o710, CALLERS + 1, false),
            (0o710, 0o711, CALLERS + 1, true),
            (0o700, 0o711, CALLERS, false),
        ] {
            let got = callers_reach(mode, dir, group, CALLERS);
            assert_eq!(got, reached, "{mode:o} {dir:o} {group}");
        }
    }

    /// The unit of cl-store can write the lock files of both envs, and the configs of the docs name them.
    #[test]
    fn the_unit_and_the_docs_of_cl_store_name_both_envs() {
        use crate::service::DEFAULT_DATA_DIR;
        let read = |path: &str| {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        };
        let unit = read("../cl-node/tests/golden/ethswarm-store.service");
        let store = format!("{DEFAULT_DATA_DIR}/{STORE_DIR}");
        let columns = format!("{DEFAULT_DATA_DIR}/{COLUMNS_DIR}");
        let paths = format!("\nReadWritePaths={store} {columns}\n");
        assert!(unit.contains(&paths), "{unit}");
        for doc in [
            "README.md",
            "../cl-store/src/settings.rs",
            "../cl-store/src/service.rs",
        ] {
            let text = read(doc);
            let env = format!("columns_dir = \"{columns}/{}\"", columns::ENV_DIR);
            for line in [format!("store_dir = \"{store}\""), env] {
                assert!(text.contains(&line), "{doc}: {line}");
            }
        }
    }

    /// Each message gives the start more time. There is one in a second, however many steps there are,
    /// and none without a step.
    #[test]
    fn a_step_asks_systemd_for_more_time() {
        #[derive(Default)]
        struct Sent(Mutex<Vec<String>>);
        impl Notifier for Sent {
            fn notify(&self, state: &str) -> std::io::Result<()> {
                self.0.lock().unwrap().push(state.to_owned());
                Ok(())
            }
        }
        let sent = Arc::new(Sent::default());
        let step = extend_start(Arc::clone(&sent) as Arc<dyn Notifier>);
        assert!(sent.0.lock().unwrap().is_empty());
        (0..100).for_each(|_| step());
        assert_eq!(*sent.0.lock().unwrap(), ["EXTEND_TIMEOUT_USEC=120000000"]);
        std::thread::sleep(STEP_EVERY);
        step();
        assert_eq!(sent.0.lock().unwrap().len(), 2);
    }

    /// The map is full, so the row does not fit. The start goes on, and a reader still sees where the
    /// blocks begin. A later start, with room again, writes the row.
    #[test]
    fn a_store_with_no_room_for_its_oldest_slot_still_starts() {
        use consensus_types::{EthSpec, ForkSchedule};
        use libmdbx::WriteFlags;
        use network_config::ScheduledFork;
        use ssz::Encode;
        use store_schema::{finalized, stamp::Stamp, tables, txn};

        let dir = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(&dir.path().join(STORE_DIR)).unwrap();
        let fork = |version| ScheduledFork { version, epoch: 0 };
        let schedule = ForkSchedule::new(fork([6, 0, 0, 1]), fork([7, 0, 0, 1])).unwrap();
        let slot = Minimal::slots_per_epoch();
        let block = p2p_wire::testkit::gloas_block::<Minimal>(slot).as_ssz_bytes();
        let txn = txn::begin(&env).unwrap();
        let (_, root) = blocks::put::<Minimal>(&txn, &schedule, &block).unwrap();
        let stamp = Stamp {
            head_seq: 1,
            head_root: root,
            head_slot: slot,
            finalized_root: root,
            finalized_slot: slot,
        };
        txn::commit(txn, txn::Update::New(stamp)).unwrap();

        // While it reads, no old page is free: each commit takes new ones, also one of a small row.
        let reader = env.begin_ro_txn().unwrap();
        let fill = |table, key: u64, value: Vec<u8>| -> store_schema::Result<_> {
            let txn = txn::begin(&env)?;
            let handle = txn.open_table(Some(table))?;
            txn.put(&handle, key.to_be_bytes(), value, WriteFlags::UPSERT)?;
            txn::commit(txn, txn::Update::Carry)
        };
        for size in [8 << 20, 1 << 20, 1 << 16] {
            let row = |n| fill(tables::BLOCKS, size as u64 + n, vec![1; size]);
            assert!((0..1_000).map(row).any(|wrote| wrote.is_err()));
        }
        let small = |n: u64| fill(tables::META, 0, n.to_be_bytes().to_vec());
        assert!((0..1_000).map(small).any(|wrote| wrote.is_err()));
        let error = backfill::adopt(&env).unwrap_err();
        assert!(error.is_full(), "{error:?}");
        mark_oldest(&env).unwrap();
        let oldest = || {
            let txn = env.begin_ro_txn().unwrap();
            let from = finalized::indexed_from(&txn).unwrap();
            (backfill::oldest_slot(&txn).unwrap(), from)
        };
        assert_eq!(oldest(), (None, Some(slot)));

        drop(reader);
        mark_oldest(&env).unwrap();
        assert_eq!(oldest(), (Some(slot), Some(slot)));
    }

    /// Only a store with no room starts without the row. The index of this one says that it goes down to
    /// slot 0, and it has no block.
    #[test]
    fn a_corrupt_store_does_not_start() {
        use store_schema::{keys::FINALIZED_INDEX_FROM_KEY, tables, txn, Error};

        let dir = tempfile::tempdir().unwrap();
        let env = store_schema::env::test_writer(&dir.path().join(STORE_DIR)).unwrap();
        let from = 0u64.to_be_bytes();
        txn::seed_unstamped(&env, tables::META, &[(FINALIZED_INDEX_FROM_KEY, &from[..])]).unwrap();
        let error = mark_oldest(&env).unwrap_err();
        assert!(matches!(error, Error::Corrupt { .. }), "{error:?}");
    }

    /// The store of the core is closed before the end is told: the process exits after that.
    #[test]
    fn the_core_drops_before_its_end_is_told() {
        struct Core(CoreEnd, Arc<Mutex<Option<End>>>);
        impl Drop for Core {
            fn drop(&mut self) {
                *self.1.lock().unwrap() = Some(*self.0.borrow());
            }
        }
        let (end, ended) = watch::channel(None);
        let at_drop = Arc::default();
        let core = Core(ended.clone(), Arc::clone(&at_drop));
        tell_end(|| Ok(core), &end);
        assert_eq!(*at_drop.lock().unwrap(), Some(None));
        assert_eq!(*ended.borrow(), Some(Ok(())));
        tell_end(|| Err::<(), _>(Box::new("a panic")), &end);
        assert!(matches!(*ended.borrow(), Some(Err(_))));
    }
}
