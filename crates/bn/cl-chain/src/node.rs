//! Node mode: cl-chain as a beacon node, on the files of its own data directory.
//!
//! # The data directory
//!
//! | Path under `data_dir` | What | Mode |
//! |---|---|---|
//! | `.` | [`DATA_DIR_MODE`] at its creation. An existing one keeps its mode | 0700 |
//! | [`STORE_DIR`] | the MDBX env of blocks, states and the stamp ([`store_schema::env`]). cl-store reads it | 0750, a setgid bit kept |
//! | `durable` | the restart base and the import log ([`crate::persist::durable`]) | by the umask |
//! | `columns` | nothing yet: the place of the column env | |
//!
//! No other user reaches the directory, so cl-store cannot read the env yet. The units give it that
//! access in the next part of #1503, through a group that no other caller of cl-chain is in. There a
//! long step 4 also asks systemd for more time.
//!
//! # The start
//!
//! 1. The network config must have the values that the state transition compiles in
//!    ([`check_config`]). This comes before the wait for cl-verify and before any file.
//! 2. The env opens, and then the file set. The env has a guard, so a second cl-chain on the same
//!    directory stops before it changes the file set.
//! 3. The free-space floor has its first look.
//! 4. **No anchor**: `BootstrapStream` installs one ([`Installer`]). Until then each import is
//!    IGNORE. **An anchor**: the core of the anchor gets its fork choice back from the disk, and the
//!    key feeds start with the registries of the finalized state ([`Installer::resume`]).
//! 5. The socket serves.
//!
//! A stop during step 2 to 4 ends the process at once. The files are safe at each point of a write.
//!
//! # What runs
//!
//! - The chain core, with cl-verify for its signatures and cl-engine for its payloads. If its thread
//!   ends before the stop, the process ends with 70. It does the same if an install fails after its
//!   anchor is on disk: the next start completes it.
//! - The [`FloorWatcher`], one look for each slot. Below the floor the core takes no block and no
//!   envelope, and no anchor is installed.
//! - The key feeds to cl-verify.
//!
//! # Not here yet (#1503)
//!
//! - The core has no data availability check, so each payload envelope is IGNORE. The column fetch
//!   needs the socket of cl-p2p, which the config does not have.
//! - Only `BootstrapStream` and `ImportBatch` do their work. `EventsService` opens its streams and
//!   nothing publishes to them. The other methods check the contract and answer `UNIMPLEMENTED`.

use crate::compiled_config::check_compiled_config;
use crate::core::{queue, ChainCore};
use crate::da::custody::{Advertise, Custody, CustodyStore};
use crate::engine::client::{
    EngineSeq, FcuMetrics, FcuSender, NewPayloadClient, NewPayloadMetrics,
};
use crate::events::{ChainEvents, EventsServer};
use crate::import::block::PermitAll;
use crate::import::install::{Installer, Parts};
use crate::import::service::ImportServer;
use crate::persist::budget::{Budget, BudgetMetrics, FloorWatcher, Statvfs};
use crate::persist::durable::FileSet;
use crate::persist::fc_restore::RestoreStats;
use crate::probe::service::{chain_link, open_own_dir, system_ms, NoEnr, ProbeNetwork};
use crate::service::{ChainSettings, Mode, ServeError, STORE_CLOSE};
use crate::verify::client::BlsClient;
use crate::verify::key_feeds::KeyFeeds;
use crate::ChainStub;
use cl_chain_columns::{CustodyRecord, Error as ColumnError};
use consensus_types::{Mainnet, Minimal};
use ethswarm_proto::verify::verify_service_client::VerifyServiceClient;
use ipc::hello::Preset as PresetBase;
use state_transition::Preset;
use std::fmt::Display;
use std::future::{pending, Future};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use store_schema::env::{open_writer, WriterEnv, WriterOptions};
use svc_runtime::{Config, Hooks};
use tokio::runtime::Handle;
use tokio::sync::{oneshot, watch};
use tokio::time::timeout;
use tonic::transport::Channel;

/// The store env under `data_dir`: cl-store's `store_dir`.
pub const STORE_DIR: &str = "store";

/// The mode of a new `data_dir`: only its user passes through it.
pub const DATA_DIR_MODE: u32 = 0o700;

/// The room in each queue of the core \[est\]. Each import stream waits for its block, so more than
/// the streams of cl-sync and of gossip together is enough.
const CORE_QUEUE: usize = 64;

/// The network of `net` has the config values that the state transition compiles in.
///
/// # Errors
///
/// [`ServeError::Config`] names the first value that differs.
pub fn check_config(net: &ProbeNetwork) -> Result<(), ServeError> {
    match net.preset() {
        PresetBase::Minimal => check_compiled_config::<Minimal>(net.config()),
        PresetBase::Mainnet => check_compiled_config::<Mainnet>(net.config()),
    }
    .map_err(|e| ServeError::Config(format!("the network config: {e}")))
}

/// The end of the core: `Err` says what went wrong. `None` while it runs, or before it starts.
type End = Option<Result<(), &'static str>>;
type CoreEnd = watch::Receiver<End>;

/// There is no column env yet, so each start has the least custody, and no count to keep.
struct NoColumns;

impl CustodyStore for NoColumns {
    fn load(&self) -> Result<Option<CustodyRecord>, ColumnError> {
        Ok(None)
    }

    fn save(&self, _: &CustodyRecord) -> Result<(), ColumnError> {
        Ok(())
    }
}

/// Opens `data_dir`, starts the chain on it and serves `ethswarm.chain.v1` until `hooks.shutdown`
/// (see the module docs). `verify` is the channel to cl-verify. Must be called within a
/// multi-threaded tokio runtime.
///
/// # Errors
///
/// The settings are of probe mode ([`ServeError::Config`]), the clock is before genesis
/// ([`ServeError::Unavailable`]), the data directory does not open or its chain does not restore
/// ([`ServeError::Failed`]), the core stopped early or does not stop ([`ServeError::Software`]), or
/// the runtime stopped on an error.
pub async fn serve<E: Preset>(
    config: Config,
    settings: &ChainSettings,
    verify: Channel,
    mut hooks: Hooks,
) -> Result<(), ServeError> {
    let Mode::Node {
        data_dir,
        engine_uid,
    } = &settings.mode
    else {
        return Err(ServeError::Config("the settings are of probe mode".into()));
    };
    let net = &settings.network;
    let link = chain_link::<E>(net, system_ms()).map_err(ServeError::Unavailable)?;
    let custody = Custody::open(NoColumns, NoEnr, settings.node_id, Advertise::Custody, 0)
        .map_err(|e| ServeError::Failed(format!("the custody: {e}")))?;

    let floor = settings.disk_budget.floor();
    let floor = Arc::new(FloorWatcher::new(data_dir, Box::new(Statvfs), floor));
    let budget = Arc::new(Budget::new(settings.disk_budget.caps()));
    let metrics = &mut hooks.unprefixed;
    BudgetMetrics::register(metrics, Arc::clone(&budget), Some(Arc::clone(&floor)));

    let verify = VerifyServiceClient::new(verify);
    // Not the stop of the streams: the imports of the drain still need the keys.
    let (_feeding, fed) = watch::channel(false);
    let feeds = KeyFeeds::new(verify.clone(), link.clone(), fed);
    let verifier = BlsClient::network(verify, Arc::clone(net.hello()));
    let verifier = Arc::new(verifier.with_key_feeds(feeds.clone()));

    let seq = EngineSeq::new(link.clone());
    let payloads = NewPayloadClient::new(
        &settings.engine_socket,
        *engine_uid,
        seq.clone(),
        NewPayloadMetrics::register(metrics),
    );
    let heads = FcuSender::spawn(
        &settings.engine_socket,
        *engine_uid,
        link.clone(),
        seq,
        FcuMetrics::register(metrics),
    );

    let runtime = Handle::current();
    let (core, items) = queue::<E>(CORE_QUEUE);
    // Until the core serves them, each item is IGNORE.
    let (serving, served) = oneshot::channel::<()>();
    let served = async { served.await.unwrap_or(()) };
    let idle = tokio::spawn(items.ignore_until(served, "the chain has no anchor yet"));
    let (end, ended) = watch::channel(None);
    let dead = end.clone();
    let start = {
        let (floor, verifier) = (Arc::clone(&floor), Arc::clone(&verifier));
        let (runtime, verify_timeout) = (runtime.clone(), settings.verify_timeout);
        move |core: ChainCore<E>| {
            let core = core
                .with_payload_gate(PermitAll)
                .with_floor(floor)
                .with_verify_timeout(verify_timeout)
                .with_engine(payloads)
                .with_forkchoice_sink(heads, custody.forkchoice_custody_bits());
            let _ = serving.send(());
            let items = runtime.block_on(idle).map_err(std::io::Error::other)?;
            let thread = core.spawn(items, verifier, runtime)?;
            let wait = move || tell_end(|| thread.join(), &end);
            let waiter = std::thread::Builder::new().name("chain-core-end".into());
            waiter.spawn(wait).map(drop)
        }
    };
    let (chain_config, genesis) = (net.config().clone(), net.genesis());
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
        let (data_dir, uid) = (data_dir.clone(), config.ownership.uid);
        let floor = Arc::clone(&floor);
        move || open_chain(&data_dir, uid, floor, parts, start)
    };
    let opened = tokio::select! {
        () = &mut hooks.shutdown => {
            tracing::info!("stopped before the chain was open");
            return Ok(());
        }
        opened = tokio::task::spawn_blocking(open) => opened,
    };
    let opened = opened.map_err(|e| ServeError::Software(format!("the start panicked: {e}")))?;
    let (installer, restored) = opened.map_err(ServeError::Failed)?;
    if let Some(restored) = restored {
        restored.register(&mut hooks.unprefixed);
    }

    let (stop, stopped) = watch::channel(false);
    let imports = ImportServer::new(link.clone(), core, stopped.clone());
    let installer = installer.with_on_dead(move || {
        dead.send_replace(Some(Err("the anchor is on disk and no core runs")));
    });
    let imports = imports.with_anchor_install(Arc::new(installer));
    let bus = ChainEvents::new(link.slots_per_epoch());
    let events = EventsServer::new(link.clone(), bus).stopping(stopped);
    let services = ChainStub::new(link)
        .serving_events(events)
        .services_importing(imports);

    let shutdown = std::mem::replace(&mut hooks.shutdown, Box::pin(pending()));
    let early = ended.clone();
    hooks.shutdown = Box::pin(async move {
        stop_or_end(shutdown, early).await;
        // Open streams would hold the drain to its deadline: they end first.
        stop.send_replace(true);
    });
    let slot = Duration::from_millis(net.config().slot_duration_ms());
    let looks = tokio::spawn(floor.run(slot));
    let served = svc_runtime::run_with(config, services, hooks).await;
    looks.abort();
    // The services are gone, and with them each sender of the core: its thread ends.
    let closed = core_closed(ended, STORE_CLOSE).await;
    served.map_err(ServeError::from)?;
    closed
}

/// Opens the files of `data_dir` for the user `uid`, and the chain on them (steps 2 to 4 of the
/// module docs). `start` gets the core. Returns the installer, and what the restore did if there was
/// an anchor. It blocks. The error says what does not open.
fn open_chain<E: Preset>(
    data_dir: &Path,
    uid: u32,
    floor: Arc<FloorWatcher>,
    parts: impl FnOnce(Arc<WriterEnv>) -> Parts,
    start: impl FnOnce(ChainCore<E>) -> std::io::Result<()> + Send + 'static,
) -> Result<(Installer<E>, Option<RestoreStats>), String> {
    open_own_dir("data directory", data_dir, DATA_DIR_MODE, uid)?;
    let store = data_dir.join(STORE_DIR);
    let env = open_writer(&store, WriterOptions::default())
        .map_err(|e| format!("the store {}: {e}", store.display()))?;
    let failed = |what: &str, e: &dyn Display| format!("{what} of {}: {e}", data_dir.display());
    let (files, loaded) = FileSet::open(data_dir).map_err(|e| failed("the file set", &e))?;
    let room = floor.tick().map_err(|e| failed("the free space", &e))?;
    let parts = parts(Arc::new(env));
    let chain = |e| failed("the chain", &e);
    let (installer, restored) = if loaded.base.is_some() {
        let (installer, stats) = Installer::resume(parts, files, loaded, start).map_err(chain)?;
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
    Ok((installer.with_floor(floor), restored))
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

    /// The store of the core is closed before the end is told: the process exits after that.
    #[test]
    fn the_core_drops_before_its_end_is_told() {
        struct Core(CoreEnd, Arc<std::sync::Mutex<Option<End>>>);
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
