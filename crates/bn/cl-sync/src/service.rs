//! The `cl-sync` process: checkpoint, range and backfill sync, as a service.
//!
//! Beside its server runs [`crate::sync_loop`], which gives cl-chain an anchor if cl-chain has none, then
//! the blocks up to the head of the peers, and then those below the anchor.
//!
//! The unit passes no argument. The binary reads `/etc/ethswarm/cl-sync.toml` ([`CONFIG_PATH`])
//! through the owner walk ([`svc_runtime::Config::load_root_owned`]: root owns the file and its
//! path, and the service user cannot change either), then serves [`crate::server`] on its socket
//! through [`svc_runtime::run_with`] until SIGTERM:
//!
//! ```toml
//! network = "sepolia"                     # or: network_dir = "/etc/ethswarm/network"
//! metrics_port = 9108
//!
//! [socket]
//! group = 996                             # GID of ethswarm-sync: cl-api is a member
//!
//! [callers]                               # only this one
//! cl-api = 995
//!
//! [methods]                               # both, to cl-api
//! "/ethswarm.sync.v1.SyncService/GetSyncProgress" = ["cl-api"]
//! "/ethswarm.sync.v1.SyncService/StartBackfill" = ["cl-api"]
//!
//! [sync]                                  # crate::settings
//! chain_uid = 990                         # UID of ethswarm-chain
//! p2p_uid = 991                           # UID of ethswarm-p2p
//! ws_checkpoint = "0x<64 hex digits>:<epoch>"
//! checkpoint_config = "/etc/ethswarm/anchor-fetch.toml"
//! node_id = "0x<64 hex digits>"           # optional: custody-column backfill
//! ```
//!
//! - **The ACL** must be exactly [`sync_acl`]. A config that leaves out a method, or names another
//!   caller, is refused. [`crate::settings`] has the rules of the UIDs.
//! - **READY=1** comes when the socket is bound. It does not wait for cl-chain or cl-p2p, and it
//!   does not say that the node is synced. The sync starts after it: a second instance does not get
//!   the lock of the socket, so it changes no file.
//! - **A sync that stops** does not stop the process: `GetSyncProgress` and the log say why. A
//!   restart alone does not correct a wrong anchor, and would download it each time.
//! - **`/metrics`** has svc-runtime's metrics.
//! - **SIGTERM or SIGINT** first drops a fetch or a hand-over that runs, so that the sync ends before
//!   another instance can have the lock of the socket. Then it stops new calls. The calls in flight
//!   get `drain_timeout_ms` (10 s unless set) to finish. The next start asks cl-chain first.
//!
//! Exit codes:
//!
//! | Code | Meaning | Can a restart fix it |
//! |---|---|---|
//! | 0 | stopped on SIGTERM or SIGINT, in-flight calls drained | a stop |
//! | 1 ([`EXIT_FAILED`]) | the socket did not bind, or the process could not start its runtime or signal handlers | no |
//! | 2 ([`EXIT_CONFIG`]) | the config was refused | no |
//! | 64 ([`EXIT_USAGE`]) | a command-line argument: the unit passes none | no |
//! | 70 ([`EXIT_SOFTWARE`]) | a fault of the run: the server task, a drain past its deadline, `/metrics`, the service manager | yes |
//! | 71 | the log writer could not start (`svc_runtime::telemetry::EXIT_NO_LOG_WRITER`) | yes |

use std::{
    future::pending,
    io, mem,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use consensus_types::{Mainnet, Minimal};
use ipc::{
    hello::{NetworkHello, Preset, API_VERSION_V1},
    uds::PeerCheckedConnector,
    Link,
};
use network_config::Genesis;
use svc_runtime::{
    notify::{Notifier, READY},
    Config, Hooks, RuntimeError,
};
use tokio::{
    sync::{oneshot, watch, Notify},
    task::JoinSet,
};
use tonic::transport::Endpoint;

use crate::server::{sync_acl, SyncServer, CALLER};
use crate::settings::{Checkpoint, SyncSettings};
use crate::sync_loop::{not_started, stalled, SyncLoop, Waits};

/// The config file of the deployed binary.
pub const CONFIG_PATH: &str = "/etc/ethswarm/cl-sync.toml";

/// The environment variable that names the config of the test binary `cl-sync-test`. The
/// `cl-sync` binary never reads it.
pub const TEST_CONFIG_ENV: &str = "CL_SYNC_TEST_CONFIG";

/// The service's name: its socket directory, its ACL and its config table.
pub const SERVICE: &str = "cl-sync";

/// The build string of our hellos.
pub const BUILD: &str = concat!("cl-sync/", env!("CARGO_PKG_VERSION"));

/// The directory of the anchor, in `[sync] data_dir`.
pub const ANCHOR_DIR: &str = "anchor";

/// A start that a restart cannot fix.
pub const EXIT_FAILED: u8 = 1;
/// A refused config.
pub const EXIT_CONFIG: u8 = 2;
/// A command-line argument (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;
/// A fault of the run that a restart can fix (`EX_SOFTWARE`).
pub const EXIT_SOFTWARE: u8 = 70;

/// How long blocking work still running gets after the drain.
const RUNTIME_SHUTDOWN: Duration = Duration::from_secs(5);

/// What cl-sync runs with: a config whose ACL and `[sync]` table were checked.
#[derive(Debug)]
pub struct Service {
    config: Config,
    settings: SyncSettings,
    checkpoint: Option<Checkpoint>,
    genesis: Genesis,
    link: Link,
    preset: Preset,
}

impl Service {
    /// Checks `config` (see the module docs), and reads its `checkpoint_config` for a process of
    /// the effective UID `euid`. `accepted_owner` may own that file, next to root.
    ///
    /// # Errors
    ///
    /// The `[sync]` table, its file or the ACL is refused, or the network has no genesis or no
    /// digest schedule. The text names why.
    pub fn new(config: Config, euid: u32, accepted_owner: u32) -> Result<Self, String> {
        let settings = SyncSettings::load(&config).map_err(|e| e.to_string())?;
        check_acl(&config)?;
        let checkpoint = settings
            .checkpoint(euid, accepted_owner)
            .map_err(|e| e.to_string())?;
        let genesis = config.genesis.ok_or_else(|| {
            format!(
                "the network {} has no pinned genesis: give network_dir",
                config.network.name()
            )
        })?;
        let network = NetworkHello::new(BUILD, &config.chain, genesis)
            .map_err(|e| format!("the network: {e}"))?;
        let link = Link::network(Arc::new(network), API_VERSION_V1)
            .map_err(|e| format!("the network: {e}"))?;
        let preset = Preset::of(&config.chain).map_err(|e| format!("the network: {e}"))?;
        Ok(Self {
            config,
            settings,
            checkpoint,
            genesis,
            link,
            preset,
        })
    }
}

/// Refuses an ACL that is not [`sync_acl`] of the config's one caller.
fn check_acl(config: &Config) -> Result<(), String> {
    let named: Vec<&String> = config.callers.keys().collect();
    let api = match config.callers.get(CALLER) {
        Some(uid) if named.len() == 1 => *uid,
        _ => {
            return Err(format!(
                "method ACL: [callers] names {named:?}, not only {CALLER}"
            ))
        }
    };
    let want = sync_acl(api).map_err(|e| format!("method ACL: {e}"))?;
    if config.acl != want {
        let listed: Vec<&str> = config.acl.methods().collect();
        return Err(format!(
            "method ACL: every SyncService method goes to {CALLER}; the config lists {listed:?}"
        ));
    }
    Ok(())
}

/// The service manager, and the loop that waits for [`READY`].
struct Ready {
    manager: Arc<dyn Notifier>,
    sync: Arc<Notify>,
}

impl Notifier for Ready {
    fn notify(&self, state: &str) -> io::Result<()> {
        self.manager.notify(state)?;
        if state.starts_with(READY) {
            self.sync.notify_one();
        }
        Ok(())
    }
}

/// Serves `service` until `hooks.shutdown`, then drains: the RPCs behind the method ACL, and from
/// READY on the loop beside them. Must be called within a tokio runtime.
///
/// # Errors
///
/// As [`svc_runtime::run_with`].
pub async fn serve(service: Service, mut hooks: Hooks) -> Result<(), RuntimeError> {
    let Service {
        config,
        settings,
        checkpoint,
        genesis,
        link,
        preset,
    } = service;
    if settings.allow_shared_uid_without_caller_separation {
        tracing::warn!(
            "[sync] allow_shared_uid_without_caller_separation = true: services may have one \
             UID, and cl-sync cannot tell such services apart"
        );
    }
    tracing::info!(
        chain_socket = %settings.chain_socket.display(),
        p2p_socket = %settings.p2p_socket.display(),
        data_dir = %settings.data_dir.display(),
        ws_checkpoint = checkpoint.as_ref().map(|c| c.ws.to_string()),
        "syncing cl-chain: the anchor, the blocks up to the head of the peers, then those below the anchor"
    );
    // The authority routes nothing: the connector picks the socket.
    let connect = |socket: &Path, uid| {
        let connector = PeerCheckedConnector::new(socket, uid);
        Endpoint::from_static("http://localhost").connect_with_connector_lazy(connector)
    };
    let (progress, reports) = watch::channel(not_started());
    let start_backfill = Arc::new(Notify::new());
    let sync = SyncLoop {
        chain: connect(&settings.chain_socket, settings.chain_uid),
        p2p: connect(&settings.p2p_socket, settings.p2p_uid),
        link,
        config: config.chain.clone(),
        genesis,
        clock: SystemTime::now,
        checkpoint,
        anchor_dir: settings.data_dir.join(ANCHOR_DIR),
        waits: Waits::default(),
        progress: progress.clone(),
        start_backfill: Arc::clone(&start_backfill),
        node_id: settings.node_id,
        custody_group_count: settings.custody_group_count,
    };
    let server = SyncServer::new(reports, start_backfill);
    let ready = Arc::new(Notify::new());
    hooks.notifier = Arc::new(Ready {
        manager: hooks.notifier,
        sync: Arc::clone(&ready),
    });
    let mut tasks = JoinSet::new();
    let (running, ended) = oneshot::channel::<()>();
    let sync = tasks.spawn(async move {
        // Dropped last, also if the task is aborted.
        let _running = running;
        ready.notified().await;
        match preset {
            Preset::Minimal => sync.run::<Minimal>().await,
            Preset::Mainnet => sync.run::<Mainnet>().await,
        }
    });
    let shutdown = mem::replace(&mut hooks.shutdown, Box::pin(pending()));
    hooks.shutdown = Box::pin(async move {
        shutdown.await;
        // Before the drain, as the next instance gets the lock of the socket after it.
        sync.abort();
        let _ = ended.await;
    });
    // Without it, the last report of a loop that failed would stay as if it were true.
    let failed = async {
        match tasks.join_next().await {
            Some(Err(e)) if e.is_panic() => {
                tracing::error!(error = %e, "the sync loop failed");
                let why = "the sync loop failed: see the log of cl-sync";
                let _ = progress.send_replace(stalled(why));
            }
            _ => {}
        }
        pending().await
    };
    let served = tokio::select! {
        served = svc_runtime::run_with(config, server.into_services(), hooks) => served,
        never = failed => never,
    };
    tasks.shutdown().await;
    served
}

/// Which binary runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// `cl-sync`: [`CONFIG_PATH`], owned by root.
    Deployed,
    /// `cl-sync-test`: the config at [`TEST_CONFIG_ENV`], which the test user may own, and a
    /// `/metrics` port that the OS picks.
    Test,
}

/// Loads and checks the config of `build` for this process's effective UID.
///
/// # Errors
///
/// The file is refused, as [`Service::new`] refuses it, or (`Test`) the variable is not set.
pub fn load(build: Build) -> Result<Service, String> {
    let euid = ipc::peercred::effective_uid();
    let owner = match build {
        Build::Deployed => 0,
        Build::Test => euid,
    };
    let config = match build {
        Build::Deployed => Config::load_root_owned(SERVICE, Path::new(CONFIG_PATH), euid, owner)
            .map_err(|e| e.to_string())?,
        Build::Test => {
            let path = std::env::var_os(TEST_CONFIG_ENV)
                .ok_or_else(|| format!("{TEST_CONFIG_ENV} is not set"))?;
            Config::load_root_owned(SERVICE, Path::new(&path), euid, owner)
                .map_err(|e| e.to_string())?
                .with_ephemeral_metrics_port()
        }
    };
    Service::new(config, euid, owner)
}

/// The process: no argument, the config of `build`, the logs, the runtime; the exit code.
#[must_use]
pub fn main(build: Build) -> u8 {
    use svc_runtime::lifecycle::LOG_FLUSH_DEADLINE;
    use svc_runtime::telemetry::{flush_logs, init_binary_tracing, EXIT_NO_LOG_WRITER};
    use tracing::level_filters::LevelFilter;
    let arguments = std::env::args_os().len().saturating_sub(1);
    let loaded = (arguments == 0).then(|| load(build));
    let level = match &loaded {
        Some(Ok(service)) => service.config.log_level,
        _ => LevelFilter::INFO,
    };
    if init_binary_tracing(level).is_err() {
        return EXIT_NO_LOG_WRITER;
    }
    let code = match loaded {
        None => {
            tracing::error!(
                arguments,
                config = CONFIG_PATH,
                "cl-sync takes no argument: it reads its config file only"
            );
            EXIT_USAGE
        }
        Some(Err(e)) => {
            tracing::error!(error = %e, "config refused");
            EXIT_CONFIG
        }
        Some(Ok(service)) => run(service),
    };
    flush_logs(LOG_FLUSH_DEADLINE);
    code
}

/// [`serve`] on a new multi-threaded runtime, with systemd's notification and SIGTERM/SIGINT;
/// the exit code.
fn run(service: Service) -> u8 {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "cannot start the async runtime");
            return EXIT_FAILED;
        }
    };
    let code = runtime.block_on(async {
        let hooks = match Hooks::systemd() {
            Ok(hooks) => hooks,
            Err(e) => {
                tracing::error!(error = %e, "cannot install the signal handlers");
                return EXIT_FAILED;
            }
        };
        match serve(service, hooks).await {
            Ok(()) => 0,
            Err(e) => {
                let code = exit_code(&e);
                tracing::error!(error = %e, code, "cl-sync stopped");
                code
            }
        }
    });
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN);
    code
}

/// The exit code of a run that ended on `err` (see the module docs).
fn exit_code(err: &RuntimeError) -> u8 {
    match err {
        // The socket and the ACL do not fix themselves; every other fault of the run may.
        RuntimeError::Bind(_) | RuntimeError::UnservedMethods(_) => EXIT_FAILED,
        RuntimeError::LogWriter(_) => svc_runtime::telemetry::EXIT_NO_LOG_WRITER,
        _ => EXIT_SOFTWARE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::METHODS;

    /// A config with `callers` and each of `methods` given to `to`.
    fn config(callers: &str, methods: &[&str], to: &str) -> Config {
        let methods: String = methods
            .iter()
            .map(|m| format!("\"{m}\" = {to}\n"))
            .collect();
        let text = format!(
            "network = \"sepolia\"\nmetrics_port = 9108\n[socket]\ngroup = 996\n\
             [callers]\n{callers}[methods]\n{methods}\
             [sync]\nchain_uid = 990\np2p_uid = 991\n"
        );
        Config::from_toml(SERVICE, &text, Path::new("cl-sync.toml")).unwrap()
    }

    /// Only the whole ACL is taken: both methods, to cl-api and nobody else.
    #[test]
    fn the_acl_is_both_methods_to_cl_api() {
        let (api, both) = ("cl-api = 1\n", "cl-api = 1\ncl-x = 2\n");
        let to_api = r#"["cl-api"]"#;
        Service::new(config(api, &METHODS, to_api), 996, 0).expect("the whole ACL");
        for (callers, methods, to) in [
            ("cl-x = 2\n", &METHODS[..], r#"["cl-x"]"#),
            (both, &METHODS[..], to_api),
            (both, &METHODS[..], r#"["cl-api", "cl-x"]"#),
            (api, &METHODS[..1], to_api),
            (api, &METHODS[1..], to_api),
        ] {
            let err = Service::new(config(callers, methods, to), 996, 0).unwrap_err();
            assert!(err.starts_with("method ACL: "), "{err}");
        }
    }

    /// The exit codes of the module docs' table.
    #[test]
    fn exit_codes() {
        let io = || std::io::Error::from(std::io::ErrorKind::AddrInUse);
        for (err, code) in [
            (RuntimeError::UnservedMethods(Vec::new()), 1),
            (RuntimeError::DrainTimeout(Duration::from_secs(1)), 70),
            (RuntimeError::Notify(io()), 70),
            (RuntimeError::Exited, 70),
            (RuntimeError::LogWriter(io()), 71),
        ] {
            assert_eq!(exit_code(&err), code, "{err}");
        }
        // The unit does not start it again after a code that only an operator can fix.
        let unit = include_str!("../../cl-node/tests/golden/ethswarm-sync.service");
        let prevent = format!("\nRestartPreventExitStatus={EXIT_CONFIG} {EXIT_USAGE}\n");
        assert!(unit.contains(&prevent), "{unit}");
    }
}
