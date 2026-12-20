//! The `cl-store` process: the read side of the envs cl-chain writes, as a service.
//!
//! The unit passes no argument. The binary reads `/etc/ethswarm/cl-store.toml` ([`CONFIG_PATH`])
//! through the owner walk ([`svc_runtime::Config::load_root_owned`]: root owns the file and its
//! path, and the service user cannot change either), then serves [`crate::server`] on its socket
//! through [`svc_runtime::run_with`] until SIGTERM:
//!
//! ```toml
//! network = "sepolia"                     # or: network_dir = "/etc/ethswarm/network"
//! metrics_port = 9106
//!
//! [socket]
//! group = 994                             # GID of ethswarm-store: the callers are members
//!
//! [callers]                               # exactly these three
//! cl-api = 995
//! cl-sync = 996
//! cl-p2p = 991
//!
//! [methods]                               # every method of METHODS, to all three
//! "/ethswarm.store.v1.StoreService/GetBlock" = ["cl-api", "cl-sync", "cl-p2p"]
//! "/ethswarm.store.v1.StoreService/GetEnvelopesByRange" = ["cl-api", "cl-sync", "cl-p2p"]
//! "/ethswarm.store.v1.StoreService/GetEnvelopesByRoot" = ["cl-api", "cl-sync", "cl-p2p"]
//! # ...
//!
//! [store]                                 # crate::settings
//! store_dir = "/var/lib/ethswarm-chain/store"
//! columns_dir = "/var/lib/ethswarm-chain/columns/env"   # optional
//! chain_uid = 990                         # UID of ethswarm-chain
//! ```
//!
//! - **The ACL** must be exactly [`store_acl`] of the three callers: a config that leaves out a
//!   method or a caller, or names another one, is refused. [`crate::settings`] has the rules of
//!   the UIDs. svc-runtime puts it in front of every
//!   call, and [`serve`] is the only way to serve cl-store outside its tests: a [`Service`] is
//!   built only from a config that passed this check.
//! - **The envs** are opened with `MDBX_RDONLY`, and cl-store creates neither. Each is tried once
//!   before READY, so that no first call meets the open of another read. READY needs neither:
//!   until an env opens, its reads are `UNAVAILABLE`, and a read tries it again on a backoff of
//!   8 s at most ([`crate::recover`]).
//!   Without `columns_dir`, `GetDataColumnsByRange` is `UNIMPLEMENTED`.
//! - **cl-chain** is followed from the start ([`crate::follow`]), and may come later or restart:
//!   the follower subscribes again on a backoff of 32 s at most. READY and the reads do not wait
//!   for it. cl-chain's ACL must give cl-store [`CHAIN_METHODS`](crate::follow::CHAIN_METHODS).
//! - **`/metrics`** has svc-runtime's metrics and, under the same `ethswarm_` prefix,
//!   `store_reopen_attempts`, `store_columns_reopen_attempts` (with `columns_dir`) and
//!   `store_follower_*`.
//! - **SIGTERM or SIGINT** stops new calls. The calls in flight get `drain_timeout_ms` (10 s
//!   unless set) to finish. A `GetBlocksByHead` stream lives 10 s at most, but a `GetValidators`
//!   stream can live longer ([`VALIDATOR_STREAM_TIMEOUT`](crate::server::VALIDATOR_STREAM_TIMEOUT)):
//!   one that outlives the drain is cut, and the exit code is 70.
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
//!
//! An env or a cl-chain that is not there has no exit code: the service waits for it.

use std::{path::Path, sync::Arc, time::Duration};

use ipc::{
    hello::{NetworkHello, API_VERSION_V1},
    Link,
};
use svc_runtime::{Config, Hooks, RuntimeError};
use tokio::sync::oneshot;

use crate::{
    columns::Columns,
    follow::Follower,
    reader::Reader,
    recover::{Handle, Recovering},
    server::{store_acl, Callers, StoreServer},
    settings::StoreSettings,
};

/// The config file of the deployed binary.
pub const CONFIG_PATH: &str = "/etc/ethswarm/cl-store.toml";

/// The environment variable that names the config of the test binary `cl-store-test`. The
/// `cl-store` binary never reads it.
pub const TEST_CONFIG_ENV: &str = "CL_STORE_TEST_CONFIG";

/// The service's name: its socket directory, its ACL and its config table.
pub const SERVICE: &str = "cl-store";

/// The build string of our hellos.
pub const BUILD: &str = concat!("cl-store/", env!("CARGO_PKG_VERSION"));

/// A start that a restart cannot fix.
pub const EXIT_FAILED: u8 = 1;
/// A refused config.
pub const EXIT_CONFIG: u8 = 2;
/// A command-line argument (`EX_USAGE`).
pub const EXIT_USAGE: u8 = 64;
/// A fault of the run that a restart can fix (`EX_SOFTWARE`).
pub const EXIT_SOFTWARE: u8 = 70;

/// How long blocking reads still running get after the drain.
const READS_END: Duration = Duration::from_secs(5);

/// What cl-store runs with: a config whose ACL and `[store]` table were checked.
#[derive(Debug)]
pub struct Service {
    config: Config,
    settings: StoreSettings,
    link: Link,
}

impl Service {
    /// Checks `config` (see the module docs).
    ///
    /// # Errors
    ///
    /// The `[store]` table or the ACL is refused, or the network has no genesis or no digest
    /// schedule. The text names why.
    pub fn new(config: Config) -> Result<Self, String> {
        let settings = StoreSettings::load(&config).map_err(|e| e.to_string())?;
        check_acl(&config)?;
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
        Ok(Self {
            config,
            settings,
            link,
        })
    }
}

/// Refuses an ACL that is not [`store_acl`] of the config's three callers.
fn check_acl(config: &Config) -> Result<(), String> {
    let uid = |name: &str| {
        let uid = config.callers.get(name).copied();
        uid.ok_or_else(|| format!("method ACL: [callers] has no {name}"))
    };
    let callers = Callers {
        api: uid("cl-api")?,
        sync: uid("cl-sync")?,
        p2p: uid("cl-p2p")?,
    };
    if config.callers.len() != 3 {
        let named: Vec<&String> = config.callers.keys().collect();
        return Err(format!(
            "method ACL: [callers] names {named:?}, not only cl-api, cl-sync and cl-p2p"
        ));
    }
    let want = store_acl(callers).map_err(|e| format!("method ACL: {e}"))?;
    if config.acl != want {
        let listed: Vec<&str> = config.acl.methods().collect();
        return Err(format!(
            "method ACL: every StoreService method goes to cl-api, cl-sync and cl-p2p, and to \
             nobody else; the config lists {listed:?}"
        ));
    }
    Ok(())
}

/// Serves `service` until `hooks.shutdown`, then drains: the reads behind the method ACL, and
/// the follower beside them. Must be called within a tokio runtime.
///
/// # Errors
///
/// As [`svc_runtime::run_with`].
pub async fn serve(service: Service, mut hooks: Hooks) -> Result<(), RuntimeError> {
    let Service {
        config,
        settings,
        link,
    } = service;
    if settings.allow_shared_uid_without_caller_separation {
        tracing::warn!(
            "[store] allow_shared_uid_without_caller_separation = true: services may have one \
             UID, and cl-store cannot tell such services apart"
        );
    }
    let store = Arc::new(Recovering::<Reader>::open(&settings.store_dir));
    store.register(&mut hooks.registry);
    let mut server = StoreServer::recovering(link.clone(), Arc::clone(&store));
    let mut follower = Follower::new(link, Arc::clone(&store));
    try_open(store).await;
    if let Some(dir) = &settings.columns_dir {
        let columns = Arc::new(Recovering::<Columns>::open(dir));
        columns.register(&mut hooks.registry);
        server = server.with_columns(Arc::clone(&columns));
        follower = follower.with_columns(Arc::clone(&columns));
        try_open(columns).await;
    }
    follower.seen().register(&mut hooks.registry);
    let chain = Follower::client(&settings.chain_socket, settings.chain_uid);
    // The follower ends when this function does, however it ends: `stop` goes with it.
    let (stop, stopped) = oneshot::channel::<()>();
    tracing::info!(
        store = %settings.store_dir.display(),
        columns = ?settings.columns_dir,
        chain_socket = %settings.chain_socket.display(),
        "serving the envs of cl-chain read-only"
    );
    let following = tokio::spawn(follower.run(chain, async {
        let _ = stopped.await;
    }));
    let result = svc_runtime::run_with(config, server.into_services(), hooks).await;
    drop(stop);
    if let Err(e) = following.await {
        tracing::warn!(error = %e, "the follower of cl-chain's events failed");
    }
    result
}

/// Opens `env` if it is there. The outcome is logged, and a later read tries again.
async fn try_open<H: Handle>(env: Arc<Recovering<H>>) {
    let _ = tokio::task::spawn_blocking(move || env.reader().is_ok()).await;
}

/// Which binary runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Build {
    /// `cl-store`: [`CONFIG_PATH`], owned by root.
    Deployed,
    /// `cl-store-test`: the config at [`TEST_CONFIG_ENV`], which the test user may own, and a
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
    let config = match build {
        Build::Deployed => Config::load_root_owned(SERVICE, Path::new(CONFIG_PATH), euid, 0)
            .map_err(|e| e.to_string())?,
        Build::Test => {
            let path = std::env::var_os(TEST_CONFIG_ENV)
                .ok_or_else(|| format!("{TEST_CONFIG_ENV} is not set"))?;
            Config::load_root_owned(SERVICE, Path::new(&path), euid, euid)
                .map_err(|e| e.to_string())?
                .with_ephemeral_metrics_port()
        }
    };
    Service::new(config)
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
                "cl-store takes no argument: it reads its config file only"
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
                tracing::error!(error = %e, code, "cl-store stopped");
                code
            }
        }
    });
    runtime.shutdown_timeout(READS_END);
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

    const CALLERS: &str = "cl-api = 1\ncl-sync = 2\ncl-p2p = 3\n";

    /// A config on `network`, with `callers` and each of `methods` given to `to`.
    fn config(network: &str, callers: &str, methods: &[&str], to: &str) -> Config {
        let methods: String = methods
            .iter()
            .map(|m| format!("\"{m}\" = {to}\n"))
            .collect();
        let text = format!(
            "network = \"{network}\"\nmetrics_port = 9106\n[socket]\ngroup = 994\n\
             [callers]\n{callers}[methods]\n{methods}\
             [store]\nstore_dir = \"/srv/store\"\nchain_uid = 990\n"
        );
        Config::from_toml(SERVICE, &text, Path::new("cl-store.toml")).unwrap()
    }

    /// Only the whole ACL is taken: every method, to cl-api, cl-sync and cl-p2p and nobody else.
    /// A caller left out, a fourth caller, a method left out and a method given to fewer callers
    /// are each refused.
    #[test]
    fn the_acl_is_every_method_to_the_three_callers() {
        let all = r#"["cl-api", "cl-sync", "cl-p2p"]"#;
        Service::new(config("sepolia", CALLERS, &METHODS, all)).expect("the whole ACL");
        let four = format!("{CALLERS}cl-x = 4\n");
        for (callers, methods, to) in [
            (
                "cl-api = 1\ncl-p2p = 3\n",
                &METHODS[..],
                r#"["cl-api", "cl-p2p"]"#,
            ),
            (&four, &METHODS[..], all),
            (
                &four,
                &METHODS[..],
                r#"["cl-api", "cl-sync", "cl-p2p", "cl-x"]"#,
            ),
            (CALLERS, &METHODS[1..], all),
            (CALLERS, &METHODS[..], r#"["cl-api", "cl-p2p"]"#),
        ] {
            let err = Service::new(config("sepolia", callers, methods, to)).unwrap_err();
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
    }
}
