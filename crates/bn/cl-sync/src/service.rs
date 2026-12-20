//! The `cl-sync` process: checkpoint, range and backfill sync, as a service.
//!
//! **No sync runs in this version.** The process has its config, its socket, its ACL, `/metrics`
//! and a clean stop. The loop that gets the anchor and the blocks comes next (#1778). Until then
//! each RPC says that no sync runs ([`crate::server`]), and each start logs it.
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
//! ```
//!
//! - **The ACL** must be exactly [`sync_acl`]. A config that leaves out a method, or names another
//!   caller, is refused. [`crate::settings`] has the rules of the UIDs.
//! - **READY=1** comes when the socket is bound. It does not wait for cl-chain or cl-p2p, and it
//!   does not say that the node is synced.
//! - **`/metrics`** has svc-runtime's metrics.
//! - **SIGTERM or SIGINT** stops new calls. The calls in flight get `drain_timeout_ms` (10 s
//!   unless set) to finish.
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

use std::{path::Path, time::Duration};

use svc_runtime::{Config, Hooks, RuntimeError};

use crate::server::{sync_acl, SyncServer, CALLER, NOT_RUNNING};
use crate::settings::SyncSettings;

/// The config file of the deployed binary.
pub const CONFIG_PATH: &str = "/etc/ethswarm/cl-sync.toml";

/// The environment variable that names the config of the test binary `cl-sync-test`. The
/// `cl-sync` binary never reads it.
pub const TEST_CONFIG_ENV: &str = "CL_SYNC_TEST_CONFIG";

/// The service's name: its socket directory, its ACL and its config table.
pub const SERVICE: &str = "cl-sync";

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
}

impl Service {
    /// Checks `config` (see the module docs).
    ///
    /// # Errors
    ///
    /// The `[sync]` table or the ACL is refused. The text names why.
    pub fn new(config: Config) -> Result<Self, String> {
        let settings = SyncSettings::load(&config).map_err(|e| e.to_string())?;
        check_acl(&config)?;
        Ok(Self { config, settings })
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

/// Serves `service` behind its method ACL until `hooks.shutdown`, then drains. Must be called
/// within a tokio runtime.
///
/// # Errors
///
/// As [`svc_runtime::run_with`].
pub async fn serve(service: Service, hooks: Hooks) -> Result<(), RuntimeError> {
    let Service { config, settings } = service;
    if settings.allow_shared_uid_without_caller_separation {
        tracing::warn!(
            "[sync] allow_shared_uid_without_caller_separation = true: services may have one \
             UID, and cl-sync cannot tell such services apart"
        );
    }
    tracing::warn!(
        chain_socket = %settings.chain_socket.display(),
        p2p_socket = %settings.p2p_socket.display(),
        "{NOT_RUNNING}"
    );
    svc_runtime::run_with(config, SyncServer.into_services(), hooks).await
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
        Service::new(config(api, &METHODS, to_api)).expect("the whole ACL");
        for (callers, methods, to) in [
            ("cl-x = 2\n", &METHODS[..], r#"["cl-x"]"#),
            (both, &METHODS[..], to_api),
            (both, &METHODS[..], r#"["cl-api", "cl-x"]"#),
            (api, &METHODS[..1], to_api),
            (api, &METHODS[1..], to_api),
        ] {
            let err = Service::new(config(callers, methods, to)).unwrap_err();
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
